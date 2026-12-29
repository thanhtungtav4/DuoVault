//! Cấu hình khởi động của app: môi trường, cờ đăng nhập và khóa băm.
//!
//! - [`APP_ENV_VAR`] là danh sách đóng; thiếu hoặc lạ thì không khởi động.
//! - Đăng nhập tắt mặc định và chỉ bật được ở `dev`. `staging` và `production`
//!   từ chối khởi động nếu cờ bật (ADR-0014).
//! - Đăng nhập bật thì phải có đủ năm khóa, đúng độ dài và khác nhau.
//!   Tra danh tính email chỉ chấp nhận version 1 theo pin CSDL 0033.
//! - Lỗi chỉ nêu **tên** biến, không bao giờ nêu giá trị đã đọc.

use std::ffi::OsString;
use std::fmt;

use duovault_server_digest::{DigestKey, DigestPurpose, KEY_BYTES, KeyVersion};
use thiserror::Error;
use zeroize::Zeroizing;

pub const APP_ENV_VAR: &str = "APP_ENV";
/// `true` hoặc `false`; không đặt là `false`.
pub const LOGIN_ENABLED_VAR: &str = "LOGIN_ENABLED";
/// Store-and-forward HTTP is opt-in in local development only.
pub const RELAY_ENABLED_VAR: &str = "RELAY_ENABLED";
/// Device registry HTTP is opt-in in local development only.
pub const DEVICE_REGISTRY_ENABLED_VAR: &str = "DEVICE_REGISTRY_ENABLED";
/// Space HTTP is opt-in in local development only.
pub const SPACE_ENABLED_VAR: &str = "SPACE_ENABLED";
/// Optional assertion of the fixed development SMTP address, never a selector.
pub const DEV_MAILPIT_ADDRESS_VAR: &str = "DEV_MAILPIT_ADDRESS";
pub(crate) const MAILPIT_ADDRESS: &str = "mailpit:1025";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnv {
    Dev,
    Staging,
    Production,
}

impl AppEnv {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "dev" => Some(Self::Dev),
            "staging" => Some(Self::Staging),
            "production" => Some(Self::Production),
            _ => None,
        }
    }
}

impl fmt::Display for AppEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dev => "dev",
            Self::Staging => "staging",
            Self::Production => "production",
        })
    }
}

/// Lý do không khởi động. Mọi trường là tên tĩnh, không phải giá trị đã đọc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AppConfigError {
    #[error("APP_ENV is not set")]
    MissingAppEnv,
    #[error("APP_ENV must be dev, staging or production")]
    UnknownAppEnv,
    #[error("LOGIN_ENABLED must be true or false")]
    InvalidLoginFlag,
    #[error("RELAY_ENABLED must be true or false")]
    InvalidRelayFlag,
    #[error("RELAY_ENABLED must not be true when APP_ENV is {0}")]
    RelayNotAllowed(AppEnv),
    #[error("DEVICE_REGISTRY_ENABLED must be true or false")]
    InvalidDeviceRegistryFlag,
    #[error("DEVICE_REGISTRY_ENABLED must not be true when APP_ENV is {0}")]
    DeviceRegistryNotAllowed(AppEnv),
    #[error("SPACE_ENABLED must be true or false")]
    InvalidSpaceFlag,
    #[error("SPACE_ENABLED must not be true when APP_ENV is {0}")]
    SpaceNotAllowed(AppEnv),
    #[error("LOGIN_ENABLED must not be true when APP_ENV is {0}")]
    LoginNotAllowed(AppEnv),
    #[error("DEV_MAILPIT_ADDRESS must be the fixed dev Mailpit destination")]
    InvalidMailpitAddress,
    #[error("{0} is not set")]
    MissingKey(&'static str),
    #[error("{0} must be <version>:<64 hex digits>, with a version from 1 to 2147483647")]
    InvalidKey(&'static str),
    #[error("{0} must use key version 1")]
    EmailLookupVersion(&'static str),
    #[error("{0} and {1} hold the same key")]
    DuplicateKey(&'static str, &'static str),
}

/// Năm khóa băm của đăng nhập, mỗi mục đích một khóa. **Chỉ cho dev**: nơi giữ
/// và cách xoay khóa thật do G2 chốt.
#[derive(Debug)]
pub struct LoginKeys {
    pub email_lookup: DigestKey,
    pub otp_code: DigestKey,
    pub session_token: DigestKey,
    pub login_request: DigestKey,
    pub rate_limit: DigestKey,
}

#[derive(Debug)]
pub struct AppConfig {
    env: AppEnv,
    /// `None` khi đăng nhập tắt.
    login: Option<LoginKeys>,
    relay_enabled: bool,
    device_registry_enabled: bool,
    space_enabled: bool,
}

impl AppConfig {
    #[must_use]
    pub const fn env(&self) -> AppEnv {
        self.env
    }

    #[must_use]
    pub const fn login_keys(&self) -> Option<&LoginKeys> {
        self.login.as_ref()
    }

    #[must_use]
    pub const fn relay_enabled(&self) -> bool {
        self.relay_enabled
    }

    #[must_use]
    pub const fn device_registry_enabled(&self) -> bool {
        self.device_registry_enabled
    }

    #[must_use]
    pub const fn space_enabled(&self) -> bool {
        self.space_enabled
    }

    #[cfg(test)]
    pub(crate) const fn for_test(env: AppEnv, login: Option<LoginKeys>) -> Self {
        Self {
            env,
            login,
            relay_enabled: false,
            device_registry_enabled: false,
            space_enabled: false,
        }
    }

    /// Đọc từ môi trường của process.
    ///
    /// # Errors
    ///
    /// [`AppConfigError`] khi thiếu biến, giá trị sai, hoặc bật đăng nhập ngoài
    /// `dev`.
    pub fn from_env() -> Result<Self, AppConfigError> {
        Self::from_lookup(std::env::var_os::<&str>)
    }

    fn from_lookup(
        lookup: impl Fn(&'static str) -> Option<OsString>,
    ) -> Result<Self, AppConfigError> {
        let env = lookup(APP_ENV_VAR).ok_or(AppConfigError::MissingAppEnv)?;
        let env = env
            .to_str()
            .and_then(AppEnv::parse)
            .ok_or(AppConfigError::UnknownAppEnv)?;
        let relay_enabled = match lookup(RELAY_ENABLED_VAR) {
            None => false,
            Some(value) if value == "false" => false,
            Some(value) if value == "true" => true,
            Some(_) => return Err(AppConfigError::InvalidRelayFlag),
        };
        if relay_enabled && env != AppEnv::Dev {
            return Err(AppConfigError::RelayNotAllowed(env));
        }
        let device_registry_enabled = match lookup(DEVICE_REGISTRY_ENABLED_VAR) {
            None => false,
            Some(value) if value == "false" => false,
            Some(value) if value == "true" => true,
            Some(_) => return Err(AppConfigError::InvalidDeviceRegistryFlag),
        };
        if device_registry_enabled && env != AppEnv::Dev {
            return Err(AppConfigError::DeviceRegistryNotAllowed(env));
        }
        let space_enabled = match lookup(SPACE_ENABLED_VAR) {
            None => false,
            Some(value) if value == "false" => false,
            Some(value) if value == "true" => true,
            Some(_) => return Err(AppConfigError::InvalidSpaceFlag),
        };
        if space_enabled && env != AppEnv::Dev {
            return Err(AppConfigError::SpaceNotAllowed(env));
        }
        let login_enabled = match lookup(LOGIN_ENABLED_VAR) {
            None => false,
            Some(value) if value == "false" => false,
            Some(value) if value == "true" => true,
            Some(_) => return Err(AppConfigError::InvalidLoginFlag),
        };
        // Kiểm môi trường trước khi đọc khóa.
        let login = match (login_enabled, env) {
            (false, _) => None,
            (true, AppEnv::Dev) => {
                if lookup(DEV_MAILPIT_ADDRESS_VAR).is_some_and(|value| value != MAILPIT_ADDRESS) {
                    return Err(AppConfigError::InvalidMailpitAddress);
                }
                Some(LoginKeys::from_lookup(lookup)?)
            }
            (true, AppEnv::Staging | AppEnv::Production) => {
                return Err(AppConfigError::LoginNotAllowed(env));
            }
        };
        Ok(Self {
            env,
            login,
            relay_enabled,
            device_registry_enabled,
            space_enabled,
        })
    }
}

/// Tên biến chứa khóa của một mục đích.
const fn key_var(purpose: DigestPurpose) -> &'static str {
    match purpose {
        DigestPurpose::EmailLookup => "DEV_DIGEST_KEY_EMAIL_LOOKUP",
        DigestPurpose::OtpCode => "DEV_DIGEST_KEY_OTP_CODE",
        DigestPurpose::SessionToken => "DEV_DIGEST_KEY_SESSION_TOKEN",
        DigestPurpose::LoginRequest => "DEV_DIGEST_KEY_LOGIN_REQUEST",
        DigestPurpose::RateLimitKey => "DEV_DIGEST_KEY_RATE_LIMIT",
    }
}

impl LoginKeys {
    fn from_lookup(
        lookup: impl Fn(&'static str) -> Option<OsString>,
    ) -> Result<Self, AppConfigError> {
        let load = |purpose| {
            let var = key_var(purpose);
            let value = lookup(var).ok_or(AppConfigError::MissingKey(var))?;
            let value = value.into_string().map(Zeroizing::new);
            let key = value
                .ok()
                .and_then(|value| parse_key(purpose, &value))
                .ok_or(AppConfigError::InvalidKey(var))?;
            // 0033 pins email_identities.tag_key_version = 1. A new
            // lookup-key version without the matching keyring/schema
            // slice can split one normalized email into two identities.
            if purpose == DigestPurpose::EmailLookup && key.version().get() != 1 {
                return Err(AppConfigError::EmailLookupVersion(var));
            }
            Ok(key)
        };
        let keys = Self {
            email_lookup: load(DigestPurpose::EmailLookup)?,
            otp_code: load(DigestPurpose::OtpCode)?,
            session_token: load(DigestPurpose::SessionToken)?,
            login_request: load(DigestPurpose::LoginRequest)?,
            rate_limit: load(DigestPurpose::RateLimitKey)?,
        };
        keys.reject_duplicates()?;
        Ok(keys)
    }

    fn reject_duplicates(&self) -> Result<(), AppConfigError> {
        let all = [
            &self.email_lookup,
            &self.otp_code,
            &self.session_token,
            &self.login_request,
            &self.rate_limit,
        ];
        for (index, first) in all.iter().enumerate() {
            for second in &all[index + 1..] {
                if first.has_same_material(second) {
                    return Err(AppConfigError::DuplicateKey(
                        key_var(first.purpose()),
                        key_var(second.purpose()),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Đọc `<phiên bản>:<hex>`; phiên bản đi cùng khóa để không đổi khóa mà quên
/// đổi phiên bản đã lưu cạnh thẻ.
fn parse_key(purpose: DigestPurpose, value: &str) -> Option<DigestKey> {
    let (version, hex) = value.split_once(':')?;
    // `parse` nhận cả dấu `+`, nên kiểm chữ số trước.
    if !version.bytes().all(|b| b.is_ascii_digit()) || hex.len() != KEY_BYTES * 2 {
        return None;
    }
    let version = KeyVersion::new(version.parse().ok()?)?;
    let mut material = Zeroizing::new([0_u8; KEY_BYTES]);
    for (byte, pair) in material.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let digit = |index: usize| char::from(pair[index]).to_digit(16);
        *byte = u8::try_from(digit(0)? << 4 | digit(1)?).ok()?;
    }
    DigestKey::new(purpose, version, material.as_slice()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    type Vars = HashMap<&'static str, String>;

    fn dev_login() -> Vars {
        let mut vars = Vars::from([
            (APP_ENV_VAR, "dev".to_owned()),
            (LOGIN_ENABLED_VAR, "true".to_owned()),
        ]);
        for (index, purpose) in DigestPurpose::ALL.into_iter().enumerate() {
            vars.insert(
                key_var(purpose),
                format!("1:{}", format!("c{index}").repeat(32)),
            );
        }
        vars
    }

    fn load(vars: &Vars) -> Result<AppConfig, AppConfigError> {
        AppConfig::from_lookup(|name| vars.get(name).map(OsString::from))
    }

    #[test]
    fn app_env_is_mandatory_and_closed() {
        assert_eq!(
            load(&Vars::new()).unwrap_err(),
            AppConfigError::MissingAppEnv
        );
        for value in ["", "Dev", "dev ", "prod", "test", "development"] {
            let vars = Vars::from([(APP_ENV_VAR, value.to_owned())]);
            assert_eq!(
                load(&vars).unwrap_err(),
                AppConfigError::UnknownAppEnv,
                "{value:?}"
            );
        }
    }

    #[test]
    fn login_is_off_by_default_and_needs_no_keys() {
        for (value, env) in [
            ("dev", AppEnv::Dev),
            ("staging", AppEnv::Staging),
            ("production", AppEnv::Production),
        ] {
            let mut vars = Vars::from([(APP_ENV_VAR, value.to_owned())]);
            let config = load(&vars).unwrap();
            assert_eq!((config.env, config.login.is_some()), (env, false));
            vars.insert(LOGIN_ENABLED_VAR, "false".to_owned());
            assert!(load(&vars).unwrap().login.is_none());
        }
    }

    #[test]
    fn relay_is_off_by_default_and_refuses_nondevelopment() {
        for (value, env) in [
            ("dev", AppEnv::Dev),
            ("staging", AppEnv::Staging),
            ("production", AppEnv::Production),
        ] {
            let mut vars = Vars::from([(APP_ENV_VAR, value.to_owned())]);
            assert!(!load(&vars).unwrap().relay_enabled());
            vars.insert(RELAY_ENABLED_VAR, "true".to_owned());
            if env == AppEnv::Dev {
                assert!(load(&vars).unwrap().relay_enabled());
            } else {
                assert_eq!(
                    load(&vars).unwrap_err(),
                    AppConfigError::RelayNotAllowed(env)
                );
            }
            for invalid in ["1", "TRUE", "", "true "] {
                vars.insert(RELAY_ENABLED_VAR, invalid.to_owned());
                assert_eq!(load(&vars).unwrap_err(), AppConfigError::InvalidRelayFlag);
            }
        }
    }

    #[test]
    fn device_registry_is_off_by_default_and_refuses_nondevelopment() {
        for (value, env) in [
            ("dev", AppEnv::Dev),
            ("staging", AppEnv::Staging),
            ("production", AppEnv::Production),
        ] {
            let mut vars = Vars::from([(APP_ENV_VAR, value.to_owned())]);
            assert!(!load(&vars).unwrap().device_registry_enabled());
            vars.insert(DEVICE_REGISTRY_ENABLED_VAR, "true".to_owned());
            if env == AppEnv::Dev {
                assert!(load(&vars).unwrap().device_registry_enabled());
            } else {
                assert_eq!(
                    load(&vars).unwrap_err(),
                    AppConfigError::DeviceRegistryNotAllowed(env)
                );
            }
            for invalid in ["1", "TRUE", "", "true "] {
                vars.insert(DEVICE_REGISTRY_ENABLED_VAR, invalid.to_owned());
                assert_eq!(
                    load(&vars).unwrap_err(),
                    AppConfigError::InvalidDeviceRegistryFlag
                );
            }
        }
    }

    #[test]
    fn space_is_off_by_default_and_refuses_nondevelopment() {
        for (value, env) in [
            ("dev", AppEnv::Dev),
            ("staging", AppEnv::Staging),
            ("production", AppEnv::Production),
        ] {
            let mut vars = Vars::from([(APP_ENV_VAR, value.to_owned())]);
            assert!(!load(&vars).unwrap().space_enabled());
            vars.insert(SPACE_ENABLED_VAR, "true".to_owned());
            if env == AppEnv::Dev {
                assert!(load(&vars).unwrap().space_enabled());
            } else {
                assert_eq!(
                    load(&vars).unwrap_err(),
                    AppConfigError::SpaceNotAllowed(env)
                );
            }
            for invalid in ["1", "TRUE", "", "true "] {
                vars.insert(SPACE_ENABLED_VAR, invalid.to_owned());
                assert_eq!(load(&vars).unwrap_err(), AppConfigError::InvalidSpaceFlag);
            }
        }
    }

    #[test]
    fn login_flag_is_strict() {
        for value in ["", "1", "TRUE", "yes", "true "] {
            let mut vars = dev_login();
            vars.insert(LOGIN_ENABLED_VAR, value.to_owned());
            assert_eq!(
                load(&vars).unwrap_err(),
                AppConfigError::InvalidLoginFlag,
                "{value:?}"
            );
        }
    }

    #[test]
    fn login_is_refused_outside_dev_even_with_valid_keys() {
        for (value, env) in [
            ("staging", AppEnv::Staging),
            ("production", AppEnv::Production),
        ] {
            let mut vars = dev_login();
            vars.insert(APP_ENV_VAR, value.to_owned());
            assert_eq!(
                load(&vars).unwrap_err(),
                AppConfigError::LoginNotAllowed(env)
            );
        }
    }

    #[test]
    fn dev_login_rejects_non_mailpit_destination_without_echo() {
        for destination in ["", "smtp.example.test:25", "mailpit:25", "127.0.0.1:1025"] {
            let mut vars = dev_login();
            vars.insert("DEV_MAILPIT_ADDRESS", destination.to_owned());
            let result = load(&vars);
            assert!(result.is_err());
            let rendered = format!("{}", result.unwrap_err());
            assert!(rendered.contains("DEV_MAILPIT_ADDRESS"));
            if !destination.is_empty() {
                assert!(!rendered.contains(destination));
            }
        }
        let mut vars = dev_login();
        vars.insert("DEV_MAILPIT_ADDRESS", "mailpit:1025".to_owned());
        assert!(load(&vars).is_ok());
    }

    #[test]
    fn login_email_lookup_requires_database_pinned_version_one() {
        let var = key_var(DigestPurpose::EmailLookup);
        let mut rejected = Vec::new();
        for version in [2, 7, 2_147_483_647] {
            let mut vars = dev_login();
            let value = format!("{version}:{}", "ef".repeat(32));
            vars.insert(var, value.clone());
            let result = load(&vars);
            if let Err(error) = &result {
                assert_eq!(*error, AppConfigError::EmailLookupVersion(var));
                let shown = format!("{error} {error:?}");
                assert!(shown.contains(var));
                assert!(!shown.contains(&value));
                assert!(!shown.contains(&"ef".repeat(32)));
            }
            rejected.push(result.is_err());
        }
        assert_eq!(rejected, [true, true, true]);
    }

    #[test]
    fn dev_login_loads_each_key_for_its_own_purpose() {
        let mut vars = dev_login();
        vars.insert("DEV_DIGEST_KEY_OTP_CODE", format!("1:{}", "AB".repeat(32)));
        let keys = load(&vars).unwrap().login.unwrap();
        let loaded = [
            &keys.email_lookup,
            &keys.otp_code,
            &keys.session_token,
            &keys.login_request,
            &keys.rate_limit,
        ];
        assert_eq!(loaded.map(DigestKey::purpose), DigestPurpose::ALL);
        assert_eq!(loaded.map(|key| key.version().get()), [1, 1, 1, 1, 1]);
        let expected = DigestKey::new(
            DigestPurpose::OtpCode,
            KeyVersion::new(1).unwrap(),
            &[0xab; 32],
        );
        assert!(keys.otp_code.has_same_material(&expected.unwrap()));
    }

    #[test]
    fn email_pin_does_not_restrict_other_digest_purposes() {
        let mut vars = dev_login();
        // The singleton DB pin applies to identity lookup, not transient
        // OTP/token/request/rate-limit tags. No real key rotation enabled.
        for purpose in DigestPurpose::ALL
            .into_iter()
            .filter(|p| *p != DigestPurpose::EmailLookup)
        {
            let var = key_var(purpose);
            let (_, material) = vars.get(var).unwrap().split_once(':').unwrap();
            let updated = format!("2:{material}");
            vars.insert(var, updated);
        }
        let keys = load(&vars).unwrap().login.unwrap();
        assert_eq!(
            [
                &keys.email_lookup,
                &keys.otp_code,
                &keys.session_token,
                &keys.login_request,
                &keys.rate_limit
            ]
            .map(|key| key.version().get()),
            [1, 2, 2, 2, 2]
        );
    }

    #[test]
    fn disabled_login_ignores_email_key_version() {
        let mut vars = dev_login();
        vars.insert(LOGIN_ENABLED_VAR, "false".to_owned());
        vars.insert(
            key_var(DigestPurpose::EmailLookup),
            format!("7:{}", "fe".repeat(32)),
        );
        assert!(load(&vars).unwrap().login.is_none());
    }

    #[test]
    fn every_key_is_required_and_well_formed() {
        let hex = "c9".repeat(32);
        for purpose in DigestPurpose::ALL {
            let var = key_var(purpose);
            let mut vars = dev_login();
            vars.remove(var);
            assert_eq!(load(&vars).unwrap_err(), AppConfigError::MissingKey(var));
            for value in [
                String::new(),
                hex.clone(),
                format!(":{hex}"),
                format!("0:{hex}"),
                format!("-1:{hex}"),
                format!("+1:{hex}"),
                format!("2147483648:{hex}"),
                format!("1:{}", &hex[2..]),
                format!("1:{hex}c9"),
                format!("1:{hex} "),
                format!("1:{}zz", &hex[2..]),
                format!("1:+9{}", &hex[2..]),
                format!("1:{}é", &hex[2..]),
            ] {
                vars.insert(var, value.clone());
                assert_eq!(
                    load(&vars).unwrap_err(),
                    AppConfigError::InvalidKey(var),
                    "{value}"
                );
            }
        }
    }

    #[test]
    fn any_two_equal_keys_are_refused() {
        for (index, first) in DigestPurpose::ALL.into_iter().enumerate() {
            for second in DigestPurpose::ALL.into_iter().skip(index + 1) {
                let (first, second) = (key_var(first), key_var(second));
                let mut vars = dev_login();
                // Khác phiên bản và khác kiểu chữ hex vẫn là cùng một khóa.
                let copied = vars[first].replacen("1:", "2:", 1).to_uppercase();
                vars.insert(second, copied);
                assert_eq!(
                    load(&vars).unwrap_err(),
                    AppConfigError::DuplicateKey(first, second)
                );
            }
        }
    }
}
