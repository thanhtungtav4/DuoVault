//! Cấu hình kết nối từ biến môi trường.

use std::fmt;

use sqlx::ConnectOptions;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use thiserror::Error;
use url::Url;

/// Biến môi trường chứa chuỗi kết nối của role ứng dụng.
pub const DATABASE_URL_VAR: &str = "DATABASE_URL";

/// Tên hiện trong `pg_stat_activity`.
const APPLICATION_NAME: &str = "duetvault-app";

/// Giới hạn phía server cho mọi phiên của app. Là trần vận hành của lớp truy
/// cập (không phải số chính sách spec §14.2), đo lại ở G3.
const SESSION_LIMITS: [(&str, &str); 3] = [
    ("statement_timeout", "5s"),
    ("lock_timeout", "3s"),
    ("idle_in_transaction_session_timeout", "10s"),
];

/// Chuỗi kết nối sai. Không biến thể nào mang giá trị đã đọc: chuỗi kết nối
/// chứa mật khẩu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("DATABASE_URL is not set")]
    Missing,
    #[error("DATABASE_URL is not a valid PostgreSQL URL")]
    Invalid,
    #[error("DATABASE_URL must name a user, a host and a database")]
    Incomplete,
    #[error("DATABASE_URL has a query parameter other than sslmode")]
    UnsupportedParameter,
    #[error("DATABASE_URL asks for TLS, which this build does not support yet")]
    TlsUnsupported,
    #[error("DATABASE_URL must explicitly specify sslmode=disable for this TLS-disabled build")]
    ExplicitPlaintextRequired,
}

/// Cấu hình kết nối đã kiểm. `Debug` che toàn bộ vì kiểu bên trong của sqlx
/// in cả mật khẩu.
#[derive(Clone)]
pub struct DatabaseConfig {
    options: PgConnectOptions,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DatabaseConfig(<redacted>)")
    }
}

impl DatabaseConfig {
    /// Đọc [`DATABASE_URL_VAR`].
    ///
    /// # Errors
    ///
    /// [`ConfigError`] khi biến vắng mặt hoặc chuỗi kết nối không hợp lệ.
    pub fn from_env() -> Result<Self, ConfigError> {
        match std::env::var(DATABASE_URL_VAR) {
            Ok(value) => Self::from_url(&value),
            Err(std::env::VarError::NotPresent) => Err(ConfigError::Missing),
            Err(std::env::VarError::NotUnicode(_)) => Err(ConfigError::Invalid),
        }
    }

    /// Kiểm và dựng cấu hình từ một chuỗi kết nối.
    ///
    /// User, host, database và `sslmode=disable` phải có mặt trong chính chuỗi: nếu thiếu, driver
    /// sẽ âm thầm lấy từ `PG*` hoặc tên user hệ điều hành. Tham số query ngoài
    /// `sslmode` bị từ chối, vì driver ghi cả giá trị của tham số lạ ra log.
    ///
    /// # Errors
    ///
    /// [`ConfigError`], không biến thể nào lặp lại đầu vào.
    pub fn from_url(value: &str) -> Result<Self, ConfigError> {
        let url = Url::parse(value).map_err(|_| ConfigError::Invalid)?;
        if !matches!(url.scheme(), "postgres" | "postgresql") {
            return Err(ConfigError::Invalid);
        }
        if url.username().is_empty()
            || url.host_str().is_none_or(str::is_empty)
            || url.path().trim_start_matches('/').is_empty()
        {
            return Err(ConfigError::Incomplete);
        }
        let mut mode = None;
        for (key, value) in url.query_pairs() {
            if key != "sslmode" {
                return Err(ConfigError::UnsupportedParameter);
            }
            if mode.replace(value).is_some() {
                return Err(ConfigError::Invalid);
            }
        }
        // This build has no TLS transport. Never silently accept a mode
        // whose semantics permit fallback, nor inherit implicit PGSSLMODE.
        match mode.as_deref() {
            Some("disable") => {}
            None | Some("allow" | "prefer") => return Err(ConfigError::ExplicitPlaintextRequired),
            Some("require" | "verify-ca" | "verify-full") => {
                return Err(ConfigError::TlsUnsupported);
            }
            Some(_) => return Err(ConfigError::Invalid),
        }
        let options = PgConnectOptions::from_url(&url).map_err(|_| ConfigError::Invalid)?;
        if !matches!(options.get_ssl_mode(), PgSslMode::Disable) {
            return Err(ConfigError::Invalid);
        }
        Ok(Self {
            options: options
                .application_name(APPLICATION_NAME)
                .options(SESSION_LIMITS)
                .disable_statement_logging(),
        })
    }

    /// Fixed disposable Compose host; no arbitrary remote database for seed.
    #[cfg(feature = "dev-seed")]
    #[must_use]
    pub fn is_dev_seed_target(&self) -> bool {
        self.options.get_host() == "postgres"
            && self.options.get_port() == 5432
            && self.options.get_username() == "duetvault_app"
            && self.options.get_database() == Some("duovault")
    }

    pub(crate) fn connect_options(&self) -> &PgConnectOptions {
        &self.options
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "s3cr3t-value";

    #[test]
    fn accepts_a_complete_url_and_sets_server_side_limits() {
        let config = DatabaseConfig::from_url(
            "postgres://duetvault_app:pw@db.internal:6432/duetvault?sslmode=disable",
        )
        .unwrap();
        let options = config.connect_options();
        assert_eq!(options.get_username(), "duetvault_app");
        assert_eq!(options.get_host(), "db.internal");
        assert_eq!(options.get_port(), 6432);
        assert_eq!(options.get_database(), Some("duetvault"));
        assert!(matches!(options.get_ssl_mode(), PgSslMode::Disable));
        assert_eq!(options.get_application_name(), Some("duetvault-app"));
        let session = options.get_options().unwrap();
        for (name, value) in SESSION_LIMITS {
            assert!(session.contains(&format!("{name}={value}")), "{name}");
        }
    }

    #[test]
    fn rejects_bad_urls_without_echoing_them() {
        let cases = [
            (format!("{SECRET} not a url"), ConfigError::Invalid),
            (format!("mysql://u:{SECRET}@h/db"), ConfigError::Invalid),
            (
                format!("postgres://u:{SECRET}@h:notaport/db"),
                ConfigError::Invalid,
            ),
            (
                format!("postgres://:{SECRET}@h/db"),
                ConfigError::Incomplete,
            ),
            (format!("postgres://u:{SECRET}@h"), ConfigError::Incomplete),
            (format!("postgres://u:{SECRET}@h/"), ConfigError::Incomplete),
            (
                format!("postgres://u@h/db?password={SECRET}"),
                ConfigError::UnsupportedParameter,
            ),
            (
                format!("postgres://u@h/db?sslmode=disable&x={SECRET}"),
                ConfigError::UnsupportedParameter,
            ),
            (
                format!("postgres://u:{SECRET}@h/db?sslmode={SECRET}"),
                ConfigError::Invalid,
            ),
        ];
        for (url, expected) in cases {
            let error = DatabaseConfig::from_url(&url).unwrap_err();
            assert_eq!(error, expected);
            assert!(!format!("{error} {error:?}").contains(SECRET));
        }
    }

    #[test]
    fn no_tls_build_rejects_implicit_or_fallback_plaintext_and_duplicate_modes() {
        for suffix in [
            "",
            "?sslmode=allow",
            "?sslmode=prefer",
            "?sslmode=disable&sslmode=prefer",
            "?sslmode=disable&sslmode=disable",
        ] {
            assert!(
                DatabaseConfig::from_url(&format!("postgres://u:p@h/db{suffix}")).is_err(),
                "{suffix}"
            );
        }
    }

    #[test]
    fn tls_modes_fail_closed_until_tls_is_supported() {
        for mode in ["require", "verify-ca", "verify-full"] {
            assert_eq!(
                DatabaseConfig::from_url(&format!("postgres://u:p@h/db?sslmode={mode}"))
                    .unwrap_err(),
                ConfigError::TlsUnsupported
            );
        }
        assert!(DatabaseConfig::from_url("postgres://u:p@h/db?sslmode=disable").is_ok());
    }

    #[test]
    fn debug_never_prints_the_connection_details() {
        let config = DatabaseConfig::from_url(&format!(
            "postgres://some_user:{SECRET}@some-host/some_db?sslmode=disable"
        ))
        .unwrap();
        assert_eq!(format!("{config:?}"), "DatabaseConfig(<redacted>)");
    }
}
