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
    /// User, host và database phải có mặt trong chính chuỗi: nếu thiếu, driver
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
        if url.query_pairs().any(|(key, _)| key != "sslmode") {
            return Err(ConfigError::UnsupportedParameter);
        }
        let options = PgConnectOptions::from_url(&url).map_err(|_| ConfigError::Invalid)?;
        // Driver build không có TLS: `require`/`verify-*` không thể thỏa, còn
        // `prefer` (mặc định) nghĩa là kết nối không mã hóa.
        if !matches!(
            options.get_ssl_mode(),
            PgSslMode::Disable | PgSslMode::Allow | PgSslMode::Prefer
        ) {
            return Err(ConfigError::TlsUnsupported);
        }
        Ok(Self {
            options: options
                .application_name(APPLICATION_NAME)
                .options(SESSION_LIMITS)
                .disable_statement_logging(),
        })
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
        let config =
            DatabaseConfig::from_url("postgres://duetvault_app:pw@db.internal:6432/duetvault")
                .unwrap();
        let options = config.connect_options();
        assert_eq!(options.get_username(), "duetvault_app");
        assert_eq!(options.get_host(), "db.internal");
        assert_eq!(options.get_port(), 6432);
        assert_eq!(options.get_database(), Some("duetvault"));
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
        let config =
            DatabaseConfig::from_url(&format!("postgres://some_user:{SECRET}@some-host/some_db"))
                .unwrap();
        assert_eq!(format!("{config:?}"), "DatabaseConfig(<redacted>)");
    }
}
