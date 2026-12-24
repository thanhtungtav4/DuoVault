//! Ánh xạ transport thuần cho lỗi API công khai: mã lỗi → HTTP status,
//! `Retry-After` tùy chọn và quyết định trần độ dài body.
//!
//! Module này không phụ thuộc framework HTTP nào và không tự gửi phản hồi;
//! lớp transport của từng dịch vụ (wiring ở G1) đọc các giá trị ở đây rồi
//! tự dựng response. Ba bất biến khóa cứng tại đây:
//!
//! - **Status là hàm thuần của `code`.** Không có tham số lý do nội bộ,
//!   tồn tại/không tồn tại của tài nguyên, quyền của người gọi hay lỗi của
//!   provider: cùng một mã luôn cho cùng một status, nên status không rò
//!   thêm thông tin ngoài chính mã công khai. Mọi mã `*_not_available`,
//!   `invite.invalid` và `request.unsupported_version` đồng nhất `404`
//!   (cấm `410`: phân biệt "đã từng tồn tại" với "không tồn tại" là rò rỉ).
//! - **Mã lạ không có transport.** Mã ngoài registry đóng (kể cả mã parse
//!   từ dây của server mới hơn) trả `None`, không mặc định về bất kỳ
//!   status nào; server không phát hành được mã chưa đăng ký.
//! - **Wire JSON không đổi.** Thân lỗi vẫn đúng `{code, message,
//!   retryable}`; `http_status` và `Retry-After` chỉ nằm ở status line /
//!   header, không bao giờ vào thân lỗi.

use crate::{ApiError, PublicErrorSpec, REQUEST_TOO_LARGE, SERVICE_UNAVAILABLE, registry_spec};

/// Trần trên (giây) của `Retry-After` được phép phát hành: 1 giờ.
pub const MAX_RETRY_AFTER_SECONDS: u32 = 3600;

/// Giá trị `Retry-After` dạng delta-seconds, luôn trong `1..=3600`.
///
/// Trường private: chỉ dựng qua [`RetryAfterSeconds::new`], không tự dựng
/// hay sửa trực tiếp được, và không có giá trị mặc định:
///
/// ```compile_fail
/// use duovault_contracts::RetryAfterSeconds;
/// let _ = RetryAfterSeconds(30);
/// ```
///
/// ```compile_fail
/// use duovault_contracts::RetryAfterSeconds;
/// let mut retry_after = RetryAfterSeconds::new(30).unwrap();
/// retry_after.0 = 0;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryAfterSeconds(u32);

impl RetryAfterSeconds {
    /// Dựng từ số giây; chỉ nhận `1..=3600`.
    ///
    /// Ngoài khoảng trả `None`: **không clamp** (kẹp về biên sẽ âm thầm
    /// đổi chính sách thử lại), không nhận HTTP-date và không có mặc định
    /// khi caller không biết thời gian chờ — không biết thì không gửi
    /// header. Giá trị phải do chính sách của dịch vụ quyết định; **cấm
    /// sao chép nguyên header `Retry-After` của provider** ra ngoài, vì nó
    /// rò trạng thái/giới hạn nội bộ của provider và có thể vượt trần này.
    #[must_use]
    pub const fn new(seconds: u64) -> Option<Self> {
        if seconds >= 1 && seconds <= MAX_RETRY_AFTER_SECONDS as u64 {
            // seconds <= 3600 nên ép kiểu không mất dữ liệu.
            Some(Self(seconds as u32))
        } else {
            None
        }
    }

    /// Số giây chờ, luôn trong `1..=3600`.
    #[must_use]
    pub const fn seconds(self) -> u32 {
        self.0
    }
}

/// Quyết định transport cho một lỗi API công khai: HTTP status suy từ
/// registry và `Retry-After` tùy chọn.
///
/// Trường đều private và không có constructor tự do: chỉ dựng từ mã thuộc
/// registry đóng qua [`ErrorTransport::for_code`] /
/// [`ErrorTransport::for_error`], nên không tự chế status cho một mã và
/// không gắn `Retry-After` cho mã không được phép được:
///
/// ```compile_fail
/// use duovault_contracts::{ErrorTransport, PUBLIC_ERROR_REGISTRY};
/// let _ = ErrorTransport { spec: PUBLIC_ERROR_REGISTRY[0], retry_after: None };
/// ```
///
/// ```compile_fail
/// use duovault_contracts::{ErrorTransport, PUBLIC_ERROR_REGISTRY};
/// let mut transport = ErrorTransport::for_code("lease.not_available").unwrap();
/// transport.spec = PUBLIC_ERROR_REGISTRY[0];
/// ```
///
/// ```compile_fail
/// use duovault_contracts::{ErrorTransport, RetryAfterSeconds};
/// let mut transport = ErrorTransport::for_code("lease.not_available").unwrap();
/// transport.retry_after = Some(RetryAfterSeconds::new(30).unwrap());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorTransport {
    spec: PublicErrorSpec,
    retry_after: Option<RetryAfterSeconds>,
}

impl ErrorTransport {
    /// Transport cho một mã lỗi công khai thuộc registry đóng.
    ///
    /// Mã lạ (kể cả đúng định dạng, gần đúng hay rỗng) trả `None`: không
    /// có status mặc định cho mã chưa đăng ký. `Retry-After` mặc định là
    /// `None` với mọi mã, kể cả `service.unavailable`; muốn gửi header
    /// phải gắn tường minh qua [`ErrorTransport::with_retry_after`].
    #[must_use]
    pub fn for_code(code: &str) -> Option<Self> {
        registry_spec(code).map(|spec| Self {
            spec,
            retry_after: None,
        })
    }

    /// Transport cho một [`ApiError`] đã dựng/parse.
    ///
    /// Mã lạ nhận từ dây (server mới hơn) trả `None` — client không suy
    /// status từ thân lỗi. Mã đã biết luôn lấy status/`retryable` chuẩn
    /// của registry, bất kể giá trị `retryable` giả trên dây.
    #[must_use]
    pub fn for_error(error: &ApiError) -> Option<Self> {
        Self::for_code(error.code())
    }

    /// Gắn `Retry-After`; chỉ `service.unavailable` (`503`) được phép.
    ///
    /// Mọi mã khác trả `None` (kể cả `404`/`409`/`413`): `Retry-After`
    /// trên lỗi không thử lại được sẽ dạy client thử lại vô ích và rò
    /// nhịp nội bộ. Gắn lại trên transport đã có `Retry-After` thay thế
    /// giá trị cũ.
    #[must_use]
    pub fn with_retry_after(mut self, retry_after: RetryAfterSeconds) -> Option<Self> {
        if self.spec.code() != SERVICE_UNAVAILABLE {
            return None;
        }
        self.retry_after = Some(retry_after);
        Some(self)
    }

    /// Mã lỗi công khai của transport này.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.spec.code()
    }

    /// HTTP status của mã, hàm thuần của `code` theo registry đóng
    /// (chỉ một trong `400, 404, 409, 413, 503`).
    #[must_use]
    pub const fn http_status(self) -> u16 {
        self.spec.http_status()
    }

    /// `retryable` chuẩn của registry: đúng khi và chỉ khi status `503`.
    #[must_use]
    pub const fn retryable(self) -> bool {
        self.spec.retryable()
    }

    /// `Retry-After` đã gắn, nếu có; chỉ khác `None` ở
    /// `service.unavailable` sau [`ErrorTransport::with_retry_after`].
    #[must_use]
    pub const fn retry_after(self) -> Option<RetryAfterSeconds> {
        self.retry_after
    }
}

/// Quyết định trần độ dài body: thuần, không cắt ngắn dữ liệu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyCapDecision {
    /// `len <= cap`: body được đi tiếp (bằng trần vẫn qua).
    WithinCap,
    /// `len > cap`: từ chối toàn bộ, ánh xạ [`REQUEST_TOO_LARGE`] (`413`).
    TooLarge,
}

impl BodyCapDecision {
    /// Transport của lỗi tương ứng: `TooLarge` → `request.too_large` /
    /// `413` (không `retryable`, không `Retry-After`); `WithinCap` →
    /// `None` vì không có lỗi.
    #[must_use]
    pub fn error_transport(self) -> Option<ErrorTransport> {
        match self {
            Self::WithinCap => None,
            // REQUEST_TOO_LARGE thuộc registry đóng nên luôn có transport;
            // vẫn không unwrap để giữ đường lỗi không panic.
            Self::TooLarge => ErrorTransport::for_code(REQUEST_TOO_LARGE),
        }
    }
}

/// Kiểm trần độ dài body: `len == cap` qua, `len > cap` là
/// [`BodyCapDecision::TooLarge`]. Không cắt ngắn, không phép cộng nên
/// không overflow kể cả ở `u64::MAX`. Module này không chốt trần dùng
/// chung: trần từng endpoint do lớp transport của dịch vụ quyết định.
///
/// Caller (wiring transport ở G1) phải tuân thủ:
///
/// - Kiểm cap **trước khi parse và trước khi cấp phát** theo độ dài khai
///   báo; body vượt trần bị từ chối toàn bộ, không parse một phần.
/// - `len` là số byte **thật đã đọc** (sau giải nén nếu có giải nén),
///   đếm trong lúc đọc stream và dừng ngay khi vượt trần, không đọc hết
///   rồi mới kiểm.
/// - `Content-Length` chỉ là gợi ý để reject sớm khi nó đã vượt trần;
///   không tin nó để kết luận body trong trần (client có thể khai thiếu,
///   dùng chunked, hoặc nén), và không cấp phát buffer theo nó.
#[must_use]
pub const fn check_body_cap(len: u64, cap: u64) -> BodyCapDecision {
    if len > cap {
        BodyCapDecision::TooLarge
    } else {
        BodyCapDecision::WithinCap
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApiErrorBody, PUBLIC_ERROR_REGISTRY};
    use std::collections::BTreeSet;

    /// Bảng vàng viết cứng: mọi mã registry kèm status kỳ vọng, không suy
    /// từ registry. Đổi mapping một mã là test này đỏ.
    const GOLDEN_STATUS: [(&str, u16); 37] = [
        ("auth.not_available", 404),
        ("access_ticket.not_available", 404),
        ("account.audit_log_not_available", 404),
        ("account.closure_not_available", 404),
        ("account.creation_not_available", 404),
        ("account_lock.not_available", 404),
        ("cloud.connection_not_available", 404),
        ("device.directive_not_available", 404),
        ("device_registry.not_available", 404),
        ("email_change.not_available", 404),
        ("invite.invalid", 404),
        ("invite.join_limit_reached", 409),
        ("lease.not_available", 404),
        ("notification.delivery_not_available", 404),
        ("operation.ledger_not_available", 404),
        ("otp.not_available", 404),
        ("quota.app_quota_exceeded", 409),
        ("quota.ledger_not_available", 404),
        ("quota.provider_capacity_exceeded", 409),
        ("recovery_key.not_available", 404),
        ("sensitive_action.not_available", 404),
        ("space.audit_log_not_available", 404),
        ("space.cloud_migration_not_available", 404),
        ("space.configuration_not_available", 404),
        ("space.creation_not_available", 404),
        ("space.item_not_available", 404),
        ("space.lifecycle_not_available", 404),
        ("space.membership_not_available", 404),
        ("space.operation_ledger_not_available", 404),
        ("space.owned_limit_reached", 409),
        ("space.upload_not_available", 404),
        ("vault.backup_not_available", 404),
        ("vault.transfer_not_available", 404),
        ("request.invalid", 400),
        ("request.too_large", 413),
        ("request.unsupported_version", 404),
        ("service.unavailable", 503),
    ];

    #[test]
    fn golden_status_table_is_exhaustive_over_registry() {
        // Bảng vàng phủ đúng registry: không thiếu, không thừa, không trùng.
        let golden_codes: BTreeSet<&str> = GOLDEN_STATUS.iter().map(|(code, _)| *code).collect();
        let registry_codes: BTreeSet<&str> = PUBLIC_ERROR_REGISTRY
            .iter()
            .map(|spec| spec.code())
            .collect();
        assert_eq!(GOLDEN_STATUS.len(), 37);
        assert_eq!(golden_codes.len(), 37);
        assert_eq!(golden_codes, registry_codes);

        // Phân bố status chốt cứng: 400:1, 404:30, 409:4, 413:1, 503:1.
        for (status, expected) in [(400, 1), (404, 30), (409, 4), (413, 1), (503, 1)] {
            assert_eq!(
                GOLDEN_STATUS.iter().filter(|(_, s)| *s == status).count(),
                expected,
                "status {status}"
            );
        }

        for (code, status) in GOLDEN_STATUS {
            let spec = PUBLIC_ERROR_REGISTRY
                .iter()
                .find(|spec| spec.code() == code)
                .unwrap();
            assert_eq!(spec.http_status(), status, "{code}");
            // retryable ⇔ 503 ⇔ service.unavailable, trên từng mã.
            assert_eq!(spec.retryable(), status == 503, "{code}");
            assert_eq!(status == 503, code == SERVICE_UNAVAILABLE, "{code}");

            let transport = ErrorTransport::for_code(code).unwrap();
            assert_eq!(transport.code(), code);
            assert_eq!(transport.http_status(), status, "{code}");
            assert_eq!(transport.retryable(), spec.retryable(), "{code}");
            // Không Retry-After mặc định, kể cả 503.
            assert_eq!(transport.retry_after(), None, "{code}");

            let error = ApiError::from_public_code(code).unwrap();
            assert_eq!(ErrorTransport::for_error(&error), Some(transport));
        }
    }

    #[test]
    fn not_available_and_friends_are_uniformly_404_never_410() {
        // 28 mã *_not_available + invite.invalid + request.unsupported_version
        // đồng nhất 404: status không phân biệt tồn tại/quyền/lý do nội bộ.
        let uniform_404: Vec<&str> = GOLDEN_STATUS
            .iter()
            .filter(|(code, _)| {
                code.ends_with("not_available")
                    || *code == "invite.invalid"
                    || *code == "request.unsupported_version"
            })
            .map(|(code, _)| *code)
            .collect();
        assert_eq!(uniform_404.len(), 30);
        assert_eq!(
            uniform_404
                .iter()
                .filter(|code| code.ends_with("not_available"))
                .count(),
            28
        );
        for code in uniform_404 {
            assert_eq!(
                ErrorTransport::for_code(code).unwrap().http_status(),
                404,
                "{code}"
            );
        }
        // Cấm 410 trên toàn registry.
        assert!(PUBLIC_ERROR_REGISTRY.iter().all(|s| s.http_status() != 410));
        assert!(
            PUBLIC_ERROR_REGISTRY
                .iter()
                .all(|s| matches!(s.http_status(), 400 | 404 | 409 | 413 | 503))
        );
    }

    #[test]
    fn unknown_and_near_miss_codes_have_no_transport() {
        for code in [
            "",
            "future.unknown_code",
            "request.rate_limited",
            "service.unavailable ",
            " service.unavailable",
            "SERVICE.UNAVAILABLE",
            "service.unavailable2",
            "lease.not_available\n",
            "invite.invalid2",
            "account_lock.not_available2",
            "account-lock.not_available",
            "account.lock_not_available",
            "otp.not_available2",
            "otp.invalid",
            "one_time_code.not_available",
            "nodot",
        ] {
            assert_eq!(ErrorTransport::for_code(code), None, "{code:?}");
        }
    }

    #[test]
    fn wire_unknown_code_has_no_transport_and_known_code_uses_registry() {
        // Mã lạ từ dây, retryable giả true: parse opaque, không transport.
        let parsed = ApiErrorBody::from_json_bytes(
            br#"{"error":{"code":"future.unknown_code","message":"newer","retryable":true}}"#,
        )
        .unwrap();
        assert!(!parsed.error().retryable());
        assert_eq!(ErrorTransport::for_error(parsed.error()), None);

        // Mã đã biết, retryable giả trên dây: transport vẫn chuẩn registry.
        let parsed = ApiErrorBody::from_json_bytes(
            br#"{"error":{"code":"lease.not_available","message":"spoofed","retryable":true}}"#,
        )
        .unwrap();
        let transport = ErrorTransport::for_error(parsed.error()).unwrap();
        assert_eq!(transport.http_status(), 404);
        assert!(!transport.retryable());
        assert_eq!(transport.retry_after(), None);

        let parsed = ApiErrorBody::from_json_bytes(
            br#"{"error":{"code":"service.unavailable","message":"spoofed","retryable":false}}"#,
        )
        .unwrap();
        let transport = ErrorTransport::for_error(parsed.error()).unwrap();
        assert_eq!(transport.http_status(), 503);
        assert!(transport.retryable());
        assert_eq!(transport.retry_after(), None);
    }

    #[test]
    fn retry_after_bounds_are_strict_without_clamping() {
        assert_eq!(RetryAfterSeconds::new(0), None);
        assert_eq!(RetryAfterSeconds::new(1).unwrap().seconds(), 1);
        assert_eq!(RetryAfterSeconds::new(3600).unwrap().seconds(), 3600);
        assert_eq!(RetryAfterSeconds::new(3601), None);
        assert_eq!(RetryAfterSeconds::new(u64::MAX), None);
    }

    #[test]
    fn retry_after_attaches_only_to_service_unavailable() {
        let retry_after = RetryAfterSeconds::new(30).unwrap();
        let transport = ErrorTransport::for_code(SERVICE_UNAVAILABLE)
            .unwrap()
            .with_retry_after(retry_after)
            .unwrap();
        assert_eq!(transport.http_status(), 503);
        assert_eq!(transport.retry_after(), Some(retry_after));

        // 400/404/409/413 đều reject, không gắn được Retry-After.
        for code in [
            "request.invalid",
            "lease.not_available",
            "account_lock.not_available",
            "otp.not_available",
            "invite.invalid",
            "quota.app_quota_exceeded",
            "invite.join_limit_reached",
            "request.too_large",
        ] {
            assert_eq!(
                ErrorTransport::for_code(code)
                    .unwrap()
                    .with_retry_after(retry_after),
                None,
                "{code}"
            );
        }
    }

    #[test]
    fn body_cap_boundary_and_extremes() {
        assert_eq!(check_body_cap(0, 0), BodyCapDecision::WithinCap);
        assert_eq!(check_body_cap(1, 0), BodyCapDecision::TooLarge);
        assert_eq!(check_body_cap(99, 100), BodyCapDecision::WithinCap);
        assert_eq!(check_body_cap(100, 100), BodyCapDecision::WithinCap);
        assert_eq!(check_body_cap(101, 100), BodyCapDecision::TooLarge);
        assert_eq!(
            check_body_cap(u64::MAX, u64::MAX),
            BodyCapDecision::WithinCap
        );
        assert_eq!(
            check_body_cap(u64::MAX, u64::MAX - 1),
            BodyCapDecision::TooLarge
        );
        assert_eq!(check_body_cap(0, u64::MAX), BodyCapDecision::WithinCap);
    }

    #[test]
    fn body_cap_too_large_maps_to_request_too_large_413() {
        assert_eq!(BodyCapDecision::WithinCap.error_transport(), None);
        let transport = check_body_cap(101, 100).error_transport().unwrap();
        assert_eq!(transport.code(), REQUEST_TOO_LARGE);
        assert_eq!(transport.http_status(), 413);
        assert!(!transport.retryable());
        assert_eq!(transport.retry_after(), None);
    }

    #[test]
    fn wire_json_has_no_http_status_or_retry_after() {
        // Thân lỗi giữ nguyên đúng ba trường, kể cả mã 503.
        let body = ApiError::from_public_code(SERVICE_UNAVAILABLE)
            .unwrap()
            .into_body();
        let json = serde_json::to_string(&body).unwrap();
        assert_eq!(
            json,
            r#"{"error":{"code":"service.unavailable","message":"The service is temporarily unavailable.","retryable":true}}"#
        );
        assert!(!json.contains("http_status"));
        assert!(!json.contains("retry_after"));

        // Trường transport giả trên dây bị bỏ qua như trường lạ; transport
        // vẫn suy từ registry, không tin thân lỗi.
        let parsed = ApiErrorBody::from_json_bytes(
            br#"{"error":{"code":"service.unavailable","message":"x","retryable":true,"http_status":200,"retry_after":5}}"#,
        )
        .unwrap();
        let transport = ErrorTransport::for_error(parsed.error()).unwrap();
        assert_eq!(transport.http_status(), 503);
        assert_eq!(transport.retry_after(), None);
    }

    // --- QA độc lập: biên còn thiếu so với test của Dev ---

    #[test]
    fn qa_retry_after_rejected_for_every_non_503_code_and_boundaries_attach() {
        assert_eq!(MAX_RETRY_AFTER_SECONDS, 3600);
        assert_eq!(RetryAfterSeconds::new(2).unwrap().seconds(), 2);
        assert_eq!(RetryAfterSeconds::new(3599).unwrap().seconds(), 3599);

        // Gắn sai mã: quét đủ 36 mã không phải service.unavailable, ở cả
        // hai biên giá trị, không chỉ mẫu đại diện từng status.
        let non_503: Vec<_> = PUBLIC_ERROR_REGISTRY
            .iter()
            .filter(|spec| spec.code() != SERVICE_UNAVAILABLE)
            .collect();
        assert_eq!(non_503.len(), 36);
        for spec in non_503 {
            for seconds in [1, 3600] {
                assert_eq!(
                    ErrorTransport::for_code(spec.code())
                        .unwrap()
                        .with_retry_after(RetryAfterSeconds::new(seconds).unwrap()),
                    None,
                    "{} with {seconds}s",
                    spec.code()
                );
            }
        }

        // Gắn đúng mã ở hai biên; gắn lại thay thế giá trị cũ và không đổi
        // code/status/retryable; bản gốc (Copy) vẫn không có header.
        let base = ErrorTransport::for_code(SERVICE_UNAVAILABLE).unwrap();
        for seconds in [1_u32, 3600] {
            let attached = base
                .with_retry_after(RetryAfterSeconds::new(u64::from(seconds)).unwrap())
                .unwrap();
            assert_eq!(attached.code(), SERVICE_UNAVAILABLE);
            assert_eq!(attached.http_status(), 503);
            assert!(attached.retryable());
            assert_eq!(attached.retry_after().unwrap().seconds(), seconds);
        }
        let replaced = base
            .with_retry_after(RetryAfterSeconds::new(30).unwrap())
            .unwrap()
            .with_retry_after(RetryAfterSeconds::new(45).unwrap())
            .unwrap();
        assert_eq!(replaced.retry_after().unwrap().seconds(), 45);
        assert_eq!(base.retry_after(), None);
    }

    #[test]
    fn qa_body_cap_unit_cap_and_extreme_pairs() {
        // Trần đơn vị: dưới/bằng/vượt.
        assert_eq!(check_body_cap(0, 1), BodyCapDecision::WithinCap);
        assert_eq!(check_body_cap(1, 1), BodyCapDecision::WithinCap);
        assert_eq!(check_body_cap(2, 1), BodyCapDecision::TooLarge);
        // Cặp cực trị còn thiếu: trần 0 với len tối đa, len nhỏ với trần
        // tối đa, len sát trần tối đa.
        assert_eq!(check_body_cap(u64::MAX, 0), BodyCapDecision::TooLarge);
        assert_eq!(check_body_cap(1, u64::MAX), BodyCapDecision::WithinCap);
        assert_eq!(
            check_body_cap(u64::MAX - 1, u64::MAX),
            BodyCapDecision::WithinCap
        );
        // Quyết định dùng được trong const context (không cấp phát/cộng).
        const AT_CAP: BodyCapDecision = check_body_cap(4096, 4096);
        const OVER_CAP: BodyCapDecision = check_body_cap(4097, 4096);
        assert_eq!(AT_CAP, BodyCapDecision::WithinCap);
        assert_eq!(OVER_CAP, BodyCapDecision::TooLarge);
        // Lỗi 413 từ body cap cũng không gắn được Retry-After.
        let transport = check_body_cap(u64::MAX, 0).error_transport().unwrap();
        assert_eq!(
            transport.with_retry_after(RetryAfterSeconds::new(1).unwrap()),
            None
        );
    }

    #[test]
    fn qa_unknown_spoof_near_miss_matrix_has_no_transport() {
        for code in [
            "service.unavailable\0",
            "service..unavailable",
            ".service.unavailable",
            "service.unavailable.",
            "service_unavailable",
            "service.unavailabl\u{0435}", // Cyrillic e, homoglyph
            "request.too_large2",
            "request.invalid ",
            "quota.app_quota_exceeded ",
            "invite.join_limit_reached2",
            "space.owned_limit_reached\n",
            "account_lock.not_available ",
            " account_lock.not_available",
            "ACCOUNT_LOCK.NOT_AVAILABLE",
            "otp.not_available\n",
            "otp.not_available\0",
            "OTP.NOT_AVAILABLE",
        ] {
            assert_eq!(ErrorTransport::for_code(code), None, "{code:?}");
        }

        // Spoof cả tầng ngoài lẫn trong error: mã 404 tự nhận 503 +
        // retry_after + retryable vẫn ra transport chuẩn registry.
        let parsed = ApiErrorBody::from_json_bytes(
            br#"{"http_status":503,"retry_after":30,"error":{"code":"lease.not_available","message":"x","retryable":true,"http_status":503,"retry_after":30}}"#,
        )
        .unwrap();
        let transport = ErrorTransport::for_error(parsed.error()).unwrap();
        assert_eq!(transport.http_status(), 404);
        assert!(!transport.retryable());
        assert_eq!(transport.retry_after(), None);

        // Mã lạ tự nhận 503/retryable trên dây: vẫn không có transport.
        let parsed = ApiErrorBody::from_json_bytes(
            br#"{"error":{"code":"future.unavailable","message":"x","retryable":true,"http_status":503,"retry_after":30}}"#,
        )
        .unwrap();
        assert_eq!(ErrorTransport::for_error(parsed.error()), None);
    }

    #[test]
    fn qa_wire_json_all_37_codes_exact_keys_no_transport_fields() {
        for spec in PUBLIC_ERROR_REGISTRY {
            let body = ApiError::from_public_code(spec.code()).unwrap().into_body();
            let json = serde_json::to_string(&body).unwrap();
            assert!(!json.contains("http_status"), "{}", spec.code());
            assert!(!json.contains("retry_after"), "{}", spec.code());
            assert!(!json.contains("Retry-After"), "{}", spec.code());

            let value: serde_json::Value = serde_json::from_str(&json).unwrap();
            let top_keys: BTreeSet<&str> = value
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(top_keys, BTreeSet::from(["error"]), "{}", spec.code());
            let error = value["error"].as_object().unwrap();
            let error_keys: BTreeSet<&str> = error.keys().map(String::as_str).collect();
            assert_eq!(
                error_keys,
                BTreeSet::from(["code", "message", "retryable"]),
                "{}",
                spec.code()
            );
            assert_eq!(error["code"], spec.code());
            assert_eq!(error["message"], spec.message());
            assert_eq!(error["retryable"], spec.retryable());

            // Đọc ngược: transport suy từ registry, không Retry-After mặc định.
            let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
            let transport = ErrorTransport::for_error(parsed.error()).unwrap();
            assert_eq!(
                transport.http_status(),
                spec.http_status(),
                "{}",
                spec.code()
            );
            assert_eq!(transport.retry_after(), None, "{}", spec.code());
        }
    }
}
