//! Endpoint phát hành challenge OTP fake: nối
//! [`OtpChallengeRateLimiter`] vào issuance của
//! [`AccountOtpDefence`] ở domain, generic hóa mọi từ chối
//! tại biên. Vẫn **chưa** router/`main`/HTTP/DTO/facade,
//! không store/lookup/genesis/mail/mã OTP/HMAC/suy digest ở
//! đây, không sửa API domain/limiter, fake data only —
//! không phải bằng chứng G1/production/AC nào, không tick
//! gate/nâng AC/khóa crypto.
//!
//! # Hợp đồng
//!
//! - [`OtpChallengeIssueEndpoint`] mượn limiter; một thao tác
//!   [`OtpChallengeIssueEndpoint::issue_challenge`] nhận
//!   `account: Option<OtpIssueAccount>`, `challenge_id`,
//!   `purpose`, ba khóa digest email/thiết bị/IP và
//!   `server_now`, trả [`OtpChallengeIssueOutcome`] (không
//!   `Result`: `Rejected` là một nhánh kết cục mang hiệu ứng,
//!   không phải lỗi tách khỏi hiệu ứng).
//!   [`OtpIssueAccount`] là bundle server-resolved trường
//!   private, `Debug` che, constructor server-named
//!   `pub(crate)` sealed ngoài crate: tài
//!   khoản kỳ vọng, aggregate `&mut` caller đã
//!   genesis/rehydrate, danh tính email đích đã ủy quyền cho
//!   `purpose`. `None` là email không thuộc tài khoản nào
//!   (unknown): **không dummy aggregate** cho unknown —
//!   dummy là trạng thái/oracle thừa; unknown chỉ qua
//!   limiter rồi nhận cùng `Rejected` generic rỗng hiệu ứng
//!   như mọi từ chối khác.
//! - Thứ tự đóng, không mở rộng:
//!   1. `Some` nhưng `defence.account_id()` lệch tài khoản
//!      kỳ vọng của bundle: `Rejected` generic hiệu ứng
//!      rỗng, **không chạm limiter, không gọi domain** (lệch
//!      bundle là lỗi wiring phía server, không đốt quota
//!      nạn nhân, không quan sát trạng thái aggregate lạ).
//!   2. **Exact-retry bypass:** aggregate còn challenge đang
//!      hoạt động trùng exact `challenge_id` + `purpose` +
//!      `email_identity` và `expires_at > server_now` (đọc
//!      `to_record()`): **không gọi limiter**, gọi domain
//!      đúng một lần rồi map kết cục. Đây là đường retry
//!      mạng duy nhất không đốt quota/gia hạn/gửi lại mã,
//!      nhưng lần gọi domain vẫn quan sát thời gian: admission
//!      stale của chính challenge đó (hay challenge khác)
//!      có thể bị đốt ngay trong exact-retry, kèm hiệu ứng
//!      đúng một lần. Tần suất exact-retry **không qua
//!      limiter** này nên call-site/HTTP tương lai phải tự
//!      chống lạm dụng tần suất retry, không dựa vào limiter
//!      phát hành. Khác `purpose`/danh tính, hoặc challenge đã
//!      hết hạn (`expires_at <= server_now`), **không
//!      bypass** — đi
//!      đường thường ở mục 3 và domain tự quyết xung đột/
//!      quan sát hết hạn.
//!   3. Còn lại (gồm unknown `None`): limiter admit đúng
//!      một lần **trước** domain. Limiter `Err`:
//!      `Rejected` generic hiệu ứng rỗng, **không gọi
//!      domain** — quan sát thời gian của domain (admission
//!      stale tính sai/đốt challenge, challenge hết hạn) bị
//!      **hoãn** tới lần gọi domain kế tiếp, nhân chứng đốt
//!      cũng hoãn theo; caller không được coi trạng thái
//!      aggregate đã được quan sát ở nhánh này. Limiter
//!      `Ok`: admission **tiêu hao kể cả domain `Rejected`
//!      hay unknown**, không hoàn/reset (hoàn là mở đường
//!      dò quota/cooldown không tốn trục). Unknown qua
//!      limiter rồi `Rejected` generic hiệu ứng rỗng, tiêu
//!      quota như known.
//! - Map kết cục domain giữ nguyên trường/hiệu ứng/thứ tự
//!   hiệu ứng: `Issued`/`AlreadyIssued` nguyên
//!   `challenge_id`/`expires_at` (kèm
//!   `superseded_challenge_id` ở `Issued`), mọi
//!   `OtpDefenceError` variant và mã limiter đều bị **bỏ tại
//!   biên**, thay bằng [`OtpChallengeIssueEndpointError`]
//!   unit duy nhất, `public_code` literal
//!   `otp.not_available` (khớp hằng contracts
//!   `OTP_NOT_AVAILABLE`), `Debug`/`Display` một nhãn che,
//!   không `source()`, không `retry_after` (không oracle
//!   trục nào chạm trần, cooldown hay khi nào mở lại; domain
//!   chỉ cho `retry_after` ở phiên đã xác thực của chính
//!   tài khoản, endpoint tiền-xác-thực này không có).
//!   [`OtpChallengeIssueOutcome`] `#[must_use]`, không
//!   `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che,
//!   `effects()` accessor: kết cục **nội bộ** cho caller
//!   quyết CAS/hiệu ứng/mail, cấm serialize/log; HTTP tương
//!   lai phải ack generic không phân biệt
//!   `Issued`/`AlreadyIssued`/`Rejected`/unknown/limiter
//!   chặn (mã HTTP/nội dung như nhau, không lộ tài khoản tồn
//!   tại hay challenge còn sống).
//! - Nghĩa vụ caller ở mọi nhánh **có gọi domain** (kể cả
//!   `AlreadyIssued`/`Rejected`): ghi CAS bản ghi
//!   `to_record()`/`generation` + thực thi `effects()` đúng
//!   một lần theo thứ tự, cùng giao dịch/outbox tương lai —
//!   quan sát trong lần gọi có thể đã mutate fail-closed/
//!   đốt challenge khác, bỏ qua là mở đường đoán thêm/mất
//!   nhân chứng. Chỉ `Issued` mới được gửi mail mã của đúng
//!   challenge đó ở tầng tương lai; `AlreadyIssued` **cấm
//!   gửi lại** (mã gốc còn hiệu lực, gửi lại là spam/oracle
//!   retry), `Rejected`/unknown không mail. Nhánh không gọi
//!   domain (lệch bundle, limiter chặn, unknown) không có
//!   CAS/hiệu ứng/mail gì để thực thi.
//! - Kỷ luật call-site (endpoint không tự chứng minh được):
//!   caller ủy quyền `purpose` cho đúng tài khoản/danh tính
//!   (endpoint tin bundle + `purpose` trình vào);
//!   `challenge_id` CSPRNG tươi mỗi lần phát hành mới, chỉ
//!   exact-retry mới trình lại ID gốc, và ID gốc đó chỉ được
//!   lấy từ bản ghi idempotency phía server của request phát
//!   hành ban đầu: HTTP tương lai **không nhận
//!   `challenge_id` từ client** cho retry phát hành, cũng
//!   không trả ID đó trong ack generic cho kẻ khởi tạo OTP
//!   trình lại — kẻ khởi tạo biết ID mà trình lại được sẽ có
//!   đường bypass limiter để kích quan sát/đốt challenge
//!   cùng oracle timing phân biệt nhánh. ID đã trình ở lần
//!   `Rejected`/unknown là **cháy** — không tái dùng cho lần
//!   phát hành sau (kể cả khi domain chưa từng thấy nó ở
//!   nhánh limiter chặn/unknown/lệch bundle); ba khóa digest
//!   phải khớp email đích đã chuẩn hóa/thiết bị trình diện/
//!   IP thật sau proxy của chính request này (digest mờ,
//!   endpoint không đối chiếu được khóa với danh tính —
//!   khóa lệch là tự chọn trục quota của mình), chuẩn hóa
//!   email/proxy/định danh thiết bị theo residual ở doc
//!   limiter; `server_now` là giờ server, không giờ client.
//!
//! # Residual G1/G2 (không khóa tại đây)
//!
//! Mint bundle `pub(crate)` sealed ngoài crate, nhưng trong
//! crate vẫn kỷ luật call-site: resolver/lookup email tương
//! lai phải mint trong lib crate này (`main.rs` chỉ
//! `build_router`), cấm facade `pub` nhận ID trần mint hộ.
//! Persistence/CAS/outbox thật cho aggregate + hiệu ứng +
//! mail (xung đột CAS không phát hiệu ứng/mail của lần thua,
//! admission đã tiêu hao xử lý thế nào là quyết định G1);
//! lookup email → tài khoản/danh tính và genesis lười duy
//! nhất mỗi tài khoản (race genesis, timing lookup); sinh
//! mã OTP CSPRNG + thẻ HMAC pepper ngoài CSDL + gửi mail
//! (thẻ HMAC gắn exact `account_id` cùng challenge/
//! `purpose`/danh tính email, mã của lần `Rejected` cũng
//! cháy); thuật toán/khóa suy digest ba trục
//! và xoay khóa; persistence/đa tiến trình của limiter
//! (restart/mở rộng instance hiện reset/chia quota); timing
//! phân biệt bypass/limiter/unknown/lookup ở HTTP tương lai
//! (ack generic chưa đủ nếu thời gian phản hồi lộ nhánh);
//! kẻ tấn công biết email nạn nhân đốt được trục email
//! (5/giờ) chặn phát hành OTP của nạn nhân — không phải
//! lockout, passkey/thiết bị tin cậy không qua đường này,
//! nhưng giảm thiểu là việc G1; HTTP thật (route, DTO, ủy
//! quyền `purpose`, chống lạm dụng tầng HTTP); khử trùng
//! lặp vĩnh viễn A-B-A ở CSDL `(account_id, challenge
//! UUID)` ngoài các slot domain giữ.
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_issue_endpoint::OtpChallengeIssueOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<OtpChallengeIssueOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_issue_endpoint::OtpChallengeIssueOutcome;
//! fn serialize(outcome: &OtpChallengeIssueOutcome) {
//!     let _ = serde_json::to_string(outcome);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_issue_endpoint::OtpChallengeIssueOutcome;
//! let _outcome = OtpChallengeIssueOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_issue_endpoint::OtpIssueAccount;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<OtpIssueAccount<'_>>();
//! ```
//!
//! Tripwire mint `compile_fail` dưới đây: mỗi type một block
//! riêng gọi đúng constructor mint với đối số hợp lệ về kiểu
//! (`todo!()` cho kiểu phức tạp) từ crate ngoài, để chỉ
//! privacy chặn — không gộp mint với clone. Disclaimer
//! blindness: block xanh chỉ chứng minh ngoài crate không
//! mint **trực tiếp** được hôm nay; không chứng minh kỷ luật
//! call-site trong crate, facade tương lai không mint hộ từ
//! ID/digest trần, không remint qua getter, và không chặn
//! bypass qua endpoint/store/bundle-field `pub` hay
//! constructor mint domain `pub`. `todo!()` cũng mù kiểu đối
//! số: đổi kiểu tham số mà vẫn `pub(crate)` thì block vẫn
//! xanh, chỉ pin tên + arity + privacy hôm nay. Wiring tương
//! lai (router/facade/resolver/worker/suy digest HMAC/cấp
//! phiên) phải nằm trong lib crate này, `main.rs` chỉ
//! `build_router`; cấm nới lại `pub`, cấm shim/wrapper/
//! `pub use` lách, cấm facade `pub` nhận ID/digest trần rồi
//! mint hộ.
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_issue_endpoint::OtpIssueAccount;
//! let _minted = OtpIssueAccount::from_server_resolved_account(todo!(), todo!(), todo!());
//! ```

use std::fmt;

use duovault_domain::ids::{AccountId, EmailIdentityId, OtpChallengeId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::otp_passkey_defence::{
    AccountOtpDefence, OtpDefenceEffect, OtpIssueOutcome, OtpPurpose,
};

use crate::otp_challenge_rate_limiter::{
    OtpChallengeDeviceKey, OtpChallengeEmailKey, OtpChallengeIpKey, OtpChallengeRateLimiter,
};

/// Lỗi phát hành duy nhất, generic không chi tiết: lệch
/// bundle, limiter chặn, unknown và mọi từ chối domain đều
/// cùng một lỗi này tại biên.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtpChallengeIssueEndpointError;

impl OtpChallengeIssueEndpointError {
    /// Mã công khai generic duy nhất, khớp hằng contracts
    /// `OTP_NOT_AVAILABLE`.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "otp.not_available"
    }
}

impl fmt::Debug for OtpChallengeIssueEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpChallengeIssueEndpointError")
    }
}

impl fmt::Display for OtpChallengeIssueEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("otp not available")
    }
}

impl std::error::Error for OtpChallengeIssueEndpointError {}

/// Bundle tài khoản server-resolved cho một lần phát hành:
/// tài khoản kỳ vọng, aggregate caller giữ, danh tính email
/// đích đã ủy quyền cho `purpose` của lần gọi. Trường
/// private, `Debug` che, không `Clone`/`Copy`/`Default`/
/// `Serialize`. Unknown là `None` ở
/// [`OtpChallengeIssueEndpoint::issue_challenge`], không
/// dựng bundle dummy.
pub struct OtpIssueAccount<'a> {
    expected_account_id: AccountId,
    defence: &'a mut AccountOtpDefence,
    email_identity: EmailIdentityId,
}

impl<'a> OtpIssueAccount<'a> {
    /// Dựng từ kết quả server đã resolve email đích thành
    /// đúng tài khoản/danh tính này và đã genesis/rehydrate
    /// aggregate của tài khoản đó; constructor `pub(crate)`
    /// sealed ngoài crate, trong crate vẫn kỷ luật call-site,
    /// không phải bằng chứng mật mã (doc module).
    #[must_use]
    // Chỉ fixture test mint hôm nay; resolver/lookup OTP tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) fn from_server_resolved_account(
        expected_account_id: AccountId,
        defence: &'a mut AccountOtpDefence,
        email_identity: EmailIdentityId,
    ) -> Self {
        Self {
            expected_account_id,
            defence,
            email_identity,
        }
    }
}

impl fmt::Debug for OtpIssueAccount<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpIssueAccount(..)")
    }
}

/// Kết cục phát hành nội bộ (hợp đồng ở doc module): caller
/// CAS + thực thi hiệu ứng đúng một lần ở mọi nhánh có gọi
/// domain, chỉ `Issued` mới gửi mail tương lai,
/// `AlreadyIssued` cấm gửi lại. Không serialize/log kết cục
/// này; HTTP tương lai ack generic không phân biệt nhánh.
#[must_use]
pub enum OtpChallengeIssueOutcome {
    /// Challenge mới đã phát hành qua limiter + domain;
    /// challenge cũ cùng `purpose` (nếu có) đã bị thay thế.
    Issued {
        challenge_id: OtpChallengeId,
        expires_at: UnixSeconds,
        superseded_challenge_id: Option<OtpChallengeId>,
        effects: Vec<OtpDefenceEffect>,
    },
    /// Exact-retry challenge còn hoạt động: không admission
    /// mới, không phát hành/gia hạn/gửi lại mã.
    AlreadyIssued {
        challenge_id: OtpChallengeId,
        expires_at: UnixSeconds,
        effects: Vec<OtpDefenceEffect>,
    },
    /// Từ chối generic duy nhất cho lệch bundle, limiter
    /// chặn, unknown và mọi từ chối domain. Hiệu ứng chỉ
    /// khác rỗng khi domain đã được gọi và quan sát của lần
    /// gọi phát hiệu ứng.
    Rejected {
        error: OtpChallengeIssueEndpointError,
        effects: Vec<OtpDefenceEffect>,
    },
}

impl OtpChallengeIssueOutcome {
    /// Hiệu ứng của lần gọi, theo thứ tự thực thi đúng một
    /// lần cùng CAS (doc module).
    #[must_use]
    pub fn effects(&self) -> &[OtpDefenceEffect] {
        match self {
            Self::Issued { effects, .. }
            | Self::AlreadyIssued { effects, .. }
            | Self::Rejected { effects, .. } => effects,
        }
    }
}

impl fmt::Debug for OtpChallengeIssueOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpChallengeIssueOutcome(..)")
    }
}

/// Endpoint phát hành challenge OTP fake mượn limiter (hợp
/// đồng ở doc module). Chưa nối router/`main`/HTTP.
pub struct OtpChallengeIssueEndpoint<'a> {
    limiter: &'a OtpChallengeRateLimiter,
}

impl fmt::Debug for OtpChallengeIssueEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpChallengeIssueEndpoint(..)")
    }
}

/// Điểm dựng duy nhất của nhánh `Rejected`: mọi từ chối
/// (lệch bundle, limiter chặn, unknown, domain) đều qua đây
/// nên lỗi generic không thể lệch giữa các nhánh.
fn rejected(effects: Vec<OtpDefenceEffect>) -> OtpChallengeIssueOutcome {
    OtpChallengeIssueOutcome::Rejected {
        error: OtpChallengeIssueEndpointError,
        effects,
    }
}

fn rejected_empty() -> OtpChallengeIssueOutcome {
    rejected(Vec::new())
}

impl<'a> OtpChallengeIssueEndpoint<'a> {
    /// Dựng endpoint mượn limiter; không `Default`, không
    /// config riêng (trần trục ở limiter/domain).
    #[must_use]
    pub const fn new(limiter: &'a OtpChallengeRateLimiter) -> Self {
        Self { limiter }
    }

    /// Phát hành một challenge OTP theo thứ tự đóng ở doc
    /// module: lệch bundle chối không chạm limiter/domain;
    /// exact-retry còn hạn bypass limiter gọi domain một
    /// lần; còn lại limiter admit đúng một lần trước domain
    /// (chặn là không gọi domain, quan sát hoãn; qua là tiêu
    /// hao kể cả domain từ chối/unknown, không hoàn).
    /// `challenge_id` trình ở lần `Rejected`/unknown là cháy,
    /// không tái dùng (doc module).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_challenge(
        &self,
        account: Option<OtpIssueAccount<'_>>,
        challenge_id: OtpChallengeId,
        purpose: OtpPurpose,
        email_key: OtpChallengeEmailKey,
        device_key: OtpChallengeDeviceKey,
        ip_key: OtpChallengeIpKey,
        server_now: UnixSeconds,
    ) -> OtpChallengeIssueOutcome {
        let Some(account) = account else {
            // Unknown: qua limiter tiêu quota như known rồi
            // cùng Rejected generic; không dummy aggregate.
            let _admission = self
                .limiter
                .admit_challenge_issue(email_key, device_key, ip_key, server_now);
            return rejected_empty();
        };
        let OtpIssueAccount {
            expected_account_id,
            defence,
            email_identity,
        } = account;
        if defence.account_id() != expected_account_id {
            return rejected_empty();
        }
        // Exact-retry bypass: chỉ challenge đang hoạt động
        // trùng exact bộ ba và còn hạn mới bỏ qua limiter.
        let exact_retry = defence.to_record().challenges.iter().any(|challenge| {
            challenge.challenge_id == challenge_id
                && challenge.purpose == purpose
                && challenge.email_identity == email_identity
                && challenge.expires_at > server_now
        });
        if !exact_retry
            && self
                .limiter
                .admit_challenge_issue(email_key, device_key, ip_key, server_now)
                .is_err()
        {
            // Limiter chặn: không gọi domain, quan sát thời
            // gian/nhân chứng hoãn tới lần gọi domain kế tiếp.
            return rejected_empty();
        }
        match defence.issue(challenge_id, purpose, email_identity, server_now) {
            OtpIssueOutcome::Issued {
                challenge_id,
                expires_at,
                superseded_challenge_id,
                effects,
            } => OtpChallengeIssueOutcome::Issued {
                challenge_id,
                expires_at,
                superseded_challenge_id,
                effects,
            },
            OtpIssueOutcome::AlreadyIssued {
                challenge_id,
                expires_at,
                effects,
            } => OtpChallengeIssueOutcome::AlreadyIssued {
                challenge_id,
                expires_at,
                effects,
            },
            // Mọi variant lỗi domain bị bỏ tại biên: chỉ lỗi
            // generic duy nhất + hiệu ứng quan sát giữ nguyên.
            OtpIssueOutcome::Rejected { effects, .. } => rejected(effects),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otp_challenge_rate_limiter::OtpChallengeRateLimiterLimits;
    use duovault_domain::ids::OtpVerificationAttemptId;
    use duovault_domain::otp_passkey_defence::{
        OtpAuditKind, OtpBeginOutcome, OtpRecordOutcome, OtpVerificationOutcome,
    };
    use std::sync::Barrier;

    const T0: i64 = 1_700_000_000;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    fn digest(seed: u32) -> [u8; 32] {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&seed.to_le_bytes());
        bytes
    }

    fn email_key(seed: u32) -> OtpChallengeEmailKey {
        OtpChallengeEmailKey::from_server_derived_digest(digest(seed))
    }

    fn device_key(seed: u32) -> OtpChallengeDeviceKey {
        OtpChallengeDeviceKey::from_server_derived_digest(digest(seed))
    }

    fn ip_key(seed: u32) -> OtpChallengeIpKey {
        OtpChallengeIpKey::from_server_derived_digest(digest(seed))
    }

    fn big_limiter() -> OtpChallengeRateLimiter {
        OtpChallengeRateLimiter::new(OtpChallengeRateLimiterLimits::new(1024, 1024, 1024).unwrap())
    }

    fn bundle<'a>(
        defence: &'a mut AccountOtpDefence,
        account: AccountId,
        identity: EmailIdentityId,
    ) -> OtpIssueAccount<'a> {
        OtpIssueAccount::from_server_resolved_account(account, defence, identity)
    }

    /// Phát hành cho aggregate tươi (genesis tại `now`), cùng
    /// khóa email cho trước: đầu dò quota trục email.
    fn fresh_known_issue(
        endpoint: &OtpChallengeIssueEndpoint<'_>,
        email: u32,
        device: u32,
        ip: u32,
        now: i64,
    ) -> OtpChallengeIssueOutcome {
        let account = AccountId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(now));
        endpoint.issue_challenge(
            Some(bundle(&mut defence, account, EmailIdentityId::new())),
            OtpChallengeId::new(),
            OtpPurpose::SignIn,
            email_key(email),
            device_key(device),
            ip_key(ip),
            at(now),
        )
    }

    fn unknown_issue(
        endpoint: &OtpChallengeIssueEndpoint<'_>,
        email: u32,
        device: u32,
        ip: u32,
        now: i64,
    ) -> OtpChallengeIssueOutcome {
        endpoint.issue_challenge(
            None,
            OtpChallengeId::new(),
            OtpPurpose::SignIn,
            email_key(email),
            device_key(device),
            ip_key(ip),
            at(now),
        )
    }

    fn expect_issued(
        outcome: OtpChallengeIssueOutcome,
    ) -> (
        OtpChallengeId,
        UnixSeconds,
        Option<OtpChallengeId>,
        Vec<OtpDefenceEffect>,
    ) {
        match outcome {
            OtpChallengeIssueOutcome::Issued {
                challenge_id,
                expires_at,
                superseded_challenge_id,
                effects,
            } => (challenge_id, expires_at, superseded_challenge_id, effects),
            other => panic!("expected Issued, got {other:?}"),
        }
    }

    fn expect_already_issued(
        outcome: OtpChallengeIssueOutcome,
    ) -> (OtpChallengeId, UnixSeconds, Vec<OtpDefenceEffect>) {
        match outcome {
            OtpChallengeIssueOutcome::AlreadyIssued {
                challenge_id,
                expires_at,
                effects,
            } => (challenge_id, expires_at, effects),
            other => panic!("expected AlreadyIssued, got {other:?}"),
        }
    }

    fn expect_rejected(
        outcome: OtpChallengeIssueOutcome,
    ) -> (OtpChallengeIssueEndpointError, Vec<OtpDefenceEffect>) {
        assert_eq!(format!("{outcome:?}"), "OtpChallengeIssueOutcome(..)");
        match outcome {
            OtpChallengeIssueOutcome::Rejected { error, effects } => (error, effects),
            other => panic!("expected Rejected, got {other:?}"),
        }
    }

    fn expect_rejected_empty(outcome: OtpChallengeIssueOutcome) -> OtpChallengeIssueEndpointError {
        let (error, effects) = expect_rejected(outcome);
        assert!(effects.is_empty(), "rejected effects must be empty");
        assert_generic(error);
        error
    }

    fn assert_generic(error: OtpChallengeIssueEndpointError) {
        assert_eq!(error, OtpChallengeIssueEndpointError);
        assert_eq!(error.public_code(), "otp.not_available");
        assert_eq!(error.public_code(), duovault_contracts::OTP_NOT_AVAILABLE);
        assert_eq!(format!("{error:?}"), "OtpChallengeIssueEndpointError");
        assert_eq!(format!("{error}"), "otp not available");
        assert!(std::error::Error::source(&error).is_none());
    }

    /// Sai mã `count` lần trên challenge, mỗi lần begin +
    /// record tại `start + i`; hiệu ứng mọi lần phải rỗng.
    fn fail_attempts(
        defence: &mut AccountOtpDefence,
        challenge: OtpChallengeId,
        purpose: OtpPurpose,
        identity: EmailIdentityId,
        count: u32,
        start: i64,
    ) {
        for i in 0..count {
            let attempt = OtpVerificationAttemptId::new();
            let now = start + i64::from(i);
            let begin = defence.begin_verification(challenge, attempt, purpose, identity, at(now));
            assert!(begin.effects().is_empty());
            assert!(matches!(begin, OtpBeginOutcome::Admitted { .. }));
            let outcome = defence.record_outcome(
                challenge,
                attempt,
                OtpVerificationOutcome::CodeRejected,
                at(now),
            );
            assert!(outcome.effects().is_empty());
            assert!(matches!(outcome, OtpRecordOutcome::Failed { .. }));
        }
    }

    /// Mở admission kiểm mã, trả `attempt_id`; hiệu ứng rỗng.
    fn begin_attempt(
        defence: &mut AccountOtpDefence,
        challenge: OtpChallengeId,
        purpose: OtpPurpose,
        identity: EmailIdentityId,
        now: i64,
    ) -> OtpVerificationAttemptId {
        let attempt = OtpVerificationAttemptId::new();
        let begin = defence.begin_verification(challenge, attempt, purpose, identity, at(now));
        assert!(begin.effects().is_empty());
        assert!(matches!(begin, OtpBeginOutcome::Admitted { .. }));
        attempt
    }

    fn burn_pair(attempt: OtpVerificationAttemptId, purpose: OtpPurpose) -> Vec<OtpDefenceEffect> {
        vec![
            OtpDefenceEffect::RecordAudit {
                attempt_id: attempt,
                kind: OtpAuditKind::ChallengeBurned {
                    purpose,
                    suppressed_burns_since_last_witness: 0,
                    attempt_expired: true,
                },
            },
            OtpDefenceEffect::NotifyOtpChallengeBurned {
                attempt_id: attempt,
                purpose,
                suppressed_burns_since_last_witness: 0,
            },
        ]
    }

    #[test]
    fn happy_issued_expiry_superseded_generation() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        assert_eq!(defence.generation(), 1);

        let first = OtpChallengeId::new();
        let (challenge_id, expires_at, superseded, effects) =
            expect_issued(endpoint.issue_challenge(
                Some(bundle(&mut defence, account, identity)),
                first,
                OtpPurpose::SignIn,
                email_key(1),
                device_key(100),
                ip_key(200),
                at(0),
            ));
        assert_eq!(challenge_id, first);
        assert_eq!(expires_at, at(600));
        assert_eq!(superseded, None);
        assert!(effects.is_empty());
        assert_eq!(defence.generation(), 2);

        // Qua cooldown 60 giây: challenge mới cùng mục đích
        // thay thế challenge cũ, generation tăng đúng một.
        let second = OtpChallengeId::new();
        let (challenge_id, expires_at, superseded, effects) =
            expect_issued(endpoint.issue_challenge(
                Some(bundle(&mut defence, account, identity)),
                second,
                OtpPurpose::SignIn,
                email_key(1),
                device_key(101),
                ip_key(201),
                at(61),
            ));
        assert_eq!(challenge_id, second);
        assert_eq!(expires_at, at(661));
        assert_eq!(superseded, Some(first));
        assert!(effects.is_empty());
        assert_eq!(defence.generation(), 3);
        let record = defence.to_record();
        assert_eq!(record.challenges.len(), 1);
        assert_eq!(record.challenges[0].challenge_id, second);
    }

    #[test]
    fn exact_retry_bypasses_limiter_no_quota_no_extension_in_flight() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        let challenge = OtpChallengeId::new();
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(100),
            ip_key(200),
            at(0),
        ));
        let snapshot = defence.to_record();

        // Exact-retry hơn 5 lần: luôn AlreadyIssued, hạn gốc
        // không gia hạn, bản ghi/generation không đổi.
        for i in 0..7_u32 {
            let (challenge_id, expires_at, effects) =
                expect_already_issued(endpoint.issue_challenge(
                    Some(bundle(&mut defence, account, identity)),
                    challenge,
                    OtpPurpose::SignIn,
                    email_key(1),
                    device_key(101 + i),
                    ip_key(201 + i),
                    at(10),
                ));
            assert_eq!(challenge_id, challenge);
            assert_eq!(expires_at, at(600));
            assert!(effects.is_empty());
        }
        assert_eq!(defence.to_record(), snapshot);

        // Đang có admission kiểm mã đang bay: exact-retry vẫn
        // AlreadyIssued, không chạm admission/bản ghi.
        begin_attempt(&mut defence, challenge, OtpPurpose::SignIn, identity, 20);
        let snapshot = defence.to_record();
        let (_, expires_at, effects) = expect_already_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(110),
            ip_key(210),
            at(25),
        ));
        assert_eq!(expires_at, at(600));
        assert!(effects.is_empty());
        assert_eq!(defence.to_record(), snapshot);
        assert!(snapshot.challenges[0].in_flight_attempt_id.is_some());

        // Retry không tiêu quota: trục email còn đúng 4 chỗ
        // (1 lần phát hành gốc), lần thứ 5 sau đó bị chặn.
        for i in 0..4_u32 {
            expect_issued(fresh_known_issue(&endpoint, 1, 300 + i, 400 + i, 25));
        }
        expect_rejected_empty(fresh_known_issue(&endpoint, 1, 310, 410, 25));

        // Limiter đã đầy trục email: exact-retry vẫn bypass.
        let (_, expires_at, effects) = expect_already_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(111),
            ip_key(211),
            at(26),
        ));
        assert_eq!(expires_at, at(600));
        assert!(effects.is_empty());
        assert_eq!(defence.to_record(), snapshot);
    }

    #[test]
    fn exact_mismatch_purpose_identity_and_expired_go_through_limiter() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let other_identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        let challenge = OtpChallengeId::new();
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(100),
            ip_key(200),
            at(0),
        ));

        // Trùng challenge_id nhưng khác purpose: không
        // bypass, qua limiter tiêu quota, domain xung đột
        // generic hóa.
        expect_rejected_empty(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::AccountCreation,
            email_key(1),
            device_key(101),
            ip_key(201),
            at(10),
        ));
        // Trùng challenge_id + purpose nhưng khác danh tính:
        // không bypass, tiêu quota, Rejected generic.
        expect_rejected_empty(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, other_identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(102),
            ip_key(202),
            at(10),
        ));
        // Exact bộ ba nhưng đúng mốc hết hạn TTL: không
        // bypass, tiêu quota, domain quan sát hết hạn rồi
        // xung đột slot, Rejected generic.
        let generation = defence.generation();
        expect_rejected_empty(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(103),
            ip_key(203),
            at(600),
        ));
        assert_eq!(defence.generation(), generation + 1);
        assert!(defence.to_record().challenges.is_empty());

        // Ba lần trên đều tiêu quota: trục email đã dùng
        // 1 + 3 = 4, còn đúng một chỗ.
        expect_issued(fresh_known_issue(&endpoint, 1, 300, 400, 600));
        expect_rejected_empty(fresh_known_issue(&endpoint, 1, 301, 401, 600));
    }

    #[test]
    fn limiter_full_no_domain_call_stale_burn_once_on_next_admit() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        let challenge = OtpChallengeId::new();
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(100),
            ip_key(200),
            at(0),
        ));
        // Sai 4 lần + admission thứ 5 mở tại 50 (stale từ 80):
        // lần gọi domain kế tiếp sẽ đốt challenge kèm cặp
        // audit -> thông báo.
        fail_attempts(&mut defence, challenge, OtpPurpose::SignIn, identity, 4, 1);
        let fifth_attempt =
            begin_attempt(&mut defence, challenge, OtpPurpose::SignIn, identity, 50);

        // Lấp đầy trục email (1 gốc + 4 unknown) tại 100.
        for i in 0..4_u32 {
            expect_rejected_empty(unknown_issue(&endpoint, 1, 101 + i, 201 + i, 100));
        }
        let snapshot = defence.to_record();
        let generation = defence.generation();

        // Limiter đầy: Rejected hiệu ứng rỗng, bản ghi/
        // generation không đổi — domain không được gọi nên
        // admission stale chưa đốt, challenge còn nguyên
        // failed 4 + đang bay.
        let blocked_id = OtpChallengeId::new();
        expect_rejected_empty(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            blocked_id,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(110),
            ip_key(210),
            at(100),
        ));
        assert_eq!(defence.to_record(), snapshot);
        assert_eq!(defence.generation(), generation);
        assert_eq!(snapshot.challenges[0].failed_attempts, 4);
        assert_eq!(
            snapshot.challenges[0].in_flight_attempt_id,
            Some(fifth_attempt)
        );

        // Mốc gốc hết cửa sổ tại 3600: admission qua, domain
        // quan sát đốt đúng một lần kèm Issued challenge mới
        // (ID tươi, ID lần bị chặn đã cháy không tái dùng),
        // hiệu ứng cặp audit -> thông báo đúng thứ tự.
        let next = OtpChallengeId::new();
        let (challenge_id, expires_at, superseded, effects) =
            expect_issued(endpoint.issue_challenge(
                Some(bundle(&mut defence, account, identity)),
                next,
                OtpPurpose::SignIn,
                email_key(1),
                device_key(111),
                ip_key(211),
                at(3600),
            ));
        assert_eq!(challenge_id, next);
        assert_eq!(expires_at, at(4200));
        assert_eq!(superseded, None);
        assert_eq!(effects, burn_pair(fifth_attempt, OtpPurpose::SignIn));
        assert_eq!(defence.generation(), generation + 1);
        assert_eq!(
            defence.to_record().last_terminal_challenge_id,
            Some(challenge)
        );

        // Exact-retry challenge mới không phát lại cặp đốt.
        let (_, _, effects) = expect_already_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            next,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(112),
            ip_key(212),
            at(3601),
        ));
        assert!(effects.is_empty());
        assert_eq!(defence.generation(), generation + 1);
    }

    #[test]
    fn domain_rejected_consumes_quota_cooldown() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            OtpChallengeId::new(),
            OtpPurpose::SignIn,
            email_key(1),
            device_key(100),
            ip_key(200),
            at(0),
        ));
        let generation = defence.generation();

        // Bốn lần trong cooldown 60 giây: domain từ chối
        // nhưng admission vẫn tiêu hao, lấp đầy trục email.
        for i in 0..4_u32 {
            expect_rejected_empty(endpoint.issue_challenge(
                Some(bundle(&mut defence, account, identity)),
                OtpChallengeId::new(),
                OtpPurpose::SignIn,
                email_key(1),
                device_key(101 + i),
                ip_key(201 + i),
                at(10 + i64::from(i) * 10),
            ));
        }
        assert_eq!(defence.generation(), generation);

        // Qua cooldown tại 61 domain sẽ phát hành, nhưng
        // limiter đã đầy nên vẫn Rejected và domain không
        // được gọi (generation/bản ghi không đổi).
        let snapshot = defence.to_record();
        expect_rejected_empty(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            OtpChallengeId::new(),
            OtpPurpose::SignIn,
            email_key(1),
            device_key(110),
            ip_key(210),
            at(61),
        ));
        assert_eq!(defence.to_record(), snapshot);
        assert_eq!(defence.generation(), generation);
    }

    #[test]
    fn exact_retry_after_ttl_rejected_generic_with_burn_pair() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        let challenge = OtpChallengeId::new();
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(100),
            ip_key(200),
            at(0),
        ));
        fail_attempts(&mut defence, challenge, OtpPurpose::SignIn, identity, 4, 1);
        let fifth_attempt = begin_attempt(&mut defence, challenge, OtpPurpose::SignIn, identity, 5);
        let generation = defence.generation();

        // Exact-retry sau TTL (600): không bypass, qua
        // limiter, domain quan sát admission stale đốt
        // challenge rồi xung đột slot — Rejected generic hóa
        // nhưng cặp audit -> thông báo giữ nguyên thứ tự.
        let (error, effects) = expect_rejected(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(101),
            ip_key(201),
            at(600),
        ));
        assert_generic(error);
        assert_eq!(effects, burn_pair(fifth_attempt, OtpPurpose::SignIn));
        assert_eq!(defence.generation(), generation + 1);
        assert!(defence.to_record().challenges.is_empty());
        assert_eq!(
            defence.to_record().last_terminal_challenge_id,
            Some(challenge)
        );
    }

    #[test]
    fn exact_retry_at_expiry_minus_one_burns_own_challenge_once_despite_full_limiter() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        let challenge = OtpChallengeId::new();
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(100),
            ip_key(200),
            at(0),
        ));
        // Sai 4 lần + admission thứ 5 mở tại 569, stale đúng
        // tại 599 (hạn admission 30 giây), tức expires - 1.
        fail_attempts(&mut defence, challenge, OtpPurpose::SignIn, identity, 4, 1);
        let fifth_attempt =
            begin_attempt(&mut defence, challenge, OtpPurpose::SignIn, identity, 569);

        // Lấp đầy trục email (1 gốc + 4 unknown) tại 569.
        for i in 0..4_u32 {
            expect_rejected_empty(unknown_issue(&endpoint, 1, 101 + i, 201 + i, 569));
        }
        let generation = defence.generation();
        let snapshot = defence.to_record();
        assert_eq!(snapshot.challenges[0].expires_at, at(600));
        assert_eq!(snapshot.challenges[0].failed_attempts, 4);
        assert_eq!(
            snapshot.challenges[0].in_flight_attempt_id,
            Some(fifth_attempt)
        );

        // Exact-retry tại expires - 1 còn bypass limiter đã
        // đầy, nhưng quan sát của domain đốt chính challenge
        // đó: Rejected generic, đúng một cặp audit -> thông
        // báo, generation tăng đúng một.
        let (error, effects) = expect_rejected(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(110),
            ip_key(210),
            at(599),
        ));
        assert_generic(error);
        assert_eq!(effects, burn_pair(fifth_attempt, OtpPurpose::SignIn));
        assert_eq!(defence.generation(), generation + 1);
        assert!(defence.to_record().challenges.is_empty());
        assert_eq!(
            defence.to_record().last_terminal_challenge_id,
            Some(challenge)
        );
        let snapshot = defence.to_record();

        // Retry lần hai cùng ID tại 599: challenge không còn
        // hoạt động nên không bypass, limiter đầy chặn trước
        // domain — hiệu ứng rỗng, không phát đôi cặp đốt,
        // bản ghi/generation không đổi.
        expect_rejected_empty(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(111),
            ip_key(211),
            at(599),
        ));
        assert_eq!(defence.to_record(), snapshot);
        assert_eq!(defence.generation(), generation + 1);
    }

    #[test]
    fn exact_retry_cross_purpose_burn_already_issued_effects_once() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        let sign_in = OtpChallengeId::new();
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            sign_in,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(100),
            ip_key(200),
            at(0),
        ));
        let other = OtpChallengeId::new();
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            other,
            OtpPurpose::AccountCreation,
            email_key(1),
            device_key(101),
            ip_key(201),
            at(0),
        ));
        // Challenge chéo purpose sai 4 lần + admission thứ 5
        // mở tại 50, stale từ 80.
        fail_attempts(
            &mut defence,
            other,
            OtpPurpose::AccountCreation,
            identity,
            4,
            1,
        );
        let fifth_attempt = begin_attempt(
            &mut defence,
            other,
            OtpPurpose::AccountCreation,
            identity,
            50,
        );

        // Lấp đầy trục email (2 gốc + 3 unknown) tại 100.
        for i in 0..3_u32 {
            expect_rejected_empty(unknown_issue(&endpoint, 1, 110 + i, 210 + i, 100));
        }
        let generation = defence.generation();

        // Exact-retry SignIn bypass limiter, quan sát đốt
        // challenge AccountCreation: AlreadyIssued giữ hạn
        // gốc, đúng một cặp audit -> thông báo của lần đốt
        // chéo purpose, generation tăng đúng một.
        let (challenge_id, expires_at, effects) = expect_already_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            sign_in,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(120),
            ip_key(220),
            at(100),
        ));
        assert_eq!(challenge_id, sign_in);
        assert_eq!(expires_at, at(600));
        assert_eq!(
            effects,
            burn_pair(fifth_attempt, OtpPurpose::AccountCreation)
        );
        assert_eq!(defence.generation(), generation + 1);
        let record = defence.to_record();
        assert_eq!(record.challenges.len(), 1);
        assert_eq!(record.challenges[0].challenge_id, sign_in);
        assert_eq!(record.last_terminal_challenge_id, Some(other));

        // Exact-retry lại: AlreadyIssued hiệu ứng rỗng, cặp
        // đốt không phát đôi, bản ghi/generation không đổi.
        let (_, expires_at, effects) = expect_already_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            sign_in,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(121),
            ip_key(221),
            at(101),
        ));
        assert_eq!(expires_at, at(600));
        assert!(effects.is_empty());
        assert_eq!(defence.to_record(), record);
        assert_eq!(defence.generation(), generation + 1);
    }

    #[test]
    fn unknown_consumes_quota_like_known_and_indistinguishable() {
        // Unknown lấp đầy trục email như known: 5 unknown
        // rồi known tươi bị chặn.
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        for i in 0..5_u32 {
            expect_rejected_empty(unknown_issue(&endpoint, 1, 100 + i, 200 + i, 0));
        }
        expect_rejected_empty(fresh_known_issue(&endpoint, 1, 110, 210, 0));

        // Known lấp đầy cùng trần: 5 Issued rồi unknown lẫn
        // known đều bị chặn cùng bề mặt generic.
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        for i in 0..5_u32 {
            expect_issued(fresh_known_issue(&endpoint, 1, 100 + i, 200 + i, 0));
        }
        expect_rejected_empty(unknown_issue(&endpoint, 1, 110, 210, 0));
        expect_rejected_empty(fresh_known_issue(&endpoint, 1, 111, 211, 0));

        // Không phân biệt được: unknown (admission qua),
        // cooldown domain từ chối và limiter chặn đều cùng
        // lỗi/Debug/hiệu ứng rỗng.
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            OtpChallengeId::new(),
            OtpPurpose::SignIn,
            email_key(1),
            device_key(100),
            ip_key(200),
            at(0),
        ));
        let cooldown = expect_rejected_empty(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            OtpChallengeId::new(),
            OtpPurpose::SignIn,
            email_key(1),
            device_key(101),
            ip_key(201),
            at(10),
        ));
        let unknown = expect_rejected_empty(unknown_issue(&endpoint, 2, 102, 202, 10));
        for i in 0..5_u32 {
            expect_rejected_empty(unknown_issue(&endpoint, 3, 110 + i, 210 + i, 10));
        }
        let limiter_blocked = expect_rejected_empty(unknown_issue(&endpoint, 3, 120, 220, 10));
        assert_eq!(cooldown, unknown);
        assert_eq!(unknown, limiter_blocked);
        assert_eq!(format!("{cooldown:?}"), format!("{unknown:?}"));
        assert_eq!(format!("{unknown:?}"), format!("{limiter_blocked:?}"));
        assert_eq!(cooldown.public_code(), unknown.public_code());
    }

    #[test]
    fn bundle_mismatch_repeated_no_quota_no_domain() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let account = AccountId::new();
        let wrong_account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        let snapshot = defence.to_record();

        // Lệch bundle lặp hơn trần trục: luôn Rejected rỗng,
        // bản ghi không đổi, không tiêu quota.
        for i in 0..7_u32 {
            expect_rejected_empty(endpoint.issue_challenge(
                Some(bundle(&mut defence, wrong_account, identity)),
                OtpChallengeId::new(),
                OtpPurpose::SignIn,
                email_key(1),
                device_key(100 + i),
                ip_key(200 + i),
                at(0),
            ));
        }
        assert_eq!(defence.to_record(), snapshot);

        // Bundle đúng phát hành bình thường (quota nguyên).
        let challenge = OtpChallengeId::new();
        expect_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(110),
            ip_key(210),
            at(0),
        ));
        let snapshot = defence.to_record();

        // Lệch bundle đứng trước cả exact-retry bypass:
        // exact bộ ba nhưng sai tài khoản kỳ vọng vẫn
        // Rejected, bản ghi không đổi; bundle đúng retry
        // được ngay sau đó.
        expect_rejected_empty(endpoint.issue_challenge(
            Some(bundle(&mut defence, wrong_account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(111),
            ip_key(211),
            at(10),
        ));
        assert_eq!(defence.to_record(), snapshot);
        expect_already_issued(endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(112),
            ip_key(212),
            at(10),
        ));

        // Quota chỉ bị tiêu đúng một lần phát hành gốc.
        for i in 0..4_u32 {
            expect_issued(fresh_known_issue(&endpoint, 1, 300 + i, 400 + i, 10));
        }
        expect_rejected_empty(fresh_known_issue(&endpoint, 1, 310, 410, 10));
    }

    #[test]
    fn generic_surface_redacted() {
        assert_generic(OtpChallengeIssueEndpointError);
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        assert_eq!(format!("{endpoint:?}"), "OtpChallengeIssueEndpoint(..)");

        let account = AccountId::new();
        let identity = EmailIdentityId::new();
        let mut defence = AccountOtpDefence::genesis(account, at(0));
        assert_eq!(
            format!("{:?}", bundle(&mut defence, account, identity)),
            "OtpIssueAccount(..)"
        );

        // Debug kết cục một nhãn che như nhau ở mọi nhánh.
        let challenge = OtpChallengeId::new();
        let issued = endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(100),
            ip_key(200),
            at(0),
        );
        assert_eq!(format!("{issued:?}"), "OtpChallengeIssueOutcome(..)");
        assert!(issued.effects().is_empty());
        expect_issued(issued);
        let already = endpoint.issue_challenge(
            Some(bundle(&mut defence, account, identity)),
            challenge,
            OtpPurpose::SignIn,
            email_key(1),
            device_key(101),
            ip_key(201),
            at(10),
        );
        assert_eq!(format!("{already:?}"), "OtpChallengeIssueOutcome(..)");
        expect_already_issued(already);
        let rejected = unknown_issue(&endpoint, 2, 102, 202, 10);
        assert_eq!(format!("{rejected:?}"), "OtpChallengeIssueOutcome(..)");
        expect_rejected_empty(rejected);
    }

    #[test]
    fn concurrency_many_aggregates_shared_endpoint_same_email_exactly_five() {
        let limiter = big_limiter();
        let endpoint = OtpChallengeIssueEndpoint::new(&limiter);
        let barrier = Barrier::new(16);
        let results: Vec<bool> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16_u32)
                .map(|i| {
                    let endpoint = &endpoint;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        let account = AccountId::new();
                        let mut defence = AccountOtpDefence::genesis(account, at(0));
                        let outcome = endpoint.issue_challenge(
                            Some(bundle(&mut defence, account, EmailIdentityId::new())),
                            OtpChallengeId::new(),
                            OtpPurpose::SignIn,
                            email_key(1),
                            device_key(100 + i),
                            ip_key(200 + i),
                            at(0),
                        );
                        assert!(outcome.effects().is_empty());
                        match outcome {
                            OtpChallengeIssueOutcome::Issued { .. } => true,
                            OtpChallengeIssueOutcome::Rejected { error, .. } => {
                                assert_generic(error);
                                false
                            }
                            OtpChallengeIssueOutcome::AlreadyIssued { .. } => {
                                panic!("fresh challenge must not be AlreadyIssued")
                            }
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        assert_eq!(results.iter().filter(|issued| **issued).count(), 5);
        assert_eq!(results.iter().filter(|issued| !**issued).count(), 11);
    }
}
