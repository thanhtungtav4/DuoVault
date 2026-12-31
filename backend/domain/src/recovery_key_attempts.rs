//! Giới hạn lần thử trình khóa khôi phục cấp tài khoản
//! (CTO-AUTH-01, CTO bổ sung 22/12/2026; spec im lặng về giới
//! hạn này trước quyết định đó).
//!
//! Khóa khôi phục là vật liệu 256-bit: giới hạn ở đây chống
//! oracle/lạm dụng và tạo vết audit, **không** khóa vĩnh viễn
//! và không thay thế độ mạnh của khóa. Aggregate
//! [`AccountRecoveryKeyAttempts`] gắn bất biến một cặp
//! `(account_id, recovery_key_version)`, genesis lười (tầng gọi
//! tạo hàng khi tài khoản lần đầu trình khóa khôi phục, duy
//! nhất mỗi tài khoản ở CSDL), không tách bộ đếm theo
//! IP/thiết bị/mục đích: mọi mục đích trình khóa dùng chung
//! một bộ đếm sai liên tiếp của tài khoản.
//!
//! # Lịch cooldown đã chốt
//!
//! Sai liên tiếp 1–4 không chờ; lần sai thứ 5 cooldown 15
//! phút, thứ 6 một giờ, thứ 7 bốn giờ, thứ 8 mười hai giờ, từ
//! thứ 9 trần 24 giờ và mỗi lần sai tiếp nạp lại đúng 24 giờ
//! (hằng `RECOVERY_KEY_*` ở [`crate::cto_policy`]). Cooldown
//! là khoảng nửa mở `[last_failure_at, cooldown_until)`: trình
//! khóa lại được đúng tại `cooldown_until`. Bộ đếm reset khi
//! trình đúng, khi xoay khóa sang `version + 1`, hoặc decay
//! sau 30 ngày không sai kể từ lần sai cuối. Decay xét tại
//! thời điểm sự kiện kết cục **trước khi đếm** sự kiện đó:
//! lần thử bắt đầu trước mốc decay nhưng ghi kết cục sau mốc
//! decay (còn trong TTL) thì chuỗi cũ reset trước, lần sai đó
//! đếm lại từ 1, lần đúng đó là thành công với bộ đếm 0 (không
//! audit thành công sau sai); hết TTL cũng vậy với mốc sự kiện
//! là mốc hết TTL. Riêng lần sai hết TTL được quan sát muộn
//! từ 30 ngày sau mốc hết TTL trở đi thì chuỗi vừa đếm decay
//! ngay về 0 trong cùng lần gọi và **không** phát thông báo
//! khóa tạm (khóa tạm đã qua từ lâu), audit lần sai hết TTL
//! vẫn phát với số đếm tại mốc hết TTL. Chỉ đường trình
//! khóa khôi phục bị chặn: máy chính/mật khẩu két/sinh trắc
//! không bị ảnh hưởng, và xoay khóa bằng mật khẩu két
//! ([`AccountRecoveryKeyAttempts::record_rotation`]) đi được
//! trong cooldown — cooldown không bao giờ chặn đường xoay.
//!
//! # Một lần thử đang bay, TTL, kết cục
//!
//! Tối đa một lần thử đang bay mỗi tài khoản, TTL 120 giây nửa
//! mở `[begun_at, begun_at + 120)`. Hết TTL chưa ghi kết cục
//! tính đúng một sai fail-closed tại mốc hết TTL (kể cả khi
//! kết cục trình muộn khai thành công), quan sát lặp không đếm
//! đôi: lần thử hết hạn trở thành lần thử cuối đã ghi với kết
//! cục `Failed`. Cùng `attempt_id` + mục đích lúc đang bay trả
//! đúng admission cũ, không gia hạn TTL; cùng định danh khác
//! mục đích, hoặc định danh đã có kết cục, là xung đột. Ghi lại
//! đúng lần thử cuối với cùng kết cục nhận `AlreadyRecorded`
//! không đếm đôi, khác kết cục là xung đột. Từ chối thuần
//! (cooldown, đang bay, phiên bản khóa cũ, xung đột định danh,
//! xoay nhảy/lùi, đồng hồ lùi) không mutate và không hiệu ứng;
//! riêng lần `begin_attempt`/`record_rotation` quan sát thấy
//! lần thử trước đã hết TTL thì lần sai fail-closed đó là một
//! mutation thật và hiệu ứng của nó đi kèm kết cục kể cả khi
//! lần trình mới bị cooldown chặn ngay sau đó.
//!
//! # Hiệu ứng
//!
//! Mọi lần sai (kể cả hết TTL) phát
//! [`RecoveryKeyAttemptEffect::RecordAudit`]; thành công sau
//! khi đã có sai và xoay khóa cũng phát audit; thành công khi
//! bộ đếm đang 0 và decay không phát audit. Mỗi hiệu ứng mang
//! định danh của chính sự kiện phát ra nó: audit/thông báo của
//! một lần thử mang đúng `attempt_id` của lần thử đó (lần
//! `begin_attempt` quan sát hết TTL mang định danh lần thử
//! trước đã hết hạn, không phải định danh lần trình mới), audit
//! xoay khóa mang [`crate::ids::RecoveryKeyRotationOperationId`]
//! tường minh của thao tác xoay — không bao giờ dùng chung một
//! UUID cho hai entry audit khác kind, kể cả khi xoay quan sát
//! hết TTL trong cùng giao dịch. Thông báo khóa tạm
//! [`RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout`]
//! chỉ phát ở lần sai liên tiếp thứ 5 và thứ 9 (tối đa hai mỗi
//! chuỗi sai, trừ lần sai hết TTL quan sát muộn đã decay ngay
//! về 0 ở trên), thứ tự audit rồi thông báo. Đích tiêu thụ
//! audit là sổ [`crate::account_audit_log::AccountAuditLog`]
//! (nguồn `RecoveryKeyAttempt`/`RecoveryKeyRotation`, kind
//! `RecoveryKeyAttempt`), đích thông báo là sổ
//! [`crate::notification_delivery::NotificationDelivery`]
//! (nguồn `RecoveryKeyAttempt`, kind
//! `RecoveryKeyAttemptLockout`, ưu tiên `Security`, ngữ cảnh
//! `Account`, lớp `RecipientStillEligible`); bảng người nhận
//! khóa tạm đã đóng (cùng bảng nhân chứng đốt OTP của
//! [`crate::otp_passkey_defence`]): ảnh chụp tại sự kiện
//! trong cùng giao dịch phát hiệu ứng — push mọi thiết bị
//! tin cậy `Active` của đúng tài khoản (trần
//! [`crate::cto_policy::MAX_TRUSTED_DEVICES`] = 10) cộng
//! đúng một danh tính email hiện tại của tài khoản; không
//! thiết bị `Active` nào thì chỉ email. Cấm gửi tới email
//! đích `NewEmailForChange` chưa chứng minh,
//! `FormerOwnerEmail`, `RetainedClosureContact`, thành
//! viên/cựu thành viên space, ops và tài khoản khác. Sổ
//! giao ép phần kiểm được từ bản ghi (dạng người nhận
//! push/email, cùng tài khoản ngữ cảnh, lớp đủ điều kiện,
//! ưu tiên) ở enqueue + rehydrate; email là danh tính hiện
//! tại và tập push đầy đủ mọi máy `Active` là nghĩa vụ tầng
//! gọi tại ảnh chụp sự kiện (residual). `occurred_at` của
//! audit/thông báo là `now`
//! của lần gọi phát hiệu ứng (mốc quan sát với hết TTL, không
//! phải mốc hết TTL đã qua). Actor audit chốt theo ma trận sổ
//! nhật ký: lần sai không hết TTL/thành công sau sai là actor
//! tài khoản (có thiết bị khi trình trên phiên thiết bị, không
//! thiết bị khi trình chưa gắn phiên tin cậy), lần sai hết
//! TTL là actor hệ thống, xoay khóa là actor tài khoản bắt
//! buộc có thiết bị thực hiện xoay; chủ thể luôn `None`.
//!
//! # Bất biến phía tầng gọi
//!
//! - **Nguyên tử một giao dịch/CAS `generation`:** đọc bản ghi,
//!   dựng lại bằng `AccountRecoveryKeyAttempts::rehydrate`
//!   đối chiếu `account_id` kỳ vọng, gọi đúng một đường
//!   `begin_attempt`/`record_outcome`/`record_rotation`, ghi
//!   [`AccountRecoveryKeyAttempts::to_record`] với CAS trên
//!   `generation` và thực thi hiệu ứng + audit + outbox trong
//!   cùng giao dịch đó. Kết cục `Rejected` kèm hiệu ứng (quan
//!   sát hết TTL) vẫn phải ghi bản ghi + hiệu ứng trong giao
//!   dịch, không rollback mất lần sai fail-closed.
//! - **Không mint khẳng định đã xác minh khóa khôi phục**
//!   (`VerifiedRecoveryKey*Assertion` của sổ thiết bị và mọi
//!   khẳng định tương đương) nếu chưa `begin_attempt` được
//!   admission và ghi `record_outcome(Succeeded)` cho đúng lần
//!   thử đó trong cùng giao dịch với thao tác tiêu thụ khẳng
//!   định. Admission một mình không chứng minh khóa đúng.
//! - **Một admission = đúng một lần kiểm khóa:** mỗi
//!   `attempt_id`/admission gắn bất biến với đúng **một** lần
//!   kiểm khóa, trên đúng vật liệu trình bày của lần thử đó
//!   (đúng tài khoản/mục đích/phiên bản khóa của admission).
//!   Tầng gọi ghi `record_outcome` ngay sau lần kiểm duy nhất
//!   đó, trong giao dịch ghi kết cục (kèm thao tác tiêu thụ
//!   khẳng định khi thành công như mục trên), không treo
//!   admission để kiểm tiếp. `begin_attempt` idempotent trả
//!   lại admission cũ chỉ là retry của cùng một thao tác trình
//!   khóa đó: **cấm** dùng admission trả lại (hay admission
//!   gốc) để kiểm lại một khóa khác, kiểm nhiều ứng viên, hay
//!   kiểm lại sau khi đã có kết cục của lần kiểm duy nhất
//!   trước khi `record_outcome` — mỗi vật liệu trình bày khác
//!   là một lần thử khác, phải có `attempt_id` khác và đếm
//!   riêng (chỉ bắt đầu được khi lần thử trước đã ghi kết
//!   cục/hết TTL và qua cooldown nếu có). Không rõ kết cục
//!   lần kiểm duy nhất thì cũng không kiểm lại dưới cùng
//!   admission: để lần thử hết TTL tính sai fail-closed.
//!   Không có đường nào kiểm khóa khôi phục ngoài admission
//!   còn hạn của đúng lần thử đó.
//! - **Khử trùng lặp `attempt_id` vĩnh viễn ở CSDL** theo khóa
//!   `(account_id, attempt UUID)` (A-B-A): domain chỉ giữ lần
//!   thử đang bay + lần thử cuối đã ghi, định danh cũ hơn phải
//!   bị sổ tầng gọi chặn trước khi gọi domain. `attempt_id`
//!   do **server** sinh bằng CSPRNG cho đúng một lần trình
//!   khóa, **không nhận từ client**/request và không tái dùng
//!   kể cả sau xoay khóa. Nếu API nhận idempotency-key từ
//!   client, server phải bind khóa đó với đúng một thao tác
//!   trình khóa (một `attempt_id` server sinh, một vật liệu
//!   trình bày): trình lại cùng idempotency-key với vật liệu/
//!   mục đích khác không được mượn admission cũ để kiểm vật
//!   liệu mới — lần trình khác phải mang định danh khác và
//!   đếm riêng như một lần thử mới. Thao tác
//!   xoay cũng vậy: tầng gọi sinh
//!   [`crate::ids::RecoveryKeyRotationOperationId`] bằng CSPRNG
//!   cho đúng một ý định xoay, trình tường minh vào
//!   [`AccountRecoveryKeyAttempts::record_rotation`], khử trùng
//!   lặp vĩnh viễn theo `(account_id, operation UUID)` tách
//!   rời mọi không gian định danh thao tác khác của tài khoản;
//!   chỉ kết cục `Rotated` tiêu hao định danh (lỗi/`AttemptInProgress`
//!   không tiêu hao, trình lại cùng định danh cho cùng ý định
//!   xoay được), thử lại exact sau `Rotated` do sổ khử trùng
//!   lặp tầng gọi trả kết cục đã ghi, domain không nhận lại và
//!   định danh đã tiêu hao không dùng cho lần xoay khác. UUID
//!   thô không được tái dùng chéo hai không gian lần thử/xoay
//!   khóa của cùng tài khoản (hai entry audit khác kind không
//!   chung một UUID): domain tự từ chối `operation_id` trùng
//!   UUID thô với lần thử đang bay/lần thử cuối còn hiện diện,
//!   còn định danh cũ hơn domain không giữ (kể cả `attempt_id`
//!   trùng một `operation_id` xoay đã qua) do sổ khử trùng lặp
//!   vĩnh viễn tầng gọi chặn trước khi gọi domain.
//! - `now`, `recovery_key_version` hiện hành và kết cục đúng/
//!   sai suy từ CSDL/server trong giao dịch, không từ request
//!   hay đồng hồ máy khách. Aggregate **không** nhận, lưu hay
//!   suy ra khóa khôi phục, plaintext hay digest của khóa:
//!   việc kiểm khóa đúng/sai (cơ chế G2) nằm ngoài domain này,
//!   domain chỉ nhận kết cục đóng `Succeeded`/`Failed`.
//! - Ra ngoài chỉ trả [`RecoveryKeyAttemptError::public_code`]
//!   generic `recovery_key.not_available` cho mọi lý do từ
//!   chối; `retry_after` của cooldown chỉ được hiển thị cho
//!   phiên đã xác thực của chính tài khoản (residual tầng
//!   gọi), không trả cho đường chưa xác thực để tránh oracle
//!   tồn tại tài khoản/trạng thái khóa. `Debug` của aggregate/
//!   bản ghi/admission/hiệu ứng/kết cục/lỗi đã che, không đưa
//!   `Display`/`Debug` vào API hay log.
//! - Aggregate/bản ghi/admission/hiệu ứng/kết cục không
//!   `Clone`/`Serialize`/cache qua request.
//!
//! ```compile_fail
//! use duovault_domain::recovery_key_attempts::AccountRecoveryKeyAttempts;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountRecoveryKeyAttempts>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::recovery_key_attempts::AccountRecoveryKeyAttemptsRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountRecoveryKeyAttemptsRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::recovery_key_attempts::RecoveryKeyAttemptAdmission;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<RecoveryKeyAttemptAdmission>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::recovery_key_attempts::AccountRecoveryKeyAttempts;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<AccountRecoveryKeyAttempts>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::recovery_key_attempts::AccountRecoveryKeyAttempts;
//! let _aggregate = AccountRecoveryKeyAttempts::default();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountRecoveryKeyAttempts::rehydrate` (arity 2)
//! đã thu xuống `pub(crate)` (cặp record/aggregate
//! cùng mức khi có cặp): caller hợp lệ ngoài crate hiện
//! không có. Mỗi block `compile_fail` dưới đây gọi đúng
//! tên + arity đó từ crate ngoài bằng `todo!()`; nó chỉ đỏ
//! (doctest fail) khi đúng tên/arity/receiver đó tái xuất
//! hiện gọi được từ ngoài crate. Disclaimer trung thực:
//! doctest từ crate ngoài không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng đều
//! không gọi được từ ngoài nên xanh như nhau, không pin mức
//! visibility nội bộ; tripwire không chặn rename/tên khác,
//! arity khác, `From`/free function/trait method/impl,
//! receiver khác hay wrapper ở nơi khác, và không chứng
//! minh không còn đường forge nào khác. Mức thu hẹp dựa vào
//! visibility + review + grep inventory, không dựa riêng
//! doctest. Re-widen protocol: chỉ mở lại `pub` khi có
//! caller hợp lệ ngoài crate do adapter wiring thật, ghi rõ
//! caller/lý do trong residual doc, gỡ/điều chỉnh tripwire
//! tương ứng trong cùng thay đổi, giữ cặp record/aggregate
//! cùng mức và review lại; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::recovery_key_attempts::AccountRecoveryKeyAttempts;
//! let _ = AccountRecoveryKeyAttempts::rehydrate(todo!(), todo!());
//! ```
//!
//! # Tripwire visibility constructor aggregate đã thu hẹp
//!
//! `AccountRecoveryKeyAttempts::create` đã thu xuống `pub(crate)`: caller hợp lệ ngoài
//! crate hiện không có; chỉ nội bộ domain (gồm domain test) gọi.
//! Không blanket-seal, không shim/wrapper/`pub use`/facade mint hộ,
//! không feature/re-export mở lại. Block `compile_fail` dưới đây là
//! một path-expression đúng tên hàm đó từ crate ngoài (doctest là
//! external crate nên bắt visibility): nếu mutation mở lại `pub`,
//! path resolve được và block biên dịch thành công, doctest
//! `compile_fail` sẽ đỏ. Disclaimer blindness trung thực: doctest
//! không phân biệt hàm vắng mặt/private/`pub(crate)`/`cfg(test)` —
//! mọi dạng không gọi được từ ngoài đều xanh như nhau, không pin mức
//! visibility nội bộ; tripwire không chặn rename/tên khác,
//! `From`/free function/trait method/wrapper/re-export ở nơi khác,
//! và không chứng minh hết đường forge/không còn đường forge nào
//! khác. Mức thu hẹp dựa vào visibility + review + grep inventory,
//! không dựa riêng doctest. Re-widen protocol: chỉ mở lại `pub` khi
//! wiring thật có caller hợp lệ ngoài crate, ghi rõ caller/lý do
//! trong residual doc, gỡ tripwire + `#[allow(dead_code)]` tương ứng
//! trong cùng thay đổi và cross-review; cấm mở vì tiện test/fixture.
//!
//! ```compile_fail
//! let _ = duovault_domain::recovery_key_attempts::AccountRecoveryKeyAttempts::create;
//! ```

use std::fmt;

use thiserror::Error;

use crate::cto_policy::{
    RECOVERY_KEY_ATTEMPT_TTL_SECS, RECOVERY_KEY_COOLDOWN_5_FAILURES_SECS,
    RECOVERY_KEY_COOLDOWN_6_FAILURES_SECS, RECOVERY_KEY_COOLDOWN_7_FAILURES_SECS,
    RECOVERY_KEY_COOLDOWN_8_FAILURES_SECS, RECOVERY_KEY_COOLDOWN_MAX_FAILURES,
    RECOVERY_KEY_COOLDOWN_MAX_SECS, RECOVERY_KEY_COOLDOWN_START_FAILURES,
    RECOVERY_KEY_FAILURE_DECAY_SECS, RECOVERY_KEY_NOTIFY_FIRST_FAILURES,
    RECOVERY_KEY_NOTIFY_SECOND_FAILURES,
};
use crate::ids::{AccountId, RecoveryKeyAttemptId, RecoveryKeyRotationOperationId};
use crate::invite::UnixSeconds;

const PUBLIC_CODE: &str = "recovery_key.not_available";

/// `later - earlier >= secs` so bằng `i128` để biên đồng hồ
/// không tràn; dùng cho mọi mốc nửa mở (TTL, decay) của
/// aggregate.
fn elapsed_at_least(later: UnixSeconds, earlier: UnixSeconds, secs: i64) -> bool {
    i128::from(later.get()) - i128::from(earlier.get()) >= i128::from(secs)
}

macro_rules! redacted_debug {
    ($($name:ty),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    )+};
}

/// Cooldown sau `consecutive_failures` lần sai liên tiếp theo
/// lịch CTO đã chốt: 0–4 không chờ, 5→15 phút, 6→1 giờ, 7→4
/// giờ, 8→12 giờ, từ 9→24 giờ trần.
const fn cooldown_schedule_secs(consecutive_failures: u32) -> i64 {
    if consecutive_failures < RECOVERY_KEY_COOLDOWN_START_FAILURES {
        0
    } else if consecutive_failures == RECOVERY_KEY_COOLDOWN_START_FAILURES {
        RECOVERY_KEY_COOLDOWN_5_FAILURES_SECS
    } else if consecutive_failures == RECOVERY_KEY_COOLDOWN_START_FAILURES + 1 {
        RECOVERY_KEY_COOLDOWN_6_FAILURES_SECS
    } else if consecutive_failures == RECOVERY_KEY_COOLDOWN_START_FAILURES + 2 {
        RECOVERY_KEY_COOLDOWN_7_FAILURES_SECS
    } else if consecutive_failures == RECOVERY_KEY_COOLDOWN_MAX_FAILURES - 1 {
        RECOVERY_KEY_COOLDOWN_8_FAILURES_SECS
    } else {
        // consecutive_failures >= RECOVERY_KEY_COOLDOWN_MAX_FAILURES
        // (9) theo các nhánh trên; trần không tăng thêm.
        RECOVERY_KEY_COOLDOWN_MAX_SECS
    }
}

/// Mục đích trình khóa khôi phục, enum đóng. Mọi mục đích dùng
/// chung một bộ đếm sai liên tiếp của tài khoản: đổi mục đích
/// không né được cooldown. Thêm mục đích mới phải qua quyết
/// định CTO, không có biến thể tự do/chuỗi.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoveryKeyAttemptPurpose {
    /// Đăng ký thiết bị mới bằng khóa khôi phục.
    EnrollDevice,
    /// Chuyển máy chính/khôi phục két bằng khóa khôi phục.
    PromotePrimary,
    /// Xác thực lại thao tác nhạy cảm bằng khóa khôi phục.
    Reauthentication,
    /// Đổi email khi mất email cũ bằng khóa khôi phục.
    EmailChangeLostOld,
    /// Xoay khóa khôi phục trình khóa hiện hành.
    RotateRecoveryKey,
    /// Kiểm tra thử khóa còn khớp (màn kiểm tra lại khóa).
    VerifyCheck,
}

/// Kết cục đóng của một lần trình khóa do tầng gọi kiểm khóa
/// (cơ chế G2) kết luận; domain không nhận khóa/plaintext/
/// digest nào để tự kết luận.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoveryKeyAttemptOutcome {
    Succeeded,
    Failed,
}

/// Kind audit của aggregate này, bọc nguyên vào
/// [`crate::account_audit_log::AccountAuditKind::RecoveryKeyAttempt`].
/// Payload tối thiểu đóng: mục đích + số sai liên tiếp sau sự
/// kiện, không khóa/digest/IP/thiết bị/PII.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoveryKeyAttemptAuditKind {
    /// Một lần trình sai, kể cả hết TTL chưa kết cục
    /// (`attempt_expired = true`, kết cục trình muộn nếu có bị
    /// bỏ qua fail-closed).
    AttemptFailed {
        purpose: RecoveryKeyAttemptPurpose,
        consecutive_failures: u32,
        attempt_expired: bool,
    },
    /// Trình đúng sau khi đã có sai liên tiếp, bộ đếm vừa reset.
    AttemptSucceededAfterFailures {
        purpose: RecoveryKeyAttemptPurpose,
        previous_consecutive_failures: u32,
    },
    /// Xoay khóa sang phiên bản mới, bộ đếm vừa reset.
    KeyRotated { recovery_key_version: u64 },
}

/// Nguồn audit của một hiệu ứng: định danh của chính sự kiện
/// phát ra hiệu ứng. Tầng gọi ánh xạ nguyên sang
/// `AccountAuditSource::RecoveryKeyAttempt`/
/// `AccountAuditSource::RecoveryKeyRotation` của sổ nhật ký;
/// hai biến thể không bao giờ dùng chung một UUID cho hai
/// entry khác kind.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoveryKeyAuditSource {
    /// Lần thử trình khóa gây ra sự kiện (sai/thành công/hết
    /// TTL của đúng lần thử đó).
    Attempt(RecoveryKeyAttemptId),
    /// Thao tác xoay khóa gây ra sự kiện `KeyRotated`.
    Rotation(RecoveryKeyRotationOperationId),
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao
/// dịch/CAS `generation`, theo đúng thứ tự phát ra (audit rồi
/// thông báo). Enum đóng, không khóa/token/nội dung két;
/// người nhận thông báo chốt ở tầng gọi lúc sự kiện.
#[derive(PartialEq, Eq)]
pub enum RecoveryKeyAttemptEffect {
    RecordAudit {
        source: RecoveryKeyAuditSource,
        kind: RecoveryKeyAttemptAuditKind,
    },
    /// Thông báo khóa tạm đường khóa khôi phục, chỉ ở lần sai
    /// liên tiếp thứ 5 và thứ 9 của một chuỗi sai; `attempt_id`
    /// là lần thử sai gây ra khóa tạm (nguồn thông báo
    /// `NotificationSource::RecoveryKeyAttempt`).
    NotifyRecoveryKeyAttemptLockout {
        attempt_id: RecoveryKeyAttemptId,
        consecutive_failures: u32,
    },
}

/// Admission của một lần thử đang bay: tầng gọi được kiểm khóa
/// cho đúng lần thử này trong khoảng nửa mở
/// `[begun_at, expires_at)` rồi phải ghi kết cục bằng
/// [`AccountRecoveryKeyAttempts::record_outcome`] trước
/// `expires_at`. Admission tự nó không chứng minh khóa đúng
/// và không cấp quyền gì.
///
/// Bất biến một admission = đúng một lần kiểm: admission này
/// gắn với đúng một lần kiểm khóa trên đúng vật liệu trình
/// bày của lần thử `attempt_id` (server sinh bằng CSPRNG,
/// không nhận từ client; idempotency-key client nếu API có
/// phải được server bind với đúng một thao tác trình khóa
/// này). Tầng gọi ghi `record_outcome` ngay sau lần kiểm duy
/// nhất đó trong giao dịch ghi kết cục. Admission trả lại từ
/// `begin_attempt` idempotent chỉ là retry của cùng thao tác
/// trình khóa: cấm kiểm lại khóa khác/nhiều ứng viên, hay
/// kiểm lại sau khi đã có kết cục của lần kiểm duy nhất,
/// trước `record_outcome` — vật liệu trình bày khác là lần
/// thử khác với `attempt_id` khác, đếm riêng.
#[derive(PartialEq, Eq)]
pub struct RecoveryKeyAttemptAdmission {
    pub attempt_id: RecoveryKeyAttemptId,
    pub purpose: RecoveryKeyAttemptPurpose,
    pub recovery_key_version: u64,
    pub begun_at: UnixSeconds,
    pub expires_at: UnixSeconds,
}

/// Lý do một lần `begin_attempt` bị từ chối. `retry_after` chỉ
/// hiển thị cho phiên đã xác thực của chính tài khoản
/// (residual tầng gọi); đường chưa xác thực chỉ nhận
/// `public_code` generic.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RecoveryKeyBeginRejection {
    /// Đang trong cooldown; trình lại được đúng tại
    /// `retry_after` (biên nửa mở).
    Cooldown { retry_after: UnixSeconds },
    /// Đã có một lần thử khác đang bay chưa hết TTL.
    AttemptInProgress,
    /// Phiên bản khóa trình bày không phải phiên bản hiện hành
    /// (khóa đã xoay hoặc phiên bản không tồn tại).
    StaleKeyVersion,
    /// `attempt_id` đã dùng: đang bay với mục đích khác, hoặc
    /// đã có kết cục (kể cả vừa hết TTL trong chính lần gọi
    /// này). Định danh không tái dùng.
    AttemptIdConflict,
}

/// Kết cục `begin_attempt`. `Rejected` vẫn có thể kèm hiệu ứng
/// khi lần gọi quan sát thấy lần thử trước hết TTL và tính lần
/// sai fail-closed: tầng gọi phải ghi bản ghi + hiệu ứng đó
/// trong giao dịch, không rollback. Từ chối thuần có hiệu ứng
/// rỗng và không mutate.
#[derive(PartialEq, Eq)]
pub enum RecoveryKeyBeginOutcome {
    Admitted {
        admission: RecoveryKeyAttemptAdmission,
        effects: Vec<RecoveryKeyAttemptEffect>,
    },
    Rejected {
        reason: RecoveryKeyBeginRejection,
        effects: Vec<RecoveryKeyAttemptEffect>,
    },
}

/// Kết cục `record_outcome`.
#[derive(PartialEq, Eq)]
pub enum RecoveryKeyRecordOutcome {
    /// Kết cục đã ghi; `cooldown_until` là mốc trình lại được
    /// sau lần sai này (`None` khi thành công/reset, bằng mốc
    /// sai khi chưa tới ngưỡng cooldown).
    Recorded {
        consecutive_failures: u32,
        cooldown_until: Option<UnixSeconds>,
        effects: Vec<RecoveryKeyAttemptEffect>,
    },
    /// Ghi lại đúng lần thử cuối với cùng kết cục: không đếm
    /// đôi, không hiệu ứng, không mutate.
    AlreadyRecorded,
    /// Kết cục trình sau khi TTL đã hết: lần thử tính một sai
    /// fail-closed bất kể kết cục trình muộn khai gì.
    ExpiredCountedAsFailure {
        consecutive_failures: u32,
        cooldown_until: Option<UnixSeconds>,
        effects: Vec<RecoveryKeyAttemptEffect>,
    },
}

/// Kết cục `record_rotation`.
#[derive(PartialEq, Eq)]
pub enum RecoveryKeyRotationOutcome {
    /// Đã xoay sang `recovery_key_version` mới, bộ đếm reset.
    /// Hiệu ứng gồm audit xoay khóa, cộng audit/thông báo của
    /// lần sai fail-closed nếu lần thử trước vừa hết TTL trong
    /// chính lần gọi này (phát trước audit xoay).
    Rotated {
        recovery_key_version: u64,
        effects: Vec<RecoveryKeyAttemptEffect>,
    },
    /// Còn lần thử đang bay chưa hết TTL (tối đa 120 giây):
    /// chờ kết cục/hết TTL rồi xoay; không mutate, không hiệu
    /// ứng. Cooldown một mình không bao giờ chặn xoay.
    AttemptInProgress {
        effects: Vec<RecoveryKeyAttemptEffect>,
    },
}

/// Lỗi aggregate. Mọi biến thể cùng một `public_code` generic
/// và cùng thông điệp hiển thị: không oracle phân biệt tài
/// khoản/phiên bản khóa/trạng thái bộ đếm ra ngoài.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum RecoveryKeyAttemptError {
    #[error("recovery key not available")]
    ClockRollback,
    #[error("recovery key not available")]
    InvalidVersion,
    #[error("recovery key not available")]
    InvalidRotation,
    #[error("recovery key not available")]
    UnknownAttempt,
    #[error("recovery key not available")]
    OutcomeConflict,
    #[error("recovery key not available")]
    CounterOverflow,
    #[error("recovery key not available")]
    GenerationExhausted,
    #[error("recovery key not available")]
    SnapshotMismatch,
    #[error("recovery key not available")]
    InvalidRecord,
}

impl RecoveryKeyAttemptError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống
    /// nhau cho mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Lần thử đang bay nội bộ (phiên bản khóa là phiên bản hiện
/// hành của aggregate, không lưu riêng để lệch được).
#[derive(Clone, Copy, PartialEq, Eq)]
struct InFlightAttempt {
    attempt_id: RecoveryKeyAttemptId,
    purpose: RecoveryKeyAttemptPurpose,
    begun_at: UnixSeconds,
}

impl InFlightAttempt {
    fn expires_at(self) -> Option<UnixSeconds> {
        self.begun_at
            .get()
            .checked_add(RECOVERY_KEY_ATTEMPT_TTL_SECS)
            .map(UnixSeconds::new)
    }

    fn is_expired_at(self, now: UnixSeconds) -> bool {
        // Hết TTL khi now >= begun_at + TTL (nửa mở).
        elapsed_at_least(now, self.begun_at, RECOVERY_KEY_ATTEMPT_TTL_SECS)
    }

    /// Admission của lần thử này (mới cấp hoặc trả lại
    /// idempotent): cùng một cách tính `expires_at` cho cả hai
    /// đường, TTL không bao giờ gia hạn.
    fn admission(
        self,
        recovery_key_version: u64,
    ) -> Result<RecoveryKeyAttemptAdmission, RecoveryKeyAttemptError> {
        Ok(RecoveryKeyAttemptAdmission {
            attempt_id: self.attempt_id,
            purpose: self.purpose,
            recovery_key_version,
            begun_at: self.begun_at,
            expires_at: self
                .expires_at()
                .ok_or(RecoveryKeyAttemptError::CounterOverflow)?,
        })
    }
}

/// Lần thử cuối đã ghi kết cục, cho idempotency ghi lại exact.
#[derive(Clone, Copy, PartialEq, Eq)]
struct LastAttempt {
    attempt_id: RecoveryKeyAttemptId,
    outcome: RecoveryKeyAttemptOutcome,
}

/// Toàn bộ trạng thái aggregate dạng `Copy` để mỗi đường ghi
/// tính trạng thái kế tiếp trên bản sao rồi mới commit một
/// lần: lỗi ở bất kỳ bước nào không mutate trạng thái thật.
#[derive(Clone, Copy, PartialEq, Eq)]
struct State {
    account_id: AccountId,
    recovery_key_version: u64,
    consecutive_failures: u32,
    last_failure_at: Option<UnixSeconds>,
    cooldown_until: Option<UnixSeconds>,
    in_flight: Option<InFlightAttempt>,
    last_attempt: Option<LastAttempt>,
    last_event_at: UnixSeconds,
    generation: u64,
}

impl State {
    /// Reset chuỗi sai (thành công/xoay khóa/decay): bộ đếm về
    /// 0, xóa mốc sai/cooldown. Lần thử cuối đã ghi giữ nguyên
    /// cho idempotency.
    fn reset_failure_chain(&mut self) {
        self.consecutive_failures = 0;
        self.last_failure_at = None;
        self.cooldown_until = None;
    }

    /// Decay chuỗi sai tại mốc `at` nếu đã đủ 30 ngày không sai
    /// kể từ lần sai cuối (đúng mốc là đã decay). Trả `true`
    /// khi vừa reset. Không audit cho decay.
    fn decay_if_due(&mut self, at: UnixSeconds) -> bool {
        if self.consecutive_failures > 0
            && let Some(last_failure_at) = self.last_failure_at
            && elapsed_at_least(at, last_failure_at, RECOVERY_KEY_FAILURE_DECAY_SECS)
        {
            self.reset_failure_chain();
            return true;
        }
        false
    }

    /// Tính một lần sai tại mốc sự kiện `failure_at` trên trạng
    /// thái kế tiếp: decay chuỗi cũ tại `failure_at` trước khi
    /// đếm, tăng bộ đếm checked (tràn `u32` là lỗi, không
    /// wrap), nạp cooldown theo lịch exact, ghi lần thử cuối
    /// `Failed`, xóa lần thử đang bay nếu đúng định danh đó.
    /// Trả hiệu ứng audit mang đúng `attempt_id` này (+ thông
    /// báo ở sai 5 và 9, trừ khi lần sai hết TTL được quan sát
    /// tại `observed_at` từ 30 ngày sau `failure_at` trở đi —
    /// chuỗi decay ngay về 0 ở phía gọi, khóa tạm đã qua nên
    /// không thông báo).
    fn apply_failure(
        &mut self,
        attempt_id: RecoveryKeyAttemptId,
        purpose: RecoveryKeyAttemptPurpose,
        failure_at: UnixSeconds,
        observed_at: UnixSeconds,
        attempt_expired: bool,
    ) -> Result<Vec<RecoveryKeyAttemptEffect>, RecoveryKeyAttemptError> {
        self.decay_if_due(failure_at);
        let consecutive_failures = self
            .consecutive_failures
            .checked_add(1)
            .ok_or(RecoveryKeyAttemptError::CounterOverflow)?;
        let cooldown_until = failure_at
            .get()
            .checked_add(cooldown_schedule_secs(consecutive_failures))
            .map(UnixSeconds::new)
            .ok_or(RecoveryKeyAttemptError::CounterOverflow)?;
        self.consecutive_failures = consecutive_failures;
        self.last_failure_at = Some(failure_at);
        self.cooldown_until = Some(cooldown_until);
        self.last_attempt = Some(LastAttempt {
            attempt_id,
            outcome: RecoveryKeyAttemptOutcome::Failed,
        });
        if self
            .in_flight
            .is_some_and(|in_flight| in_flight.attempt_id == attempt_id)
        {
            self.in_flight = None;
        }
        let mut effects = vec![RecoveryKeyAttemptEffect::RecordAudit {
            source: RecoveryKeyAuditSource::Attempt(attempt_id),
            kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                purpose,
                consecutive_failures,
                attempt_expired,
            },
        }];
        let decayed_by_observation =
            elapsed_at_least(observed_at, failure_at, RECOVERY_KEY_FAILURE_DECAY_SECS);
        if (consecutive_failures == RECOVERY_KEY_NOTIFY_FIRST_FAILURES
            || consecutive_failures == RECOVERY_KEY_NOTIFY_SECOND_FAILURES)
            && !decayed_by_observation
        {
            effects.push(RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout {
                attempt_id,
                consecutive_failures,
            });
        }
        Ok(effects)
    }

    /// Quan sát một lần thử đang bay đã hết TTL tại `now`:
    /// tính đúng một sai fail-closed tại mốc hết TTL, decay
    /// ngay nếu quan sát muộn từ 30 ngày sau mốc đó, và ghi
    /// `last_event_at = now`. Dùng chung cho `begin_attempt`
    /// và `record_outcome`; `record_rotation` giữ đường riêng
    /// vì ngoại lệ trần bộ đếm và reset ngay sau đó.
    fn apply_expired_in_flight(
        &mut self,
        in_flight: InFlightAttempt,
        now: UnixSeconds,
    ) -> Result<Vec<RecoveryKeyAttemptEffect>, RecoveryKeyAttemptError> {
        let expired_at = in_flight
            .expires_at()
            .ok_or(RecoveryKeyAttemptError::CounterOverflow)?;
        let effects = self.apply_failure(
            in_flight.attempt_id,
            in_flight.purpose,
            expired_at,
            now,
            true,
        )?;
        self.decay_if_due(now);
        self.last_event_at = now;
        Ok(effects)
    }
}

/// Bản ghi lưu trữ của aggregate. Trường phẳng all-or-none cho
/// lần thử đang bay và lần thử cuối để `rehydrate` kiểm được
/// từng bất biến; không trường khóa/plaintext/digest/IP/
/// thiết bị nào. Không `Clone`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub struct AccountRecoveryKeyAttemptsRecord {
    pub account_id: AccountId,
    pub recovery_key_version: u64,
    pub consecutive_failures: u32,
    pub last_failure_at: Option<UnixSeconds>,
    pub cooldown_until: Option<UnixSeconds>,
    pub in_flight_attempt_id: Option<RecoveryKeyAttemptId>,
    pub in_flight_purpose: Option<RecoveryKeyAttemptPurpose>,
    pub in_flight_begun_at: Option<UnixSeconds>,
    pub last_attempt_id: Option<RecoveryKeyAttemptId>,
    pub last_attempt_outcome: Option<RecoveryKeyAttemptOutcome>,
    pub last_event_at: UnixSeconds,
    pub generation: u64,
}

/// Aggregate giới hạn lần thử khóa khôi phục của một tài
/// khoản. Không `Clone`/`Copy`/`Default`/`Serialize`, không
/// cache qua request: dựng lại từ bản ghi trong giao dịch, ghi
/// CAS `generation` cùng hiệu ứng/audit/outbox.
pub struct AccountRecoveryKeyAttempts {
    state: State,
}

redacted_debug!(
    RecoveryKeyAttemptPurpose,
    RecoveryKeyAttemptOutcome,
    RecoveryKeyAttemptAuditKind,
    RecoveryKeyAuditSource,
    RecoveryKeyAttemptEffect,
    RecoveryKeyAttemptAdmission,
    RecoveryKeyBeginRejection,
    RecoveryKeyBeginOutcome,
    RecoveryKeyRecordOutcome,
    RecoveryKeyRotationOutcome,
    RecoveryKeyAttemptError,
    AccountRecoveryKeyAttemptsRecord,
    AccountRecoveryKeyAttempts
);

impl AccountRecoveryKeyAttempts {
    /// Genesis lười: tầng gọi tạo khi tài khoản lần đầu trình
    /// khóa khôi phục, duy nhất mỗi tài khoản ở CSDL (không nối
    /// bundle tạo tài khoản). `recovery_key_version` phải từ 1;
    /// bộ đếm bắt đầu 0, `generation = 1`.
    #[allow(dead_code)] // chỉ domain test gọi, chưa wiring ngoài crate; gỡ khi có caller production nội bộ hoặc re-widen theo tripwire doc module
    pub(crate) fn create(
        account_id: AccountId,
        recovery_key_version: u64,
        now: UnixSeconds,
    ) -> Result<Self, RecoveryKeyAttemptError> {
        if recovery_key_version == 0 {
            return Err(RecoveryKeyAttemptError::InvalidVersion);
        }
        Ok(Self {
            state: State {
                account_id,
                recovery_key_version,
                consecutive_failures: 0,
                last_failure_at: None,
                cooldown_until: None,
                in_flight: None,
                last_attempt: None,
                last_event_at: now,
                generation: 1,
            },
        })
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.state.account_id
    }

    #[must_use]
    pub const fn recovery_key_version(&self) -> u64 {
        self.state.recovery_key_version
    }

    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.state.consecutive_failures
    }

    /// Mốc trình khóa lại được sau lần sai cuối; `None` khi bộ
    /// đếm đang 0. Chỉ hiển thị cho phiên đã xác thực của chính
    /// tài khoản (residual tầng gọi).
    #[must_use]
    pub const fn cooldown_until(&self) -> Option<UnixSeconds> {
        self.state.cooldown_until
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.state.generation
    }

    /// Commit trạng thái kế tiếp nếu khác trạng thái hiện tại:
    /// `generation` tăng đúng một mỗi mutation, checked — cạn
    /// `generation` là lỗi và không mutate. Trạng thái không
    /// đổi (từ chối thuần/idempotent) không tăng `generation`.
    fn commit(&mut self, next: State) -> Result<(), RecoveryKeyAttemptError> {
        if next == self.state {
            return Ok(());
        }
        let generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(RecoveryKeyAttemptError::GenerationExhausted)?;
        self.state = State { generation, ..next };
        Ok(())
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), RecoveryKeyAttemptError> {
        if now < self.state.last_event_at {
            return Err(RecoveryKeyAttemptError::ClockRollback);
        }
        Ok(())
    }

    /// Bắt đầu một lần trình khóa. Thứ tự kiểm cố định: đồng hồ
    /// lùi → phiên bản khóa cũ (không mutate, kể cả khi lần thử
    /// trước đã hết TTL — lần sai fail-closed chờ lần gọi đúng
    /// phiên bản quan sát) → lần thử đang bay chưa hết TTL
    /// (idempotent cùng định danh + mục đích, xung đột khác mục
    /// đích, `AttemptInProgress` cho định danh khác; không
    /// mutate) → quan sát hết TTL tính một sai fail-closed →
    /// định danh đã có kết cục là xung đột → decay 30 ngày →
    /// cooldown → admission mới. Mutation nào cũng tăng
    /// `generation` đúng một lần cho cả lần gọi.
    pub fn begin_attempt(
        &mut self,
        attempt_id: RecoveryKeyAttemptId,
        purpose: RecoveryKeyAttemptPurpose,
        recovery_key_version: u64,
        now: UnixSeconds,
    ) -> Result<RecoveryKeyBeginOutcome, RecoveryKeyAttemptError> {
        self.check_clock(now)?;
        if recovery_key_version != self.state.recovery_key_version {
            return Ok(RecoveryKeyBeginOutcome::Rejected {
                reason: RecoveryKeyBeginRejection::StaleKeyVersion,
                effects: Vec::new(),
            });
        }
        let mut next = self.state;
        let mut effects = Vec::new();
        if let Some(in_flight) = next.in_flight {
            if !in_flight.is_expired_at(now) {
                if in_flight.attempt_id == attempt_id {
                    if in_flight.purpose == purpose {
                        // Idempotent: đúng admission cũ, không
                        // gia hạn TTL, không mutate.
                        return Ok(RecoveryKeyBeginOutcome::Admitted {
                            admission: in_flight.admission(recovery_key_version)?,
                            effects,
                        });
                    }
                    return Ok(RecoveryKeyBeginOutcome::Rejected {
                        reason: RecoveryKeyBeginRejection::AttemptIdConflict,
                        effects,
                    });
                }
                return Ok(RecoveryKeyBeginOutcome::Rejected {
                    reason: RecoveryKeyBeginRejection::AttemptInProgress,
                    effects,
                });
            }
            // Hết TTL chưa kết cục: tính đúng một sai tại mốc
            // hết TTL, fail-closed, trước mọi xét duyệt tiếp;
            // hiệu ứng mang định danh lần thử trước này. Quan
            // sát muộn từ 30 ngày sau mốc hết TTL thì chuỗi vừa
            // đếm decay ngay về 0 và không thông báo khóa tạm.
            effects = next.apply_expired_in_flight(in_flight, now)?;
        }
        if next
            .last_attempt
            .is_some_and(|last| last.attempt_id == attempt_id)
        {
            // Định danh đã có kết cục (kể cả vừa hết TTL ở trên):
            // không tái dùng. Hiệu ứng hết TTL nếu có vẫn phải
            // ghi cùng giao dịch.
            self.commit(next)?;
            return Ok(RecoveryKeyBeginOutcome::Rejected {
                reason: RecoveryKeyBeginRejection::AttemptIdConflict,
                effects,
            });
        }
        // Decay: 30 ngày không sai kể từ lần sai cuối reset bộ
        // đếm trước khi xét cooldown (đúng mốc decay là đã
        // reset). Không audit cho decay.
        next.decay_if_due(now);
        if let Some(cooldown_until) = next.cooldown_until
            && now < cooldown_until
        {
            self.commit(next)?;
            return Ok(RecoveryKeyBeginOutcome::Rejected {
                reason: RecoveryKeyBeginRejection::Cooldown {
                    retry_after: cooldown_until,
                },
                effects,
            });
        }
        let in_flight = InFlightAttempt {
            attempt_id,
            purpose,
            begun_at: now,
        };
        let admission = in_flight.admission(recovery_key_version)?;
        next.in_flight = Some(in_flight);
        next.last_event_at = now;
        self.commit(next)?;
        Ok(RecoveryKeyBeginOutcome::Admitted { admission, effects })
    }

    /// Ghi kết cục một lần thử đang bay. Decay xét tại `now`
    /// trước khi đếm kết cục trong TTL (bắt đầu trước mốc
    /// decay, ghi sai sau mốc decay thì đếm lại từ 1; ghi đúng
    /// sau mốc decay là thành công bộ đếm 0 không audit).
    /// Kết cục trình sau TTL tính một sai fail-closed bất kể
    /// khai gì (`ExpiredCountedAsFailure`); quan sát muộn từ
    /// 30 ngày sau mốc hết TTL thì chuỗi decay ngay về 0,
    /// không thông báo khóa tạm và kết cục trả bộ đếm 0. Ghi
    /// lại đúng lần thử cuối
    /// cùng kết cục là `AlreadyRecorded`, khác kết cục là
    /// `OutcomeConflict`, định danh không phải đang bay/lần
    /// cuối là `UnknownAttempt` (tầng gọi khử trùng lặp vĩnh
    /// viễn A-B-A); mọi lỗi không mutate/không hiệu ứng.
    pub fn record_outcome(
        &mut self,
        attempt_id: RecoveryKeyAttemptId,
        outcome: RecoveryKeyAttemptOutcome,
        now: UnixSeconds,
    ) -> Result<RecoveryKeyRecordOutcome, RecoveryKeyAttemptError> {
        self.check_clock(now)?;
        let mut next = self.state;
        if let Some(in_flight) = next.in_flight
            && in_flight.attempt_id == attempt_id
        {
            if in_flight.is_expired_at(now) {
                let effects = next.apply_expired_in_flight(in_flight, now)?;
                let consecutive_failures = next.consecutive_failures;
                let cooldown_until = next.cooldown_until;
                self.commit(next)?;
                return Ok(RecoveryKeyRecordOutcome::ExpiredCountedAsFailure {
                    consecutive_failures,
                    cooldown_until,
                    effects,
                });
            }
            let effects = match outcome {
                RecoveryKeyAttemptOutcome::Succeeded => {
                    next.decay_if_due(now);
                    let previous = next.consecutive_failures;
                    next.reset_failure_chain();
                    next.in_flight = None;
                    next.last_attempt = Some(LastAttempt {
                        attempt_id,
                        outcome,
                    });
                    if previous > 0 {
                        vec![RecoveryKeyAttemptEffect::RecordAudit {
                            source: RecoveryKeyAuditSource::Attempt(attempt_id),
                            kind: RecoveryKeyAttemptAuditKind::AttemptSucceededAfterFailures {
                                purpose: in_flight.purpose,
                                previous_consecutive_failures: previous,
                            },
                        }]
                    } else {
                        Vec::new()
                    }
                }
                RecoveryKeyAttemptOutcome::Failed => {
                    next.apply_failure(attempt_id, in_flight.purpose, now, now, false)?
                }
            };
            next.last_event_at = now;
            let consecutive_failures = next.consecutive_failures;
            let cooldown_until = next.cooldown_until;
            self.commit(next)?;
            return Ok(RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                cooldown_until,
                effects,
            });
        }
        if let Some(last) = next.last_attempt
            && last.attempt_id == attempt_id
        {
            if last.outcome == outcome {
                return Ok(RecoveryKeyRecordOutcome::AlreadyRecorded);
            }
            return Err(RecoveryKeyAttemptError::OutcomeConflict);
        }
        Err(RecoveryKeyAttemptError::UnknownAttempt)
    }

    /// Ghi xoay khóa sang đúng `version + 1` (xoay bằng mật
    /// khẩu két đi được trong cooldown; cooldown không chặn
    /// đường này) và reset bộ đếm. `operation_id` là định danh
    /// tường minh của đúng ý định xoay này, mang vào audit
    /// `KeyRotated` (hợp đồng sinh/khử trùng lặp/tiêu hao ở
    /// doc module). Nhảy phiên bản, lùi hoặc giữ nguyên là
    /// `InvalidRotation` không mutate — thử lại exact lần xoay
    /// đã ghi do sổ khử trùng lặp tầng gọi trả kết cục, domain
    /// không nhận lại. Còn lần thử đang bay chưa hết TTL thì
    /// `AttemptInProgress` (tối đa 120 giây); lần thử đã hết
    /// TTL tính một sai fail-closed trước khi xoay, hiệu ứng
    /// của nó (mang `attempt_id` lần thử đó) phát trước audit
    /// xoay khóa (mang `operation_id`). `operation_id` trùng
    /// UUID thô với lần thử đang bay/lần thử cuối còn hiện
    /// diện là `InvalidRotation` không mutate/không hiệu ứng
    /// (kể cả khi lần thử đang bay đã hết TTL: lần sai
    /// fail-closed chưa bị tiêu hao, tầng gọi sinh
    /// `operation_id` mới rồi trình lại) — hai entry audit
    /// khác kind không bao giờ chung một UUID. Ngoại lệ trần
    /// bộ đếm:
    /// chuỗi đang ở `u32::MAX` và lần thử hết TTL chưa decay
    /// tại mốc hết TTL thì xoay bỏ qua việc đếm lần sai hết
    /// TTL đó (không audit/thông báo cho nó, lần thử vẫn ghi
    /// là lần cuối `Failed`) rồi reset — tràn bộ đếm không bao
    /// giờ khóa vĩnh viễn đường xoay.
    pub fn record_rotation(
        &mut self,
        operation_id: RecoveryKeyRotationOperationId,
        new_recovery_key_version: u64,
        now: UnixSeconds,
    ) -> Result<RecoveryKeyRotationOutcome, RecoveryKeyAttemptError> {
        self.check_clock(now)?;
        // UUID thô của thao tác xoay không được trùng lần thử
        // đang bay/lần thử cuối còn hiện diện: audit xoay khóa
        // và audit lần thử đó sẽ chung một UUID cho hai entry
        // khác kind. Kiểm trước mọi mutation (kể cả quan sát
        // hết TTL) để từ chối không tiêu hao lần sai
        // fail-closed; định danh cũ hơn domain không giữ do sổ
        // khử trùng lặp tầng gọi chặn (doc module).
        let operation_uuid = operation_id.as_uuid();
        if self
            .state
            .in_flight
            .is_some_and(|attempt| attempt.attempt_id.as_uuid() == operation_uuid)
            || self
                .state
                .last_attempt
                .is_some_and(|attempt| attempt.attempt_id.as_uuid() == operation_uuid)
        {
            return Err(RecoveryKeyAttemptError::InvalidRotation);
        }
        let expected = self
            .state
            .recovery_key_version
            .checked_add(1)
            .ok_or(RecoveryKeyAttemptError::InvalidRotation)?;
        if new_recovery_key_version != expected {
            return Err(RecoveryKeyAttemptError::InvalidRotation);
        }
        let mut next = self.state;
        let mut effects = Vec::new();
        if let Some(in_flight) = next.in_flight {
            if !in_flight.is_expired_at(now) {
                return Ok(RecoveryKeyRotationOutcome::AttemptInProgress { effects });
            }
            let expired_at = in_flight
                .expires_at()
                .ok_or(RecoveryKeyAttemptError::CounterOverflow)?;
            // Trần bộ đếm: xoay reset bỏ qua tràn của lần sai
            // hết TTL (xem doc hàm), không khóa vĩnh viễn.
            let mut probe = next;
            probe.decay_if_due(expired_at);
            if probe.consecutive_failures == u32::MAX {
                next.in_flight = None;
                next.last_attempt = Some(LastAttempt {
                    attempt_id: in_flight.attempt_id,
                    outcome: RecoveryKeyAttemptOutcome::Failed,
                });
            } else {
                effects = next.apply_failure(
                    in_flight.attempt_id,
                    in_flight.purpose,
                    expired_at,
                    now,
                    true,
                )?;
            }
        }
        next.reset_failure_chain();
        next.recovery_key_version = new_recovery_key_version;
        next.last_event_at = now;
        effects.push(RecoveryKeyAttemptEffect::RecordAudit {
            source: RecoveryKeyAuditSource::Rotation(operation_id),
            kind: RecoveryKeyAttemptAuditKind::KeyRotated {
                recovery_key_version: new_recovery_key_version,
            },
        });
        self.commit(next)?;
        Ok(RecoveryKeyRotationOutcome::Rotated {
            recovery_key_version: new_recovery_key_version,
            effects,
        })
    }

    /// Ảnh chụp lưu trữ hiện tại; tầng gọi ghi CAS `generation`
    /// trong cùng giao dịch với hiệu ứng.
    #[must_use]
    pub fn to_record(&self) -> AccountRecoveryKeyAttemptsRecord {
        AccountRecoveryKeyAttemptsRecord {
            account_id: self.state.account_id,
            recovery_key_version: self.state.recovery_key_version,
            consecutive_failures: self.state.consecutive_failures,
            last_failure_at: self.state.last_failure_at,
            cooldown_until: self.state.cooldown_until,
            in_flight_attempt_id: self.state.in_flight.map(|attempt| attempt.attempt_id),
            in_flight_purpose: self.state.in_flight.map(|attempt| attempt.purpose),
            in_flight_begun_at: self.state.in_flight.map(|attempt| attempt.begun_at),
            last_attempt_id: self.state.last_attempt.map(|attempt| attempt.attempt_id),
            last_attempt_outcome: self.state.last_attempt.map(|attempt| attempt.outcome),
            last_event_at: self.state.last_event_at,
            generation: self.state.generation,
        }
    }

    /// Dựng lại từ bản ghi, đối chiếu `expected_account_id` độc
    /// lập từ CSDL/server. Fail-closed, không tự sửa: phiên bản
    /// khóa từ 1, `generation` từ 1; `generation == 1` là đúng
    /// genesis rỗng (bộ đếm 0, không mốc sai/cooldown, không
    /// lần thử đang bay/lần thử cuối — phiên bản khóa genesis
    /// lười có thể là bất kỳ phiên bản hiện hành nào nên
    /// phiên bản không cho sàn `generation`); bộ đếm 0 khi và
    /// chỉ khi không mốc sai/cooldown; bộ đếm dương đòi
    /// `cooldown_until == last_failure_at +
    /// schedule(consecutive_failures)` exact (lệch một giây là
    /// từ chối), mốc sai không sau sự kiện cuối và lần thử cuối
    /// là `Failed`; lần thử đang bay/lần thử cuối all-or-none,
    /// lần thử đang bay đòi `begun_at == last_event_at` exact
    /// (admission là mutation cuối, mọi mutation sau đều ghi
    /// kết cục/xoay và xóa lần đang bay), không trước mốc sai/
    /// cooldown (admission không bao giờ cấp trong cooldown),
    /// hai định danh khác nhau; sàn `generation` khả thi: mỗi
    /// lần sai trong chuỗi hiện tại cần một admission riêng và
    /// lần sai cuối cần một mutation quan sát riêng (quan sát
    /// hết TTL có thể trùng admission kế tiếp) nên bộ đếm dương
    /// đòi `generation >= consecutive_failures + 2`. Bộ đếm 0
    /// đang bay kèm lần cuối `Failed` đòi ít nhất 3, không
    /// phải 4: một mutation duy nhất từ genesis chỉ tạo được
    /// lần đang bay hoặc xoay, không tạo cả hai trục, nên sàn
    /// dưới là 3; và 3 đạt được bằng đường gộp
    /// begin-after-expire decay muộn lần đầu — `create`
    /// (generation 1) → `begin_attempt(F)` tại `t0`
    /// (generation 2) → `begin_attempt(A)` tại
    /// `t0 + 120 + 2592000` tính lần sai hết TTL của `F` tại
    /// `t0 + 120`, decay ngay chuỗi vừa đếm về 0 vì mốc quan
    /// sát đúng 30 ngày sau mốc hết TTL, rồi admission `A`
    /// trong cùng mutation (generation 3, bộ đếm 0, đang bay
    /// `A`, lần cuối `(F, Failed)`). Bộ đếm 0 đang bay kèm
    /// lần cuối `Succeeded` đòi ít nhất 4: lần cuối thành
    /// công chỉ sinh từ `record_outcome(Succeeded)`, đường đó
    /// cần admission của chính lần thử đó rồi một mutation
    /// ghi kết cục riêng và xóa lần đang bay, nên lần đang
    /// bay hiện tại cần thêm một admission nữa sau đó
    /// (genesis 1 + admission + ghi kết cục + admission =
    /// 4); không đường gộp nào tạo lần cuối `Succeeded` kèm
    /// lần đang bay trong một mutation (begin-after-expire
    /// tạo lần cuối `Failed`, xoay giữ nguyên lần cuối và
    /// không để lần đang bay). Chỉ lần cuối đã ghi đòi ít
    /// nhất 3, chỉ đang bay đòi ít nhất 2. Tràn số học khi
    /// kiểm cũng là từ chối.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountRecoveryKeyAttemptsRecord,
        expected_account_id: AccountId,
    ) -> Result<Self, RecoveryKeyAttemptError> {
        if record.account_id != expected_account_id {
            return Err(RecoveryKeyAttemptError::SnapshotMismatch);
        }
        let invalid = RecoveryKeyAttemptError::InvalidRecord;
        if record.recovery_key_version == 0 || record.generation == 0 {
            return Err(invalid);
        }
        match (
            record.consecutive_failures,
            record.last_failure_at,
            record.cooldown_until,
        ) {
            (0, None, None) => {}
            (failures, Some(last_failure_at), Some(cooldown_until)) if failures > 0 => {
                let expected_cooldown = last_failure_at
                    .get()
                    .checked_add(cooldown_schedule_secs(failures))
                    .map(UnixSeconds::new)
                    .ok_or(invalid)?;
                if cooldown_until != expected_cooldown || last_failure_at > record.last_event_at {
                    return Err(invalid);
                }
            }
            _ => return Err(invalid),
        }
        let in_flight = match (
            record.in_flight_attempt_id,
            record.in_flight_purpose,
            record.in_flight_begun_at,
        ) {
            (None, None, None) => None,
            (Some(attempt_id), Some(purpose), Some(begun_at)) => {
                if begun_at != record.last_event_at
                    || record
                        .last_failure_at
                        .is_some_and(|last_failure_at| begun_at < last_failure_at)
                    || record
                        .cooldown_until
                        .is_some_and(|cooldown_until| begun_at < cooldown_until)
                    || begun_at
                        .get()
                        .checked_add(RECOVERY_KEY_ATTEMPT_TTL_SECS)
                        .is_none()
                {
                    return Err(invalid);
                }
                Some(InFlightAttempt {
                    attempt_id,
                    purpose,
                    begun_at,
                })
            }
            _ => return Err(invalid),
        };
        let last_attempt = match (record.last_attempt_id, record.last_attempt_outcome) {
            (None, None) => None,
            (Some(attempt_id), Some(outcome)) => Some(LastAttempt {
                attempt_id,
                outcome,
            }),
            _ => return Err(invalid),
        };
        if in_flight.is_some_and(|attempt| {
            last_attempt.is_some_and(|last| last.attempt_id == attempt.attempt_id)
        }) {
            return Err(invalid);
        }
        // Bộ đếm dương chỉ sinh từ một lần sai đã ghi (kể cả hết
        // TTL): lần thử cuối bắt buộc là lần sai đó.
        if record.consecutive_failures > 0
            && !last_attempt.is_some_and(|last| last.outcome == RecoveryKeyAttemptOutcome::Failed)
        {
            return Err(invalid);
        }
        // Genesis generation 1 là đúng trạng thái rỗng của
        // `create`: chưa mutation nào nên không trục nào khác
        // được mang dấu vết.
        if record.generation == 1
            && (record.consecutive_failures != 0
                || record.last_failure_at.is_some()
                || record.cooldown_until.is_some()
                || in_flight.is_some()
                || last_attempt.is_some())
        {
            return Err(invalid);
        }
        // Sàn generation khả thi (chứng minh ở doc hàm): chuỗi
        // sai dương cần mỗi lần sai một admission + một mutation
        // quan sát lần sai cuối; đang bay kèm lần cuối `Failed`
        // ở bộ đếm 0 đạt sàn 3 bằng begin-after-expire decay
        // muộn gộp quan sát hết TTL + admission vào một
        // mutation, còn lần cuối `Succeeded` cần
        // admission/kết cục/admission nên sàn 4; chỉ lần cuối
        // đã ghi cần admission + kết cục. Phiên bản khóa không
        // cho sàn vì genesis lười bắt đầu ở phiên bản hiện
        // hành bất kỳ.
        // Bảng exact từng tổ hợp trục (gương `CASE` sàn
        // generation ở CSDL): match exhaustive nên không phụ
        // thuộc thứ tự nhánh như chuỗi if-else, nơi nhánh
        // `Failed` sàn 3 phải đứng trước nhánh đang bay kèm
        // lần cuối generic sàn 4.
        let generation_floor = match (
            record.consecutive_failures,
            in_flight.is_some(),
            last_attempt.map(|last| last.outcome),
        ) {
            (failures @ 1..=u32::MAX, _, _) => u64::from(failures) + 2,
            (0, true, Some(RecoveryKeyAttemptOutcome::Failed)) => 3,
            (0, true, Some(RecoveryKeyAttemptOutcome::Succeeded)) => 4,
            (0, true, None) => 2,
            (0, false, Some(_)) => 3,
            (0, false, None) => 1,
        };
        if record.generation < generation_floor {
            return Err(invalid);
        }
        Ok(Self {
            state: State {
                account_id: record.account_id,
                recovery_key_version: record.recovery_key_version,
                consecutive_failures: record.consecutive_failures,
                last_failure_at: record.last_failure_at,
                cooldown_until: record.cooldown_until,
                in_flight,
                last_attempt,
                last_event_at: record.last_event_at,
                generation: record.generation,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> AccountId {
        AccountId::from_uuid(uuid::Uuid::from_u128(0xacc0)).unwrap()
    }

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }

    fn fresh(now: i64) -> AccountRecoveryKeyAttempts {
        AccountRecoveryKeyAttempts::create(account(), 1, at(now)).unwrap()
    }

    /// Begin + ghi một lần sai tại `now`, trả hiệu ứng của lần
    /// ghi. Panic nếu không được admission/ghi — helper cho
    /// các test lịch/reset.
    fn fail_once(
        aggregate: &mut AccountRecoveryKeyAttempts,
        purpose: RecoveryKeyAttemptPurpose,
        now: i64,
    ) -> Vec<RecoveryKeyAttemptEffect> {
        fail_once_id(aggregate, purpose, now, RecoveryKeyAttemptId::new())
    }

    fn fail_once_id(
        aggregate: &mut AccountRecoveryKeyAttempts,
        purpose: RecoveryKeyAttemptPurpose,
        now: i64,
        attempt_id: RecoveryKeyAttemptId,
    ) -> Vec<RecoveryKeyAttemptEffect> {
        let version = aggregate.recovery_key_version();
        match aggregate
            .begin_attempt(attempt_id, purpose, version, at(now))
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => {
                panic!("begin at {now} unexpectedly rejected")
            }
        }
        match aggregate
            .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Failed, at(now))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded { effects, .. } => effects,
            _ => panic!("record failure at {now} unexpectedly not recorded"),
        }
    }

    /// Đưa bộ đếm tới đúng `failures` lần sai liên tiếp, tôn
    /// trọng cooldown giữa các lần; trả mốc lần sai cuối.
    fn drive_failures(
        aggregate: &mut AccountRecoveryKeyAttempts,
        failures: u32,
        start: i64,
    ) -> i64 {
        let mut now = start;
        for _ in 0..failures {
            fail_once(aggregate, RecoveryKeyAttemptPurpose::EnrollDevice, now);
            if let Some(cooldown_until) = aggregate.cooldown_until() {
                now = cooldown_until.get();
            }
        }
        aggregate
            .to_record()
            .last_failure_at
            .map_or(start, UnixSeconds::get)
    }

    fn notify_count(effects: &[RecoveryKeyAttemptEffect]) -> usize {
        effects
            .iter()
            .filter(|effect| {
                matches!(
                    effect,
                    RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout { .. }
                )
            })
            .count()
    }

    #[test]
    fn schedule_exact_from_fourth_to_tenth_failure() {
        // Lịch exact: sai 1–4 cooldown 0, 5→900, 6→3.600,
        // 7→14.400, 8→43.200, 9→86.400, 10→86.400 (trần nạp
        // lại). Thông báo chỉ ở sai 5 và 9, audit mọi lần sai.
        let expected = [0_i64, 0, 0, 0, 900, 3_600, 14_400, 43_200, 86_400, 86_400];
        let mut aggregate = fresh(1_000);
        let mut now = 1_000_i64;
        for (index, cooldown) in expected.iter().enumerate() {
            let failures = u32::try_from(index).unwrap() + 1;
            let attempt_id = RecoveryKeyAttemptId::new();
            let effects = fail_once_id(
                &mut aggregate,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                now,
                attempt_id,
            );
            assert_eq!(aggregate.consecutive_failures(), failures);
            assert_eq!(
                aggregate.cooldown_until(),
                Some(at(now + cooldown)),
                "failure {failures}"
            );
            assert_eq!(
                effects.first(),
                Some(&RecoveryKeyAttemptEffect::RecordAudit {
                    source: RecoveryKeyAuditSource::Attempt(attempt_id),
                    kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                        purpose: RecoveryKeyAttemptPurpose::EnrollDevice,
                        consecutive_failures: failures,
                        attempt_expired: false,
                    },
                }),
                "failure {failures}"
            );
            let expected_notify = usize::from(failures == 5 || failures == 9);
            assert_eq!(
                notify_count(&effects),
                expected_notify,
                "failure {failures}"
            );
            if expected_notify == 1 {
                assert_eq!(
                    effects.last(),
                    Some(&RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout {
                        attempt_id,
                        consecutive_failures: failures,
                    }),
                    "failure {failures}"
                );
            }
            assert_eq!(effects.len(), 1 + expected_notify, "failure {failures}");
            now += cooldown;
        }
        assert_eq!(RECOVERY_KEY_COOLDOWN_MAX_FAILURES, 9);
    }

    #[test]
    fn g4_cooldown_each_deadline_and_next_second() {
        for (count, wait) in [
            (5, 900),
            (6, 3600),
            (7, 14400),
            (8, 43200),
            (9, 86400),
            (10, 86400),
        ] {
            for offset in [-1, 0, 1] {
                let mut state = fresh(0);
                let deadline = drive_failures(&mut state, count, 0) + wait;
                let before = state.to_record();
                let now = deadline + offset;
                let result = state
                    .begin_attempt(
                        RecoveryKeyAttemptId::new(),
                        RecoveryKeyAttemptPurpose::VerifyCheck,
                        1,
                        at(now),
                    )
                    .unwrap();
                match result {
                    RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                        assert_eq!(offset, -1);
                        assert_eq!(
                            reason,
                            RecoveryKeyBeginRejection::Cooldown {
                                retry_after: at(deadline)
                            }
                        );
                        assert!(effects.is_empty());
                        assert_eq!(state.to_record(), before);
                    }
                    RecoveryKeyBeginOutcome::Admitted { admission, effects } => {
                        assert!(offset >= 0);
                        assert_eq!(admission.begun_at, at(now));
                        assert_eq!(admission.expires_at, at(now + 120));
                        assert!(effects.is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn cooldown_half_open_boundary_and_rejection_no_mutate() {
        let mut aggregate = fresh(0);
        let last_failure = drive_failures(&mut aggregate, 5, 0);
        let cooldown_until = aggregate.cooldown_until().unwrap();
        assert_eq!(cooldown_until, at(last_failure + 900));
        let before = aggregate.to_record();
        // Một giây trước biên: từ chối, retry_after exact,
        // không mutate, không hiệu ứng.
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(cooldown_until.get() - 1),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                assert_eq!(
                    reason,
                    RecoveryKeyBeginRejection::Cooldown {
                        retry_after: cooldown_until
                    }
                );
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("admitted in cooldown"),
        }
        assert_eq!(aggregate.to_record(), before);
        // Đúng biên cooldown_until: được admission (nửa mở).
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                cooldown_until,
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { admission, effects } => {
                assert_eq!(admission.begun_at, cooldown_until);
                assert_eq!(admission.expires_at, at(cooldown_until.get() + 120));
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("rejected at boundary"),
        }
    }

    #[test]
    fn cap_reloads_24h_on_every_further_failure() {
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 9, 0);
        for failures in 10..=12_u32 {
            let begin_at = aggregate.cooldown_until().unwrap().get();
            let effects = fail_once(
                &mut aggregate,
                RecoveryKeyAttemptPurpose::PromotePrimary,
                begin_at,
            );
            assert_eq!(aggregate.consecutive_failures(), failures);
            assert_eq!(aggregate.cooldown_until(), Some(at(begin_at + 86_400)));
            assert_eq!(notify_count(&effects), 0, "failure {failures}");
        }
    }

    #[test]
    fn success_resets_at_every_rung_and_audits_only_after_failures() {
        for failures in 0..=9_u32 {
            let mut aggregate = fresh(0);
            let mut now = 0_i64;
            if failures > 0 {
                drive_failures(&mut aggregate, failures, 0);
                now = aggregate.cooldown_until().unwrap().get();
            }
            let attempt_id = RecoveryKeyAttemptId::new();
            match aggregate
                .begin_attempt(
                    attempt_id,
                    RecoveryKeyAttemptPurpose::Reauthentication,
                    1,
                    at(now),
                )
                .unwrap()
            {
                RecoveryKeyBeginOutcome::Admitted { .. } => {}
                RecoveryKeyBeginOutcome::Rejected { .. } => {
                    panic!("begin rejected at rung {failures}")
                }
            }
            match aggregate
                .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Succeeded, at(now))
                .unwrap()
            {
                RecoveryKeyRecordOutcome::Recorded {
                    consecutive_failures,
                    cooldown_until,
                    effects,
                } => {
                    assert_eq!(consecutive_failures, 0);
                    assert_eq!(cooldown_until, None);
                    if failures == 0 {
                        assert!(effects.is_empty());
                    } else {
                        assert_eq!(
                            effects,
                            vec![RecoveryKeyAttemptEffect::RecordAudit {
                                source: RecoveryKeyAuditSource::Attempt(attempt_id),
                                kind: RecoveryKeyAttemptAuditKind::AttemptSucceededAfterFailures {
                                    purpose: RecoveryKeyAttemptPurpose::Reauthentication,
                                    previous_consecutive_failures: failures,
                                },
                            }]
                        );
                    }
                }
                _ => panic!("success not recorded at rung {failures}"),
            }
            assert_eq!(aggregate.consecutive_failures(), 0);
            // Sau reset, lần sai kế tiếp đếm lại từ 1, không chờ.
            fail_once(
                &mut aggregate,
                RecoveryKeyAttemptPurpose::Reauthentication,
                now,
            );
            assert_eq!(aggregate.consecutive_failures(), 1);
            assert_eq!(aggregate.cooldown_until(), Some(at(now)));
        }
    }

    #[test]
    fn rotation_in_cooldown_resets_and_old_version_is_stale() {
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 5, 0);
        let in_cooldown = aggregate.to_record().last_failure_at.unwrap().get() + 1;
        assert!(at(in_cooldown) < aggregate.cooldown_until().unwrap());
        // Xoay bằng mật khẩu két đi được trong cooldown.
        let operation_id = RecoveryKeyRotationOperationId::new();
        match aggregate
            .record_rotation(operation_id, 2, at(in_cooldown))
            .unwrap()
        {
            RecoveryKeyRotationOutcome::Rotated {
                recovery_key_version,
                effects,
            } => {
                assert_eq!(recovery_key_version, 2);
                assert_eq!(
                    effects,
                    vec![RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Rotation(operation_id),
                        kind: RecoveryKeyAttemptAuditKind::KeyRotated {
                            recovery_key_version: 2,
                        },
                    }]
                );
            }
            RecoveryKeyRotationOutcome::AttemptInProgress { .. } => {
                panic!("rotation blocked in cooldown")
            }
        }
        assert_eq!(aggregate.consecutive_failures(), 0);
        assert_eq!(aggregate.cooldown_until(), None);
        // Phiên bản cũ stale, không mutate/không hiệu ứng.
        let before = aggregate.to_record();
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(in_cooldown),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                assert_eq!(reason, RecoveryKeyBeginRejection::StaleKeyVersion);
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("stale version admitted"),
        }
        assert_eq!(aggregate.to_record(), before);
        // Phiên bản mới trình được ngay, không chờ cooldown cũ.
        fail_once(
            &mut aggregate,
            RecoveryKeyAttemptPurpose::EnrollDevice,
            in_cooldown,
        );
        assert_eq!(aggregate.consecutive_failures(), 1);
    }

    #[test]
    fn rotation_jump_back_or_same_rejected_no_mutate() {
        let mut aggregate = fresh(100);
        for invalid in [0_u64, 1, 3, u64::MAX] {
            let before = aggregate.to_record();
            assert_eq!(
                aggregate
                    .record_rotation(RecoveryKeyRotationOperationId::new(), invalid, at(100))
                    .unwrap_err(),
                RecoveryKeyAttemptError::InvalidRotation,
                "version {invalid}"
            );
            assert_eq!(aggregate.to_record(), before);
        }
        // Phiên bản cực đại không xoay tiếp được (checked).
        let mut maxed = AccountRecoveryKeyAttempts::create(account(), u64::MAX, at(0)).unwrap();
        assert_eq!(
            maxed
                .record_rotation(RecoveryKeyRotationOperationId::new(), 0, at(0))
                .unwrap_err(),
            RecoveryKeyAttemptError::InvalidRotation
        );
    }

    #[test]
    fn decay_exactly_thirty_days_after_last_failure() {
        // Một giây trước mốc decay: bộ đếm còn nguyên, sai tiếp
        // là lần 6.
        let mut aggregate = fresh(0);
        let last_failure = drive_failures(&mut aggregate, 5, 0);
        let before_decay = last_failure + 2_592_000 - 1;
        fail_once(
            &mut aggregate,
            RecoveryKeyAttemptPurpose::VerifyCheck,
            before_decay,
        );
        assert_eq!(aggregate.consecutive_failures(), 6);

        // Đúng mốc decay: bộ đếm reset trước admission, sai
        // tiếp đếm lại từ 1 và không audit decay.
        let mut aggregate = fresh(0);
        let last_failure = drive_failures(&mut aggregate, 5, 0);
        let decay_at = last_failure + 2_592_000;
        let attempt_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(decay_at),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { effects, .. } => {
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("rejected at decay"),
        }
        assert_eq!(aggregate.consecutive_failures(), 0);
        assert_eq!(aggregate.cooldown_until(), None);
        match aggregate
            .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Failed, at(decay_at))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                ..
            } => assert_eq!(consecutive_failures, 1),
            _ => panic!("failure after decay not recorded"),
        }
    }

    #[test]
    fn second_in_flight_rejected_and_idempotent_begin_no_mutate() {
        let mut aggregate = fresh(1_000);
        let attempt_id = RecoveryKeyAttemptId::new();
        let admission = match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(1_000),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { admission, effects } => {
                assert!(effects.is_empty());
                admission
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("first begin rejected"),
        };
        assert_eq!(admission.expires_at, at(1_120));
        let before = aggregate.to_record();
        // Lần thử thứ hai khác định danh: từ chối không mutate.
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::PromotePrimary,
                1,
                at(1_060),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                assert_eq!(reason, RecoveryKeyBeginRejection::AttemptInProgress);
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("second admitted"),
        }
        assert_eq!(aggregate.to_record(), before);
        // Cùng định danh + mục đích: đúng admission cũ, TTL
        // không gia hạn, không mutate.
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(1_119),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted {
                admission: again,
                effects,
            } => {
                assert_eq!(again, admission);
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("idempotent rejected"),
        }
        assert_eq!(aggregate.to_record(), before);
        // Cùng định danh khác mục đích: xung đột, không mutate.
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(1_119),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                assert_eq!(reason, RecoveryKeyBeginRejection::AttemptIdConflict);
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("conflict admitted"),
        }
        assert_eq!(aggregate.to_record(), before);
    }

    #[test]
    fn idempotent_record_and_outcome_conflict() {
        let mut aggregate = fresh(0);
        let attempt_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Failed, at(10))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                ..
            } => assert_eq!(consecutive_failures, 1),
            _ => panic!("failure not recorded"),
        }
        let before = aggregate.to_record();
        // Ghi lại cùng kết cục: AlreadyRecorded, không đếm đôi.
        assert_eq!(
            aggregate
                .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Failed, at(11))
                .unwrap(),
            RecoveryKeyRecordOutcome::AlreadyRecorded
        );
        assert_eq!(aggregate.to_record(), before);
        // Khác kết cục: xung đột, không mutate.
        assert_eq!(
            aggregate
                .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Succeeded, at(11))
                .unwrap_err(),
            RecoveryKeyAttemptError::OutcomeConflict
        );
        assert_eq!(aggregate.to_record(), before);
        // Định danh lạ: UnknownAttempt, không mutate.
        assert_eq!(
            aggregate
                .record_outcome(
                    RecoveryKeyAttemptId::new(),
                    RecoveryKeyAttemptOutcome::Failed,
                    at(11),
                )
                .unwrap_err(),
            RecoveryKeyAttemptError::UnknownAttempt
        );
        assert_eq!(aggregate.to_record(), before);
        // Tái dùng định danh đã có kết cục cho lần thử mới:
        // xung đột, không mutate.
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(11),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                assert_eq!(reason, RecoveryKeyBeginRejection::AttemptIdConflict);
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("reuse admitted"),
        }
        assert_eq!(aggregate.to_record(), before);
    }

    #[test]
    fn ttl_expiry_counts_exactly_one_failure() {
        let mut aggregate = fresh(0);
        let attempt_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        // Trước hết TTL vẫn đang bay.
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(119),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, .. } => {
                assert_eq!(reason, RecoveryKeyBeginRejection::AttemptInProgress);
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("admitted before TTL"),
        }
        // Đúng mốc hết TTL: lần begin kế quan sát, tính một sai
        // tại mốc hết hạn (120) rồi admission lần mới.
        let next_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(next_id, RecoveryKeyAttemptPurpose::VerifyCheck, 1, at(120))
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { effects, .. } => {
                assert_eq!(
                    effects,
                    vec![RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Attempt(attempt_id),
                        kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                            purpose: RecoveryKeyAttemptPurpose::EnrollDevice,
                            consecutive_failures: 1,
                            attempt_expired: true,
                        },
                    }]
                );
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("rejected after TTL"),
        }
        assert_eq!(aggregate.consecutive_failures(), 1);
        assert_eq!(aggregate.to_record().last_failure_at, Some(at(120)));
        // Quan sát lặp/kết cục muộn của lần hết hạn không đếm
        // đôi: Failed là AlreadyRecorded, Succeeded xung đột.
        assert_eq!(
            aggregate
                .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Failed, at(121))
                .unwrap(),
            RecoveryKeyRecordOutcome::AlreadyRecorded
        );
        assert_eq!(
            aggregate
                .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Succeeded, at(121))
                .unwrap_err(),
            RecoveryKeyAttemptError::OutcomeConflict
        );
        assert_eq!(aggregate.consecutive_failures(), 1);
        // Lần thử mới ghi đúng vẫn reset bình thường.
        match aggregate
            .record_outcome(next_id, RecoveryKeyAttemptOutcome::Succeeded, at(122))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                ..
            } => assert_eq!(consecutive_failures, 0),
            _ => panic!("success not recorded"),
        }
    }

    #[test]
    fn late_outcome_after_ttl_counts_failure_even_if_succeeded() {
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let attempt_id = RecoveryKeyAttemptId::new();
        let begun = aggregate.to_record().last_failure_at.unwrap().get();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::PromotePrimary,
                1,
                at(begun),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        // Khai thành công sau TTL: vẫn tính sai thứ 5 tại mốc
        // hết hạn, cooldown 900 từ mốc đó, thông báo khóa tạm.
        match aggregate
            .record_outcome(
                attempt_id,
                RecoveryKeyAttemptOutcome::Succeeded,
                at(begun + 500),
            )
            .unwrap()
        {
            RecoveryKeyRecordOutcome::ExpiredCountedAsFailure {
                consecutive_failures,
                cooldown_until,
                effects,
            } => {
                assert_eq!(consecutive_failures, 5);
                assert_eq!(cooldown_until, Some(at(begun + 120 + 900)));
                assert_eq!(notify_count(&effects), 1);
                assert_eq!(
                    effects.first(),
                    Some(&RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Attempt(attempt_id),
                        kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                            purpose: RecoveryKeyAttemptPurpose::PromotePrimary,
                            consecutive_failures: 5,
                            attempt_expired: true,
                        },
                    })
                );
            }
            _ => panic!("late outcome not counted as failure"),
        }
    }

    #[test]
    fn expiry_observed_by_begin_carries_effects_into_cooldown_rejection() {
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let begun = aggregate.to_record().last_failure_at.unwrap().get();
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(begun),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        // Begin kế đúng mốc hết TTL: sai thứ 5 nạp cooldown nên
        // lần trình mới bị chặn, nhưng hiệu ứng audit + thông
        // báo của lần sai fail-closed đi kèm kết cục.
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(begun + 120),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                assert_eq!(
                    reason,
                    RecoveryKeyBeginRejection::Cooldown {
                        retry_after: at(begun + 120 + 900)
                    }
                );
                assert_eq!(effects.len(), 2);
                assert_eq!(notify_count(&effects), 1);
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("admitted in cooldown"),
        }
        assert_eq!(aggregate.consecutive_failures(), 5);
    }

    #[test]
    fn all_purposes_share_one_counter() {
        let purposes = [
            RecoveryKeyAttemptPurpose::EnrollDevice,
            RecoveryKeyAttemptPurpose::PromotePrimary,
            RecoveryKeyAttemptPurpose::Reauthentication,
            RecoveryKeyAttemptPurpose::EmailChangeLostOld,
            RecoveryKeyAttemptPurpose::RotateRecoveryKey,
            RecoveryKeyAttemptPurpose::VerifyCheck,
        ];
        let mut aggregate = fresh(0);
        let mut now = 0_i64;
        for (index, purpose) in purposes.iter().enumerate() {
            let effects = fail_once(&mut aggregate, *purpose, now);
            let failures = u32::try_from(index).unwrap() + 1;
            assert_eq!(aggregate.consecutive_failures(), failures);
            // Lần sai thứ 5 (mục đích RotateRecoveryKey) nạp
            // cooldown chung: mục đích kế cũng phải chờ.
            if failures == 5 {
                assert_eq!(aggregate.cooldown_until(), Some(at(now + 900)));
                assert_eq!(notify_count(&effects), 1);
                match aggregate
                    .begin_attempt(
                        RecoveryKeyAttemptId::new(),
                        RecoveryKeyAttemptPurpose::VerifyCheck,
                        1,
                        at(now + 1),
                    )
                    .unwrap()
                {
                    RecoveryKeyBeginOutcome::Rejected { reason, .. } => {
                        assert_eq!(
                            reason,
                            RecoveryKeyBeginRejection::Cooldown {
                                retry_after: at(now + 900)
                            }
                        );
                    }
                    RecoveryKeyBeginOutcome::Admitted { .. } => {
                        panic!("other purpose bypassed cooldown")
                    }
                }
                now += 900;
            }
        }
        assert_eq!(aggregate.consecutive_failures(), 6);
    }

    #[test]
    fn rotation_waits_for_in_flight_then_counts_expiry_first() {
        let mut aggregate = fresh(0);
        let attempt_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::RotateRecoveryKey,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        let before = aggregate.to_record();
        let operation_id = RecoveryKeyRotationOperationId::new();
        match aggregate.record_rotation(operation_id, 2, at(60)).unwrap() {
            RecoveryKeyRotationOutcome::AttemptInProgress { effects } => {
                assert!(effects.is_empty());
            }
            RecoveryKeyRotationOutcome::Rotated { .. } => {
                panic!("rotated while in flight")
            }
        }
        assert_eq!(aggregate.to_record(), before);
        // Sau TTL: sai fail-closed phát trước audit xoay, bộ
        // đếm reset bởi xoay. Cùng operation_id trình lại được
        // vì AttemptInProgress không tiêu hao; hai audit mang
        // hai định danh khác nhau (attempt vs operation).
        match aggregate.record_rotation(operation_id, 2, at(120)).unwrap() {
            RecoveryKeyRotationOutcome::Rotated { effects, .. } => {
                assert_eq!(effects.len(), 2);
                assert_eq!(
                    effects.first(),
                    Some(&RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Attempt(attempt_id),
                        kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                            purpose: RecoveryKeyAttemptPurpose::RotateRecoveryKey,
                            consecutive_failures: 1,
                            attempt_expired: true,
                        },
                    })
                );
                assert_eq!(
                    effects.last(),
                    Some(&RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Rotation(operation_id),
                        kind: RecoveryKeyAttemptAuditKind::KeyRotated {
                            recovery_key_version: 2,
                        },
                    })
                );
            }
            RecoveryKeyRotationOutcome::AttemptInProgress { .. } => {
                panic!("rotation blocked after TTL")
            }
        }
        assert_eq!(aggregate.consecutive_failures(), 0);
        assert_eq!(aggregate.recovery_key_version(), 2);
    }

    #[test]
    fn rotation_operation_id_reusing_attempt_uuid_rejected_no_mutate() {
        // operation_id trùng UUID thô lần thử đang bay: từ chối
        // ngay cả khi chưa hết TTL (không phải AttemptInProgress
        // chờ trình lại cùng định danh), không mutate.
        let mut aggregate = fresh(0);
        let attempt_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::RotateRecoveryKey,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        let colliding = RecoveryKeyRotationOperationId::from_uuid(attempt_id.as_uuid()).unwrap();
        let before = aggregate.to_record();
        assert_eq!(
            aggregate.record_rotation(colliding, 2, at(60)).unwrap_err(),
            RecoveryKeyAttemptError::InvalidRotation
        );
        assert_eq!(aggregate.to_record(), before);
        // Đã hết TTL cũng từ chối trước khi đếm lần sai
        // fail-closed: không mutate, lần sai chưa bị tiêu hao —
        // operation_id mới trình lại tại cùng mốc xoay được và
        // đếm hết TTL trước như thường.
        assert_eq!(
            aggregate
                .record_rotation(colliding, 2, at(120))
                .unwrap_err(),
            RecoveryKeyAttemptError::InvalidRotation
        );
        assert_eq!(aggregate.to_record(), before);
        match aggregate
            .record_rotation(RecoveryKeyRotationOperationId::new(), 2, at(120))
            .unwrap()
        {
            RecoveryKeyRotationOutcome::Rotated { effects, .. } => {
                assert_eq!(effects.len(), 2);
            }
            RecoveryKeyRotationOutcome::AttemptInProgress { .. } => {
                panic!("rotation blocked after TTL")
            }
        }

        // operation_id trùng UUID thô lần thử cuối đã ghi:
        // từ chối không mutate, operation_id mới xoay được.
        let mut aggregate = fresh(0);
        let attempt_id = RecoveryKeyAttemptId::new();
        fail_once_id(
            &mut aggregate,
            RecoveryKeyAttemptPurpose::EnrollDevice,
            0,
            attempt_id,
        );
        let colliding = RecoveryKeyRotationOperationId::from_uuid(attempt_id.as_uuid()).unwrap();
        let before = aggregate.to_record();
        assert_eq!(
            aggregate.record_rotation(colliding, 2, at(0)).unwrap_err(),
            RecoveryKeyAttemptError::InvalidRotation
        );
        assert_eq!(aggregate.to_record(), before);
        match aggregate
            .record_rotation(RecoveryKeyRotationOperationId::new(), 2, at(0))
            .unwrap()
        {
            RecoveryKeyRotationOutcome::Rotated { .. } => {}
            RecoveryKeyRotationOutcome::AttemptInProgress { .. } => {
                panic!("rotation blocked by last attempt")
            }
        }
        assert_eq!(aggregate.recovery_key_version(), 2);
    }

    #[test]
    fn clock_rollback_rejected_everywhere_no_mutate() {
        let mut aggregate = fresh(1_000);
        fail_once(
            &mut aggregate,
            RecoveryKeyAttemptPurpose::EnrollDevice,
            1_000,
        );
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .begin_attempt(
                    RecoveryKeyAttemptId::new(),
                    RecoveryKeyAttemptPurpose::EnrollDevice,
                    1,
                    at(999),
                )
                .unwrap_err(),
            RecoveryKeyAttemptError::ClockRollback
        );
        assert_eq!(
            aggregate
                .record_outcome(
                    RecoveryKeyAttemptId::new(),
                    RecoveryKeyAttemptOutcome::Failed,
                    at(999),
                )
                .unwrap_err(),
            RecoveryKeyAttemptError::ClockRollback
        );
        assert_eq!(
            aggregate
                .record_rotation(RecoveryKeyRotationOperationId::new(), 2, at(999))
                .unwrap_err(),
            RecoveryKeyAttemptError::ClockRollback
        );
        assert_eq!(aggregate.to_record(), before);
    }

    #[test]
    fn create_rejects_version_zero_and_genesis_state() {
        assert_eq!(
            AccountRecoveryKeyAttempts::create(account(), 0, at(0)).unwrap_err(),
            RecoveryKeyAttemptError::InvalidVersion
        );
        let aggregate = fresh(42);
        assert_eq!(aggregate.account_id(), account());
        assert_eq!(aggregate.recovery_key_version(), 1);
        assert_eq!(aggregate.consecutive_failures(), 0);
        assert_eq!(aggregate.cooldown_until(), None);
        assert_eq!(aggregate.generation(), 1);
    }

    #[test]
    fn generation_increments_once_per_mutation_only() {
        let mut aggregate = fresh(0);
        assert_eq!(aggregate.generation(), 1);
        let attempt_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        assert_eq!(aggregate.generation(), 2);
        // Idempotent/từ chối thuần không tăng generation.
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(1),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("idempotent rejected"),
        }
        assert_eq!(aggregate.generation(), 2);
        match aggregate
            .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Failed, at(2))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded { .. } => {}
            _ => panic!("failure not recorded"),
        }
        assert_eq!(aggregate.generation(), 3);
        assert_eq!(
            aggregate
                .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Failed, at(3))
                .unwrap(),
            RecoveryKeyRecordOutcome::AlreadyRecorded
        );
        assert_eq!(aggregate.generation(), 3);
    }

    /// Bản ghi hợp lệ có đủ mọi trục: sai 5, cooldown exact,
    /// một lần thử đang bay sau cooldown, lần cuối Failed.
    fn valid_record() -> AccountRecoveryKeyAttemptsRecord {
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 5, 0);
        let begin_at = aggregate.cooldown_until().unwrap().get();
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(begin_at),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        aggregate.to_record()
    }

    #[test]
    fn rehydrate_round_trip_and_each_invariant_broken() {
        let record = valid_record();
        let rebuilt = AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap();
        assert_eq!(rebuilt.consecutive_failures(), 5);
        assert_eq!(rebuilt.recovery_key_version(), 1);
        // Round-trip: bản ghi của aggregate dựng lại dựng lại
        // được tiếp và giữ nguyên mọi trục.
        let rebuilt_record = rebuilt.to_record();
        let rebuilt_again =
            AccountRecoveryKeyAttempts::rehydrate(rebuilt_record, account()).unwrap();
        assert_eq!(rebuilt_again.to_record(), rebuilt.to_record());

        // Sai tài khoản kỳ vọng.
        let other = AccountId::from_uuid(uuid::Uuid::from_u128(0xbeef)).unwrap();
        assert_eq!(
            AccountRecoveryKeyAttempts::rehydrate(valid_record(), other).unwrap_err(),
            RecoveryKeyAttemptError::SnapshotMismatch
        );

        type MutateRecord = Box<dyn Fn(&mut AccountRecoveryKeyAttemptsRecord)>;
        let cases: Vec<(&str, MutateRecord)> = vec![
            ("version zero", Box::new(|r| r.recovery_key_version = 0)),
            ("generation zero", Box::new(|r| r.generation = 0)),
            (
                "zero failures with failure stamp",
                Box::new(|r| r.consecutive_failures = 0),
            ),
            (
                "failures without cooldown",
                Box::new(|r| r.cooldown_until = None),
            ),
            (
                "failures without last failure",
                Box::new(|r| r.last_failure_at = None),
            ),
            (
                "cooldown one second late",
                Box::new(|r| {
                    r.cooldown_until = r.cooldown_until.map(|t| at(t.get() + 1));
                }),
            ),
            (
                "cooldown one second early",
                Box::new(|r| {
                    r.cooldown_until = r.cooldown_until.map(|t| at(t.get() - 1));
                }),
            ),
            (
                "schedule mismatch for count",
                Box::new(|r| r.consecutive_failures = 6),
            ),
            (
                "last failure after last event",
                Box::new(|r| {
                    r.last_event_at = at(r.last_failure_at.unwrap().get() - 1);
                    r.in_flight_begun_at = Some(r.last_event_at);
                }),
            ),
            (
                "in-flight id only",
                Box::new(|r| {
                    r.in_flight_purpose = None;
                    r.in_flight_begun_at = None;
                }),
            ),
            (
                "in-flight purpose only",
                Box::new(|r| {
                    r.in_flight_attempt_id = None;
                    r.in_flight_begun_at = None;
                }),
            ),
            (
                "in-flight begun only",
                Box::new(|r| {
                    r.in_flight_attempt_id = None;
                    r.in_flight_purpose = None;
                }),
            ),
            (
                "in-flight begun after last event",
                Box::new(|r| {
                    r.in_flight_begun_at = Some(at(r.last_event_at.get() + 1));
                }),
            ),
            (
                "in-flight begun in cooldown",
                Box::new(|r| {
                    r.in_flight_begun_at = Some(at(r.cooldown_until.unwrap().get() - 1));
                    r.last_event_at = r.in_flight_begun_at.unwrap();
                }),
            ),
            (
                "in-flight begun before last event",
                Box::new(|r| {
                    r.last_event_at = at(r.in_flight_begun_at.unwrap().get() + 1);
                }),
            ),
            ("generation one with traces", Box::new(|r| r.generation = 1)),
            (
                "generation below failure floor",
                Box::new(|r| r.generation = 6),
            ),
            ("last id only", Box::new(|r| r.last_attempt_outcome = None)),
            ("last outcome only", Box::new(|r| r.last_attempt_id = None)),
            (
                "last id equals in-flight id",
                Box::new(|r| r.last_attempt_id = r.in_flight_attempt_id),
            ),
            (
                "failures but last succeeded",
                Box::new(|r| {
                    r.last_attempt_outcome = Some(RecoveryKeyAttemptOutcome::Succeeded);
                }),
            ),
            (
                "failures but no last attempt",
                Box::new(|r| {
                    r.last_attempt_id = None;
                    r.last_attempt_outcome = None;
                }),
            ),
        ];
        for (name, mutate) in cases {
            let mut record = valid_record();
            mutate(&mut record);
            assert_eq!(
                AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap_err(),
                RecoveryKeyAttemptError::InvalidRecord,
                "case: {name}"
            );
        }
    }

    #[test]
    fn counter_overflow_and_generation_exhausted_no_wrap_no_mutate() {
        // Bộ đếm u32::MAX với cooldown trần exact: sai tiếp là
        // lỗi tràn, không wrap về 0, lần thử vẫn đang bay để
        // ghi thành công reset được.
        let last_attempt_id = RecoveryKeyAttemptId::new();
        let record = AccountRecoveryKeyAttemptsRecord {
            account_id: account(),
            recovery_key_version: 1,
            consecutive_failures: u32::MAX,
            last_failure_at: Some(at(0)),
            cooldown_until: Some(at(86_400)),
            in_flight_attempt_id: None,
            in_flight_purpose: None,
            in_flight_begun_at: None,
            last_attempt_id: Some(last_attempt_id),
            last_attempt_outcome: Some(RecoveryKeyAttemptOutcome::Failed),
            last_event_at: at(0),
            generation: u64::from(u32::MAX) + 2,
        };
        let mut aggregate = AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap();
        let attempt_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(86_400),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Failed, at(86_400))
                .unwrap_err(),
            RecoveryKeyAttemptError::CounterOverflow
        );
        assert_eq!(aggregate.to_record(), before);
        match aggregate
            .record_outcome(attempt_id, RecoveryKeyAttemptOutcome::Succeeded, at(86_400))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                ..
            } => assert_eq!(consecutive_failures, 0),
            _ => panic!("success after overflow not recorded"),
        }

        // Generation cực đại: mutation kế bị từ chối, không
        // wrap, không mutate.
        let mut record = valid_record();
        record.generation = u64::MAX;
        record.in_flight_attempt_id = None;
        record.in_flight_purpose = None;
        record.in_flight_begun_at = None;
        let begin_at = record.cooldown_until.unwrap().get();
        record.last_event_at = at(begin_at);
        let mut aggregate = AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap();
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .begin_attempt(
                    RecoveryKeyAttemptId::new(),
                    RecoveryKeyAttemptPurpose::VerifyCheck,
                    1,
                    at(begin_at),
                )
                .unwrap_err(),
            RecoveryKeyAttemptError::GenerationExhausted
        );
        assert_eq!(aggregate.to_record(), before);
    }

    #[test]
    fn debug_redacted_and_public_code_generic() {
        let mut aggregate = fresh(0);
        let attempt_id = RecoveryKeyAttemptId::new();
        let admission = match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { admission, .. } => admission,
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        };
        for rendered in [
            format!("{aggregate:?}"),
            format!("{:?}", aggregate.to_record()),
            format!("{admission:?}"),
            format!("{:?}", RecoveryKeyAttemptPurpose::EnrollDevice),
            format!(
                "{:?}",
                RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout {
                    attempt_id,
                    consecutive_failures: 5,
                }
            ),
            format!("{:?}", RecoveryKeyAttemptError::ClockRollback),
        ] {
            assert!(rendered.contains("{ .. }"), "{rendered}");
            assert!(!rendered.contains(&account().to_string()), "{rendered}");
            assert!(!rendered.contains(&attempt_id.to_string()), "{rendered}");
        }
        for error in [
            RecoveryKeyAttemptError::ClockRollback,
            RecoveryKeyAttemptError::InvalidVersion,
            RecoveryKeyAttemptError::InvalidRotation,
            RecoveryKeyAttemptError::UnknownAttempt,
            RecoveryKeyAttemptError::OutcomeConflict,
            RecoveryKeyAttemptError::CounterOverflow,
            RecoveryKeyAttemptError::GenerationExhausted,
            RecoveryKeyAttemptError::SnapshotMismatch,
            RecoveryKeyAttemptError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "recovery_key.not_available");
            assert_eq!(error.to_string(), "recovery key not available");
        }
    }

    #[test]
    fn decay_at_outcome_and_late_expiry_observation_boundaries() {
        // Begin trước mốc decay, ghi Failed sau mốc decay còn
        // trong TTL: reset trước khi đếm, đếm lại 1, không
        // thành 6 + cooldown.
        let mut aggregate = fresh(0);
        let last_failure = drive_failures(&mut aggregate, 5, 0);
        let decay_at = last_failure + 2_592_000;
        let attempt_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(decay_at - 60),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .record_outcome(
                attempt_id,
                RecoveryKeyAttemptOutcome::Failed,
                at(decay_at + 30),
            )
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                cooldown_until,
                effects,
            } => {
                assert_eq!(consecutive_failures, 1);
                assert_eq!(cooldown_until, Some(at(decay_at + 30)));
                assert_eq!(
                    effects,
                    vec![RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Attempt(attempt_id),
                        kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                            purpose: RecoveryKeyAttemptPurpose::VerifyCheck,
                            consecutive_failures: 1,
                            attempt_expired: false,
                        },
                    }]
                );
            }
            _ => panic!("failure after decay not recorded"),
        }
        // Ghi đúng sau mốc decay: thành công bộ đếm 0, không
        // audit thành công sau sai.
        let mut aggregate = fresh(0);
        let last_failure = drive_failures(&mut aggregate, 5, 0);
        let decay_at = last_failure + 2_592_000;
        let attempt_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                attempt_id,
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(decay_at - 60),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .record_outcome(
                attempt_id,
                RecoveryKeyAttemptOutcome::Succeeded,
                at(decay_at + 30),
            )
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                effects,
                ..
            } => {
                assert_eq!(consecutive_failures, 0);
                assert!(effects.is_empty());
            }
            _ => panic!("success after decay not recorded"),
        }

        // Hết TTL quan sát một giây trước mốc decay của lần sai
        // hết TTL: sai thứ 5 vẫn thông báo khóa tạm, chuỗi còn 5.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(120 + 2_592_000 - 1),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { effects, .. } => {
                assert_eq!(notify_count(&effects), 1);
                assert_eq!(
                    effects.last(),
                    Some(&RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout {
                        attempt_id: expired_id,
                        consecutive_failures: 5,
                    })
                );
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        assert_eq!(aggregate.consecutive_failures(), 5);

        // Đúng mốc decay của lần sai hết TTL: audit sai thứ 5
        // vẫn phát, không thông báo, chuỗi decay ngay về 0.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(120 + 2_592_000),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { effects, .. } => {
                assert_eq!(
                    effects,
                    vec![RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Attempt(expired_id),
                        kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                            purpose: RecoveryKeyAttemptPurpose::EnrollDevice,
                            consecutive_failures: 5,
                            attempt_expired: true,
                        },
                    }]
                );
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        assert_eq!(aggregate.consecutive_failures(), 0);
        assert_eq!(aggregate.cooldown_until(), None);

        // Kết cục muộn quan sát đúng mốc decay: tính sai
        // fail-closed trong audit nhưng kết cục trả bộ đếm 0.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .record_outcome(
                expired_id,
                RecoveryKeyAttemptOutcome::Succeeded,
                at(120 + 2_592_000),
            )
            .unwrap()
        {
            RecoveryKeyRecordOutcome::ExpiredCountedAsFailure {
                consecutive_failures,
                cooldown_until,
                effects,
            } => {
                assert_eq!(consecutive_failures, 0);
                assert_eq!(cooldown_until, None);
                assert_eq!(effects.len(), 1);
                assert_eq!(notify_count(&effects), 0);
            }
            _ => panic!("late outcome not counted as failure"),
        }

        // Mốc hết TTL tự nó sau mốc decay của chuỗi cũ: decay
        // trước khi đếm lần sai hết TTL, đếm lại 1.
        let mut aggregate = fresh(0);
        let last_failure = drive_failures(&mut aggregate, 5, 0);
        let decay_at = last_failure + 2_592_000;
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(decay_at - 60),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(decay_at + 60),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { effects, .. } => {
                assert_eq!(
                    effects,
                    vec![RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Attempt(expired_id),
                        kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                            purpose: RecoveryKeyAttemptPurpose::VerifyCheck,
                            consecutive_failures: 1,
                            attempt_expired: true,
                        },
                    }]
                );
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        assert_eq!(aggregate.consecutive_failures(), 1);
    }

    #[test]
    fn rehydrate_rejects_genesis_traces_and_generation_floor() {
        // Genesis generation 1 ở phiên bản hiện hành bất kỳ là
        // hợp lệ khi đúng rỗng.
        let genesis = AccountRecoveryKeyAttemptsRecord {
            account_id: account(),
            recovery_key_version: 999,
            consecutive_failures: 0,
            last_failure_at: None,
            cooldown_until: None,
            in_flight_attempt_id: None,
            in_flight_purpose: None,
            in_flight_begun_at: None,
            last_attempt_id: None,
            last_attempt_outcome: None,
            last_event_at: at(42),
            generation: 1,
        };
        assert!(AccountRecoveryKeyAttempts::rehydrate(genesis, account()).is_ok());
        // Generation 1 mang lần thử đang bay hoặc lần cuối đã
        // ghi là bất khả thi.
        for mutate in [
            |r: &mut AccountRecoveryKeyAttemptsRecord| {
                r.in_flight_attempt_id = Some(RecoveryKeyAttemptId::new());
                r.in_flight_purpose = Some(RecoveryKeyAttemptPurpose::VerifyCheck);
                r.in_flight_begun_at = Some(at(42));
            },
            |r: &mut AccountRecoveryKeyAttemptsRecord| {
                r.last_attempt_id = Some(RecoveryKeyAttemptId::new());
                r.last_attempt_outcome = Some(RecoveryKeyAttemptOutcome::Succeeded);
            },
        ] {
            let mut record = AccountRecoveryKeyAttemptsRecord {
                account_id: account(),
                recovery_key_version: 1,
                consecutive_failures: 0,
                last_failure_at: None,
                cooldown_until: None,
                in_flight_attempt_id: None,
                in_flight_purpose: None,
                in_flight_begun_at: None,
                last_attempt_id: None,
                last_attempt_outcome: None,
                last_event_at: at(42),
                generation: 1,
            };
            mutate(&mut record);
            assert_eq!(
                AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap_err(),
                RecoveryKeyAttemptError::InvalidRecord
            );
        }
        // Sàn generation: chỉ lần cuối đã ghi cần 3; đang bay
        // kèm lần cuối `Failed` ở bộ đếm 0 cần 3 (đường gộp
        // begin-after-expire decay muộn, xem regression dưới),
        // kèm lần cuối `Succeeded` cần 4.
        let mut aggregate = fresh(0);
        fail_once(&mut aggregate, RecoveryKeyAttemptPurpose::EnrollDevice, 0);
        let mut record = aggregate.to_record();
        record.generation = 2;
        assert_eq!(
            AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap_err(),
            RecoveryKeyAttemptError::InvalidRecord
        );
        let chain_zero_record = |outcome: RecoveryKeyAttemptOutcome, generation: u64| {
            let mut record = valid_record();
            record.consecutive_failures = 0;
            record.last_failure_at = None;
            record.cooldown_until = None;
            record.last_attempt_outcome = Some(outcome);
            record.generation = generation;
            record
        };
        assert_eq!(
            AccountRecoveryKeyAttempts::rehydrate(
                chain_zero_record(RecoveryKeyAttemptOutcome::Failed, 2),
                account(),
            )
            .unwrap_err(),
            RecoveryKeyAttemptError::InvalidRecord
        );
        assert!(
            AccountRecoveryKeyAttempts::rehydrate(
                chain_zero_record(RecoveryKeyAttemptOutcome::Failed, 3),
                account(),
            )
            .is_ok()
        );
        assert_eq!(
            AccountRecoveryKeyAttempts::rehydrate(
                chain_zero_record(RecoveryKeyAttemptOutcome::Succeeded, 3),
                account(),
            )
            .unwrap_err(),
            RecoveryKeyAttemptError::InvalidRecord
        );
        assert!(
            AccountRecoveryKeyAttempts::rehydrate(
                chain_zero_record(RecoveryKeyAttemptOutcome::Succeeded, 4),
                account(),
            )
            .is_ok()
        );
    }

    #[test]
    fn begin_after_expire_late_decay_first_time_generation_three_rehydrates() {
        // Regression sàn generation: begin-after-expire decay
        // muộn lần đầu gộp quan sát hết TTL của F + decay về 0
        // + admission A vào một mutation, nên trạng thái hợp
        // lệ ở generation 3 (bộ đếm 0, đang bay A, lần cuối
        // `(F, Failed)`) phải dựng lại được, không bị sàn 4
        // loại oan.
        let mut aggregate = fresh(0);
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(expired_id, RecoveryKeyAttemptPurpose::VerifyCheck, 1, at(0))
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin F rejected"),
        }
        assert_eq!(aggregate.generation(), 2);
        let admitted_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                admitted_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(120 + 2_592_000),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { admission, effects } => {
                assert_eq!(admission.attempt_id, admitted_id);
                assert_eq!(
                    effects,
                    vec![RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Attempt(expired_id),
                        kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                            purpose: RecoveryKeyAttemptPurpose::VerifyCheck,
                            consecutive_failures: 1,
                            attempt_expired: true,
                        },
                    }]
                );
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin A rejected"),
        }
        assert_eq!(aggregate.generation(), 3);
        assert_eq!(aggregate.consecutive_failures(), 0);
        let record = aggregate.to_record();
        assert_eq!(record.in_flight_attempt_id, Some(admitted_id));
        assert_eq!(record.last_attempt_id, Some(expired_id));
        assert_eq!(
            record.last_attempt_outcome,
            Some(RecoveryKeyAttemptOutcome::Failed)
        );
        let rebuilt = AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap();
        assert_eq!(rebuilt.to_record(), aggregate.to_record());
    }

    #[test]
    fn rotation_escapes_counter_ceiling_with_expired_in_flight() {
        let expired_id = RecoveryKeyAttemptId::new();
        let record = AccountRecoveryKeyAttemptsRecord {
            account_id: account(),
            recovery_key_version: 1,
            consecutive_failures: u32::MAX,
            last_failure_at: Some(at(0)),
            cooldown_until: Some(at(86_400)),
            in_flight_attempt_id: Some(expired_id),
            in_flight_purpose: Some(RecoveryKeyAttemptPurpose::RotateRecoveryKey),
            in_flight_begun_at: Some(at(86_400)),
            last_attempt_id: Some(RecoveryKeyAttemptId::new()),
            last_attempt_outcome: Some(RecoveryKeyAttemptOutcome::Failed),
            last_event_at: at(86_400),
            generation: u64::from(u32::MAX) + 2,
        };
        let mut aggregate = AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap();
        // Begin quan sát hết TTL ở trần bộ đếm tràn, không mutate.
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .begin_attempt(
                    RecoveryKeyAttemptId::new(),
                    RecoveryKeyAttemptPurpose::EnrollDevice,
                    1,
                    at(86_520),
                )
                .unwrap_err(),
            RecoveryKeyAttemptError::CounterOverflow
        );
        assert_eq!(aggregate.to_record(), before);
        // Xoay bỏ qua tràn lần sai hết TTL và reset: không khóa
        // vĩnh viễn, chỉ audit xoay mang operation_id.
        let operation_id = RecoveryKeyRotationOperationId::new();
        match aggregate
            .record_rotation(operation_id, 2, at(86_520))
            .unwrap()
        {
            RecoveryKeyRotationOutcome::Rotated {
                recovery_key_version,
                effects,
            } => {
                assert_eq!(recovery_key_version, 2);
                assert_eq!(
                    effects,
                    vec![RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Rotation(operation_id),
                        kind: RecoveryKeyAttemptAuditKind::KeyRotated {
                            recovery_key_version: 2,
                        },
                    }]
                );
            }
            RecoveryKeyRotationOutcome::AttemptInProgress { .. } => {
                panic!("rotation locked at counter ceiling")
            }
        }
        assert_eq!(aggregate.consecutive_failures(), 0);
        assert_eq!(
            aggregate
                .record_outcome(expired_id, RecoveryKeyAttemptOutcome::Failed, at(86_520))
                .unwrap(),
            RecoveryKeyRecordOutcome::AlreadyRecorded
        );
    }

    #[test]
    fn effects_append_audit_and_enqueue_notification_for_real() {
        use crate::account_audit_log::{
            AccountAuditActor, AccountAuditKind, AccountAuditLog, AccountAuditLogPolicy,
            AccountAuditOutcome, AccountAuditSource, AccountAuditSubject,
            VerifiedAccountAuditAppendAssertion,
        };
        use crate::ids::{
            AccountCreationOperationId, DeviceId, EmailIdentityId, NotificationDeliveryId,
        };
        use crate::notification_delivery::{
            NotificationContext, NotificationDelivery, NotificationDeliveryError,
            NotificationDeliveryPolicy, NotificationKind, NotificationPriority,
            NotificationRecipient, NotificationSource, VerifiedNotificationEnqueueAssertion,
        };

        let device_id = DeviceId::new();
        let mut log =
            AccountAuditLog::create(account(), AccountAuditLogPolicy::cto(), at(0)).unwrap();
        let genesis = VerifiedAccountAuditAppendAssertion::from_server_verification(
            account(),
            AccountAuditSource::Genesis(AccountCreationOperationId::new()),
            AccountAuditKind::AccountCreated,
            AccountAuditActor::Account {
                device_id: Some(device_id),
            },
            AccountAuditSubject::Device(device_id),
            at(0),
        );
        assert!(matches!(
            log.append(genesis, at(0)).unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        let append_effect = |log: &mut AccountAuditLog,
                             effect: &RecoveryKeyAttemptEffect,
                             actor: AccountAuditActor,
                             occurred_at: i64| {
            let RecoveryKeyAttemptEffect::RecordAudit { source, kind } = effect else {
                panic!("expected audit effect");
            };
            let source = match source {
                RecoveryKeyAuditSource::Attempt(attempt_id) => {
                    AccountAuditSource::RecoveryKeyAttempt(*attempt_id)
                }
                RecoveryKeyAuditSource::Rotation(operation_id) => {
                    AccountAuditSource::RecoveryKeyRotation(*operation_id)
                }
            };
            let assertion = VerifiedAccountAuditAppendAssertion::from_server_verification(
                account(),
                source,
                AccountAuditKind::RecoveryKeyAttempt(*kind),
                actor,
                AccountAuditSubject::None,
                at(occurred_at),
            );
            assert!(matches!(
                log.append(assertion, at(occurred_at)).unwrap(),
                AccountAuditOutcome::Applied { .. }
            ));
        };

        // Sai thứ 5: audit + thông báo cùng mang đúng attempt_id.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let fifth_id = RecoveryKeyAttemptId::new();
        let effects = fail_once_id(
            &mut aggregate,
            RecoveryKeyAttemptPurpose::EnrollDevice,
            0,
            fifth_id,
        );
        assert_eq!(effects.len(), 2);
        append_effect(
            &mut log,
            &effects[0],
            AccountAuditActor::Account { device_id: None },
            0,
        );
        let RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout {
            attempt_id,
            consecutive_failures,
        } = effects[1]
        else {
            panic!("expected notify effect");
        };
        assert_eq!(attempt_id, fifth_id);
        let delivery = NotificationDelivery::create(
            VerifiedNotificationEnqueueAssertion::from_server_verification(
                NotificationDeliveryId::new(),
                NotificationSource::RecoveryKeyAttempt(attempt_id),
                NotificationKind::RecoveryKeyAttemptLockout {
                    consecutive_failures,
                },
                NotificationRecipient::EmailIdentity {
                    account_id: account(),
                    email_identity_id: EmailIdentityId::new(),
                },
                NotificationContext::Account(account()),
                at(0),
                NotificationDeliveryPolicy::cto(),
            ),
            at(0),
        )
        .unwrap();
        assert_eq!(delivery.priority(), NotificationPriority::Security);
        assert_eq!(
            delivery.source(),
            NotificationSource::RecoveryKeyAttempt(fifth_id)
        );
        assert_eq!(
            delivery.kind(),
            &NotificationKind::RecoveryKeyAttemptLockout {
                consecutive_failures: 5,
            }
        );
        // Số đếm ngoài hai mốc thông báo bị ma trận từ chối.
        assert_eq!(
            NotificationDelivery::create(
                VerifiedNotificationEnqueueAssertion::from_server_verification(
                    NotificationDeliveryId::new(),
                    NotificationSource::RecoveryKeyAttempt(RecoveryKeyAttemptId::new()),
                    NotificationKind::RecoveryKeyAttemptLockout {
                        consecutive_failures: 6,
                    },
                    NotificationRecipient::EmailIdentity {
                        account_id: account(),
                        email_identity_id: EmailIdentityId::new(),
                    },
                    NotificationContext::Account(account()),
                    at(0),
                    NotificationDeliveryPolicy::cto(),
                ),
                at(0),
            )
            .err(),
            Some(NotificationDeliveryError::AssertionMismatch)
        );

        // Thành công sau sai: audit mang attempt_id thành công,
        // actor tài khoản có thiết bị.
        let success_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                success_id,
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(900),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        let effects = match aggregate
            .record_outcome(success_id, RecoveryKeyAttemptOutcome::Succeeded, at(900))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded { effects, .. } => effects,
            _ => panic!("success not recorded"),
        };
        append_effect(
            &mut log,
            &effects[0],
            AccountAuditActor::Account {
                device_id: Some(device_id),
            },
            900,
        );

        // Xoay quan sát hết TTL: hai audit hai định danh khác
        // nhau append thật liên tiếp, actor hệ thống cho hết
        // TTL và actor có thiết bị cho xoay.
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::RotateRecoveryKey,
                1,
                at(900),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        let operation_id = RecoveryKeyRotationOperationId::new();
        let effects = match aggregate
            .record_rotation(operation_id, 2, at(1_020))
            .unwrap()
        {
            RecoveryKeyRotationOutcome::Rotated { effects, .. } => effects,
            RecoveryKeyRotationOutcome::AttemptInProgress { .. } => {
                panic!("rotation blocked after TTL")
            }
        };
        assert_eq!(effects.len(), 2);
        append_effect(&mut log, &effects[0], AccountAuditActor::System, 1_020);
        append_effect(
            &mut log,
            &effects[1],
            AccountAuditActor::Account {
                device_id: Some(device_id),
            },
            1_020,
        );
        assert_eq!(log.last_sequence(), 5);
    }

    #[test]
    fn qa_cooldown_minus_one_rejected_at_every_rung_and_new_chain_renotifies() {
        // Biên nửa mở ở mọi rung có cooldown (5–10), không chỉ
        // rung 5: một giây trước biên bị chặn exact
        // `retry_after`, không mutate/không hiệu ứng; đúng biên
        // vòng lặp kế admission được.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let mut now = 0_i64;
        for (failures, cooldown) in [
            (5_u32, 900_i64),
            (6, 3_600),
            (7, 14_400),
            (8, 43_200),
            (9, 86_400),
            (10, 86_400),
        ] {
            fail_once(&mut aggregate, RecoveryKeyAttemptPurpose::EnrollDevice, now);
            assert_eq!(aggregate.consecutive_failures(), failures);
            assert_eq!(aggregate.cooldown_until(), Some(at(now + cooldown)));
            let before = aggregate.to_record();
            match aggregate
                .begin_attempt(
                    RecoveryKeyAttemptId::new(),
                    RecoveryKeyAttemptPurpose::VerifyCheck,
                    1,
                    at(now + cooldown - 1),
                )
                .unwrap()
            {
                RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                    assert_eq!(
                        reason,
                        RecoveryKeyBeginRejection::Cooldown {
                            retry_after: at(now + cooldown)
                        },
                        "failure {failures}"
                    );
                    assert!(effects.is_empty(), "failure {failures}");
                }
                RecoveryKeyBeginOutcome::Admitted { .. } => {
                    panic!("admitted one second before cooldown end at {failures}")
                }
            }
            assert_eq!(aggregate.to_record(), before, "failure {failures}");
            now += cooldown;
        }
        // Thành công đúng biên sau rung 10 reset; chuỗi sai mới
        // thông báo lại đúng ở 5 và 9 (tối đa hai mỗi chuỗi,
        // không phải tối đa hai cả đời tài khoản).
        let success_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                success_id,
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(now),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin at boundary rejected"),
        }
        match aggregate
            .record_outcome(success_id, RecoveryKeyAttemptOutcome::Succeeded, at(now))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                ..
            } => assert_eq!(consecutive_failures, 0),
            _ => panic!("success at boundary not recorded"),
        }
        let mut total_notify = 0_usize;
        let mut chain_now = now;
        for failures in 1..=9_u32 {
            let effects = fail_once(
                &mut aggregate,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                chain_now,
            );
            assert_eq!(
                notify_count(&effects),
                usize::from(failures == 5 || failures == 9),
                "new chain failure {failures}"
            );
            total_notify += notify_count(&effects);
            chain_now = aggregate.cooldown_until().unwrap().get();
        }
        assert_eq!(total_notify, 2);
    }

    #[test]
    fn qa_ttl_record_exact_boundary_and_interleaved_last_attempt() {
        // Ghi kết cục tại `begun_at + 119` còn trong TTL; tại
        // đúng `begun_at + 120` đã hết TTL kể cả khai thành công.
        let mut aggregate = fresh(0);
        let first_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(first_id, RecoveryKeyAttemptPurpose::EnrollDevice, 1, at(0))
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .record_outcome(first_id, RecoveryKeyAttemptOutcome::Succeeded, at(119))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                effects,
                ..
            } => {
                assert_eq!(consecutive_failures, 0);
                assert!(effects.is_empty());
            }
            _ => panic!("success at TTL-1 not recorded"),
        }
        let second_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                second_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(119),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .record_outcome(second_id, RecoveryKeyAttemptOutcome::Failed, at(238))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                ..
            } => assert_eq!(consecutive_failures, 1),
            _ => panic!("failure at TTL-1 not recorded"),
        }
        let third_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                third_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(238),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .record_outcome(third_id, RecoveryKeyAttemptOutcome::Succeeded, at(358))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::ExpiredCountedAsFailure {
                consecutive_failures,
                cooldown_until,
                effects,
            } => {
                assert_eq!(consecutive_failures, 2);
                assert_eq!(cooldown_until, Some(at(358)));
                assert_eq!(notify_count(&effects), 0);
            }
            _ => panic!("outcome at exact TTL not counted as expired failure"),
        }

        // Xen kẽ: lần thử cuối đã ghi vẫn idempotent/xung đột
        // đúng trong khi một lần thử khác đang bay, và không
        // đụng lần đang bay đó; tái dùng định danh lần cuối lúc
        // đang bay là `AttemptInProgress` theo thứ tự kiểm.
        let mut aggregate = fresh(0);
        let last_id = RecoveryKeyAttemptId::new();
        fail_once_id(
            &mut aggregate,
            RecoveryKeyAttemptPurpose::EnrollDevice,
            0,
            last_id,
        );
        let in_flight_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                in_flight_id,
                RecoveryKeyAttemptPurpose::PromotePrimary,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        let before = aggregate.to_record();
        match aggregate
            .begin_attempt(last_id, RecoveryKeyAttemptPurpose::EnrollDevice, 1, at(1))
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                assert_eq!(reason, RecoveryKeyBeginRejection::AttemptInProgress);
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("last id reuse admitted"),
        }
        assert_eq!(
            aggregate
                .record_outcome(last_id, RecoveryKeyAttemptOutcome::Failed, at(1))
                .unwrap(),
            RecoveryKeyRecordOutcome::AlreadyRecorded
        );
        assert_eq!(
            aggregate
                .record_outcome(last_id, RecoveryKeyAttemptOutcome::Succeeded, at(1))
                .unwrap_err(),
            RecoveryKeyAttemptError::OutcomeConflict
        );
        assert_eq!(aggregate.to_record(), before);
        match aggregate
            .record_outcome(in_flight_id, RecoveryKeyAttemptOutcome::Succeeded, at(2))
            .unwrap()
        {
            RecoveryKeyRecordOutcome::Recorded {
                consecutive_failures,
                ..
            } => assert_eq!(consecutive_failures, 0),
            _ => panic!("in-flight success not recorded"),
        }
        // Idempotent sau thành công cũng không đếm/không mutate.
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .record_outcome(in_flight_id, RecoveryKeyAttemptOutcome::Succeeded, at(3))
                .unwrap(),
            RecoveryKeyRecordOutcome::AlreadyRecorded
        );
        assert_eq!(
            aggregate
                .record_outcome(in_flight_id, RecoveryKeyAttemptOutcome::Failed, at(3))
                .unwrap_err(),
            RecoveryKeyAttemptError::OutcomeConflict
        );
        assert_eq!(aggregate.to_record(), before);
    }

    #[test]
    fn qa_decay_exact_outcome_moment_and_rejections_do_not_decay() {
        // Kết cục ghi đúng mốc decay (begin trước mốc, còn TTL):
        // sai đếm lại từ 1, đúng là thành công bộ đếm 0 không
        // audit — biên `>=` exact, không chỉ sau mốc.
        for outcome in [
            RecoveryKeyAttemptOutcome::Failed,
            RecoveryKeyAttemptOutcome::Succeeded,
        ] {
            let mut aggregate = fresh(0);
            let last_failure = drive_failures(&mut aggregate, 5, 0);
            let decay_at = last_failure + 2_592_000;
            let attempt_id = RecoveryKeyAttemptId::new();
            match aggregate
                .begin_attempt(
                    attempt_id,
                    RecoveryKeyAttemptPurpose::VerifyCheck,
                    1,
                    at(decay_at - 60),
                )
                .unwrap()
            {
                RecoveryKeyBeginOutcome::Admitted { .. } => {}
                RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
            }
            match aggregate
                .record_outcome(attempt_id, outcome, at(decay_at))
                .unwrap()
            {
                RecoveryKeyRecordOutcome::Recorded {
                    consecutive_failures,
                    effects,
                    ..
                } => {
                    if outcome == RecoveryKeyAttemptOutcome::Failed {
                        assert_eq!(consecutive_failures, 1);
                        assert_eq!(effects.len(), 1);
                    } else {
                        assert_eq!(consecutive_failures, 0);
                        assert!(effects.is_empty());
                    }
                }
                _ => panic!("outcome at exact decay moment not recorded"),
            }
        }

        // Từ chối thuần tại/sau mốc decay không tự decay chuỗi:
        // phiên bản cũ, tái dùng định danh lần cuối và ghi lại
        // idempotent đều không mutate; lần begin hợp lệ kế tiếp
        // mới decay.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let fifth_id = RecoveryKeyAttemptId::new();
        fail_once_id(
            &mut aggregate,
            RecoveryKeyAttemptPurpose::EnrollDevice,
            0,
            fifth_id,
        );
        let decay_at = 2_592_000_i64;
        let before = aggregate.to_record();
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::VerifyCheck,
                99,
                at(decay_at),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                assert_eq!(reason, RecoveryKeyBeginRejection::StaleKeyVersion);
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("stale version admitted"),
        }
        match aggregate
            .begin_attempt(
                fifth_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(decay_at),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Rejected { reason, effects } => {
                assert_eq!(reason, RecoveryKeyBeginRejection::AttemptIdConflict);
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Admitted { .. } => panic!("reuse admitted"),
        }
        assert_eq!(
            aggregate
                .record_outcome(
                    fifth_id,
                    RecoveryKeyAttemptOutcome::Failed,
                    at(decay_at + 1_000),
                )
                .unwrap(),
            RecoveryKeyRecordOutcome::AlreadyRecorded
        );
        assert_eq!(aggregate.to_record(), before);
        assert_eq!(aggregate.consecutive_failures(), 5);
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(decay_at + 1_000),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { effects, .. } => {
                assert!(effects.is_empty());
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin after decay rejected"),
        }
        assert_eq!(aggregate.consecutive_failures(), 0);
    }

    #[test]
    fn qa_rotation_observing_expiry_notify_order_and_late_suppression() {
        // Xoay quan sát hết TTL ở lần sai thứ 5: thứ tự hiệu ứng
        // audit sai → thông báo → audit xoay, hai audit hai định
        // danh. Một giây trước hết TTL xoay vẫn phải chờ và
        // không tiêu hao `operation_id`.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::RotateRecoveryKey,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        let operation_id = RecoveryKeyRotationOperationId::new();
        let before = aggregate.to_record();
        match aggregate.record_rotation(operation_id, 2, at(119)).unwrap() {
            RecoveryKeyRotationOutcome::AttemptInProgress { effects } => {
                assert!(effects.is_empty());
            }
            RecoveryKeyRotationOutcome::Rotated { .. } => {
                panic!("rotated one second before TTL expiry")
            }
        }
        assert_eq!(aggregate.to_record(), before);
        match aggregate.record_rotation(operation_id, 2, at(120)).unwrap() {
            RecoveryKeyRotationOutcome::Rotated { effects, .. } => {
                assert_eq!(
                    effects,
                    vec![
                        RecoveryKeyAttemptEffect::RecordAudit {
                            source: RecoveryKeyAuditSource::Attempt(expired_id),
                            kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                                purpose: RecoveryKeyAttemptPurpose::RotateRecoveryKey,
                                consecutive_failures: 5,
                                attempt_expired: true,
                            },
                        },
                        RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout {
                            attempt_id: expired_id,
                            consecutive_failures: 5,
                        },
                        RecoveryKeyAttemptEffect::RecordAudit {
                            source: RecoveryKeyAuditSource::Rotation(operation_id),
                            kind: RecoveryKeyAttemptAuditKind::KeyRotated {
                                recovery_key_version: 2,
                            },
                        },
                    ]
                );
            }
            RecoveryKeyRotationOutcome::AttemptInProgress { .. } => {
                panic!("rotation blocked at TTL expiry")
            }
        }
        // Thử lại exact lần xoay đã ghi ở domain là
        // `InvalidRotation` không mutate (kết cục đã ghi do sổ
        // khử trùng lặp tầng gọi trả).
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .record_rotation(operation_id, 2, at(120))
                .unwrap_err(),
            RecoveryKeyAttemptError::InvalidRotation
        );
        assert_eq!(aggregate.to_record(), before);

        // Lần sai thứ 9 hết TTL qua đường xoay cũng thông báo,
        // đúng thứ tự ba hiệu ứng.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 8, 0);
        let begin_at = aggregate.cooldown_until().unwrap().get();
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::RotateRecoveryKey,
                1,
                at(begin_at),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        let operation_id = RecoveryKeyRotationOperationId::new();
        match aggregate
            .record_rotation(operation_id, 2, at(begin_at + 120))
            .unwrap()
        {
            RecoveryKeyRotationOutcome::Rotated { effects, .. } => {
                assert_eq!(effects.len(), 3);
                assert_eq!(notify_count(&effects), 1);
                assert_eq!(
                    effects.get(1),
                    Some(&RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout {
                        attempt_id: expired_id,
                        consecutive_failures: 9,
                    })
                );
                assert_eq!(
                    effects.last(),
                    Some(&RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Rotation(operation_id),
                        kind: RecoveryKeyAttemptAuditKind::KeyRotated {
                            recovery_key_version: 2,
                        },
                    })
                );
            }
            RecoveryKeyRotationOutcome::AttemptInProgress { .. } => {
                panic!("rotation blocked after TTL")
            }
        }
        assert_eq!(aggregate.consecutive_failures(), 0);

        // Xoay quan sát hết TTL muộn đúng mốc decay của lần sai
        // hết TTL: audit sai vẫn phát, không thông báo khóa tạm
        // đã qua, audit xoay phát sau.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 4, 0);
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::RotateRecoveryKey,
                1,
                at(0),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        let operation_id = RecoveryKeyRotationOperationId::new();
        match aggregate
            .record_rotation(operation_id, 2, at(120 + 2_592_000))
            .unwrap()
        {
            RecoveryKeyRotationOutcome::Rotated { effects, .. } => {
                assert_eq!(effects.len(), 2);
                assert_eq!(notify_count(&effects), 0);
                assert_eq!(
                    effects.first(),
                    Some(&RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Attempt(expired_id),
                        kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                            purpose: RecoveryKeyAttemptPurpose::RotateRecoveryKey,
                            consecutive_failures: 5,
                            attempt_expired: true,
                        },
                    })
                );
            }
            RecoveryKeyRotationOutcome::AttemptInProgress { .. } => {
                panic!("rotation blocked after late TTL")
            }
        }
    }

    #[test]
    fn qa_ninth_failure_expiry_notify_and_late_decay_suppression() {
        // Sai thứ 9 qua hết TTL ghi kết cục muộn đúng mốc hết
        // hạn: audit + thông báo, cooldown trần từ mốc hết hạn.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 8, 0);
        let begin_at = aggregate.cooldown_until().unwrap().get();
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(begin_at),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .record_outcome(
                expired_id,
                RecoveryKeyAttemptOutcome::Succeeded,
                at(begin_at + 120),
            )
            .unwrap()
        {
            RecoveryKeyRecordOutcome::ExpiredCountedAsFailure {
                consecutive_failures,
                cooldown_until,
                effects,
            } => {
                assert_eq!(consecutive_failures, 9);
                assert_eq!(cooldown_until, Some(at(begin_at + 120 + 86_400)));
                assert_eq!(
                    effects,
                    vec![
                        RecoveryKeyAttemptEffect::RecordAudit {
                            source: RecoveryKeyAuditSource::Attempt(expired_id),
                            kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                                purpose: RecoveryKeyAttemptPurpose::EnrollDevice,
                                consecutive_failures: 9,
                                attempt_expired: true,
                            },
                        },
                        RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout {
                            attempt_id: expired_id,
                            consecutive_failures: 9,
                        },
                    ]
                );
            }
            _ => panic!("ninth expiry not counted as failure"),
        }

        // Quan sát sai thứ 9 hết TTL đúng mốc decay của nó:
        // audit số 9 vẫn phát, không thông báo, chuỗi về 0 và
        // lần trình mới được admission ngay.
        let mut aggregate = fresh(0);
        drive_failures(&mut aggregate, 8, 0);
        let begin_at = aggregate.cooldown_until().unwrap().get();
        let expired_id = RecoveryKeyAttemptId::new();
        match aggregate
            .begin_attempt(
                expired_id,
                RecoveryKeyAttemptPurpose::EnrollDevice,
                1,
                at(begin_at),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { .. } => {}
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        match aggregate
            .begin_attempt(
                RecoveryKeyAttemptId::new(),
                RecoveryKeyAttemptPurpose::VerifyCheck,
                1,
                at(begin_at + 120 + 2_592_000),
            )
            .unwrap()
        {
            RecoveryKeyBeginOutcome::Admitted { effects, .. } => {
                assert_eq!(
                    effects,
                    vec![RecoveryKeyAttemptEffect::RecordAudit {
                        source: RecoveryKeyAuditSource::Attempt(expired_id),
                        kind: RecoveryKeyAttemptAuditKind::AttemptFailed {
                            purpose: RecoveryKeyAttemptPurpose::EnrollDevice,
                            consecutive_failures: 9,
                            attempt_expired: true,
                        },
                    }]
                );
            }
            RecoveryKeyBeginOutcome::Rejected { .. } => panic!("begin rejected"),
        }
        assert_eq!(aggregate.consecutive_failures(), 0);
        assert_eq!(aggregate.cooldown_until(), None);
    }

    #[test]
    fn qa_rehydrate_generation_floor_exact_schedule_rungs_and_time_overflow() {
        // Mọi rung lịch: cooldown exact + sàn generation exact
        // (`failures + 2`) dựng lại được; lệch cooldown ±1 giây
        // hoặc generation dưới sàn một đơn vị bị từ chối.
        let record_for =
            |failures: u32, cooldown: i64, generation: u64| AccountRecoveryKeyAttemptsRecord {
                account_id: account(),
                recovery_key_version: 1,
                consecutive_failures: failures,
                last_failure_at: Some(at(0)),
                cooldown_until: Some(at(cooldown)),
                in_flight_attempt_id: None,
                in_flight_purpose: None,
                in_flight_begun_at: None,
                last_attempt_id: Some(RecoveryKeyAttemptId::new()),
                last_attempt_outcome: Some(RecoveryKeyAttemptOutcome::Failed),
                last_event_at: at(0),
                generation,
            };
        for (failures, cooldown) in [
            (1_u32, 0_i64),
            (2, 0),
            (3, 0),
            (4, 0),
            (5, 900),
            (6, 3_600),
            (7, 14_400),
            (8, 43_200),
            (9, 86_400),
            (10, 86_400),
            (100, 86_400),
        ] {
            let floor = u64::from(failures) + 2;
            assert!(
                AccountRecoveryKeyAttempts::rehydrate(
                    record_for(failures, cooldown, floor),
                    account(),
                )
                .is_ok(),
                "failure {failures} at generation floor"
            );
            for record in [
                record_for(failures, cooldown, floor - 1),
                record_for(failures, cooldown + 1, floor),
                record_for(failures, cooldown - 1, floor),
            ] {
                assert_eq!(
                    AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap_err(),
                    RecoveryKeyAttemptError::InvalidRecord,
                    "failure {failures}"
                );
            }
        }

        // Sàn generation chuỗi 0 exact từng tổ hợp trục: đang
        // bay kèm lần cuối `Failed` sàn 3 (begin-after-expire
        // decay muộn gộp một mutation), kèm `Succeeded` sàn 4.
        let chain_zero = |in_flight: bool,
                          last: Option<RecoveryKeyAttemptOutcome>,
                          generation: u64|
         -> AccountRecoveryKeyAttemptsRecord {
            AccountRecoveryKeyAttemptsRecord {
                account_id: account(),
                recovery_key_version: 1,
                consecutive_failures: 0,
                last_failure_at: None,
                cooldown_until: None,
                in_flight_attempt_id: in_flight.then(RecoveryKeyAttemptId::new),
                in_flight_purpose: in_flight.then_some(RecoveryKeyAttemptPurpose::VerifyCheck),
                in_flight_begun_at: in_flight.then_some(at(10)),
                last_attempt_id: last.map(|_| RecoveryKeyAttemptId::new()),
                last_attempt_outcome: last,
                last_event_at: at(10),
                generation,
            }
        };
        for (in_flight, last, floor) in [
            (true, None, 2_u64),
            (false, Some(RecoveryKeyAttemptOutcome::Failed), 3),
            (false, Some(RecoveryKeyAttemptOutcome::Succeeded), 3),
            (true, Some(RecoveryKeyAttemptOutcome::Failed), 3),
            (true, Some(RecoveryKeyAttemptOutcome::Succeeded), 4),
        ] {
            assert!(
                AccountRecoveryKeyAttempts::rehydrate(
                    chain_zero(in_flight, last, floor),
                    account(),
                )
                .is_ok(),
                "in_flight {in_flight} last {last:?} at floor {floor}"
            );
            assert_eq!(
                AccountRecoveryKeyAttempts::rehydrate(
                    chain_zero(in_flight, last, floor - 1),
                    account(),
                )
                .unwrap_err(),
                RecoveryKeyAttemptError::InvalidRecord,
                "in_flight {in_flight} last {last:?} below floor {floor}"
            );
        }

        // Biên tràn thời gian lúc dựng lại: lần đang bay bắt đầu
        // đúng `i64::MAX - 120` còn vừa TTL, muộn một giây tràn;
        // cooldown rung 5 kết thúc đúng `i64::MAX` hợp lệ, mốc
        // sai muộn một giây làm cooldown tràn bị từ chối.
        let in_flight_at = |begun_at: i64| AccountRecoveryKeyAttemptsRecord {
            account_id: account(),
            recovery_key_version: 1,
            consecutive_failures: 0,
            last_failure_at: None,
            cooldown_until: None,
            in_flight_attempt_id: Some(RecoveryKeyAttemptId::new()),
            in_flight_purpose: Some(RecoveryKeyAttemptPurpose::VerifyCheck),
            in_flight_begun_at: Some(at(begun_at)),
            last_attempt_id: None,
            last_attempt_outcome: None,
            last_event_at: at(begun_at),
            generation: 2,
        };
        assert!(
            AccountRecoveryKeyAttempts::rehydrate(in_flight_at(i64::MAX - 120), account()).is_ok()
        );
        assert_eq!(
            AccountRecoveryKeyAttempts::rehydrate(in_flight_at(i64::MAX - 119), account())
                .unwrap_err(),
            RecoveryKeyAttemptError::InvalidRecord
        );
        let cooldown_at = |last_failure_at: i64| AccountRecoveryKeyAttemptsRecord {
            account_id: account(),
            recovery_key_version: 1,
            consecutive_failures: 5,
            last_failure_at: Some(at(last_failure_at)),
            cooldown_until: Some(at(i64::MAX)),
            in_flight_attempt_id: None,
            in_flight_purpose: None,
            in_flight_begun_at: None,
            last_attempt_id: Some(RecoveryKeyAttemptId::new()),
            last_attempt_outcome: Some(RecoveryKeyAttemptOutcome::Failed),
            last_event_at: at(last_failure_at),
            generation: 7,
        };
        assert!(
            AccountRecoveryKeyAttempts::rehydrate(cooldown_at(i64::MAX - 900), account()).is_ok()
        );
        assert_eq!(
            AccountRecoveryKeyAttempts::rehydrate(cooldown_at(i64::MAX - 899), account())
                .unwrap_err(),
            RecoveryKeyAttemptError::InvalidRecord
        );
    }

    #[test]
    fn qa_notification_and_audit_matrix_recovery_axes() {
        use crate::account_audit_log::{
            AccountAuditActor, AccountAuditKind, AccountAuditLog, AccountAuditLogError,
            AccountAuditLogPolicy, AccountAuditOutcome, AccountAuditSource, AccountAuditSubject,
            VerifiedAccountAuditAppendAssertion,
        };
        use crate::ids::{
            AccountClosureId, AccountCreationOperationId, DeviceId, DeviceOperationId,
            EmailIdentityId, NotificationDeliveryId, SpaceId,
        };
        use crate::notification_delivery::{
            DeviceNotificationKind, NotificationContext, NotificationDelivery,
            NotificationDeliveryError, NotificationDeliveryPolicy, NotificationKind,
            NotificationPriority, NotificationRecipient, NotificationSource,
            VerifiedNotificationEnqueueAssertion,
        };

        // Ma trận thông báo: chỉ số đếm 5/9, chỉ push/email của
        // đúng tài khoản ngữ cảnh, chỉ nguồn lần thử khóa khôi
        // phục; mọi trục lệch là `AssertionMismatch`.
        let other_account = AccountId::from_uuid(uuid::Uuid::from_u128(0xbeef)).unwrap();
        let email = NotificationRecipient::EmailIdentity {
            account_id: account(),
            email_identity_id: EmailIdentityId::new(),
        };
        let push = NotificationRecipient::PushDevice {
            account_id: account(),
            device_id: DeviceId::new(),
        };
        let attempt_id = RecoveryKeyAttemptId::new();
        let create = |source: NotificationSource,
                      kind: NotificationKind,
                      recipient: NotificationRecipient,
                      context: NotificationContext| {
            NotificationDelivery::create(
                VerifiedNotificationEnqueueAssertion::from_server_verification(
                    NotificationDeliveryId::new(),
                    source,
                    kind,
                    recipient,
                    context,
                    at(0),
                    NotificationDeliveryPolicy::cto(),
                ),
                at(0),
            )
        };
        let lockout = |consecutive_failures: u32| NotificationKind::RecoveryKeyAttemptLockout {
            consecutive_failures,
        };
        for consecutive_failures in [5_u32, 9] {
            for recipient in [email, push] {
                let delivery = create(
                    NotificationSource::RecoveryKeyAttempt(attempt_id),
                    lockout(consecutive_failures),
                    recipient,
                    NotificationContext::Account(account()),
                )
                .unwrap();
                assert_eq!(delivery.priority(), NotificationPriority::Security);
                assert_eq!(
                    delivery.source(),
                    NotificationSource::RecoveryKeyAttempt(attempt_id)
                );
                assert_eq!(delivery.kind(), &lockout(consecutive_failures));
            }
        }
        for consecutive_failures in [0_u32, 4, 6, 8, 10, u32::MAX] {
            assert_eq!(
                create(
                    NotificationSource::RecoveryKeyAttempt(attempt_id),
                    lockout(consecutive_failures),
                    email,
                    NotificationContext::Account(account()),
                )
                .err(),
                Some(NotificationDeliveryError::AssertionMismatch),
                "count {consecutive_failures}"
            );
        }
        for (recipient, context) in [
            (
                NotificationRecipient::EmailIdentity {
                    account_id: other_account,
                    email_identity_id: EmailIdentityId::new(),
                },
                NotificationContext::Account(account()),
            ),
            (email, NotificationContext::Account(other_account)),
            (email, NotificationContext::Space(SpaceId::new())),
            (
                NotificationRecipient::FormerOwnerEmail {
                    account_id: account(),
                },
                NotificationContext::Account(account()),
            ),
            (
                NotificationRecipient::RetainedClosureContact {
                    account_id: account(),
                    closure_id: AccountClosureId::new(),
                },
                NotificationContext::Account(account()),
            ),
        ] {
            assert_eq!(
                create(
                    NotificationSource::RecoveryKeyAttempt(attempt_id),
                    lockout(5),
                    recipient,
                    context,
                )
                .err(),
                Some(NotificationDeliveryError::AssertionMismatch)
            );
        }
        // Sai họ nguồn/kind hai chiều đều lệch ma trận.
        assert_eq!(
            create(
                NotificationSource::DeviceRegistry(DeviceOperationId::new()),
                lockout(5),
                email,
                NotificationContext::Account(account()),
            )
            .err(),
            Some(NotificationDeliveryError::AssertionMismatch)
        );
        assert_eq!(
            create(
                NotificationSource::RecoveryKeyAttempt(attempt_id),
                NotificationKind::Device(DeviceNotificationKind::Enrolled {
                    device_id: DeviceId::new(),
                }),
                email,
                NotificationContext::Account(account()),
            )
            .err(),
            Some(NotificationDeliveryError::AssertionMismatch)
        );
        // `delivery_id` trùng UUID nguồn lần thử cũng xung đột.
        assert_eq!(
            NotificationDelivery::create(
                VerifiedNotificationEnqueueAssertion::from_server_verification(
                    NotificationDeliveryId::from_uuid(attempt_id.as_uuid()).unwrap(),
                    NotificationSource::RecoveryKeyAttempt(attempt_id),
                    lockout(5),
                    email,
                    NotificationContext::Account(account()),
                    at(0),
                    NotificationDeliveryPolicy::cto(),
                ),
                at(0),
            )
            .err(),
            Some(NotificationDeliveryError::AssertionMismatch)
        );

        // Sổ audit: cùng một UUID thô cho audit lần thử và audit
        // xoay khóa là xung đột (hai entry khác kind không chung
        // UUID); thử lại exact là `AlreadyApplied`, cùng nguồn
        // khác payload là xung đột, không mutate khi lỗi.
        let device_id = DeviceId::new();
        let mut log =
            AccountAuditLog::create(account(), AccountAuditLogPolicy::cto(), at(0)).unwrap();
        let genesis = VerifiedAccountAuditAppendAssertion::from_server_verification(
            account(),
            AccountAuditSource::Genesis(AccountCreationOperationId::new()),
            AccountAuditKind::AccountCreated,
            AccountAuditActor::Account {
                device_id: Some(device_id),
            },
            AccountAuditSubject::Device(device_id),
            at(0),
        );
        assert!(matches!(
            log.append(genesis, at(0)).unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        let failed_assertion = |consecutive_failures: u32| {
            VerifiedAccountAuditAppendAssertion::from_server_verification(
                account(),
                AccountAuditSource::RecoveryKeyAttempt(attempt_id),
                AccountAuditKind::RecoveryKeyAttempt(RecoveryKeyAttemptAuditKind::AttemptFailed {
                    purpose: RecoveryKeyAttemptPurpose::EnrollDevice,
                    consecutive_failures,
                    attempt_expired: false,
                }),
                AccountAuditActor::Account { device_id: None },
                AccountAuditSubject::None,
                at(0),
            )
        };
        assert!(matches!(
            log.append(failed_assertion(5), at(0)).unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        let generation = log.generation();
        assert_eq!(
            log.append(failed_assertion(5), at(0)).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(log.generation(), generation);
        let colliding_rotation =
            RecoveryKeyRotationOperationId::from_uuid(attempt_id.as_uuid()).unwrap();
        let rotation_assertion = VerifiedAccountAuditAppendAssertion::from_server_verification(
            account(),
            AccountAuditSource::RecoveryKeyRotation(colliding_rotation),
            AccountAuditKind::RecoveryKeyAttempt(RecoveryKeyAttemptAuditKind::KeyRotated {
                recovery_key_version: 2,
            }),
            AccountAuditActor::Account {
                device_id: Some(device_id),
            },
            AccountAuditSubject::None,
            at(0),
        );
        assert_eq!(
            log.append(rotation_assertion, at(0)).err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(
            log.append(failed_assertion(6), at(0)).err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(log.generation(), generation);
    }

    #[test]
    fn record_has_no_key_or_digest_field() {
        // Dựng bản ghi bằng struct literal liệt kê mọi trường:
        // thêm trường khóa/plaintext/digest/IP/thiết bị vào bản
        // ghi sẽ làm test này không biên dịch cho tới khi rà
        // soát lại quyết định không lưu vật liệu khóa.
        let record = AccountRecoveryKeyAttemptsRecord {
            account_id: account(),
            recovery_key_version: 1,
            consecutive_failures: 0,
            last_failure_at: None,
            cooldown_until: None,
            in_flight_attempt_id: None,
            in_flight_purpose: None,
            in_flight_begun_at: None,
            last_attempt_id: None,
            last_attempt_outcome: None,
            last_event_at: at(0),
            generation: 1,
        };
        let aggregate = AccountRecoveryKeyAttempts::rehydrate(record, account()).unwrap();
        assert_eq!(aggregate.consecutive_failures(), 0);
    }
}
