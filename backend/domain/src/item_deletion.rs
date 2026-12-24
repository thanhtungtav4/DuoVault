//! Xóa từng tệp trong space: yêu cầu xóa, giữ khôi phục 24 giờ, khôi
//! phục bởi chủ, chờ provider xóa và giải phóng quota (thu hẹp của
//! FR-06/FR-14 cho từng tệp; nhật ký/thông báo tối thiểu đi kèm).
//!
//! Module này chỉ quyết định trên các giá trị được truyền vào: không đọc
//! đồng hồ, không chạm CSDL/cloud/provider, không mật mã. Mọi chuyển
//! trạng thái trả [`ItemDeletionOutcome`] kèm danh sách
//! [`ItemDeletionEffect`] đóng, thứ tự cố định (audit, thông báo, vô
//! hiệu truy cập tệp, xóa cache khi kết nối lại, bắt đầu xóa provider,
//! giải phóng quota), không tên tệp/nội dung/email/tham chiếu provider,
//! để tầng gọi thực thi đúng một lần trong cùng giao dịch/CAS với lần
//! ghi bản ghi ([`ItemDeletion::to_record`], hàng rào `generation`).
//! Không phát hiệu ứng xóa nhật ký khi hoàn tất.
//!
//! # Máy trạng thái
//!
//! - `Present` + yêu cầu xóa ở chế độ
//!   [`DeleteMode::Recovery24h`](crate::lifecycle::DeleteMode) của space
//!   tại thời điểm yêu cầu → `RecoveryHold` với
//!   `deadline = now + 24 giờ` (checked, tràn là lỗi không mutate); tệp
//!   mất hiển thị ngay ([`ItemDeletion::is_visible`] chỉ đúng ở
//!   `Present`). Chế độ chốt tại yêu cầu: đổi chế độ xóa của space sau
//!   đó không ảnh hưởng hold/yêu cầu cũ theo cả hai chiều.
//! - `Present` + [`DeleteMode::Immediate`](crate::lifecycle::DeleteMode)
//!   → `DeletePendingProvider` ngay, không khôi phục được.
//! - Khôi phục chỉ chủ, chỉ trong hold và `now < deadline` → `Present`,
//!   giữ nguyên tệp/người thêm/quota, không xoay epoch. Tại/sau deadline
//!   là [`ItemDeletionError::DeadlinePassed`]; `observe_time` tại/sau
//!   deadline chuyển hold → `DeletePendingProvider` (phát bắt đầu xóa
//!   provider đúng một lần).
//! - Yêu cầu xóa trên trạng thái không phải `Present` bằng thao tác mới
//!   là [`ItemDeletionError::InvalidState`]: không đặt lại deadline,
//!   không đổi người yêu cầu. `Deleted` là terminal.
//! - Chỉ bằng chứng provider `Complete` hợp lệ mới đưa tới `Deleted` và
//!   chỉ tại đó quota mới được giải phóng, đúng `quota_bytes` đúng một
//!   lần. Quota tính đủ ở `Present`/`RecoveryHold`/`DeletePendingProvider`
//!   và không giải phóng ở yêu cầu/hết hold/tiến độ/lỗi/khôi phục, khớp
//!   mức tính recovery hold 100% CTO-QUOTA-01
//!   ([`crate::quota::QuotaTreatment::Counts`]).
//!
//! # Ủy quyền và bằng chứng
//!
//! Ủy quyền luôn qua
//! [`SpaceLifecycle::authorize_action`](crate::lifecycle::SpaceLifecycle::authorize_action)
//! với ảnh chụp vòng đời hiện tại, không
//! [`crate::permission::authorize`] trần và không bool từ caller:
//! xóa thường là [`crate::permission::Action::DeleteItem`] với
//! `added_by_actor` suy từ `added_by` của aggregate; rút tệp khi rời là
//! [`crate::permission::Action::WithdrawOwnItemsOnLeave`] và đòi thêm
//! `added_by == actor == thành viên hiện tại`, không phụ thuộc
//! `can_delete_own_items`; khôi phục là
//! [`crate::permission::Action::RecoverItem`] (chỉ chủ, không tái dùng
//! `Recover` của space). Lệch space giữa aggregate vòng đời, ảnh chụp và
//! aggregate tệp là [`ItemDeletionError::SnapshotMismatch`]. Bằng chứng
//! nhạy cảm gắn chặt actor/thiết bị/space/tệp/thao tác/loại, chỉ hiệu
//! lực trong `observed_at <= now < valid_until`: tráo đối tượng là
//! [`ItemDeletionError::EvidenceMismatch`] kể cả khi cũng quá cửa sổ,
//! đúng đối tượng ngoài cửa sổ là
//! [`ItemDeletionError::EvidenceExpired`]. Độ dài cửa sổ bị trần đóng
//! từ [`crate::cto_policy`] kiểm tại điểm tiêu thụ (không trường
//! policy): bằng chứng nhạy cảm
//! [`crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS`] 300 giây, bằng
//! chứng provider [`crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS`]
//! 900 giây; thứ tự kiểm gắn kết lệch trước, rồi độ dài cửa sổ, rồi độ
//! tươi, kể cả ở thử lại exact. Bằng chứng provider gắn
//! space + tệp, tổng phải bằng đúng `quota_bytes` (thu/phình tổng đều
//! bị từ chối), phần đã xóa không lùi, lỗi tạm thời không hạ cấp lỗi
//! vĩnh viễn và lỗi vĩnh viễn không phải ngõ cụt (tiến triển thật hoặc
//! `Complete` đủ số sau đó vẫn thành `Deleted`).
//!
//! Thứ tự kiểm mọi mutation: đồng hồ đơn điệu → thử lại/xung đột → ràng
//! buộc space → ủy quyền + nguyên nhân → bằng chứng → trạng thái/
//! deadline → tràn → mutate; lỗi không mutate dở. `generation` tăng 1
//! mỗi `Applied` và mỗi lần tiến mốc quan sát (checked).
//!
//! # Nhật ký và thông báo tối thiểu
//!
//! Audit phát ở: yêu cầu xóa, khôi phục, hết hold (bắt đầu xóa
//! provider), tiến độ mới ghi hoặc tăng (kể cả lần ghi đầu
//! `deleted = 0` là `Applied` + audit), lỗi mới/đổi mức hoặc lỗi kèm
//! tiến độ mới ghi/tăng, hoàn tất; lặp cùng tiến độ/lỗi là `NoChange`
//! không audit lại. Lỗi vĩnh viễn kèm tiến độ tăng khi đã vĩnh viễn
//! vẫn audit nhưng không thông báo lại.
//! [`ItemAuditEvent::recovery_deadline`] chỉ `Some` ở sự kiện yêu cầu
//! xóa chế độ giữ 24 giờ. Thông báo chỉ ở: chủ xóa tệp của thành viên
//! hiện tại (báo thành viên), thành viên rút tệp khi rời (báo chủ), chủ
//! khôi phục tệp của thành viên hiện tại (báo thành viên), lỗi vĩnh
//! viễn mới vào (báo chủ); còn lại audit-only. Thông báo không mang
//! `item_id`/tên/ảnh.
//!
//! [`ItemDeletionEffect::Notify`] chỉ mang **vai trò** người nhận tại
//! thời điểm sự kiện ([`ItemNotifyTarget::Owner`]/
//! [`ItemNotifyTarget::Member`]), không mang tài khoản. Outbox của
//! tầng gọi phải chốt tài khoản người nhận cụ thể ngay tại thời điểm
//! sự kiện, trong cùng giao dịch ghi bản ghi/audit/outbox (`Owner` là
//! chủ hiện tại lúc đó; `Member` là `added_by`, người đang là thành
//! viên hiện tại lúc đó), và dispatch về sau phải gửi đúng tài khoản
//! đã chốt đó: không suy lại người nhận từ vai trò hiện tại lúc gửi,
//! để đổi thành viên/chủ (người cũ rời, thành viên mới vào, chuyển
//! chủ) sau sự kiện không làm thông báo tới sai người.
//!
//! # Bất biến phía tầng gọi
//!
//! - Mọi giá trị thẩm quyền (aggregate vòng đời, ảnh chụp, `added_by`,
//!   `quota_bytes`, bằng chứng, thời gian) suy từ CSDL/server, không bao
//!   giờ từ request hay đồng hồ máy khách. Aggregate/bản ghi không
//!   `Clone`/cache qua request; dựng lại bằng `ItemDeletion::rehydrate`
//!   đối chiếu hàng rào kỳ vọng trong giao dịch của thao tác.
//! - Ghi bản ghi tệp + bản ghi vòng đời với CAS `generation` **cả hai**,
//!   audit và outbox hiệu ứng đúng một lần trong cùng một giao dịch;
//!   sổ quota theo `item_id` đúng một lần trên mọi đường tới `Deleted`,
//!   và khi quota của một tệp được giải phóng theo đường xóa space,
//!   sổ phải đánh dấu `item_id` đó đã giải phóng để đường xóa tệp
//!   không giải phóng đôi; rate-limit endpoint xóa/khôi phục và nộp
//!   bằng chứng provider để dãy bằng chứng đổi liên tục không thành
//!   spam audit/thông báo.
//! - `InvalidateItemAccess`/`ClearItemCacheOnNextConnect` là **yêu cầu
//!   thực thi** của tầng gọi, không phải bảo đảm tức thì: độ trễ thu hồi
//!   gồm vé đã cấp (B-S2) chưa chốt.
//! - Retention nhật ký **đã chốt** thuộc tầng lưu trữ: giữ 90 ngày và
//!   xóa nhật ký cùng space; chỉ chống sửa nhật ký còn chờ Smith/G2.
//!   Domain không hash-chain và không phát xóa nhật ký khi một tệp
//!   hoàn tất. Đích tiêu thụ của hiệu ứng `Audit` là aggregate sổ
//!   nhật ký [`crate::space_audit_log::SpaceAuditLog`] (§11):
//!   append trong cùng giao dịch với kết cục `Applied` phát hiệu ứng
//!   đó, sự kiện đính kèm nguyên văn để đối chiếu rồi loại trường thừa
//!   (`added_by`/`requested_by`/`cause`/`mode`) tại biên sổ;
//!   `observe_time`/`confirm_provider_deletion` không mang
//!   `ItemOperationId` nên tầng gọi mint đúng một định danh nguồn cho
//!   giao dịch đó (xem doc [`crate::space_audit_log`]).
//! - Liên aggregate đóng fail-closed: không bắt đầu chép chuyển chủ khi
//!   còn tệp chưa `Present`/`Deleted` (chờ chốt cách xử lý tệp đang
//!   hold/chờ xóa lúc chép). Khi space đã `Deleted`, yêu cầu xóa/khôi
//!   phục tệp bị chặn ở ủy quyền vòng đời, còn hai đường hệ thống
//!   [`ItemDeletion::observe_time`] và
//!   [`ItemDeletion::confirm_provider_deletion`] không qua ủy quyền đó
//!   nên tầng gọi **không được gọi** chúng nữa — đóng băng aggregate
//!   tệp khi space `Deleted` là nghĩa vụ dừng cả hai đường này của
//!   tầng gọi, không phải bảo đảm domain tự thực thi.
//! - Thử lại: cùng [`ItemOperationId`] + loại + chủ thể + nguyên nhân
//!   ngay sau thao tác cuối nhận `AlreadyApplied` không hiệu ứng, nhưng
//!   vẫn phải qua ủy quyền hiện tại + bằng chứng tươi — thử lại sau khi
//!   rời/thu hồi/khóa bị từ chối ở domain, sổ idempotency của tầng gọi
//!   trả kết cục đã ghi. Aggregate chỉ nhớ thao tác cuối, nên tầng gọi
//!   khử trùng lặp định danh **vĩnh viễn** (A-B-A).
//! - `Debug` của aggregate/bản ghi/bằng chứng/audit/hiệu ứng/kết cục/
//!   lỗi bị che toàn bộ; ra ngoài chỉ `public_code` generic duy nhất
//!   (`"space.item_not_available"`).
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::space_operation_ledger::SpaceOperationLedger`] của
//! space, khóa `(space_id, operation UUID)` — tra trước thao tác,
//! ghi sau kết cục đã ghi trong cùng giao dịch; thử lại exact nhận
//! `ExactRetry` từ sổ, không ghi lại. Module này không đổi hành
//! vi/API vì đích đó.
//!
//! Đích tiêu thụ chỉ thị thiết bị: hiệu ứng
//! [`ItemDeletionEffect::ClearItemCacheOnNextConnect`] ghi vào sổ
//! [`crate::device_directive::DeviceDirectiveLedger`] của từng
//! tài khoản đích trong cùng giao dịch phát hiệu ứng, nguyên nhân
//! bọc nguyên [`ItemAuditKind`] của thao tác đó và `space_id` từ
//! ngữ cảnh giao dịch nguồn; sổ đó sở hữu giao/ack xóa cache tệp
//! (mục item dưới mục space `Pending` cùng thiết bị gộp trùng ở
//! sổ). Module này không đổi hành vi/API vì đích đó.
//!
//! # Điểm chưa chốt, đóng fail-closed chờ Smith
//!
//! - Xóa/khôi phục tệp ở trạng thái space non-`Active` thừa hưởng bảng
//!   quyền hiện tại (khóa, chờ chuyển chủ, hold của space, chờ xóa, đã
//!   xóa, đang chép đều từ chối; `DraftOrInvited` chỉ chủ), chưa phải
//!   quyết định sản phẩm riêng cho tệp.
//! - Thành viên khôi phục tệp mình thêm bị từ chối (chỉ chủ khôi phục).
//! - Đối tượng dùng chung nhiều tệp/manifest: tổng provider phải bằng
//!   đúng `quota_bytes` của từng tệp, chưa có mô hình chia sẻ đối tượng.
//! - Các đường audit-only không thông báo (chủ/thành viên xóa tệp của
//!   mình, hết hold, tiến độ, lỗi tạm thời, hoàn tất) chờ chốt có báo
//!   hay không.
//! - Bằng chứng nhạy cảm cho khôi phục chờ chốt mức bảo đảm; độ dài
//!   cửa sổ mọi bằng chứng đã bị trần đóng tại điểm tiêu thụ (nhạy
//!   cảm 300 giây, provider 900 giây, xem mục Ủy quyền và bằng chứng).
//! - Yêu cầu xóa/khôi phục offline không chờ gửi: không có hàng đợi
//!   nộp sau ở domain, nộp khi đã online và xét lại toàn bộ tại đó.
//! - Người đã rời/đổi chủ: tệp của người đã rời vẫn theo `added_by` cũ,
//!   chủ hiện tại xóa/khôi phục được nhưng không báo người đã rời; chủ
//!   mới thừa hưởng quyền khôi phục của chủ, chi tiết chờ chốt.
//!
//!
//! Liên aggregate chuyển cloud FR-12
//! ([`crate::space_cloud_migration::SpaceCloudStorage`]): khi
//! `write_freeze` của aggregate chuyển bật (lần chuyển chưa
//! terminal, kể cả chờ dọn), tầng gọi đóng băng yêu cầu xóa/khôi
//! phục tệp mới để kiểm kê nguồn neo tại bắt đầu không đổi giữa
//! chừng; tệp đang chờ xóa/xác nhận provider vẫn phải đóng trước
//! khi bắt đầu chuyển (đóng fail-closed chờ Smith ở doc aggregate
//! chuyển). Dọn bản đích dở/bản nguồn của lần chuyển không đi qua
//! aggregate xóa tệp và không giải phóng quota theo `item_id`.
//!
//! Đích tiêu thụ [`ItemDeletionEffect::ReleaseItemQuota`] là sổ quota
//! lưu trữ [`crate::quota_ledger::AccountQuotaLedger`] của chủ space
//! hiện tại: chỉ kết cục `Applied` vào `Deleted` phát hiệu ứng đó mới
//! mint khẳng định giải phóng `ItemDeleted` (exact
//! `item_id`/`space_id`/`added_by`/`bytes`, chủ hiện tại) trong cùng
//! giao dịch/CAS với aggregate xóa tệp + sổ; mục quota `Used` tính đủ
//! tới lúc đó kể cả recovery hold, không thao tác sổ lúc hold. Hàng
//! rào item tối thiểu phía sổ là
//! [`crate::quota_ledger::AccountQuotaLedger::expected_item_binding`].
//! Hành vi/API xóa tệp không đổi ở phần này.
//! ```compile_fail
//! use duovault_domain::item_deletion::ItemDeletion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ItemDeletion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::item_deletion::ItemDeletionRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ItemDeletionRecord>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `ItemDeletionRecord::from_storage` (arity 9),
//! `ItemDeletion::rehydrate` (arity 3)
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
//! use duovault_domain::item_deletion::ItemDeletionRecord;
//! let _ = ItemDeletionRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::item_deletion::ItemDeletion;
//! let _ = ItemDeletion::rehydrate(todo!(), todo!(), todo!());
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{AccountId, DeviceId, ItemId, ItemOperationId, SpaceId};
use crate::invite::UnixSeconds;
use crate::lifecycle::{
    DeleteMode, LifecycleSnapshot, ProviderProgress, RECOVERY_HOLD_SECS, SpaceLifecycle,
};
use crate::permission::Action;
use crate::quota::ByteCount;
use crate::sensitive_action::{
    SensitiveActionDenial, check_restriction_at_consume, item_restriction_action,
};

const PUBLIC_CODE: &str = "space.item_not_available";

/// Nguyên nhân yêu cầu xóa một tệp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemDeletionCause {
    /// Xóa thông thường khi còn là chủ/thành viên (FR-06).
    Ordinary,
    /// Thành viên tự rời và chọn xóa các tệp mình đã thêm (FR-06, AC-60):
    /// chỉ tệp do chính thành viên hiện tại thêm, không phụ thuộc quyền
    /// `can_delete_own_items` chủ cấp.
    WithdrawOnLeave,
}

/// Trạng thái xóa của một tệp. Chế độ xóa chốt tại yêu cầu nằm trong các
/// biến thể chờ/đã xóa; hold luôn là chế độ giữ 24 giờ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ItemDeletionState {
    /// Tệp đang hiện diện và hiển thị được (theo quyền space).
    Present,
    /// Đã yêu cầu xóa, giữ 24 giờ để chủ khôi phục; tệp không hiển thị.
    RecoveryHold {
        requested_by: AccountId,
        cause: ItemDeletionCause,
        requested_at: UnixSeconds,
        deadline: UnixSeconds,
    },
    /// Đã chặn hiển thị, chờ provider xác nhận xóa xong; quota vẫn tính.
    DeletePendingProvider {
        requested_by: AccountId,
        cause: ItemDeletionCause,
        mode: DeleteMode,
        requested_at: UnixSeconds,
        /// `Some(deadline)` chỉ khi đi qua hold 24 giờ đã hết hạn.
        recovery_deadline: Option<UnixSeconds>,
        provider_progress: Option<ProviderProgress>,
    },
    /// Provider đã xác nhận xóa xong, terminal; quota đã giải phóng.
    Deleted {
        requested_by: AccountId,
        cause: ItemDeletionCause,
        mode: DeleteMode,
        requested_at: UnixSeconds,
        deleted_at: UnixSeconds,
    },
}

/// Kết quả một lần provider báo cáo xóa một tệp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemProviderOutcome {
    Progress,
    Complete,
    TemporaryFailure,
    /// Lỗi vĩnh viễn: ở lại chờ xóa, báo chủ, nhưng không phải ngõ cụt —
    /// tiến triển thật hoặc `Complete` đủ số sau đó vẫn thành `Deleted`.
    DefinitiveFailure,
    /// Không khẳng định được. Fail-closed: từ chối, không đổi trạng thái.
    Unknown,
}

/// Bằng chứng tiến độ xóa ở provider, gắn chặt space + tệp. Tổng phải
/// bằng đúng `quota_bytes` của tệp; cửa sổ `observed_at <= now <
/// valid_until` với độ dài không vượt
/// [`crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS`] 900 giây.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ItemProviderEvidence {
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub total: ByteCount,
    pub deleted: ByteCount,
    pub outcome: ItemProviderOutcome,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Loại thao tác nhạy cảm trên một tệp cần xác thực lại. Một lần xác
/// thực lại chỉ dùng cho đúng một thao tác
/// ([`ItemSensitiveEvidence::operation_id`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemSensitiveKind {
    DeleteItem,
    WithdrawOwnItemsOnLeave,
    RestoreItem,
}

/// Biên nhận gắn kết xác thực lại, gắn chặt chủ thể/thiết bị/space/tệp/
/// thao tác/loại, chỉ hiệu lực trong cửa sổ `observed_at <= now <
/// valid_until` với độ dài không vượt
/// [`crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS`] 300 giây.
///
/// Nguồn sự thật về yêu cầu bảo đảm §4.4 (thiết bị tin cậy/máy chính,
/// phương thức xác thực lại, cửa sổ tươi) là cổng
/// [`crate::sensitive_action`]; kiểu này chỉ là **biên nhận gắn kết**
/// được mint bằng cách tiêu hao grant của cổng đó
/// ([`crate::sensitive_action::SensitiveActionGrant::into_item_evidence`])
/// cho thao tác xóa tệp chồng lấp. Tự thân biên nhận **không** chứng
/// minh mức xác thực lại, phương thức hay độ tin cậy thiết bị nào. Rủi
/// ro tồn dư đã ghi: các trường còn `pub` nên tầng gọi vẫn dựng trực
/// tiếp được; bất biến tầng gọi trong [`crate`] cấm điều đó, và thu hẹp
/// visibility là refactor riêng, không đổi hành vi module này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ItemSensitiveEvidence {
    pub actor: AccountId,
    pub device_id: DeviceId,
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub operation_id: ItemOperationId,
    pub kind: ItemSensitiveKind,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: suy từ hàng tệp
/// hiện tại trong CSDL, không lấy từ chính bản ghi hay từ request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedItemBinding {
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub added_by: AccountId,
    pub quota_bytes: ByteCount,
}

/// Loại thao tác tệp cho khóa idempotency, kèm nguyên nhân của yêu cầu
/// xóa để thử lại khác nguyên nhân bị nhận là xung đột.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemOperationKind {
    RequestDeletion { cause: ItemDeletionCause },
    Restore,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó. Tầng gọi
/// vẫn phải khử trùng lặp định danh vĩnh viễn (xem doc module, A-B-A).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ItemLastOperation {
    pub id: ItemOperationId,
    pub kind: ItemOperationKind,
    pub actor: AccountId,
}

/// Loại sự kiện tệp cho nhật ký kiểm toán và thông báo. Không mang tên
/// tệp, nội dung hay địa chỉ liên lạc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemAuditKind {
    DeletionRequested,
    Restored,
    ProviderDeletionStarted,
    ProviderDeletionProgress,
    ProviderDeletionFailed,
    DeletionCompleted,
}

/// Ai gây ra sự kiện audit: tài khoản thực hiện thao tác, hoặc hệ thống
/// (hết hold, tiến độ/lỗi/hoàn tất của provider).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemAuditActor {
    Account(AccountId),
    System,
}

/// Một sự kiện nhật ký kiểm toán của tệp. Không tên tệp/nội dung/email/
/// tham chiếu provider. `recovery_deadline` chỉ `Some` ở
/// [`ItemAuditKind::DeletionRequested`] chế độ giữ 24 giờ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ItemAuditEvent {
    pub kind: ItemAuditKind,
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub actor: ItemAuditActor,
    pub added_by: AccountId,
    pub requested_by: AccountId,
    pub cause: ItemDeletionCause,
    pub mode: DeleteMode,
    pub recovery_deadline: Option<UnixSeconds>,
    pub occurred_at: UnixSeconds,
}

/// Đối tượng nhận thông báo, theo vai trò tại thời điểm sự kiện. Chỉ
/// mang vai trò, không mang tài khoản: outbox tầng gọi chốt tài khoản
/// người nhận tại thời điểm sự kiện trong cùng giao dịch và dispatch
/// đúng tài khoản đã chốt, không suy lại vai trò lúc gửi (xem doc
/// module). Thông báo không mang `item_id`/tên/ảnh. Đích tiêu thụ
/// giao push/email là sổ
/// [`crate::notification_delivery::NotificationDelivery`], mỗi
/// người nhận × kênh một bản ghi giao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemNotifyTarget {
    Owner,
    Member,
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần sau chuyển trạng thái,
/// theo thứ tự đóng: audit, thông báo, vô hiệu truy cập, xóa cache,
/// bắt đầu xóa provider, giải phóng quota. Enum đóng, không chứa nội
/// dung/tên tệp/email/tham chiếu provider.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ItemDeletionEffect {
    Audit(ItemAuditEvent),
    Notify {
        target: ItemNotifyTarget,
        kind: ItemAuditKind,
    },
    /// Yêu cầu vô hiệu quyền truy cập tệp ngay (độ trễ vé đã cấp B-S2
    /// chưa chốt, xem doc module).
    InvalidateItemAccess {
        item_id: ItemId,
    },
    /// Yêu cầu xóa cache tệp ở thiết bị khi kết nối lại.
    ClearItemCacheOnNextConnect {
        item_id: ItemId,
    },
    BeginProviderDeletion {
        item_id: ItemId,
    },
    /// Chỉ phát ở `Deleted`, đúng `quota_bytes` đúng một lần.
    ReleaseItemQuota {
        item_id: ItemId,
        bytes: ByteCount,
    },
}

/// Kết cục một lần chuyển trạng thái tệp.
#[derive(Clone, PartialEq, Eq)]
pub enum ItemDeletionOutcome {
    Applied {
        effects: Vec<ItemDeletionEffect>,
    },
    /// Thử lại đúng thao tác đã áp dụng: không hiệu ứng mới.
    AlreadyApplied,
    /// Không có gì thay đổi (quan sát chưa tới hạn, tiến độ/lỗi lặp lại
    /// cùng mức); chỉ tiến mốc quan sát khi giờ mới hơn.
    NoChange,
}

/// Lỗi xóa tệp phía server. Phân biệt lý do cho nội bộ; ra ngoài chỉ có
/// [`ItemDeletionError::public_code`] generic duy nhất, cấm đưa
/// `Display`/`Debug` ra API hay log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum ItemDeletionError {
    #[error("clock rollback")]
    ClockRollback,
    #[error("operation id conflict")]
    OperationConflict,
    #[error("snapshot mismatch")]
    SnapshotMismatch,
    #[error("not authorized")]
    NotAuthorized,
    #[error("evidence mismatch")]
    EvidenceMismatch,
    #[error("evidence outside validity window")]
    EvidenceExpired,
    #[error("evidence window too long")]
    EvidenceWindowTooLong,
    #[error("invalid state for operation")]
    InvalidState,
    #[error("deadline passed")]
    DeadlinePassed,
    #[error("counter or deadline overflow")]
    Overflow,
    #[error("invalid item deletion record")]
    InvalidRecord,
    #[error("provider progress regression")]
    ProviderProgressRegression,
    /// Hạn chế tài khoản của actor chặn xóa tệp thường lúc tiêu thụ
    /// (Part B): phía khởi tạo chờ đổi email mất email cũ, hoặc tài
    /// khoản đang khóa phòng thủ. Không mutate, không tiêu hao định
    /// danh.
    #[error("account restricted")]
    AccountRestricted,
    /// Không suy được hạn chế tài khoản của actor: fail-closed tại
    /// điểm tiêu thụ xóa thường, không mutate, không tiêu hao định
    /// danh.
    #[error("restriction unknown")]
    RestrictionUnknown,
}

impl ItemDeletionError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho
    /// mọi biến thể để không lộ lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

redacted_debug!(
    ItemDeletionState,
    ItemProviderEvidence,
    ItemSensitiveEvidence,
    ExpectedItemBinding,
    ItemLastOperation,
    ItemAuditActor,
    ItemAuditEvent,
    ItemDeletionEffect,
    ItemDeletionOutcome,
    ItemDeletionError,
    ItemDeletion,
    ItemDeletionRecord,
);

/// Getter của các trường dùng chung giữa aggregate và bản ghi lưu trữ:
/// một nguồn duy nhất để hai phía không lệch nhau. Định nghĩa trường
/// vẫn tường minh ở từng struct.
macro_rules! item_getters {
    ($($name:ident),+ $(,)?) => {$(
        impl $name {
            #[must_use]
            pub const fn space_id(&self) -> SpaceId {
                self.space_id
            }

            #[must_use]
            pub const fn item_id(&self) -> ItemId {
                self.item_id
            }

            #[must_use]
            pub const fn added_by(&self) -> AccountId {
                self.added_by
            }

            #[must_use]
            pub const fn quota_bytes(&self) -> ByteCount {
                self.quota_bytes
            }

            #[must_use]
            pub const fn state(&self) -> ItemDeletionState {
                self.state
            }

            #[must_use]
            pub const fn provider_failure(&self) -> Option<ItemProviderOutcome> {
                self.provider_failure
            }

            /// Phiên bản bản ghi cho CAS: tăng mỗi lần ghi.
            #[must_use]
            pub const fn generation(&self) -> u64 {
                self.generation
            }

            #[must_use]
            pub const fn last_event_at(&self) -> UnixSeconds {
                self.last_event_at
            }

            #[must_use]
            pub const fn last_operation(&self) -> Option<ItemLastOperation> {
                self.last_operation
            }
        }
    )+};
}

/// Deadline hold khôi phục 24 giờ từ mốc yêu cầu; `None` khi tràn.
/// Một nguồn duy nhất cho yêu cầu xóa và kiểm bản ghi khi dựng lại.
fn hold_deadline(requested_at: UnixSeconds) -> Option<UnixSeconds> {
    requested_at
        .get()
        .checked_add(RECOVERY_HOLD_SECS)
        .map(UnixSeconds::new)
}

/// Cửa sổ hiệu lực của bằng chứng: độ dài dương, không vượt trần đóng
/// `max_window_secs` theo loại bằng chứng (hằng
/// [`crate::cto_policy`]; đúng trần được chấp nhận), và
/// `observed_at <= now < valid_until`. Chỉ gọi sau khi đã kiểm gắn đối
/// tượng, để tráo đối tượng luôn là `EvidenceMismatch` kể cả khi cửa
/// sổ cũng quá dài; độ dài xét trước độ tươi nên cửa sổ không
/// dương/tràn miền/trên trần là `EvidenceWindowTooLong` kể cả khi
/// cũng ngoài cửa sổ hiệu lực.
fn check_evidence_window(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    max_window_secs: i64,
    now: UnixSeconds,
) -> Result<(), ItemDeletionError> {
    if crate::cto_policy::evidence_window_too_long(observed_at, valid_until, max_window_secs) {
        return Err(ItemDeletionError::EvidenceWindowTooLong);
    }
    if observed_at <= now && now < valid_until {
        Ok(())
    } else {
        Err(ItemDeletionError::EvidenceExpired)
    }
}

/// Thêm hiệu ứng thông báo (nếu có người nhận) ngay sau audit; vị trí
/// trong chuỗi hiệu ứng do nơi gọi chốt, hàm này không sắp xếp lại.
fn push_notify(
    effects: &mut Vec<ItemDeletionEffect>,
    target: Option<ItemNotifyTarget>,
    kind: ItemAuditKind,
) {
    if let Some(target) = target {
        effects.push(ItemDeletionEffect::Notify { target, kind });
    }
}

/// Aggregate xóa của một tệp. Không `Clone`, không `Default`: dựng
/// tường minh khi tệp được thêm hoặc `ItemDeletion::rehydrate` từ bản
/// ghi CSDL trong giao dịch của thao tác.
pub struct ItemDeletion {
    space_id: SpaceId,
    item_id: ItemId,
    added_by: AccountId,
    quota_bytes: ByteCount,
    state: ItemDeletionState,
    provider_failure: Option<ItemProviderOutcome>,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<ItemLastOperation>,
}

impl ItemDeletion {
    /// Dựng aggregate cho tệp mới thêm, ở `Present`, `generation` 0.
    /// `added_by`/`quota_bytes` (kích thước ciphertext sau đệm) suy từ
    /// CSDL/server, không từ request. Chỉ trong crate: đường duy nhất
    /// sinh tệp `Present` là commit upload đã kiểm chứng
    /// ([`crate::upload::SpaceItemUpload::commit`]), tầng gọi không tự
    /// dựng được tệp hiện diện ngoài cổng đó.
    #[must_use]
    pub(crate) fn new_present(
        space_id: SpaceId,
        item_id: ItemId,
        added_by: AccountId,
        quota_bytes: ByteCount,
        now: UnixSeconds,
    ) -> Self {
        Self {
            space_id,
            item_id,
            added_by,
            quota_bytes,
            state: ItemDeletionState::Present,
            provider_failure: None,
            generation: 0,
            last_event_at: now,
            last_operation: None,
        }
    }

    /// Tệp chỉ hiển thị ở `Present`: yêu cầu xóa làm mất hiển thị ngay,
    /// kể cả trong hold khôi phục.
    #[must_use]
    pub const fn is_visible(&self) -> bool {
        matches!(self.state, ItemDeletionState::Present)
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), ItemDeletionError> {
        if now < self.last_event_at {
            Err(ItemDeletionError::ClockRollback)
        } else {
            Ok(())
        }
    }

    /// Cổng thử lại của mutation mang khóa idempotency (sau kiểm đồng
    /// hồ): cùng định danh + loại + chủ thể là thử lại (`Ok(true)`, vẫn
    /// phải kiểm ràng buộc/ủy quyền/bằng chứng hiện tại trước khi trả
    /// `AlreadyApplied`); cùng định danh khác bất kỳ yếu tố nào là xung
    /// đột. Thử lại không phải đường tắt qua thẩm quyền.
    fn begin_operation(
        &self,
        operation_id: ItemOperationId,
        kind: ItemOperationKind,
        actor: AccountId,
    ) -> Result<bool, ItemDeletionError> {
        match self.last_operation {
            Some(last) if last.id == operation_id => {
                if last.kind == kind && last.actor == actor {
                    Ok(true)
                } else {
                    Err(ItemDeletionError::OperationConflict)
                }
            }
            _ => Ok(false),
        }
    }

    /// Space của aggregate vòng đời, ảnh chụp và aggregate tệp phải là
    /// một; lệch là fail-closed trước mọi xét quyền.
    fn check_binding(
        &self,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
    ) -> Result<(), ItemDeletionError> {
        if lifecycle.space_id() != snapshot.space_id || snapshot.space_id != self.space_id {
            Err(ItemDeletionError::SnapshotMismatch)
        } else {
            Ok(())
        }
    }

    /// Bằng chứng phải gắn đúng đối tượng của nó trước khi xét cửa sổ
    /// hiệu lực: tráo đối tượng là `EvidenceMismatch` kể cả khi cũng
    /// quá cửa sổ; đúng đối tượng ngoài cửa sổ là `EvidenceExpired`.
    /// Sau gắn kết + cửa sổ, kiểm lại trục hạn chế/khởi tạo của actor
    /// lúc tiêu thụ (Part B) chỉ cho xóa thường `DeleteItem`
    /// (`InitiatorBlocked`, presenter là thiết bị ảnh chụp bằng
    /// chứng đã gắn exact; ánh xạ [`item_restriction_action`]): phía
    /// khởi tạo chờ đổi email/khóa phòng thủ bị chặn kể cả thử lại
    /// exact, hạn chế `Unknown` fail-closed. Rút tệp khi rời và khôi
    /// phục ánh xạ `None` — không xét hạn chế. Nơi gọi đã qua
    /// `check_binding` + ủy quyền vòng đời trước bước này, và kết cục
    /// `AlreadyApplied` của thử lại chỉ trả sau nó: bị từ chối thì
    /// không đổi trạng thái/`generation`/`last_event_at`/
    /// `last_operation`, không tiêu hao định danh thao tác.
    fn check_sensitive(
        &self,
        evidence: &ItemSensitiveEvidence,
        snapshot: &LifecycleSnapshot,
        operation_id: ItemOperationId,
        kind: ItemSensitiveKind,
        now: UnixSeconds,
    ) -> Result<(), ItemDeletionError> {
        let bound = evidence.actor == snapshot.actor
            && evidence.device_id == snapshot.device_id
            && evidence.space_id == self.space_id
            && evidence.item_id == self.item_id
            && evidence.operation_id == operation_id
            && evidence.kind == kind;
        if !bound {
            return Err(ItemDeletionError::EvidenceMismatch);
        }
        check_evidence_window(
            evidence.observed_at,
            evidence.valid_until,
            crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS,
            now,
        )?;
        if let Some(action) = item_restriction_action(kind, self.space_id, self.item_id) {
            check_restriction_at_consume(snapshot.restriction, action, Some(snapshot.device_id))
                .map_err(|denial| match denial {
                    SensitiveActionDenial::RestrictionUnknown => {
                        ItemDeletionError::RestrictionUnknown
                    }
                    _ => ItemDeletionError::AccountRestricted,
                })?;
        }
        Ok(())
    }

    /// Bằng chứng provider: gắn đúng space + tệp trước, rồi cửa sổ
    /// hiệu lực, rồi kết quả/tổng — đúng thứ tự này, không gộp với
    /// kiểm trạng thái ở nơi gọi.
    fn check_provider_evidence(
        &self,
        evidence: &ItemProviderEvidence,
        now: UnixSeconds,
    ) -> Result<(), ItemDeletionError> {
        if evidence.space_id != self.space_id || evidence.item_id != self.item_id {
            return Err(ItemDeletionError::EvidenceMismatch);
        }
        check_evidence_window(
            evidence.observed_at,
            evidence.valid_until,
            crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS,
            now,
        )?;
        if evidence.outcome == ItemProviderOutcome::Unknown
            || evidence.total != self.quota_bytes
            || evidence.deleted > evidence.total
            || (evidence.outcome == ItemProviderOutcome::Complete
                && evidence.deleted != evidence.total)
        {
            return Err(ItemDeletionError::EvidenceMismatch);
        }
        Ok(())
    }

    fn next_generation(&self) -> Result<u64, ItemDeletionError> {
        self.generation
            .checked_add(1)
            .ok_or(ItemDeletionError::Overflow)
    }

    /// `NoChange` quan sát: chỉ tiến mốc quan sát + `generation` khi giờ
    /// mới hơn mốc cũ (lặp lại cùng giờ giữ nguyên, idempotent).
    fn record_observation(
        &mut self,
        now: UnixSeconds,
    ) -> Result<ItemDeletionOutcome, ItemDeletionError> {
        if now > self.last_event_at {
            let generation = self.next_generation()?;
            self.commit(generation, now, self.provider_failure);
        }
        Ok(ItemDeletionOutcome::NoChange)
    }

    /// Chốt một lần ghi đã kiểm tràn `generation` từ trước: lỗi
    /// provider, `generation` và mốc sự kiện đi cùng nhau ở mọi đường
    /// ghi. Trạng thái/thao tác cuối do nơi gọi đặt tường minh.
    fn commit(
        &mut self,
        generation: u64,
        now: UnixSeconds,
        provider_failure: Option<ItemProviderOutcome>,
    ) {
        self.provider_failure = provider_failure;
        self.generation = generation;
        self.last_event_at = now;
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_event(
        &self,
        kind: ItemAuditKind,
        actor: ItemAuditActor,
        requested_by: AccountId,
        cause: ItemDeletionCause,
        mode: DeleteMode,
        recovery_deadline: Option<UnixSeconds>,
        now: UnixSeconds,
    ) -> ItemDeletionEffect {
        ItemDeletionEffect::Audit(ItemAuditEvent {
            kind,
            space_id: self.space_id,
            item_id: self.item_id,
            actor,
            added_by: self.added_by,
            requested_by,
            cause,
            mode,
            recovery_deadline,
            occurred_at: now,
        })
    }

    /// Yêu cầu xóa một tệp: xóa thường theo quyền `DeleteItem` (chủ xóa
    /// được cả tệp thành viên thêm; thành viên chỉ tệp mình thêm khi có
    /// `can_delete_own_items`), hoặc rút tệp khi rời theo
    /// `WithdrawOwnItemsOnLeave` (chỉ tệp chính thành viên hiện tại
    /// thêm, không phụ thuộc quyền xóa thường). Chế độ chốt từ
    /// `lifecycle.delete_mode()` tại yêu cầu; tệp mất hiển thị ngay ở
    /// cả hai chế độ, quota chưa giải phóng ở đường nào.
    ///
    /// # Errors
    ///
    /// Lỗi xóa tệp khi ảnh chụp/bằng chứng lệch, không đủ quyền, sai
    /// trạng thái, tràn deadline/`generation` hoặc đồng hồ rollback; ra
    /// ngoài chỉ trả `public_code`.
    pub fn request_deletion(
        &mut self,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        operation_id: ItemOperationId,
        evidence: &ItemSensitiveEvidence,
        cause: ItemDeletionCause,
        now: UnixSeconds,
    ) -> Result<ItemDeletionOutcome, ItemDeletionError> {
        self.check_clock(now)?;
        let kind = ItemOperationKind::RequestDeletion { cause };
        let replay = self.begin_operation(operation_id, kind, snapshot.actor)?;
        self.check_binding(lifecycle, snapshot)?;
        let (action, sensitive_kind) = match cause {
            ItemDeletionCause::Ordinary => (
                Action::DeleteItem {
                    added_by_actor: self.added_by == snapshot.actor,
                },
                ItemSensitiveKind::DeleteItem,
            ),
            ItemDeletionCause::WithdrawOnLeave => {
                // Rút tệp chỉ cho tệp chính thành viên hiện tại thêm;
                // điều kiện này xét cùng ủy quyền, trước bằng chứng.
                if self.added_by != snapshot.actor || lifecycle.member() != Some(snapshot.actor) {
                    return Err(ItemDeletionError::NotAuthorized);
                }
                (
                    Action::WithdrawOwnItemsOnLeave,
                    ItemSensitiveKind::WithdrawOwnItemsOnLeave,
                )
            }
        };
        if !lifecycle.authorize_action(snapshot, action, now) {
            return Err(ItemDeletionError::NotAuthorized);
        }
        self.check_sensitive(evidence, snapshot, operation_id, sensitive_kind, now)?;
        if replay {
            return Ok(ItemDeletionOutcome::AlreadyApplied);
        }
        if self.state != ItemDeletionState::Present {
            return Err(ItemDeletionError::InvalidState);
        }
        let mode = lifecycle.delete_mode();
        // Kiểm tràn deadline + generation trước mọi mutation.
        let deadline = match mode {
            DeleteMode::Recovery24h => Some(hold_deadline(now).ok_or(ItemDeletionError::Overflow)?),
            DeleteMode::Immediate => None,
        };
        let generation = self.next_generation()?;
        let notify = match cause {
            ItemDeletionCause::WithdrawOnLeave => Some(ItemNotifyTarget::Owner),
            ItemDeletionCause::Ordinary
                if snapshot.actor == lifecycle.owner()
                    && lifecycle.member() == Some(self.added_by) =>
            {
                Some(ItemNotifyTarget::Member)
            }
            ItemDeletionCause::Ordinary => None,
        };
        let mut effects = vec![self.audit_event(
            ItemAuditKind::DeletionRequested,
            ItemAuditActor::Account(snapshot.actor),
            snapshot.actor,
            cause,
            mode,
            deadline,
            now,
        )];
        push_notify(&mut effects, notify, ItemAuditKind::DeletionRequested);
        effects.push(ItemDeletionEffect::InvalidateItemAccess {
            item_id: self.item_id,
        });
        effects.push(ItemDeletionEffect::ClearItemCacheOnNextConnect {
            item_id: self.item_id,
        });
        self.state = match deadline {
            Some(deadline) => ItemDeletionState::RecoveryHold {
                requested_by: snapshot.actor,
                cause,
                requested_at: now,
                deadline,
            },
            None => {
                effects.push(ItemDeletionEffect::BeginProviderDeletion {
                    item_id: self.item_id,
                });
                ItemDeletionState::DeletePendingProvider {
                    requested_by: snapshot.actor,
                    cause,
                    mode,
                    requested_at: now,
                    recovery_deadline: None,
                    provider_progress: None,
                }
            }
        };
        self.commit(generation, now, None);
        self.last_operation = Some(ItemLastOperation {
            id: operation_id,
            kind,
            actor: snapshot.actor,
        });
        Ok(ItemDeletionOutcome::Applied { effects })
    }

    /// Chủ khôi phục một tệp trong hold 24 giờ (`now < deadline`):
    /// quyền `RecoverItem` (chỉ chủ, thiết bị chính; thành viên không
    /// khôi phục được kể cả tệp mình thêm), giữ nguyên
    /// tệp/`added_by`/quota, không xoay epoch, không giải phóng quota.
    ///
    /// # Errors
    ///
    /// Như [`ItemDeletion::request_deletion`], cộng
    /// [`ItemDeletionError::DeadlinePassed`] khi `now >= deadline` mà
    /// hold chưa được `observe_time` chuyển đi.
    pub fn restore(
        &mut self,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        operation_id: ItemOperationId,
        evidence: &ItemSensitiveEvidence,
        now: UnixSeconds,
    ) -> Result<ItemDeletionOutcome, ItemDeletionError> {
        self.check_clock(now)?;
        let replay =
            self.begin_operation(operation_id, ItemOperationKind::Restore, snapshot.actor)?;
        self.check_binding(lifecycle, snapshot)?;
        if !lifecycle.authorize_action(snapshot, Action::RecoverItem, now) {
            return Err(ItemDeletionError::NotAuthorized);
        }
        self.check_sensitive(
            evidence,
            snapshot,
            operation_id,
            ItemSensitiveKind::RestoreItem,
            now,
        )?;
        if replay {
            return Ok(ItemDeletionOutcome::AlreadyApplied);
        }
        let ItemDeletionState::RecoveryHold {
            requested_by,
            cause,
            deadline,
            ..
        } = self.state
        else {
            return Err(ItemDeletionError::InvalidState);
        };
        if now >= deadline {
            return Err(ItemDeletionError::DeadlinePassed);
        }
        let generation = self.next_generation()?;
        let mut effects = vec![self.audit_event(
            ItemAuditKind::Restored,
            ItemAuditActor::Account(snapshot.actor),
            requested_by,
            cause,
            DeleteMode::Recovery24h,
            None,
            now,
        )];
        push_notify(
            &mut effects,
            (snapshot.actor == lifecycle.owner() && lifecycle.member() == Some(self.added_by))
                .then_some(ItemNotifyTarget::Member),
            ItemAuditKind::Restored,
        );
        self.state = ItemDeletionState::Present;
        self.commit(generation, now, None);
        self.last_operation = Some(ItemLastOperation {
            id: operation_id,
            kind: ItemOperationKind::Restore,
            actor: snapshot.actor,
        });
        Ok(ItemDeletionOutcome::Applied { effects })
    }

    /// Quan sát thời gian, idempotent: hold tới/sau deadline chuyển chờ
    /// xóa provider và phát bắt đầu xóa đúng một lần; trạng thái khác
    /// (hoặc hold chưa tới hạn) là `NoChange`, chỉ tiến mốc quan sát
    /// khi giờ mới hơn. Không giải phóng quota ở đường này.
    ///
    /// # Errors
    ///
    /// [`ItemDeletionError::ClockRollback`] hoặc tràn `generation`.
    pub fn observe_time(
        &mut self,
        now: UnixSeconds,
    ) -> Result<ItemDeletionOutcome, ItemDeletionError> {
        self.check_clock(now)?;
        let ItemDeletionState::RecoveryHold {
            requested_by,
            cause,
            requested_at,
            deadline,
        } = self.state
        else {
            return self.record_observation(now);
        };
        if now < deadline {
            return self.record_observation(now);
        }
        let generation = self.next_generation()?;
        let effects = vec![
            self.audit_event(
                ItemAuditKind::ProviderDeletionStarted,
                ItemAuditActor::System,
                requested_by,
                cause,
                DeleteMode::Recovery24h,
                None,
                now,
            ),
            ItemDeletionEffect::BeginProviderDeletion {
                item_id: self.item_id,
            },
        ];
        self.state = ItemDeletionState::DeletePendingProvider {
            requested_by,
            cause,
            mode: DeleteMode::Recovery24h,
            requested_at,
            recovery_deadline: Some(deadline),
            provider_progress: None,
        };
        self.commit(generation, now, self.provider_failure);
        Ok(ItemDeletionOutcome::Applied { effects })
    }

    /// Xác nhận tiến độ xóa một tệp ở provider, idempotent theo tiến
    /// độ/lỗi: tổng phải bằng đúng `quota_bytes`, phần đã xóa không
    /// lùi, `Progress` đủ tổng mà chưa `Complete` vẫn chờ, tiến độ mới
    /// ghi hoặc tăng là `Applied` + audit (kể cả lần ghi đầu
    /// `deleted = 0`), lặp cùng tiến độ/lỗi là `NoChange` không audit
    /// lại và không gỡ lỗi. Lỗi tạm thời không hạ cấp lỗi vĩnh viễn;
    /// lỗi vĩnh viễn mới vào báo chủ, kèm tiến độ tăng khi đã vĩnh
    /// viễn vẫn audit nhưng không báo lại, và không phải ngõ cụt. Chỉ
    /// `Complete` đủ số mới thành `Deleted` và giải phóng đúng
    /// `quota_bytes` đúng một lần (lặp
    /// `Complete` hợp lệ ở `Deleted` là `NoChange` tiến mốc).
    ///
    /// # Errors
    ///
    /// Sai trạng thái, bằng chứng lệch/quá cửa sổ hoặc tiến độ lùi.
    pub fn confirm_provider_deletion(
        &mut self,
        evidence: &ItemProviderEvidence,
        now: UnixSeconds,
    ) -> Result<ItemDeletionOutcome, ItemDeletionError> {
        self.check_clock(now)?;
        self.check_provider_evidence(evidence, now)?;
        let (requested_by, cause, mode, requested_at, recovery_deadline, progress) =
            match self.state {
                ItemDeletionState::Present | ItemDeletionState::RecoveryHold { .. } => {
                    return Err(ItemDeletionError::InvalidState);
                }
                ItemDeletionState::Deleted { .. } => {
                    return if evidence.outcome == ItemProviderOutcome::Complete {
                        self.record_observation(now)
                    } else {
                        Err(ItemDeletionError::InvalidState)
                    };
                }
                ItemDeletionState::DeletePendingProvider {
                    requested_by,
                    cause,
                    mode,
                    requested_at,
                    recovery_deadline,
                    provider_progress,
                } => (
                    requested_by,
                    cause,
                    mode,
                    requested_at,
                    recovery_deadline,
                    provider_progress,
                ),
            };
        if let Some(recorded) = progress
            && evidence.deleted < recorded.deleted
        {
            return Err(ItemDeletionError::ProviderProgressRegression);
        }
        let same_deleted = progress.is_some_and(|p| p.deleted == evidence.deleted);
        match evidence.outcome {
            ItemProviderOutcome::Progress if same_deleted => {
                return self.record_observation(now);
            }
            ItemProviderOutcome::TemporaryFailure
                if same_deleted && self.provider_failure.is_some() =>
            {
                return self.record_observation(now);
            }
            ItemProviderOutcome::DefinitiveFailure
                if same_deleted
                    && self.provider_failure == Some(ItemProviderOutcome::DefinitiveFailure) =>
            {
                return self.record_observation(now);
            }
            _ => {}
        }
        let generation = self.next_generation()?;
        if evidence.outcome == ItemProviderOutcome::Complete {
            let effects = vec![
                self.audit_event(
                    ItemAuditKind::DeletionCompleted,
                    ItemAuditActor::System,
                    requested_by,
                    cause,
                    mode,
                    None,
                    now,
                ),
                ItemDeletionEffect::ReleaseItemQuota {
                    item_id: self.item_id,
                    bytes: self.quota_bytes,
                },
            ];
            self.state = ItemDeletionState::Deleted {
                requested_by,
                cause,
                mode,
                requested_at,
                deleted_at: now,
            };
            self.commit(generation, now, None);
            return Ok(ItemDeletionOutcome::Applied { effects });
        }
        let (audit_kind, new_failure, notify_owner) = match evidence.outcome {
            ItemProviderOutcome::Progress => (ItemAuditKind::ProviderDeletionProgress, None, false),
            ItemProviderOutcome::TemporaryFailure => (
                ItemAuditKind::ProviderDeletionFailed,
                // Lỗi tạm thời không hạ cấp lỗi vĩnh viễn đã ghi.
                if self.provider_failure == Some(ItemProviderOutcome::DefinitiveFailure) {
                    Some(ItemProviderOutcome::DefinitiveFailure)
                } else {
                    Some(ItemProviderOutcome::TemporaryFailure)
                },
                false,
            ),
            ItemProviderOutcome::DefinitiveFailure => (
                ItemAuditKind::ProviderDeletionFailed,
                Some(ItemProviderOutcome::DefinitiveFailure),
                self.provider_failure != Some(ItemProviderOutcome::DefinitiveFailure),
            ),
            ItemProviderOutcome::Complete | ItemProviderOutcome::Unknown => {
                unreachable!("complete handled above, unknown rejected")
            }
        };
        let mut effects = vec![self.audit_event(
            audit_kind,
            ItemAuditActor::System,
            requested_by,
            cause,
            mode,
            None,
            now,
        )];
        push_notify(
            &mut effects,
            notify_owner.then_some(ItemNotifyTarget::Owner),
            ItemAuditKind::ProviderDeletionFailed,
        );
        self.state = ItemDeletionState::DeletePendingProvider {
            requested_by,
            cause,
            mode,
            requested_at,
            recovery_deadline,
            provider_progress: Some(ProviderProgress {
                total: evidence.total,
                deleted: evidence.deleted,
            }),
        };
        self.commit(generation, now, new_failure);
        Ok(ItemDeletionOutcome::Applied { effects })
    }
}

/// Bản ghi lưu trữ của aggregate xóa tệp. Trường riêng, không `Clone`:
/// tầng gọi dựng bằng `ItemDeletionRecord::from_storage` từ hàng CSDL
/// và lưu bản từ [`ItemDeletion::to_record`] trong cùng giao dịch/CAS
/// `generation` với hiệu ứng đã phát.
pub struct ItemDeletionRecord {
    space_id: SpaceId,
    item_id: ItemId,
    added_by: AccountId,
    quota_bytes: ByteCount,
    state: ItemDeletionState,
    provider_failure: Option<ItemProviderOutcome>,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<ItemLastOperation>,
}

item_getters!(ItemDeletion, ItemDeletionRecord);

impl ItemDeletionRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `ItemDeletion::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_storage(
        space_id: SpaceId,
        item_id: ItemId,
        added_by: AccountId,
        quota_bytes: ByteCount,
        state: ItemDeletionState,
        provider_failure: Option<ItemProviderOutcome>,
        generation: u64,
        last_event_at: UnixSeconds,
        last_operation: Option<ItemLastOperation>,
    ) -> Self {
        Self {
            space_id,
            item_id,
            added_by,
            quota_bytes,
            state,
            provider_failure,
            generation,
            last_event_at,
            last_operation,
        }
    }
}

impl ItemDeletion {
    /// Bản ghi để tầng gọi lưu trong cùng giao dịch/CAS `generation`
    /// với hiệu ứng đã phát.
    #[must_use]
    pub fn to_record(&self) -> ItemDeletionRecord {
        ItemDeletionRecord {
            space_id: self.space_id,
            item_id: self.item_id,
            added_by: self.added_by,
            quota_bytes: self.quota_bytes,
            state: self.state,
            provider_failure: self.provider_failure,
            generation: self.generation,
            last_event_at: self.last_event_at,
            last_operation: self.last_operation,
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, kiểm toàn bộ nhất quán và đối
    /// chiếu hàng rào kỳ vọng độc lập (space/tệp/người thêm/quota phải
    /// bằng). Kiểm: mốc sự kiện không ở tương lai, `generation` 0 chỉ
    /// là tệp mới và `generation` tối thiểu theo trạng thái (`Present`
    /// sau khôi phục ≥ 2, hold/chờ `Immediate` ≥ 1, chờ `Recovery24h`
    /// và `Deleted` `Immediate` ≥ 2, `Deleted` `Recovery24h` ≥ 3;
    /// cộng đúng một khi đã ghi tiến độ provider — lỗi đi cùng lần
    /// ghi đó — hoặc mốc sự kiện muộn hơn mốc vào trạng thái đã lưu
    /// (`requested_at` ở hold/chờ `Immediate`, `deleted_at` ở
    /// `Deleted`), hai điều kiện chồng nhau ở chờ `Immediate` vẫn chỉ
    /// cộng một vì một lần ghi provider làm cả hai, còn chờ
    /// `Recovery24h` không lưu mốc vào nên mốc muộn hơn deadline
    /// không cộng),
    /// deadline hold đúng `requested_at + 24 giờ`, nguyên nhân rút tệp
    /// luôn do chính người thêm yêu cầu, mốc khôi phục của trạng thái
    /// chờ theo chế độ, mốc xóa của `Deleted`, tiến độ provider chỉ ở
    /// trạng thái chờ với tổng bằng quota, lỗi provider chỉ ở trạng
    /// thái chờ **kèm tiến độ đã ghi**, và thao tác cuối nhất quán với
    /// trạng thái. Bản ghi giả mạo/lệch mốc đều bị từ chối fail-closed.
    ///
    /// # Errors
    ///
    /// [`ItemDeletionError::InvalidRecord`] khi bất kỳ bất biến nào vỡ,
    /// [`ItemDeletionError::SnapshotMismatch`] khi hàng rào kỳ vọng lệch.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: ItemDeletionRecord,
        expected: &ExpectedItemBinding,
        now: UnixSeconds,
    ) -> Result<Self, ItemDeletionError> {
        if record.space_id != expected.space_id
            || record.item_id != expected.item_id
            || record.added_by != expected.added_by
            || record.quota_bytes != expected.quota_bytes
        {
            return Err(ItemDeletionError::SnapshotMismatch);
        }
        let invalid = ItemDeletionError::InvalidRecord;
        if record.last_event_at > now {
            return Err(invalid);
        }
        // generation 0 chỉ là tệp mới dựng: Present, chưa thao tác,
        // chưa lỗi provider.
        if record.generation == 0
            && (record.state != ItemDeletionState::Present
                || record.last_operation.is_some()
                || record.provider_failure.is_some())
        {
            return Err(invalid);
        }
        // Lỗi provider chỉ tạm thời/vĩnh viễn, chỉ ở trạng thái chờ và
        // luôn kèm tiến độ đã ghi: mọi đường ghi lỗi đều ghi tiến độ
        // trong cùng lần chuyển trạng thái, nên lỗi không tiến độ là
        // bản ghi giả mạo.
        let has_progress = matches!(
            record.state,
            ItemDeletionState::DeletePendingProvider {
                provider_progress: Some(_),
                ..
            }
        );
        match record.provider_failure {
            None => {}
            Some(
                ItemProviderOutcome::TemporaryFailure | ItemProviderOutcome::DefinitiveFailure,
            ) if has_progress => {}
            Some(_) => return Err(invalid),
        }
        // Generation tối thiểu theo số lần ghi bắt buộc trên đường
        // thật để tới đúng nội dung bản ghi này; thấp hơn là bản ghi
        // không thể sinh từ đường thật. Mốc nền: khôi phục là yêu cầu
        // + khôi phục, hold/chờ Immediate là yêu cầu, chờ Recovery24h
        // là yêu cầu + hết hold, Deleted cộng thêm hoàn tất provider.
        // Cộng đúng một lần ghi nữa khi nội dung đòi một lần ghi sau
        // khi vào trạng thái: đã ghi tiến độ provider (lỗi provider
        // đi cùng lần ghi tiến độ đó, không cộng riêng), hoặc mốc sự
        // kiện muộn hơn mốc vào trạng thái đã lưu (hold/chờ Immediate:
        // `requested_at`; Deleted: `deleted_at`) — quan sát/phát lại
        // muộn tiến mốc bằng một lần ghi riêng. Hai điều kiện chồng
        // nhau ở chờ Immediate chỉ cộng một, không cộng hai: một lần
        // ghi provider duy nhất vừa ghi tiến độ/lỗi vừa tiến mốc sự
        // kiện tới giờ của nó, nên tiến độ kèm mốc muộn vẫn là
        // nền + 1 trên đường thật. Chờ Recovery24h không lưu mốc vào
        // trạng thái (quan sát hết hold có thể muộn hơn deadline bao
        // lâu cũng chỉ là lần ghi vào trạng thái), nên mốc muộn hơn
        // deadline không cộng gì; chỉ tiến độ mới cộng.
        let extra_write = |needed: bool| u64::from(needed);
        let min_generation = match record.state {
            ItemDeletionState::Present => match record.last_operation {
                Some(last) if last.kind == ItemOperationKind::Restore => 2,
                _ => 0,
            },
            ItemDeletionState::RecoveryHold { requested_at, .. } => {
                1 + extra_write(record.last_event_at > requested_at)
            }
            ItemDeletionState::DeletePendingProvider {
                mode: DeleteMode::Immediate,
                requested_at,
                provider_progress,
                ..
            } => {
                1 + extra_write(provider_progress.is_some() || record.last_event_at > requested_at)
            }
            ItemDeletionState::DeletePendingProvider {
                mode: DeleteMode::Recovery24h,
                provider_progress,
                ..
            } => 2 + extra_write(provider_progress.is_some()),
            ItemDeletionState::Deleted {
                mode, deleted_at, ..
            } => {
                let base = match mode {
                    DeleteMode::Immediate => 2,
                    DeleteMode::Recovery24h => 3,
                };
                base + extra_write(record.last_event_at > deleted_at)
            }
        };
        if record.generation < min_generation {
            return Err(invalid);
        }
        // (requested_by, cause) của trạng thái không phải Present, để
        // đối chiếu thao tác cuối và nguyên nhân rút tệp.
        let non_present = match record.state {
            ItemDeletionState::Present => None,
            ItemDeletionState::RecoveryHold {
                requested_by,
                cause,
                requested_at,
                deadline,
            } => {
                if hold_deadline(requested_at) != Some(deadline)
                    || requested_at > record.last_event_at
                    || record.last_event_at >= deadline
                {
                    return Err(invalid);
                }
                Some((requested_by, cause))
            }
            ItemDeletionState::DeletePendingProvider {
                requested_by,
                cause,
                mode,
                requested_at,
                recovery_deadline,
                provider_progress,
            } => {
                let deadline_ok = match mode {
                    DeleteMode::Immediate => {
                        recovery_deadline.is_none() && requested_at <= record.last_event_at
                    }
                    DeleteMode::Recovery24h => {
                        recovery_deadline == hold_deadline(requested_at)
                            && recovery_deadline.is_some_and(|d| record.last_event_at >= d)
                    }
                };
                let progress_ok = provider_progress.is_none_or(|progress| {
                    progress.total == record.quota_bytes && progress.deleted <= progress.total
                });
                if !deadline_ok || !progress_ok {
                    return Err(invalid);
                }
                Some((requested_by, cause))
            }
            ItemDeletionState::Deleted {
                requested_by,
                cause,
                mode,
                requested_at,
                deleted_at,
            } => {
                let mode_ok = match mode {
                    DeleteMode::Immediate => true,
                    DeleteMode::Recovery24h => {
                        hold_deadline(requested_at).is_some_and(|d| deleted_at >= d)
                    }
                };
                if requested_at > deleted_at || deleted_at > record.last_event_at || !mode_ok {
                    return Err(invalid);
                }
                Some((requested_by, cause))
            }
        };
        if let Some((requested_by, cause)) = non_present
            && cause == ItemDeletionCause::WithdrawOnLeave
            && requested_by != record.added_by
        {
            return Err(invalid);
        }
        // Thao tác cuối nhất quán trạng thái: yêu cầu xóa dẫn tới trạng
        // thái không phải Present với chủ thể/nguyên nhân khớp, khôi
        // phục dẫn về Present; trạng thái không phải Present luôn có
        // thao tác yêu cầu đó (quan sát/provider không ghi đè nó).
        let last_ok = match (non_present, record.last_operation) {
            (None, None) => true,
            (None, Some(last)) => last.kind == ItemOperationKind::Restore,
            (Some((requested_by, cause)), Some(last)) => {
                last.kind == ItemOperationKind::RequestDeletion { cause }
                    && last.actor == requested_by
            }
            (Some(_), None) => false,
        };
        if !last_ok {
            return Err(invalid);
        }
        Ok(Self {
            space_id: record.space_id,
            item_id: record.item_id,
            added_by: record.added_by,
            quota_bytes: record.quota_bytes,
            state: record.state,
            provider_failure: record.provider_failure,
            generation: record.generation,
            last_event_at: record.last_event_at,
            last_operation: record.last_operation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{LifecycleOperationId, TransferId};
    use crate::lease::{AccountState, DeviceState, MembershipState, PolicyVersion};
    use crate::lifecycle::{
        ProviderDeletionEvidence, ProviderDeletionOutcome, RecipientCloudReadiness,
        RecipientCloudReadinessEvidence, SensitiveOperationEvidence, SensitiveOperationKind,
    };
    use crate::permission::{DeviceContext, MemberPermissions};
    use crate::sensitive_action::{AccountRestriction, RestrictionInitiator};
    use crate::space::{Epoch, Role};
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const HOLD: i64 = RECOVERY_HOLD_SECS;
    const ALL: MemberPermissions = MemberPermissions {
        can_view: true,
        can_add: true,
        can_delete_own_items: true,
        can_delete_space: true,
    };

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    fn account(n: u128) -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    struct Fx {
        space: SpaceId,
        owner: AccountId,
        member: AccountId,
        outsider: AccountId,
        owner_device: DeviceId,
        member_device: DeviceId,
        item: ItemId,
    }

    impl Fx {
        fn device_for(&self, actor: AccountId) -> DeviceId {
            if actor == self.owner {
                self.owner_device
            } else {
                self.member_device
            }
        }
    }

    fn fx() -> Fx {
        Fx {
            space: SpaceId::from_uuid(Uuid::from_u128(100)).unwrap(),
            owner: account(1),
            member: account(2),
            outsider: account(3),
            owner_device: DeviceId::from_uuid(Uuid::from_u128(201)).unwrap(),
            member_device: DeviceId::from_uuid(Uuid::from_u128(202)).unwrap(),
            item: ItemId::from_uuid(Uuid::from_u128(300)).unwrap(),
        }
    }

    fn lc(f: &Fx, mode: DeleteMode, member: Option<AccountId>) -> SpaceLifecycle {
        SpaceLifecycle::new(
            f.space,
            f.owner,
            member,
            mode,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap()
    }

    fn lc_active(f: &Fx, mode: DeleteMode) -> SpaceLifecycle {
        lc(f, mode, Some(f.member))
    }

    fn snap(f: &Fx, space: &SpaceLifecycle, actor: AccountId) -> LifecycleSnapshot {
        let role = if actor == space.owner() {
            Role::Owner
        } else {
            Role::Member
        };
        LifecycleSnapshot {
            space_id: f.space,
            actor,
            device_id: f.device_for(actor),
            account: AccountState::Active,
            membership: MembershipState::Active(role),
            member_permissions: ALL,
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: space.owner(),
            expected_member: space.member(),
            epoch: space.epoch(),
            policy_version: space.policy_version(),
            restriction: AccountRestriction::None,
        }
    }

    fn item(f: &Fx, added_by: AccountId, quota: u64) -> ItemDeletion {
        ItemDeletion::new_present(f.space, f.item, added_by, ByteCount::new(quota), at(0))
    }

    fn window(now: UnixSeconds) -> (UnixSeconds, UnixSeconds) {
        (
            UnixSeconds::new(now.get() - 10),
            UnixSeconds::new(now.get().saturating_add(290)),
        )
    }

    fn ev(
        f: &Fx,
        actor: AccountId,
        op: ItemOperationId,
        kind: ItemSensitiveKind,
        now: UnixSeconds,
    ) -> ItemSensitiveEvidence {
        let (observed_at, valid_until) = window(now);
        ItemSensitiveEvidence {
            actor,
            device_id: f.device_for(actor),
            space_id: f.space,
            item_id: f.item,
            operation_id: op,
            kind,
            observed_at,
            valid_until,
        }
    }

    fn prov(
        f: &Fx,
        total: u64,
        deleted: u64,
        outcome: ItemProviderOutcome,
        now: UnixSeconds,
    ) -> ItemProviderEvidence {
        let (observed_at, valid_until) = window(now);
        ItemProviderEvidence {
            space_id: f.space,
            item_id: f.item,
            total: ByteCount::new(total),
            deleted: ByteCount::new(deleted),
            outcome,
            observed_at,
            valid_until,
        }
    }

    fn kind_of(cause: ItemDeletionCause) -> ItemSensitiveKind {
        match cause {
            ItemDeletionCause::Ordinary => ItemSensitiveKind::DeleteItem,
            ItemDeletionCause::WithdrawOnLeave => ItemSensitiveKind::WithdrawOwnItemsOnLeave,
        }
    }

    fn req(
        f: &Fx,
        item: &mut ItemDeletion,
        space: &SpaceLifecycle,
        actor: AccountId,
        cause: ItemDeletionCause,
        now: UnixSeconds,
    ) -> (
        ItemOperationId,
        Result<ItemDeletionOutcome, ItemDeletionError>,
    ) {
        let op = ItemOperationId::new();
        let result = item.request_deletion(
            space,
            &snap(f, space, actor),
            op,
            &ev(f, actor, op, kind_of(cause), now),
            cause,
            now,
        );
        (op, result)
    }

    fn restore(
        f: &Fx,
        item: &mut ItemDeletion,
        space: &SpaceLifecycle,
        actor: AccountId,
        now: UnixSeconds,
    ) -> (
        ItemOperationId,
        Result<ItemDeletionOutcome, ItemDeletionError>,
    ) {
        let op = ItemOperationId::new();
        let result = item.restore(
            space,
            &snap(f, space, actor),
            op,
            &ev(f, actor, op, ItemSensitiveKind::RestoreItem, now),
            now,
        );
        (op, result)
    }

    fn effects(outcome: ItemDeletionOutcome) -> Vec<ItemDeletionEffect> {
        match outcome {
            ItemDeletionOutcome::Applied { effects } => effects,
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    fn audit_kinds(effects: &[ItemDeletionEffect]) -> Vec<ItemAuditKind> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                ItemDeletionEffect::Audit(event) => Some(event.kind),
                _ => None,
            })
            .collect()
    }

    fn has_release(effects: &[ItemDeletionEffect]) -> bool {
        effects
            .iter()
            .any(|effect| matches!(effect, ItemDeletionEffect::ReleaseItemQuota { .. }))
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_effect(
        f: &Fx,
        kind: ItemAuditKind,
        actor: ItemAuditActor,
        added_by: AccountId,
        requested_by: AccountId,
        cause: ItemDeletionCause,
        mode: DeleteMode,
        recovery_deadline: Option<UnixSeconds>,
        now: UnixSeconds,
    ) -> ItemDeletionEffect {
        ItemDeletionEffect::Audit(ItemAuditEvent {
            kind,
            space_id: f.space,
            item_id: f.item,
            actor,
            added_by,
            requested_by,
            cause,
            mode,
            recovery_deadline,
            occurred_at: now,
        })
    }

    fn lc_ev(
        f: &Fx,
        actor: AccountId,
        op: LifecycleOperationId,
        kind: SensitiveOperationKind,
        now: UnixSeconds,
    ) -> SensitiveOperationEvidence {
        let (observed_at, valid_until) = window(now);
        SensitiveOperationEvidence {
            actor,
            device_id: f.device_for(actor),
            space_id: f.space,
            operation_id: op,
            kind,
            observed_at,
            valid_until,
        }
    }

    /// Tệp thành viên thêm, chủ yêu cầu xóa ở at(100) theo `mode`;
    /// trả cả op yêu cầu. Fixture duy nhất cho hold/chờ provider.
    fn requested_item(f: &Fx, mode: DeleteMode) -> (SpaceLifecycle, ItemDeletion, ItemOperationId) {
        let space = lc_active(f, mode);
        let mut item = item(f, f.member, 100);
        let (op, result) = req(
            f,
            &mut item,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        effects(result.unwrap());
        (space, item, op)
    }

    /// Tệp của thành viên vào hold ở at(100) trong space Recovery24h.
    fn item_in_hold(f: &Fx) -> (SpaceLifecycle, ItemDeletion) {
        let (space, item, _) = requested_item(f, DeleteMode::Recovery24h);
        (space, item)
    }

    /// Tệp của thành viên vào chờ provider (Immediate) ở at(100).
    fn item_pending(f: &Fx) -> (SpaceLifecycle, ItemDeletion) {
        let (space, item, _) = requested_item(f, DeleteMode::Immediate);
        (space, item)
    }

    #[test]
    fn owner_deletes_own_and_current_member_item_recovery_hold() {
        let f = fx();
        for (added_by, notify) in [(f.owner, None), (f.member, Some(ItemNotifyTarget::Member))] {
            let space = lc_active(&f, DeleteMode::Recovery24h);
            let mut item = item(&f, added_by, 100);
            assert!(item.is_visible());
            assert_eq!(item.generation(), 0);
            let (_, result) = req(
                &f,
                &mut item,
                &space,
                f.owner,
                ItemDeletionCause::Ordinary,
                at(100),
            );
            let mut expected = vec![audit_effect(
                &f,
                ItemAuditKind::DeletionRequested,
                ItemAuditActor::Account(f.owner),
                added_by,
                f.owner,
                ItemDeletionCause::Ordinary,
                DeleteMode::Recovery24h,
                Some(at(100 + HOLD)),
                at(100),
            )];
            if let Some(target) = notify {
                expected.push(ItemDeletionEffect::Notify {
                    target,
                    kind: ItemAuditKind::DeletionRequested,
                });
            }
            expected.push(ItemDeletionEffect::InvalidateItemAccess { item_id: f.item });
            expected.push(ItemDeletionEffect::ClearItemCacheOnNextConnect { item_id: f.item });
            let fx_effects = effects(result.unwrap());
            assert_eq!(fx_effects, expected);
            assert!(!has_release(&fx_effects));
            assert!(!item.is_visible());
            assert_eq!(
                item.state(),
                ItemDeletionState::RecoveryHold {
                    requested_by: f.owner,
                    cause: ItemDeletionCause::Ordinary,
                    requested_at: at(100),
                    deadline: at(100 + HOLD),
                }
            );
            assert_eq!(item.generation(), 1);
            assert_eq!(item.last_event_at(), at(100));
        }
        // Chủ xóa tệp người cũ (thành viên hiện tại khác người thêm):
        // không báo thành viên hiện tại.
        let space = lc_active(&f, DeleteMode::Recovery24h);
        let mut former_item = item(&f, f.outsider, 100);
        let (_, result) = req(
            &f,
            &mut former_item,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        assert_eq!(effects(result.unwrap()).len(), 3);
    }

    #[test]
    fn member_deletes_own_only_with_grant_never_owner_item() {
        let f = fx();
        let space = lc_active(&f, DeleteMode::Recovery24h);
        // Có grant: xóa tệp mình, audit-only (không tự báo).
        let mut own = item(&f, f.member, 100);
        let (_, result) = req(
            &f,
            &mut own,
            &space,
            f.member,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        let fx_effects = effects(result.unwrap());
        assert_eq!(fx_effects.len(), 3);
        assert_eq!(
            audit_kinds(&fx_effects),
            vec![ItemAuditKind::DeletionRequested]
        );
        // Không grant: từ chối, không mutate.
        let mut own2 = item(&f, f.member, 100);
        let mut snapshot = snap(&f, &space, f.member);
        snapshot.member_permissions.can_delete_own_items = false;
        let op = ItemOperationId::new();
        assert_eq!(
            own2.request_deletion(
                &space,
                &snapshot,
                op,
                &ev(&f, f.member, op, ItemSensitiveKind::DeleteItem, at(100)),
                ItemDeletionCause::Ordinary,
                at(100),
            ),
            Err(ItemDeletionError::NotAuthorized)
        );
        assert_eq!(own2.state(), ItemDeletionState::Present);
        assert_eq!(own2.generation(), 0);
        // Thành viên không xóa tệp chủ thêm kể cả đủ grant.
        let mut owner_item = item(&f, f.owner, 100);
        let (_, result) = req(
            &f,
            &mut owner_item,
            &space,
            f.member,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        assert!(owner_item.is_visible());
    }

    #[test]
    fn withdraw_on_leave_without_grant_notifies_owner() {
        let f = fx();
        for mode in [DeleteMode::Recovery24h, DeleteMode::Immediate] {
            let space = lc_active(&f, mode);
            let mut item = item(&f, f.member, 100);
            let mut snapshot = snap(&f, &space, f.member);
            snapshot.member_permissions.can_delete_own_items = false;
            let op = ItemOperationId::new();
            let result = item.request_deletion(
                &space,
                &snapshot,
                op,
                &ev(
                    &f,
                    f.member,
                    op,
                    ItemSensitiveKind::WithdrawOwnItemsOnLeave,
                    at(100),
                ),
                ItemDeletionCause::WithdrawOnLeave,
                at(100),
            );
            let fx_effects = effects(result.unwrap());
            assert_eq!(
                fx_effects[0],
                audit_effect(
                    &f,
                    ItemAuditKind::DeletionRequested,
                    ItemAuditActor::Account(f.member),
                    f.member,
                    f.member,
                    ItemDeletionCause::WithdrawOnLeave,
                    mode,
                    (mode == DeleteMode::Recovery24h).then(|| at(100 + HOLD)),
                    at(100),
                )
            );
            assert_eq!(
                fx_effects[1],
                ItemDeletionEffect::Notify {
                    target: ItemNotifyTarget::Owner,
                    kind: ItemAuditKind::DeletionRequested,
                }
            );
            assert!(!has_release(&fx_effects));
            assert!(!item.is_visible());
        }
    }

    #[test]
    fn withdraw_rejected_wrong_added_by_not_current_member_or_owner() {
        let f = fx();
        let space = lc_active(&f, DeleteMode::Recovery24h);
        // Sai added_by: thành viên rút tệp chủ thêm.
        let mut owner_item = item(&f, f.owner, 100);
        let (_, result) = req(
            &f,
            &mut owner_item,
            &space,
            f.member,
            ItemDeletionCause::WithdrawOnLeave,
            at(100),
        );
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        // Chủ không có đường rút tệp.
        let mut own = item(&f, f.owner, 100);
        let (_, result) = req(
            &f,
            &mut own,
            &space,
            f.owner,
            ItemDeletionCause::WithdrawOnLeave,
            at(100),
        );
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        // Không còn là thành viên hiện tại (đã rời): rút bị từ chối.
        let mut departed = lc_active(&f, DeleteMode::Recovery24h);
        departed
            .observe_member_departure(LifecycleOperationId::new(), f.member, at(10))
            .unwrap();
        let mut member_item = item(&f, f.member, 100);
        let (_, result) = req(
            &f,
            &mut member_item,
            &departed,
            f.member,
            ItemDeletionCause::WithdrawOnLeave,
            at(100),
        );
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        assert!(member_item.is_visible());
    }

    #[test]
    fn secondary_outsider_unknown_and_snapshot_mismatch_rejected() {
        let f = fx();
        let space = lc_active(&f, DeleteMode::Recovery24h);
        // Thiết bị phụ: chủ và thành viên đều không xóa/khôi phục được.
        for actor in [f.owner, f.member] {
            let mut item = item(&f, actor, 100);
            let mut snapshot = snap(&f, &space, actor);
            snapshot.device = DeviceState::Active(DeviceContext::Secondary);
            let op = ItemOperationId::new();
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snapshot,
                    op,
                    &ev(&f, actor, op, ItemSensitiveKind::DeleteItem, at(100)),
                    ItemDeletionCause::Ordinary,
                    at(100),
                ),
                Err(ItemDeletionError::NotAuthorized),
                "{actor}"
            );
        }
        let (space2, mut held) = item_in_hold(&f);
        let mut snapshot = snap(&f, &space2, f.owner);
        snapshot.device = DeviceState::Active(DeviceContext::Secondary);
        let op = ItemOperationId::new();
        assert_eq!(
            held.restore(
                &space2,
                &snapshot,
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::RestoreItem, at(200)),
                at(200),
            ),
            Err(ItemDeletionError::NotAuthorized)
        );
        // Outsider và các trạng thái Unknown/thu hồi đều fail-closed.
        let mut item = item(&f, f.member, 100);
        let (_, result) = req(
            &f,
            &mut item,
            &space,
            f.outsider,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        for mutate in [
            |s: &mut LifecycleSnapshot| s.account = AccountState::Unknown,
            |s: &mut LifecycleSnapshot| s.account = AccountState::Inactive,
            |s: &mut LifecycleSnapshot| s.membership = MembershipState::Unknown,
            |s: &mut LifecycleSnapshot| s.membership = MembershipState::NotMember,
            |s: &mut LifecycleSnapshot| s.device = DeviceState::Unknown,
            |s: &mut LifecycleSnapshot| s.device = DeviceState::Revoked,
        ] {
            let mut snapshot = snap(&f, &space, f.owner);
            mutate(&mut snapshot);
            let op = ItemOperationId::new();
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snapshot,
                    op,
                    &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100)),
                    ItemDeletionCause::Ordinary,
                    at(100),
                ),
                Err(ItemDeletionError::NotAuthorized)
            );
        }
        assert!(item.is_visible());
        // Lệch space giữa ảnh chụp/aggregate vòng đời/tệp: SnapshotMismatch.
        let other_space = SpaceId::from_uuid(Uuid::from_u128(101)).unwrap();
        let mut snapshot = snap(&f, &space, f.owner);
        snapshot.space_id = other_space;
        let op = ItemOperationId::new();
        assert_eq!(
            item.request_deletion(
                &space,
                &snapshot,
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100)),
                ItemDeletionCause::Ordinary,
                at(100),
            ),
            Err(ItemDeletionError::SnapshotMismatch)
        );
        let foreign = SpaceLifecycle::new(
            other_space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        let (_, result) = req(
            &f,
            &mut item,
            &foreign,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        assert_eq!(result, Err(ItemDeletionError::SnapshotMismatch));
    }

    /// Các aggregate vòng đời ở trạng thái space chặn xóa/khôi phục tệp.
    fn blocking_spaces(f: &Fx) -> Vec<SpaceLifecycle> {
        let mut locked = lc_active(f, DeleteMode::Recovery24h);
        locked
            .set_security_lock(LifecycleOperationId::new(), at(10))
            .unwrap();
        let mut closure = lc_active(f, DeleteMode::Recovery24h);
        let op = LifecycleOperationId::new();
        closure
            .begin_account_closure_transfer(
                &snap(f, &closure, f.owner),
                op,
                TransferId::new(),
                &lc_ev(
                    f,
                    f.owner,
                    op,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(10),
                ),
                at(10),
            )
            .unwrap();
        let mut space_hold = lc_active(f, DeleteMode::Recovery24h);
        let op = LifecycleOperationId::new();
        space_hold
            .request_delete(
                &snap(f, &space_hold, f.owner),
                op,
                &lc_ev(f, f.owner, op, SensitiveOperationKind::DeleteSpace, at(10)),
                at(10),
            )
            .unwrap();
        let mut space_pending = lc_active(f, DeleteMode::Immediate);
        let op = LifecycleOperationId::new();
        space_pending
            .request_delete(
                &snap(f, &space_pending, f.owner),
                op,
                &lc_ev(f, f.owner, op, SensitiveOperationKind::DeleteSpace, at(10)),
                at(10),
            )
            .unwrap();
        let mut space_deleted = lc_active(f, DeleteMode::Immediate);
        let op = LifecycleOperationId::new();
        space_deleted
            .request_delete(
                &snap(f, &space_deleted, f.owner),
                op,
                &lc_ev(f, f.owner, op, SensitiveOperationKind::DeleteSpace, at(10)),
                at(10),
            )
            .unwrap();
        let (observed_at, valid_until) = window(at(20));
        space_deleted
            .confirm_provider_deletion(
                &ProviderDeletionEvidence {
                    space_id: f.space,
                    total: ByteCount::ZERO,
                    deleted: ByteCount::ZERO,
                    outcome: ProviderDeletionOutcome::Complete,
                    observed_at,
                    valid_until,
                },
                at(20),
            )
            .unwrap();
        let mut copying = lc_active(f, DeleteMode::Recovery24h);
        let op = LifecycleOperationId::new();
        copying
            .request_transfer(
                &snap(f, &copying, f.owner),
                op,
                TransferId::new(),
                &lc_ev(
                    f,
                    f.owner,
                    op,
                    SensitiveOperationKind::TransferOwnership,
                    at(10),
                ),
                at(10),
            )
            .unwrap();
        let op = LifecycleOperationId::new();
        let (observed_at, valid_until) = window(at(20));
        copying
            .begin_transfer_copy(
                &snap(f, &copying, f.member),
                op,
                &lc_ev(
                    f,
                    f.member,
                    op,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(20),
                ),
                &RecipientCloudReadinessEvidence {
                    space_id: f.space,
                    recipient: f.member,
                    state: RecipientCloudReadiness::Ready {
                        available: ByteCount::new(1000),
                        required: ByteCount::new(500),
                    },
                    observed_at,
                    valid_until,
                },
                at(20),
            )
            .unwrap();
        vec![
            locked,
            closure,
            space_hold,
            space_pending,
            space_deleted,
            copying,
        ]
    }

    #[test]
    fn space_states_block_delete_and_restore_copying_freezes_recover_item() {
        let f = fx();
        for space in blocking_spaces(&f) {
            let mut item = item(&f, f.owner, 100);
            let (_, result) = req(
                &f,
                &mut item,
                &space,
                f.owner,
                ItemDeletionCause::Ordinary,
                at(100),
            );
            assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
            assert!(item.is_visible());
            let (_, mut held) = item_in_hold(&f);
            let (_, result) = restore(&f, &mut held, &space, f.owner, at(200));
            assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
            assert!(!held.is_visible());
        }
        // Đang chép chuyển chủ: trạng thái nền vẫn Active nhưng đóng
        // băng ghi chặn cả RecoverItem (không chỉ DeleteItem).
        let copying = blocking_spaces(&f).pop().unwrap();
        let snapshot = snap(&f, &copying, f.owner);
        assert!(!copying.authorize_action(&snapshot, Action::RecoverItem, at(100)));
        assert!(!copying.authorize_action(
            &snapshot,
            Action::DeleteItem {
                added_by_actor: true
            },
            at(100)
        ));
        assert!(copying.authorize_action(&snapshot, Action::View, at(100)));
    }

    #[test]
    fn owner_restores_member_item_active_and_draft_member_never_restores() {
        let f = fx();
        // Active: chủ khôi phục tệp thành viên hiện tại, báo thành viên,
        // giữ added_by/quota, hiển thị lại.
        let (space, mut held) = item_in_hold(&f);
        let (_, result) = restore(&f, &mut held, &space, f.member, at(200));
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        let (_, result) = restore(&f, &mut held, &space, f.owner, at(200));
        assert_eq!(
            effects(result.unwrap()),
            vec![
                audit_effect(
                    &f,
                    ItemAuditKind::Restored,
                    ItemAuditActor::Account(f.owner),
                    f.member,
                    f.owner,
                    ItemDeletionCause::Ordinary,
                    DeleteMode::Recovery24h,
                    None,
                    at(200),
                ),
                ItemDeletionEffect::Notify {
                    target: ItemNotifyTarget::Member,
                    kind: ItemAuditKind::Restored,
                },
            ]
        );
        assert!(held.is_visible());
        assert_eq!(held.added_by(), f.member);
        assert_eq!(held.quota_bytes(), ByteCount::new(100));
        // Sau khôi phục xóa lại bằng thao tác mới được (chu kỳ mới).
        let (_, result) = req(
            &f,
            &mut held,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(300),
        );
        effects(result.unwrap());
        // DraftOrInvited sau khi thành viên rời: chủ vẫn khôi phục được
        // tệp người cũ, không báo ai.
        let (mut space2, mut held2) = item_in_hold(&f);
        space2
            .observe_member_departure(LifecycleOperationId::new(), f.member, at(150))
            .unwrap();
        let (_, result) = restore(&f, &mut held2, &space2, f.owner, at(200));
        assert_eq!(effects(result.unwrap()).len(), 1);
        assert!(held2.is_visible());
        // Chủ khôi phục tệp của mình: audit-only.
        let space3 = lc_active(&f, DeleteMode::Recovery24h);
        let mut own = item(&f, f.owner, 100);
        req(
            &f,
            &mut own,
            &space3,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(100),
        )
        .1
        .unwrap();
        let (_, result) = restore(&f, &mut own, &space3, f.owner, at(200));
        assert_eq!(effects(result.unwrap()).len(), 1);
    }

    #[test]
    fn immediate_mode_pending_no_restore_begin_last() {
        let f = fx();
        let (space, mut pending) = item_pending(&f);
        assert_eq!(
            pending.state(),
            ItemDeletionState::DeletePendingProvider {
                requested_by: f.owner,
                cause: ItemDeletionCause::Ordinary,
                mode: DeleteMode::Immediate,
                requested_at: at(100),
                recovery_deadline: None,
                provider_progress: None,
            }
        );
        let (_, result) = restore(&f, &mut pending, &space, f.owner, at(200));
        assert_eq!(result, Err(ItemDeletionError::InvalidState));
        // Hiệu ứng yêu cầu Immediate: BeginProviderDeletion ở cuối.
        let space2 = lc_active(&f, DeleteMode::Immediate);
        let mut item = item(&f, f.owner, 100);
        let (_, result) = req(
            &f,
            &mut item,
            &space2,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        let fx_effects = effects(result.unwrap());
        assert_eq!(
            fx_effects.last(),
            Some(&ItemDeletionEffect::BeginProviderDeletion { item_id: f.item })
        );
        assert!(!has_release(&fx_effects));
    }

    #[test]
    fn deadline_boundary_restore_observe_once() {
        let f = fx();
        // deadline - 1: khôi phục được.
        let (space, mut held) = item_in_hold(&f);
        let (_, result) = restore(&f, &mut held, &space, f.owner, at(99 + HOLD));
        effects(result.unwrap());
        assert!(held.is_visible());
        // Tại deadline: DeadlinePassed, không mutate; observe chuyển
        // chờ provider + Begin đúng một lần, lặp lại NoChange.
        let (space, mut held) = item_in_hold(&f);
        assert_eq!(
            held.observe_time(at(99 + HOLD)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        let generation = held.generation();
        let (_, result) = restore(&f, &mut held, &space, f.owner, at(100 + HOLD));
        assert_eq!(result, Err(ItemDeletionError::DeadlinePassed));
        assert_eq!(held.generation(), generation);
        let fx_effects = effects(held.observe_time(at(100 + HOLD)).unwrap());
        assert_eq!(
            fx_effects,
            vec![
                audit_effect(
                    &f,
                    ItemAuditKind::ProviderDeletionStarted,
                    ItemAuditActor::System,
                    f.member,
                    f.owner,
                    ItemDeletionCause::Ordinary,
                    DeleteMode::Recovery24h,
                    None,
                    at(100 + HOLD),
                ),
                ItemDeletionEffect::BeginProviderDeletion { item_id: f.item },
            ]
        );
        assert_eq!(
            held.state(),
            ItemDeletionState::DeletePendingProvider {
                requested_by: f.owner,
                cause: ItemDeletionCause::Ordinary,
                mode: DeleteMode::Recovery24h,
                requested_at: at(100),
                recovery_deadline: Some(at(100 + HOLD)),
                provider_progress: None,
            }
        );
        assert_eq!(
            held.observe_time(at(200 + HOLD)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        let (_, result) = restore(&f, &mut held, &space, f.owner, at(300 + HOLD));
        assert_eq!(result, Err(ItemDeletionError::InvalidState));
    }

    #[test]
    fn mode_change_after_request_does_not_affect_old_request_either_way() {
        let f = fx();
        // Hold rồi đổi sang Immediate: vẫn khôi phục được trong hạn.
        let (mut space, mut held) = item_in_hold(&f);
        let op = LifecycleOperationId::new();
        space
            .change_delete_mode(
                &snap(&f, &space, f.owner),
                op,
                &lc_ev(
                    &f,
                    f.owner,
                    op,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(150),
                ),
                DeleteMode::Immediate,
                at(150),
            )
            .unwrap();
        let (_, result) = restore(&f, &mut held, &space, f.owner, at(200));
        effects(result.unwrap());
        // Yêu cầu mới sau đổi chế độ dùng chế độ mới.
        let (_, result) = req(
            &f,
            &mut held,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(300),
        );
        effects(result.unwrap());
        assert!(matches!(
            held.state(),
            ItemDeletionState::DeletePendingProvider {
                mode: DeleteMode::Immediate,
                recovery_deadline: None,
                ..
            }
        ));
        // Immediate rồi đổi sang Recovery24h: vẫn chờ provider, không
        // khôi phục được; hết hạn quan sát không sinh hold ngược.
        let (mut space2, mut pending) = item_pending(&f);
        let op = LifecycleOperationId::new();
        space2
            .change_delete_mode(
                &snap(&f, &space2, f.owner),
                op,
                &lc_ev(
                    &f,
                    f.owner,
                    op,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(150),
                ),
                DeleteMode::Recovery24h,
                at(150),
            )
            .unwrap();
        let (_, result) = restore(&f, &mut pending, &space2, f.owner, at(200));
        assert_eq!(result, Err(ItemDeletionError::InvalidState));
        assert!(matches!(
            pending.state(),
            ItemDeletionState::DeletePendingProvider {
                mode: DeleteMode::Immediate,
                ..
            }
        ));
        // Hold hết hạn sau khi đổi chế độ: pending giữ mode Recovery24h.
        let (mut space3, mut held3) = item_in_hold(&f);
        let op = LifecycleOperationId::new();
        space3
            .change_delete_mode(
                &snap(&f, &space3, f.owner),
                op,
                &lc_ev(
                    &f,
                    f.owner,
                    op,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(150),
                ),
                DeleteMode::Immediate,
                at(150),
            )
            .unwrap();
        effects(held3.observe_time(at(100 + HOLD)).unwrap());
        assert!(matches!(
            held3.state(),
            ItemDeletionState::DeletePendingProvider {
                mode: DeleteMode::Recovery24h,
                recovery_deadline: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn request_on_non_present_invalid_state_no_deadline_reset() {
        let f = fx();
        let (space, mut held) = item_in_hold(&f);
        let generation = held.generation();
        for actor in [f.owner, f.member] {
            let (_, result) = req(
                &f,
                &mut held,
                &space,
                actor,
                ItemDeletionCause::Ordinary,
                at(500),
            );
            assert_eq!(result, Err(ItemDeletionError::InvalidState));
        }
        assert_eq!(held.generation(), generation);
        assert!(matches!(
            held.state(),
            ItemDeletionState::RecoveryHold {
                deadline,
                ..
            } if deadline == at(100 + HOLD)
        ));
        // Pending và Deleted cũng terminal với yêu cầu mới.
        let (space2, mut pending) = item_pending(&f);
        let (_, result) = req(
            &f,
            &mut pending,
            &space2,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(500),
        );
        assert_eq!(result, Err(ItemDeletionError::InvalidState));
        pending
            .confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(600)),
                at(600),
            )
            .unwrap();
        let (_, result) = req(
            &f,
            &mut pending,
            &space2,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(700),
        );
        assert_eq!(result, Err(ItemDeletionError::InvalidState));
        let (_, result) = restore(&f, &mut pending, &space2, f.owner, at(700));
        assert_eq!(result, Err(ItemDeletionError::InvalidState));
    }

    #[test]
    fn sensitive_evidence_binding_before_window() {
        let f = fx();
        let space = lc_active(&f, DeleteMode::Recovery24h);
        // Tráo từng trường gắn kết: EvidenceMismatch kể cả khi quá cửa sổ.
        for mutate in [
            |e: &mut ItemSensitiveEvidence| e.actor = account(9),
            |e: &mut ItemSensitiveEvidence| {
                e.device_id = DeviceId::from_uuid(Uuid::from_u128(209)).unwrap()
            },
            |e: &mut ItemSensitiveEvidence| {
                e.space_id = SpaceId::from_uuid(Uuid::from_u128(101)).unwrap()
            },
            |e: &mut ItemSensitiveEvidence| {
                e.item_id = ItemId::from_uuid(Uuid::from_u128(301)).unwrap()
            },
            |e: &mut ItemSensitiveEvidence| e.operation_id = ItemOperationId::new(),
            |e: &mut ItemSensitiveEvidence| e.kind = ItemSensitiveKind::RestoreItem,
        ] {
            let mut item = item(&f, f.owner, 100);
            let op = ItemOperationId::new();
            let mut evidence = ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100));
            mutate(&mut evidence);
            evidence.valid_until = at(50);
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snap(&f, &space, f.owner),
                    op,
                    &evidence,
                    ItemDeletionCause::Ordinary,
                    at(100),
                ),
                Err(ItemDeletionError::EvidenceMismatch)
            );
            assert!(item.is_visible());
        }
        // Đúng đối tượng ngoài cửa sổ: EvidenceExpired cả hai phía biên.
        for (observed_at, valid_until) in [(at(90), at(100)), (at(101), at(200))] {
            let mut item = item(&f, f.owner, 100);
            let op = ItemOperationId::new();
            let mut evidence = ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100));
            evidence.observed_at = observed_at;
            evidence.valid_until = valid_until;
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snap(&f, &space, f.owner),
                    op,
                    &evidence,
                    ItemDeletionCause::Ordinary,
                    at(100),
                ),
                Err(ItemDeletionError::EvidenceExpired)
            );
        }
        // Biên trong cửa sổ: observed == now < valid_until được.
        let mut item = item(&f, f.owner, 100);
        let op = ItemOperationId::new();
        let mut evidence = ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100));
        evidence.observed_at = at(100);
        evidence.valid_until = at(101);
        effects(
            item.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &evidence,
                ItemDeletionCause::Ordinary,
                at(100),
            )
            .unwrap(),
        );
    }

    #[test]
    fn provider_progress_complete_releases_quota_exactly_once() {
        let f = fx();
        let (_, mut pending) = item_pending(&f);
        let fx_effects = effects(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 40, ItemProviderOutcome::Progress, at(200)),
                    at(200),
                )
                .unwrap(),
        );
        assert_eq!(
            fx_effects,
            vec![audit_effect(
                &f,
                ItemAuditKind::ProviderDeletionProgress,
                ItemAuditActor::System,
                f.member,
                f.owner,
                ItemDeletionCause::Ordinary,
                DeleteMode::Immediate,
                None,
                at(200),
            )]
        );
        // Lặp cùng tiến độ: NoChange, chỉ tiến mốc khi giờ mới hơn.
        let generation = pending.generation();
        assert_eq!(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 40, ItemProviderOutcome::Progress, at(200)),
                    at(200),
                )
                .unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(pending.generation(), generation);
        assert_eq!(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 40, ItemProviderOutcome::Progress, at(250)),
                    at(250),
                )
                .unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(pending.generation(), generation + 1);
        // Progress đủ tổng chưa Complete: vẫn chờ, chưa giải phóng.
        let fx_effects = effects(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 100, ItemProviderOutcome::Progress, at(300)),
                    at(300),
                )
                .unwrap(),
        );
        assert!(!has_release(&fx_effects));
        assert!(matches!(
            pending.state(),
            ItemDeletionState::DeletePendingProvider { .. }
        ));
        // Complete: Deleted + giải phóng đúng quota đúng một lần.
        let fx_effects = effects(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(400)),
                    at(400),
                )
                .unwrap(),
        );
        assert_eq!(
            fx_effects,
            vec![
                audit_effect(
                    &f,
                    ItemAuditKind::DeletionCompleted,
                    ItemAuditActor::System,
                    f.member,
                    f.owner,
                    ItemDeletionCause::Ordinary,
                    DeleteMode::Immediate,
                    None,
                    at(400),
                ),
                ItemDeletionEffect::ReleaseItemQuota {
                    item_id: f.item,
                    bytes: ByteCount::new(100),
                },
            ]
        );
        assert!(matches!(
            pending.state(),
            ItemDeletionState::Deleted {
                deleted_at,
                ..
            } if deleted_at == at(400)
        ));
        // Lặp Complete hợp lệ: NoChange tiến mốc, không giải phóng lại;
        // outcome khác ở Deleted: InvalidState.
        assert_eq!(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(500)),
                    at(500),
                )
                .unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(pending.last_event_at(), at(500));
        for outcome in [
            ItemProviderOutcome::Progress,
            ItemProviderOutcome::TemporaryFailure,
            ItemProviderOutcome::DefinitiveFailure,
        ] {
            assert_eq!(
                pending.confirm_provider_deletion(&prov(&f, 100, 100, outcome, at(600)), at(600),),
                Err(ItemDeletionError::InvalidState)
            );
        }
    }

    #[test]
    fn provider_evidence_validation_and_wrong_state() {
        let f = fx();
        let (_, mut pending) = item_pending(&f);
        // Tổng thu/phình, deleted>total, Complete thiếu, Unknown: mismatch.
        for (total, deleted, outcome) in [
            (99, 99, ItemProviderOutcome::Complete),
            (101, 50, ItemProviderOutcome::Progress),
            (100, 101, ItemProviderOutcome::Progress),
            (100, 99, ItemProviderOutcome::Complete),
            (100, 50, ItemProviderOutcome::Unknown),
        ] {
            assert_eq!(
                pending.confirm_provider_deletion(
                    &prov(&f, total, deleted, outcome, at(200)),
                    at(200),
                ),
                Err(ItemDeletionError::EvidenceMismatch),
                "{total} {deleted} {outcome:?}"
            );
        }
        // Tráo space/tệp: mismatch kể cả quá cửa sổ; đúng đối tượng quá
        // cửa sổ: expired.
        for mutate in [
            |e: &mut ItemProviderEvidence| {
                e.space_id = SpaceId::from_uuid(Uuid::from_u128(101)).unwrap()
            },
            |e: &mut ItemProviderEvidence| {
                e.item_id = ItemId::from_uuid(Uuid::from_u128(301)).unwrap()
            },
        ] {
            let mut evidence = prov(&f, 100, 10, ItemProviderOutcome::Progress, at(200));
            mutate(&mut evidence);
            evidence.valid_until = at(150);
            assert_eq!(
                pending.confirm_provider_deletion(&evidence, at(200)),
                Err(ItemDeletionError::EvidenceMismatch)
            );
        }
        let mut evidence = prov(&f, 100, 10, ItemProviderOutcome::Progress, at(200));
        evidence.valid_until = at(200);
        assert_eq!(
            pending.confirm_provider_deletion(&evidence, at(200)),
            Err(ItemDeletionError::EvidenceExpired)
        );
        assert_eq!(pending.generation(), 1);
        assert_eq!(pending.provider_failure(), None);
        // Bằng chứng hợp lệ khi Present/Hold: InvalidState.
        let mut present = item(&f, f.member, 100);
        assert_eq!(
            present.confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(200)),
                at(200),
            ),
            Err(ItemDeletionError::InvalidState)
        );
        let (_, mut held) = item_in_hold(&f);
        assert_eq!(
            held.confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(200)),
                at(200),
            ),
            Err(ItemDeletionError::InvalidState)
        );
        // Tiến độ lùi bị từ chối ở mọi outcome.
        pending
            .confirm_provider_deletion(
                &prov(&f, 100, 40, ItemProviderOutcome::Progress, at(200)),
                at(200),
            )
            .unwrap();
        for outcome in [
            ItemProviderOutcome::Progress,
            ItemProviderOutcome::TemporaryFailure,
            ItemProviderOutcome::DefinitiveFailure,
        ] {
            assert_eq!(
                pending.confirm_provider_deletion(&prov(&f, 100, 30, outcome, at(300)), at(300),),
                Err(ItemDeletionError::ProviderProgressRegression)
            );
        }
    }

    #[test]
    fn provider_failure_cycle_no_downgrade_no_dead_end() {
        let f = fx();
        let (_, mut pending) = item_pending(&f);
        let confirm = |pending: &mut ItemDeletion, deleted, outcome, now| {
            pending.confirm_provider_deletion(&prov(&f, 100, deleted, outcome, now), now)
        };
        // Lỗi tạm thời đầu: audit Failed, không báo chủ, chưa giải phóng.
        let fx_effects = effects(
            confirm(
                &mut pending,
                10,
                ItemProviderOutcome::TemporaryFailure,
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(fx_effects.len(), 1);
        assert_eq!(
            audit_kinds(&fx_effects),
            vec![ItemAuditKind::ProviderDeletionFailed]
        );
        assert_eq!(
            pending.provider_failure(),
            Some(ItemProviderOutcome::TemporaryFailure)
        );
        // Lặp cùng lỗi/tiến độ: NoChange không audit lại.
        assert_eq!(
            confirm(
                &mut pending,
                10,
                ItemProviderOutcome::TemporaryFailure,
                at(210)
            )
            .unwrap(),
            ItemDeletionOutcome::NoChange
        );
        // Đổi mức lên vĩnh viễn cùng tiến độ: audit + báo chủ.
        let fx_effects = effects(
            confirm(
                &mut pending,
                10,
                ItemProviderOutcome::DefinitiveFailure,
                at(220),
            )
            .unwrap(),
        );
        assert_eq!(
            fx_effects[1],
            ItemDeletionEffect::Notify {
                target: ItemNotifyTarget::Owner,
                kind: ItemAuditKind::ProviderDeletionFailed,
            }
        );
        // Lỗi tạm thời cùng tiến độ không hạ cấp, không audit lại;
        // Progress cùng tiến độ không gỡ lỗi.
        assert_eq!(
            confirm(
                &mut pending,
                10,
                ItemProviderOutcome::TemporaryFailure,
                at(230)
            )
            .unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(
            confirm(&mut pending, 10, ItemProviderOutcome::Progress, at(240)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(
            pending.provider_failure(),
            Some(ItemProviderOutcome::DefinitiveFailure)
        );
        // Lỗi tạm thời khi tiến độ tăng: audit nhưng giữ vĩnh viễn.
        let fx_effects = effects(
            confirm(
                &mut pending,
                20,
                ItemProviderOutcome::TemporaryFailure,
                at(250),
            )
            .unwrap(),
        );
        assert_eq!(fx_effects.len(), 1);
        assert_eq!(
            pending.provider_failure(),
            Some(ItemProviderOutcome::DefinitiveFailure)
        );
        // Tiến triển thật gỡ lỗi; vĩnh viễn lại là lần mới vào, báo lại;
        // Complete sau vĩnh viễn vẫn Deleted (không ngõ cụt).
        effects(confirm(&mut pending, 50, ItemProviderOutcome::Progress, at(260)).unwrap());
        assert_eq!(pending.provider_failure(), None);
        let fx_effects = effects(
            confirm(
                &mut pending,
                50,
                ItemProviderOutcome::DefinitiveFailure,
                at(270),
            )
            .unwrap(),
        );
        assert_eq!(fx_effects.len(), 2);
        let fx_effects =
            effects(confirm(&mut pending, 100, ItemProviderOutcome::Complete, at(280)).unwrap());
        assert!(has_release(&fx_effects));
        assert!(matches!(pending.state(), ItemDeletionState::Deleted { .. }));
    }

    #[test]
    fn provider_first_zero_progress_and_definitive_increase_audit() {
        let f = fx();
        let (_, mut pending) = item_pending(&f);
        // Tiến độ ghi lần đầu với deleted = 0 vẫn là Applied + audit,
        // không phải NoChange: trước đó chưa có tiến độ nào được ghi.
        let fx_effects = effects(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 0, ItemProviderOutcome::Progress, at(200)),
                    at(200),
                )
                .unwrap(),
        );
        assert_eq!(
            fx_effects,
            vec![audit_effect(
                &f,
                ItemAuditKind::ProviderDeletionProgress,
                ItemAuditActor::System,
                f.member,
                f.owner,
                ItemDeletionCause::Ordinary,
                DeleteMode::Immediate,
                None,
                at(200),
            )]
        );
        assert!(matches!(
            pending.state(),
            ItemDeletionState::DeletePendingProvider {
                provider_progress: Some(progress),
                ..
            } if progress.deleted == ByteCount::ZERO
        ));
        // Vào lỗi vĩnh viễn ở cùng tiến độ: audit + báo chủ.
        let fx_effects = effects(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 0, ItemProviderOutcome::DefinitiveFailure, at(210)),
                    at(210),
                )
                .unwrap(),
        );
        assert_eq!(fx_effects.len(), 2);
        // Lỗi vĩnh viễn kèm tiến độ tăng khi đã vĩnh viễn: vẫn Applied
        // + audit, nhưng không thông báo lại cho chủ.
        let fx_effects = effects(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 10, ItemProviderOutcome::DefinitiveFailure, at(220)),
                    at(220),
                )
                .unwrap(),
        );
        assert_eq!(
            fx_effects,
            vec![audit_effect(
                &f,
                ItemAuditKind::ProviderDeletionFailed,
                ItemAuditActor::System,
                f.member,
                f.owner,
                ItemDeletionCause::Ordinary,
                DeleteMode::Immediate,
                None,
                at(220),
            )]
        );
        assert_eq!(
            pending.provider_failure(),
            Some(ItemProviderOutcome::DefinitiveFailure)
        );
    }

    #[test]
    fn zero_byte_item_complete_releases_zero() {
        let f = fx();
        let space = lc_active(&f, DeleteMode::Immediate);
        let mut item = item(&f, f.owner, 0);
        req(
            &f,
            &mut item,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(100),
        )
        .1
        .unwrap();
        let fx_effects = effects(
            item.confirm_provider_deletion(
                &prov(&f, 0, 0, ItemProviderOutcome::Complete, at(200)),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx_effects[1],
            ItemDeletionEffect::ReleaseItemQuota {
                item_id: f.item,
                bytes: ByteCount::ZERO,
            }
        );
    }

    #[test]
    fn idempotent_replay_requires_current_authorization_and_fresh_evidence() {
        let f = fx();
        let (mut space, mut held) = item_in_hold(&f);
        let op = held.last_operation().unwrap().id;
        let generation = held.generation();
        // Thử lại đúng thao tác: AlreadyApplied, không hiệu ứng/generation.
        assert_eq!(
            held.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(200)),
                ItemDeletionCause::Ordinary,
                at(200),
            )
            .unwrap(),
            ItemDeletionOutcome::AlreadyApplied
        );
        assert_eq!(held.generation(), generation);
        assert_eq!(held.last_event_at(), at(100));
        // Cùng định danh khác nguyên nhân/chủ thể/loại: xung đột.
        assert_eq!(
            held.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &ev(
                    &f,
                    f.owner,
                    op,
                    ItemSensitiveKind::WithdrawOwnItemsOnLeave,
                    at(200),
                ),
                ItemDeletionCause::WithdrawOnLeave,
                at(200),
            ),
            Err(ItemDeletionError::OperationConflict)
        );
        assert_eq!(
            held.restore(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::RestoreItem, at(200)),
                at(200),
            ),
            Err(ItemDeletionError::OperationConflict)
        );
        // Bằng chứng cũ khi thử lại: EvidenceExpired, không AlreadyApplied.
        let mut stale = ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(200));
        stale.valid_until = at(200);
        assert_eq!(
            held.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &stale,
                ItemDeletionCause::Ordinary,
                at(200),
            ),
            Err(ItemDeletionError::EvidenceExpired)
        );
        // Space bị khóa sau yêu cầu: thử lại bị từ chối ở domain.
        space
            .set_security_lock(LifecycleOperationId::new(), at(150))
            .unwrap();
        assert_eq!(
            held.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(200)),
                ItemDeletionCause::Ordinary,
                at(200),
            ),
            Err(ItemDeletionError::NotAuthorized)
        );
        // Khôi phục thử lại: AlreadyApplied; khác chủ thể: xung đột.
        let (space2, mut held2) = item_in_hold(&f);
        let (restore_op, result) = restore(&f, &mut held2, &space2, f.owner, at(200));
        effects(result.unwrap());
        let generation = held2.generation();
        assert_eq!(
            held2
                .restore(
                    &space2,
                    &snap(&f, &space2, f.owner),
                    restore_op,
                    &ev(
                        &f,
                        f.owner,
                        restore_op,
                        ItemSensitiveKind::RestoreItem,
                        at(300)
                    ),
                    at(300),
                )
                .unwrap(),
            ItemDeletionOutcome::AlreadyApplied
        );
        assert_eq!(held2.generation(), generation);
        // Rút tệp thử lại sau khi đã rời: từ chối (sổ tầng gọi trả kết cục).
        let mut space3 = lc_active(&f, DeleteMode::Recovery24h);
        let mut withdrawn = item(&f, f.member, 100);
        let (withdraw_op, result) = req(
            &f,
            &mut withdrawn,
            &space3,
            f.member,
            ItemDeletionCause::WithdrawOnLeave,
            at(100),
        );
        effects(result.unwrap());
        space3
            .observe_member_departure(LifecycleOperationId::new(), f.member, at(150))
            .unwrap();
        assert_eq!(
            withdrawn.request_deletion(
                &space3,
                &snap(&f, &space3, f.member),
                withdraw_op,
                &ev(
                    &f,
                    f.member,
                    withdraw_op,
                    ItemSensitiveKind::WithdrawOwnItemsOnLeave,
                    at(200),
                ),
                ItemDeletionCause::WithdrawOnLeave,
                at(200),
            ),
            Err(ItemDeletionError::NotAuthorized)
        );
    }

    #[test]
    fn clock_rollback_rejected_on_every_mutation() {
        let f = fx();
        let (space, mut held) = item_in_hold(&f);
        let (_, result) = req(
            &f,
            &mut held,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(99),
        );
        assert_eq!(result, Err(ItemDeletionError::ClockRollback));
        let (_, result) = restore(&f, &mut held, &space, f.owner, at(99));
        assert_eq!(result, Err(ItemDeletionError::ClockRollback));
        assert_eq!(
            held.observe_time(at(99)),
            Err(ItemDeletionError::ClockRollback)
        );
        assert_eq!(
            held.confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(99)),
                at(99),
            ),
            Err(ItemDeletionError::ClockRollback)
        );
        assert_eq!(held.generation(), 1);
    }

    #[test]
    fn overflow_deadline_and_generation_do_not_mutate() {
        let f = fx();
        let near_max = UnixSeconds::new(i64::MAX - 100);
        let space = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            near_max,
        )
        .unwrap();
        let mut item =
            ItemDeletion::new_present(f.space, f.item, f.owner, ByteCount::new(100), near_max);
        let (_, result) = req(
            &f,
            &mut item,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            near_max,
        );
        assert_eq!(result, Err(ItemDeletionError::Overflow));
        assert!(item.is_visible());
        assert_eq!(item.generation(), 0);
        // Generation tràn: quan sát tiến mốc và yêu cầu đều Overflow.
        let record = ItemDeletionRecord::from_storage(
            f.space,
            f.item,
            f.owner,
            ByteCount::new(100),
            ItemDeletionState::Present,
            None,
            u64::MAX,
            at(0),
            Some(ItemLastOperation {
                id: ItemOperationId::new(),
                kind: ItemOperationKind::Restore,
                actor: f.owner,
            }),
        );
        let expected = ExpectedItemBinding {
            space_id: f.space,
            item_id: f.item,
            added_by: f.owner,
            quota_bytes: ByteCount::new(100),
        };
        let mut item = ItemDeletion::rehydrate(record, &expected, at(10)).unwrap();
        assert_eq!(item.observe_time(at(10)), Err(ItemDeletionError::Overflow));
        let space2 = lc_active(&f, DeleteMode::Immediate);
        let (_, result) = req(
            &f,
            &mut item,
            &space2,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(10),
        );
        assert_eq!(result, Err(ItemDeletionError::Overflow));
        assert!(item.is_visible());
    }

    #[test]
    fn observe_time_other_states_no_change_advances_only_when_newer() {
        let f = fx();
        let mut present = item(&f, f.owner, 100);
        assert_eq!(
            present.observe_time(at(0)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(present.generation(), 0);
        assert_eq!(
            present.observe_time(at(10)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(present.generation(), 1);
        assert_eq!(present.last_event_at(), at(10));
        let (_, mut pending) = item_pending(&f);
        assert_eq!(
            pending.observe_time(at(200)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(pending.generation(), 2);
    }

    fn binding(f: &Fx) -> ExpectedItemBinding {
        ExpectedItemBinding {
            space_id: f.space,
            item_id: f.item,
            added_by: f.member,
            quota_bytes: ByteCount::new(100),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        f: &Fx,
        state: ItemDeletionState,
        failure: Option<ItemProviderOutcome>,
        generation: u64,
        last_event_at: UnixSeconds,
        last_operation: Option<ItemLastOperation>,
    ) -> ItemDeletionRecord {
        ItemDeletionRecord::from_storage(
            f.space,
            f.item,
            f.member,
            ByteCount::new(100),
            state,
            failure,
            generation,
            last_event_at,
            last_operation,
        )
    }

    fn last_req(actor: AccountId, cause: ItemDeletionCause) -> Option<ItemLastOperation> {
        Some(ItemLastOperation {
            id: ItemOperationId::new(),
            kind: ItemOperationKind::RequestDeletion { cause },
            actor,
        })
    }

    /// Hold chuẩn của các bản ghi rehydrate: chủ yêu cầu Ordinary ở
    /// at(100), deadline đúng at(100 + HOLD) (cùng mốc `pending_state`).
    fn hold_state() -> ItemDeletionState {
        ItemDeletionState::RecoveryHold {
            requested_by: account(1),
            cause: ItemDeletionCause::Ordinary,
            requested_at: at(100),
            deadline: at(100 + HOLD),
        }
    }

    /// Deleted chuẩn: chủ yêu cầu Ordinary ở at(100), xóa xong ở
    /// `deleted_at` (cùng mốc `pending_state`/`hold_state`).
    fn deleted_state(mode: DeleteMode, deleted_at: UnixSeconds) -> ItemDeletionState {
        ItemDeletionState::Deleted {
            requested_by: account(1),
            cause: ItemDeletionCause::Ordinary,
            mode,
            requested_at: at(100),
            deleted_at,
        }
    }

    fn pending_state(
        mode: DeleteMode,
        recovery_deadline: Option<UnixSeconds>,
        provider_progress: Option<ProviderProgress>,
    ) -> ItemDeletionState {
        ItemDeletionState::DeletePendingProvider {
            requested_by: account(1),
            cause: ItemDeletionCause::Ordinary,
            mode,
            requested_at: at(100),
            recovery_deadline,
            provider_progress,
        }
    }

    #[test]
    fn rehydrate_valid_each_state_round_trip() {
        let f = fx();
        // Qua đường thật: Present mới, hold, pending, deleted, restored.
        let present = item(&f, f.member, 100);
        let (_, held) = item_in_hold(&f);
        let (_, mut pending) = item_pending(&f);
        pending
            .confirm_provider_deletion(
                &prov(&f, 100, 10, ItemProviderOutcome::DefinitiveFailure, at(200)),
                at(200),
            )
            .unwrap();
        let (space, mut restored) = item_in_hold(&f);
        restore(&f, &mut restored, &space, f.owner, at(200))
            .1
            .unwrap();
        let (_, mut deleted) = item_pending(&f);
        deleted
            .confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(200)),
                at(200),
            )
            .unwrap();
        for aggregate in [present, held, pending, restored, deleted] {
            let record = aggregate.to_record();
            assert_eq!(record.space_id(), f.space);
            assert_eq!(record.item_id(), f.item);
            assert_eq!(record.added_by(), f.member);
            assert_eq!(record.quota_bytes(), ByteCount::new(100));
            assert_eq!(record.state(), aggregate.state());
            assert_eq!(record.provider_failure(), aggregate.provider_failure());
            assert_eq!(record.generation(), aggregate.generation());
            assert_eq!(record.last_event_at(), aggregate.last_event_at());
            assert_eq!(record.last_operation(), aggregate.last_operation());
            let back = ItemDeletion::rehydrate(record, &binding(&f), at(300)).unwrap();
            assert_eq!(back.state(), aggregate.state());
            assert_eq!(back.generation(), aggregate.generation());
            assert_eq!(back.last_operation(), aggregate.last_operation());
        }
        // Pending qua hold và Deleted chế độ Recovery24h, rút tệp hợp lệ.
        let pending_rec = ItemDeletionState::DeletePendingProvider {
            requested_by: f.member,
            cause: ItemDeletionCause::WithdrawOnLeave,
            mode: DeleteMode::Recovery24h,
            requested_at: at(100),
            recovery_deadline: Some(at(100 + HOLD)),
            provider_progress: Some(ProviderProgress {
                total: ByteCount::new(100),
                deleted: ByteCount::new(100),
            }),
        };
        let back = ItemDeletion::rehydrate(
            record(
                &f,
                pending_rec,
                Some(ItemProviderOutcome::TemporaryFailure),
                3,
                at(100 + HOLD),
                last_req(f.member, ItemDeletionCause::WithdrawOnLeave),
            ),
            &binding(&f),
            at(200 + HOLD),
        )
        .unwrap();
        assert_eq!(back.state(), pending_rec);
        // Biên generation tối thiểu vẫn hợp lệ: chờ Recovery24h đúng 2
        // (yêu cầu + hết hold, chưa tiến độ/lỗi), Deleted Recovery24h
        // đúng 3 (thêm hoàn tất provider).
        let pending_boundary = pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), None);
        ItemDeletion::rehydrate(
            record(
                &f,
                pending_boundary,
                None,
                2,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            &binding(&f),
            at(200 + HOLD),
        )
        .unwrap();
        let deleted_rec = deleted_state(DeleteMode::Recovery24h, at(100 + HOLD));
        ItemDeletion::rehydrate(
            record(
                &f,
                deleted_rec,
                None,
                3,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            &binding(&f),
            at(200 + HOLD),
        )
        .unwrap();
    }

    #[test]
    fn rehydrate_tampered_records_fail_closed() {
        let f = fx();
        let hold = hold_state();
        let pending_imm = pending_state(DeleteMode::Immediate, None, None);
        let pending_rec = pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), None);
        let deleted_imm = deleted_state(DeleteMode::Immediate, at(200));
        let req_owner = || last_req(f.owner, ItemDeletionCause::Ordinary);
        let now = at(1000 + HOLD);
        let invalid = ItemDeletionError::InvalidRecord;
        let cases: Vec<(ItemDeletionRecord, UnixSeconds)> = vec![
            // Mốc sự kiện ở tương lai.
            (
                record(&f, ItemDeletionState::Present, None, 1, at(500), None),
                at(400),
            ),
            // generation 0 không phải tệp mới.
            (record(&f, hold, None, 0, at(200), req_owner()), now),
            (
                record(
                    &f,
                    ItemDeletionState::Present,
                    None,
                    0,
                    at(0),
                    Some(ItemLastOperation {
                        id: ItemOperationId::new(),
                        kind: ItemOperationKind::Restore,
                        actor: f.owner,
                    }),
                ),
                now,
            ),
            (
                record(
                    &f,
                    ItemDeletionState::Present,
                    Some(ItemProviderOutcome::TemporaryFailure),
                    0,
                    at(0),
                    None,
                ),
                now,
            ),
            // Hold: deadline sai, requested sau mốc cuối, mốc cuối qua deadline.
            (
                record(
                    &f,
                    ItemDeletionState::RecoveryHold {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::Ordinary,
                        requested_at: at(100),
                        deadline: at(101 + HOLD),
                    },
                    None,
                    1,
                    at(200),
                    req_owner(),
                ),
                now,
            ),
            (record(&f, hold, None, 1, at(50), req_owner()), now),
            (record(&f, hold, None, 1, at(100 + HOLD), req_owner()), now),
            // Rút tệp nhưng người yêu cầu không phải người thêm.
            (
                record(
                    &f,
                    ItemDeletionState::RecoveryHold {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::WithdrawOnLeave,
                        requested_at: at(100),
                        deadline: at(100 + HOLD),
                    },
                    None,
                    1,
                    at(200),
                    last_req(f.owner, ItemDeletionCause::WithdrawOnLeave),
                ),
                now,
            ),
            // Pending: mốc khôi phục theo chế độ sai/thiếu/sớm.
            (
                record(
                    &f,
                    ItemDeletionState::DeletePendingProvider {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::Ordinary,
                        mode: DeleteMode::Immediate,
                        requested_at: at(100),
                        recovery_deadline: Some(at(100 + HOLD)),
                        provider_progress: None,
                    },
                    None,
                    1,
                    at(200),
                    req_owner(),
                ),
                now,
            ),
            (
                record(
                    &f,
                    pending_state(DeleteMode::Recovery24h, None, None),
                    None,
                    1,
                    at(100 + HOLD),
                    req_owner(),
                ),
                now,
            ),
            (record(&f, pending_rec, None, 1, at(200), req_owner()), now),
            // Deleted: mốc xóa ngược/quá mốc cuối/quá sớm so với hold.
            (
                record(
                    &f,
                    ItemDeletionState::Deleted {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::Ordinary,
                        mode: DeleteMode::Immediate,
                        requested_at: at(300),
                        deleted_at: at(200),
                    },
                    None,
                    1,
                    at(400),
                    req_owner(),
                ),
                now,
            ),
            (record(&f, deleted_imm, None, 1, at(150), req_owner()), now),
            (
                record(
                    &f,
                    ItemDeletionState::Deleted {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::Ordinary,
                        mode: DeleteMode::Recovery24h,
                        requested_at: at(100),
                        deleted_at: at(200),
                    },
                    None,
                    1,
                    at(300),
                    req_owner(),
                ),
                now,
            ),
            // Tiến độ provider: tổng lệch quota, deleted vượt tổng.
            (
                record(
                    &f,
                    pending_state(
                        DeleteMode::Immediate,
                        None,
                        Some(ProviderProgress {
                            total: ByteCount::new(99),
                            deleted: ByteCount::new(99),
                        }),
                    ),
                    None,
                    1,
                    at(200),
                    req_owner(),
                ),
                now,
            ),
            (
                record(
                    &f,
                    pending_state(
                        DeleteMode::Immediate,
                        None,
                        Some(ProviderProgress {
                            total: ByteCount::new(100),
                            deleted: ByteCount::new(101),
                        }),
                    ),
                    None,
                    1,
                    at(200),
                    req_owner(),
                ),
                now,
            ),
            // Lỗi provider sai loại/sai trạng thái.
            (
                record(
                    &f,
                    pending_imm,
                    Some(ItemProviderOutcome::Progress),
                    1,
                    at(200),
                    req_owner(),
                ),
                now,
            ),
            (
                record(
                    &f,
                    ItemDeletionState::Present,
                    Some(ItemProviderOutcome::TemporaryFailure),
                    1,
                    at(200),
                    None,
                ),
                now,
            ),
            (
                record(
                    &f,
                    hold,
                    Some(ItemProviderOutcome::DefinitiveFailure),
                    1,
                    at(200),
                    req_owner(),
                ),
                now,
            ),
            (
                record(
                    &f,
                    deleted_imm,
                    Some(ItemProviderOutcome::TemporaryFailure),
                    1,
                    at(300),
                    req_owner(),
                ),
                now,
            ),
            // Lỗi provider ở trạng thái chờ nhưng không kèm tiến độ đã
            // ghi (pending_imm có provider_progress None): cả tạm thời
            // lẫn vĩnh viễn đều giả mạo, vì ghi lỗi luôn ghi tiến độ.
            (
                record(
                    &f,
                    pending_imm,
                    Some(ItemProviderOutcome::TemporaryFailure),
                    2,
                    at(200),
                    req_owner(),
                ),
                now,
            ),
            (
                record(
                    &f,
                    pending_imm,
                    Some(ItemProviderOutcome::DefinitiveFailure),
                    2,
                    at(200),
                    req_owner(),
                ),
                now,
            ),
            // Generation dưới tối thiểu của trạng thái, mọi trường còn
            // lại hợp lệ: Present sau khôi phục cần ≥ 2, chờ
            // Recovery24h ≥ 2, Deleted Immediate ≥ 2, Deleted
            // Recovery24h ≥ 3.
            (
                record(
                    &f,
                    ItemDeletionState::Present,
                    None,
                    1,
                    at(200),
                    Some(ItemLastOperation {
                        id: ItemOperationId::new(),
                        kind: ItemOperationKind::Restore,
                        actor: f.owner,
                    }),
                ),
                now,
            ),
            (
                record(&f, pending_rec, None, 1, at(100 + HOLD), req_owner()),
                now,
            ),
            (record(&f, deleted_imm, None, 1, at(300), req_owner()), now),
            (
                record(
                    &f,
                    ItemDeletionState::Deleted {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::Ordinary,
                        mode: DeleteMode::Recovery24h,
                        requested_at: at(100),
                        deleted_at: at(100 + HOLD),
                    },
                    None,
                    2,
                    at(100 + HOLD),
                    req_owner(),
                ),
                now,
            ),
            // Thao tác cuối không nhất quán trạng thái/chủ thể/nguyên nhân.
            (
                record(
                    &f,
                    ItemDeletionState::Present,
                    None,
                    1,
                    at(200),
                    req_owner(),
                ),
                now,
            ),
            (
                record(
                    &f,
                    hold,
                    None,
                    1,
                    at(200),
                    Some(ItemLastOperation {
                        id: ItemOperationId::new(),
                        kind: ItemOperationKind::Restore,
                        actor: f.owner,
                    }),
                ),
                now,
            ),
            (record(&f, hold, None, 1, at(200), None), now),
            (
                record(
                    &f,
                    hold,
                    None,
                    1,
                    at(200),
                    last_req(f.member, ItemDeletionCause::Ordinary),
                ),
                now,
            ),
            (
                record(
                    &f,
                    hold,
                    None,
                    1,
                    at(200),
                    last_req(f.owner, ItemDeletionCause::WithdrawOnLeave),
                ),
                now,
            ),
        ];
        for (record, at_now) in cases {
            assert_eq!(
                ItemDeletion::rehydrate(record, &binding(&f), at_now).map(|_| ()),
                Err(invalid)
            );
        }
        // Hàng rào kỳ vọng lệch từng trường: SnapshotMismatch.
        for mutate in [
            |b: &mut ExpectedItemBinding| {
                b.space_id = SpaceId::from_uuid(Uuid::from_u128(101)).unwrap()
            },
            |b: &mut ExpectedItemBinding| {
                b.item_id = ItemId::from_uuid(Uuid::from_u128(301)).unwrap()
            },
            |b: &mut ExpectedItemBinding| b.added_by = account(9),
            |b: &mut ExpectedItemBinding| b.quota_bytes = ByteCount::new(99),
        ] {
            let mut expected = binding(&f);
            mutate(&mut expected);
            assert_eq!(
                ItemDeletion::rehydrate(
                    record(&f, ItemDeletionState::Present, None, 0, at(0), None),
                    &expected,
                    at(10),
                )
                .map(|_| ()),
                Err(ItemDeletionError::SnapshotMismatch)
            );
        }
    }

    #[test]
    fn debug_redacted_and_public_code_generic() {
        let f = fx();
        let (_, held) = item_in_hold(&f);
        let op = ItemOperationId::new();
        let rendered = [
            format!("{held:?}"),
            format!("{:?}", held.to_record()),
            format!("{:?}", held.state()),
            format!(
                "{:?}",
                ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100))
            ),
            format!(
                "{:?}",
                prov(&f, 100, 10, ItemProviderOutcome::Progress, at(100))
            ),
            format!("{:?}", binding(&f)),
            format!("{:?}", held.last_operation()),
        ];
        for text in rendered {
            assert!(text.contains("(..)"), "{text}");
            assert!(!text.contains(&f.item.to_string()), "{text}");
            assert!(!text.contains(&f.owner.to_string()), "{text}");
        }
        for error in [
            ItemDeletionError::ClockRollback,
            ItemDeletionError::OperationConflict,
            ItemDeletionError::SnapshotMismatch,
            ItemDeletionError::NotAuthorized,
            ItemDeletionError::EvidenceMismatch,
            ItemDeletionError::EvidenceExpired,
            ItemDeletionError::InvalidState,
            ItemDeletionError::DeadlinePassed,
            ItemDeletionError::Overflow,
            ItemDeletionError::InvalidRecord,
            ItemDeletionError::ProviderProgressRegression,
            ItemDeletionError::AccountRestricted,
            ItemDeletionError::RestrictionUnknown,
        ] {
            assert_eq!(error.public_code(), "space.item_not_available");
            assert_eq!(format!("{error:?}"), "ItemDeletionError(..)");
        }
    }

    #[test]
    fn rehydrate_real_records_progress_failure_and_late_observation_round_trip() {
        let f = fx();
        // Bản ghi sinh từ đường thật qua to_record phải rehydrate được
        // ở đúng generation tối thiểu của nội dung nó mang, kể cả các
        // tổ hợp tiến độ/lỗi/mốc muộn chồng nhau.
        let round_trip = |aggregate: &ItemDeletion, now: UnixSeconds| {
            let back = ItemDeletion::rehydrate(aggregate.to_record(), &binding(&f), now).unwrap();
            assert_eq!(back.state(), aggregate.state());
            assert_eq!(back.provider_failure(), aggregate.provider_failure());
            assert_eq!(back.generation(), aggregate.generation());
            assert_eq!(back.last_event_at(), aggregate.last_event_at());
        };
        // Present mới quan sát muộn (gen 1), và Present sau khôi phục
        // quan sát muộn (yêu cầu + khôi phục + quan sát, gen 3).
        let mut present = item(&f, f.member, 100);
        assert_eq!(
            present.observe_time(at(50)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(present.generation(), 1);
        round_trip(&present, at(60));
        let (space, mut restored) = item_in_hold(&f);
        restore(&f, &mut restored, &space, f.owner, at(200))
            .1
            .unwrap();
        assert_eq!(
            restored.observe_time(at(300)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(restored.generation(), 3);
        round_trip(&restored, at(400));
        // Hold quan sát muộn trước deadline: yêu cầu gen 1, quan sát
        // tiến mốc gen 2 với mốc muộn hơn requested_at.
        let (_, mut held) = item_in_hold(&f);
        assert_eq!(
            held.observe_time(at(200)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(held.generation(), 2);
        assert_eq!(held.last_event_at(), at(200));
        round_trip(&held, at(300));
        // Chờ Immediate quan sát muộn, chưa tiến độ: gen 2.
        let (_, mut pending_observed) = item_pending(&f);
        assert_eq!(
            pending_observed.observe_time(at(200)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(pending_observed.generation(), 2);
        round_trip(&pending_observed, at(300));
        // Chờ Immediate tiến độ cùng giây yêu cầu: gen 2, mốc bằng
        // requested_at.
        let (_, mut pending_same_second) = item_pending(&f);
        pending_same_second
            .confirm_provider_deletion(
                &prov(&f, 100, 40, ItemProviderOutcome::Progress, at(100)),
                at(100),
            )
            .unwrap();
        assert_eq!(pending_same_second.generation(), 2);
        assert_eq!(pending_same_second.last_event_at(), at(100));
        round_trip(&pending_same_second, at(300));
        // Chờ Immediate lỗi vĩnh viễn muộn hơn yêu cầu: một lần ghi
        // provider duy nhất vừa ghi tiến độ + lỗi vừa tiến mốc, nên
        // gen 2 (nền + 1) chứ không phải gen 3.
        let (_, mut pending_failure) = item_pending(&f);
        pending_failure
            .confirm_provider_deletion(
                &prov(&f, 100, 40, ItemProviderOutcome::DefinitiveFailure, at(200)),
                at(200),
            )
            .unwrap();
        assert_eq!(pending_failure.generation(), 2);
        assert_eq!(pending_failure.last_event_at(), at(200));
        round_trip(&pending_failure, at(300));
        // Chờ Recovery24h quan sát hết hold muộn hơn deadline, chưa
        // tiến độ: lần ghi vào trạng thái ở gen 2, mốc muộn không đòi
        // thêm lần ghi nào.
        let (_, mut pending_rec_late) = item_in_hold(&f);
        effects(pending_rec_late.observe_time(at(600 + HOLD)).unwrap());
        assert_eq!(pending_rec_late.generation(), 2);
        assert_eq!(pending_rec_late.last_event_at(), at(600 + HOLD));
        round_trip(&pending_rec_late, at(700 + HOLD));
        // Chờ Recovery24h tiến độ + lỗi sau đó: lần ghi provider là
        // gen 3, mốc muộn hơn deadline vẫn chỉ nền + 1.
        pending_rec_late
            .confirm_provider_deletion(
                &prov(
                    &f,
                    100,
                    40,
                    ItemProviderOutcome::TemporaryFailure,
                    at(800 + HOLD),
                ),
                at(800 + HOLD),
            )
            .unwrap();
        assert_eq!(pending_rec_late.generation(), 3);
        round_trip(&pending_rec_late, at(900 + HOLD));
        // Chờ Recovery24h tiến độ ngay tại deadline: gen 3, mốc bằng
        // deadline.
        let (_, mut pending_rec_at_deadline) = item_in_hold(&f);
        effects(
            pending_rec_at_deadline
                .observe_time(at(100 + HOLD))
                .unwrap(),
        );
        pending_rec_at_deadline
            .confirm_provider_deletion(
                &prov(&f, 100, 40, ItemProviderOutcome::Progress, at(100 + HOLD)),
                at(100 + HOLD),
            )
            .unwrap();
        assert_eq!(pending_rec_at_deadline.generation(), 3);
        assert_eq!(pending_rec_at_deadline.last_event_at(), at(100 + HOLD));
        round_trip(&pending_rec_at_deadline, at(200 + HOLD));
        // Deleted Immediate rồi quan sát muộn: hoàn tất gen 2, quan
        // sát tiến mốc qua deleted_at gen 3.
        let (_, mut deleted_imm) = item_pending(&f);
        deleted_imm
            .confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(200)),
                at(200),
            )
            .unwrap();
        assert_eq!(deleted_imm.generation(), 2);
        round_trip(&deleted_imm, at(250));
        assert_eq!(
            deleted_imm.observe_time(at(300)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(deleted_imm.generation(), 3);
        round_trip(&deleted_imm, at(400));
        // Deleted Recovery24h: hết hold muộn + hoàn tất cùng giờ muộn
        // đó vẫn gen 3 với mốc bằng deleted_at; quan sát muộn hơn nữa
        // là gen 4.
        let (_, mut deleted_rec) = item_in_hold(&f);
        effects(deleted_rec.observe_time(at(600 + HOLD)).unwrap());
        deleted_rec
            .confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(600 + HOLD)),
                at(600 + HOLD),
            )
            .unwrap();
        assert_eq!(deleted_rec.generation(), 3);
        assert_eq!(deleted_rec.last_event_at(), at(600 + HOLD));
        round_trip(&deleted_rec, at(700 + HOLD));
        assert_eq!(
            deleted_rec.observe_time(at(800 + HOLD)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_eq!(deleted_rec.generation(), 4);
        round_trip(&deleted_rec, at(900 + HOLD));
    }

    // ---- Security bug-hunter PoC (dữ liệu giả, chỉ test) ----

    #[test]
    fn security_poc_snapshot_swap_epoch_policy_owner_member_role_blocked() {
        let f = fx();
        let space = lc_active(&f, DeleteMode::Recovery24h);
        // Tráo từng hàng rào ảnh chụp: epoch, policy, chủ/thành viên kỳ
        // vọng, và giả danh vai (thành viên/outsider khai Owner, chủ
        // khai Member) đều phải bị từ chối xóa lẫn khôi phục.
        let swaps: Vec<fn(&mut LifecycleSnapshot, &Fx)> = vec![
            |s, _| s.epoch = Epoch::from_raw(2).unwrap(),
            |s, _| s.policy_version = PolicyVersion::new(99),
            |s, f| s.expected_owner = f.member,
            |s, f| s.expected_member = Some(f.outsider),
            |s, _| s.expected_member = None,
        ];
        for swap in swaps {
            let mut item = item(&f, f.member, 100);
            let mut snapshot = snap(&f, &space, f.owner);
            swap(&mut snapshot, &f);
            let op = ItemOperationId::new();
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snapshot,
                    op,
                    &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100)),
                    ItemDeletionCause::Ordinary,
                    at(100),
                ),
                Err(ItemDeletionError::NotAuthorized)
            );
            assert!(item.is_visible());
            assert_eq!(item.generation(), 0);
        }
        for (actor, claimed) in [
            (f.member, Role::Owner),
            (f.outsider, Role::Owner),
            (f.owner, Role::Member),
        ] {
            let mut item = item(&f, actor, 100);
            let mut snapshot = snap(&f, &space, actor);
            snapshot.membership = MembershipState::Active(claimed);
            let op = ItemOperationId::new();
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snapshot,
                    op,
                    &ev(&f, actor, op, ItemSensitiveKind::DeleteItem, at(100)),
                    ItemDeletionCause::Ordinary,
                    at(100),
                ),
                Err(ItemDeletionError::NotAuthorized),
                "actor {actor} claimed {claimed:?}"
            );
            assert!(item.is_visible());
        }
        // Khôi phục với ảnh chụp tráo epoch/policy cũng bị chặn.
        let (space2, mut held) = item_in_hold(&f);
        for swap in [
            |s: &mut LifecycleSnapshot| s.epoch = Epoch::from_raw(2).unwrap(),
            |s: &mut LifecycleSnapshot| s.policy_version = PolicyVersion::new(99),
            |s: &mut LifecycleSnapshot| s.membership = MembershipState::Active(Role::Member),
        ] {
            let mut snapshot = snap(&f, &space2, f.owner);
            swap(&mut snapshot);
            let op = ItemOperationId::new();
            assert_eq!(
                held.restore(
                    &space2,
                    &snapshot,
                    op,
                    &ev(&f, f.owner, op, ItemSensitiveKind::RestoreItem, at(200)),
                    at(200),
                ),
                Err(ItemDeletionError::NotAuthorized)
            );
            assert!(!held.is_visible());
        }
    }

    #[test]
    fn security_poc_stale_snapshot_and_cross_kind_evidence_blocked() {
        let f = fx();
        // Ảnh chụp của thành viên lấy trước khi rời: dùng lại sau khi
        // đã rời (epoch/policy/member kỳ vọng cũ) không xóa/rút được.
        let mut space = lc_active(&f, DeleteMode::Recovery24h);
        let stale_member = snap(&f, &space, f.member);
        space
            .observe_member_departure(LifecycleOperationId::new(), f.member, at(50))
            .unwrap();
        for cause in [
            ItemDeletionCause::Ordinary,
            ItemDeletionCause::WithdrawOnLeave,
        ] {
            let mut item = item(&f, f.member, 100);
            let op = ItemOperationId::new();
            assert_eq!(
                item.request_deletion(
                    &space,
                    &stale_member,
                    op,
                    &ev(&f, f.member, op, kind_of(cause), at(100)),
                    cause,
                    at(100),
                ),
                Err(ItemDeletionError::NotAuthorized),
                "{cause:?}"
            );
            assert!(item.is_visible());
        }
        // Bằng chứng xác thực lại của nguyên nhân/loại này không dùng
        // cho nguyên nhân/loại khác, kể cả cùng actor/thao tác/tệp.
        let space2 = lc_active(&f, DeleteMode::Recovery24h);
        let mut item = item(&f, f.member, 100);
        let op = ItemOperationId::new();
        assert_eq!(
            item.request_deletion(
                &space2,
                &snap(&f, &space2, f.member),
                op,
                &ev(&f, f.member, op, ItemSensitiveKind::DeleteItem, at(100)),
                ItemDeletionCause::WithdrawOnLeave,
                at(100),
            ),
            Err(ItemDeletionError::EvidenceMismatch)
        );
        assert!(item.is_visible());
        let (space3, mut held) = item_in_hold(&f);
        let op = ItemOperationId::new();
        assert_eq!(
            held.restore(
                &space3,
                &snap(&f, &space3, f.owner),
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(200)),
                at(200),
            ),
            Err(ItemDeletionError::EvidenceMismatch)
        );
        assert!(!held.is_visible());
    }

    #[test]
    fn security_poc_membership_churn_notify_and_new_member_rights() {
        let f = fx();
        let new_member = account(4);
        // Thành viên rút tệp khi rời, rời thật, thành viên mới vào:
        // chủ khôi phục tệp người cũ không báo thành viên mới; thành
        // viên mới không xóa/khôi phục được tệp người cũ.
        let mut space = lc_active(&f, DeleteMode::Recovery24h);
        let mut withdrawn = item(&f, f.member, 100);
        let (_, result) = req(
            &f,
            &mut withdrawn,
            &space,
            f.member,
            ItemDeletionCause::WithdrawOnLeave,
            at(100),
        );
        effects(result.unwrap());
        space
            .observe_member_departure(LifecycleOperationId::new(), f.member, at(150))
            .unwrap();
        space
            .observe_member_joined(LifecycleOperationId::new(), new_member, at(160))
            .unwrap();
        let (_, result) = restore(&f, &mut withdrawn, &space, new_member, at(200));
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        let (_, result) = restore(&f, &mut withdrawn, &space, f.owner, at(200));
        let fx_effects = effects(result.unwrap());
        assert_eq!(fx_effects.len(), 1, "chỉ audit, không báo thành viên mới");
        assert!(withdrawn.is_visible());
        // Chủ xóa tệp người cũ khi thành viên mới đang hiện diện:
        // không báo thành viên mới.
        let (_, result) = req(
            &f,
            &mut withdrawn,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(300),
        );
        let fx_effects = effects(result.unwrap());
        assert!(
            !fx_effects
                .iter()
                .any(|e| matches!(e, ItemDeletionEffect::Notify { .. })),
            "không thông báo cho thành viên mới về tệp người cũ"
        );
        // Thành viên mới không rút/xóa tệp người cũ ở trạng thái Present.
        let mut other = item(&f, f.member, 100);
        for cause in [
            ItemDeletionCause::Ordinary,
            ItemDeletionCause::WithdrawOnLeave,
        ] {
            let (_, result) = req(&f, &mut other, &space, new_member, cause, at(400));
            assert_eq!(result, Err(ItemDeletionError::NotAuthorized), "{cause:?}");
        }
        assert!(other.is_visible());
    }

    #[test]
    fn security_poc_cloud_lock_and_expired_member_blocked() {
        use crate::lifecycle::{
            CloudPolicyEvidence, CloudPolicyState, ExpiryBehavior, ExpiryEvidence,
        };
        let f = fx();
        // Khóa cloud/quota/chính sách: chủ không xóa/khôi phục tệp,
        // thành viên không rút tệp.
        let mut locked = lc_active(&f, DeleteMode::Recovery24h);
        let (observed_at, valid_until) = window(at(10));
        locked
            .set_cloud_quota_policy_lock(
                LifecycleOperationId::new(),
                &CloudPolicyEvidence {
                    space_id: f.space,
                    owner: f.owner,
                    state: CloudPolicyState::Locked,
                    observed_at,
                    valid_until,
                },
                at(10),
            )
            .unwrap();
        let mut locked_item = item(&f, f.member, 100);
        let (_, result) = req(
            &f,
            &mut locked_item,
            &locked,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        let (_, result) = req(
            &f,
            &mut locked_item,
            &locked,
            f.member,
            ItemDeletionCause::WithdrawOnLeave,
            at(100),
        );
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        assert!(locked_item.is_visible());
        let (_, mut held) = item_in_hold(&f);
        let (_, result) = restore(&f, &mut held, &locked, f.owner, at(200));
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
        assert!(!held.is_visible());
        // Space hết hạn chờ gia hạn (ngừng quyền thành viên): thành
        // viên không xóa thường, không rút tệp khi rời, không khôi phục.
        let mut expired = lc_active(&f, DeleteMode::Recovery24h);
        let (observed_at, valid_until) = window(at(10));
        expired
            .observe_space_expiry(
                LifecycleOperationId::new(),
                &ExpiryEvidence {
                    space_id: f.space,
                    deadline: at(10),
                    behavior: ExpiryBehavior::CeaseAccess,
                    observed_at,
                    valid_until,
                },
                at(10),
            )
            .unwrap();
        let mut own = item(&f, f.member, 100);
        for cause in [
            ItemDeletionCause::Ordinary,
            ItemDeletionCause::WithdrawOnLeave,
        ] {
            let (_, result) = req(&f, &mut own, &expired, f.member, cause, at(100));
            assert_eq!(result, Err(ItemDeletionError::NotAuthorized), "{cause:?}");
        }
        assert!(own.is_visible());
        let (_, mut held2) = item_in_hold(&f);
        let (_, result) = restore(&f, &mut held2, &expired, f.member, at(200));
        assert_eq!(result, Err(ItemDeletionError::NotAuthorized));
    }

    #[test]
    fn security_poc_provider_future_window_deleted_replay_and_rollback() {
        let f = fx();
        let (_, mut pending) = item_pending(&f);
        // Bằng chứng provider từ tương lai là hết hiệu lực; cửa sổ
        // rỗng/ngược là độ dài không dương (EvidenceWindowTooLong).
        for (observed_at, valid_until, expected) in [
            (at(300), at(400), ItemDeletionError::EvidenceExpired),
            (at(200), at(200), ItemDeletionError::EvidenceWindowTooLong),
            (at(250), at(200), ItemDeletionError::EvidenceWindowTooLong),
        ] {
            let mut evidence = prov(&f, 100, 100, ItemProviderOutcome::Complete, at(200));
            evidence.observed_at = observed_at;
            evidence.valid_until = valid_until;
            assert_eq!(
                pending.confirm_provider_deletion(&evidence, at(200)),
                Err(expected)
            );
        }
        assert!(matches!(
            pending.state(),
            ItemDeletionState::DeletePendingProvider { .. }
        ));
        // Hoàn tất, dựng lại từ bản ghi, phát lại Complete: NoChange,
        // không giải phóng quota lần hai.
        effects(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(300)),
                    at(300),
                )
                .unwrap(),
        );
        let mut back = ItemDeletion::rehydrate(pending.to_record(), &binding(&f), at(400)).unwrap();
        assert_eq!(
            back.confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(400)),
                at(400),
            )
            .unwrap(),
            ItemDeletionOutcome::NoChange
        );
        // Đồng hồ lùi không hồi sinh Deleted ở bất kỳ mutation nào.
        let space = lc_active(&f, DeleteMode::Recovery24h);
        let (_, result) = req(
            &f,
            &mut back,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(299),
        );
        assert_eq!(result, Err(ItemDeletionError::ClockRollback));
        let (_, result) = restore(&f, &mut back, &space, f.owner, at(299));
        assert_eq!(result, Err(ItemDeletionError::ClockRollback));
        assert_eq!(
            back.observe_time(at(299)),
            Err(ItemDeletionError::ClockRollback)
        );
        assert!(matches!(back.state(), ItemDeletionState::Deleted { .. }));
        assert!(!back.is_visible());
    }

    #[test]
    fn security_poc_generation_overflow_restore_and_provider_complete() {
        let f = fx();
        // Hold ở generation MAX: khôi phục tràn, không mutate.
        let hold = hold_state();
        let mut held = ItemDeletion::rehydrate(
            record(
                &f,
                hold,
                None,
                u64::MAX,
                at(100),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            &binding(&f),
            at(300),
        )
        .unwrap();
        let space = lc_active(&f, DeleteMode::Recovery24h);
        let (_, result) = restore(&f, &mut held, &space, f.owner, at(300));
        assert_eq!(result, Err(ItemDeletionError::Overflow));
        assert_eq!(held.state(), hold);
        // Chờ provider ở generation MAX: Complete tràn, không giải
        // phóng quota, vẫn chờ xóa.
        let mut pending = ItemDeletion::rehydrate(
            record(
                &f,
                pending_state(DeleteMode::Immediate, None, None),
                None,
                u64::MAX,
                at(100),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            &binding(&f),
            at(300),
        )
        .unwrap();
        assert_eq!(
            pending.confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(300)),
                at(300),
            ),
            Err(ItemDeletionError::Overflow)
        );
        assert!(matches!(
            pending.state(),
            ItemDeletionState::DeletePendingProvider { .. }
        ));
        // Deleted ở generation MAX phát lại Complete giờ mới hơn:
        // tràn khi tiến mốc, không giải phóng lại.
        let deleted = deleted_state(DeleteMode::Immediate, at(200));
        let mut done = ItemDeletion::rehydrate(
            record(
                &f,
                deleted,
                None,
                u64::MAX,
                at(200),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            &binding(&f),
            at(300),
        )
        .unwrap();
        assert_eq!(
            done.confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(300)),
                at(300),
            ),
            Err(ItemDeletionError::Overflow)
        );
        assert_eq!(done.state(), deleted);
    }

    #[test]
    fn security_poc_rehydrate_progress_failure_needs_extra_generation() {
        let f = fx();
        let invalid = ItemDeletionError::InvalidRecord;
        let progress = Some(ProviderProgress {
            total: ByteCount::new(100),
            deleted: ByteCount::new(40),
        });
        // Tiến độ/lỗi provider chỉ ghi được bằng một lần chuyển trạng
        // thái sau khi vào chờ xóa, và mốc sự kiện muộn hơn mốc vào
        // trạng thái cũng cần một lần ghi nữa: generation tối thiểu
        // của trạng thái chờ/hold/deleted không đủ cho các bản ghi
        // dưới đây, chúng không thể sinh từ đường thật.
        let cases: Vec<ItemDeletionRecord> = vec![
            // Chờ Immediate gen 1 (chỉ yêu cầu) nhưng đã có tiến độ.
            record(
                &f,
                pending_state(DeleteMode::Immediate, None, progress),
                None,
                1,
                at(200),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            // Chờ Immediate gen 1 nhưng đã có lỗi vĩnh viễn + tiến độ.
            record(
                &f,
                pending_state(DeleteMode::Immediate, None, progress),
                Some(ItemProviderOutcome::DefinitiveFailure),
                1,
                at(200),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            // Chờ Recovery24h gen 2 (yêu cầu + hết hold) nhưng đã có
            // tiến độ provider.
            record(
                &f,
                pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), progress),
                None,
                2,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            // Hold gen 1 nhưng mốc sự kiện muộn hơn lúc yêu cầu.
            record(
                &f,
                ItemDeletionState::RecoveryHold {
                    requested_by: f.owner,
                    cause: ItemDeletionCause::Ordinary,
                    requested_at: at(100),
                    deadline: at(100 + HOLD),
                },
                None,
                1,
                at(200),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            // Chờ Immediate gen 1 nhưng mốc sự kiện muộn hơn yêu cầu.
            record(
                &f,
                pending_state(DeleteMode::Immediate, None, None),
                None,
                1,
                at(200),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            // Deleted Immediate gen 2 nhưng mốc sự kiện muộn hơn lúc
            // hoàn tất.
            record(
                &f,
                ItemDeletionState::Deleted {
                    requested_by: f.owner,
                    cause: ItemDeletionCause::Ordinary,
                    mode: DeleteMode::Immediate,
                    requested_at: at(100),
                    deleted_at: at(200),
                },
                None,
                2,
                at(300),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
        ];
        for (idx, case) in cases.into_iter().enumerate() {
            assert_eq!(
                ItemDeletion::rehydrate(case, &binding(&f), at(1000 + HOLD)).map(|_| ()),
                Err(invalid),
                "case {idx}"
            );
        }
        // Đối chứng hợp lệ: cùng nội dung với generation đủ vẫn qua.
        ItemDeletion::rehydrate(
            record(
                &f,
                pending_state(DeleteMode::Immediate, None, progress),
                Some(ItemProviderOutcome::DefinitiveFailure),
                2,
                at(200),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            &binding(&f),
            at(1000 + HOLD),
        )
        .unwrap();
    }

    // ---- QA biên bổ sung (dữ liệu giả, chỉ test) ----

    type QaProviderCase = (
        Option<ItemProviderOutcome>,
        ItemProviderOutcome,
        u64,
        bool,
        Option<ItemProviderOutcome>,
        bool,
    );
    type QaRehydrateCase = (
        &'static str,
        ItemDeletionState,
        Option<ItemProviderOutcome>,
        u64,
        UnixSeconds,
        Option<ItemLastOperation>,
        bool,
    );
    type QaBuilder = fn(&Fx) -> (SpaceLifecycle, ItemDeletion, ItemOperationId, UnixSeconds);

    fn qa_snap_device(
        f: &Fx,
        space: &SpaceLifecycle,
        actor: AccountId,
        device: DeviceContext,
    ) -> LifecycleSnapshot {
        let mut snapshot = snap(f, space, actor);
        snapshot.device = DeviceState::Active(device);
        snapshot
    }

    fn qa_change_mode(f: &Fx, space: &mut SpaceLifecycle, mode: DeleteMode, now: UnixSeconds) {
        let op = LifecycleOperationId::new();
        space
            .change_delete_mode(
                &snap(f, space, f.owner),
                op,
                &lc_ev(
                    f,
                    f.owner,
                    op,
                    SensitiveOperationKind::ChangeDeleteMode,
                    now,
                ),
                mode,
                now,
            )
            .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn qa_request_effects(
        f: &Fx,
        actor: AccountId,
        added_by: AccountId,
        cause: ItemDeletionCause,
        mode: DeleteMode,
        notify: Option<ItemNotifyTarget>,
        now: UnixSeconds,
    ) -> Vec<ItemDeletionEffect> {
        let mut expected = vec![audit_effect(
            f,
            ItemAuditKind::DeletionRequested,
            ItemAuditActor::Account(actor),
            added_by,
            actor,
            cause,
            mode,
            (mode == DeleteMode::Recovery24h).then(|| at(now.get() - T0 + HOLD)),
            now,
        )];
        if let Some(target) = notify {
            expected.push(ItemDeletionEffect::Notify {
                target,
                kind: ItemAuditKind::DeletionRequested,
            });
        }
        expected.push(ItemDeletionEffect::InvalidateItemAccess { item_id: f.item });
        expected.push(ItemDeletionEffect::ClearItemCacheOnNextConnect { item_id: f.item });
        if mode == DeleteMode::Immediate {
            expected.push(ItemDeletionEffect::BeginProviderDeletion { item_id: f.item });
        }
        expected
    }

    fn qa_deleted(f: &Fx, mode: DeleteMode) -> (SpaceLifecycle, ItemDeletion, ItemOperationId) {
        let (space, mut item, op) = requested_item(f, mode);
        let complete_at = match mode {
            DeleteMode::Immediate => at(200),
            DeleteMode::Recovery24h => {
                effects(item.observe_time(at(100 + HOLD)).unwrap());
                at(200 + HOLD)
            }
        };
        effects(
            item.confirm_provider_deletion(
                &prov(f, 100, 100, ItemProviderOutcome::Complete, complete_at),
                complete_at,
            )
            .unwrap(),
        );
        (space, item, op)
    }

    #[test]
    fn qa_deadline_minus_equal_plus_every_path() {
        let f = fx();
        for offset in [-1_i64, 0, 1] {
            let now = at(100 + HOLD + offset);
            // Khôi phục: chỉ deadline-1 được; tại/sau là DeadlinePassed,
            // không mutate (kể cả deadline+1 khi chưa observe).
            let (space, mut held, _) = requested_item(&f, DeleteMode::Recovery24h);
            let (_, result) = restore(&f, &mut held, &space, f.owner, now);
            if offset < 0 {
                effects(result.unwrap());
                assert!(held.is_visible(), "offset {offset}");
            } else {
                assert_eq!(
                    result,
                    Err(ItemDeletionError::DeadlinePassed),
                    "offset {offset}"
                );
                assert_eq!(held.generation(), 1);
                assert_eq!(held.last_event_at(), at(100));
                assert!(!held.is_visible());
            }
            // Observe lần đầu: deadline-1 NoChange (tiến mốc), tại/sau
            // chuyển chờ provider, audit đúng giờ quan sát.
            let (_, mut held, _) = requested_item(&f, DeleteMode::Recovery24h);
            let outcome = held.observe_time(now).unwrap();
            if offset < 0 {
                assert_eq!(outcome, ItemDeletionOutcome::NoChange);
                assert_eq!(held.generation(), 2);
                assert_eq!(held.last_event_at(), now);
                assert!(matches!(
                    held.state(),
                    ItemDeletionState::RecoveryHold { .. }
                ));
            } else {
                assert_eq!(
                    effects(outcome),
                    vec![
                        audit_effect(
                            &f,
                            ItemAuditKind::ProviderDeletionStarted,
                            ItemAuditActor::System,
                            f.member,
                            f.owner,
                            ItemDeletionCause::Ordinary,
                            DeleteMode::Recovery24h,
                            None,
                            now,
                        ),
                        ItemDeletionEffect::BeginProviderDeletion { item_id: f.item },
                    ],
                    "offset {offset}"
                );
                assert!(matches!(
                    held.state(),
                    ItemDeletionState::DeletePendingProvider {
                        recovery_deadline: Some(d),
                        ..
                    } if d == at(100 + HOLD)
                ));
            }
            // Provider Complete trong hold (chưa observe) sai trạng thái
            // ở cả ba mốc, kể cả sau deadline.
            let (_, mut held, _) = requested_item(&f, DeleteMode::Recovery24h);
            assert_eq!(
                held.confirm_provider_deletion(
                    &prov(&f, 100, 100, ItemProviderOutcome::Complete, now),
                    now,
                ),
                Err(ItemDeletionError::InvalidState),
                "offset {offset}"
            );
            assert_eq!(held.generation(), 1);
            // Yêu cầu mới (thường cả hai vai + rút tệp) không đặt lại
            // deadline ở cả ba mốc.
            for (actor, cause) in [
                (f.owner, ItemDeletionCause::Ordinary),
                (f.member, ItemDeletionCause::Ordinary),
                (f.member, ItemDeletionCause::WithdrawOnLeave),
            ] {
                let (space, mut held, _) = requested_item(&f, DeleteMode::Recovery24h);
                let (_, result) = req(&f, &mut held, &space, actor, cause, now);
                assert_eq!(
                    result,
                    Err(ItemDeletionError::InvalidState),
                    "offset {offset}"
                );
                assert!(matches!(
                    held.state(),
                    ItemDeletionState::RecoveryHold { deadline, .. } if deadline == at(100 + HOLD)
                ));
                assert_eq!(held.generation(), 1);
            }
            // Thử lại đúng op yêu cầu gốc ở cả ba mốc: AlreadyApplied,
            // không hiệu ứng, không tiến mốc/generation.
            let (space, mut held, op) = requested_item(&f, DeleteMode::Recovery24h);
            assert_eq!(
                held.request_deletion(
                    &space,
                    &snap(&f, &space, f.owner),
                    op,
                    &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, now),
                    ItemDeletionCause::Ordinary,
                    now,
                )
                .unwrap(),
                ItemDeletionOutcome::AlreadyApplied,
                "offset {offset}"
            );
            assert_eq!(held.generation(), 1);
            assert_eq!(held.last_event_at(), at(100));
        }
    }

    #[test]
    fn qa_evidence_window_edges_sensitive_and_provider() {
        let f = fx();
        // (observed, valid, now, ok): observed==now và now==valid-1 là
        // trong cửa sổ; valid==now, observed==now+1, cửa sổ rỗng/ngược
        // là ngoài cửa sổ.
        let cases = [
            (100, 101, 100, true),
            (0, 101, 100, true),
            (100, 200, 100, true),
            (0, 100, 100, false),
            (101, 200, 100, false),
            (100, 100, 100, false),
            (200, 100, 100, false),
        ];
        for (observed, valid, now, ok) in cases {
            let window_ev = |actor, op, kind| {
                let mut evidence = ev(&f, actor, op, kind, at(now));
                evidence.observed_at = at(observed);
                evidence.valid_until = at(valid);
                evidence
            };
            // Xóa thường.
            let space = lc_active(&f, DeleteMode::Recovery24h);
            let mut deleted = item(&f, f.owner, 100);
            let op = ItemOperationId::new();
            let result = deleted.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &window_ev(f.owner, op, ItemSensitiveKind::DeleteItem),
                ItemDeletionCause::Ordinary,
                at(now),
            );
            assert_eq!(result.is_ok(), ok, "delete {observed} {valid} {now}");
            if !ok {
                let expected = if valid <= observed {
                    ItemDeletionError::EvidenceWindowTooLong
                } else {
                    ItemDeletionError::EvidenceExpired
                };
                assert_eq!(result, Err(expected));
                assert!(deleted.is_visible() && deleted.generation() == 0);
            }
            // Rút tệp khi rời.
            let mut withdrawn = item(&f, f.member, 100);
            let op = ItemOperationId::new();
            let result = withdrawn.request_deletion(
                &space,
                &snap(&f, &space, f.member),
                op,
                &window_ev(f.member, op, ItemSensitiveKind::WithdrawOwnItemsOnLeave),
                ItemDeletionCause::WithdrawOnLeave,
                at(now),
            );
            assert_eq!(result.is_ok(), ok, "withdraw {observed} {valid} {now}");
            // Khôi phục (hold từ at(0) để now=100 còn trong hạn).
            let space = lc_active(&f, DeleteMode::Recovery24h);
            let mut held = item(&f, f.member, 100);
            req(
                &f,
                &mut held,
                &space,
                f.owner,
                ItemDeletionCause::Ordinary,
                at(0),
            )
            .1
            .unwrap();
            let op = ItemOperationId::new();
            let result = held.restore(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &window_ev(f.owner, op, ItemSensitiveKind::RestoreItem),
                at(now),
            );
            assert_eq!(result.is_ok(), ok, "restore {observed} {valid} {now}");
            if !ok {
                assert_eq!(held.generation(), 1);
            }
            // Provider Progress trên tệp chờ từ at(0).
            let space = lc_active(&f, DeleteMode::Immediate);
            let mut pending = item(&f, f.member, 100);
            req(
                &f,
                &mut pending,
                &space,
                f.owner,
                ItemDeletionCause::Ordinary,
                at(0),
            )
            .1
            .unwrap();
            let mut evidence = prov(&f, 100, 10, ItemProviderOutcome::Progress, at(now));
            evidence.observed_at = at(observed);
            evidence.valid_until = at(valid);
            let result = pending.confirm_provider_deletion(&evidence, at(now));
            assert_eq!(result.is_ok(), ok, "provider {observed} {valid} {now}");
            if !ok {
                let expected = if valid <= observed {
                    ItemDeletionError::EvidenceWindowTooLong
                } else {
                    ItemDeletionError::EvidenceExpired
                };
                assert_eq!(result, Err(expected));
                assert_eq!(pending.generation(), 1);
            }
        }
        // Thứ tự kiểm provider: cửa sổ trước tổng/Unknown — tổng lệch
        // hoặc Unknown ngoài cửa sổ là EvidenceExpired, trong cửa sổ
        // mới là EvidenceMismatch.
        let (_, mut pending) = item_pending(&f);
        for (total, outcome) in [
            (99, ItemProviderOutcome::Complete),
            (100, ItemProviderOutcome::Unknown),
        ] {
            let mut evidence = prov(&f, total, total, outcome, at(200));
            evidence.valid_until = at(200);
            assert_eq!(
                pending.confirm_provider_deletion(&evidence, at(200)),
                Err(ItemDeletionError::EvidenceExpired),
                "{total} {outcome:?}"
            );
        }
        assert_eq!(pending.generation(), 1);
    }

    #[test]
    fn qa_quota_zero_one_and_u64_max_full_paths() {
        let f = fx();
        for quota in [0_u64, 1, u64::MAX] {
            for mode in [DeleteMode::Recovery24h, DeleteMode::Immediate] {
                let space = lc_active(&f, mode);
                let mut item = item(&f, f.member, quota);
                let (_, result) = req(
                    &f,
                    &mut item,
                    &space,
                    f.owner,
                    ItemDeletionCause::Ordinary,
                    at(100),
                );
                assert!(
                    !has_release(&effects(result.unwrap())),
                    "quota {quota} {mode:?}"
                );
                let mut now = at(200);
                if mode == DeleteMode::Recovery24h {
                    effects(item.observe_time(at(100 + HOLD)).unwrap());
                    now = at(200 + HOLD);
                }
                // Complete thiếu 1 (khi quota > 0) và tổng lệch đều bị
                // từ chối, không giải phóng.
                if quota > 0 {
                    assert_eq!(
                        item.confirm_provider_deletion(
                            &prov(&f, quota, quota - 1, ItemProviderOutcome::Complete, now),
                            now,
                        ),
                        Err(ItemDeletionError::EvidenceMismatch),
                        "quota {quota}"
                    );
                }
                if quota < u64::MAX {
                    for (total, deleted) in [(quota + 1, quota + 1), (quota, quota + 1)] {
                        assert_eq!(
                            item.confirm_provider_deletion(
                                &prov(&f, total, deleted, ItemProviderOutcome::Progress, now),
                                now,
                            ),
                            Err(ItemDeletionError::EvidenceMismatch),
                            "quota {quota} total {total} deleted {deleted}"
                        );
                    }
                } else {
                    // Tổng MAX-1 (thu tổng) bị từ chối.
                    assert_eq!(
                        item.confirm_provider_deletion(
                            &prov(&f, quota - 1, quota - 1, ItemProviderOutcome::Complete, now),
                            now,
                        ),
                        Err(ItemDeletionError::EvidenceMismatch)
                    );
                }
                // Progress total-1 rồi total: vẫn chờ, chưa giải phóng.
                if quota > 0 {
                    let fx_effects = effects(
                        item.confirm_provider_deletion(
                            &prov(&f, quota, quota - 1, ItemProviderOutcome::Progress, now),
                            now,
                        )
                        .unwrap(),
                    );
                    assert!(!has_release(&fx_effects));
                }
                let fx_effects = effects(
                    item.confirm_provider_deletion(
                        &prov(&f, quota, quota, ItemProviderOutcome::Progress, now),
                        now,
                    )
                    .unwrap(),
                );
                assert!(!has_release(&fx_effects), "quota {quota}");
                assert!(matches!(
                    item.state(),
                    ItemDeletionState::DeletePendingProvider { .. }
                ));
                // Complete đủ tổng: giải phóng đúng quota đúng một lần.
                let fx_effects = effects(
                    item.confirm_provider_deletion(
                        &prov(&f, quota, quota, ItemProviderOutcome::Complete, now),
                        now,
                    )
                    .unwrap(),
                );
                assert_eq!(
                    fx_effects[1],
                    ItemDeletionEffect::ReleaseItemQuota {
                        item_id: f.item,
                        bytes: ByteCount::new(quota),
                    },
                    "quota {quota} {mode:?}"
                );
                assert_eq!(
                    item.confirm_provider_deletion(
                        &prov(&f, quota, quota, ItemProviderOutcome::Complete, now),
                        now,
                    )
                    .unwrap(),
                    ItemDeletionOutcome::NoChange
                );
            }
        }
        // Hàng rào rehydrate quota biên: MAX khớp qua, MAX-1 lệch.
        let mut expected = binding(&f);
        expected.quota_bytes = ByteCount::new(u64::MAX);
        let record_max = ItemDeletionRecord::from_storage(
            f.space,
            f.item,
            f.member,
            ByteCount::new(u64::MAX),
            ItemDeletionState::Present,
            None,
            0,
            at(0),
            None,
        );
        ItemDeletion::rehydrate(record_max, &expected, at(0)).unwrap();
        expected.quota_bytes = ByteCount::new(u64::MAX - 1);
        let record_max = ItemDeletionRecord::from_storage(
            f.space,
            f.item,
            f.member,
            ByteCount::new(u64::MAX),
            ItemDeletionState::Present,
            None,
            0,
            at(0),
            None,
        );
        assert_eq!(
            ItemDeletion::rehydrate(record_max, &expected, at(0)).map(|_| ()),
            Err(ItemDeletionError::SnapshotMismatch)
        );
    }

    #[test]
    fn qa_provider_deleted_total_edges_and_regression_equal() {
        let f = fx();
        // deleted = total-1/total/total+1 theo từng outcome (quota 100).
        for outcome in [
            ItemProviderOutcome::Progress,
            ItemProviderOutcome::TemporaryFailure,
            ItemProviderOutcome::DefinitiveFailure,
            ItemProviderOutcome::Complete,
            ItemProviderOutcome::Unknown,
        ] {
            for deleted in [99_u64, 100, 101] {
                let (_, mut pending) = item_pending(&f);
                let result = pending
                    .confirm_provider_deletion(&prov(&f, 100, deleted, outcome, at(200)), at(200));
                let ok = deleted <= 100
                    && outcome != ItemProviderOutcome::Unknown
                    && (outcome != ItemProviderOutcome::Complete || deleted == 100);
                assert_eq!(result.is_ok(), ok, "{outcome:?} deleted {deleted}");
                if !ok {
                    assert_eq!(result, Err(ItemDeletionError::EvidenceMismatch));
                    assert_eq!(pending.generation(), 1);
                    assert_eq!(pending.provider_failure(), None);
                } else if outcome == ItemProviderOutcome::Complete {
                    assert!(matches!(pending.state(), ItemDeletionState::Deleted { .. }));
                } else {
                    // Kể cả lỗi với deleted == total vẫn chờ, chưa Deleted.
                    assert!(matches!(
                        pending.state(),
                        ItemDeletionState::DeletePendingProvider { .. }
                    ));
                }
            }
        }
        // Đã ghi 40: 39 lùi ở mọi outcome ghi tiến độ, 40 bằng, 41 tăng.
        for outcome in [
            ItemProviderOutcome::Progress,
            ItemProviderOutcome::TemporaryFailure,
            ItemProviderOutcome::DefinitiveFailure,
        ] {
            let (_, mut pending) = item_pending(&f);
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 40, ItemProviderOutcome::Progress, at(200)),
                    at(200),
                )
                .unwrap();
            assert_eq!(
                pending.confirm_provider_deletion(&prov(&f, 100, 39, outcome, at(210)), at(210)),
                Err(ItemDeletionError::ProviderProgressRegression),
                "{outcome:?}"
            );
            assert_eq!(pending.generation(), 2);
            assert_eq!(pending.last_event_at(), at(200));
        }
        // Complete deleted=99 khi đã ghi 100: EvidenceMismatch (thiếu
        // tổng) xét trước lùi tiến độ.
        let (_, mut pending) = item_pending(&f);
        pending
            .confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Progress, at(200)),
                at(200),
            )
            .unwrap();
        assert_eq!(
            pending.confirm_provider_deletion(
                &prov(&f, 100, 99, ItemProviderOutcome::Complete, at(210)),
                at(210),
            ),
            Err(ItemDeletionError::EvidenceMismatch)
        );
    }

    #[test]
    fn qa_provider_same_and_increased_deleted_transition_matrix() {
        let f = fx();
        use ItemProviderOutcome::{
            DefinitiveFailure as Def, Progress as Prog, TemporaryFailure as Temp,
        };
        // (lỗi đang ghi, outcome tới, deleted tới, Applied?, lỗi sau, báo chủ?)
        // deleted tới 40 = bằng tiến độ đã ghi, 41 = tăng.
        let cases: [QaProviderCase; 18] = [
            (None, Prog, 40, false, None, false),
            (None, Temp, 40, true, Some(Temp), false),
            (None, Def, 40, true, Some(Def), true),
            (Some(Temp), Prog, 40, false, Some(Temp), false),
            (Some(Temp), Temp, 40, false, Some(Temp), false),
            (Some(Temp), Def, 40, true, Some(Def), true),
            (Some(Def), Prog, 40, false, Some(Def), false),
            (Some(Def), Temp, 40, false, Some(Def), false),
            (Some(Def), Def, 40, false, Some(Def), false),
            (None, Prog, 41, true, None, false),
            (None, Temp, 41, true, Some(Temp), false),
            (None, Def, 41, true, Some(Def), true),
            (Some(Temp), Prog, 41, true, None, false),
            (Some(Temp), Temp, 41, true, Some(Temp), false),
            (Some(Temp), Def, 41, true, Some(Def), true),
            (Some(Def), Prog, 41, true, None, false),
            (Some(Def), Temp, 41, true, Some(Def), false),
            (Some(Def), Def, 41, true, Some(Def), false),
        ];
        for (before, incoming, deleted, applied, after, notify) in cases {
            let (_, mut pending) = item_pending(&f);
            // Ghi tiến độ 40 kèm lỗi `before` (None = Progress thuần).
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 40, before.unwrap_or(Prog), at(200)),
                    at(200),
                )
                .unwrap();
            assert_eq!(pending.provider_failure(), before);
            let generation = pending.generation();
            let outcome = pending
                .confirm_provider_deletion(&prov(&f, 100, deleted, incoming, at(210)), at(210))
                .unwrap();
            if applied {
                let fx_effects = effects(outcome);
                let kind = if incoming == Prog {
                    ItemAuditKind::ProviderDeletionProgress
                } else {
                    ItemAuditKind::ProviderDeletionFailed
                };
                assert_eq!(
                    fx_effects[0],
                    audit_effect(
                        &f,
                        kind,
                        ItemAuditActor::System,
                        f.member,
                        f.owner,
                        ItemDeletionCause::Ordinary,
                        DeleteMode::Immediate,
                        None,
                        at(210),
                    ),
                    "{before:?} {incoming:?} {deleted}"
                );
                assert_eq!(
                    fx_effects.len(),
                    if notify { 2 } else { 1 },
                    "{before:?} {incoming:?} {deleted}"
                );
                if notify {
                    assert_eq!(
                        fx_effects[1],
                        ItemDeletionEffect::Notify {
                            target: ItemNotifyTarget::Owner,
                            kind: ItemAuditKind::ProviderDeletionFailed,
                        }
                    );
                }
                assert_eq!(pending.generation(), generation + 1);
            } else {
                assert_eq!(
                    outcome,
                    ItemDeletionOutcome::NoChange,
                    "{before:?} {incoming:?} {deleted}"
                );
                // NoChange giờ mới hơn chỉ tiến mốc quan sát.
                assert_eq!(pending.generation(), generation + 1);
                assert_eq!(pending.last_event_at(), at(210));
            }
            assert_eq!(
                pending.provider_failure(),
                after,
                "{before:?} {incoming:?} {deleted}"
            );
            assert!(matches!(
                pending.state(),
                ItemDeletionState::DeletePendingProvider {
                    provider_progress: Some(p),
                    ..
                } if p.deleted == ByteCount::new(deleted)
            ));
        }
    }

    #[test]
    fn qa_rehydrate_generation_last_event_boundary_each_state() {
        let f = fx();
        let progress = Some(ProviderProgress {
            total: ByteCount::new(100),
            deleted: ByteCount::new(40),
        });
        let hold = hold_state();
        let deleted_imm = deleted_state(DeleteMode::Immediate, at(200));
        let deleted_rec = deleted_state(DeleteMode::Recovery24h, at(100 + HOLD));
        let restore_op = || {
            Some(ItemLastOperation {
                id: ItemOperationId::new(),
                kind: ItemOperationKind::Restore,
                actor: f.owner,
            })
        };
        // (nhãn, trạng thái, lỗi, generation, last_event, thao tác cuối, hợp lệ?)
        // now rehydrate luôn bằng last_event (biên now == last_event).
        let cases: Vec<QaRehydrateCase> = vec![
            (
                "present-fresh-gen0",
                ItemDeletionState::Present,
                None,
                0,
                at(0),
                None,
                true,
            ),
            (
                "present-observed-gen1",
                ItemDeletionState::Present,
                None,
                1,
                at(50),
                None,
                true,
            ),
            (
                "present-restored-gen1",
                ItemDeletionState::Present,
                None,
                1,
                at(200),
                restore_op(),
                false,
            ),
            (
                "present-restored-gen2",
                ItemDeletionState::Present,
                None,
                2,
                at(200),
                restore_op(),
                true,
            ),
            (
                "present-restored-genmax",
                ItemDeletionState::Present,
                None,
                u64::MAX,
                at(200),
                restore_op(),
                true,
            ),
            (
                "hold-gen1-last-eq-req",
                hold,
                None,
                1,
                at(100),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "hold-gen1-last-req+1",
                hold,
                None,
                1,
                at(101),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "hold-gen2-last-deadline-1",
                hold,
                None,
                2,
                at(99 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "hold-gen9-last-eq-deadline",
                hold,
                None,
                9,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "hold-genmax",
                hold,
                None,
                u64::MAX,
                at(100),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "pending-imm-gen1-last-eq-req",
                pending_state(DeleteMode::Immediate, None, None),
                None,
                1,
                at(100),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "pending-imm-gen1-last-req+1",
                pending_state(DeleteMode::Immediate, None, None),
                None,
                1,
                at(101),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "pending-imm-gen2-last-req+1",
                pending_state(DeleteMode::Immediate, None, None),
                None,
                2,
                at(101),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "pending-imm-progress-gen1",
                pending_state(DeleteMode::Immediate, None, progress),
                None,
                1,
                at(100),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "pending-imm-progress-gen2-last-eq-req",
                pending_state(DeleteMode::Immediate, None, progress),
                Some(ItemProviderOutcome::DefinitiveFailure),
                2,
                at(100),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "pending-rec-gen1",
                pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), None),
                None,
                1,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "pending-rec-gen2-last-eq-deadline",
                pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), None),
                None,
                2,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "pending-rec-gen2-last-late",
                pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), None),
                None,
                2,
                at(100_000 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "pending-rec-gen2-last-deadline-1",
                pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), None),
                None,
                2,
                at(99 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "pending-rec-progress-gen2",
                pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), progress),
                None,
                2,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "pending-rec-progress-failure-gen3",
                pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), progress),
                Some(ItemProviderOutcome::TemporaryFailure),
                3,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "pending-rec-genmax",
                pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD)), progress),
                None,
                u64::MAX,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "deleted-imm-gen1",
                deleted_imm,
                None,
                1,
                at(200),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "deleted-imm-gen2-last-eq-deleted",
                deleted_imm,
                None,
                2,
                at(200),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "deleted-imm-gen2-last-deleted+1",
                deleted_imm,
                None,
                2,
                at(201),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "deleted-imm-gen3-last-deleted+1",
                deleted_imm,
                None,
                3,
                at(201),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "deleted-rec-gen2",
                deleted_rec,
                None,
                2,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "deleted-rec-gen3-last-eq-deleted",
                deleted_rec,
                None,
                3,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "deleted-rec-gen3-last-deleted+1",
                deleted_rec,
                None,
                3,
                at(101 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                false,
            ),
            (
                "deleted-rec-gen4-last-deleted+1",
                deleted_rec,
                None,
                4,
                at(101 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
            (
                "deleted-rec-genmax",
                deleted_rec,
                None,
                u64::MAX,
                at(100 + HOLD),
                last_req(f.owner, ItemDeletionCause::Ordinary),
                true,
            ),
        ];
        for (label, state, failure, generation, last_event, last_op, valid) in cases {
            let result = ItemDeletion::rehydrate(
                record(&f, state, failure, generation, last_event, last_op),
                &binding(&f),
                last_event,
            );
            assert_eq!(result.is_ok(), valid, "{label}");
            if valid {
                let back = result.unwrap();
                assert_eq!(back.state(), state, "{label}");
                assert_eq!(back.generation(), generation, "{label}");
                assert_eq!(back.last_event_at(), last_event, "{label}");
                // now = last_event - 1: mốc sự kiện ở tương lai.
                let result = ItemDeletion::rehydrate(
                    record(&f, state, failure, generation, last_event, last_op),
                    &binding(&f),
                    UnixSeconds::new(last_event.get() - 1),
                );
                assert_eq!(
                    result.map(|_| ()),
                    Err(ItemDeletionError::InvalidRecord),
                    "{label} future"
                );
            } else {
                assert_eq!(
                    result.map(|_| ()),
                    Err(ItemDeletionError::InvalidRecord),
                    "{label}"
                );
            }
        }
    }

    #[test]
    fn qa_rehydrate_tampered_boundary_more() {
        let f = fx();
        let now = at(1000 + HOLD);
        let invalid = ItemDeletionError::InvalidRecord;
        // Deadline lệch ±1, mốc xóa Recovery24h deadline-1/deadline,
        // tiến độ deleted=total qua, total±1 không qua.
        let mut cases: Vec<(ItemDeletionRecord, bool)> = Vec::new();
        for delta in [-1_i64, 1] {
            cases.push((
                record(
                    &f,
                    ItemDeletionState::RecoveryHold {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::Ordinary,
                        requested_at: at(100),
                        deadline: at(100 + HOLD + delta),
                    },
                    None,
                    1,
                    at(100),
                    last_req(f.owner, ItemDeletionCause::Ordinary),
                ),
                false,
            ));
            cases.push((
                record(
                    &f,
                    pending_state(DeleteMode::Recovery24h, Some(at(100 + HOLD + delta)), None),
                    None,
                    2,
                    at(200 + HOLD),
                    last_req(f.owner, ItemDeletionCause::Ordinary),
                ),
                false,
            ));
        }
        for (deleted_at, valid) in [
            (at(99 + HOLD), false),
            (at(100 + HOLD), true),
            (at(101 + HOLD), true),
        ] {
            cases.push((
                record(
                    &f,
                    ItemDeletionState::Deleted {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::Ordinary,
                        mode: DeleteMode::Recovery24h,
                        requested_at: at(100),
                        deleted_at,
                    },
                    None,
                    3,
                    deleted_at,
                    last_req(f.owner, ItemDeletionCause::Ordinary),
                ),
                valid,
            ));
        }
        for (total, deleted, valid) in [
            (100, 100, true),
            (99, 99, false),
            (101, 100, false),
            (100, 101, false),
        ] {
            cases.push((
                record(
                    &f,
                    pending_state(
                        DeleteMode::Immediate,
                        None,
                        Some(ProviderProgress {
                            total: ByteCount::new(total),
                            deleted: ByteCount::new(deleted),
                        }),
                    ),
                    None,
                    2,
                    at(200),
                    last_req(f.owner, ItemDeletionCause::Ordinary),
                ),
                valid,
            ));
        }
        // Lỗi provider không phải tạm/vĩnh viễn, kể cả kèm tiến độ.
        for failure in [
            ItemProviderOutcome::Progress,
            ItemProviderOutcome::Complete,
            ItemProviderOutcome::Unknown,
        ] {
            cases.push((
                record(
                    &f,
                    pending_state(
                        DeleteMode::Immediate,
                        None,
                        Some(ProviderProgress {
                            total: ByteCount::new(100),
                            deleted: ByteCount::new(40),
                        }),
                    ),
                    Some(failure),
                    2,
                    at(200),
                    last_req(f.owner, ItemDeletionCause::Ordinary),
                ),
                false,
            ));
        }
        // Rút tệp: requested_by phải là added_by (member) ở mọi trạng
        // thái không Present; khớp thì qua, lệch thì không.
        let withdraw_states = [
            ItemDeletionState::RecoveryHold {
                requested_by: f.member,
                cause: ItemDeletionCause::WithdrawOnLeave,
                requested_at: at(100),
                deadline: at(100 + HOLD),
            },
            ItemDeletionState::DeletePendingProvider {
                requested_by: f.member,
                cause: ItemDeletionCause::WithdrawOnLeave,
                mode: DeleteMode::Immediate,
                requested_at: at(100),
                recovery_deadline: None,
                provider_progress: None,
            },
            ItemDeletionState::Deleted {
                requested_by: f.member,
                cause: ItemDeletionCause::WithdrawOnLeave,
                mode: DeleteMode::Immediate,
                requested_at: at(100),
                deleted_at: at(200),
            },
        ];
        for (idx, state) in withdraw_states.into_iter().enumerate() {
            let generation = [1, 1, 2][idx];
            let last_event = [at(100), at(100), at(200)][idx];
            cases.push((
                record(
                    &f,
                    state,
                    None,
                    generation,
                    last_event,
                    last_req(f.member, ItemDeletionCause::WithdrawOnLeave),
                ),
                true,
            ));
            // Cùng trạng thái nhưng thao tác cuối sai chủ thể/nguyên nhân.
            cases.push((
                record(
                    &f,
                    state,
                    None,
                    generation,
                    last_event,
                    last_req(f.owner, ItemDeletionCause::WithdrawOnLeave),
                ),
                false,
            ));
            cases.push((
                record(
                    &f,
                    state,
                    None,
                    generation,
                    last_event,
                    last_req(f.member, ItemDeletionCause::Ordinary),
                ),
                false,
            ));
            cases.push((record(&f, state, None, generation, last_event, None), false));
        }
        // Hold requested_at sát tràn: deadline không tính được.
        cases.push((
            record(
                &f,
                ItemDeletionState::RecoveryHold {
                    requested_by: f.owner,
                    cause: ItemDeletionCause::Ordinary,
                    requested_at: UnixSeconds::new(i64::MAX - HOLD + 1),
                    deadline: UnixSeconds::new(i64::MAX),
                },
                None,
                1,
                UnixSeconds::new(i64::MAX - HOLD + 1),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            false,
        ));
        for (idx, (rec, valid)) in cases.into_iter().enumerate() {
            let result = ItemDeletion::rehydrate(rec, &binding(&f), now);
            assert_eq!(result.is_ok(), valid, "case {idx}");
            if !valid {
                assert_eq!(result.map(|_| ()), Err(invalid), "case {idx}");
            }
        }
    }

    #[test]
    fn qa_idempotency_replay_after_each_state_and_conflicts() {
        let f = fx();
        // Thử lại op yêu cầu gốc sau mỗi trạng thái tới được: hold,
        // chờ Immediate, chờ Recovery24h (sau observe), Deleted cả
        // hai chế độ — luôn AlreadyApplied, không mutate.
        let builders: Vec<QaBuilder> = vec![
            |f| {
                let (s, i, op) = requested_item(f, DeleteMode::Recovery24h);
                (s, i, op, at(200))
            },
            |f| {
                let (s, i, op) = requested_item(f, DeleteMode::Immediate);
                (s, i, op, at(200))
            },
            |f| {
                let (s, mut i, op) = requested_item(f, DeleteMode::Recovery24h);
                effects(i.observe_time(at(100 + HOLD)).unwrap());
                (s, i, op, at(200 + HOLD))
            },
            |f| {
                let (s, i, op) = qa_deleted(f, DeleteMode::Immediate);
                (s, i, op, at(300))
            },
            |f| {
                let (s, i, op) = qa_deleted(f, DeleteMode::Recovery24h);
                (s, i, op, at(300 + HOLD))
            },
        ];
        for build in &builders {
            let (space, mut item, op, now) = build(&f);
            let (state, generation, last_event) =
                (item.state(), item.generation(), item.last_event_at());
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snap(&f, &space, f.owner),
                    op,
                    &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, now),
                    ItemDeletionCause::Ordinary,
                    now,
                )
                .unwrap(),
                ItemDeletionOutcome::AlreadyApplied
            );
            assert_eq!(item.state(), state);
            assert_eq!(item.generation(), generation);
            assert_eq!(item.last_event_at(), last_event);
            // Cùng id khác nguyên nhân/chủ thể/loại: xung đột ở mọi
            // trạng thái, xét trước ủy quyền/bằng chứng.
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snap(&f, &space, f.owner),
                    op,
                    &ev(
                        &f,
                        f.owner,
                        op,
                        ItemSensitiveKind::WithdrawOwnItemsOnLeave,
                        now
                    ),
                    ItemDeletionCause::WithdrawOnLeave,
                    now,
                ),
                Err(ItemDeletionError::OperationConflict)
            );
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snap(&f, &space, f.member),
                    op,
                    &ev(&f, f.member, op, ItemSensitiveKind::DeleteItem, now),
                    ItemDeletionCause::Ordinary,
                    now,
                ),
                Err(ItemDeletionError::OperationConflict)
            );
            assert_eq!(
                item.restore(
                    &space,
                    &snap(&f, &space, f.owner),
                    op,
                    &ev(&f, f.owner, op, ItemSensitiveKind::RestoreItem, now),
                    now,
                ),
                Err(ItemDeletionError::OperationConflict)
            );
            // Thử lại vẫn cần ủy quyền hiện tại + bằng chứng tươi:
            // thiết bị phụ và bằng chứng hết cửa sổ đều bị từ chối.
            assert_eq!(
                item.request_deletion(
                    &space,
                    &qa_snap_device(&f, &space, f.owner, DeviceContext::Secondary),
                    op,
                    &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, now),
                    ItemDeletionCause::Ordinary,
                    now,
                ),
                Err(ItemDeletionError::NotAuthorized)
            );
            let mut stale = ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, now);
            stale.valid_until = now;
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snap(&f, &space, f.owner),
                    op,
                    &stale,
                    ItemDeletionCause::Ordinary,
                    now
                ),
                Err(ItemDeletionError::EvidenceExpired)
            );
            assert_eq!(item.generation(), generation);
        }
        // Rút tệp thử lại ở chờ/Deleted sau khi thành viên đã rời:
        // từ chối ở domain (sổ tầng gọi trả kết cục đã ghi).
        for complete in [false, true] {
            let mut space = lc_active(&f, DeleteMode::Immediate);
            let mut item = item(&f, f.member, 100);
            let (op, result) = req(
                &f,
                &mut item,
                &space,
                f.member,
                ItemDeletionCause::WithdrawOnLeave,
                at(100),
            );
            effects(result.unwrap());
            if complete {
                effects(
                    item.confirm_provider_deletion(
                        &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(200)),
                        at(200),
                    )
                    .unwrap(),
                );
            }
            space
                .observe_member_departure(LifecycleOperationId::new(), f.member, at(250))
                .unwrap();
            assert_eq!(
                item.request_deletion(
                    &space,
                    &snap(&f, &space, f.member),
                    op,
                    &ev(
                        &f,
                        f.member,
                        op,
                        ItemSensitiveKind::WithdrawOwnItemsOnLeave,
                        at(300)
                    ),
                    ItemDeletionCause::WithdrawOnLeave,
                    at(300),
                ),
                Err(ItemDeletionError::NotAuthorized),
                "complete {complete}"
            );
        }
        // A-B-A ở aggregate: khôi phục ghi đè thao tác cuối, nên op yêu
        // cầu cũ dùng lại được xét như thao tác mới (tầng gọi khử trùng
        // lặp vĩnh viễn); op khôi phục cũ sau khi xóa lại cũng vậy.
        let (space, mut item, request_op) = requested_item(&f, DeleteMode::Recovery24h);
        let (restore_op, result) = restore(&f, &mut item, &space, f.owner, at(200));
        effects(result.unwrap());
        assert_eq!(
            item.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                request_op,
                &ev(
                    &f,
                    f.owner,
                    request_op,
                    ItemSensitiveKind::DeleteItem,
                    at(300)
                ),
                ItemDeletionCause::Ordinary,
                at(300),
            )
            .map(|outcome| effects(outcome).len()),
            Ok(4)
        );
        assert!(matches!(
            item.state(),
            ItemDeletionState::RecoveryHold { requested_at, deadline, .. }
                if requested_at == at(300) && deadline == at(300 + HOLD)
        ));
        assert_eq!(
            item.restore(
                &space,
                &snap(&f, &space, f.owner),
                restore_op,
                &ev(
                    &f,
                    f.owner,
                    restore_op,
                    ItemSensitiveKind::RestoreItem,
                    at(400)
                ),
                at(400),
            )
            .map(|outcome| effects(outcome).len()),
            Ok(2)
        );
        assert!(item.is_visible());
        // Thử lại ở generation MAX: AlreadyApplied, không tràn.
        let op = ItemOperationId::new();
        let mut held = ItemDeletion::rehydrate(
            record(
                &f,
                ItemDeletionState::RecoveryHold {
                    requested_by: f.owner,
                    cause: ItemDeletionCause::Ordinary,
                    requested_at: at(100),
                    deadline: at(100 + HOLD),
                },
                None,
                u64::MAX,
                at(100),
                Some(ItemLastOperation {
                    id: op,
                    kind: ItemOperationKind::RequestDeletion {
                        cause: ItemDeletionCause::Ordinary,
                    },
                    actor: f.owner,
                }),
            ),
            &binding(&f),
            at(200),
        )
        .unwrap();
        let space = lc_active(&f, DeleteMode::Recovery24h);
        assert_eq!(
            held.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(200)),
                ItemDeletionCause::Ordinary,
                at(200),
            )
            .unwrap(),
            ItemDeletionOutcome::AlreadyApplied
        );
        assert_eq!(held.generation(), u64::MAX);
    }

    #[test]
    fn qa_effects_exact_missing_paths() {
        let f = fx();
        // Yêu cầu xóa: đủ tổ hợp actor/added_by/cause/mode còn thiếu
        // hiệu ứng chính xác (thứ tự audit, notify, invalidate, clear,
        // begin).
        let request_cases: [(
            AccountId,
            AccountId,
            ItemDeletionCause,
            DeleteMode,
            Option<ItemNotifyTarget>,
        ); 8] = [
            (
                f.owner,
                f.member,
                ItemDeletionCause::Ordinary,
                DeleteMode::Immediate,
                Some(ItemNotifyTarget::Member),
            ),
            (
                f.member,
                f.member,
                ItemDeletionCause::Ordinary,
                DeleteMode::Immediate,
                None,
            ),
            (
                f.member,
                f.member,
                ItemDeletionCause::WithdrawOnLeave,
                DeleteMode::Immediate,
                Some(ItemNotifyTarget::Owner),
            ),
            (
                f.member,
                f.member,
                ItemDeletionCause::WithdrawOnLeave,
                DeleteMode::Recovery24h,
                Some(ItemNotifyTarget::Owner),
            ),
            (
                f.owner,
                f.outsider,
                ItemDeletionCause::Ordinary,
                DeleteMode::Immediate,
                None,
            ),
            (
                f.owner,
                f.outsider,
                ItemDeletionCause::Ordinary,
                DeleteMode::Recovery24h,
                None,
            ),
            (
                f.member,
                f.member,
                ItemDeletionCause::Ordinary,
                DeleteMode::Recovery24h,
                None,
            ),
            (
                f.owner,
                f.owner,
                ItemDeletionCause::Ordinary,
                DeleteMode::Immediate,
                None,
            ),
        ];
        for (actor, added_by, cause, mode, notify) in request_cases {
            let space = lc_active(&f, mode);
            let mut item = item(&f, added_by, 100);
            let (_, result) = req(&f, &mut item, &space, actor, cause, at(100));
            assert_eq!(
                effects(result.unwrap()),
                qa_request_effects(&f, actor, added_by, cause, mode, notify, at(100)),
                "{actor} {added_by} {cause:?} {mode:?}"
            );
        }
        // Khôi phục hold do rút tệp: audit giữ requested_by/cause gốc,
        // báo thành viên hiện tại.
        let space = lc_active(&f, DeleteMode::Recovery24h);
        let mut withdrawn = item(&f, f.member, 100);
        req(
            &f,
            &mut withdrawn,
            &space,
            f.member,
            ItemDeletionCause::WithdrawOnLeave,
            at(100),
        )
        .1
        .unwrap();
        let (_, result) = restore(&f, &mut withdrawn, &space, f.owner, at(200));
        assert_eq!(
            effects(result.unwrap()),
            vec![
                audit_effect(
                    &f,
                    ItemAuditKind::Restored,
                    ItemAuditActor::Account(f.owner),
                    f.member,
                    f.member,
                    ItemDeletionCause::WithdrawOnLeave,
                    DeleteMode::Recovery24h,
                    None,
                    at(200),
                ),
                ItemDeletionEffect::Notify {
                    target: ItemNotifyTarget::Member,
                    kind: ItemAuditKind::Restored,
                },
            ]
        );
        // Observe hold rút tệp + provider ở chế độ Recovery24h: audit
        // mode/deadline/cause chính xác từng đường.
        let space = lc_active(&f, DeleteMode::Recovery24h);
        let mut item = item(&f, f.member, 100);
        req(
            &f,
            &mut item,
            &space,
            f.member,
            ItemDeletionCause::WithdrawOnLeave,
            at(100),
        )
        .1
        .unwrap();
        assert_eq!(
            effects(item.observe_time(at(100 + HOLD)).unwrap()),
            vec![
                audit_effect(
                    &f,
                    ItemAuditKind::ProviderDeletionStarted,
                    ItemAuditActor::System,
                    f.member,
                    f.member,
                    ItemDeletionCause::WithdrawOnLeave,
                    DeleteMode::Recovery24h,
                    None,
                    at(100 + HOLD),
                ),
                ItemDeletionEffect::BeginProviderDeletion { item_id: f.item },
            ]
        );
        for (outcome, kind, notify) in [
            (
                ItemProviderOutcome::Progress,
                ItemAuditKind::ProviderDeletionProgress,
                false,
            ),
            (
                ItemProviderOutcome::TemporaryFailure,
                ItemAuditKind::ProviderDeletionFailed,
                false,
            ),
            (
                ItemProviderOutcome::DefinitiveFailure,
                ItemAuditKind::ProviderDeletionFailed,
                true,
            ),
        ] {
            let (_, mut pending, _) = requested_item(&f, DeleteMode::Recovery24h);
            effects(pending.observe_time(at(100 + HOLD)).unwrap());
            let fx_effects = effects(
                pending
                    .confirm_provider_deletion(
                        &prov(&f, 100, 10, outcome, at(200 + HOLD)),
                        at(200 + HOLD),
                    )
                    .unwrap(),
            );
            let mut expected = vec![audit_effect(
                &f,
                kind,
                ItemAuditActor::System,
                f.member,
                f.owner,
                ItemDeletionCause::Ordinary,
                DeleteMode::Recovery24h,
                None,
                at(200 + HOLD),
            )];
            if notify {
                expected.push(ItemDeletionEffect::Notify {
                    target: ItemNotifyTarget::Owner,
                    kind: ItemAuditKind::ProviderDeletionFailed,
                });
            }
            assert_eq!(fx_effects, expected, "{outcome:?}");
        }
        // Hoàn tất sau rút tệp Recovery24h: audit + release, không notify.
        effects(
            item.confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(200 + HOLD)),
                at(200 + HOLD),
            )
            .unwrap(),
        );
        assert!(matches!(item.state(), ItemDeletionState::Deleted { .. }));
    }

    #[test]
    fn qa_notify_audit_actor_added_by_matrix() {
        let f = fx();
        // Xóa thường: actor × added_by (owner/member/former), cả hai mode.
        for mode in [DeleteMode::Recovery24h, DeleteMode::Immediate] {
            for (actor, added_by, notify) in [
                (f.owner, f.owner, Some(None)),
                (f.owner, f.member, Some(Some(ItemNotifyTarget::Member))),
                (f.owner, f.outsider, Some(None)),
                (f.member, f.member, Some(None)),
                (f.member, f.owner, None),
                (f.member, f.outsider, None),
                (f.outsider, f.outsider, None),
                (f.outsider, f.member, None),
            ] {
                let space = lc_active(&f, mode);
                let mut item = item(&f, added_by, 100);
                let (_, result) = req(
                    &f,
                    &mut item,
                    &space,
                    actor,
                    ItemDeletionCause::Ordinary,
                    at(100),
                );
                match notify {
                    Some(notify) => assert_eq!(
                        effects(result.unwrap()),
                        qa_request_effects(
                            &f,
                            actor,
                            added_by,
                            ItemDeletionCause::Ordinary,
                            mode,
                            notify,
                            at(100)
                        ),
                        "{actor} {added_by} {mode:?}"
                    ),
                    None => {
                        assert_eq!(
                            result,
                            Err(ItemDeletionError::NotAuthorized),
                            "{actor} {added_by} {mode:?}"
                        );
                        assert!(item.is_visible() && item.generation() == 0);
                    }
                }
            }
            // Rút tệp: chỉ thành viên hiện tại + tệp của mình.
            for (actor, added_by, ok) in [
                (f.member, f.member, true),
                (f.member, f.owner, false),
                (f.member, f.outsider, false),
                (f.owner, f.owner, false),
                (f.owner, f.member, false),
                (f.outsider, f.outsider, false),
            ] {
                let space = lc_active(&f, mode);
                let mut item = item(&f, added_by, 100);
                let (_, result) = req(
                    &f,
                    &mut item,
                    &space,
                    actor,
                    ItemDeletionCause::WithdrawOnLeave,
                    at(100),
                );
                if ok {
                    assert_eq!(
                        effects(result.unwrap()),
                        qa_request_effects(
                            &f,
                            actor,
                            added_by,
                            ItemDeletionCause::WithdrawOnLeave,
                            mode,
                            Some(ItemNotifyTarget::Owner),
                            at(100)
                        ),
                        "{mode:?}"
                    );
                } else {
                    assert_eq!(
                        result,
                        Err(ItemDeletionError::NotAuthorized),
                        "{actor} {added_by} {mode:?}"
                    );
                    assert!(item.is_visible());
                }
            }
        }
        // Khôi phục: actor × added_by; chỉ chủ, báo thành viên chỉ khi
        // added_by là thành viên hiện tại.
        for (actor, added_by, notify) in [
            (f.owner, f.owner, Some(None)),
            (f.owner, f.member, Some(Some(ItemNotifyTarget::Member))),
            (f.owner, f.outsider, Some(None)),
            (f.member, f.member, None),
            (f.member, f.owner, None),
            (f.member, f.outsider, None),
            (f.outsider, f.outsider, None),
        ] {
            let space = lc_active(&f, DeleteMode::Recovery24h);
            let mut held = item(&f, added_by, 100);
            req(
                &f,
                &mut held,
                &space,
                f.owner,
                ItemDeletionCause::Ordinary,
                at(100),
            )
            .1
            .unwrap();
            let (_, result) = restore(&f, &mut held, &space, actor, at(200));
            match notify {
                Some(notify) => {
                    let mut expected = vec![audit_effect(
                        &f,
                        ItemAuditKind::Restored,
                        ItemAuditActor::Account(f.owner),
                        added_by,
                        f.owner,
                        ItemDeletionCause::Ordinary,
                        DeleteMode::Recovery24h,
                        None,
                        at(200),
                    )];
                    if let Some(target) = notify {
                        expected.push(ItemDeletionEffect::Notify {
                            target,
                            kind: ItemAuditKind::Restored,
                        });
                    }
                    assert_eq!(effects(result.unwrap()), expected, "{actor} {added_by}");
                    assert!(held.is_visible());
                }
                None => {
                    assert_eq!(
                        result,
                        Err(ItemDeletionError::NotAuthorized),
                        "{actor} {added_by}"
                    );
                    assert!(!held.is_visible());
                }
            }
        }
        // Space không thành viên (Draft): chủ xóa/khôi phục tệp người cũ
        // không báo ai; thành viên cũ không còn quyền gì.
        for mode in [DeleteMode::Recovery24h, DeleteMode::Immediate] {
            let space = lc(&f, mode, None);
            let mut item = item(&f, f.member, 100);
            let (_, result) = req(
                &f,
                &mut item,
                &space,
                f.member,
                ItemDeletionCause::Ordinary,
                at(100),
            );
            assert_eq!(result, Err(ItemDeletionError::NotAuthorized), "{mode:?}");
            let (_, result) = req(
                &f,
                &mut item,
                &space,
                f.member,
                ItemDeletionCause::WithdrawOnLeave,
                at(100),
            );
            assert_eq!(result, Err(ItemDeletionError::NotAuthorized), "{mode:?}");
            let (_, result) = req(
                &f,
                &mut item,
                &space,
                f.owner,
                ItemDeletionCause::Ordinary,
                at(100),
            );
            assert_eq!(
                effects(result.unwrap()),
                qa_request_effects(
                    &f,
                    f.owner,
                    f.member,
                    ItemDeletionCause::Ordinary,
                    mode,
                    None,
                    at(100)
                ),
                "{mode:?}"
            );
            if mode == DeleteMode::Recovery24h {
                let (_, result) = restore(&f, &mut item, &space, f.owner, at(200));
                assert_eq!(effects(result.unwrap()).len(), 1);
                assert!(item.is_visible());
            }
        }
    }

    #[test]
    fn qa_mode_change_both_directions_cycles() {
        let f = fx();
        // Đổi qua lại trước yêu cầu: chế độ tại yêu cầu quyết định.
        let mut space = lc_active(&f, DeleteMode::Recovery24h);
        qa_change_mode(&f, &mut space, DeleteMode::Immediate, at(10));
        qa_change_mode(&f, &mut space, DeleteMode::Recovery24h, at(20));
        let mut item = item(&f, f.member, 100);
        let (_, result) = req(
            &f,
            &mut item,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        assert_eq!(
            effects(result.unwrap()),
            qa_request_effects(
                &f,
                f.owner,
                f.member,
                ItemDeletionCause::Ordinary,
                DeleteMode::Recovery24h,
                Some(ItemNotifyTarget::Member),
                at(100)
            )
        );
        // Đổi sang Immediate trong hold, observe hết hạn: pending +
        // audit provider vẫn mode Recovery24h chốt tại yêu cầu.
        qa_change_mode(&f, &mut space, DeleteMode::Immediate, at(150));
        effects(item.observe_time(at(100 + HOLD)).unwrap());
        let fx_effects = effects(
            item.confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(200 + HOLD)),
                at(200 + HOLD),
            )
            .unwrap(),
        );
        assert_eq!(
            fx_effects[0],
            audit_effect(
                &f,
                ItemAuditKind::DeletionCompleted,
                ItemAuditActor::System,
                f.member,
                f.owner,
                ItemDeletionCause::Ordinary,
                DeleteMode::Recovery24h,
                None,
                at(200 + HOLD),
            )
        );
        // Chờ Immediate rồi đổi sang Recovery24h: lỗi/hoàn tất provider
        // vẫn audit mode Immediate, không sinh hold ngược.
        let (mut space2, mut pending, _) = requested_item(&f, DeleteMode::Immediate);
        qa_change_mode(&f, &mut space2, DeleteMode::Recovery24h, at(150));
        let fx_effects = effects(
            pending
                .confirm_provider_deletion(
                    &prov(&f, 100, 10, ItemProviderOutcome::DefinitiveFailure, at(200)),
                    at(200),
                )
                .unwrap(),
        );
        assert_eq!(
            fx_effects[0],
            audit_effect(
                &f,
                ItemAuditKind::ProviderDeletionFailed,
                ItemAuditActor::System,
                f.member,
                f.owner,
                ItemDeletionCause::Ordinary,
                DeleteMode::Immediate,
                None,
                at(200),
            )
        );
        let (_, result) = restore(&f, &mut pending, &space2, f.owner, at(210));
        assert_eq!(result, Err(ItemDeletionError::InvalidState));
        // Khôi phục sau đổi chế độ rồi xóa lại dùng chế độ mới; đổi
        // ngược lại không cứu được yêu cầu Immediate đã chốt.
        let (mut space3, mut held, _) = requested_item(&f, DeleteMode::Recovery24h);
        qa_change_mode(&f, &mut space3, DeleteMode::Immediate, at(150));
        restore(&f, &mut held, &space3, f.owner, at(200)).1.unwrap();
        let (_, result) = req(
            &f,
            &mut held,
            &space3,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(300),
        );
        assert_eq!(
            effects(result.unwrap()),
            qa_request_effects(
                &f,
                f.owner,
                f.member,
                ItemDeletionCause::Ordinary,
                DeleteMode::Immediate,
                Some(ItemNotifyTarget::Member),
                at(300)
            )
        );
        qa_change_mode(&f, &mut space3, DeleteMode::Recovery24h, at(350));
        let (_, result) = restore(&f, &mut held, &space3, f.owner, at(400));
        assert_eq!(result, Err(ItemDeletionError::InvalidState));
        // Đổi chế độ tại deadline-1 không rút ngắn hold: khôi phục
        // đúng deadline-1 vẫn được.
        let (mut space4, mut held4, _) = requested_item(&f, DeleteMode::Recovery24h);
        qa_change_mode(&f, &mut space4, DeleteMode::Immediate, at(99 + HOLD));
        let (_, result) = restore(&f, &mut held4, &space4, f.owner, at(99 + HOLD));
        effects(result.unwrap());
        assert!(held4.is_visible());
    }

    #[test]
    fn qa_observe_time_repeat_generation_each_state() {
        let f = fx();
        // Present/Hold-trước-hạn/Pending/Deleted: cùng giờ không tăng
        // generation, giờ mới hơn tăng đúng 1 (dù nhảy xa), lặp lại
        // cùng giờ giữ nguyên, lùi giờ bị từ chối.
        let builders: Vec<fn(&Fx) -> ItemDeletion> = vec![
            |f| item(f, f.member, 100),
            |f| requested_item(f, DeleteMode::Recovery24h).1,
            |f| requested_item(f, DeleteMode::Immediate).1,
            |f| qa_deleted(f, DeleteMode::Immediate).1,
        ];
        for build in &builders {
            let mut item = build(&f);
            let (generation, last_event) = (item.generation(), item.last_event_at());
            assert_eq!(
                item.observe_time(last_event).unwrap(),
                ItemDeletionOutcome::NoChange
            );
            assert_eq!(item.generation(), generation);
            let newer = UnixSeconds::new(last_event.get() + 1);
            assert_eq!(
                item.observe_time(newer).unwrap(),
                ItemDeletionOutcome::NoChange
            );
            assert_eq!(item.generation(), generation + 1);
            assert_eq!(item.last_event_at(), newer);
            assert_eq!(
                item.observe_time(newer).unwrap(),
                ItemDeletionOutcome::NoChange
            );
            assert_eq!(item.generation(), generation + 1);
            let far = UnixSeconds::new(newer.get() + 100_000);
            // Hold nhảy qua deadline là Applied, không phải NoChange.
            let outcome = item.observe_time(far).unwrap();
            if matches!(
                item.state(),
                ItemDeletionState::DeletePendingProvider {
                    mode: DeleteMode::Recovery24h,
                    ..
                }
            ) && generation == 1
            {
                assert_eq!(effects(outcome).len(), 2);
            } else {
                assert_eq!(outcome, ItemDeletionOutcome::NoChange);
            }
            assert_eq!(item.generation(), generation + 2);
            assert_eq!(item.last_event_at(), far);
            assert_eq!(
                item.observe_time(UnixSeconds::new(far.get() - 1)),
                Err(ItemDeletionError::ClockRollback)
            );
            assert_eq!(item.generation(), generation + 2);
        }
        // Observe trong hold tiến mốc: khôi phục ở giờ trước mốc đã
        // quan sát (dù còn trước deadline) là ClockRollback; đúng mốc
        // quan sát thì được.
        let (space, mut held, _) = requested_item(&f, DeleteMode::Recovery24h);
        assert_eq!(
            held.observe_time(at(500)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        let (_, result) = restore(&f, &mut held, &space, f.owner, at(499));
        assert_eq!(result, Err(ItemDeletionError::ClockRollback));
        let (_, result) = restore(&f, &mut held, &space, f.owner, at(500));
        effects(result.unwrap());
        // Generation MAX: observe cùng giờ NoChange không tràn, giờ
        // mới hơn tràn không mutate — ở Present, hold trước hạn, Deleted.
        let max_cases: Vec<(ItemDeletionState, UnixSeconds, Option<ItemLastOperation>)> = vec![
            (
                ItemDeletionState::Present,
                at(200),
                Some(ItemLastOperation {
                    id: ItemOperationId::new(),
                    kind: ItemOperationKind::Restore,
                    actor: f.owner,
                }),
            ),
            (
                ItemDeletionState::RecoveryHold {
                    requested_by: f.owner,
                    cause: ItemDeletionCause::Ordinary,
                    requested_at: at(100),
                    deadline: at(100 + HOLD),
                },
                at(100),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            (
                ItemDeletionState::Deleted {
                    requested_by: f.owner,
                    cause: ItemDeletionCause::Ordinary,
                    mode: DeleteMode::Immediate,
                    requested_at: at(100),
                    deleted_at: at(200),
                },
                at(200),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
        ];
        for (state, last_event, last_op) in max_cases {
            let mut item = ItemDeletion::rehydrate(
                record(&f, state, None, u64::MAX, last_event, last_op),
                &binding(&f),
                last_event,
            )
            .unwrap();
            assert_eq!(
                item.observe_time(last_event).unwrap(),
                ItemDeletionOutcome::NoChange
            );
            assert_eq!(item.generation(), u64::MAX);
            assert_eq!(
                item.observe_time(UnixSeconds::new(last_event.get() + 1)),
                Err(ItemDeletionError::Overflow)
            );
            assert_eq!(item.state(), state);
            assert_eq!(item.last_event_at(), last_event);
        }
    }

    #[test]
    fn qa_restore_then_delete_again_new_operation_cycles() {
        let f = fx();
        let mut space = lc_active(&f, DeleteMode::Recovery24h);
        let mut item = item(&f, f.member, 100);
        // Chu kỳ 1: chủ xóa (báo thành viên) -> chủ khôi phục (báo
        // thành viên), generation 1 -> 2.
        let (op1, result) = req(
            &f,
            &mut item,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(100),
        );
        assert_eq!(effects(result.unwrap()).len(), 4);
        assert_eq!(item.generation(), 1);
        let (op2, result) = restore(&f, &mut item, &space, f.owner, at(200));
        assert_eq!(effects(result.unwrap()).len(), 2);
        assert_eq!(item.generation(), 2);
        assert!(item.is_visible());
        // Chu kỳ 2: thành viên rút tệp op mới, deadline tính lại từ
        // yêu cầu mới, báo chủ; chủ khôi phục lại.
        let (op3, result) = req(
            &f,
            &mut item,
            &space,
            f.member,
            ItemDeletionCause::WithdrawOnLeave,
            at(300),
        );
        assert_eq!(
            effects(result.unwrap()),
            qa_request_effects(
                &f,
                f.member,
                f.member,
                ItemDeletionCause::WithdrawOnLeave,
                DeleteMode::Recovery24h,
                Some(ItemNotifyTarget::Owner),
                at(300)
            )
        );
        assert!(matches!(
            item.state(),
            ItemDeletionState::RecoveryHold { requested_at, deadline, .. }
                if requested_at == at(300) && deadline == at(300 + HOLD)
        ));
        assert_eq!(item.generation(), 3);
        // Deadline chu kỳ 1 đã qua không ảnh hưởng hold chu kỳ 2.
        let (op4, result) = restore(&f, &mut item, &space, f.owner, at(100 + HOLD));
        effects(result.unwrap());
        assert_eq!(item.generation(), 4);
        // Chu kỳ 3: đổi Immediate, xóa lại op mới, hoàn tất giải
        // phóng quota đúng một lần; mọi op đều khác nhau.
        qa_change_mode(&f, &mut space, DeleteMode::Immediate, at(200 + HOLD));
        let (op5, result) = req(
            &f,
            &mut item,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(300 + HOLD),
        );
        assert_eq!(effects(result.unwrap()).len(), 5);
        assert_eq!(item.generation(), 5);
        let fx_effects = effects(
            item.confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(400 + HOLD)),
                at(400 + HOLD),
            )
            .unwrap(),
        );
        assert!(has_release(&fx_effects));
        assert_eq!(item.generation(), 6);
        let ops = [op1, op2, op3, op4, op5];
        for (i, a) in ops.iter().enumerate() {
            for b in &ops[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(item.last_operation().unwrap().id, op5);
        // Bản ghi cuối rehydrate được và vẫn terminal.
        let mut back =
            ItemDeletion::rehydrate(item.to_record(), &binding(&f), at(500 + HOLD)).unwrap();
        let (_, result) = req(
            &f,
            &mut back,
            &space,
            f.owner,
            ItemDeletionCause::Ordinary,
            at(500 + HOLD),
        );
        assert_eq!(result, Err(ItemDeletionError::InvalidState));
    }

    #[test]
    fn qa_deleted_terminal_every_mutation() {
        let f = fx();
        for mode in [DeleteMode::Immediate, DeleteMode::Recovery24h] {
            let now = match mode {
                DeleteMode::Immediate => at(300),
                DeleteMode::Recovery24h => at(300 + HOLD),
            };
            // Yêu cầu mới/rút/khôi phục: ủy quyền xét trước trạng thái
            // (thành viên khôi phục = NotAuthorized, còn lại đủ quyền
            // = InvalidState), không mutate.
            for (actor, cause) in [
                (f.owner, ItemDeletionCause::Ordinary),
                (f.member, ItemDeletionCause::Ordinary),
                (f.member, ItemDeletionCause::WithdrawOnLeave),
            ] {
                let (space, mut item, _) = qa_deleted(&f, mode);
                let (state, generation) = (item.state(), item.generation());
                let (_, result) = req(&f, &mut item, &space, actor, cause, now);
                assert_eq!(
                    result,
                    Err(ItemDeletionError::InvalidState),
                    "{mode:?} {actor} {cause:?}"
                );
                assert_eq!(item.state(), state);
                assert_eq!(item.generation(), generation);
                assert!(!item.is_visible());
            }
            for (actor, expected) in [
                (f.owner, ItemDeletionError::InvalidState),
                (f.member, ItemDeletionError::NotAuthorized),
                (f.outsider, ItemDeletionError::NotAuthorized),
            ] {
                let (space, mut item, _) = qa_deleted(&f, mode);
                let (_, result) = restore(&f, &mut item, &space, actor, now);
                assert_eq!(result, Err(expected), "{mode:?} {actor}");
                assert!(matches!(item.state(), ItemDeletionState::Deleted { .. }));
            }
            // Provider: outcome khác Complete là InvalidState, Unknown
            // và bằng chứng lệch/hết cửa sổ bị chặn ở kiểm bằng chứng
            // trước trạng thái; Complete hợp lệ NoChange không giải
            // phóng lại.
            for (outcome, expected) in [
                (
                    ItemProviderOutcome::Progress,
                    Err(ItemDeletionError::InvalidState),
                ),
                (
                    ItemProviderOutcome::TemporaryFailure,
                    Err(ItemDeletionError::InvalidState),
                ),
                (
                    ItemProviderOutcome::DefinitiveFailure,
                    Err(ItemDeletionError::InvalidState),
                ),
                (
                    ItemProviderOutcome::Unknown,
                    Err(ItemDeletionError::EvidenceMismatch),
                ),
            ] {
                let (_, mut item, _) = qa_deleted(&f, mode);
                let generation = item.generation();
                assert_eq!(
                    item.confirm_provider_deletion(&prov(&f, 100, 100, outcome, now), now),
                    expected,
                    "{mode:?} {outcome:?}"
                );
                assert_eq!(item.generation(), generation);
                assert_eq!(item.provider_failure(), None);
            }
            let (_, mut item, _) = qa_deleted(&f, mode);
            assert_eq!(
                item.confirm_provider_deletion(
                    &prov(&f, 100, 99, ItemProviderOutcome::Complete, now),
                    now
                ),
                Err(ItemDeletionError::EvidenceMismatch),
                "{mode:?}"
            );
            let mut expired = prov(&f, 100, 100, ItemProviderOutcome::Complete, now);
            expired.valid_until = now;
            assert_eq!(
                item.confirm_provider_deletion(&expired, now),
                Err(ItemDeletionError::EvidenceExpired),
                "{mode:?}"
            );
            let generation = item.generation();
            assert_eq!(
                item.confirm_provider_deletion(
                    &prov(&f, 100, 100, ItemProviderOutcome::Complete, now),
                    now
                )
                .unwrap(),
                ItemDeletionOutcome::NoChange,
                "{mode:?}"
            );
            assert_eq!(item.generation(), generation + 1);
            assert_eq!(
                item.observe_time(now).unwrap(),
                ItemDeletionOutcome::NoChange
            );
            assert_eq!(item.generation(), generation + 1);
            assert!(matches!(item.state(), ItemDeletionState::Deleted { .. }));
        }
    }

    #[test]
    fn qa_recover_item_state_device_matrix_integration() {
        let f = fx();
        // Mọi space chặn (khóa, chờ chuyển đóng tài khoản, hold space,
        // chờ xóa, đã xóa, đang chép): khôi phục bị từ chối với mọi
        // actor × thiết bị, không mutate.
        for space in blocking_spaces(&f) {
            for actor in [f.owner, f.member, f.outsider] {
                for device in [DeviceContext::Primary, DeviceContext::Secondary] {
                    let (_, mut held) = item_in_hold(&f);
                    let op = ItemOperationId::new();
                    assert_eq!(
                        held.restore(
                            &space,
                            &qa_snap_device(&f, &space, actor, device),
                            op,
                            &ev(&f, actor, op, ItemSensitiveKind::RestoreItem, at(200)),
                            at(200),
                        ),
                        Err(ItemDeletionError::NotAuthorized),
                        "{actor} {device:?}"
                    );
                    assert_eq!(held.generation(), 1);
                    assert!(!held.is_visible());
                }
            }
        }
        // Active: chỉ chủ + thiết bị chính khôi phục được.
        let (space, _) = item_in_hold(&f);
        for (actor, device, ok) in [
            (f.owner, DeviceContext::Primary, true),
            (f.owner, DeviceContext::Secondary, false),
            (f.member, DeviceContext::Primary, false),
            (f.member, DeviceContext::Secondary, false),
            (f.outsider, DeviceContext::Primary, false),
            (f.outsider, DeviceContext::Secondary, false),
        ] {
            let (_, mut held) = item_in_hold(&f);
            let op = ItemOperationId::new();
            let result = held.restore(
                &space,
                &qa_snap_device(&f, &space, actor, device),
                op,
                &ev(&f, actor, op, ItemSensitiveKind::RestoreItem, at(200)),
                at(200),
            );
            assert_eq!(result.is_ok(), ok, "{actor} {device:?}");
            assert_eq!(held.is_visible(), ok, "{actor} {device:?}");
        }
        // DraftOrInvited (thành viên đã rời): chủ thiết bị chính khôi
        // phục được tệp người cũ không báo ai; mọi tổ hợp khác bị chặn.
        // Xóa tệp ở Draft cũng chỉ chủ thiết bị chính.
        let (mut draft, mut held) = item_in_hold(&f);
        draft
            .observe_member_departure(LifecycleOperationId::new(), f.member, at(150))
            .unwrap();
        for (actor, device) in [
            (f.owner, DeviceContext::Secondary),
            (f.member, DeviceContext::Primary),
            (f.member, DeviceContext::Secondary),
            (f.outsider, DeviceContext::Primary),
        ] {
            let op = ItemOperationId::new();
            assert_eq!(
                held.restore(
                    &draft,
                    &qa_snap_device(&f, &draft, actor, device),
                    op,
                    &ev(&f, actor, op, ItemSensitiveKind::RestoreItem, at(200)),
                    at(200),
                ),
                Err(ItemDeletionError::NotAuthorized),
                "{actor} {device:?}"
            );
        }
        let (_, result) = restore(&f, &mut held, &draft, f.owner, at(200));
        assert_eq!(effects(result.unwrap()).len(), 1);
        assert!(held.is_visible());
        for (actor, device, ok) in [
            (f.owner, DeviceContext::Primary, true),
            (f.owner, DeviceContext::Secondary, false),
            (f.member, DeviceContext::Primary, false),
            (f.outsider, DeviceContext::Primary, false),
        ] {
            let mut item = item(&f, f.member, 100);
            let op = ItemOperationId::new();
            let result = item.request_deletion(
                &draft,
                &qa_snap_device(&f, &draft, actor, device),
                op,
                &ev(&f, actor, op, ItemSensitiveKind::DeleteItem, at(300)),
                ItemDeletionCause::Ordinary,
                at(300),
            );
            assert_eq!(result.is_ok(), ok, "draft delete {actor} {device:?}");
        }
        // Quyền thành viên cấp thêm không mở RecoverItem: member đủ
        // mọi grant vẫn bị chặn, owner không grant vẫn được (Active).
        let (space, mut held) = item_in_hold(&f);
        let mut member_snap = snap(&f, &space, f.member);
        member_snap.member_permissions = ALL;
        let op = ItemOperationId::new();
        assert_eq!(
            held.restore(
                &space,
                &member_snap,
                op,
                &ev(&f, f.member, op, ItemSensitiveKind::RestoreItem, at(200)),
                at(200),
            ),
            Err(ItemDeletionError::NotAuthorized)
        );
        let mut owner_snap = snap(&f, &space, f.owner);
        owner_snap.member_permissions = MemberPermissions::default();
        let op = ItemOperationId::new();
        effects(
            held.restore(
                &space,
                &owner_snap,
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::RestoreItem, at(200)),
                at(200),
            )
            .unwrap(),
        );
    }

    #[test]
    fn qa_public_code_and_debug_every_type() {
        let f = fx();
        let errors = [
            ItemDeletionError::ClockRollback,
            ItemDeletionError::OperationConflict,
            ItemDeletionError::SnapshotMismatch,
            ItemDeletionError::NotAuthorized,
            ItemDeletionError::EvidenceMismatch,
            ItemDeletionError::EvidenceExpired,
            ItemDeletionError::InvalidState,
            ItemDeletionError::DeadlinePassed,
            ItemDeletionError::Overflow,
            ItemDeletionError::InvalidRecord,
            ItemDeletionError::ProviderProgressRegression,
            ItemDeletionError::AccountRestricted,
            ItemDeletionError::RestrictionUnknown,
        ];
        for error in errors {
            assert_eq!(error.public_code(), "space.item_not_available");
            assert_eq!(format!("{error:?}"), "ItemDeletionError(..)");
            assert_ne!(error.to_string(), error.public_code());
        }
        let op = ItemOperationId::new();
        let audit = ItemAuditEvent {
            kind: ItemAuditKind::DeletionRequested,
            space_id: f.space,
            item_id: f.item,
            actor: ItemAuditActor::Account(f.owner),
            added_by: f.member,
            requested_by: f.owner,
            cause: ItemDeletionCause::Ordinary,
            mode: DeleteMode::Recovery24h,
            recovery_deadline: Some(at(100 + HOLD)),
            occurred_at: at(100),
        };
        let (_, held) = item_in_hold(&f);
        let rendered: Vec<(String, &str)> = vec![
            (
                format!("{:?}", ItemDeletionState::Present),
                "ItemDeletionState(..)",
            ),
            (
                format!(
                    "{:?}",
                    ItemDeletionState::RecoveryHold {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::Ordinary,
                        requested_at: at(100),
                        deadline: at(100 + HOLD),
                    }
                ),
                "ItemDeletionState(..)",
            ),
            (
                format!(
                    "{:?}",
                    ItemDeletionState::DeletePendingProvider {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::WithdrawOnLeave,
                        mode: DeleteMode::Immediate,
                        requested_at: at(100),
                        recovery_deadline: None,
                        provider_progress: Some(ProviderProgress {
                            total: ByteCount::new(100),
                            deleted: ByteCount::new(40),
                        }),
                    }
                ),
                "ItemDeletionState(..)",
            ),
            (
                format!(
                    "{:?}",
                    ItemDeletionState::Deleted {
                        requested_by: f.owner,
                        cause: ItemDeletionCause::Ordinary,
                        mode: DeleteMode::Immediate,
                        requested_at: at(100),
                        deleted_at: at(200),
                    }
                ),
                "ItemDeletionState(..)",
            ),
            (
                format!(
                    "{:?}",
                    prov(&f, 100, 40, ItemProviderOutcome::Progress, at(100))
                ),
                "ItemProviderEvidence(..)",
            ),
            (
                format!(
                    "{:?}",
                    ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100))
                ),
                "ItemSensitiveEvidence(..)",
            ),
            (format!("{:?}", binding(&f)), "ExpectedItemBinding(..)"),
            (
                format!(
                    "{:?}",
                    ItemLastOperation {
                        id: op,
                        kind: ItemOperationKind::Restore,
                        actor: f.owner,
                    }
                ),
                "ItemLastOperation(..)",
            ),
            (
                format!("{:?}", ItemAuditActor::Account(f.owner)),
                "ItemAuditActor(..)",
            ),
            (
                format!("{:?}", ItemAuditActor::System),
                "ItemAuditActor(..)",
            ),
            (format!("{:?}", audit), "ItemAuditEvent(..)"),
            (
                format!("{:?}", ItemDeletionEffect::Audit(audit)),
                "ItemDeletionEffect(..)",
            ),
            (
                format!(
                    "{:?}",
                    ItemDeletionEffect::Notify {
                        target: ItemNotifyTarget::Member,
                        kind: ItemAuditKind::Restored,
                    }
                ),
                "ItemDeletionEffect(..)",
            ),
            (
                format!(
                    "{:?}",
                    ItemDeletionEffect::InvalidateItemAccess { item_id: f.item }
                ),
                "ItemDeletionEffect(..)",
            ),
            (
                format!(
                    "{:?}",
                    ItemDeletionEffect::ClearItemCacheOnNextConnect { item_id: f.item }
                ),
                "ItemDeletionEffect(..)",
            ),
            (
                format!(
                    "{:?}",
                    ItemDeletionEffect::BeginProviderDeletion { item_id: f.item }
                ),
                "ItemDeletionEffect(..)",
            ),
            (
                format!(
                    "{:?}",
                    ItemDeletionEffect::ReleaseItemQuota {
                        item_id: f.item,
                        bytes: ByteCount::new(100),
                    }
                ),
                "ItemDeletionEffect(..)",
            ),
            (
                format!(
                    "{:?}",
                    ItemDeletionOutcome::Applied {
                        effects: vec![ItemDeletionEffect::Audit(audit)],
                    }
                ),
                "ItemDeletionOutcome(..)",
            ),
            (
                format!("{:?}", ItemDeletionOutcome::AlreadyApplied),
                "ItemDeletionOutcome(..)",
            ),
            (
                format!("{:?}", ItemDeletionOutcome::NoChange),
                "ItemDeletionOutcome(..)",
            ),
            (format!("{held:?}"), "ItemDeletion(..)"),
            (format!("{:?}", held.to_record()), "ItemDeletionRecord(..)"),
        ];
        let secrets = [
            f.space.to_string(),
            f.item.to_string(),
            f.owner.to_string(),
            f.member.to_string(),
            f.owner_device.to_string(),
            op.to_string(),
        ];
        for (text, expected) in rendered {
            assert_eq!(text, expected);
            for secret in &secrets {
                assert!(!text.contains(secret.as_str()), "{text} leaks {secret}");
            }
        }
        // Enum nhỏ không mang định danh: Debug chỉ tên biến thể.
        assert_eq!(
            format!("{:?}", ItemDeletionCause::WithdrawOnLeave),
            "WithdrawOnLeave"
        );
        assert_eq!(
            format!("{:?}", ItemProviderOutcome::DefinitiveFailure),
            "DefinitiveFailure"
        );
        assert_eq!(
            format!("{:?}", ItemSensitiveKind::RestoreItem),
            "RestoreItem"
        );
        assert_eq!(
            format!(
                "{:?}",
                ItemOperationKind::RequestDeletion {
                    cause: ItemDeletionCause::Ordinary
                }
            ),
            "RequestDeletion { cause: Ordinary }"
        );
        assert_eq!(
            format!("{:?}", ItemAuditKind::DeletionCompleted),
            "DeletionCompleted"
        );
        assert_eq!(format!("{:?}", ItemNotifyTarget::Owner), "Owner");
    }

    #[test]
    fn qa_deadline_at_i64_max_and_overflow_edges() {
        let f = fx();
        let requested_at = UnixSeconds::new(i64::MAX - HOLD);
        let space = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            requested_at,
        )
        .unwrap();
        let manual_ev = |actor, op, kind, observed, valid| ItemSensitiveEvidence {
            actor,
            device_id: f.device_for(actor),
            space_id: f.space,
            item_id: f.item,
            operation_id: op,
            kind,
            observed_at: UnixSeconds::new(observed),
            valid_until: UnixSeconds::new(valid),
        };
        // Yêu cầu đúng MAX-HOLD: deadline = MAX hợp lệ.
        let mut held =
            ItemDeletion::new_present(f.space, f.item, f.member, ByteCount::new(100), requested_at);
        let op = ItemOperationId::new();
        effects(
            held.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &manual_ev(
                    f.owner,
                    op,
                    ItemSensitiveKind::DeleteItem,
                    i64::MAX - HOLD,
                    i64::MAX - HOLD + 300,
                ),
                ItemDeletionCause::Ordinary,
                requested_at,
            )
            .unwrap(),
        );
        assert!(matches!(
            held.state(),
            ItemDeletionState::RecoveryHold { deadline, .. } if deadline == UnixSeconds::new(i64::MAX)
        ));
        // Khôi phục tại MAX-1 (valid_until = MAX) được.
        let op = ItemOperationId::new();
        effects(
            held.restore(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &manual_ev(
                    f.owner,
                    op,
                    ItemSensitiveKind::RestoreItem,
                    i64::MAX - 1,
                    i64::MAX,
                ),
                UnixSeconds::new(i64::MAX - 1),
            )
            .unwrap(),
        );
        assert!(held.is_visible());
        // Observe tại MAX chuyển chờ provider; provider tại MAX không
        // có cửa sổ hợp lệ (valid_until > MAX không tồn tại, cửa sổ
        // rỗng) nên EvidenceWindowTooLong, quota không giải phóng.
        let mut held2 =
            ItemDeletion::new_present(f.space, f.item, f.member, ByteCount::new(100), requested_at);
        let op = ItemOperationId::new();
        held2
            .request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &manual_ev(
                    f.owner,
                    op,
                    ItemSensitiveKind::DeleteItem,
                    i64::MAX - HOLD,
                    i64::MAX - HOLD + 300,
                ),
                ItemDeletionCause::Ordinary,
                requested_at,
            )
            .unwrap();
        effects(held2.observe_time(UnixSeconds::new(i64::MAX)).unwrap());
        assert!(matches!(
            held2.state(),
            ItemDeletionState::DeletePendingProvider {
                recovery_deadline: Some(d),
                ..
            } if d == UnixSeconds::new(i64::MAX)
        ));
        let evidence = ItemProviderEvidence {
            space_id: f.space,
            item_id: f.item,
            total: ByteCount::new(100),
            deleted: ByteCount::new(100),
            outcome: ItemProviderOutcome::Complete,
            observed_at: UnixSeconds::new(i64::MAX),
            valid_until: UnixSeconds::new(i64::MAX),
        };
        assert_eq!(
            held2.confirm_provider_deletion(&evidence, UnixSeconds::new(i64::MAX)),
            Err(ItemDeletionError::EvidenceWindowTooLong)
        );
        assert!(matches!(
            held2.state(),
            ItemDeletionState::DeletePendingProvider { .. }
        ));
        // Yêu cầu tại MAX-HOLD+1 chế độ Recovery24h: Overflow không
        // mutate; cùng giờ chế độ Immediate vẫn được.
        let late = UnixSeconds::new(i64::MAX - HOLD + 1);
        let mut item =
            ItemDeletion::new_present(f.space, f.item, f.owner, ByteCount::new(100), late);
        let op = ItemOperationId::new();
        assert_eq!(
            item.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &manual_ev(
                    f.owner,
                    op,
                    ItemSensitiveKind::DeleteItem,
                    i64::MAX - HOLD + 1,
                    i64::MAX - HOLD + 301
                ),
                ItemDeletionCause::Ordinary,
                late,
            ),
            Err(ItemDeletionError::Overflow)
        );
        assert!(item.is_visible() && item.generation() == 0);
        let space_imm = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Immediate,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            late,
        )
        .unwrap();
        let op = ItemOperationId::new();
        effects(
            item.request_deletion(
                &space_imm,
                &snap(&f, &space_imm, f.owner),
                op,
                &manual_ev(
                    f.owner,
                    op,
                    ItemSensitiveKind::DeleteItem,
                    i64::MAX - HOLD + 1,
                    i64::MAX - HOLD + 301,
                ),
                ItemDeletionCause::Ordinary,
                late,
            )
            .unwrap(),
        );
        // Rehydrate biên MAX: hold last_event = MAX không hợp lệ
        // (bằng deadline), chờ Recovery24h last_event = MAX gen 2 hợp lệ.
        let hold_max = ItemDeletionState::RecoveryHold {
            requested_by: f.owner,
            cause: ItemDeletionCause::Ordinary,
            requested_at,
            deadline: UnixSeconds::new(i64::MAX),
        };
        assert_eq!(
            ItemDeletion::rehydrate(
                record(
                    &f,
                    hold_max,
                    None,
                    2,
                    UnixSeconds::new(i64::MAX),
                    last_req(f.owner, ItemDeletionCause::Ordinary)
                ),
                &binding(&f),
                UnixSeconds::new(i64::MAX),
            )
            .map(|_| ()),
            Err(ItemDeletionError::InvalidRecord)
        );
        let pending_max = ItemDeletionState::DeletePendingProvider {
            requested_by: f.owner,
            cause: ItemDeletionCause::Ordinary,
            mode: DeleteMode::Recovery24h,
            requested_at,
            recovery_deadline: Some(UnixSeconds::new(i64::MAX)),
            provider_progress: None,
        };
        ItemDeletion::rehydrate(
            record(
                &f,
                pending_max,
                None,
                2,
                UnixSeconds::new(i64::MAX),
                last_req(f.owner, ItemDeletionCause::Ordinary),
            ),
            &binding(&f),
            UnixSeconds::new(i64::MAX),
        )
        .unwrap();
    }

    #[test]
    fn evidence_window_caps_sensitive_and_provider() {
        let f = fx();
        let space = lc_active(&f, DeleteMode::Recovery24h);
        let now = at(1000);
        // Sensitive trần 300: đúng trần qua; trần + 1 / rỗng / ngược /
        // cực trị i64 đều EvidenceWindowTooLong, không mutate.
        for (observed, valid_until, ok) in [
            (at(1000), at(1300), true),
            (at(1000), at(1301), false),
            (at(1000), at(1000), false),
            (at(1000), at(999), false),
            (
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MAX),
                false,
            ),
        ] {
            let mut item = item(&f, f.owner, 100);
            let op = ItemOperationId::new();
            let mut evidence = ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, now);
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let generation = item.generation();
            let result = item.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &evidence,
                ItemDeletionCause::Ordinary,
                now,
            );
            assert_eq!(result.is_ok(), ok, "sensitive {observed:?} {valid_until:?}");
            if !ok {
                assert_eq!(result.err(), Some(ItemDeletionError::EvidenceWindowTooLong));
                assert_eq!(item.generation(), generation);
                assert!(item.is_visible());
            }
        }
        // Provider trần 900 qua confirm_provider_deletion thật.
        for (observed, valid_until, ok) in [
            (at(1000), at(1900), true),
            (at(1000), at(1901), false),
            (at(1000), at(1000), false),
            (at(1000), at(999), false),
            (
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MAX),
                false,
            ),
        ] {
            let (_, mut pending) = item_pending(&f);
            let mut evidence = prov(&f, 100, 40, ItemProviderOutcome::Progress, now);
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let generation = pending.generation();
            let result = pending.confirm_provider_deletion(&evidence, now);
            assert_eq!(result.is_ok(), ok, "provider {observed:?} {valid_until:?}");
            if !ok {
                assert_eq!(result.err(), Some(ItemDeletionError::EvidenceWindowTooLong));
                assert_eq!(pending.generation(), generation);
            }
        }
        // Binding mismatch + quá dài vẫn EvidenceMismatch (cả hai loại).
        let mut mismatch_item = item(&f, f.owner, 100);
        let op = ItemOperationId::new();
        let mut evidence = ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, now);
        evidence.actor = account(9);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1301);
        assert_eq!(
            mismatch_item
                .request_deletion(
                    &space,
                    &snap(&f, &space, f.owner),
                    op,
                    &evidence,
                    ItemDeletionCause::Ordinary,
                    now,
                )
                .err(),
            Some(ItemDeletionError::EvidenceMismatch)
        );
        let (_, mut pending) = item_pending(&f);
        let mut evidence = prov(&f, 100, 40, ItemProviderOutcome::Progress, now);
        evidence.item_id = ItemId::from_uuid(Uuid::from_u128(301)).unwrap();
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            pending.confirm_provider_deletion(&evidence, now).err(),
            Some(ItemDeletionError::EvidenceMismatch)
        );
        // Exact-retry bằng chứng quá dài: lỗi, không AlreadyApplied,
        // state/generation không đổi.
        let mut agg_item = item(&f, f.owner, 100);
        let op = ItemOperationId::new();
        let evidence = ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100));
        agg_item
            .request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &evidence,
                ItemDeletionCause::Ordinary,
                at(100),
            )
            .unwrap();
        let generation = agg_item.generation();
        let state = agg_item.state();
        let mut retry_evidence = evidence;
        retry_evidence.observed_at = at(100);
        retry_evidence.valid_until = at(401);
        assert_eq!(
            agg_item
                .request_deletion(
                    &space,
                    &snap(&f, &space, f.owner),
                    op,
                    &retry_evidence,
                    ItemDeletionCause::Ordinary,
                    at(100),
                )
                .err(),
            Some(ItemDeletionError::EvidenceWindowTooLong)
        );
        assert_eq!(agg_item.generation(), generation);
        assert_eq!(agg_item.state(), state);
    }

    /// QA độc lập: cap-1/biên tuổi qua restore, độ dài trước độ tươi,
    /// lặp Complete ở Deleted với cửa sổ quá dài, thứ tự cửa sổ trước
    /// ngữ nghĩa provider và ủy quyền trước bằng chứng, deadline hold
    /// 24 giờ không bị trần cửa sổ.
    #[test]
    fn qa_evidence_window_age_edges_deleted_repeat_and_precedence() {
        let f = fx();
        let now = at(1000);
        for (observed, valid_until, expected) in [
            (at(701), at(1001), None),
            (at(702), at(1001), None),
            (at(700), at(1000), Some(ItemDeletionError::EvidenceExpired)),
            (
                at(0),
                at(301),
                Some(ItemDeletionError::EvidenceWindowTooLong),
            ),
        ] {
            let (space, mut hold_item) = item_in_hold(&f);
            let op = ItemOperationId::new();
            let mut evidence = ev(&f, f.owner, op, ItemSensitiveKind::RestoreItem, now);
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let generation = hold_item.generation();
            let result = hold_item.restore(&space, &snap(&f, &space, f.owner), op, &evidence, now);
            assert_eq!(
                result.err(),
                expected,
                "restore {observed:?} {valid_until:?}"
            );
            if expected.is_some() {
                assert_eq!(hold_item.generation(), generation);
                assert!(!hold_item.is_visible());
            } else {
                assert!(hold_item.is_visible());
            }
        }
        // Lặp Complete ở Deleted: 901 bị từ chối trước NoChange quan
        // sát (generation không tiến), 900 là NoChange tiến mốc.
        let (_, mut deleted_item) = item_pending(&f);
        deleted_item
            .confirm_provider_deletion(
                &prov(&f, 100, 100, ItemProviderOutcome::Complete, at(200)),
                at(200),
            )
            .unwrap();
        let generation = deleted_item.generation();
        let mut evidence = prov(&f, 100, 100, ItemProviderOutcome::Complete, now);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            deleted_item.confirm_provider_deletion(&evidence, now).err(),
            Some(ItemDeletionError::EvidenceWindowTooLong)
        );
        assert_eq!(deleted_item.generation(), generation);
        evidence.valid_until = at(1900);
        assert_eq!(
            deleted_item.confirm_provider_deletion(&evidence, now),
            Ok(ItemDeletionOutcome::NoChange)
        );
        assert_eq!(deleted_item.generation(), generation + 1);
        // Cửa sổ trước ngữ nghĩa provider: tổng lệch quota/Unknown với
        // 901 là quá dài, 900 mới là EvidenceMismatch.
        for (total, outcome, valid_until, expected) in [
            (
                99,
                ItemProviderOutcome::Progress,
                at(1901),
                ItemDeletionError::EvidenceWindowTooLong,
            ),
            (
                99,
                ItemProviderOutcome::Progress,
                at(1900),
                ItemDeletionError::EvidenceMismatch,
            ),
            (
                100,
                ItemProviderOutcome::Unknown,
                at(1901),
                ItemDeletionError::EvidenceWindowTooLong,
            ),
            (
                100,
                ItemProviderOutcome::Unknown,
                at(1900),
                ItemDeletionError::EvidenceMismatch,
            ),
        ] {
            let (_, mut pending) = item_pending(&f);
            let mut evidence = prov(&f, total, 40, outcome, now);
            evidence.observed_at = at(1000);
            evidence.valid_until = valid_until;
            assert_eq!(
                pending.confirm_provider_deletion(&evidence, now).err(),
                Some(expected),
                "provider {total} {outcome:?} {valid_until:?}"
            );
        }
        // Ủy quyền xét trước bằng chứng: người ngoài + cửa sổ 301 là
        // NotAuthorized, không lộ lỗi cửa sổ, tệp giữ nguyên.
        let space = lc_active(&f, DeleteMode::Recovery24h);
        let mut agg_item = item(&f, f.owner, 100);
        let op = ItemOperationId::new();
        let mut evidence = ev(&f, f.outsider, op, ItemSensitiveKind::DeleteItem, now);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1301);
        assert_eq!(
            agg_item
                .request_deletion(
                    &space,
                    &snap(&f, &space, f.outsider),
                    op,
                    &evidence,
                    ItemDeletionCause::Ordinary,
                    now,
                )
                .err(),
            Some(ItemDeletionError::NotAuthorized)
        );
        assert!(agg_item.is_visible());
        // Deadline hold 24 giờ là deadline nghiệp vụ: bằng chứng đúng
        // trần 300 vẫn đặt deadline now + 24 giờ.
        let op = ItemOperationId::new();
        let mut evidence = ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, now);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1300);
        agg_item
            .request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &evidence,
                ItemDeletionCause::Ordinary,
                now,
            )
            .unwrap();
        assert!(matches!(
            agg_item.state(),
            ItemDeletionState::RecoveryHold { deadline, .. } if deadline == at(1000 + HOLD)
        ));
    }

    #[test]
    fn ordinary_delete_restriction_matrix_first_apply_and_exact_retry() {
        // Part B: xóa thường DeleteItem InitiatorBlocked kiểm lúc
        // tiêu thụ trong check_sensitive (sau binding + ủy quyền,
        // trước AlreadyApplied) — ma trận đầy đủ ở lần áp dụng đầu
        // và thử lại exact; khóa thuần chặn (khác revoke thành
        // viên), Unknown fail-closed, từ chối không đổi trạng thái/
        // generation/mốc sự kiện/thao tác cuối và không tiêu hao
        // định danh.
        let f = fx();
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        let presenter = RestrictionInitiator::Known(Some(f.owner_device));
        let other = RestrictionInitiator::Known(Some(f.member_device));
        let cases: Vec<(AccountRestriction, Option<ItemDeletionError>)> = vec![
            (AccountRestriction::None, None),
            (
                pending(presenter),
                Some(ItemDeletionError::AccountRestricted),
            ),
            (pending(other), None),
            (pending(RestrictionInitiator::Known(None)), None),
            (
                pending(RestrictionInitiator::Unknown),
                Some(ItemDeletionError::AccountRestricted),
            ),
            (locked(None), Some(ItemDeletionError::AccountRestricted)),
            (
                locked(Some(presenter)),
                Some(ItemDeletionError::AccountRestricted),
            ),
            (
                locked(Some(other)),
                Some(ItemDeletionError::AccountRestricted),
            ),
            (
                AccountRestriction::Unknown,
                Some(ItemDeletionError::RestrictionUnknown),
            ),
        ];
        let snap_r = |space: &SpaceLifecycle, restriction| {
            let mut snapshot = snap(&f, space, f.owner);
            snapshot.restriction = restriction;
            snapshot
        };
        let state_of = |agg: &ItemDeletion| {
            (
                agg.state(),
                agg.generation(),
                agg.last_event_at(),
                agg.last_operation(),
            )
        };

        for (restriction, expected) in &cases {
            // Lần áp dụng đầu.
            let space = lc_active(&f, DeleteMode::Recovery24h);
            let mut agg = item(&f, f.member, 100);
            let op = ItemOperationId::new();
            let before = state_of(&agg);
            let result = agg.request_deletion(
                &space,
                &snap_r(&space, *restriction),
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100)),
                ItemDeletionCause::Ordinary,
                at(100),
            );
            match expected {
                None => assert!(
                    matches!(result, Ok(ItemDeletionOutcome::Applied { .. })),
                    "{restriction:?} {result:?}"
                ),
                Some(error) => {
                    assert_eq!(result.err(), Some(*error), "{restriction:?}");
                    assert_eq!(state_of(&agg), before, "{restriction:?}");
                    // Cùng định danh qua khi hết hạn chế.
                    let retry = agg.request_deletion(
                        &space,
                        &snap(&f, &space, f.owner),
                        op,
                        &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(110)),
                        ItemDeletionCause::Ordinary,
                        at(110),
                    );
                    assert!(
                        matches!(retry, Ok(ItemDeletionOutcome::Applied { .. })),
                        "{restriction:?} {retry:?}"
                    );
                }
            }

            // Thử lại exact sau khi đã áp dụng không hạn chế.
            let space = lc_active(&f, DeleteMode::Recovery24h);
            let mut agg = item(&f, f.member, 100);
            let op = ItemOperationId::new();
            agg.request_deletion(
                &space,
                &snap(&f, &space, f.owner),
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(100)),
                ItemDeletionCause::Ordinary,
                at(100),
            )
            .unwrap();
            let applied = state_of(&agg);
            let result = agg.request_deletion(
                &space,
                &snap_r(&space, *restriction),
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::DeleteItem, at(110)),
                ItemDeletionCause::Ordinary,
                at(110),
            );
            match expected {
                None => assert_eq!(
                    result.unwrap(),
                    ItemDeletionOutcome::AlreadyApplied,
                    "{restriction:?}"
                ),
                Some(error) => {
                    assert_eq!(result.err(), Some(*error), "{restriction:?}");
                    assert_eq!(state_of(&agg), applied, "{restriction:?}");
                }
            }
        }
    }

    #[test]
    fn restriction_inert_for_withdraw_on_leave_and_restore_with_unknown() {
        // Chống blanket: rút tệp khi rời và khôi phục tệp không xét
        // restriction, kể cả Unknown.
        let f = fx();
        let space = lc_active(&f, DeleteMode::Recovery24h);
        let mut agg = item(&f, f.member, 100);
        let op = ItemOperationId::new();
        let mut member_snapshot = snap(&f, &space, f.member);
        member_snapshot.restriction = AccountRestriction::Unknown;
        let outcome = agg
            .request_deletion(
                &space,
                &member_snapshot,
                op,
                &ev(
                    &f,
                    f.member,
                    op,
                    ItemSensitiveKind::WithdrawOwnItemsOnLeave,
                    at(100),
                ),
                ItemDeletionCause::WithdrawOnLeave,
                at(100),
            )
            .unwrap();
        assert!(matches!(outcome, ItemDeletionOutcome::Applied { .. }));

        let (space, mut agg, _op) = requested_item(&f, DeleteMode::Recovery24h);
        let op = ItemOperationId::new();
        let mut owner_snapshot = snap(&f, &space, f.owner);
        owner_snapshot.restriction = AccountRestriction::Unknown;
        let outcome = agg
            .restore(
                &space,
                &owner_snapshot,
                op,
                &ev(&f, f.owner, op, ItemSensitiveKind::RestoreItem, at(200)),
                at(200),
            )
            .unwrap();
        assert!(matches!(outcome, ItemDeletionOutcome::Applied { .. }));
        assert_eq!(agg.state(), ItemDeletionState::Present);
    }
}
