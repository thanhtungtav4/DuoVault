//! Sổ khử trùng lặp thao tác phía space: aggregate
//! [`SpaceOperationLedger`] là nơi duy nhất sở hữu nghĩa vụ khử
//! trùng lặp **vĩnh viễn** theo khóa `(space_id, operation UUID)`
//! cho các họ thao tác phía space (chống A-B-A: một UUID đã tiêu
//! hao không bao giờ tái dùng cho thao tác khác, kể cả sau khi
//! aggregate nguồn đã quên thao tác cuối, space đã `Deleted` hay
//! tài khoản chủ/thành viên đã đóng). Một sổ cho đúng một space;
//! mục bất biến vĩnh viễn, không pha đóng, không
//! `close`/`delete`/`purge`/TTL/eviction và không ghi đè: đầy trần
//! là [`SpaceOperationLedgerError::LedgerFull`] fail-closed cho ghi
//! mới, còn tra cứu/thử lại exact vẫn được. Đây là nửa phía space
//! của sổ cấp tài khoản [`crate::operation_ledger`]: hai sổ, hai
//! khóa, không làm phẳng họ của sổ này vào sổ kia.
//!
//! Đây **không** phải outbox/job: không claim/lease/worker/dispatch/
//! backoff/dead-letter/in-progress, không blob/PII/token/tên tệp/
//! tên space. Sổ chỉ ghi **sau** kết cục nguồn, trong cùng giao
//! dịch/CAS với aggregate nguồn + audit + outbox của thao tác đó;
//! ghi sổ lỗi (kể cả đầy trần) hủy toàn giao dịch nguồn, không để
//! thao tác đã áp dụng mà UUID chưa tiêu hao. Sổ không cấp grant,
//! không thay cổng §4.4 ([`crate::sensitive_action`]) và không phát
//! lại hiệu ứng nguồn/audit/thông báo/quota/thu hồi/epoch/blob:
//! hiệu ứng đóng duy nhất của một lần ghi `Applied` là
//! [`SpaceOperationLedgerEffect::OperationRecorded`]. Sổ cũng không
//! phải nhật ký hiển thị (đó là [`crate::space_audit_log`]): không
//! getter liệt kê mục cho API người dùng.
//!
//! Module này **không** tuyên bố AC nào đạt. Họ lời mời/lease/quota/
//! thông báo/tài khoản, thuật toán fingerprint, schema DB,
//! rate-limit, UI/HTTP và mật mã sản phẩm đều ngoài phạm vi.
//!
//! # Họ, kind, đích, actor, kết cục đã ghi
//!
//! Mỗi mục mang đúng một họ đóng [`SpaceOperationFamily`], một kind
//! đóng [`SpaceOperationKind`] suy từ kind/kết cục của aggregate
//! nguồn, một đích đóng [`SpaceOperationTarget`] theo kind, `actor`
//! (`None` = hệ thống, đúng actor đã ghi ở thao tác cuối nguồn),
//! `sensitive_action` tùy chọn theo ma trận cặp dưới đây,
//! fingerprint ý định mờ
//! [`crate::operation_ledger::OperationIntentFingerprint`] (tái
//! dùng, không kiểu fingerprint thứ hai), loại kết cục đã ghi đóng
//! [`SpaceOperationRecordedOutcome`], `resulting_generation` exact
//! của aggregate nguồn, `sequence` và `recorded_at`. Chỉ ghi đúng
//! kind/kết cục nguồn đã tiêu hao UUID; ngoài bảng là từ chối ở cả
//! `record` lẫn `rehydrate`:
//!
//! - **Lifecycle** ([`crate::lifecycle`], đích chính space của sổ,
//!   instance = họ): 18 kind hiện có `RequestDelete`, `Recover`,
//!   `RequestTransfer`, `CancelTransfer`, `BeginTransferCopy`,
//!   `CommitTransfer`, `BeginAccountClosureTransfer`,
//!   `CloseAccountDeleteSpace`, `ObserveSpaceExpiry`, `ExtendSpace`,
//!   `ResolveOverLimit`, `SetSecurityLock`, `ClearSecurityLock`,
//!   `SetCloudLock`, `ClearCloudLock`, `MemberJoined`,
//!   `MemberDeparted`, `ChangeDeleteMode` → `Applied` hoặc
//!   `NoChangeRecorded` (ánh xạ nguyên
//!   [`crate::lifecycle::RecordedOutcome`]; cả hai đều đã ghi bản
//!   ghi + thành thao tác cuối phía nguồn nên đều ghi sổ). Cộng 3
//!   kind mint `ObserveTime`, `ConfirmProviderDeletion`,
//!   `ConfirmSourceDeletion` → chỉ `Applied`: tầng gọi mint đúng
//!   một `LifecycleOperationId` cho giao dịch `Applied` đó (cùng
//!   UUID làm nguồn audit nếu giao dịch phát audit); `NoChange`/quan
//!   sát chỉ tiến mốc không mint, không ghi sổ, khoảng nhảy
//!   `resulting_generation` được phép. Actor đúng thao tác cuối
//!   nguồn: chủ thể ở kind người dùng, `None` ở
//!   `ObserveSpaceExpiry`/`SetSecurityLock`/`SetCloudLock`/
//!   `MemberJoined`/`MemberDeparted`/kind mint, `ClearCloudLock`
//!   cả hai đường hệ thống/chủ. Đích phụ: `recipient` ở ba kind
//!   chuyển chủ có cặp nhạy cảm, thành viên ở
//!   `MemberJoined`/`MemberDeparted`; `transfer_id`, chế độ xóa,
//!   deadline và mọi trục `OperationParameters` nguồn còn lại ràng
//!   buộc trong fingerprint.
//! - **Item** ([`crate::item_deletion`], đích `item_id`, instance =
//!   `item_id`): `RequestDeletion { cause }` (bọc nguyên
//!   [`crate::item_deletion::ItemDeletionCause`]), `Restore` → chỉ
//!   `Applied`; mint `ObserveTime`, `ConfirmProviderDeletion` →
//!   chỉ `Applied` (tiến độ/lỗi mới ghi hoặc tăng, hết hold, hoàn
//!   tất đều `Applied` + audit; lặp cùng tiến độ/lỗi là `NoChange`
//!   không mint/không ghi). Actor người yêu cầu/khôi phục; mint
//!   `None`.
//! - **Upload** ([`crate::upload`], đích `upload_id + item_id`,
//!   instance = `upload_id`): `Reserve`, `Commit`, `CancelByActor`,
//!   `AbortBySystem` → chỉ `Applied`; mint `ObserveTime` (hết
//!   deadline đặt chỗ), `ConfirmCleanup` → chỉ `Applied`
//!   (`NoChange` chưa deadline/lặp dọn ở `Closed` không mint/không
//!   ghi). `Reserve` ghi sổ là hàng rào thử lại đặt chỗ phía domain
//!   còn thiếu: tra cứu trước khi gọi `reserve`, exact trả bản ghi
//!   đã có không phát lại hiệu ứng đặt chỗ, lệch trục xung đột.
//!   `resulting_generation` exact theo trạng thái nguồn: `Reserve`
//!   0, `Commit`/`CancelByActor`/`AbortBySystem`/`ObserveTime` 1,
//!   `ConfirmCleanup` 2. Actor người tải cho
//!   `Reserve`/`Commit`/`CancelByActor`, `None` cho
//!   `AbortBySystem`/mint. Một `upload_id` gắn bất biến một
//!   `item_id` + một actor người tải qua mọi mục cùng instance:
//!   đổi item/actor là xung đột/`InvalidRecord`. Fingerprint ràng buộc mọi trục hàng rào
//!   lịch sử đặt chỗ cho `Reserve` (đích, bundle tổng, epoch/
//!   `policy_version`, chủ lúc đặt chỗ, deadline) và tham số nguồn
//!   cho kind còn lại.
//! - **SpaceConfig** ([`crate::space_config`], đích space, instance
//!   = họ): `Genesis` (chỉ mục sequence 1, xem Genesis), `Change`
//!   → `Applied` hoặc `NoChangeRecorded` (ánh xạ nguyên
//!   `RecordedOutcome` như nguồn; cả hai tăng `generation` cấu hình
//!   + tiêu hao UUID + grant nhạy cảm nên đều ghi sổ). Actor là
//!     chủ thực hiện đổi cấu hình.
//! - **SpaceCloudMigration** ([`crate::space_cloud_migration`],
//!   đích `migration_id` trừ genesis đích cặp kết nối và
//!   `ObserveOwnershipTransfer` đích cặp chủ cũ/mới — kind nguồn
//!   đó không mang `migration_id` nên không bịa định danh chuyển;
//!   instance = họ, aggregate con trỏ duy nhất của space):
//!   `Genesis` (chỉ sequence 2), `Begin`, `Progress`, `Verify`,
//!   `Abort`, `Commit`, `ConfirmCleanup`,
//!   `ObserveAuthorizationLost`, `ObserveCopyExemptionExpiry`,
//!   `ObserveOwnershipTransfer` (đúng 9
//!   kind fingerprint nguồn trừ genesis) → chỉ `Applied`.
//!   `NoChange` không ghi phía nguồn (tiến trình bằng cũ, quan sát
//!   mất ủy quyền/hết TTL khi đã chờ dọn) không ghi sổ. Actor: chủ cho
//!   `Begin` thủ công/`Abort` bởi chủ/`Commit` bởi chủ, `None` cho
//!   tự động/hệ thống/broker theo fingerprint nguồn; fingerprint
//!   ràng buộc `migration_id` mọi kind mang nó và mọi trục bằng
//!   chứng nguồn.
//! - **MembershipSystemDeparture** ([`crate::membership`], đích
//!   thành viên rời, instance = họ): chỉ `SystemDeparture { cause }`
//!   (bọc nguyên [`crate::membership::SystemDepartureCause`]) →
//!   `SystemDepartureRecorded` (biến thể tương ứng của
//!   [`crate::membership::MembershipRecordedOutcome`]). Actor
//!   `None`. `Join`/`Revoke`/`Leave` **không** ghi ở sổ này (sổ tài
//!   khoản phía chủ thể sở hữu) và không biểu diễn được trong kind
//!   đóng của họ này.
//! - **SpaceAudit** ([`crate::space_audit_log`], đích space,
//!   instance = họ): chỉ `Purge` → chỉ `Applied` (purge không entry
//!   hết hạn là `NoChange` không tiêu hao, không ghi sổ, trình lại
//!   đúng định danh cho purge sau được). Actor `None`. Append/đóng
//!   sổ không kind riêng: UUID nguồn của chúng chính là UUID thao
//!   tác chính đã có mục ở họ của nó, đóng sổ là UUID vòng đời của
//!   giao dịch xóa.
//!
//! Mặc định **không ghi**: ngoài bảng trên là từ chối. UUID đã trình
//! cho `NoChange` không ghi (migration progress/auth-lost, audit
//! purge rỗng, mint không `Applied`) cấm tái dùng chéo kind là
//! nghĩa vụ tầng gọi mà sổ không quan sát được — điểm chờ Smith ở
//! cuối doc, không tự chế cơ chế.
//!
//! # Cặp nhạy cảm §4.4 (một UUID, hai sổ)
//!
//! UUID nhạy cảm trùng UUID thao tác chính là **một** mục ở sổ này
//! mang cả `sensitive_action`, và đồng thời mục đứng một mình tương
//! ứng ở sổ tài khoản của actor (bốn thao tác hiện hữu) — hai sổ
//! hai khóa `(account_id, UUID)`/`(space_id, UUID)`, ghi cùng giao
//! dịch, không sổ nào thay cổng §4.4, không cấp grant. Tổ hợp hợp
//! lệ duy nhất, ngoài ra từ chối ở `record`/`rehydrate` (nhạy cảm
//! trên kind không cặp, thiếu cặp bắt buộc, đích cặp lệch đích
//! mục/space/actor):
//!
//! - Lifecycle `RequestDelete` ↔ `DeleteSpace { space }`.
//! - Lifecycle `RequestTransfer`/`BeginTransferCopy`/
//!   `CommitTransfer` ↔ `TransferOwnership { space, recipient }`
//!   mỗi bước một grant/UUID riêng; `recipient != actor` ở
//!   `RequestTransfer` (grant của chủ), `recipient == actor` ở
//!   `BeginTransferCopy`/`CommitTransfer` (grant của người nhận) —
//!   đúng ánh xạ `into_lifecycle_evidence` hiện hữu.
//! - Lifecycle `BeginAccountClosureTransfer`/
//!   `CloseAccountDeleteSpace` ↔ `DeleteAccount` (grant từng
//!   space; đây là nơi duy nhất ghi các UUID này, sổ tài khoản chỉ
//!   ghi grant đóng tài khoản cấp tài khoản cặp `ConfirmClosure`).
//! - Lifecycle `ChangeDeleteMode` ↔
//!   `ChangeSpaceConfiguration { space }`.
//! - Item `RequestDeletion { cause: Ordinary }` ↔
//!   `DeleteItem { space, item }`. `WithdrawOnLeave` và `Restore`
//!   không cặp (kind điểm mở, yêu cầu bảo đảm chờ Smith — không tự
//!   nới qua cổng §4.4).
//! - SpaceConfig `Change` (cả `Applied` lẫn `NoChangeRecorded`) ↔
//!   `ChangeSpaceConfiguration { space }`.
//! - Mọi kind còn lại `sensitive_action = None` bắt buộc, gồm
//!   `Recover`, `ExtendSpace`, `ClearSecurityLock`,
//!   `ClearCloudLock`, `ResolveOverLimit` (kind điểm mở chờ Smith).
//!
//! Thử lại exact còn là thao tác cuối phía nguồn trình grant tươi
//! cùng UUID đi đường ngoại lệ/thử lại của aggregate nguồn như hiện
//! hữu; phía sổ tầng gọi tra [`SpaceOperationLedger::lookup`]
//! trước, nhận `ExactRetry`, không ghi lại/không xung đột/không
//! tiêu hao lại. Ghi lại exact mọi trục là `AlreadyApplied` không
//! hiệu ứng. Sáu ngoại lệ tiêu hao phía tài khoản giữ nguyên, phần
//! này không thêm ngoại lệ thứ bảy.
//!
//! # Thao tác phụ trong cùng giao dịch
//!
//! Một giao dịch nghiệp vụ có thể ghi nhiều mục ở hai sổ với UUID
//! **đôi một khác nhau** (trừ cặp nhạy cảm trùng có chủ đích ở
//! trên), fingerprint mỗi mục ràng buộc UUID của mục phụ đi kèm để
//! tráo cặp bị xung đột: tham gia = Membership `Join` (sổ tài
//! khoản thành viên) + Lifecycle `MemberJoined` (sổ này); thu
//! hồi/tự rời = Membership `Revoke`/`Leave` (sổ tài khoản) +
//! Lifecycle `MemberDeparted` (sổ này) + Item
//! `RequestDeletion { WithdrawOnLeave }` từng tệp rút (sổ này, mỗi
//! tệp một UUID riêng); rời hệ thống = Membership
//! `SystemDeparture` (sổ này) + chuyển vòng đời nguyên nhân (sổ
//! này, kind nguyên nhân tương ứng); đổi cấu hình thật =
//! SpaceConfig `Change` (sổ này) + tăng `policy_version` vòng đời
//! là hiệu ứng, không mục vòng đời riêng; commit chuyển chủ =
//! Lifecycle `CommitTransfer` (sổ này) + Migration
//! `ObserveOwnershipTransfer` (sổ này, UUID riêng) + quota transfer
//! hai sổ quota + nhạy cảm đứng một mình sổ tài khoản người nhận;
//! xóa space hoàn tất = Lifecycle `ConfirmProviderDeletion` mint
//! (sổ này) + đóng sổ nhật ký dùng chính UUID đó, không mục audit
//! riêng.
//!
//! # Fingerprint ý định, trục exact, generation nguồn
//!
//! Fingerprint ý định mờ 32 byte, chỉ so bằng: domain **không
//! băm**, không chọn thuật toán (B-S3/G2/Smith chốt). Tầng gọi tính
//! ràng buộc **chỉ** trục ý định: họ/kind/đích/actor/cặp nhạy cảm +
//! mọi trục ý định phía nguồn (tham số thao tác, fingerprint thao
//! tác cuối nguồn, UUID mục phụ đi kèm), loại ảnh chụp nhất thời
//! (chính sách, `now`, cửa sổ bằng chứng/assertion, trạng thái phục
//! vụ nhất thời ngoài trục fingerprint nguồn đã đóng).
//! `recorded_outcome` + `resulting_generation` là trục **kết quả**
//! exact riêng: `lookup` không trình/không so hai trục này, trả
//! chúng trong tóm tắt `ExactRetry`; `record` ghi lại exact cả hai
//! mới `AlreadyApplied`, lệch là xung đột. Lệch bất kỳ trục đóng
//! nào là xung đột kể cả fingerprint giống; UUID trùng chéo họ là
//! xung đột kể cả fingerprint giống. Toàn 0 bị từ chối.
//!
//! `resulting_generation` của cùng instance aggregate nguồn tăng
//! nghiêm ngặt theo thứ tự mục (instance theo bảng ma trận:
//! item/upload theo đích, họ còn lại theo họ vì aggregate duy nhất
//! của space — đổi thành viên luân chuyển ở membership/lifecycle
//! hay đổi chủ sau commit không tạo instance mới). Khoảng nhảy được
//! phép (quan sát chỉ tiến mốc, ghi ở sổ khác, genesis). Mục mới
//! trùng/lùi generation cùng instance bị từ chối ở
//! `record`/`rehydrate`; ghi lại exact không bị bước này chặn;
//! không suy được instance là từ chối fail-closed, không bỏ qua.
//!
//! # Tra cứu và ghi
//!
//! [`SpaceOperationLedger::lookup`] thuần, không mutate, không đồng
//! hồ/trần: chỉ gọi sau xác thực + kiểm scope space (sổ không phải
//! oracle tồn tại thao tác; tầng gọi rate-limit). Trả `Unseen`
//! (UUID chưa ghi, trục hợp lệ, không phải kind genesis),
//! `ExactRetry` kèm tóm tắt mục đã ghi (mọi trục ý định trình lại
//! exact), `Conflict` (UUID đã ghi lệch trục, trục ngoài ma trận,
//! UUID nil, fingerprint 0, space khẳng định lệch, hoặc kind
//! genesis không exact mục genesis của nó — kể cả UUID chưa ghi, vì
//! genesis đã là mục duy nhất của kind đó). Khẳng định tra cứu
//! trường riêng tư, không `Clone`/`Serialize`, mint từ ngữ cảnh đã
//! xác thực phía server; tra cứu không cấp quyền, không chứng minh
//! người trình là chủ/thành viên.
//!
//! [`SpaceOperationLedger::record`] chỉ nhận
//! [`VerifiedSpaceOperationRecordAssertion`] trường riêng tư,
//! không `Clone`/`Serialize`, tiêu hao theo giá trị kể cả khi bị từ
//! chối, mint duy nhất từ kết cục đã ghi của aggregate nguồn trong
//! cùng giao dịch mà thao tác đó tiêu hao đúng UUID này (khẳng định
//! tự thân không chứng minh kết cục nguồn thật; Security kiểm
//! call-site khi nối thật). Thứ tự kiểm cố định, lỗi không mutate
//! dở: (1) cấu trúc — chính sách lưu kèm dương, UUID không nil,
//! fingerprint khác 0; (2) đồng hồ — `now` không lùi dưới
//! `recorded_at` mục cuối; (3) ma trận họ/kind/đích/actor/cặp/kết
//! cục/`resulting_generation`/space khẳng định; (4) trùng UUID —
//! exact mọi trục `AlreadyApplied` không hiệu ứng/không tăng
//! `generation`, lệch xung đột; (5) generation nguồn — UUID mới
//! trùng/lùi cùng instance xung đột; (6) trần — đầy `LedgerFull`;
//! (7) mutate — append đúng một mục, `sequence`/`generation` cùng
//! tăng 1, đúng một hiệu ứng `OperationRecorded { sequence }`.
//!
//! `sequence` từ 1 liên tục không tái dùng; `generation` =
//! `last_sequence + 1` exact (genesis hai mục `generation` 3).
//! `recorded_at` đơn điệu không lùi. Chính sách
//! [`SpaceOperationLedgerPolicy::max_tracked_entries`] dương do
//! tầng gọi truyền tường minh, lưu cùng bản ghi, không
//! `Default`/hằng số: giá trị sản phẩm chờ Smith, trần cực lớn là
//! cấu hình sai (sổ phình không chặn), trần nhỏ là brick ghi mới
//! khi đầy (thao tác nguồn phải hủy cùng giao dịch) — tầng cấu hình
//! chịu trách nhiệm chặn trên/dưới khi Smith chốt số. Đổi chính
//! sách là di trú tường minh từng sổ: trần mới phải lớn hơn hoặc
//! bằng số mục hiện có, không evict/xóa mục để vừa trần; thu hẹp
//! dưới số mục hiện có thì sổ không dựng lại được
//! (`SpaceOperationLedger::rehydrate` từ chối fail-closed).
//!
//! # Genesis
//!
//! [`crate::space_creation::plan_space_creation`] dựng sổ này là
//! aggregate **thứ bảy** của bundle tạo space: sequence 1 =
//! SpaceConfig `Genesis` (`config_operation_id`, actor chủ,
//! `resulting_generation` 1 của cấu hình), sequence 2 =
//! SpaceCloudMigration `Genesis` (`storage_operation_id`, actor
//! chủ, đích cặp kết nối genesis, `resulting_generation` 1 của con
//! trỏ cloud), `recorded_at = now` cả hai, `generation` 3, trần
//! genesis phải `>= 2` ngay ở bước cấu trúc của kế hoạch tạo.
//! Chính sách + hai fingerprint genesis truyền tường minh trong yêu
//! cầu tạo; fingerprint không gồm chính sách; chính sách/
//! fingerprint hỏng ở bước cấu trúc thắng gắn kết thẩm quyền. Ba
//! UUID thao tác tạo/storage/config đôi một khác nhau giữ nguyên;
//! UUID tạo space thuộc sổ tài khoản của chủ, không mục ở sổ này.
//! Thử lại tạo space sau commit giữ nguyên đường hiện hữu (tra sổ
//! tài khoản theo `(owner, operation_id)` trước kế hoạch); hai mục
//! genesis không tra/ghi lại ngoài exact của chính chúng. Genesis
//! không qua bundle tạo space bị cấm: constructor genesis không
//! công khai, và domain không tự dựng sổ rỗng cho space cũ (di trú
//! sổ cho space tạo trước module này là việc tầng gọi/Smith quyết
//! lịch; space cũ thiếu sổ là fail-closed khi nối thật tới khi có
//! di trú tường minh).
//!
//! # Dựng lại, lỗi, Debug
//!
//! `SpaceOperationLedger::rehydrate` đối chiếu hàng rào kỳ vọng
//! độc lập (space + chính sách + `generation` exact, suy từ hàng
//! CSDL không lấy từ chính bản ghi/request) và từ chối fail-closed:
//! sequence không liên tục từ 1, UUID trùng/nil, `generation` lệch
//! exact `last_sequence + 1`, `recorded_at` lùi, họ/kind/đích/
//! actor/cặp/kết cục/`resulting_generation` ngoài ma trận,
//! generation nguồn trùng/lùi cùng instance, fingerprint 0, hai
//! mục đầu không đúng genesis config→storage đúng space/chủ/
//! `resulting_generation` 1/cùng mốc, số mục vượt trần lưu kèm
//! (kiểm sau khi hàng rào kỳ vọng khớp exact; hàng rào lệch vẫn
//! `SnapshotMismatch` trước), số mục `< 2`. Sàn `generation >= 3`
//! luôn, exact `last_sequence + 1` là ràng buộc chính. Ghi tiếp sau
//! rehydrate hợp lệ phải qua đủ thứ tự kiểm như ghi thường.
//! Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục/tóm tắt không
//! `Clone`/`Copy`/`Default`/`Serialize`, không cache qua request;
//! trục giá trị không `Default`/`Serialize`. `Debug` mọi kiểu công
//! khai che toàn bộ (kể cả fingerprint/UUID/đích/actor), chỉ tên
//! kiểu; ra ngoài chỉ
//! [`SpaceOperationLedgerError::public_code`] generic duy nhất
//! `space.operation_ledger_not_available` cho mọi lý do, cấm đưa
//! `Display`/`Debug` nội bộ ra API hay log.
//!
//! # Hợp đồng tầng gọi / DB, thứ tự khóa
//!
//! Một giao dịch duy nhất cho mỗi thao tác ghi: tra sổ liên quan
//! (sau xác thực + scope) → aggregate nguồn (CAS `generation`) +
//! audit + outbox + ghi sổ này (CAS `generation`) + ghi sổ tài
//! khoản/quota nếu thao tác có mục ở đó + ghi bản ghi mọi aggregate
//! đã đổi; lỗi bất kỳ bước nào rollback toàn bộ, không để thao tác
//! đã áp dụng mà UUID chưa tiêu hao. Ghi sổ lỗi kể cả `LedgerFull`
//! hủy giao dịch nguồn. Khóa duy nhất vĩnh viễn
//! `(space_id, operation UUID)` trong CSDL là hàng rào cuối chống
//! hai giao dịch đồng thời cùng UUID; xung đột khóa là từ chối
//! generic, không ghi đè. Không xóa mục kể cả sau `Deleted`/đóng
//! tài khoản/purge nhật ký: sổ sống lâu hơn mọi aggregate nguồn,
//! xác nhận xóa nguồn sau `Deleted` vẫn ghi được.
//!
//! **Thứ tự khóa xác định khi một giao dịch chạm nhiều sổ** (Tech
//! Lead chốt, tầng gọi/DB thực thi, domain chỉ ghi bất biến): (1)
//! sổ thao tác tài khoản theo thứ tự byte UUID `account_id` tăng
//! dần, (2) sổ thao tác space này, (3) sổ quota tài khoản theo thứ
//! tự byte UUID `account_id` tăng dần, (4) aggregate nguồn còn lại
//! theo thứ tự cố định của giao dịch đó. Không giao dịch nào khóa
//! ngược thứ tự này; commit chuyển chủ (hai sổ quota + sổ tài khoản
//! người nhận + sổ này) là ca kiểm chứng chính. Mọi giá trị thẩm
//! quyền (actor, đích, kết cục, generation nguồn, fingerprint) suy
//! từ CSDL/server trong cùng giao dịch, không từ request.
//! Rate-limit endpoint tra/ghi thuộc tầng gọi.
//!
//! # Điểm chờ Smith, đóng fail-closed / tham số hóa
//!
//! Giá trị + chặn trên/dưới `max_tracked_entries` và hành vi sản
//! phẩm khi sổ đầy (hiện fail-closed chặn thao tác mới, không trục
//! xuất; nối dây sản phẩm BLOCK tới khi chốt số ở tầng cấu hình);
//! chuẩn hóa fingerprint ý định phía tầng gọi (thuật toán/phân tách
//! miền, danh sách trục canonical từng họ, B-S3/G2); giữ mục vĩnh
//! viễn sau space `Deleted`/đóng tài khoản đối chiếu nghĩa vụ xóa
//! dữ liệu/pháp lý R15 và retention vật lý (nén/lưu trữ lạnh không
//! phá tra cứu exact/conflict); UUID đã trình cho `NoChange` không
//! ghi cấm tái dùng chéo kind (sổ không quan sát được, nghĩa vụ
//! tầng gọi); di trú sổ cho space tạo trước module này; ánh xạ
//! `ExactRetry` thành kết cục từng endpoint.
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedger;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceOperationLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedger;
//! let _ledger = SpaceOperationLedger::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedger;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceOperationLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedgerRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceOperationLedgerRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::VerifiedSpaceOperationRecordAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedSpaceOperationRecordAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::VerifiedSpaceOperationRecordAssertion;
//! let _assertion = VerifiedSpaceOperationRecordAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLookupAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceOperationLookupAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLookupAssertion;
//! let _assertion = SpaceOperationLookupAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedgerEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceOperationLedgerEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedgerOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceOperationLedgerOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLookupOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceOperationLookupOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::RecordedSpaceOperationSummary;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<RecordedSpaceOperationSummary>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedgerPolicy;
//! let _policy = SpaceOperationLedgerPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedgerPolicy;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceOperationLedgerPolicy>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationFamily;
//! let _family = SpaceOperationFamily::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationKind;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceOperationKind>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationTarget;
//! let _target = SpaceOperationTarget::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationRecordedOutcome;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceOperationRecordedOutcome>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `SpaceOperationLedger::rehydrate` (arity 2)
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
//! use duovault_domain::space_operation_ledger::SpaceOperationLedger;
//! let _ = SpaceOperationLedger::rehydrate(todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier A/B)
//!
//! `SpaceOperationLookupAssertion::from_server_verification`,
//! `VerifiedSpaceOperationRecordAssertion::from_server_verification` đã
//! thu xuống `pub(crate)`: caller hợp lệ ngoài crate hiện không có; chỉ
//! nội bộ domain (gồm domain test) gọi. Không blanket-seal, không
//! feature/re-export mở lại. Mỗi block `compile_fail` dưới đây là một
//! path-expression đúng tên hàm đó từ crate ngoài (doctest là external
//! crate nên bắt visibility): nếu mutation mở lại `pub`, path resolve
//! được và block biên dịch thành công, doctest `compile_fail` sẽ đỏ.
//! Disclaimer blindness trung thực: doctest không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng không gọi được từ
//! ngoài đều xanh như nhau, không pin mức visibility nội bộ; tripwire
//! không chặn rename/tên khác, `From`/free function/trait
//! method/wrapper/re-export ở nơi khác, và không chứng minh không còn
//! đường forge/mint nào khác. Mức thu hẹp dựa vào visibility + review +
//! grep inventory, không dựa riêng doctest. Re-widen protocol: chỉ mở
//! lại `pub` khi adapter wiring thật có caller hợp lệ ngoài crate, ghi
//! rõ caller/lý do trong residual doc, gỡ/điều chỉnh tripwire tương ứng
//! trong cùng thay đổi và cross-review; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! let _ = duovault_domain::space_operation_ledger::SpaceOperationLookupAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_operation_ledger::VerifiedSpaceOperationRecordAssertion::from_server_verification;
//! ```
//!
//! # Tripwire visibility plan/commit record nội bộ
//!
//! `SpaceOperationLedger::plan_record` (arity 2), `commit_record`
//! (arity 1) và kiểu kế hoạch `SpaceOperationRecordPlan` là
//! `pub(crate)` opaque không `Clone`: chỉ composite nguyên tử nội bộ
//! crate lập kế hoạch mọi đích trước rồi commit tất cả; đường công
//! khai duy nhất vẫn là `record` nguyên khối. Disclaimer blindness
//! như mục trên: doctest không phân biệt vắng
//! mặt/private/`pub(crate)`, không chặn rename/wrapper khác;
//! re-widen chỉ khi có caller hợp lệ ngoài crate + cross-review,
//! không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedger;
//! fn call(ledger: &SpaceOperationLedger) {
//!     let _ = ledger.plan_record(todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_operation_ledger::SpaceOperationLedger;
//! fn call(mut ledger: SpaceOperationLedger) {
//!     let _ = ledger.commit_record(todo!());
//! }
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_operation_ledger::SpaceOperationRecordPlan;
//! ```

use std::collections::{HashMap, HashSet};
use std::fmt;

use thiserror::Error;
use uuid::Uuid;

use crate::ids::{
    AccountId, CloudConnectionId, ItemId, SpaceCloudMigrationId, SpaceId, StorageConnectionId,
    UploadId,
};
use crate::invite::UnixSeconds;
use crate::item_deletion::ItemDeletionCause;
use crate::membership::SystemDepartureCause;
use crate::operation_ledger::OperationIntentFingerprint;
use crate::sensitive_action::SensitiveAction;

const PUBLIC_CODE: &str = "space.operation_ledger_not_available";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Getter `Copy` cùng tên trường: một định nghĩa duy nhất thay vì
/// chép từng getter giống hệt (getter có doc riêng vẫn viết tường
/// minh).
macro_rules! copy_getters {
    ($name:ident; $($field:ident: $ty:ty),+ $(,)?) => {
        impl $name {
            $(
                #[must_use]
                pub const fn $field(&self) -> $ty {
                    self.$field
                }
            )+
        }
    };
}

/// Chính sách sổ khử trùng lặp phía space do tầng gọi truyền tường
/// minh: trần số mục theo dõi đã chốt ở
/// [`crate::cto_policy::SPACE_OPERATION_LEDGER_MAX_ENTRIES`]
/// (CTO-LEDGER-01, constructor
/// [`SpaceOperationLedgerPolicy::cto`]); không `Default`; trần phải
/// dương (genesis `>= 2`) và không vượt hằng CTO, kiểm ở genesis,
/// mọi lần ghi và dựng lại. Sổ bất biến; làn khẩn cấp CTO dành
/// [`crate::cto_policy::LEDGER_EMERGENCY_LANE_TARGET_PERCENT`]% cuối
/// trần cho năm nhóm kind khẩn cấp đóng (ghi thường dừng ở
/// `cap - reserve`, khẩn cấp ghi tới `cap`; cap < 20 reserve = 0).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceOperationLedgerPolicy {
    pub max_tracked_entries: u64,
}

impl SpaceOperationLedgerPolicy {
    pub(crate) fn validate(self) -> Result<(), SpaceOperationLedgerError> {
        if !crate::cto_policy::ledger_cap_within_cto(
            self.max_tracked_entries,
            crate::cto_policy::SPACE_OPERATION_LEDGER_MAX_ENTRIES,
        ) {
            return Err(SpaceOperationLedgerError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Họ thao tác đóng của một mục sổ phía space (bảng đối chiếu ở doc
/// module). Không `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceOperationFamily {
    Lifecycle,
    Item,
    Upload,
    SpaceConfig,
    SpaceCloudMigration,
    MembershipSystemDeparture,
    SpaceAudit,
}

/// Kind vòng đời đóng: 18 kind hiện có của [`crate::lifecycle`]
/// cộng 3 kind mint hệ thống khi `Applied` (doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifecycleSpaceOperationKind {
    RequestDelete,
    Recover,
    RequestTransfer,
    CancelTransfer,
    BeginTransferCopy,
    CommitTransfer,
    BeginAccountClosureTransfer,
    CloseAccountDeleteSpace,
    ObserveSpaceExpiry,
    ExtendSpace,
    ResolveOverLimit,
    SetSecurityLock,
    ClearSecurityLock,
    SetCloudLock,
    ClearCloudLock,
    MemberJoined,
    MemberDeparted,
    ChangeDeleteMode,
    /// Mint khi `observe_time` kết cục `Applied`.
    ObserveTime,
    /// Mint khi `confirm_provider_deletion` kết cục `Applied`.
    ConfirmProviderDeletion,
    /// Mint khi `confirm_source_deletion` kết cục `Applied`.
    ConfirmSourceDeletion,
}

/// Kind tệp đóng, suy từ [`crate::item_deletion`] cộng 2 kind mint
/// hệ thống khi `Applied`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemSpaceOperationKind {
    RequestDeletion {
        cause: ItemDeletionCause,
    },
    Restore,
    /// Mint khi `observe_time` kết cục `Applied`.
    ObserveTime,
    /// Mint khi `confirm_provider_deletion` kết cục `Applied`.
    ConfirmProviderDeletion,
}

/// Kind upload đóng, suy từ [`crate::upload`] gồm đặt chỗ cộng 2
/// kind mint hệ thống khi `Applied`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadSpaceOperationKind {
    Reserve,
    Commit,
    CancelByActor,
    AbortBySystem,
    /// Mint khi `observe_time` hết deadline kết cục `Applied`.
    ObserveTime,
    /// Mint khi `confirm_cleanup` kết cục `Applied`.
    ConfirmCleanup,
}

/// Kind cấu hình space đóng: genesis chỉ sequence 1, đổi cấu hình
/// kể cả `NoChange` có ghi phía nguồn.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceConfigurationOperationKind {
    Genesis,
    Change,
}

/// Kind chuyển cloud đóng: genesis chỉ sequence 2, đúng 9 kind
/// fingerprint nguồn còn lại.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceCloudMigrationOperationKind {
    Genesis,
    Begin,
    Progress,
    Verify,
    Abort,
    Commit,
    ConfirmCleanup,
    ObserveAuthorizationLost,
    /// Quan sát hết TTL miễn trừ quota khi chưa commit kết cục
    /// `Applied` (làn thường, actor hệ thống, đích `migration_id`);
    /// quan sát `NoChange` khi đã chờ dọn không ghi sổ.
    ObserveCopyExemptionExpiry,
    ObserveOwnershipTransfer,
}

/// Kind tư cách thành viên đóng phía space: chỉ rời hệ thống khóa
/// `(space_id, UUID)`; `Join`/`Revoke`/`Leave` thuộc sổ tài khoản
/// và không biểu diễn được ở đây.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MembershipSpaceOperationKind {
    SystemDeparture { cause: SystemDepartureCause },
}

/// Kind nhật ký space đóng ghi được: chỉ purge (append/đóng sổ
/// không kind riêng, doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceAuditSpaceOperationKind {
    Purge,
}

/// Kind đóng của một mục, bọc enum kind từng họ. Họ suy duy nhất từ
/// kind qua [`SpaceOperationKind::family`]; trình họ lệch kind là
/// ngoài ma trận. Không `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceOperationKind {
    Lifecycle(LifecycleSpaceOperationKind),
    Item(ItemSpaceOperationKind),
    Upload(UploadSpaceOperationKind),
    SpaceConfig(SpaceConfigurationOperationKind),
    SpaceCloudMigration(SpaceCloudMigrationOperationKind),
    MembershipSystemDeparture(MembershipSpaceOperationKind),
    SpaceAudit(SpaceAuditSpaceOperationKind),
}

impl SpaceOperationKind {
    /// Họ duy nhất của kind này.
    #[must_use]
    pub const fn family(self) -> SpaceOperationFamily {
        match self {
            Self::Lifecycle(_) => SpaceOperationFamily::Lifecycle,
            Self::Item(_) => SpaceOperationFamily::Item,
            Self::Upload(_) => SpaceOperationFamily::Upload,
            Self::SpaceConfig(_) => SpaceOperationFamily::SpaceConfig,
            Self::SpaceCloudMigration(_) => SpaceOperationFamily::SpaceCloudMigration,
            Self::MembershipSystemDeparture(_) => SpaceOperationFamily::MembershipSystemDeparture,
            Self::SpaceAudit(_) => SpaceOperationFamily::SpaceAudit,
        }
    }

    const fn is_genesis(self) -> bool {
        matches!(
            self,
            Self::SpaceConfig(SpaceConfigurationOperationKind::Genesis)
                | Self::SpaceCloudMigration(SpaceCloudMigrationOperationKind::Genesis)
        )
    }
}

/// Phân loại làn khẩn cấp đóng theo kind (CTO): đúng năm nhóm
/// khẩn cấp, mọi kind còn lại là thường. `match` exhaustive không
/// wildcard để thêm kind mới buộc xét lại phân loại; tầng gọi không
/// truyền cờ emergency.
const fn is_emergency_kind(kind: SpaceOperationKind) -> bool {
    match kind {
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::RequestDelete) => true,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::Recover) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::RequestTransfer) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::CancelTransfer) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::BeginTransferCopy) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::CommitTransfer) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::BeginAccountClosureTransfer) => {
            false
        }
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::CloseAccountDeleteSpace) => true,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ObserveSpaceExpiry) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ExtendSpace) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ResolveOverLimit) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::SetSecurityLock) => true,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ClearSecurityLock) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::SetCloudLock) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ClearCloudLock) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::MemberJoined) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::MemberDeparted) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ChangeDeleteMode) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ObserveTime) => false,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ConfirmProviderDeletion) => {
            false
        }
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ConfirmSourceDeletion) => false,
        SpaceOperationKind::Item(ItemSpaceOperationKind::RequestDeletion { cause: _ }) => true,
        SpaceOperationKind::Item(ItemSpaceOperationKind::Restore) => false,
        SpaceOperationKind::Item(ItemSpaceOperationKind::ObserveTime) => false,
        SpaceOperationKind::Item(ItemSpaceOperationKind::ConfirmProviderDeletion) => false,
        SpaceOperationKind::Upload(UploadSpaceOperationKind::Reserve) => false,
        SpaceOperationKind::Upload(UploadSpaceOperationKind::Commit) => false,
        SpaceOperationKind::Upload(UploadSpaceOperationKind::CancelByActor) => false,
        SpaceOperationKind::Upload(UploadSpaceOperationKind::AbortBySystem) => false,
        SpaceOperationKind::Upload(UploadSpaceOperationKind::ObserveTime) => false,
        SpaceOperationKind::Upload(UploadSpaceOperationKind::ConfirmCleanup) => false,
        SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis) => false,
        SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Change) => false,
        SpaceOperationKind::SpaceCloudMigration(SpaceCloudMigrationOperationKind::Genesis) => false,
        SpaceOperationKind::SpaceCloudMigration(SpaceCloudMigrationOperationKind::Begin) => false,
        SpaceOperationKind::SpaceCloudMigration(SpaceCloudMigrationOperationKind::Progress) => {
            false
        }
        SpaceOperationKind::SpaceCloudMigration(SpaceCloudMigrationOperationKind::Verify) => false,
        SpaceOperationKind::SpaceCloudMigration(SpaceCloudMigrationOperationKind::Abort) => false,
        SpaceOperationKind::SpaceCloudMigration(SpaceCloudMigrationOperationKind::Commit) => false,
        SpaceOperationKind::SpaceCloudMigration(
            SpaceCloudMigrationOperationKind::ConfirmCleanup,
        ) => false,
        SpaceOperationKind::SpaceCloudMigration(
            SpaceCloudMigrationOperationKind::ObserveAuthorizationLost,
        ) => false,
        SpaceOperationKind::SpaceCloudMigration(
            SpaceCloudMigrationOperationKind::ObserveCopyExemptionExpiry,
        ) => false,
        SpaceOperationKind::SpaceCloudMigration(
            SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer,
        ) => false,
        SpaceOperationKind::MembershipSystemDeparture(
            MembershipSpaceOperationKind::SystemDeparture { cause: _ },
        ) => true,
        SpaceOperationKind::SpaceAudit(SpaceAuditSpaceOperationKind::Purge) => false,
    }
}

/// Giới hạn ghi mới theo làn của sổ này: ủy quyền phép tính dùng
/// chung `crate::cto_policy::ledger_record_limit` (khẩn cấp tới
/// `cap`, thường tới `cap - reserve`).
const fn record_limit(policy: SpaceOperationLedgerPolicy, kind: SpaceOperationKind) -> u64 {
    crate::cto_policy::ledger_record_limit(policy.max_tracked_entries, is_emergency_kind(kind))
}

/// Đích đóng của một mục theo họ/kind (bảng ở doc module). Chỉ định
/// danh, không PII/tên/metadata. Không `Default`/`Serialize`,
/// `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceOperationTarget {
    /// Chính space của sổ: vòng đời (trừ đích phụ dưới), cấu hình,
    /// purge nhật ký.
    Space(SpaceId),
    /// Ba kind chuyển chủ có cặp nhạy cảm: `recipient` là trục đích
    /// của mục (doc module).
    LifecycleTransfer {
        space_id: SpaceId,
        recipient: AccountId,
    },
    /// `MemberJoined`/`MemberDeparted`: thành viên đích phụ.
    LifecycleMember {
        space_id: SpaceId,
        member: AccountId,
    },
    /// Tệp đích trong space của sổ.
    Item { item_id: ItemId },
    /// Upload đích + tệp của nó trong space của sổ.
    Upload {
        upload_id: UploadId,
        item_id: ItemId,
    },
    /// Lần chuyển cloud đích.
    Migration { migration_id: SpaceCloudMigrationId },
    /// Genesis đích cloud: cặp kết nối genesis.
    MigrationGenesis {
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
    },
    /// Quan sát commit chuyển chủ: cặp chủ cũ/mới (kind nguồn không
    /// mang `migration_id`, doc module).
    MigrationOwnershipTransfer {
        old_owner: AccountId,
        new_owner: AccountId,
    },
    /// Thành viên rời hệ thống.
    MembershipDeparture { member: AccountId },
}

/// Kết cục đã ghi vòng đời đóng, ánh xạ nguyên
/// [`crate::lifecycle::RecordedOutcome`] (`Applied`/`NoChange` có
/// ghi phía nguồn).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifecycleSpaceRecordedOutcome {
    Applied,
    NoChangeRecorded,
}

/// Kết cục đã ghi tệp đóng (`NoChange`/`AlreadyApplied` phía nguồn
/// không ghi sổ).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemSpaceRecordedOutcome {
    Applied,
}

/// Kết cục đã ghi upload đóng (`NoChange`/`AlreadyApplied` phía
/// nguồn không ghi sổ; đặt chỗ exact trả qua tra cứu).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadSpaceRecordedOutcome {
    Applied,
}

/// Kết cục đã ghi cấu hình space đóng, ánh xạ nguyên
/// `RecordedOutcome` nguồn cho `Change`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceConfigurationRecordedOutcome {
    Genesis,
    Applied,
    NoChangeRecorded,
}

/// Kết cục đã ghi chuyển cloud đóng (`NoChange` không ghi phía
/// nguồn không ghi sổ).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceCloudMigrationRecordedOutcome {
    Genesis,
    Applied,
}

/// Kết cục đã ghi rời hệ thống đóng, biến thể tương ứng của
/// [`crate::membership::MembershipRecordedOutcome`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MembershipSpaceRecordedOutcome {
    SystemDepartureRecorded,
}

/// Kết cục đã ghi purge nhật ký đóng (`NoChange`/`AlreadyApplied`
/// phía nguồn không ghi sổ).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceAuditSpaceRecordedOutcome {
    Applied,
}

/// Loại kết cục đã ghi đóng của một mục, bọc kết cục từng họ. Không
/// `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceOperationRecordedOutcome {
    Lifecycle(LifecycleSpaceRecordedOutcome),
    Item(ItemSpaceRecordedOutcome),
    Upload(UploadSpaceRecordedOutcome),
    SpaceConfig(SpaceConfigurationRecordedOutcome),
    SpaceCloudMigration(SpaceCloudMigrationRecordedOutcome),
    MembershipSystemDeparture(MembershipSpaceRecordedOutcome),
    SpaceAudit(SpaceAuditSpaceRecordedOutcome),
}

/// Trục ý định đóng của một mục/trình lại: họ/kind/đích/actor/cặp
/// nhạy cảm/fingerprint là **một** định nghĩa duy nhất dùng chung
/// cho khẳng định tra cứu/ghi, mục đã ghi, ma trận trục, ràng buộc
/// instance upload và so exact thử lại (bằng nhau từng trục), thay
/// vì chép sáu trường qua từng kiểu/hàm. Không xét kết cục/
/// `resulting_generation` (trục kết quả, doc module).
#[derive(Clone, Copy, PartialEq, Eq)]
struct IntentAxes {
    family: SpaceOperationFamily,
    kind: SpaceOperationKind,
    target: SpaceOperationTarget,
    actor: Option<AccountId>,
    sensitive_action: Option<SensitiveAction>,
    fingerprint: OperationIntentFingerprint,
}

impl IntentAxes {
    const fn new(
        family: SpaceOperationFamily,
        kind: SpaceOperationKind,
        target: SpaceOperationTarget,
        actor: Option<AccountId>,
        sensitive_action: Option<SensitiveAction>,
        fingerprint: OperationIntentFingerprint,
    ) -> Self {
        Self {
            family,
            kind,
            target,
            actor,
            sensitive_action,
            fingerprint,
        }
    }
}

impl From<&SpaceOperationLedgerEntryRecord> for IntentAxes {
    fn from(record: &SpaceOperationLedgerEntryRecord) -> Self {
        Self::new(
            record.family,
            record.kind,
            record.target,
            record.actor,
            record.sensitive_action,
            record.fingerprint,
        )
    }
}

/// Khẳng định tra cứu từ ngữ cảnh đã xác thực + kiểm scope space
/// phía server: mọi trục ý định trình lại. Trường riêng tư, không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che; đường dựng
/// duy nhất
/// `SpaceOperationLookupAssertion::from_server_verification`.
/// Tra cứu không cấp quyền, không chứng minh người trình là chủ/
/// thành viên; cấm mint trước xác thực/scope (oracle tồn tại thao
/// tác, doc module).
pub struct SpaceOperationLookupAssertion {
    space_id: SpaceId,
    operation_uuid: Uuid,
    axes: IntentAxes,
}

impl SpaceOperationLookupAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác thực + kiểm scope
    /// space (doc module).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn from_server_verification(
        space_id: SpaceId,
        operation_uuid: Uuid,
        family: SpaceOperationFamily,
        kind: SpaceOperationKind,
        target: SpaceOperationTarget,
        actor: Option<AccountId>,
        sensitive_action: Option<SensitiveAction>,
        fingerprint: OperationIntentFingerprint,
    ) -> Self {
        Self {
            space_id,
            operation_uuid,
            axes: IntentAxes::new(family, kind, target, actor, sensitive_action, fingerprint),
        }
    }
}

/// Khẳng định ghi sổ đã được **server xác minh**: kết cục đã ghi của
/// aggregate nguồn trong cùng giao dịch tiêu hao đúng
/// `operation_uuid` này, mọi trục exact như mục sẽ ghi. Trường
/// riêng tư, không `Clone`/`Copy`/`Default`/`Serialize`, `Debug`
/// che, tiêu hao theo giá trị kể cả khi bị từ chối; đường dựng duy
/// nhất
/// `VerifiedSpaceOperationRecordAssertion::from_server_verification`.
/// Khẳng định tự thân không chứng minh kết cục nguồn thật tồn tại:
/// cấm mint từ cờ/bool máy khách hay kết cục chưa commit, Security
/// kiểm call-site khi nối thật. Ngoại lệ đã đóng trong domain: đổi
/// cấu hình qua composite năm aggregate
/// [`crate::space_config::SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`]
/// tự mint khẳng định tra cứu/ghi `Change` trong domain từ kế hoạch
/// cấu hình đã kiểm thẩm quyền (mọi trục suy từ aggregate, chỉ
/// fingerprint ý định tầng gọi trình khác 0), lập kế hoạch ghi qua
/// `plan_record` (`pub(crate)`) cùng kế hoạch mọi đích rồi commit
/// tất cả; tầng gọi không mint khẳng định cấu hình nữa.
pub struct VerifiedSpaceOperationRecordAssertion {
    space_id: SpaceId,
    operation_uuid: Uuid,
    axes: IntentAxes,
    outcome: SpaceOperationRecordedOutcome,
    resulting_generation: u64,
}

impl VerifiedSpaceOperationRecordAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục đã ghi của
    /// aggregate nguồn trong cùng giao dịch (doc module).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        space_id: SpaceId,
        operation_uuid: Uuid,
        family: SpaceOperationFamily,
        kind: SpaceOperationKind,
        target: SpaceOperationTarget,
        actor: Option<AccountId>,
        sensitive_action: Option<SensitiveAction>,
        fingerprint: OperationIntentFingerprint,
        outcome: SpaceOperationRecordedOutcome,
        resulting_generation: u64,
    ) -> Self {
        Self {
            space_id,
            operation_uuid,
            axes: IntentAxes::new(family, kind, target, actor, sensitive_action, fingerprint),
            outcome,
            resulting_generation,
        }
    }
}

/// Tóm tắt mục đã ghi trả ở thử lại exact: mọi trục đã ghi để tầng
/// gọi trả kết cục đã ghi/đi đường ngoại lệ nguồn mà không ghi lại.
/// Không `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che; chỉ
/// trả sau xác thực + scope (doc module), cấm đưa ra API/log.
#[derive(PartialEq, Eq)]
pub struct RecordedSpaceOperationSummary {
    sequence: u64,
    operation_uuid: Uuid,
    family: SpaceOperationFamily,
    kind: SpaceOperationKind,
    target: SpaceOperationTarget,
    actor: Option<AccountId>,
    sensitive_action: Option<SensitiveAction>,
    outcome: SpaceOperationRecordedOutcome,
    resulting_generation: u64,
    recorded_at: UnixSeconds,
}

copy_getters!(
    RecordedSpaceOperationSummary;
    sequence: u64,
    operation_uuid: Uuid,
    family: SpaceOperationFamily,
    kind: SpaceOperationKind,
    target: SpaceOperationTarget,
    actor: Option<AccountId>,
    sensitive_action: Option<SensitiveAction>,
    outcome: SpaceOperationRecordedOutcome,
    resulting_generation: u64,
    recorded_at: UnixSeconds,
);

/// Kết quả tra cứu thuần (doc module). Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum SpaceOperationLookupOutcome {
    /// UUID chưa ghi, trục trình lại hợp lệ và không phải kind
    /// genesis: đi đường thường phía nguồn, ghi sổ sau kết cục
    /// trong cùng giao dịch.
    Unseen,
    /// Mọi trục trình lại exact mục đã ghi: trả kết cục đã ghi/đi
    /// đường ngoại lệ nguồn, không ghi lại, không hiệu ứng.
    ExactRetry(RecordedSpaceOperationSummary),
    /// UUID đã ghi lệch trục, trục trình lại ngoài ma trận, hoặc
    /// kind genesis không exact mục genesis của nó (kể cả UUID chưa
    /// ghi): từ chối generic, không phân biệt lý do ra ngoài.
    Conflict,
}

/// Hiệu ứng đóng duy nhất của một lần ghi `Applied`: mục đã ghi ở
/// sequence này, tiêu thụ tại chỗ trong giao dịch ghi bản ghi sổ,
/// không thực thi lần hai và không phát lại hiệu ứng nguồn. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum SpaceOperationLedgerEffect {
    OperationRecorded { sequence: u64 },
}

/// Kết cục một lần ghi sổ. Không `Clone`/`Copy`/`Default`/
/// `Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum SpaceOperationLedgerOutcome {
    /// Đã append đúng một mục, đúng một hiệu ứng.
    Applied {
        effects: Vec<SpaceOperationLedgerEffect>,
    },
    /// Ghi lại exact mọi trục mục đã có: không hiệu ứng, không tăng
    /// `generation`, không ghi.
    AlreadyApplied,
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: space + chính
/// sách + `generation` exact suy từ hàng CSDL/khóa khử trùng lặp,
/// không lấy từ chính bản ghi hay request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedSpaceOperationLedgerBinding {
    pub space_id: SpaceId,
    pub policy: SpaceOperationLedgerPolicy,
    pub generation: u64,
}

/// Lỗi sổ khử trùng lặp phía space. Phân biệt lý do cho nội bộ; ra
/// ngoài chỉ [`SpaceOperationLedgerError::public_code`] generic duy
/// nhất, `Display`/`Debug` che, cấm đưa ra API/log — nhất là không
/// lộ UUID/thao tác có tồn tại hay không.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum SpaceOperationLedgerError {
    #[error("space operation ledger not available")]
    InvalidPolicy,
    #[error("space operation ledger not available")]
    InvalidOperationId,
    #[error("space operation ledger not available")]
    InvalidFingerprint,
    #[error("space operation ledger not available")]
    ClockRollback,
    /// Họ/kind/đích/actor/cặp nhạy cảm/kết cục/
    /// `resulting_generation`/space khẳng định ngoài ma trận đóng
    /// (doc module).
    #[error("space operation ledger not available")]
    InvalidMatrix,
    #[error("space operation ledger not available")]
    OperationConflict,
    #[error("space operation ledger not available")]
    LedgerFull,
    #[error("space operation ledger not available")]
    Overflow,
    #[error("space operation ledger not available")]
    SnapshotMismatch,
    #[error("space operation ledger not available")]
    InvalidRecord,
}

impl SpaceOperationLedgerError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi biến thể.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Một mục bản ghi sổ cho ánh xạ lưu trữ tầng gọi. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che; dựng lại
/// kiểm mọi trục fail-closed.
pub struct SpaceOperationLedgerEntryRecord {
    pub sequence: u64,
    pub operation_uuid: Uuid,
    pub family: SpaceOperationFamily,
    pub kind: SpaceOperationKind,
    pub target: SpaceOperationTarget,
    pub actor: Option<AccountId>,
    pub sensitive_action: Option<SensitiveAction>,
    pub fingerprint: OperationIntentFingerprint,
    pub outcome: SpaceOperationRecordedOutcome,
    pub resulting_generation: u64,
    pub recorded_at: UnixSeconds,
}

/// Bản ghi sổ cho ánh xạ lưu trữ tầng gọi. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
pub struct SpaceOperationLedgerRecord {
    pub space_id: SpaceId,
    pub policy: SpaceOperationLedgerPolicy,
    pub generation: u64,
    pub entries: Vec<SpaceOperationLedgerEntryRecord>,
}

redacted_debug!(
    SpaceOperationLedgerPolicy,
    SpaceOperationFamily,
    LifecycleSpaceOperationKind,
    ItemSpaceOperationKind,
    UploadSpaceOperationKind,
    SpaceConfigurationOperationKind,
    SpaceCloudMigrationOperationKind,
    MembershipSpaceOperationKind,
    SpaceAuditSpaceOperationKind,
    SpaceOperationKind,
    SpaceOperationTarget,
    LifecycleSpaceRecordedOutcome,
    ItemSpaceRecordedOutcome,
    UploadSpaceRecordedOutcome,
    SpaceConfigurationRecordedOutcome,
    SpaceCloudMigrationRecordedOutcome,
    MembershipSpaceRecordedOutcome,
    SpaceAuditSpaceRecordedOutcome,
    SpaceOperationRecordedOutcome,
    SpaceOperationLookupAssertion,
    VerifiedSpaceOperationRecordAssertion,
    RecordedSpaceOperationSummary,
    SpaceOperationLookupOutcome,
    SpaceOperationLedgerEffect,
    SpaceOperationLedgerOutcome,
    ExpectedSpaceOperationLedgerBinding,
    SpaceOperationLedgerError,
    SpaceOperationLedgerEntryRecord,
    SpaceOperationLedgerRecord,
);

/// Kiểm cấu trúc dùng chung genesis/ghi theo đúng thứ tự đã đóng:
/// chính sách dương, UUID không nil, fingerprint khác 0.
fn validate_structural(
    policy: SpaceOperationLedgerPolicy,
    operation_uuid: Uuid,
    fingerprint: OperationIntentFingerprint,
) -> Result<(), SpaceOperationLedgerError> {
    policy.validate()?;
    if operation_uuid.is_nil() {
        return Err(SpaceOperationLedgerError::InvalidOperationId);
    }
    if fingerprint.is_zero() {
        return Err(SpaceOperationLedgerError::InvalidFingerprint);
    }
    Ok(())
}

/// Ma trận trục họ/kind/đích/actor/cặp nhạy cảm đóng (bảng ở doc
/// module), một định nghĩa duy nhất cho tra cứu, ghi và dựng lại.
/// Không xét kết cục/`resulting_generation` (xem
/// [`outcome_matrix_valid`]).
fn axes_matrix_valid(space_id: SpaceId, axes: IntentAxes) -> bool {
    let IntentAxes {
        family,
        kind,
        target,
        actor,
        sensitive_action,
        fingerprint: _,
    } = axes;
    if kind.family() != family {
        return false;
    }
    let on_space = target == SpaceOperationTarget::Space(space_id);
    let plain = sensitive_action.is_none();
    match kind {
        SpaceOperationKind::Lifecycle(lifecycle_kind) => {
            lifecycle_axes_valid(space_id, lifecycle_kind, target, actor, sensitive_action)
        }
        SpaceOperationKind::Item(item_kind) => {
            let SpaceOperationTarget::Item { item_id } = target else {
                return false;
            };
            match item_kind {
                ItemSpaceOperationKind::RequestDeletion { cause } => {
                    actor.is_some()
                        && match cause {
                            ItemDeletionCause::Ordinary => {
                                sensitive_action
                                    == Some(SensitiveAction::DeleteItem {
                                        space: space_id,
                                        item: item_id,
                                    })
                            }
                            ItemDeletionCause::WithdrawOnLeave => plain,
                        }
                }
                ItemSpaceOperationKind::Restore => actor.is_some() && plain,
                ItemSpaceOperationKind::ObserveTime
                | ItemSpaceOperationKind::ConfirmProviderDeletion => actor.is_none() && plain,
            }
        }
        SpaceOperationKind::Upload(upload_kind) => {
            if !matches!(target, SpaceOperationTarget::Upload { .. }) || !plain {
                return false;
            }
            match upload_kind {
                UploadSpaceOperationKind::Reserve
                | UploadSpaceOperationKind::Commit
                | UploadSpaceOperationKind::CancelByActor => actor.is_some(),
                UploadSpaceOperationKind::AbortBySystem
                | UploadSpaceOperationKind::ObserveTime
                | UploadSpaceOperationKind::ConfirmCleanup => actor.is_none(),
            }
        }
        SpaceOperationKind::SpaceConfig(config_kind) => {
            if !on_space || actor.is_none() {
                return false;
            }
            match config_kind {
                SpaceConfigurationOperationKind::Genesis => plain,
                SpaceConfigurationOperationKind::Change => {
                    sensitive_action
                        == Some(SensitiveAction::ChangeSpaceConfiguration { space: space_id })
                }
            }
        }
        SpaceOperationKind::SpaceCloudMigration(migration_kind) => {
            if !plain {
                return false;
            }
            match migration_kind {
                SpaceCloudMigrationOperationKind::Genesis => {
                    matches!(target, SpaceOperationTarget::MigrationGenesis { .. })
                        && actor.is_some()
                }
                SpaceCloudMigrationOperationKind::Begin
                | SpaceCloudMigrationOperationKind::Abort
                | SpaceCloudMigrationOperationKind::Commit => {
                    matches!(target, SpaceOperationTarget::Migration { .. })
                }
                SpaceCloudMigrationOperationKind::Progress
                | SpaceCloudMigrationOperationKind::Verify
                | SpaceCloudMigrationOperationKind::ConfirmCleanup
                | SpaceCloudMigrationOperationKind::ObserveAuthorizationLost
                | SpaceCloudMigrationOperationKind::ObserveCopyExemptionExpiry => {
                    matches!(target, SpaceOperationTarget::Migration { .. }) && actor.is_none()
                }
                SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer => {
                    matches!(
                        target,
                        SpaceOperationTarget::MigrationOwnershipTransfer {
                            old_owner,
                            new_owner
                        } if old_owner != new_owner
                    ) && actor.is_none()
                }
            }
        }
        SpaceOperationKind::MembershipSystemDeparture(_) => {
            matches!(target, SpaceOperationTarget::MembershipDeparture { .. })
                && actor.is_none()
                && plain
        }
        SpaceOperationKind::SpaceAudit(SpaceAuditSpaceOperationKind::Purge) => {
            on_space && actor.is_none() && plain
        }
    }
}

/// Ma trận trục vòng đời: đích/actor/cặp nhạy cảm theo kind, gồm
/// vai `recipient` chuyển chủ đúng ánh xạ grant hiện hữu (doc
/// module).
fn lifecycle_axes_valid(
    space_id: SpaceId,
    kind: LifecycleSpaceOperationKind,
    target: SpaceOperationTarget,
    actor: Option<AccountId>,
    sensitive_action: Option<SensitiveAction>,
) -> bool {
    use LifecycleSpaceOperationKind as Kind;
    let on_space = target == SpaceOperationTarget::Space(space_id);
    let plain = sensitive_action.is_none();
    match kind {
        Kind::RequestDelete => {
            on_space
                && actor.is_some()
                && sensitive_action == Some(SensitiveAction::DeleteSpace { space: space_id })
        }
        Kind::RequestTransfer | Kind::BeginTransferCopy | Kind::CommitTransfer => {
            let SpaceOperationTarget::LifecycleTransfer {
                space_id: target_space,
                recipient,
            } = target
            else {
                return false;
            };
            let Some(actor) = actor else {
                return false;
            };
            target_space == space_id
                && sensitive_action
                    == Some(SensitiveAction::TransferOwnership {
                        space: space_id,
                        recipient,
                    })
                && match kind {
                    Kind::RequestTransfer => recipient != actor,
                    _ => recipient == actor,
                }
        }
        Kind::BeginAccountClosureTransfer | Kind::CloseAccountDeleteSpace => {
            on_space && actor.is_some() && sensitive_action == Some(SensitiveAction::DeleteAccount)
        }
        Kind::ChangeDeleteMode => {
            on_space
                && actor.is_some()
                && sensitive_action
                    == Some(SensitiveAction::ChangeSpaceConfiguration { space: space_id })
        }
        Kind::MemberJoined | Kind::MemberDeparted => {
            matches!(
                target,
                SpaceOperationTarget::LifecycleMember {
                    space_id: target_space,
                    ..
                } if target_space == space_id
            ) && actor.is_none()
                && plain
        }
        Kind::Recover
        | Kind::CancelTransfer
        | Kind::ExtendSpace
        | Kind::ResolveOverLimit
        | Kind::ClearSecurityLock => on_space && actor.is_some() && plain,
        Kind::ObserveSpaceExpiry
        | Kind::SetSecurityLock
        | Kind::SetCloudLock
        | Kind::ObserveTime
        | Kind::ConfirmProviderDeletion
        | Kind::ConfirmSourceDeletion => on_space && actor.is_none() && plain,
        // Cả hai đường hệ thống/chủ cùng một kind nguồn.
        Kind::ClearCloudLock => on_space && plain,
    }
}

/// Ma trận kind → kết cục đã ghi + `resulting_generation` đóng
/// (bảng ở doc module), một định nghĩa duy nhất cho ghi và dựng
/// lại. Sàn/exact generation suy từ genesis/trạng thái nguồn:
/// upload exact theo trạng thái, genesis cấu hình/cloud 1, đổi cấu
/// hình/chuyển cloud sau genesis (`>= 2`), rời hệ thống sau
/// genesis + tham gia (`>= 3`), purge sau ít nhất một append
/// (`>= 3`). Kind/kết cục chéo họ và genesis mang kết cục thường
/// (hoặc ngược lại) rơi vào nhánh cuối từ chối.
fn outcome_matrix_valid(
    kind: SpaceOperationKind,
    outcome: SpaceOperationRecordedOutcome,
    resulting_generation: u64,
) -> bool {
    use SpaceOperationKind as Kind;
    use SpaceOperationRecordedOutcome as Outcome;
    match (kind, outcome) {
        (Kind::Lifecycle(lifecycle_kind), Outcome::Lifecycle(lifecycle_outcome)) => {
            resulting_generation >= 1
                && (!matches!(
                    lifecycle_kind,
                    LifecycleSpaceOperationKind::ObserveTime
                        | LifecycleSpaceOperationKind::ConfirmProviderDeletion
                        | LifecycleSpaceOperationKind::ConfirmSourceDeletion
                ) || lifecycle_outcome == LifecycleSpaceRecordedOutcome::Applied)
        }
        (Kind::Item(_), Outcome::Item(ItemSpaceRecordedOutcome::Applied)) => {
            resulting_generation >= 1
        }
        (Kind::Upload(upload_kind), Outcome::Upload(UploadSpaceRecordedOutcome::Applied)) => {
            resulting_generation
                == match upload_kind {
                    UploadSpaceOperationKind::Reserve => 0,
                    UploadSpaceOperationKind::ConfirmCleanup => 2,
                    UploadSpaceOperationKind::Commit
                    | UploadSpaceOperationKind::CancelByActor
                    | UploadSpaceOperationKind::AbortBySystem
                    | UploadSpaceOperationKind::ObserveTime => 1,
                }
        }
        (
            Kind::SpaceConfig(SpaceConfigurationOperationKind::Genesis),
            Outcome::SpaceConfig(SpaceConfigurationRecordedOutcome::Genesis),
        )
        | (
            Kind::SpaceCloudMigration(SpaceCloudMigrationOperationKind::Genesis),
            Outcome::SpaceCloudMigration(SpaceCloudMigrationRecordedOutcome::Genesis),
        ) => resulting_generation == 1,
        (
            Kind::SpaceConfig(SpaceConfigurationOperationKind::Change),
            Outcome::SpaceConfig(
                SpaceConfigurationRecordedOutcome::Applied
                | SpaceConfigurationRecordedOutcome::NoChangeRecorded,
            ),
        ) => resulting_generation >= 2,
        (
            Kind::SpaceCloudMigration(migration_kind),
            Outcome::SpaceCloudMigration(SpaceCloudMigrationRecordedOutcome::Applied),
        ) if migration_kind != SpaceCloudMigrationOperationKind::Genesis => {
            resulting_generation >= 2
        }
        (
            Kind::MembershipSystemDeparture(_),
            Outcome::MembershipSystemDeparture(
                MembershipSpaceRecordedOutcome::SystemDepartureRecorded,
            ),
        )
        | (
            Kind::SpaceAudit(SpaceAuditSpaceOperationKind::Purge),
            Outcome::SpaceAudit(SpaceAuditSpaceRecordedOutcome::Applied),
        ) => resulting_generation >= 3,
        _ => false,
    }
}

/// Instance aggregate nguồn của một mục, khóa cho bất biến
/// `resulting_generation` tăng nghiêm ngặt (doc module): họ
/// aggregate duy nhất của space khóa theo họ, item/upload theo
/// đích instance.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SourceAggregateInstance {
    Lifecycle,
    Item(ItemId),
    Upload(UploadId),
    SpaceConfig,
    SpaceCloudMigration,
    Membership,
    SpaceAudit,
}

/// Ràng buộc bất biến instance upload: một `upload_id` gắn đúng một
/// `item_id` và một actor người tải suốt vòng đời nguồn
/// (reserve/commit/cancel cùng actor; kind hệ thống `None` không
/// đổi actor). Mục trình lại cùng `upload_id` đổi item/actor là
/// lịch sử bất khả thi — xung đột ở tra cứu/ghi, `InvalidRecord`
/// ở dựng lại — để mục giả không khóa thao tác thật theo
/// generation nghiêm ngặt của instance.
fn upload_binding_conflicts(
    existing: impl Iterator<Item = IntentAxes>,
    candidate: IntentAxes,
) -> bool {
    let SpaceOperationTarget::Upload { upload_id, item_id } = candidate.target else {
        return false;
    };
    existing.into_iter().any(|axes| {
        axes.family == SpaceOperationFamily::Upload
            && matches!(
                axes.target,
                SpaceOperationTarget::Upload {
                    upload_id: existing_upload_id,
                    item_id: existing_item_id,
                } if existing_upload_id == upload_id
                    && (existing_item_id != item_id
                        || (axes.actor.is_some()
                            && candidate.actor.is_some()
                            && axes.actor != candidate.actor))
            )
    })
}

/// Instance aggregate nguồn suy từ họ/đích của mục; `None` khi đích
/// không khớp họ (ngoài ma trận, đã bị [`axes_matrix_valid`] từ
/// chối trước khi xét generation).
fn source_aggregate_instance(axes: IntentAxes) -> Option<SourceAggregateInstance> {
    use SpaceOperationFamily as Family;
    use SpaceOperationTarget as Target;
    match (axes.family, axes.target) {
        (
            Family::Lifecycle,
            Target::Space(_) | Target::LifecycleTransfer { .. } | Target::LifecycleMember { .. },
        ) => Some(SourceAggregateInstance::Lifecycle),
        (Family::Item, Target::Item { item_id }) => Some(SourceAggregateInstance::Item(item_id)),
        (Family::Upload, Target::Upload { upload_id, .. }) => {
            Some(SourceAggregateInstance::Upload(upload_id))
        }
        (Family::SpaceConfig, Target::Space(_)) => Some(SourceAggregateInstance::SpaceConfig),
        (
            Family::SpaceCloudMigration,
            Target::Migration { .. }
            | Target::MigrationGenesis { .. }
            | Target::MigrationOwnershipTransfer { .. },
        ) => Some(SourceAggregateInstance::SpaceCloudMigration),
        (Family::MembershipSystemDeparture, Target::MembershipDeparture { .. }) => {
            Some(SourceAggregateInstance::Membership)
        }
        (Family::SpaceAudit, Target::Space(_)) => Some(SourceAggregateInstance::SpaceAudit),
        _ => None,
    }
}

/// Một mục đã ghi trong aggregate. Trường riêng tư; tầng gọi ghi
/// bản ghi qua [`SpaceOperationLedger::to_record`].
struct LedgerEntry {
    sequence: u64,
    operation_uuid: Uuid,
    axes: IntentAxes,
    outcome: SpaceOperationRecordedOutcome,
    resulting_generation: u64,
    recorded_at: UnixSeconds,
}

impl LedgerEntry {
    fn to_entry_record(&self) -> SpaceOperationLedgerEntryRecord {
        SpaceOperationLedgerEntryRecord {
            sequence: self.sequence,
            operation_uuid: self.operation_uuid,
            family: self.axes.family,
            kind: self.axes.kind,
            target: self.axes.target,
            actor: self.axes.actor,
            sensitive_action: self.axes.sensitive_action,
            fingerprint: self.axes.fingerprint,
            outcome: self.outcome,
            resulting_generation: self.resulting_generation,
            recorded_at: self.recorded_at,
        }
    }

    fn from_entry_record(record: SpaceOperationLedgerEntryRecord) -> Self {
        Self {
            sequence: record.sequence,
            operation_uuid: record.operation_uuid,
            axes: IntentAxes::from(&record),
            outcome: record.outcome,
            resulting_generation: record.resulting_generation,
            recorded_at: record.recorded_at,
        }
    }

    fn summary(&self) -> RecordedSpaceOperationSummary {
        RecordedSpaceOperationSummary {
            sequence: self.sequence,
            operation_uuid: self.operation_uuid,
            family: self.axes.family,
            kind: self.axes.kind,
            target: self.axes.target,
            actor: self.axes.actor,
            sensitive_action: self.axes.sensitive_action,
            outcome: self.outcome,
            resulting_generation: self.resulting_generation,
            recorded_at: self.recorded_at,
        }
    }
}

/// Kế hoạch ghi sổ đã qua **mọi** kiểm tra của
/// [`SpaceOperationLedger::record`] mà chưa mutate sổ: composite nội
/// bộ crate (đổi cấu hình nguyên tử năm aggregate) lập kế hoạch cho
/// mọi đích trước, rồi mới commit tất cả vô điều kiện, nên lỗi ở bất
/// kỳ đích nào (kể cả đầy trần làn thường) cũng không để lại
/// mutation dở và không reclassify/purge/evict để lách trần. Chỉ nội
/// bộ crate dựng/giữ (`pub(crate)`, trường riêng tư, không `Clone`,
/// `Debug` che); commit qua `SpaceOperationLedger::commit_record`
/// không trả `Result`, không panic vì sequence/`generation` checked
/// đã tính sẵn và caller giữ `&mut` sổ suốt khoảng giữa.
pub(crate) struct SpaceOperationRecordPlan {
    kind: SpaceOperationRecordPlanKind,
}

enum SpaceOperationRecordPlanKind {
    /// Ghi tươi: mục sẽ ghi ở `sequence` này, `generation` sổ sau
    /// ghi là giá trị này.
    Fresh { entry: LedgerEntry, generation: u64 },
    /// Ghi lại exact mọi trục mục đã có: commit không ghi gì, trả
    /// `AlreadyApplied` như `record` hiện hữu.
    AlreadyApplied,
}

impl SpaceOperationRecordPlan {
    /// Sequence mục sẽ ghi khi commit; `None` ở ghi lại exact
    /// (không mục mới).
    pub(crate) const fn sequence(&self) -> Option<u64> {
        match &self.kind {
            SpaceOperationRecordPlanKind::Fresh { entry, .. } => Some(entry.sequence),
            SpaceOperationRecordPlanKind::AlreadyApplied => None,
        }
    }
}

impl fmt::Debug for SpaceOperationRecordPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceOperationRecordPlan(..)")
    }
}

/// Aggregate sổ khử trùng lặp thao tác của một space. Trường riêng
/// tư, không `Clone`/`Copy`/`Default`/`Serialize`, không cache qua
/// request, `Debug` che; dựng genesis duy nhất qua kế hoạch tạo
/// space [`crate::space_creation::plan_space_creation`] (aggregate
/// thứ bảy của bundle) hoặc `SpaceOperationLedger::rehydrate` từ
/// bản ghi CSDL trong giao dịch của thao tác. Không pha đóng/xóa:
/// mục bất biến vĩnh viễn kể cả sau space `Deleted`/đóng tài khoản.
pub struct SpaceOperationLedger {
    space_id: SpaceId,
    policy: SpaceOperationLedgerPolicy,
    generation: u64,
    entries: Vec<LedgerEntry>,
}

impl fmt::Debug for SpaceOperationLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceOperationLedger(..)")
    }
}

copy_getters!(
    SpaceOperationLedger;
    space_id: SpaceId,
    policy: SpaceOperationLedgerPolicy,
);

impl SpaceOperationLedger {
    /// Genesis sổ với hai mục sequence 1–2 config→storage
    /// (`generation` 3), trả đúng hai hiệu ứng `OperationRecorded`
    /// tiêu thụ tại chỗ trong bundle genesis. Chỉ kế hoạch tạo
    /// space gọi được: genesis không qua bundle bị cấm (doc
    /// module), hàm này tự thân không cấp quyền tạo space.
    ///
    /// # Errors
    ///
    /// [`SpaceOperationLedgerError::InvalidPolicy`] trần `< 2`,
    /// `InvalidOperationId` UUID nil/trùng nhau,
    /// `InvalidFingerprint` fingerprint toàn 0 — theo đúng thứ tự
    /// cấu trúc đó (chính sách, UUID config, fingerprint config,
    /// UUID storage, fingerprint storage, trùng UUID).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_genesis(
        space_id: SpaceId,
        owner: AccountId,
        policy: SpaceOperationLedgerPolicy,
        config_operation_uuid: Uuid,
        config_fingerprint: OperationIntentFingerprint,
        storage_operation_uuid: Uuid,
        storage_fingerprint: OperationIntentFingerprint,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        now: UnixSeconds,
    ) -> Result<(Self, Vec<SpaceOperationLedgerEffect>), SpaceOperationLedgerError> {
        if policy.max_tracked_entries < 2 {
            return Err(SpaceOperationLedgerError::InvalidPolicy);
        }
        validate_structural(policy, config_operation_uuid, config_fingerprint)?;
        validate_structural(policy, storage_operation_uuid, storage_fingerprint)?;
        if config_operation_uuid == storage_operation_uuid {
            return Err(SpaceOperationLedgerError::InvalidOperationId);
        }
        let genesis_entry = |sequence, operation_uuid, axes, outcome| LedgerEntry {
            sequence,
            operation_uuid,
            axes,
            outcome,
            resulting_generation: 1,
            recorded_at: now,
        };
        let ledger = Self {
            space_id,
            policy,
            generation: 3,
            entries: vec![
                genesis_entry(
                    1,
                    config_operation_uuid,
                    IntentAxes::new(
                        SpaceOperationFamily::SpaceConfig,
                        SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis),
                        SpaceOperationTarget::Space(space_id),
                        Some(owner),
                        None,
                        config_fingerprint,
                    ),
                    SpaceOperationRecordedOutcome::SpaceConfig(
                        SpaceConfigurationRecordedOutcome::Genesis,
                    ),
                ),
                genesis_entry(
                    2,
                    storage_operation_uuid,
                    IntentAxes::new(
                        SpaceOperationFamily::SpaceCloudMigration,
                        SpaceOperationKind::SpaceCloudMigration(
                            SpaceCloudMigrationOperationKind::Genesis,
                        ),
                        SpaceOperationTarget::MigrationGenesis {
                            cloud_connection_id,
                            storage_connection_id,
                        },
                        Some(owner),
                        None,
                        storage_fingerprint,
                    ),
                    SpaceOperationRecordedOutcome::SpaceCloudMigration(
                        SpaceCloudMigrationRecordedOutcome::Genesis,
                    ),
                ),
            ],
        };
        Ok((
            ledger,
            vec![
                SpaceOperationLedgerEffect::OperationRecorded { sequence: 1 },
                SpaceOperationLedgerEffect::OperationRecorded { sequence: 2 },
            ],
        ))
    }

    /// Phiên bản bản ghi cho CAS: `last_sequence + 1` exact.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn last_sequence(&self) -> u64 {
        self.entries.last().map_or(0, |entry| entry.sequence)
    }

    #[must_use]
    pub fn tracked_count(&self) -> u64 {
        u64::try_from(self.entries.len()).unwrap_or(u64::MAX)
    }

    fn last_recorded_at(&self) -> Option<UnixSeconds> {
        self.entries.last().map(|entry| entry.recorded_at)
    }

    /// Tra cứu thuần một UUID trình lại (doc module): không mutate,
    /// không xét đồng hồ/trần, chỉ sau xác thực + scope phía tầng
    /// gọi. Trục ngoài ma trận/UUID nil/fingerprint 0/space lệch là
    /// `Conflict` fail-closed, không `Unseen`; kind genesis chỉ
    /// exact mục genesis của nó mới `ExactRetry`, còn lại
    /// `Conflict` kể cả UUID chưa ghi. Không so kết cục/
    /// `resulting_generation` (trục kết quả): `ExactRetry` trả hai
    /// trục đã ghi trong tóm tắt.
    #[must_use]
    pub fn lookup(&self, assertion: &SpaceOperationLookupAssertion) -> SpaceOperationLookupOutcome {
        if assertion.space_id != self.space_id
            || assertion.operation_uuid.is_nil()
            || assertion.axes.fingerprint.is_zero()
            || !axes_matrix_valid(self.space_id, assertion.axes)
        {
            return SpaceOperationLookupOutcome::Conflict;
        }
        // Instance upload đã ghi gắn bất biến item/actor: trình lại
        // cùng upload_id đổi item/actor là Conflict, không Unseen.
        if upload_binding_conflicts(self.entries.iter().map(|entry| entry.axes), assertion.axes) {
            return SpaceOperationLookupOutcome::Conflict;
        }
        // Genesis là mục duy nhất của kind đó (sequence 1 config,
        // 2 storage): chỉ exact mục genesis tương ứng mới
        // ExactRetry, còn lại Conflict kể cả UUID chưa ghi; kind
        // thường chưa ghi là Unseen.
        let genesis = assertion.axes.kind.is_genesis();
        let found = self.entries.iter().find(|entry| {
            entry.operation_uuid == assertion.operation_uuid
                && (!genesis
                    || entry.sequence
                        == match assertion.axes.kind {
                            SpaceOperationKind::SpaceConfig(_) => 1,
                            _ => 2,
                        })
        });
        match found {
            Some(entry) if entry.axes == assertion.axes => {
                SpaceOperationLookupOutcome::ExactRetry(entry.summary())
            }
            Some(_) => SpaceOperationLookupOutcome::Conflict,
            None if genesis => SpaceOperationLookupOutcome::Conflict,
            None => SpaceOperationLookupOutcome::Unseen,
        }
    }

    /// Ghi một thao tác đã tiêu hao UUID phía nguồn vào sổ, theo thứ
    /// tự kiểm cố định ở doc module. Khẳng định tiêu hao theo giá
    /// trị kể cả khi bị từ chối; lỗi không mutate dở. Ghi lại exact
    /// là `AlreadyApplied` không hiệu ứng (kể cả khi sổ đầy); ghi
    /// mới khi đầy là `LedgerFull` và giao dịch nguồn phải hủy cùng
    /// lúc phía tầng gọi.
    ///
    /// # Errors
    ///
    /// [`SpaceOperationLedgerError`] phân biệt lý do nội bộ theo thứ
    /// tự: cấu trúc, đồng hồ, ma trận, xung đột UUID,
    /// `resulting_generation` trùng/lùi cùng instance aggregate
    /// nguồn, trần, tràn `generation`; ra ngoài chỉ `public_code`.
    pub fn record(
        &mut self,
        assertion: VerifiedSpaceOperationRecordAssertion,
        now: UnixSeconds,
    ) -> Result<SpaceOperationLedgerOutcome, SpaceOperationLedgerError> {
        let plan = self.plan_record(assertion, now)?;
        Ok(self.commit_record(plan))
    }

    /// Lập kế hoạch ghi sổ: **toàn bộ** kiểm tra của
    /// [`SpaceOperationLedger::record`] (cùng thứ tự cố định, cùng
    /// lỗi, gồm trần làn thường/khẩn cấp theo kind đóng) mà không
    /// mutate sổ; khẳng định vẫn tiêu hao theo giá trị kể cả khi bị
    /// từ chối. Kế hoạch tươi mang mục + sequence/`generation` đã
    /// checked; ghi lại exact là kế hoạch không ghi. Chỉ nội bộ
    /// crate: composite nguyên tử lập kế hoạch mọi đích trước rồi
    /// commit tất cả, `record` công khai giữ nguyên hành vi qua
    /// đúng cặp plan/commit này.
    ///
    /// # Errors
    ///
    /// Như [`SpaceOperationLedger::record`]; sổ không đổi khi lỗi.
    pub(crate) fn plan_record(
        &self,
        assertion: VerifiedSpaceOperationRecordAssertion,
        now: UnixSeconds,
    ) -> Result<SpaceOperationRecordPlan, SpaceOperationLedgerError> {
        // 1. Cấu trúc: chính sách lưu kèm, UUID nil, fingerprint 0.
        validate_structural(
            self.policy,
            assertion.operation_uuid,
            assertion.axes.fingerprint,
        )?;
        // 2. Đồng hồ: không lùi dưới mục cuối, kể cả ghi lại exact.
        if let Some(last_recorded_at) = self.last_recorded_at()
            && now < last_recorded_at
        {
            return Err(SpaceOperationLedgerError::ClockRollback);
        }
        // 3. Ma trận họ/kind/đích/actor/cặp/kết cục/generation/space.
        if assertion.space_id != self.space_id
            || !axes_matrix_valid(self.space_id, assertion.axes)
            || !outcome_matrix_valid(
                assertion.axes.kind,
                assertion.outcome,
                assertion.resulting_generation,
            )
        {
            return Err(SpaceOperationLedgerError::InvalidMatrix);
        }
        // 4. Trùng UUID toàn sổ bất kể họ: exact mọi trục là
        // AlreadyApplied, lệch trục là xung đột kể cả fingerprint
        // giống.
        if let Some(entry) = self
            .entries
            .iter()
            .find(|entry| entry.operation_uuid == assertion.operation_uuid)
        {
            if entry.axes == assertion.axes
                && entry.outcome == assertion.outcome
                && entry.resulting_generation == assertion.resulting_generation
            {
                return Ok(SpaceOperationRecordPlan {
                    kind: SpaceOperationRecordPlanKind::AlreadyApplied,
                });
            }
            return Err(SpaceOperationLedgerError::OperationConflict);
        }
        // Genesis chỉ sequence 1–2 trong bundle tạo space: kind
        // genesis mới trên sổ đã có genesis là ngoài ma trận (exact
        // genesis đã trả AlreadyApplied ở bước trùng UUID trên).
        if assertion.axes.kind.is_genesis() {
            return Err(SpaceOperationLedgerError::InvalidMatrix);
        }
        // 5. Generation nguồn tăng nghiêm ngặt theo instance
        // aggregate nguồn: UUID mới trùng/lùi generation so với mục
        // trước cùng instance là lịch sử không thể xảy ra. Ghi lại
        // exact đã trả AlreadyApplied ở bước 4 nên không bị bước
        // này chặn; instance khác cùng generation hợp lệ. Không suy
        // được instance là fail-closed (không bỏ qua bước này), dù
        // ma trận bước 3 đã chặn họ/đích lệch nhau trước đó.
        let Some(instance) = source_aggregate_instance(assertion.axes) else {
            return Err(SpaceOperationLedgerError::InvalidMatrix);
        };
        // Instance upload gắn bất biến item/actor (xem
        // `upload_binding_conflicts`): đổi item/actor cùng
        // upload_id là xung đột, kể cả khi sổ đầy.
        if upload_binding_conflicts(self.entries.iter().map(|entry| entry.axes), assertion.axes) {
            return Err(SpaceOperationLedgerError::OperationConflict);
        }
        if self.entries.iter().any(|entry| {
            source_aggregate_instance(entry.axes) == Some(instance)
                && assertion.resulting_generation <= entry.resulting_generation
        }) {
            return Err(SpaceOperationLedgerError::OperationConflict);
        }
        // 6. Trần + làn khẩn cấp CTO: ghi thường dừng ở
        // cap - reserve, kind khẩn cấp (phân loại đóng theo kind,
        // không cờ từ tầng gọi) ghi tới cap. Dedupe/xung đột bước 4
        // đã xét trước nên retry khi đầy vẫn AlreadyApplied/xung đột.
        // cap < 20 thì reserve = 0 (floor), hành vi như cũ.
        if self.tracked_count() >= record_limit(self.policy, assertion.axes.kind) {
            return Err(SpaceOperationLedgerError::LedgerFull);
        }
        // 7. Sequence/generation cùng tăng 1 checked trước mọi ghi;
        // mutation thật nằm ở commit, kế hoạch chỉ mang giá trị đã
        // checked.
        let sequence = self
            .last_sequence()
            .checked_add(1)
            .ok_or(SpaceOperationLedgerError::Overflow)?;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(SpaceOperationLedgerError::Overflow)?;
        Ok(SpaceOperationRecordPlan {
            kind: SpaceOperationRecordPlanKind::Fresh {
                entry: LedgerEntry {
                    sequence,
                    operation_uuid: assertion.operation_uuid,
                    axes: assertion.axes,
                    outcome: assertion.outcome,
                    resulting_generation: assertion.resulting_generation,
                    recorded_at: now,
                },
                generation,
            },
        })
    }

    /// Commit kế hoạch ghi sổ đã tiền kiểm: ghi đúng một mục (hoặc
    /// không ghi gì ở ghi lại exact) và trả kết cục như `record`.
    /// Vô điều kiện, không `Result`, không panic: mọi điều kiện khả
    /// thi đã kiểm ở `plan_record` và caller giữ `&mut` sổ suốt
    /// khoảng giữa nên kế hoạch không stale. Chỉ nội bộ crate.
    pub(crate) fn commit_record(
        &mut self,
        plan: SpaceOperationRecordPlan,
    ) -> SpaceOperationLedgerOutcome {
        match plan.kind {
            SpaceOperationRecordPlanKind::AlreadyApplied => {
                SpaceOperationLedgerOutcome::AlreadyApplied
            }
            SpaceOperationRecordPlanKind::Fresh { entry, generation } => {
                let sequence = entry.sequence;
                self.entries.push(entry);
                self.generation = generation;
                SpaceOperationLedgerOutcome::Applied {
                    effects: vec![SpaceOperationLedgerEffect::OperationRecorded { sequence }],
                }
            }
        }
    }

    /// Bản ghi hiện tại cho tầng gọi ghi trong cùng giao dịch/CAS
    /// `generation` với aggregate nguồn.
    #[must_use]
    pub fn to_record(&self) -> SpaceOperationLedgerRecord {
        SpaceOperationLedgerRecord {
            space_id: self.space_id,
            policy: self.policy,
            generation: self.generation,
            entries: self
                .entries
                .iter()
                .map(LedgerEntry::to_entry_record)
                .collect(),
        }
    }

    /// Dựng lại từ bản ghi CSDL đối chiếu hàng rào kỳ vọng độc lập
    /// exact, fail-closed mọi điều kiện ở doc module. Số mục vượt
    /// `policy.max_tracked_entries` lưu kèm bị từ chối
    /// `InvalidRecord` sau khi hàng rào khớp exact: di trú trần mới
    /// phải lớn hơn hoặc bằng số mục hiện có, không evict, thu hẹp
    /// dưới số mục của sổ thì không dựng lại được.
    ///
    /// # Errors
    ///
    /// `SnapshotMismatch` khi hàng rào lệch space/chính
    /// sách/`generation`; `InvalidPolicy` chính sách không dương;
    /// `InvalidRecord` mọi bất nhất quán nội tại của bản ghi.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: SpaceOperationLedgerRecord,
        expected: ExpectedSpaceOperationLedgerBinding,
    ) -> Result<Self, SpaceOperationLedgerError> {
        record.policy.validate()?;
        if record.space_id != expected.space_id
            || record.policy != expected.policy
            || record.generation != expected.generation
        {
            return Err(SpaceOperationLedgerError::SnapshotMismatch);
        }
        let entry_count = u64::try_from(record.entries.len())
            .map_err(|_| SpaceOperationLedgerError::InvalidRecord)?;
        // Sau binding exact: vượt trần lưu kèm là InvalidRecord
        // (thu hẹp dưới số mục hiện có không dựng lại được).
        if entry_count > record.policy.max_tracked_entries {
            return Err(SpaceOperationLedgerError::InvalidRecord);
        }
        // Genesis hai mục là bất biến: số mục < 2 và generation =
        // last_sequence + 1 exact (sequence liên tục từ 1 kiểm dưới
        // đây nên last_sequence = số mục), sàn generation >= 3.
        if entry_count < 2 || entry_count.checked_add(1) != Some(record.generation) {
            return Err(SpaceOperationLedgerError::InvalidRecord);
        }
        let mut seen_uuids: HashSet<Uuid> = HashSet::new();
        let mut last_recorded_at: Option<UnixSeconds> = None;
        // Generation nguồn cuối theo instance aggregate nguồn: mục
        // sau cùng instance phải tăng nghiêm ngặt.
        let mut last_resulting_generation: HashMap<SourceAggregateInstance, u64> = HashMap::new();
        for (index, entry) in record.entries.iter().enumerate() {
            let expected_sequence =
                u64::try_from(index + 1).map_err(|_| SpaceOperationLedgerError::InvalidRecord)?;
            if entry.sequence != expected_sequence
                || entry.operation_uuid.is_nil()
                || !seen_uuids.insert(entry.operation_uuid)
                || entry.fingerprint.is_zero()
                || last_recorded_at.is_some_and(|last| entry.recorded_at < last)
                || !axes_matrix_valid(record.space_id, IntentAxes::from(entry))
                || !outcome_matrix_valid(entry.kind, entry.outcome, entry.resulting_generation)
            {
                return Err(SpaceOperationLedgerError::InvalidRecord);
            }
            // Genesis đúng config sequence 1 → storage sequence 2,
            // không mục genesis nào khác trong sổ; cùng chủ (actor
            // hai mục bằng nhau, đều `Some` theo ma trận) và cùng
            // mốc tạo.
            let genesis_exact = match entry.sequence {
                1 => {
                    entry.kind
                        == SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis)
                        && entry.target == SpaceOperationTarget::Space(record.space_id)
                }
                2 => {
                    entry.kind
                        == SpaceOperationKind::SpaceCloudMigration(
                            SpaceCloudMigrationOperationKind::Genesis,
                        )
                        && matches!(entry.target, SpaceOperationTarget::MigrationGenesis { .. })
                        && entry.actor == record.entries[0].actor
                        && entry.recorded_at == record.entries[0].recorded_at
                }
                _ => !entry.kind.is_genesis(),
            };
            if !genesis_exact {
                return Err(SpaceOperationLedgerError::InvalidRecord);
            }
            // `resulting_generation` tăng nghiêm ngặt trong cùng
            // instance aggregate nguồn; trùng/lùi là lịch sử không
            // thể xảy ra, instance khác cùng generation hợp lệ.
            let Some(instance) = source_aggregate_instance(IntentAxes::from(entry)) else {
                return Err(SpaceOperationLedgerError::InvalidRecord);
            };
            if last_resulting_generation
                .get(&instance)
                .is_some_and(|previous| entry.resulting_generation <= *previous)
            {
                return Err(SpaceOperationLedgerError::InvalidRecord);
            }
            // Instance upload gắn bất biến item/actor qua mọi mục
            // cùng upload_id (xem `upload_binding_conflicts`).
            if upload_binding_conflicts(
                record.entries[..index].iter().map(IntentAxes::from),
                IntentAxes::from(entry),
            ) {
                return Err(SpaceOperationLedgerError::InvalidRecord);
            }
            last_resulting_generation.insert(instance, entry.resulting_generation);
            last_recorded_at = Some(entry.recorded_at);
        }
        Ok(Self {
            space_id: record.space_id,
            policy: record.policy,
            generation: record.generation,
            entries: record
                .entries
                .into_iter()
                .map(LedgerEntry::from_entry_record)
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const T0: i64 = 1_700_000_000;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }

    fn owner() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn member() -> AccountId {
        id(2, AccountId::from_uuid)
    }
    fn other() -> AccountId {
        id(3, AccountId::from_uuid)
    }
    fn space() -> SpaceId {
        id(100, SpaceId::from_uuid)
    }
    fn other_space() -> SpaceId {
        id(101, SpaceId::from_uuid)
    }
    fn item(raw: u128) -> ItemId {
        id(raw, ItemId::from_uuid)
    }
    fn upload(raw: u128) -> UploadId {
        id(raw, UploadId::from_uuid)
    }
    fn migration(raw: u128) -> SpaceCloudMigrationId {
        id(raw, SpaceCloudMigrationId::from_uuid)
    }
    fn fp(seed: u8) -> OperationIntentFingerprint {
        OperationIntentFingerprint::from_bytes([seed; 32])
    }
    fn policy(max: u64) -> SpaceOperationLedgerPolicy {
        SpaceOperationLedgerPolicy {
            max_tracked_entries: max,
        }
    }

    fn genesis_ledger(max: u64) -> SpaceOperationLedger {
        let (ledger, effects) = SpaceOperationLedger::create_genesis(
            space(),
            owner(),
            policy(max),
            Uuid::from_u128(1001),
            fp(11),
            Uuid::from_u128(1002),
            fp(12),
            id(200, CloudConnectionId::from_uuid),
            id(201, StorageConnectionId::from_uuid),
            at(0),
        )
        .unwrap();
        assert_eq!(
            effects,
            vec![
                SpaceOperationLedgerEffect::OperationRecorded { sequence: 1 },
                SpaceOperationLedgerEffect::OperationRecorded { sequence: 2 },
            ]
        );
        ledger
    }

    /// Trục một mục trình ghi/tra trong test; `Copy` để biến thể
    /// từng trục.
    #[derive(Clone, Copy)]
    struct Axes {
        uuid: u128,
        family: SpaceOperationFamily,
        kind: SpaceOperationKind,
        target: SpaceOperationTarget,
        actor: Option<AccountId>,
        sensitive: Option<SensitiveAction>,
        fingerprint: u8,
        outcome: SpaceOperationRecordedOutcome,
        generation: u64,
    }

    impl Axes {
        fn record_assertion(self) -> VerifiedSpaceOperationRecordAssertion {
            self.record_assertion_for(space())
        }

        fn record_assertion_for(self, space_id: SpaceId) -> VerifiedSpaceOperationRecordAssertion {
            VerifiedSpaceOperationRecordAssertion::from_server_verification(
                space_id,
                Uuid::from_u128(self.uuid),
                self.family,
                self.kind,
                self.target,
                self.actor,
                self.sensitive,
                fp(self.fingerprint),
                self.outcome,
                self.generation,
            )
        }

        fn lookup_assertion(self) -> SpaceOperationLookupAssertion {
            self.lookup_assertion_for(space())
        }

        fn lookup_assertion_for(self, space_id: SpaceId) -> SpaceOperationLookupAssertion {
            SpaceOperationLookupAssertion::from_server_verification(
                space_id,
                Uuid::from_u128(self.uuid),
                self.family,
                self.kind,
                self.target,
                self.actor,
                self.sensitive,
                fp(self.fingerprint),
            )
        }
    }

    fn lifecycle_axes(uuid: u128, kind: LifecycleSpaceOperationKind, generation: u64) -> Axes {
        use LifecycleSpaceOperationKind as Kind;
        let (target, actor, sensitive) = match kind {
            Kind::RequestDelete => (
                SpaceOperationTarget::Space(space()),
                Some(owner()),
                Some(SensitiveAction::DeleteSpace { space: space() }),
            ),
            Kind::RequestTransfer => (
                SpaceOperationTarget::LifecycleTransfer {
                    space_id: space(),
                    recipient: member(),
                },
                Some(owner()),
                Some(SensitiveAction::TransferOwnership {
                    space: space(),
                    recipient: member(),
                }),
            ),
            Kind::BeginTransferCopy | Kind::CommitTransfer => (
                SpaceOperationTarget::LifecycleTransfer {
                    space_id: space(),
                    recipient: member(),
                },
                Some(member()),
                Some(SensitiveAction::TransferOwnership {
                    space: space(),
                    recipient: member(),
                }),
            ),
            Kind::BeginAccountClosureTransfer | Kind::CloseAccountDeleteSpace => (
                SpaceOperationTarget::Space(space()),
                Some(owner()),
                Some(SensitiveAction::DeleteAccount),
            ),
            Kind::ChangeDeleteMode => (
                SpaceOperationTarget::Space(space()),
                Some(owner()),
                Some(SensitiveAction::ChangeSpaceConfiguration { space: space() }),
            ),
            Kind::MemberJoined | Kind::MemberDeparted => (
                SpaceOperationTarget::LifecycleMember {
                    space_id: space(),
                    member: member(),
                },
                None,
                None,
            ),
            Kind::Recover
            | Kind::CancelTransfer
            | Kind::ExtendSpace
            | Kind::ResolveOverLimit
            | Kind::ClearSecurityLock
            | Kind::ClearCloudLock => (SpaceOperationTarget::Space(space()), Some(owner()), None),
            Kind::ObserveSpaceExpiry
            | Kind::SetSecurityLock
            | Kind::SetCloudLock
            | Kind::ObserveTime
            | Kind::ConfirmProviderDeletion
            | Kind::ConfirmSourceDeletion => (SpaceOperationTarget::Space(space()), None, None),
        };
        Axes {
            uuid,
            family: SpaceOperationFamily::Lifecycle,
            kind: SpaceOperationKind::Lifecycle(kind),
            target,
            actor,
            sensitive,
            fingerprint: 21,
            outcome: SpaceOperationRecordedOutcome::Lifecycle(
                LifecycleSpaceRecordedOutcome::Applied,
            ),
            generation,
        }
    }

    fn item_axes(
        uuid: u128,
        kind: ItemSpaceOperationKind,
        item_id: ItemId,
        generation: u64,
    ) -> Axes {
        let (actor, sensitive) = match kind {
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::Ordinary,
            } => (
                Some(owner()),
                Some(SensitiveAction::DeleteItem {
                    space: space(),
                    item: item_id,
                }),
            ),
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::WithdrawOnLeave,
            }
            | ItemSpaceOperationKind::Restore => (Some(member()), None),
            ItemSpaceOperationKind::ObserveTime
            | ItemSpaceOperationKind::ConfirmProviderDeletion => (None, None),
        };
        Axes {
            uuid,
            family: SpaceOperationFamily::Item,
            kind: SpaceOperationKind::Item(kind),
            target: SpaceOperationTarget::Item { item_id },
            actor,
            sensitive,
            fingerprint: 22,
            outcome: SpaceOperationRecordedOutcome::Item(ItemSpaceRecordedOutcome::Applied),
            generation,
        }
    }

    fn upload_axes(
        uuid: u128,
        kind: UploadSpaceOperationKind,
        upload_id: UploadId,
        item_id: ItemId,
    ) -> Axes {
        let (actor, generation) = match kind {
            UploadSpaceOperationKind::Reserve => (Some(member()), 0),
            UploadSpaceOperationKind::Commit | UploadSpaceOperationKind::CancelByActor => {
                (Some(member()), 1)
            }
            UploadSpaceOperationKind::AbortBySystem | UploadSpaceOperationKind::ObserveTime => {
                (None, 1)
            }
            UploadSpaceOperationKind::ConfirmCleanup => (None, 2),
        };
        Axes {
            uuid,
            family: SpaceOperationFamily::Upload,
            kind: SpaceOperationKind::Upload(kind),
            target: SpaceOperationTarget::Upload { upload_id, item_id },
            actor,
            sensitive: None,
            fingerprint: 23,
            outcome: SpaceOperationRecordedOutcome::Upload(UploadSpaceRecordedOutcome::Applied),
            generation,
        }
    }

    fn config_change_axes(uuid: u128, generation: u64) -> Axes {
        Axes {
            uuid,
            family: SpaceOperationFamily::SpaceConfig,
            kind: SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Change),
            target: SpaceOperationTarget::Space(space()),
            actor: Some(owner()),
            sensitive: Some(SensitiveAction::ChangeSpaceConfiguration { space: space() }),
            fingerprint: 24,
            outcome: SpaceOperationRecordedOutcome::SpaceConfig(
                SpaceConfigurationRecordedOutcome::Applied,
            ),
            generation,
        }
    }

    fn migration_axes(uuid: u128, kind: SpaceCloudMigrationOperationKind, generation: u64) -> Axes {
        let (target, actor) = match kind {
            SpaceCloudMigrationOperationKind::Genesis => (
                SpaceOperationTarget::MigrationGenesis {
                    cloud_connection_id: id(200, CloudConnectionId::from_uuid),
                    storage_connection_id: id(201, StorageConnectionId::from_uuid),
                },
                Some(owner()),
            ),
            SpaceCloudMigrationOperationKind::Begin
            | SpaceCloudMigrationOperationKind::Abort
            | SpaceCloudMigrationOperationKind::Commit => (
                SpaceOperationTarget::Migration {
                    migration_id: migration(300),
                },
                Some(owner()),
            ),
            SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer => (
                SpaceOperationTarget::MigrationOwnershipTransfer {
                    old_owner: owner(),
                    new_owner: member(),
                },
                None,
            ),
            _ => (
                SpaceOperationTarget::Migration {
                    migration_id: migration(300),
                },
                None,
            ),
        };
        Axes {
            uuid,
            family: SpaceOperationFamily::SpaceCloudMigration,
            kind: SpaceOperationKind::SpaceCloudMigration(kind),
            target,
            actor,
            sensitive: None,
            fingerprint: 25,
            outcome: SpaceOperationRecordedOutcome::SpaceCloudMigration(
                if kind == SpaceCloudMigrationOperationKind::Genesis {
                    SpaceCloudMigrationRecordedOutcome::Genesis
                } else {
                    SpaceCloudMigrationRecordedOutcome::Applied
                },
            ),
            generation,
        }
    }

    fn departure_axes(uuid: u128, generation: u64) -> Axes {
        Axes {
            uuid,
            family: SpaceOperationFamily::MembershipSystemDeparture,
            kind: SpaceOperationKind::MembershipSystemDeparture(
                MembershipSpaceOperationKind::SystemDeparture {
                    cause: SystemDepartureCause::MemberAccountClosed,
                },
            ),
            target: SpaceOperationTarget::MembershipDeparture { member: member() },
            actor: None,
            sensitive: None,
            fingerprint: 26,
            outcome: SpaceOperationRecordedOutcome::MembershipSystemDeparture(
                MembershipSpaceRecordedOutcome::SystemDepartureRecorded,
            ),
            generation,
        }
    }

    fn purge_axes(uuid: u128, generation: u64) -> Axes {
        Axes {
            uuid,
            family: SpaceOperationFamily::SpaceAudit,
            kind: SpaceOperationKind::SpaceAudit(SpaceAuditSpaceOperationKind::Purge),
            target: SpaceOperationTarget::Space(space()),
            actor: None,
            sensitive: None,
            fingerprint: 27,
            outcome: SpaceOperationRecordedOutcome::SpaceAudit(
                SpaceAuditSpaceRecordedOutcome::Applied,
            ),
            generation,
        }
    }

    fn record_ok(ledger: &mut SpaceOperationLedger, axes: Axes, now: UnixSeconds) -> u64 {
        let sequence = ledger.last_sequence() + 1;
        let outcome = ledger.record(axes.record_assertion(), now).unwrap();
        assert_eq!(
            outcome,
            SpaceOperationLedgerOutcome::Applied {
                effects: vec![SpaceOperationLedgerEffect::OperationRecorded { sequence }],
            }
        );
        assert_eq!(ledger.last_sequence(), sequence);
        assert_eq!(ledger.generation(), sequence + 1);
        assert_eq!(ledger.tracked_count(), sequence);
        sequence
    }

    fn assert_unchanged(ledger: &SpaceOperationLedger, sequence: u64, generation: u64) {
        assert_eq!(ledger.last_sequence(), sequence);
        assert_eq!(ledger.generation(), generation);
        assert_eq!(ledger.tracked_count(), sequence);
    }

    #[test]
    fn genesis_two_entries_config_then_storage_generation_three() {
        let ledger = genesis_ledger(100);
        assert_eq!(ledger.space_id(), space());
        assert_eq!(ledger.policy(), policy(100));
        assert_eq!(ledger.generation(), 3);
        assert_eq!(ledger.last_sequence(), 2);
        assert_eq!(ledger.tracked_count(), 2);
        // Lookup exact hai mục genesis.
        let config_genesis = Axes {
            uuid: 1001,
            family: SpaceOperationFamily::SpaceConfig,
            kind: SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis),
            target: SpaceOperationTarget::Space(space()),
            actor: Some(owner()),
            sensitive: None,
            fingerprint: 11,
            outcome: SpaceOperationRecordedOutcome::SpaceConfig(
                SpaceConfigurationRecordedOutcome::Genesis,
            ),
            generation: 1,
        };
        match ledger.lookup(&config_genesis.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.sequence(), 1);
                assert_eq!(summary.resulting_generation(), 1);
                assert_eq!(summary.recorded_at(), at(0));
                assert_eq!(summary.actor(), Some(owner()));
            }
            _ => panic!("genesis config phải ExactRetry"),
        }
        let storage_genesis = Axes {
            uuid: 1002,
            fingerprint: 12,
            ..migration_axes(1002, SpaceCloudMigrationOperationKind::Genesis, 1)
        };
        match ledger.lookup(&storage_genesis.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.sequence(), 2);
            }
            _ => panic!("genesis storage phải ExactRetry"),
        }
        // Trần genesis < 2, fingerprint 0, UUID nil/trùng đều chặn.
        for (max, config_uuid, config_fp, storage_uuid, storage_fp, expected) in [
            (
                1,
                1001,
                11,
                1002,
                12,
                SpaceOperationLedgerError::InvalidPolicy,
            ),
            (
                0,
                1001,
                11,
                1002,
                12,
                SpaceOperationLedgerError::InvalidPolicy,
            ),
            (
                2,
                0,
                11,
                1002,
                12,
                SpaceOperationLedgerError::InvalidOperationId,
            ),
            (
                2,
                1001,
                0,
                1002,
                12,
                SpaceOperationLedgerError::InvalidFingerprint,
            ),
            (
                2,
                1001,
                11,
                1001,
                12,
                SpaceOperationLedgerError::InvalidOperationId,
            ),
        ] {
            let result = SpaceOperationLedger::create_genesis(
                space(),
                owner(),
                policy(max),
                Uuid::from_u128(config_uuid),
                fp(config_fp),
                Uuid::from_u128(storage_uuid),
                fp(storage_fp),
                id(200, CloudConnectionId::from_uuid),
                id(201, StorageConnectionId::from_uuid),
                at(0),
            );
            assert_eq!(result.err(), Some(expected));
        }
    }

    #[test]
    fn cto_policy_bound_entries_cap_plus_minus_one_extreme() {
        for (cap, ok) in [
            (199_999_u64, true),
            (200_000, true),
            (200_001, false),
            (u64::MAX, false),
        ] {
            let result = SpaceOperationLedger::create_genesis(
                space(),
                owner(),
                policy(cap),
                Uuid::from_u128(1001),
                fp(11),
                Uuid::from_u128(1002),
                fp(12),
                id(200, CloudConnectionId::from_uuid),
                id(201, StorageConnectionId::from_uuid),
                at(0),
            );
            assert_eq!(result.is_ok(), ok, "cap={cap}");
            if !ok {
                assert_eq!(
                    result.map(|_| ()),
                    Err(SpaceOperationLedgerError::InvalidPolicy)
                );
            }
        }
    }

    /// QA độc lập: record sửa policy vượt trần CTO bị rehydrate
    /// từ chối `InvalidPolicy` kể cả khi binding kỳ vọng cũng bị
    /// sửa khớp (validate chạy trước đối chiếu binding); đúng trần
    /// dựng lại được.
    #[test]
    fn qa_rehydrate_record_policy_above_cto_cap_rejected_even_if_binding_matches() {
        let ledger = genesis_ledger(10);
        for cap in [200_001_u64, u64::MAX] {
            let mut record = ledger.to_record();
            record.policy.max_tracked_entries = cap;
            assert_eq!(
                SpaceOperationLedger::rehydrate(
                    record,
                    ExpectedSpaceOperationLedgerBinding {
                        space_id: space(),
                        policy: policy(cap),
                        generation: ledger.generation(),
                    },
                )
                .map(|_| ()),
                Err(SpaceOperationLedgerError::InvalidPolicy),
                "cap={cap}"
            );
        }
        let mut record = ledger.to_record();
        record.policy.max_tracked_entries = 200_000;
        assert!(
            SpaceOperationLedger::rehydrate(
                record,
                ExpectedSpaceOperationLedgerBinding {
                    space_id: space(),
                    policy: policy(200_000),
                    generation: ledger.generation(),
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn valid_matrix_every_family_kind_records_once() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(1_000);
        let mut uuid = 2_000_u128;
        let mut next_uuid = || {
            uuid += 1;
            uuid
        };
        let mut now = 0_i64;
        let mut tick = || {
            now += 1;
            at(now)
        };
        // Lifecycle: 18 kind + 3 mint, generation tăng nghiêm ngặt;
        // một kind NoChangeRecorded có ghi.
        let lifecycle_kinds = [
            Life::RequestDelete,
            Life::Recover,
            Life::RequestTransfer,
            Life::CancelTransfer,
            Life::BeginTransferCopy,
            Life::CommitTransfer,
            Life::BeginAccountClosureTransfer,
            Life::CloseAccountDeleteSpace,
            Life::ObserveSpaceExpiry,
            Life::ExtendSpace,
            Life::ResolveOverLimit,
            Life::SetSecurityLock,
            Life::ClearSecurityLock,
            Life::SetCloudLock,
            Life::ClearCloudLock,
            Life::MemberJoined,
            Life::MemberDeparted,
            Life::ChangeDeleteMode,
            Life::ObserveTime,
            Life::ConfirmProviderDeletion,
            Life::ConfirmSourceDeletion,
        ];
        for (index, kind) in lifecycle_kinds.into_iter().enumerate() {
            let mut axes = lifecycle_axes(next_uuid(), kind, index as u64 + 1);
            if kind == Life::Recover {
                axes.outcome = SpaceOperationRecordedOutcome::Lifecycle(
                    LifecycleSpaceRecordedOutcome::NoChangeRecorded,
                );
            }
            record_ok(&mut ledger, axes, tick());
        }
        // Item: hai cause + restore + 2 mint, cùng item generation tăng.
        for (index, kind) in [
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::Ordinary,
            },
            ItemSpaceOperationKind::Restore,
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::WithdrawOnLeave,
            },
            ItemSpaceOperationKind::ObserveTime,
            ItemSpaceOperationKind::ConfirmProviderDeletion,
        ]
        .into_iter()
        .enumerate()
        {
            record_ok(
                &mut ledger,
                item_axes(next_uuid(), kind, item(400), index as u64 + 1),
                tick(),
            );
        }
        // Upload: reserve gen 0 trên upload riêng, các kind còn lại
        // mỗi upload một instance (generation exact theo trạng thái).
        for (index, kind) in [
            UploadSpaceOperationKind::Reserve,
            UploadSpaceOperationKind::Commit,
            UploadSpaceOperationKind::CancelByActor,
            UploadSpaceOperationKind::AbortBySystem,
            UploadSpaceOperationKind::ObserveTime,
            UploadSpaceOperationKind::ConfirmCleanup,
        ]
        .into_iter()
        .enumerate()
        {
            record_ok(
                &mut ledger,
                upload_axes(
                    next_uuid(),
                    kind,
                    upload(500 + index as u128),
                    item(600 + index as u128),
                ),
                tick(),
            );
        }
        // Reserve → commit cùng upload: generation 0 → 1.
        let reserve = upload_axes(
            next_uuid(),
            UploadSpaceOperationKind::Reserve,
            upload(700),
            item(701),
        );
        record_ok(&mut ledger, reserve, tick());
        let commit = upload_axes(
            next_uuid(),
            UploadSpaceOperationKind::Commit,
            upload(700),
            item(701),
        );
        record_ok(&mut ledger, commit, tick());
        // SpaceConfig Change cả Applied lẫn NoChangeRecorded.
        record_ok(&mut ledger, config_change_axes(next_uuid(), 2), tick());
        let mut no_change = config_change_axes(next_uuid(), 3);
        no_change.outcome = SpaceOperationRecordedOutcome::SpaceConfig(
            SpaceConfigurationRecordedOutcome::NoChangeRecorded,
        );
        record_ok(&mut ledger, no_change, tick());
        // Migration 9 kind trừ genesis, generation tăng từ 2.
        for (index, kind) in [
            SpaceCloudMigrationOperationKind::Begin,
            SpaceCloudMigrationOperationKind::Progress,
            SpaceCloudMigrationOperationKind::Verify,
            SpaceCloudMigrationOperationKind::Abort,
            SpaceCloudMigrationOperationKind::Commit,
            SpaceCloudMigrationOperationKind::ConfirmCleanup,
            SpaceCloudMigrationOperationKind::ObserveAuthorizationLost,
            SpaceCloudMigrationOperationKind::ObserveCopyExemptionExpiry,
            SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer,
        ]
        .into_iter()
        .enumerate()
        {
            record_ok(
                &mut ledger,
                migration_axes(next_uuid(), kind, index as u64 + 2),
                tick(),
            );
        }
        // Membership system departure mọi cause.
        for (index, cause) in [
            SystemDepartureCause::SpaceRecoveredAfterDeletion,
            SystemDepartureCause::OwnershipTransferCommitted,
            SystemDepartureCause::MemberAccountClosed,
            SystemDepartureCause::SpaceDeleted,
        ]
        .into_iter()
        .enumerate()
        {
            let mut axes = departure_axes(next_uuid(), index as u64 + 3);
            axes.kind = SpaceOperationKind::MembershipSystemDeparture(
                MembershipSpaceOperationKind::SystemDeparture { cause },
            );
            record_ok(&mut ledger, axes, tick());
        }
        // SpaceAudit purge.
        record_ok(&mut ledger, purge_axes(next_uuid(), 3), tick());
        record_ok(&mut ledger, purge_axes(next_uuid(), 9), tick());
    }

    #[test]
    fn negative_matrix_axes_and_sensitive_pairs_rejected_without_mutation() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(1_000);
        let base = lifecycle_axes(3_001, Life::RequestDelete, 1);
        record_ok(&mut ledger, base, at(1));
        let (sequence, generation) = (ledger.last_sequence(), ledger.generation());
        let mut uuid = 3_100_u128;
        let mut cases: Vec<Axes> = Vec::new();
        let mut push = |mut axes: Axes| {
            uuid += 1;
            axes.uuid = uuid;
            cases.push(axes);
        };
        // Lệch họ/kind, đích, actor, cặp, kết cục, generation.
        let mut axes = lifecycle_axes(0, Life::Recover, 2);
        axes.family = SpaceOperationFamily::Item;
        push(axes);
        let mut axes = lifecycle_axes(0, Life::Recover, 2);
        axes.target = SpaceOperationTarget::Space(other_space());
        push(axes);
        let mut axes = lifecycle_axes(0, Life::Recover, 2);
        axes.actor = None;
        push(axes);
        let mut axes = lifecycle_axes(0, Life::ObserveTime, 2);
        axes.actor = Some(owner());
        push(axes);
        let mut axes = lifecycle_axes(0, Life::MemberJoined, 2);
        axes.actor = Some(owner());
        push(axes);
        // Nhạy cảm trên kind không cặp (điểm mở).
        for kind in [
            Life::Recover,
            Life::ExtendSpace,
            Life::ClearSecurityLock,
            Life::ClearCloudLock,
            Life::ResolveOverLimit,
        ] {
            let mut axes = lifecycle_axes(0, kind, 2);
            axes.sensitive = Some(SensitiveAction::DeleteSpace { space: space() });
            push(axes);
        }
        // Thiếu cặp bắt buộc / đích cặp lệch.
        let mut axes = lifecycle_axes(0, Life::RequestDelete, 2);
        axes.sensitive = None;
        push(axes);
        let mut axes = lifecycle_axes(0, Life::RequestDelete, 2);
        axes.sensitive = Some(SensitiveAction::DeleteSpace {
            space: other_space(),
        });
        push(axes);
        let mut axes = lifecycle_axes(0, Life::ChangeDeleteMode, 2);
        axes.sensitive = Some(SensitiveAction::DeleteAccount);
        push(axes);
        let mut axes = lifecycle_axes(0, Life::BeginAccountClosureTransfer, 2);
        axes.sensitive = None;
        push(axes);
        let mut axes = lifecycle_axes(0, Life::CloseAccountDeleteSpace, 2);
        axes.sensitive = Some(SensitiveAction::DeleteSpace { space: space() });
        push(axes);
        // Recipient sai vai chuyển chủ.
        let mut axes = lifecycle_axes(0, Life::RequestTransfer, 2);
        axes.actor = Some(member());
        push(axes);
        let mut axes = lifecycle_axes(0, Life::BeginTransferCopy, 2);
        axes.actor = Some(owner());
        push(axes);
        let mut axes = lifecycle_axes(0, Life::CommitTransfer, 2);
        axes.sensitive = Some(SensitiveAction::TransferOwnership {
            space: space(),
            recipient: other(),
        });
        push(axes);
        // Mint NoChangeRecorded không ghi.
        let mut axes = lifecycle_axes(0, Life::ConfirmProviderDeletion, 2);
        axes.outcome = SpaceOperationRecordedOutcome::Lifecycle(
            LifecycleSpaceRecordedOutcome::NoChangeRecorded,
        );
        push(axes);
        // Kết cục họ khác / generation 0 vòng đời.
        let mut axes = lifecycle_axes(0, Life::Recover, 2);
        axes.outcome = SpaceOperationRecordedOutcome::Item(ItemSpaceRecordedOutcome::Applied);
        push(axes);
        push(lifecycle_axes(0, Life::Recover, 0));
        // Item: Ordinary thiếu cặp, withdraw/restore có cặp, mint có actor.
        let mut axes = item_axes(
            0,
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::Ordinary,
            },
            item(400),
            1,
        );
        axes.sensitive = None;
        push(axes);
        let mut axes = item_axes(
            0,
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::WithdrawOnLeave,
            },
            item(400),
            1,
        );
        axes.sensitive = Some(SensitiveAction::DeleteItem {
            space: space(),
            item: item(400),
        });
        push(axes);
        let mut axes = item_axes(0, ItemSpaceOperationKind::Restore, item(400), 1);
        axes.sensitive = Some(SensitiveAction::DeleteItem {
            space: space(),
            item: item(400),
        });
        push(axes);
        let mut axes = item_axes(0, ItemSpaceOperationKind::ObserveTime, item(400), 1);
        axes.actor = Some(owner());
        push(axes);
        // Upload: actor/generation exact theo trạng thái.
        let mut axes = upload_axes(0, UploadSpaceOperationKind::Reserve, upload(500), item(600));
        axes.actor = None;
        push(axes);
        let mut axes = upload_axes(0, UploadSpaceOperationKind::Reserve, upload(500), item(600));
        axes.generation = 1;
        push(axes);
        let mut axes = upload_axes(0, UploadSpaceOperationKind::Commit, upload(500), item(600));
        axes.generation = 2;
        push(axes);
        let mut axes = upload_axes(
            0,
            UploadSpaceOperationKind::ConfirmCleanup,
            upload(500),
            item(600),
        );
        axes.generation = 1;
        push(axes);
        let mut axes = upload_axes(
            0,
            UploadSpaceOperationKind::AbortBySystem,
            upload(500),
            item(600),
        );
        axes.actor = Some(member());
        push(axes);
        // Config: thiếu cặp, actor hệ thống, generation genesis cho Change.
        let mut axes = config_change_axes(0, 2);
        axes.sensitive = None;
        push(axes);
        let mut axes = config_change_axes(0, 2);
        axes.actor = None;
        push(axes);
        push(config_change_axes(0, 1));
        // Migration: actor hệ thống cho Progress, đích sai, generation 1.
        let mut axes = migration_axes(0, SpaceCloudMigrationOperationKind::Progress, 2);
        axes.actor = Some(owner());
        push(axes);
        let mut axes = migration_axes(0, SpaceCloudMigrationOperationKind::Begin, 2);
        axes.target = SpaceOperationTarget::Space(space());
        push(axes);
        push(migration_axes(
            0,
            SpaceCloudMigrationOperationKind::Begin,
            1,
        ));
        let mut axes = migration_axes(
            0,
            SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer,
            2,
        );
        axes.target = SpaceOperationTarget::MigrationOwnershipTransfer {
            old_owner: owner(),
            new_owner: owner(),
        };
        push(axes);
        // Membership departure có actor / generation dưới sàn 3
        // (genesis 1 + tham gia 2 + rời 3); audit purge có actor.
        let mut axes = departure_axes(0, 3);
        axes.actor = Some(owner());
        push(axes);
        push(departure_axes(0, 2));
        let mut axes = purge_axes(0, 3);
        axes.actor = Some(owner());
        push(axes);
        push(purge_axes(0, 2));
        // Genesis kind mới ngoài bundle.
        let mut axes = config_change_axes(0, 1);
        axes.kind = SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis);
        axes.sensitive = None;
        axes.outcome =
            SpaceOperationRecordedOutcome::SpaceConfig(SpaceConfigurationRecordedOutcome::Genesis);
        push(axes);
        push(migration_axes(
            0,
            SpaceCloudMigrationOperationKind::Genesis,
            1,
        ));

        for axes in cases {
            let result = ledger.record(axes.record_assertion(), at(2));
            assert_eq!(
                result.err(),
                Some(SpaceOperationLedgerError::InvalidMatrix),
                "kind {:?} phải bị từ chối ma trận",
                axes.kind
            );
            assert_unchanged(&ledger, sequence, generation);
        }
        // Space khẳng định lệch.
        let axes = lifecycle_axes(3_999, Life::Recover, 2);
        assert_eq!(
            ledger
                .record(axes.record_assertion_for(other_space()), at(2))
                .err(),
            Some(SpaceOperationLedgerError::InvalidMatrix)
        );
        assert_unchanged(&ledger, sequence, generation);
    }

    #[test]
    fn lookup_unseen_exact_conflict_every_axis_and_genesis() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(100);
        let axes = lifecycle_axes(4_001, Life::RequestTransfer, 1);
        assert_eq!(
            ledger.lookup(&axes.lookup_assertion()),
            SpaceOperationLookupOutcome::Unseen
        );
        record_ok(&mut ledger, axes, at(1));
        match ledger.lookup(&axes.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.sequence(), 3);
                assert_eq!(summary.operation_uuid(), Uuid::from_u128(4_001));
                assert_eq!(summary.family(), SpaceOperationFamily::Lifecycle);
                assert_eq!(summary.kind(), axes.kind);
                assert_eq!(summary.target(), axes.target);
                assert_eq!(summary.actor(), Some(owner()));
                assert_eq!(summary.sensitive_action(), axes.sensitive);
                assert_eq!(summary.outcome(), axes.outcome);
                assert_eq!(summary.resulting_generation(), 1);
                assert_eq!(summary.recorded_at(), at(1));
            }
            _ => panic!("phải ExactRetry"),
        }
        // Lệch từng trục ý định → Conflict.
        let mut variants = Vec::new();
        let mut variant = axes;
        variant.fingerprint = 99;
        variants.push(variant);
        let mut variant = axes;
        variant.actor = Some(other());
        variant.target = SpaceOperationTarget::LifecycleTransfer {
            space_id: space(),
            recipient: member(),
        };
        variants.push(variant);
        let mut variant = axes;
        variant.target = SpaceOperationTarget::LifecycleTransfer {
            space_id: space(),
            recipient: other(),
        };
        variant.sensitive = Some(SensitiveAction::TransferOwnership {
            space: space(),
            recipient: other(),
        });
        variants.push(variant);
        let mut variant = axes;
        variant.kind = SpaceOperationKind::Lifecycle(Life::CancelTransfer);
        variant.target = SpaceOperationTarget::Space(space());
        variant.sensitive = None;
        variants.push(variant);
        let mut variant = axes;
        variant.family = SpaceOperationFamily::Item;
        variants.push(variant);
        let mut variant = axes;
        variant.sensitive = None;
        variants.push(variant);
        let mut variant = axes;
        variant.uuid = 0;
        variants.push(variant);
        let mut variant = axes;
        variant.fingerprint = 0;
        variants.push(variant);
        for variant in variants {
            assert_eq!(
                ledger.lookup(&variant.lookup_assertion()),
                SpaceOperationLookupOutcome::Conflict
            );
        }
        assert_eq!(
            ledger.lookup(&axes.lookup_assertion_for(other_space())),
            SpaceOperationLookupOutcome::Conflict
        );
        // Genesis không exact (UUID chưa ghi / lệch fingerprint) → Conflict.
        let mut genesis = config_change_axes(4_002, 1);
        genesis.kind = SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis);
        genesis.sensitive = None;
        genesis.fingerprint = 11;
        assert_eq!(
            ledger.lookup(&genesis.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        genesis.uuid = 1001;
        genesis.fingerprint = 99;
        assert_eq!(
            ledger.lookup(&genesis.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        // Trục ngoài ma trận với UUID chưa ghi → Conflict, không Unseen.
        let mut invalid = lifecycle_axes(4_003, Life::Recover, 2);
        invalid.sensitive = Some(SensitiveAction::DeleteSpace { space: space() });
        assert_eq!(
            ledger.lookup(&invalid.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
    }

    #[test]
    fn idempotency_aba_cross_family_exact_rerecord_and_reserve_retry() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(100);
        let first = lifecycle_axes(5_001, Life::Recover, 1);
        record_ok(&mut ledger, first, at(1));
        let middle = config_change_axes(5_002, 2);
        record_ok(&mut ledger, middle, at(2));
        let (sequence, generation) = (ledger.last_sequence(), ledger.generation());
        // A-B-A: UUID cũ dùng lại chéo họ/kind, kể cả fingerprint giống.
        let mut reuse = item_axes(5_001, ItemSpaceOperationKind::Restore, item(400), 1);
        reuse.fingerprint = first.fingerprint;
        assert_eq!(
            ledger.lookup(&reuse.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        assert_eq!(
            ledger.record(reuse.record_assertion(), at(3)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        // Ghi lại exact mọi trục → AlreadyApplied, không hiệu ứng.
        assert_eq!(
            ledger.record(first.record_assertion(), at(3)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        // Lệch trục kết quả (outcome/generation) → xung đột.
        let mut diff_outcome = first;
        diff_outcome.outcome = SpaceOperationRecordedOutcome::Lifecycle(
            LifecycleSpaceRecordedOutcome::NoChangeRecorded,
        );
        assert_eq!(
            ledger.record(diff_outcome.record_assertion(), at(3)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        let mut diff_generation = first;
        diff_generation.generation = 7;
        assert_eq!(
            ledger
                .record(diff_generation.record_assertion(), at(3))
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        assert_unchanged(&ledger, sequence, generation);
        // Thử lại đặt chỗ upload exact/lệch.
        let reserve = upload_axes(
            5_003,
            UploadSpaceOperationKind::Reserve,
            upload(500),
            item(600),
        );
        assert_eq!(
            ledger.lookup(&reserve.lookup_assertion()),
            SpaceOperationLookupOutcome::Unseen
        );
        record_ok(&mut ledger, reserve, at(3));
        match ledger.lookup(&reserve.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.resulting_generation(), 0);
            }
            _ => panic!("reserve exact phải ExactRetry"),
        }
        let mut diff_reserve = reserve;
        diff_reserve.target = SpaceOperationTarget::Upload {
            upload_id: upload(500),
            item_id: item(601),
        };
        assert_eq!(
            ledger.lookup(&diff_reserve.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        assert_eq!(
            ledger.record(reserve.record_assertion(), at(4)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
    }

    #[test]
    fn failures_do_not_consume_uuid_except_recorded() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(4);
        // Lỗi cấu trúc: fingerprint 0, UUID nil.
        let mut axes = lifecycle_axes(6_001, Life::Recover, 1);
        axes.fingerprint = 0;
        assert_eq!(
            ledger.record(axes.record_assertion(), at(1)).err(),
            Some(SpaceOperationLedgerError::InvalidFingerprint)
        );
        axes.fingerprint = 21;
        record_ok(&mut ledger, axes, at(1));
        // Lỗi đồng hồ rồi sửa giờ ghi lại được.
        let axes = lifecycle_axes(6_002, Life::ExtendSpace, 2);
        assert_eq!(
            ledger.record(axes.record_assertion(), at(0)).err(),
            Some(SpaceOperationLedgerError::ClockRollback)
        );
        record_ok(&mut ledger, axes, at(1));
        // Đầy trần: ghi mới LedgerFull; UUID đó chưa tiêu hao —
        // lookup vẫn Unseen (sổ đầy không đổi tra cứu).
        assert_eq!(ledger.tracked_count(), 4);
        let axes = lifecycle_axes(6_003, Life::ResolveOverLimit, 3);
        assert_eq!(
            ledger.record(axes.record_assertion(), at(2)).err(),
            Some(SpaceOperationLedgerError::LedgerFull)
        );
        assert_eq!(
            ledger.lookup(&axes.lookup_assertion()),
            SpaceOperationLookupOutcome::Unseen
        );
    }

    #[test]
    fn source_generation_strict_per_instance_gaps_and_extremes() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(100);
        record_ok(
            &mut ledger,
            lifecycle_axes(7_001, Life::MemberJoined, 5),
            at(1),
        );
        // Trùng/lùi cùng instance lifecycle, kể cả đổi thành viên.
        let mut departed = lifecycle_axes(7_002, Life::MemberDeparted, 5);
        departed.target = SpaceOperationTarget::LifecycleMember {
            space_id: space(),
            member: other(),
        };
        assert_eq!(
            ledger.record(departed.record_assertion(), at(2)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        departed.generation = 4;
        assert_eq!(
            ledger.record(departed.record_assertion(), at(2)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        // Khoảng nhảy hợp lệ; đổi chủ sau commit cùng instance.
        departed.generation = 9;
        record_ok(&mut ledger, departed, at(2));
        let mut commit = lifecycle_axes(7_003, Life::CommitTransfer, 9);
        assert_eq!(
            ledger.record(commit.record_assertion(), at(3)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        commit.generation = 10;
        record_ok(&mut ledger, commit, at(3));
        // Instance khác (item/upload khác) cùng generation hợp lệ.
        record_ok(
            &mut ledger,
            item_axes(7_004, ItemSpaceOperationKind::Restore, item(400), 1),
            at(4),
        );
        record_ok(
            &mut ledger,
            item_axes(7_005, ItemSpaceOperationKind::Restore, item(401), 1),
            at(4),
        );
        // Cùng item trùng generation bị chặn.
        assert_eq!(
            ledger
                .record(
                    item_axes(7_006, ItemSpaceOperationKind::Restore, item(400), 1)
                        .record_assertion(),
                    at(4),
                )
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        // Membership luân chuyển thành viên cùng instance.
        record_ok(&mut ledger, departure_axes(7_007, 3), at(5));
        let mut second = departure_axes(7_008, 3);
        second.target = SpaceOperationTarget::MembershipDeparture { member: other() };
        assert_eq!(
            ledger.record(second.record_assertion(), at(5)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        // Cực trị u64::MAX không wrap: ghi được, mục sau cùng
        // instance xung đột, exact retry vẫn được.
        let extreme = purge_axes(7_009, u64::MAX);
        record_ok(&mut ledger, extreme, at(6));
        assert_eq!(
            ledger
                .record(purge_axes(7_010, u64::MAX).record_assertion(), at(6))
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger.record(extreme.record_assertion(), at(6)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        match ledger.lookup(&extreme.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.resulting_generation(), u64::MAX);
            }
            _ => panic!("exact cực trị phải ExactRetry"),
        }
    }

    #[test]
    fn ledger_generation_extreme_record_fails_closed_exact_retry_works() {
        // Dựng nội bộ trạng thái generation cực đại (không đạt được
        // qua rehydrate hợp lệ vì generation = sequence + 1 exact):
        // ghi mới tràn fail-closed không mutate, exact vẫn được.
        let mut ledger = genesis_ledger(100);
        ledger.entries[1].sequence = u64::MAX - 1;
        ledger.generation = u64::MAX;
        let axes = purge_axes(8_001, 3);
        assert_eq!(
            ledger.record(axes.record_assertion(), at(1)).err(),
            Some(SpaceOperationLedgerError::Overflow)
        );
        assert_eq!(ledger.generation(), u64::MAX);
        assert_eq!(ledger.tracked_count(), 2);
        let genesis = Axes {
            uuid: 1001,
            family: SpaceOperationFamily::SpaceConfig,
            kind: SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis),
            target: SpaceOperationTarget::Space(space()),
            actor: Some(owner()),
            sensitive: None,
            fingerprint: 11,
            outcome: SpaceOperationRecordedOutcome::SpaceConfig(
                SpaceConfigurationRecordedOutcome::Genesis,
            ),
            generation: 1,
        };
        assert_eq!(
            ledger.record(genesis.record_assertion(), at(1)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
    }

    #[test]
    fn cap_exact_full_blocks_new_but_lookup_and_exact_work_clock() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(3);
        let axes = lifecycle_axes(9_001, Life::Recover, 1);
        record_ok(&mut ledger, axes, at(10));
        assert_eq!(ledger.tracked_count(), 3);
        // Đầy exact: ghi mới LedgerFull, lookup/exact vẫn được.
        let new_axes = lifecycle_axes(9_002, Life::ExtendSpace, 2);
        assert_eq!(
            ledger.record(new_axes.record_assertion(), at(10)).err(),
            Some(SpaceOperationLedgerError::LedgerFull)
        );
        assert_eq!(
            ledger.lookup(&new_axes.lookup_assertion()),
            SpaceOperationLookupOutcome::Unseen
        );
        match ledger.lookup(&axes.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(_) => {}
            _ => panic!("exact khi đầy phải ExactRetry"),
        }
        assert_eq!(
            ledger.record(axes.record_assertion(), at(10)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        // Đồng hồ lùi chặn kể cả ghi lại exact; mốc cực trị ghi được.
        assert_eq!(
            ledger.record(axes.record_assertion(), at(9)).err(),
            Some(SpaceOperationLedgerError::ClockRollback)
        );
        let mut ledger = genesis_ledger(10);
        record_ok(
            &mut ledger,
            lifecycle_axes(9_003, Life::Recover, 1),
            UnixSeconds::new(i64::MAX),
        );
        assert_eq!(
            ledger
                .record(
                    lifecycle_axes(9_004, Life::ExtendSpace, 2).record_assertion(),
                    UnixSeconds::new(i64::MAX - 1),
                )
                .err(),
            Some(SpaceOperationLedgerError::ClockRollback)
        );
    }

    fn populated_ledger() -> SpaceOperationLedger {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(100);
        record_ok(
            &mut ledger,
            lifecycle_axes(10_001, Life::RequestDelete, 1),
            at(1),
        );
        record_ok(
            &mut ledger,
            item_axes(
                10_002,
                ItemSpaceOperationKind::RequestDeletion {
                    cause: ItemDeletionCause::Ordinary,
                },
                item(400),
                1,
            ),
            at(2),
        );
        record_ok(&mut ledger, config_change_axes(10_003, 2), at(3));
        record_ok(
            &mut ledger,
            migration_axes(10_004, SpaceCloudMigrationOperationKind::Begin, 2),
            at(4),
        );
        ledger
    }

    fn expected_binding(ledger: &SpaceOperationLedger) -> ExpectedSpaceOperationLedgerBinding {
        ExpectedSpaceOperationLedgerBinding {
            space_id: ledger.space_id(),
            policy: ledger.policy(),
            generation: ledger.generation(),
        }
    }

    #[test]
    fn rehydrate_round_trip_and_continue_recording() {
        use LifecycleSpaceOperationKind as Life;
        let ledger = populated_ledger();
        let expected = expected_binding(&ledger);
        let mut restored = SpaceOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(restored.space_id(), space());
        assert_eq!(restored.generation(), ledger.generation());
        assert_eq!(restored.last_sequence(), ledger.last_sequence());
        assert_eq!(restored.tracked_count(), ledger.tracked_count());
        record_ok(
            &mut restored,
            lifecycle_axes(10_005, Life::Recover, 2),
            at(5),
        );
        // Hàng rào lệch → SnapshotMismatch (space/chính sách/generation).
        for mutate in [
            |expected: &mut ExpectedSpaceOperationLedgerBinding| {
                expected.space_id = other_space();
            },
            |expected: &mut ExpectedSpaceOperationLedgerBinding| {
                expected.policy = policy(101);
            },
            |expected: &mut ExpectedSpaceOperationLedgerBinding| {
                expected.generation += 1;
            },
        ] {
            let mut expected = expected_binding(&ledger);
            mutate(&mut expected);
            assert_eq!(
                SpaceOperationLedger::rehydrate(ledger.to_record(), expected).err(),
                Some(SpaceOperationLedgerError::SnapshotMismatch)
            );
        }
    }

    #[test]
    fn rehydrate_tampered_records_fail_closed() {
        let ledger = populated_ledger();
        let cases: Vec<fn(&mut SpaceOperationLedgerRecord)> = vec![
            // Sequence đứt.
            |record| record.entries[2].sequence = 99,
            // UUID trùng / nil.
            |record| record.entries[2].operation_uuid = record.entries[1].operation_uuid,
            |record| record.entries[2].operation_uuid = Uuid::nil(),
            // Generation lệch exact.
            |record| record.generation += 1,
            // recorded_at lùi.
            |record| record.entries[3].recorded_at = at(0),
            // Fingerprint 0.
            |record| record.entries[2].fingerprint = fp(0),
            // Ma trận sai: nhạy cảm trên kind không cặp.
            |record| {
                record.entries[2].sensitive_action = Some(SensitiveAction::DeleteAccount);
            },
            // Actor sai ma trận.
            |record| record.entries[2].actor = None,
            // Kết cục sai họ.
            |record| {
                record.entries[2].outcome =
                    SpaceOperationRecordedOutcome::Item(ItemSpaceRecordedOutcome::Applied);
            },
            // Generation nguồn lùi cùng instance (config change gen 1).
            |record| record.entries[4].resulting_generation = 1,
            // Genesis sai thứ tự: hoán đổi hai mục đầu (sequence giữ).
            |record| {
                record.entries.swap(0, 1);
                record.entries[0].sequence = 1;
                record.entries[1].sequence = 2;
            },
            // Genesis sai chủ: actor mục 2 khác mục 1.
            |record| record.entries[1].actor = Some(member()),
            // Genesis sai generation.
            |record| record.entries[0].resulting_generation = 2,
            // Genesis lệch mốc.
            |record| record.entries[1].recorded_at = at(1),
            // Mục genesis thứ ba.
            |record| {
                record.entries[2].family = SpaceOperationFamily::SpaceConfig;
                record.entries[2].kind =
                    SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis);
                record.entries[2].target = SpaceOperationTarget::Space(space());
                record.entries[2].actor = Some(owner());
                record.entries[2].sensitive_action = None;
                record.entries[2].outcome = SpaceOperationRecordedOutcome::SpaceConfig(
                    SpaceConfigurationRecordedOutcome::Genesis,
                );
                record.entries[2].resulting_generation = 1;
            },
            // Số mục < 2.
            |record| {
                record.entries.truncate(1);
                record.generation = 2;
            },
            // Vượt trần lưu kèm.
            |record| record.policy = policy(3),
        ];
        for (case_index, tamper) in cases.into_iter().enumerate() {
            let mut record = ledger.to_record();
            tamper(&mut record);
            let expected = ExpectedSpaceOperationLedgerBinding {
                space_id: record.space_id,
                policy: record.policy,
                generation: record.generation,
            };
            assert_eq!(
                SpaceOperationLedger::rehydrate(record, expected).err(),
                Some(SpaceOperationLedgerError::InvalidRecord),
                "ca chế {case_index} phải fail-closed"
            );
        }
        // Hàng rào lệch thắng kiểm trần: SnapshotMismatch trước.
        let mut record = ledger.to_record();
        record.policy = policy(3);
        let mut expected = ExpectedSpaceOperationLedgerBinding {
            space_id: record.space_id,
            policy: record.policy,
            generation: record.generation,
        };
        expected.generation += 1;
        assert_eq!(
            SpaceOperationLedger::rehydrate(record, expected).err(),
            Some(SpaceOperationLedgerError::SnapshotMismatch)
        );
        // Chính sách 0 → InvalidPolicy.
        let mut record = ledger.to_record();
        record.policy = policy(0);
        let expected = ExpectedSpaceOperationLedgerBinding {
            space_id: record.space_id,
            policy: record.policy,
            generation: record.generation,
        };
        assert_eq!(
            SpaceOperationLedger::rehydrate(record, expected).err(),
            Some(SpaceOperationLedgerError::InvalidPolicy)
        );
    }

    #[test]
    fn mixed_family_chain_matches_independent_model_until_exact_cap() {
        // Chuỗi trộn xác định (LCG) nhiều họ/instance đối chiếu
        // model độc lập: sequence/generation/tracked, lookup exact
        // và xung đột, tới đầy exact.
        // Cap 62, reserve 3: chuỗi thường dừng ở 59.
        let cap = 62_u64;
        let ordinary_limit = cap - cap * 5 / 100;
        let mut ledger = genesis_ledger(cap);
        let mut model: HashMap<u128, Axes> = HashMap::new();
        let mut generations: HashMap<&'static str, u64> = HashMap::new();
        generations.insert("lifecycle", 0);
        generations.insert("config", 1);
        generations.insert("migration", 1);
        generations.insert("membership", 2);
        generations.insert("audit", 2);
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut next_rand = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        let mut uuid = 20_000_u128;
        let mut now = 0_i64;
        while ledger.tracked_count() < ordinary_limit {
            uuid += 1;
            now += 1;
            let axes = match next_rand() % 7 {
                0 => {
                    let generation = generations.get_mut("lifecycle").unwrap();
                    *generation += 1 + u64::from(next_rand() % 3);
                    lifecycle_axes(uuid, LifecycleSpaceOperationKind::Recover, *generation)
                }
                1 => item_axes(
                    uuid,
                    ItemSpaceOperationKind::Restore,
                    item(400 + u128::from(next_rand() % 5)),
                    1 + u64::from(next_rand() % 4),
                ),
                2 => {
                    // Upload mỗi lần instance mới: reserve gen 0.
                    let slot = uuid;
                    upload_axes(
                        uuid,
                        UploadSpaceOperationKind::Reserve,
                        upload(900 + slot),
                        item(950 + slot),
                    )
                }
                3 => {
                    let generation = generations.get_mut("config").unwrap();
                    *generation += 1;
                    config_change_axes(uuid, *generation)
                }
                4 => {
                    let generation = generations.get_mut("migration").unwrap();
                    *generation += 1;
                    migration_axes(
                        uuid,
                        SpaceCloudMigrationOperationKind::Progress,
                        *generation,
                    )
                }
                5 => {
                    let generation = generations.get_mut("membership").unwrap();
                    *generation += 1;
                    departure_axes(uuid, *generation)
                }
                _ => {
                    let generation = generations.get_mut("audit").unwrap();
                    *generation += 1;
                    purge_axes(uuid, *generation)
                }
            };
            // Item trùng instance+generation có thể xung đột generation
            // nguồn: model dự đoán bằng lịch sử đã ghi.
            let conflict = model.values().any(|previous| {
                previous.family == axes.family
                    && previous.target == axes.target
                    && axes.family == SpaceOperationFamily::Item
                    && axes.generation <= previous.generation
            });
            let result = ledger.record(axes.record_assertion(), at(now));
            if conflict {
                assert_eq!(
                    result.err(),
                    Some(SpaceOperationLedgerError::OperationConflict)
                );
                continue;
            }
            let sequence = ledger.last_sequence();
            assert_eq!(
                result.unwrap(),
                SpaceOperationLedgerOutcome::Applied {
                    effects: vec![SpaceOperationLedgerEffect::OperationRecorded { sequence }],
                }
            );
            model.insert(uuid, axes);
            assert_eq!(ledger.tracked_count(), sequence);
            assert_eq!(ledger.generation(), sequence + 1);
            match ledger.lookup(&axes.lookup_assertion()) {
                SpaceOperationLookupOutcome::ExactRetry(summary) => {
                    assert_eq!(summary.sequence(), sequence);
                    assert_eq!(summary.resulting_generation(), axes.generation);
                }
                _ => panic!("model exact phải ExactRetry"),
            }
        }
        assert_eq!(ledger.tracked_count(), ordinary_limit);
        // Đầy giới hạn thường: ghi thường mới chặn, mục model exact.
        let generation = generations["lifecycle"] + 1;
        assert_eq!(
            ledger
                .record(
                    lifecycle_axes(uuid + 1, LifecycleSpaceOperationKind::Recover, generation)
                        .record_assertion(),
                    at(100),
                )
                .err(),
            Some(SpaceOperationLedgerError::LedgerFull)
        );
        for axes in model.values() {
            match ledger.lookup(&axes.lookup_assertion()) {
                SpaceOperationLookupOutcome::ExactRetry(_) => {}
                _ => panic!("mục model phải còn exact khi đầy"),
            }
        }
    }

    #[test]
    fn debug_redacts_every_public_type_and_public_code_is_unique() {
        let ledger = populated_ledger();
        let axes = lifecycle_axes(10_001, LifecycleSpaceOperationKind::RequestDelete, 1);
        let rendered = [
            format!("{:?}", ledger),
            format!("{:?}", ledger.policy()),
            format!("{:?}", axes.family),
            format!("{:?}", axes.kind),
            format!("{:?}", axes.target),
            format!("{:?}", axes.outcome),
            format!("{:?}", axes.lookup_assertion()),
            format!("{:?}", axes.record_assertion()),
            format!("{:?}", SpaceOperationLookupOutcome::Unseen),
            format!(
                "{:?}",
                SpaceOperationLedgerEffect::OperationRecorded { sequence: 3 }
            ),
            format!("{:?}", SpaceOperationLedgerOutcome::AlreadyApplied),
            format!("{:?}", expected_binding(&ledger)),
            format!("{:?}", ledger.to_record()),
            format!("{:?}", ledger.to_record().entries[0]),
        ];
        for text in &rendered {
            assert!(text.ends_with("(..)"), "Debug phải che: {text}");
            assert!(!text.contains("30001") && !text.contains(&space().to_string()));
        }
        match ledger.lookup(&axes.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(
                    format!("{:?}", summary),
                    "RecordedSpaceOperationSummary(..)"
                );
            }
            _ => panic!("phải ExactRetry"),
        }
        for error in [
            SpaceOperationLedgerError::InvalidPolicy,
            SpaceOperationLedgerError::InvalidOperationId,
            SpaceOperationLedgerError::InvalidFingerprint,
            SpaceOperationLedgerError::ClockRollback,
            SpaceOperationLedgerError::InvalidMatrix,
            SpaceOperationLedgerError::OperationConflict,
            SpaceOperationLedgerError::LedgerFull,
            SpaceOperationLedgerError::Overflow,
            SpaceOperationLedgerError::SnapshotMismatch,
            SpaceOperationLedgerError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "space.operation_ledger_not_available");
            assert_eq!(format!("{error}"), "space operation ledger not available");
            assert_eq!(format!("{error:?}"), "SpaceOperationLedgerError(..)");
        }
    }

    #[test]
    fn security_poc_upload_instance_binding_transplant() {
        // Nguồn upload gắn bất biến upload_id -> item_id + actor
        // (reserve/commit/cancel cùng actor, doc upload): mục sau
        // cùng upload_id đổi item/actor là lịch sử bất khả thi,
        // ghi giả sẽ khóa commit thật theo generation nghiêm ngặt.
        let mut ledger = genesis_ledger(100);
        let reserve = upload_axes(
            30_001,
            UploadSpaceOperationKind::Reserve,
            upload(500),
            item(600),
        );
        record_ok(&mut ledger, reserve, at(1));
        let (sequence, generation) = (ledger.last_sequence(), ledger.generation());
        // Đổi item đích cùng upload_id.
        let mut transplant_item = upload_axes(
            30_002,
            UploadSpaceOperationKind::Commit,
            upload(500),
            item(601),
        );
        assert_eq!(
            ledger.lookup(&transplant_item.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        assert_eq!(
            ledger
                .record(transplant_item.record_assertion(), at(2))
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        // Đổi actor cùng upload_id/item.
        transplant_item.target = SpaceOperationTarget::Upload {
            upload_id: upload(500),
            item_id: item(600),
        };
        transplant_item.actor = Some(other());
        assert_eq!(
            ledger.lookup(&transplant_item.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        assert_eq!(
            ledger
                .record(transplant_item.record_assertion(), at(2))
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        assert_unchanged(&ledger, sequence, generation);
        // Commit thật vẫn ghi được sau hai lần transplant bị chặn.
        let commit = upload_axes(
            30_003,
            UploadSpaceOperationKind::Commit,
            upload(500),
            item(600),
        );
        record_ok(&mut ledger, commit, at(2));
        // Rehydrate: chế item/actor của mục commit -> fail-closed,
        // sổ không nhận lịch sử giả.
        for tamper_item in [true, false] {
            let mut record = ledger.to_record();
            let entry = record.entries.last_mut().unwrap();
            if tamper_item {
                entry.target = SpaceOperationTarget::Upload {
                    upload_id: upload(500),
                    item_id: item(601),
                };
            } else {
                entry.actor = Some(other());
            }
            let expected = ExpectedSpaceOperationLedgerBinding {
                space_id: record.space_id,
                policy: record.policy,
                generation: record.generation,
            };
            assert_eq!(
                SpaceOperationLedger::rehydrate(record, expected).err(),
                Some(SpaceOperationLedgerError::InvalidRecord)
            );
        }
    }

    #[test]
    fn security_poc_aba_transplant_sensitive_subsidiary_oracle() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(100);
        let first = lifecycle_axes(31_001, Life::Recover, 1);
        record_ok(&mut ledger, first, at(1));
        record_ok(&mut ledger, config_change_axes(31_002, 2), at(2));
        let (sequence, generation) = (ledger.last_sequence(), ledger.generation());
        // A-B-A chéo mọi họ, fingerprint giống hệt mục A.
        let mut reuses = vec![
            item_axes(31_001, ItemSpaceOperationKind::Restore, item(400), 1),
            upload_axes(
                31_001,
                UploadSpaceOperationKind::Reserve,
                upload(500),
                item(600),
            ),
            migration_axes(31_001, SpaceCloudMigrationOperationKind::Begin, 2),
            departure_axes(31_001, 3),
            purge_axes(31_001, 3),
            lifecycle_axes(31_001, Life::ExtendSpace, 2),
        ];
        for reuse in &mut reuses {
            reuse.fingerprint = first.fingerprint;
            assert_eq!(
                ledger.lookup(&reuse.lookup_assertion()),
                SpaceOperationLookupOutcome::Conflict
            );
            assert_eq!(
                ledger.record(reuse.record_assertion(), at(3)).err(),
                Some(SpaceOperationLedgerError::OperationConflict)
            );
        }
        // Transplant space khẳng định / đích space khác / actor.
        assert_eq!(
            ledger.lookup(&first.lookup_assertion_for(other_space())),
            SpaceOperationLookupOutcome::Conflict
        );
        let mut axes = lifecycle_axes(31_010, Life::Recover, 2);
        axes.target = SpaceOperationTarget::Space(other_space());
        assert_eq!(
            ledger.record(axes.record_assertion(), at(3)).err(),
            Some(SpaceOperationLedgerError::InvalidMatrix)
        );
        // Mạo danh cặp nhạy cảm: gắn sai/thiếu/tráo đích từng tổ hợp.
        let mut cases = Vec::new();
        let mut axes = lifecycle_axes(31_011, Life::Recover, 2);
        axes.sensitive = Some(SensitiveAction::DeleteAccount);
        cases.push(axes);
        let mut axes = lifecycle_axes(31_012, Life::RequestDelete, 2);
        axes.sensitive = Some(SensitiveAction::DeleteAccount);
        cases.push(axes);
        let mut axes = lifecycle_axes(31_013, Life::CloseAccountDeleteSpace, 2);
        axes.sensitive = Some(SensitiveAction::DeleteSpace { space: space() });
        cases.push(axes);
        let mut axes = lifecycle_axes(31_014, Life::BeginAccountClosureTransfer, 2);
        axes.sensitive = None;
        cases.push(axes);
        let mut axes = item_axes(31_015, ItemSpaceOperationKind::Restore, item(400), 1);
        axes.sensitive = Some(SensitiveAction::DeleteItem {
            space: space(),
            item: item(400),
        });
        cases.push(axes);
        let mut axes = config_change_axes(31_016, 3);
        axes.sensitive = Some(SensitiveAction::DeleteSpace { space: space() });
        cases.push(axes);
        // Vai recipient: RequestTransfer actor=recipient,
        // CommitTransfer actor != recipient.
        let mut axes = lifecycle_axes(31_017, Life::RequestTransfer, 2);
        axes.actor = Some(member());
        cases.push(axes);
        let mut axes = lifecycle_axes(31_018, Life::CommitTransfer, 2);
        axes.actor = Some(owner());
        cases.push(axes);
        for axes in cases {
            assert_eq!(
                ledger.lookup(&axes.lookup_assertion()),
                SpaceOperationLookupOutcome::Conflict
            );
            assert_eq!(
                ledger.record(axes.record_assertion(), at(3)).err(),
                Some(SpaceOperationLedgerError::InvalidMatrix)
            );
        }
        assert_unchanged(&ledger, sequence, generation);
        // Thao tác phụ trùng UUID với mục chính: MemberJoined rồi
        // Item withdraw / SystemDeparture cùng UUID đều xung đột.
        let joined = lifecycle_axes(31_020, Life::MemberJoined, 2);
        record_ok(&mut ledger, joined, at(3));
        let subsidiary = item_axes(
            31_020,
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::WithdrawOnLeave,
            },
            item(400),
            1,
        );
        assert_eq!(
            ledger.record(subsidiary.record_assertion(), at(4)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .record(departure_axes(31_020, 3).record_assertion(), at(4))
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        // Fingerprint 0 / UUID nil: lookup Conflict, record cấu trúc.
        let mut axes = lifecycle_axes(31_021, Life::ExtendSpace, 3);
        axes.fingerprint = 0;
        assert_eq!(
            ledger.lookup(&axes.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        assert_eq!(
            ledger.record(axes.record_assertion(), at(4)).err(),
            Some(SpaceOperationLedgerError::InvalidFingerprint)
        );
        axes.fingerprint = 21;
        axes.uuid = 0;
        assert_eq!(
            ledger.record(axes.record_assertion(), at(4)).err(),
            Some(SpaceOperationLedgerError::InvalidOperationId)
        );
    }

    #[test]
    fn security_poc_rehydrate_brick_full_order_and_clock_extremes() {
        use LifecycleSpaceOperationKind as Life;
        // Đầy exact: exact retry thắng trần, xung đột UUID/generation
        // thắng LedgerFull (thứ tự kiểm không rò trần trước xung đột).
        let mut ledger = genesis_ledger(3);
        let axes = lifecycle_axes(32_001, Life::Recover, 1);
        record_ok(&mut ledger, axes, at(1));
        assert_eq!(
            ledger.record(axes.record_assertion(), at(1)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        let mut conflict = axes;
        conflict.fingerprint = 99;
        assert_eq!(
            ledger.record(conflict.record_assertion(), at(1)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .record(
                    lifecycle_axes(32_002, Life::ExtendSpace, 1).record_assertion(),
                    at(1)
                )
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .record(
                    lifecycle_axes(32_003, Life::ExtendSpace, 2).record_assertion(),
                    at(1)
                )
                .err(),
            Some(SpaceOperationLedgerError::LedgerFull)
        );
        // Rehydrate chế: generation phồng/thấp so với count, sequence
        // lỗ/trùng, trần dưới count, genesis chủ lệch hai mục.
        let base = populated_ledger();
        let tampers: Vec<fn(&mut SpaceOperationLedgerRecord)> = vec![
            |record| record.generation = u64::MAX,
            |record| record.generation = 3,
            |record| record.entries[2].sequence = 2,
            |record| record.entries[2].sequence = 4,
            |record| record.policy = policy(2),
            |record| record.entries[0].actor = Some(other()),
            |record| record.entries[1].recorded_at = at(9),
            |record| record.entries[2].resulting_generation = u64::MAX,
        ];
        // Mục cuối generation phồng: instance lifecycle phồng không
        // tự nó bất khả thi (khoảng nhảy), nên ca cuối chỉ kiểm khi
        // nó làm mục sau cùng instance lùi — ở đây entries[2] là
        // lifecycle gen MAX và không mục lifecycle sau, rehydrate
        // phải nhận nhưng ghi lifecycle tiếp xung đột (không wrap).
        for (index, tamper) in tampers.into_iter().enumerate() {
            let mut record = base.to_record();
            tamper(&mut record);
            let expected = ExpectedSpaceOperationLedgerBinding {
                space_id: record.space_id,
                policy: record.policy,
                generation: record.generation,
            };
            let result = SpaceOperationLedger::rehydrate(record, expected);
            if index == 7 {
                let mut restored = result.unwrap();
                assert_eq!(
                    restored
                        .record(
                            lifecycle_axes(32_010, Life::Recover, u64::MAX).record_assertion(),
                            at(9),
                        )
                        .err(),
                    Some(SpaceOperationLedgerError::OperationConflict)
                );
            } else {
                assert_eq!(
                    result.err(),
                    Some(SpaceOperationLedgerError::InvalidRecord),
                    "ca chế {index}"
                );
            }
        }
        // Đồng hồ cực trị: genesis/ghi ở i64::MAX, exact vẫn được,
        // lùi 1 giây bị chặn; mốc âm cực trị ghi được.
        let mut ledger = genesis_ledger(10);
        let axes = lifecycle_axes(32_020, Life::Recover, 1);
        record_ok(&mut ledger, axes, UnixSeconds::new(i64::MAX));
        assert_eq!(
            ledger
                .record(axes.record_assertion(), UnixSeconds::new(i64::MAX))
                .unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            ledger
                .record(
                    lifecycle_axes(32_021, Life::ExtendSpace, 2).record_assertion(),
                    UnixSeconds::new(i64::MAX - 1),
                )
                .err(),
            Some(SpaceOperationLedgerError::ClockRollback)
        );
    }

    // ---- QA độc lập (qa_*): test biên bổ sung ngoài test Dev/
    // Reviewer/Security ở trên, chỉ dữ liệu giả. ----

    /// Mọi kind ghi được (trừ hai kind genesis) ở generation sàn
    /// exact, hợp lệ trên sổ genesis mới.
    fn qa_recordable_axes() -> Vec<Axes> {
        use LifecycleSpaceOperationKind as Life;
        let mut all = Vec::new();
        let mut uuid = 40_000_u128;
        let mut next = || {
            uuid += 1;
            uuid
        };
        for kind in [
            Life::RequestDelete,
            Life::Recover,
            Life::RequestTransfer,
            Life::CancelTransfer,
            Life::BeginTransferCopy,
            Life::CommitTransfer,
            Life::BeginAccountClosureTransfer,
            Life::CloseAccountDeleteSpace,
            Life::ObserveSpaceExpiry,
            Life::ExtendSpace,
            Life::ResolveOverLimit,
            Life::SetSecurityLock,
            Life::ClearSecurityLock,
            Life::SetCloudLock,
            Life::ClearCloudLock,
            Life::MemberJoined,
            Life::MemberDeparted,
            Life::ChangeDeleteMode,
            Life::ObserveTime,
            Life::ConfirmProviderDeletion,
            Life::ConfirmSourceDeletion,
        ] {
            all.push(lifecycle_axes(next(), kind, 1));
        }
        for kind in [
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::Ordinary,
            },
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::WithdrawOnLeave,
            },
            ItemSpaceOperationKind::Restore,
            ItemSpaceOperationKind::ObserveTime,
            ItemSpaceOperationKind::ConfirmProviderDeletion,
        ] {
            all.push(item_axes(next(), kind, item(400), 1));
        }
        for kind in [
            UploadSpaceOperationKind::Reserve,
            UploadSpaceOperationKind::Commit,
            UploadSpaceOperationKind::CancelByActor,
            UploadSpaceOperationKind::AbortBySystem,
            UploadSpaceOperationKind::ObserveTime,
            UploadSpaceOperationKind::ConfirmCleanup,
        ] {
            all.push(upload_axes(next(), kind, upload(500), item(600)));
        }
        all.push(config_change_axes(next(), 2));
        for kind in [
            SpaceCloudMigrationOperationKind::Begin,
            SpaceCloudMigrationOperationKind::Progress,
            SpaceCloudMigrationOperationKind::Verify,
            SpaceCloudMigrationOperationKind::Abort,
            SpaceCloudMigrationOperationKind::Commit,
            SpaceCloudMigrationOperationKind::ConfirmCleanup,
            SpaceCloudMigrationOperationKind::ObserveAuthorizationLost,
            SpaceCloudMigrationOperationKind::ObserveCopyExemptionExpiry,
            SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer,
        ] {
            all.push(migration_axes(next(), kind, 2));
        }
        all.push(departure_axes(next(), 3));
        all.push(purge_axes(next(), 3));
        all
    }

    fn qa_genesis_at(now: UnixSeconds, max: u64) -> SpaceOperationLedger {
        SpaceOperationLedger::create_genesis(
            space(),
            owner(),
            policy(max),
            Uuid::from_u128(1001),
            fp(11),
            Uuid::from_u128(1002),
            fp(12),
            id(200, CloudConnectionId::from_uuid),
            id(201, StorageConnectionId::from_uuid),
            now,
        )
        .unwrap()
        .0
    }

    fn qa_record_err(
        ledger: &mut SpaceOperationLedger,
        axes: Axes,
        now: UnixSeconds,
        expected: SpaceOperationLedgerError,
    ) {
        let (sequence, generation) = (ledger.last_sequence(), ledger.generation());
        assert_eq!(
            ledger.record(axes.record_assertion(), now).err(),
            Some(expected)
        );
        assert_unchanged(ledger, sequence, generation);
    }

    #[test]
    fn qa_actor_matrix_every_kind_none_owner_member_other() {
        use LifecycleSpaceOperationKind as Life;
        // Bảng actor kỳ vọng suy từ aggregate nguồn: kind người dùng
        // nhận mọi `Some` (sổ không sở hữu trục chủ hiện tại, trục
        // chủ nằm trong fingerprint), kind hệ thống/mint chỉ `None`,
        // chuyển chủ ràng vai recipient, migration Begin/Abort/
        // Commit cả hai đường chủ/hệ thống, ClearCloudLock cả hai.
        fn allowed(kind: SpaceOperationKind, actor: Option<AccountId>) -> bool {
            match kind {
                SpaceOperationKind::Lifecycle(Life::RequestTransfer) => {
                    actor.is_some() && actor != Some(member())
                }
                SpaceOperationKind::Lifecycle(Life::BeginTransferCopy | Life::CommitTransfer) => {
                    actor == Some(member())
                }
                SpaceOperationKind::Lifecycle(
                    Life::MemberJoined
                    | Life::MemberDeparted
                    | Life::ObserveSpaceExpiry
                    | Life::SetSecurityLock
                    | Life::SetCloudLock
                    | Life::ObserveTime
                    | Life::ConfirmProviderDeletion
                    | Life::ConfirmSourceDeletion,
                ) => actor.is_none(),
                SpaceOperationKind::Lifecycle(Life::ClearCloudLock) => true,
                SpaceOperationKind::Lifecycle(_) => actor.is_some(),
                SpaceOperationKind::Item(
                    ItemSpaceOperationKind::ObserveTime
                    | ItemSpaceOperationKind::ConfirmProviderDeletion,
                ) => actor.is_none(),
                SpaceOperationKind::Item(_) => actor.is_some(),
                SpaceOperationKind::Upload(
                    UploadSpaceOperationKind::AbortBySystem
                    | UploadSpaceOperationKind::ObserveTime
                    | UploadSpaceOperationKind::ConfirmCleanup,
                ) => actor.is_none(),
                SpaceOperationKind::Upload(_) => actor.is_some(),
                SpaceOperationKind::SpaceConfig(_) => actor.is_some(),
                SpaceOperationKind::SpaceCloudMigration(
                    SpaceCloudMigrationOperationKind::Begin
                    | SpaceCloudMigrationOperationKind::Abort
                    | SpaceCloudMigrationOperationKind::Commit,
                ) => true,
                SpaceOperationKind::SpaceCloudMigration(_) => actor.is_none(),
                SpaceOperationKind::MembershipSystemDeparture(_)
                | SpaceOperationKind::SpaceAudit(_) => actor.is_none(),
            }
        }
        for base in qa_recordable_axes() {
            for actor in [None, Some(owner()), Some(member()), Some(other())] {
                let mut axes = base;
                axes.actor = actor;
                let mut ledger = genesis_ledger(100);
                if allowed(base.kind, actor) {
                    assert_eq!(
                        ledger.lookup(&axes.lookup_assertion()),
                        SpaceOperationLookupOutcome::Unseen,
                        "lookup actor hợp lệ phải Unseen: {:?}",
                        base.kind.family()
                    );
                    record_ok(&mut ledger, axes, at(1));
                } else {
                    assert_eq!(
                        ledger.lookup(&axes.lookup_assertion()),
                        SpaceOperationLookupOutcome::Conflict,
                        "lookup actor ngoài ma trận phải Conflict"
                    );
                    qa_record_err(
                        &mut ledger,
                        axes,
                        at(1),
                        SpaceOperationLedgerError::InvalidMatrix,
                    );
                }
            }
        }
    }

    #[test]
    fn qa_sensitive_matrix_every_kind_only_prescribed_pair() {
        let variants = [
            None,
            Some(SensitiveAction::DeleteAccount),
            Some(SensitiveAction::DeleteSpace { space: space() }),
            Some(SensitiveAction::DeleteSpace {
                space: other_space(),
            }),
            Some(SensitiveAction::ChangeSpaceConfiguration { space: space() }),
            Some(SensitiveAction::ChangeSpaceConfiguration {
                space: other_space(),
            }),
            Some(SensitiveAction::DeleteItem {
                space: space(),
                item: item(400),
            }),
            Some(SensitiveAction::DeleteItem {
                space: space(),
                item: item(401),
            }),
            Some(SensitiveAction::DeleteItem {
                space: other_space(),
                item: item(400),
            }),
            Some(SensitiveAction::TransferOwnership {
                space: space(),
                recipient: member(),
            }),
            Some(SensitiveAction::TransferOwnership {
                space: space(),
                recipient: other(),
            }),
            Some(SensitiveAction::TransferOwnership {
                space: other_space(),
                recipient: member(),
            }),
            // Thu hồi thành viên thuộc sổ tài khoản, không kind nào
            // ở sổ space được mang cặp này.
            Some(SensitiveAction::RevokeMember {
                space: space(),
                member: member(),
            }),
        ];
        for base in qa_recordable_axes() {
            for sensitive in variants {
                let mut axes = base;
                axes.sensitive = sensitive;
                let mut ledger = genesis_ledger(100);
                if sensitive == base.sensitive {
                    assert_eq!(
                        ledger.lookup(&axes.lookup_assertion()),
                        SpaceOperationLookupOutcome::Unseen
                    );
                    record_ok(&mut ledger, axes, at(1));
                } else {
                    assert_eq!(
                        ledger.lookup(&axes.lookup_assertion()),
                        SpaceOperationLookupOutcome::Conflict
                    );
                    qa_record_err(
                        &mut ledger,
                        axes,
                        at(1),
                        SpaceOperationLedgerError::InvalidMatrix,
                    );
                }
            }
        }
    }

    #[test]
    fn qa_family_mismatch_and_target_shapes_every_kind() {
        let families = [
            SpaceOperationFamily::Lifecycle,
            SpaceOperationFamily::Item,
            SpaceOperationFamily::Upload,
            SpaceOperationFamily::SpaceConfig,
            SpaceOperationFamily::SpaceCloudMigration,
            SpaceOperationFamily::MembershipSystemDeparture,
            SpaceOperationFamily::SpaceAudit,
        ];
        for base in qa_recordable_axes() {
            for family in families {
                if family == base.kind.family() {
                    continue;
                }
                let mut axes = base;
                axes.family = family;
                let mut ledger = genesis_ledger(100);
                assert_eq!(
                    ledger.lookup(&axes.lookup_assertion()),
                    SpaceOperationLookupOutcome::Conflict
                );
                qa_record_err(
                    &mut ledger,
                    axes,
                    at(1),
                    SpaceOperationLedgerError::InvalidMatrix,
                );
            }
        }
        let targets = [
            SpaceOperationTarget::Space(space()),
            SpaceOperationTarget::Space(other_space()),
            SpaceOperationTarget::LifecycleTransfer {
                space_id: space(),
                recipient: member(),
            },
            SpaceOperationTarget::LifecycleTransfer {
                space_id: space(),
                recipient: other(),
            },
            SpaceOperationTarget::LifecycleTransfer {
                space_id: other_space(),
                recipient: member(),
            },
            SpaceOperationTarget::LifecycleMember {
                space_id: space(),
                member: member(),
            },
            SpaceOperationTarget::LifecycleMember {
                space_id: space(),
                member: other(),
            },
            SpaceOperationTarget::LifecycleMember {
                space_id: other_space(),
                member: member(),
            },
            SpaceOperationTarget::Item { item_id: item(400) },
            SpaceOperationTarget::Item { item_id: item(401) },
            SpaceOperationTarget::Upload {
                upload_id: upload(500),
                item_id: item(600),
            },
            SpaceOperationTarget::Upload {
                upload_id: upload(501),
                item_id: item(600),
            },
            SpaceOperationTarget::Upload {
                upload_id: upload(500),
                item_id: item(601),
            },
            SpaceOperationTarget::Migration {
                migration_id: migration(300),
            },
            SpaceOperationTarget::Migration {
                migration_id: migration(301),
            },
            SpaceOperationTarget::MigrationGenesis {
                cloud_connection_id: id(200, CloudConnectionId::from_uuid),
                storage_connection_id: id(201, StorageConnectionId::from_uuid),
            },
            SpaceOperationTarget::MigrationOwnershipTransfer {
                old_owner: owner(),
                new_owner: member(),
            },
            SpaceOperationTarget::MigrationOwnershipTransfer {
                old_owner: owner(),
                new_owner: other(),
            },
            SpaceOperationTarget::MigrationOwnershipTransfer {
                old_owner: member(),
                new_owner: member(),
            },
            SpaceOperationTarget::MembershipDeparture { member: member() },
            SpaceOperationTarget::MembershipDeparture { member: other() },
        ];
        // Đích hợp lệ ngoài đích gốc: instance khác cùng họ (item/
        // upload/migration/thành viên đích) trên sổ mới; đích phụ
        // lệch cặp nhạy cảm/vai recipient vẫn bị chặn.
        fn target_allowed(base: Axes, target: SpaceOperationTarget) -> bool {
            if target == base.target {
                return true;
            }
            match (base.kind, target) {
                (
                    SpaceOperationKind::Lifecycle(
                        LifecycleSpaceOperationKind::MemberJoined
                        | LifecycleSpaceOperationKind::MemberDeparted,
                    ),
                    SpaceOperationTarget::LifecycleMember {
                        space_id,
                        member: _,
                    },
                ) => space_id == space(),
                (SpaceOperationKind::Item(kind), SpaceOperationTarget::Item { .. }) => {
                    kind != ItemSpaceOperationKind::RequestDeletion {
                        cause: ItemDeletionCause::Ordinary,
                    }
                }
                (SpaceOperationKind::Upload(_), SpaceOperationTarget::Upload { .. }) => true,
                (
                    SpaceOperationKind::SpaceCloudMigration(
                        SpaceCloudMigrationOperationKind::Begin
                        | SpaceCloudMigrationOperationKind::Progress
                        | SpaceCloudMigrationOperationKind::Verify
                        | SpaceCloudMigrationOperationKind::Abort
                        | SpaceCloudMigrationOperationKind::Commit
                        | SpaceCloudMigrationOperationKind::ConfirmCleanup
                        | SpaceCloudMigrationOperationKind::ObserveAuthorizationLost
                        | SpaceCloudMigrationOperationKind::ObserveCopyExemptionExpiry,
                    ),
                    SpaceOperationTarget::Migration { .. },
                ) => true,
                (
                    SpaceOperationKind::SpaceCloudMigration(
                        SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer,
                    ),
                    SpaceOperationTarget::MigrationOwnershipTransfer {
                        old_owner,
                        new_owner,
                    },
                ) => old_owner != new_owner,
                (
                    SpaceOperationKind::MembershipSystemDeparture(_),
                    SpaceOperationTarget::MembershipDeparture { .. },
                ) => true,
                _ => false,
            }
        }
        for base in qa_recordable_axes() {
            for target in targets {
                let mut axes = base;
                axes.target = target;
                let mut ledger = genesis_ledger(100);
                if target_allowed(base, target) {
                    assert_eq!(
                        ledger.lookup(&axes.lookup_assertion()),
                        SpaceOperationLookupOutcome::Unseen
                    );
                    record_ok(&mut ledger, axes, at(1));
                } else {
                    assert_eq!(
                        ledger.lookup(&axes.lookup_assertion()),
                        SpaceOperationLookupOutcome::Conflict
                    );
                    qa_record_err(
                        &mut ledger,
                        axes,
                        at(1),
                        SpaceOperationLedgerError::InvalidMatrix,
                    );
                }
            }
        }
    }
    #[test]
    fn qa_outcome_matrix_every_kind_cross_family_and_no_change() {
        use LifecycleSpaceOperationKind as Life;
        let outcomes = [
            SpaceOperationRecordedOutcome::Lifecycle(LifecycleSpaceRecordedOutcome::Applied),
            SpaceOperationRecordedOutcome::Lifecycle(
                LifecycleSpaceRecordedOutcome::NoChangeRecorded,
            ),
            SpaceOperationRecordedOutcome::Item(ItemSpaceRecordedOutcome::Applied),
            SpaceOperationRecordedOutcome::Upload(UploadSpaceRecordedOutcome::Applied),
            SpaceOperationRecordedOutcome::SpaceConfig(SpaceConfigurationRecordedOutcome::Genesis),
            SpaceOperationRecordedOutcome::SpaceConfig(SpaceConfigurationRecordedOutcome::Applied),
            SpaceOperationRecordedOutcome::SpaceConfig(
                SpaceConfigurationRecordedOutcome::NoChangeRecorded,
            ),
            SpaceOperationRecordedOutcome::SpaceCloudMigration(
                SpaceCloudMigrationRecordedOutcome::Genesis,
            ),
            SpaceOperationRecordedOutcome::SpaceCloudMigration(
                SpaceCloudMigrationRecordedOutcome::Applied,
            ),
            SpaceOperationRecordedOutcome::MembershipSystemDeparture(
                MembershipSpaceRecordedOutcome::SystemDepartureRecorded,
            ),
            SpaceOperationRecordedOutcome::SpaceAudit(SpaceAuditSpaceRecordedOutcome::Applied),
        ];
        for base in qa_recordable_axes() {
            for outcome in outcomes {
                // NoChange có ghi phía nguồn chỉ vòng đời (trừ mint)
                // và đổi cấu hình; mọi kết cục khác chỉ đúng họ/kind.
                let allowed = outcome == base.outcome
                    || (matches!(
                        base.kind,
                        SpaceOperationKind::Lifecycle(kind)
                            if !matches!(
                                kind,
                                Life::ObserveTime
                                    | Life::ConfirmProviderDeletion
                                    | Life::ConfirmSourceDeletion
                            )
                    ) && outcome
                        == SpaceOperationRecordedOutcome::Lifecycle(
                            LifecycleSpaceRecordedOutcome::NoChangeRecorded,
                        ))
                    || (base.kind
                        == SpaceOperationKind::SpaceConfig(
                            SpaceConfigurationOperationKind::Change,
                        )
                        && outcome
                            == SpaceOperationRecordedOutcome::SpaceConfig(
                                SpaceConfigurationRecordedOutcome::NoChangeRecorded,
                            ));
                let mut axes = base;
                axes.outcome = outcome;
                let mut ledger = genesis_ledger(100);
                if allowed {
                    record_ok(&mut ledger, axes, at(1));
                } else {
                    qa_record_err(
                        &mut ledger,
                        axes,
                        at(1),
                        SpaceOperationLedgerError::InvalidMatrix,
                    );
                }
            }
        }
    }

    #[test]
    fn qa_generation_floor_and_exact_boundaries_every_kind() {
        for base in qa_recordable_axes() {
            let floor = base.generation;
            // Dưới sàn (upload Reserve sàn 0 không có dưới sàn).
            if floor > 0 {
                let mut axes = base;
                axes.generation = floor - 1;
                let mut ledger = genesis_ledger(100);
                qa_record_err(
                    &mut ledger,
                    axes,
                    at(1),
                    SpaceOperationLedgerError::InvalidMatrix,
                );
            }
            // Đúng sàn ghi được trên sổ genesis mới.
            let mut ledger = genesis_ledger(100);
            record_ok(&mut ledger, base, at(1));
            // Trên sàn: khoảng nhảy hợp lệ trừ upload exact theo
            // trạng thái nguồn (0/1/2) là ngoài ma trận.
            let mut axes = base;
            axes.generation = floor + 1;
            let mut ledger = genesis_ledger(100);
            if matches!(base.kind, SpaceOperationKind::Upload(_)) {
                qa_record_err(
                    &mut ledger,
                    axes,
                    at(1),
                    SpaceOperationLedgerError::InvalidMatrix,
                );
            } else {
                record_ok(&mut ledger, axes, at(1));
            }
            // Generation 0 ngoài upload Reserve đều ngoài ma trận.
            if floor > 0 {
                let mut axes = base;
                axes.generation = 0;
                let mut ledger = genesis_ledger(100);
                qa_record_err(
                    &mut ledger,
                    axes,
                    at(1),
                    SpaceOperationLedgerError::InvalidMatrix,
                );
            }
        }
    }

    /// PoC Security Bug Hunter: như sổ tài khoản,
    /// `record_limit` không được tràn ở cap cực trị.
    #[test]
    fn security_poc_record_limit_extreme_cap_no_overflow() {
        let ordinary = SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ExtendSpace);
        for cap in [0_u64, 19, 20, 99, 100, 101, 200_000, u64::MAX - 1, u64::MAX] {
            let expected = cap - u64::try_from(u128::from(cap) * 5 / 100).unwrap();
            assert_eq!(
                record_limit(
                    SpaceOperationLedgerPolicy {
                        max_tracked_entries: cap,
                    },
                    ordinary,
                ),
                expected,
                "cap={cap}"
            );
        }
    }

    #[test]
    fn emergency_lane_cap100_ordinary95_emergency100_retry_conflict_and_small_cap() {
        use LifecycleSpaceOperationKind as Life;
        let fill_to = |ledger: &mut SpaceOperationLedger, target: u64, base: u128| {
            while ledger.tracked_count() < target {
                let n = ledger.tracked_count();
                record_ok(
                    ledger,
                    lifecycle_axes(base + u128::from(n), Life::ExtendSpace, n),
                    at(1),
                );
            }
        };
        // Cap 100: thường dừng 95, khẩn cấp ghi tới 100, mục 101
        // LedgerFull không mutate; retry/xung đột khi đầy xét trước.
        let mut ledger = genesis_ledger(100);
        fill_to(&mut ledger, 95, 700_000);
        qa_record_err(
            &mut ledger,
            lifecycle_axes(800_000, Life::ExtendSpace, 200),
            at(1),
            SpaceOperationLedgerError::LedgerFull,
        );
        assert_eq!(ledger.tracked_count(), 95);
        record_ok(
            &mut ledger,
            lifecycle_axes(800_001, Life::RequestDelete, 201),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_axes(800_002, Life::CloseAccountDeleteSpace, 202),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_axes(800_003, Life::SetSecurityLock, 203),
            at(1),
        );
        record_ok(
            &mut ledger,
            item_axes(
                800_004,
                ItemSpaceOperationKind::RequestDeletion {
                    cause: ItemDeletionCause::Ordinary,
                },
                item(777),
                1,
            ),
            at(1),
        );
        let departure = departure_axes(800_005, 10);
        record_ok(&mut ledger, departure, at(1));
        assert_eq!(ledger.tracked_count(), 100);
        let generation = ledger.generation();
        qa_record_err(
            &mut ledger,
            item_axes(
                800_006,
                ItemSpaceOperationKind::RequestDeletion {
                    cause: ItemDeletionCause::WithdrawOnLeave,
                },
                item(778),
                1,
            ),
            at(1),
            SpaceOperationLedgerError::LedgerFull,
        );
        assert_eq!(ledger.tracked_count(), 100);
        assert_eq!(ledger.generation(), generation);
        assert_eq!(
            ledger.record(departure.record_assertion(), at(1)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        let mut conflict = departure;
        conflict.fingerprint = 99;
        qa_record_err(
            &mut ledger,
            conflict,
            at(1),
            SpaceOperationLedgerError::OperationConflict,
        );
        // Kind thường gần khẩn cấp đều bị chặn ở 95 trong khi khẩn
        // cấp vẫn ghi được (phân loại đúng năm nhóm).
        for ordinary in [
            lifecycle_axes(801_000, Life::Recover, 200),
            lifecycle_axes(801_001, Life::ClearSecurityLock, 200),
            lifecycle_axes(801_002, Life::ObserveSpaceExpiry, 200),
            item_axes(801_003, ItemSpaceOperationKind::Restore, item(779), 1),
            item_axes(801_004, ItemSpaceOperationKind::ObserveTime, item(780), 1),
            upload_axes(
                801_005,
                UploadSpaceOperationKind::Reserve,
                upload(781),
                item(782),
            ),
            config_change_axes(801_006, 200),
            migration_axes(801_007, SpaceCloudMigrationOperationKind::Begin, 200),
            purge_axes(801_008, 200),
        ] {
            let mut ledger = genesis_ledger(100);
            fill_to(&mut ledger, 95, 710_000);
            qa_record_err(
                &mut ledger,
                ordinary,
                at(1),
                SpaceOperationLedgerError::LedgerFull,
            );
            record_ok(
                &mut ledger,
                lifecycle_axes(801_100, Life::RequestDelete, 201),
                at(1),
            );
            assert_eq!(ledger.tracked_count(), 96);
        }
        // Cap 19: reserve 0, thường/khẩn cấp cùng dừng ở 19.
        let mut ledger = genesis_ledger(19);
        fill_to(&mut ledger, 19, 720_000);
        qa_record_err(
            &mut ledger,
            lifecycle_axes(802_000, Life::ExtendSpace, 200),
            at(1),
            SpaceOperationLedgerError::LedgerFull,
        );
        qa_record_err(
            &mut ledger,
            lifecycle_axes(802_001, Life::RequestDelete, 201),
            at(1),
            SpaceOperationLedgerError::LedgerFull,
        );
        // Cap 20: reserve 1, thường dừng 19, khẩn cấp tới 20.
        let mut ledger = genesis_ledger(20);
        fill_to(&mut ledger, 19, 730_000);
        qa_record_err(
            &mut ledger,
            lifecycle_axes(803_000, Life::ExtendSpace, 200),
            at(1),
            SpaceOperationLedgerError::LedgerFull,
        );
        record_ok(
            &mut ledger,
            lifecycle_axes(803_001, Life::RequestDelete, 201),
            at(1),
        );
        assert_eq!(ledger.tracked_count(), 20);
    }

    /// QA độc lập: ma trận cap quanh ngưỡng reserve qua `record`
    /// thật (không chỉ `record_limit`): thường dừng đúng
    /// `cap - floor(5% cap)`, khẩn cấp lấp đúng phần reserve tới
    /// `cap`, đầy hẳn thì cả hai làn `LedgerFull` không mutate,
    /// exact-retry/xung đột vẫn xét trước trần.
    #[test]
    fn qa_emergency_lane_cap_matrix_19_20_21_99_100_101_entry_point() {
        use LifecycleSpaceOperationKind as Life;
        let entries = |ledger: &SpaceOperationLedger| {
            ledger
                .to_record()
                .entries
                .into_iter()
                .map(|e| {
                    (
                        e.sequence,
                        e.operation_uuid,
                        e.family,
                        e.kind,
                        e.target,
                        e.sensitive_action,
                        e.fingerprint,
                        e.outcome,
                        e.resulting_generation,
                        e.recorded_at,
                        e.actor,
                    )
                })
                .collect::<Vec<_>>()
        };
        for (cap, ordinary_limit) in [
            (19_u64, 19_u64),
            (20, 19),
            (21, 20),
            (99, 95),
            (100, 95),
            (101, 96),
        ] {
            let base = 900_000_u128 + u128::from(cap) * 10_000;
            let mut ledger = genesis_ledger(cap);
            while ledger.tracked_count() < ordinary_limit {
                let n = ledger.tracked_count();
                record_ok(
                    &mut ledger,
                    lifecycle_axes(base + u128::from(n), Life::ExtendSpace, n),
                    at(1),
                );
            }
            let snapshot = entries(&ledger);
            ledger = SpaceOperationLedger::rehydrate(ledger.to_record(), expected_binding(&ledger))
                .unwrap();
            let generation = ledger.generation();
            assert_eq!(
                ledger
                    .record(
                        lifecycle_axes(base + 500, Life::ExtendSpace, 200).record_assertion(),
                        at(1)
                    )
                    .err(),
                Some(SpaceOperationLedgerError::LedgerFull),
                "cap={cap} thường phải dừng ở {ordinary_limit}"
            );
            assert_eq!(ledger.tracked_count(), ordinary_limit, "cap={cap}");
            assert_eq!(ledger.generation(), generation, "cap={cap}");
            assert_eq!(entries(&ledger), snapshot);
            // Khẩn cấp lấp đúng reserve (0 ở cap 19) tới cap.
            let mut last = None;
            while ledger.tracked_count() < cap {
                let n = ledger.tracked_count();
                let axes = lifecycle_axes(base + 600 + u128::from(n), Life::RequestDelete, 200 + n);
                record_ok(&mut ledger, axes, at(1));
                last = Some(axes);
            }
            assert_eq!(ledger.tracked_count(), cap, "cap={cap}");
            let snapshot = entries(&ledger);
            ledger = SpaceOperationLedger::rehydrate(ledger.to_record(), expected_binding(&ledger))
                .unwrap();
            let generation = ledger.generation();
            for (index, kind) in [Life::ExtendSpace, Life::RequestDelete]
                .into_iter()
                .enumerate()
            {
                assert_eq!(
                    ledger
                        .record(
                            lifecycle_axes(base + 900 + index as u128, kind, 400)
                                .record_assertion(),
                            at(1),
                        )
                        .err(),
                    Some(SpaceOperationLedgerError::LedgerFull),
                    "cap={cap} đầy hẳn kind={kind:?}"
                );
            }
            assert_eq!(ledger.tracked_count(), cap, "cap={cap}");
            assert_eq!(ledger.generation(), generation, "cap={cap}");
            if let Some(axes) = last {
                assert_eq!(
                    ledger.record(axes.record_assertion(), at(1)).unwrap(),
                    SpaceOperationLedgerOutcome::AlreadyApplied,
                    "cap={cap} retry khi đầy"
                );
                let mut conflict = axes;
                conflict.fingerprint = 99;
                qa_record_err(
                    &mut ledger,
                    conflict,
                    at(1),
                    SpaceOperationLedgerError::OperationConflict,
                );
            }
            assert_eq!(entries(&ledger), snapshot);
        }
    }

    #[test]
    fn qa_cap_two_exact_full_lookup_record_ordering_and_policy_migration() {
        use LifecycleSpaceOperationKind as Life;
        // Trần đúng 2: genesis đã đầy exact ngay từ đầu.
        let mut ledger = genesis_ledger(2);
        assert_eq!(ledger.tracked_count(), 2);
        assert_eq!(ledger.policy(), policy(2));
        let new_axes = lifecycle_axes(41_001, Life::Recover, 1);
        // Lookup không xét trần: unseen/exact/conflict như thường.
        assert_eq!(
            ledger.lookup(&new_axes.lookup_assertion()),
            SpaceOperationLookupOutcome::Unseen
        );
        let config_genesis = Axes {
            uuid: 1001,
            family: SpaceOperationFamily::SpaceConfig,
            kind: SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis),
            target: SpaceOperationTarget::Space(space()),
            actor: Some(owner()),
            sensitive: None,
            fingerprint: 11,
            outcome: SpaceOperationRecordedOutcome::SpaceConfig(
                SpaceConfigurationRecordedOutcome::Genesis,
            ),
            generation: 1,
        };
        assert!(matches!(
            ledger.lookup(&config_genesis.lookup_assertion()),
            SpaceOperationLookupOutcome::ExactRetry(summary) if summary.sequence() == 1
        ));
        // Ghi mới đầy trần; ghi lại exact genesis vẫn AlreadyApplied.
        qa_record_err(
            &mut ledger,
            new_axes,
            at(1),
            SpaceOperationLedgerError::LedgerFull,
        );
        assert_eq!(
            ledger
                .record(config_genesis.record_assertion(), at(1))
                .unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        // Thứ tự kiểm thắng trần: cấu trúc/đồng hồ/ma trận/xung đột
        // đều báo trước LedgerFull, không rò trạng thái đầy.
        let mut nil_uuid = new_axes;
        nil_uuid.uuid = 0;
        qa_record_err(
            &mut ledger,
            nil_uuid,
            at(1),
            SpaceOperationLedgerError::InvalidOperationId,
        );
        let mut zero_fp = new_axes;
        zero_fp.fingerprint = 0;
        qa_record_err(
            &mut ledger,
            zero_fp,
            at(1),
            SpaceOperationLedgerError::InvalidFingerprint,
        );
        qa_record_err(
            &mut ledger,
            new_axes,
            at(-1),
            SpaceOperationLedgerError::ClockRollback,
        );
        let mut invalid_actor = new_axes;
        invalid_actor.actor = None;
        qa_record_err(
            &mut ledger,
            invalid_actor,
            at(1),
            SpaceOperationLedgerError::InvalidMatrix,
        );
        let mut genesis_new = config_genesis;
        genesis_new.uuid = 41_002;
        qa_record_err(
            &mut ledger,
            genesis_new,
            at(1),
            SpaceOperationLedgerError::InvalidMatrix,
        );
        let mut dup_mutated = config_genesis;
        dup_mutated.fingerprint = 99;
        qa_record_err(
            &mut ledger,
            dup_mutated,
            at(1),
            SpaceOperationLedgerError::OperationConflict,
        );
        // Di trú trần qua rehydrate: nới 2 -> 3 ghi tiếp được đúng
        // một mục rồi đầy lại; thu hẹp dưới số mục fail-closed;
        // thu hẹp đúng số mục dựng được nhưng ghi mới LedgerFull.
        let mut record = ledger.to_record();
        record.policy = policy(3);
        let expected = ExpectedSpaceOperationLedgerBinding {
            space_id: record.space_id,
            policy: record.policy,
            generation: record.generation,
        };
        let mut migrated = SpaceOperationLedger::rehydrate(record, expected).unwrap();
        record_ok(&mut migrated, new_axes, at(1));
        qa_record_err(
            &mut migrated,
            lifecycle_axes(41_003, Life::ExtendSpace, 2),
            at(2),
            SpaceOperationLedgerError::LedgerFull,
        );
        let mut record = migrated.to_record();
        record.policy = policy(2);
        let expected = ExpectedSpaceOperationLedgerBinding {
            space_id: record.space_id,
            policy: record.policy,
            generation: record.generation,
        };
        assert_eq!(
            SpaceOperationLedger::rehydrate(record, expected).err(),
            Some(SpaceOperationLedgerError::InvalidRecord)
        );
        let mut record = migrated.to_record();
        record.policy = policy(3);
        let expected = ExpectedSpaceOperationLedgerBinding {
            space_id: record.space_id,
            policy: record.policy,
            generation: record.generation,
        };
        let mut exact_cap = SpaceOperationLedger::rehydrate(record, expected).unwrap();
        assert_eq!(
            exact_cap.lookup(&new_axes.lookup_assertion()),
            SpaceOperationLookupOutcome::ExactRetry(
                match exact_cap.lookup(&new_axes.lookup_assertion()) {
                    SpaceOperationLookupOutcome::ExactRetry(summary) => summary,
                    _ => panic!("exact retry khi đầy exact"),
                },
            )
        );
        qa_record_err(
            &mut exact_cap,
            lifecycle_axes(41_004, Life::ExtendSpace, 2),
            at(2),
            SpaceOperationLedgerError::LedgerFull,
        );
        // Trần đúng trần CTO không tràn/không tự chặn.
        let mut huge = genesis_ledger(200_000);
        record_ok(&mut huge, new_axes, at(1));
        assert_eq!(huge.policy().max_tracked_entries, 200_000);
    }

    #[test]
    fn qa_clock_boundaries_genesis_extremes_equal_timestamps() {
        use LifecycleSpaceOperationKind as Life;
        // Genesis ở mốc âm cực trị: ghi cùng mốc được, exact được.
        let mut ledger = qa_genesis_at(UnixSeconds::new(i64::MIN), 10);
        let axes = lifecycle_axes(42_001, Life::Recover, 1);
        record_ok(&mut ledger, axes, UnixSeconds::new(i64::MIN));
        assert_eq!(
            ledger
                .record(axes.record_assertion(), UnixSeconds::new(i64::MIN))
                .unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        // Genesis ở mốc dương cực trị: ghi mới cùng mốc được, lùi
        // một giây chặn cả ghi mới lẫn exact, lookup không xét giờ.
        let mut ledger = qa_genesis_at(UnixSeconds::new(i64::MAX), 10);
        record_ok(&mut ledger, axes, UnixSeconds::new(i64::MAX));
        qa_record_err(
            &mut ledger,
            lifecycle_axes(42_002, Life::ExtendSpace, 2),
            UnixSeconds::new(i64::MAX - 1),
            SpaceOperationLedgerError::ClockRollback,
        );
        qa_record_err(
            &mut ledger,
            axes,
            UnixSeconds::new(i64::MAX - 1),
            SpaceOperationLedgerError::ClockRollback,
        );
        assert!(matches!(
            ledger.lookup(&axes.lookup_assertion()),
            SpaceOperationLookupOutcome::ExactRetry(_)
        ));
        assert_eq!(
            ledger.lookup(&lifecycle_axes(42_003, Life::ExtendSpace, 2).lookup_assertion()),
            SpaceOperationLookupOutcome::Unseen
        );
        // Chuỗi dài cùng một mốc: đơn điệu không lùi cho phép bằng
        // nhau, rehydrate giữ nguyên.
        let mut ledger = genesis_ledger(100);
        for (index, kind) in [
            Life::Recover,
            Life::ExtendSpace,
            Life::ResolveOverLimit,
            Life::ClearSecurityLock,
            Life::ClearCloudLock,
        ]
        .into_iter()
        .enumerate()
        {
            record_ok(
                &mut ledger,
                lifecycle_axes(42_100 + index as u128, kind, index as u64 + 1),
                at(7),
            );
        }
        let expected = expected_binding(&ledger);
        let restored = SpaceOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(restored.tracked_count(), ledger.tracked_count());
        // Lùi đúng một giây dưới mốc genesis bị chặn, bằng mốc qua.
        let mut ledger = genesis_ledger(10);
        qa_record_err(
            &mut ledger,
            axes,
            at(-1),
            SpaceOperationLedgerError::ClockRollback,
        );
        record_ok(&mut ledger, axes, at(0));
    }

    #[test]
    fn qa_terminal_kinds_do_not_close_ledger_no_phase() {
        use LifecycleSpaceOperationKind as Life;
        // Không pha đóng: sau yêu cầu xóa, mint xác nhận xóa nguồn/
        // provider và đóng tài khoản từng space, mọi họ vẫn ghi
        // được (xác nhận xóa sau Deleted, purge, rời hệ thống...).
        let mut ledger = genesis_ledger(100);
        record_ok(
            &mut ledger,
            lifecycle_axes(43_001, Life::RequestDelete, 1),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_axes(43_002, Life::ObserveTime, 2),
            at(2),
        );
        record_ok(
            &mut ledger,
            lifecycle_axes(43_003, Life::ConfirmProviderDeletion, 3),
            at(3),
        );
        record_ok(
            &mut ledger,
            lifecycle_axes(43_004, Life::ConfirmSourceDeletion, 4),
            at(4),
        );
        record_ok(
            &mut ledger,
            item_axes(
                43_005,
                ItemSpaceOperationKind::ConfirmProviderDeletion,
                item(400),
                1,
            ),
            at(5),
        );
        record_ok(&mut ledger, purge_axes(43_006, 3), at(6));
        record_ok(&mut ledger, departure_axes(43_007, 3), at(7));
        record_ok(&mut ledger, config_change_axes(43_008, 2), at(8));
        record_ok(
            &mut ledger,
            migration_axes(
                43_009,
                SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer,
                2,
            ),
            at(9),
        );
        record_ok(
            &mut ledger,
            upload_axes(
                43_010,
                UploadSpaceOperationKind::Reserve,
                upload(500),
                item(600),
            ),
            at(10),
        );
        // Hai grant DeleteAccount từng space, UUID riêng, cùng cặp.
        record_ok(
            &mut ledger,
            lifecycle_axes(43_011, Life::BeginAccountClosureTransfer, 5),
            at(11),
        );
        record_ok(
            &mut ledger,
            lifecycle_axes(43_012, Life::CloseAccountDeleteSpace, 6),
            at(12),
        );
        // Mục cũ vẫn exact, tái dùng UUID terminal chéo họ xung đột.
        let terminal = lifecycle_axes(43_003, Life::ConfirmProviderDeletion, 3);
        assert!(matches!(
            ledger.lookup(&terminal.lookup_assertion()),
            SpaceOperationLookupOutcome::ExactRetry(summary) if summary.sequence() == 5
        ));
        qa_record_err(
            &mut ledger,
            purge_axes(43_003, 4),
            at(13),
            SpaceOperationLedgerError::OperationConflict,
        );
    }

    #[test]
    fn qa_genesis_lookup_record_mutations_and_uuid_swap() {
        let config_genesis = Axes {
            uuid: 1001,
            family: SpaceOperationFamily::SpaceConfig,
            kind: SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis),
            target: SpaceOperationTarget::Space(space()),
            actor: Some(owner()),
            sensitive: None,
            fingerprint: 11,
            outcome: SpaceOperationRecordedOutcome::SpaceConfig(
                SpaceConfigurationRecordedOutcome::Genesis,
            ),
            generation: 1,
        };
        let storage_genesis = Axes {
            uuid: 1002,
            family: SpaceOperationFamily::SpaceCloudMigration,
            kind: SpaceOperationKind::SpaceCloudMigration(
                SpaceCloudMigrationOperationKind::Genesis,
            ),
            target: SpaceOperationTarget::MigrationGenesis {
                cloud_connection_id: id(200, CloudConnectionId::from_uuid),
                storage_connection_id: id(201, StorageConnectionId::from_uuid),
            },
            actor: Some(owner()),
            sensitive: None,
            fingerprint: 12,
            outcome: SpaceOperationRecordedOutcome::SpaceCloudMigration(
                SpaceCloudMigrationRecordedOutcome::Genesis,
            ),
            generation: 1,
        };
        let mut ledger = genesis_ledger(100);
        for genesis in [config_genesis, storage_genesis] {
            assert_eq!(
                ledger.record(genesis.record_assertion(), at(1)).unwrap(),
                SpaceOperationLedgerOutcome::AlreadyApplied
            );
        }
        assert_unchanged(&ledger, 2, 3);
        // Lệch từng trục: lookup luôn Conflict; record phân biệt
        // ma trận (InvalidMatrix, kiểm trước trùng UUID) với lệch
        // trục ý định/kết quả trên UUID đã ghi (OperationConflict).
        let mut cases: Vec<(Axes, SpaceOperationLedgerError)> = Vec::new();
        let mut push = |axes: Axes, error: SpaceOperationLedgerError| cases.push((axes, error));
        let mut axes = config_genesis;
        axes.family = SpaceOperationFamily::Item;
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        let mut axes = config_genesis;
        axes.target = SpaceOperationTarget::Space(other_space());
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        let mut axes = config_genesis;
        axes.actor = None;
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        let mut axes = config_genesis;
        axes.actor = Some(other());
        push(axes, SpaceOperationLedgerError::OperationConflict);
        let mut axes = config_genesis;
        axes.sensitive = Some(SensitiveAction::ChangeSpaceConfiguration { space: space() });
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        let mut axes = config_genesis;
        axes.fingerprint = 99;
        push(axes, SpaceOperationLedgerError::OperationConflict);
        let mut axes = config_genesis;
        axes.outcome =
            SpaceOperationRecordedOutcome::SpaceConfig(SpaceConfigurationRecordedOutcome::Applied);
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        let mut axes = config_genesis;
        axes.generation = 2;
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        // Tráo UUID hai mục genesis cho nhau.
        let mut axes = config_genesis;
        axes.uuid = 1002;
        push(axes, SpaceOperationLedgerError::OperationConflict);
        let mut axes = storage_genesis;
        axes.uuid = 1001;
        push(axes, SpaceOperationLedgerError::OperationConflict);
        // Kind genesis với UUID mới: không bao giờ Unseen/ghi được.
        let mut axes = config_genesis;
        axes.uuid = 44_001;
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        let mut axes = storage_genesis;
        axes.uuid = 44_002;
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        // Kind thường mang UUID genesis đã ghi.
        push(
            config_change_axes(1001, 2),
            SpaceOperationLedgerError::OperationConflict,
        );
        push(
            migration_axes(1002, SpaceCloudMigrationOperationKind::Begin, 2),
            SpaceOperationLedgerError::OperationConflict,
        );
        let mut axes = storage_genesis;
        axes.target = SpaceOperationTarget::MigrationGenesis {
            cloud_connection_id: id(201, CloudConnectionId::from_uuid),
            storage_connection_id: id(200, StorageConnectionId::from_uuid),
        };
        push(axes, SpaceOperationLedgerError::OperationConflict);
        let mut axes = storage_genesis;
        axes.target = SpaceOperationTarget::Migration {
            migration_id: migration(300),
        };
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        let mut axes = storage_genesis;
        axes.sensitive = Some(SensitiveAction::DeleteAccount);
        push(axes, SpaceOperationLedgerError::InvalidMatrix);
        for (axes, error) in cases {
            // Lookup không trình trục kết quả: ca chỉ lệch outcome/
            // generation của genesis vẫn ExactRetry ở lookup, record
            // mới bị ma trận chặn; lệch trục ý định là Conflict.
            let intent_exact_genesis = [config_genesis, storage_genesis].iter().any(|genesis| {
                axes.uuid == genesis.uuid
                    && axes.family == genesis.family
                    && axes.kind == genesis.kind
                    && axes.target == genesis.target
                    && axes.actor == genesis.actor
                    && axes.sensitive == genesis.sensitive
                    && axes.fingerprint == genesis.fingerprint
            });
            let lookup = ledger.lookup(&axes.lookup_assertion());
            if intent_exact_genesis {
                assert!(matches!(lookup, SpaceOperationLookupOutcome::ExactRetry(_)));
            } else {
                assert_eq!(lookup, SpaceOperationLookupOutcome::Conflict);
            }
            qa_record_err(&mut ledger, axes, at(1), error);
        }
        // Space khẳng định lệch trên mục genesis exact: ma trận
        // thắng trùng UUID.
        assert_eq!(
            ledger
                .record(config_genesis.record_assertion_for(other_space()), at(1))
                .err(),
            Some(SpaceOperationLedgerError::InvalidMatrix)
        );
        assert_eq!(
            ledger.lookup(&config_genesis.lookup_assertion_for(other_space())),
            SpaceOperationLookupOutcome::Conflict
        );
    }
    #[test]
    fn qa_upload_lifecycle_chains_terminal_conflicts_and_gaps() {
        use UploadSpaceOperationKind as Up;
        let mut ledger = genesis_ledger(100);
        let mut uuid = 45_000_u128;
        let mut now = 0_i64;
        // Bốn chuỗi vòng đời upload đầy đủ trên instance riêng:
        // generation exact 0 -> 1 -> 2, actor người tải giữ nguyên
        // ở kind người dùng, kind hệ thống `None`.
        for (chain_index, terminal) in [
            Up::Commit,
            Up::CancelByActor,
            Up::AbortBySystem,
            Up::ObserveTime,
        ]
        .into_iter()
        .enumerate()
        {
            let upload_id = upload(500 + chain_index as u128);
            let item_id = item(600 + chain_index as u128);
            for kind in [Up::Reserve, terminal, Up::ConfirmCleanup] {
                uuid += 1;
                now += 1;
                record_ok(
                    &mut ledger,
                    upload_axes(uuid, kind, upload_id, item_id),
                    at(now),
                );
            }
        }
        // Sau terminal + cleanup: mọi kind nữa cùng instance đều
        // xung đột generation/binding, không ghi đè lịch sử.
        now += 1;
        for kind in [
            Up::Commit,
            Up::CancelByActor,
            Up::AbortBySystem,
            Up::ObserveTime,
        ] {
            uuid += 1;
            qa_record_err(
                &mut ledger,
                upload_axes(uuid, kind, upload(500), item(600)),
                at(now),
                SpaceOperationLedgerError::OperationConflict,
            );
        }
        uuid += 1;
        qa_record_err(
            &mut ledger,
            upload_axes(uuid, Up::ConfirmCleanup, upload(500), item(600)),
            at(now),
            SpaceOperationLedgerError::OperationConflict,
        );
        // Đặt chỗ lại cùng upload/item/actor, UUID mới: lookup
        // Unseen (tra cứu không xét generation) nhưng ghi xung đột
        // generation nghiêm ngặt; đổi actor thì lookup cũng Conflict
        // theo binding instance.
        uuid += 1;
        let reserve_again = upload_axes(uuid, Up::Reserve, upload(500), item(600));
        assert_eq!(
            ledger.lookup(&reserve_again.lookup_assertion()),
            SpaceOperationLookupOutcome::Unseen
        );
        qa_record_err(
            &mut ledger,
            reserve_again,
            at(now),
            SpaceOperationLedgerError::OperationConflict,
        );
        uuid += 1;
        let mut reserve_other_actor = upload_axes(uuid, Up::Reserve, upload(500), item(600));
        reserve_other_actor.actor = Some(other());
        assert_eq!(
            ledger.lookup(&reserve_other_actor.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        qa_record_err(
            &mut ledger,
            reserve_other_actor,
            at(now),
            SpaceOperationLedgerError::OperationConflict,
        );
        // Commit mạo danh bị chặn không khóa instance: abort hệ
        // thống + cleanup thật vẫn ghi được sau đó.
        uuid += 1;
        now += 1;
        record_ok(
            &mut ledger,
            upload_axes(uuid, Up::Reserve, upload(510), item(610)),
            at(now),
        );
        uuid += 1;
        let mut forged_commit = upload_axes(uuid, Up::Commit, upload(510), item(610));
        forged_commit.actor = Some(other());
        assert_eq!(
            ledger.lookup(&forged_commit.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        qa_record_err(
            &mut ledger,
            forged_commit,
            at(now),
            SpaceOperationLedgerError::OperationConflict,
        );
        // Kind hệ thống đổi item cùng upload cũng xung đột binding.
        uuid += 1;
        let wrong_item_observe = upload_axes(uuid, Up::ObserveTime, upload(510), item(611));
        assert_eq!(
            ledger.lookup(&wrong_item_observe.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        qa_record_err(
            &mut ledger,
            wrong_item_observe,
            at(now),
            SpaceOperationLedgerError::OperationConflict,
        );
        uuid += 1;
        now += 1;
        record_ok(
            &mut ledger,
            upload_axes(uuid, Up::AbortBySystem, upload(510), item(610)),
            at(now),
        );
        uuid += 1;
        now += 1;
        record_ok(
            &mut ledger,
            upload_axes(uuid, Up::ConfirmCleanup, upload(510), item(610)),
            at(now),
        );
        // Khoảng nhảy generation được phép theo brief (mục trung
        // gian có thể đã ghi trước di trú sổ): cleanup/commit trên
        // instance chưa có mục đặt chỗ vẫn ghi được, generation
        // exact theo trạng thái vẫn bắt buộc.
        uuid += 1;
        now += 1;
        record_ok(
            &mut ledger,
            upload_axes(uuid, Up::ConfirmCleanup, upload(520), item(620)),
            at(now),
        );
        uuid += 1;
        now += 1;
        record_ok(
            &mut ledger,
            upload_axes(uuid, Up::Commit, upload(521), item(621)),
            at(now),
        );
    }

    #[test]
    fn qa_source_generation_gaps_extremes_per_instance() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(100);
        let mut now = 0_i64;
        let mut tick = || {
            now += 1;
            at(now)
        };
        // Vòng đời nhảy 1 -> MAX-1 -> MAX, không wrap; mục sau cùng
        // instance xung đột, exact ở MAX vẫn AlreadyApplied.
        record_ok(
            &mut ledger,
            lifecycle_axes(46_001, Life::Recover, 1),
            tick(),
        );
        record_ok(
            &mut ledger,
            lifecycle_axes(46_002, Life::ExtendSpace, u64::MAX - 1),
            tick(),
        );
        let extreme = lifecycle_axes(46_003, Life::ResolveOverLimit, u64::MAX);
        record_ok(&mut ledger, extreme, tick());
        qa_record_err(
            &mut ledger,
            lifecycle_axes(46_004, Life::ClearSecurityLock, u64::MAX),
            tick(),
            SpaceOperationLedgerError::OperationConflict,
        );
        assert_eq!(
            ledger.record(extreme.record_assertion(), at(3)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        assert!(matches!(
            ledger.lookup(&extreme.lookup_assertion()),
            SpaceOperationLookupOutcome::ExactRetry(summary)
                if summary.resulting_generation() == u64::MAX
        ));
        // Instance khác không bị cực trị của vòng đời khóa: cấu
        // hình nhảy thẳng MAX, migration vẫn đi từ sàn, item khác
        // instance độc lập, departure/purge cực trị riêng.
        record_ok(&mut ledger, config_change_axes(46_005, u64::MAX), tick());
        qa_record_err(
            &mut ledger,
            config_change_axes(46_006, u64::MAX),
            tick(),
            SpaceOperationLedgerError::OperationConflict,
        );
        record_ok(
            &mut ledger,
            migration_axes(46_007, SpaceCloudMigrationOperationKind::Begin, 2),
            tick(),
        );
        record_ok(
            &mut ledger,
            migration_axes(46_008, SpaceCloudMigrationOperationKind::Progress, u64::MAX),
            tick(),
        );
        qa_record_err(
            &mut ledger,
            migration_axes(46_009, SpaceCloudMigrationOperationKind::Verify, u64::MAX),
            tick(),
            SpaceOperationLedgerError::OperationConflict,
        );
        record_ok(
            &mut ledger,
            item_axes(
                46_010,
                ItemSpaceOperationKind::RequestDeletion {
                    cause: ItemDeletionCause::Ordinary,
                },
                item(400),
                u64::MAX,
            ),
            tick(),
        );
        record_ok(
            &mut ledger,
            item_axes(46_011, ItemSpaceOperationKind::Restore, item(401), 1),
            tick(),
        );
        qa_record_err(
            &mut ledger,
            item_axes(46_012, ItemSpaceOperationKind::Restore, item(400), u64::MAX),
            tick(),
            SpaceOperationLedgerError::OperationConflict,
        );
        record_ok(&mut ledger, departure_axes(46_013, u64::MAX), tick());
        let mut second_departure = departure_axes(46_014, u64::MAX);
        second_departure.target = SpaceOperationTarget::MembershipDeparture { member: other() };
        qa_record_err(
            &mut ledger,
            second_departure,
            tick(),
            SpaceOperationLedgerError::OperationConflict,
        );
        record_ok(&mut ledger, purge_axes(46_015, u64::MAX), tick());
        qa_record_err(
            &mut ledger,
            purge_axes(46_016, u64::MAX),
            tick(),
            SpaceOperationLedgerError::OperationConflict,
        );
        // Rehydrate giữ cực trị, ghi tiếp instance mới được, cùng
        // instance cực trị vẫn xung đột không wrap.
        let expected = expected_binding(&ledger);
        let mut restored = SpaceOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        qa_record_err(
            &mut restored,
            lifecycle_axes(46_017, Life::Recover, u64::MAX),
            at(100),
            SpaceOperationLedgerError::OperationConflict,
        );
        record_ok(
            &mut restored,
            item_axes(46_018, ItemSpaceOperationKind::Restore, item(402), 1),
            at(100),
        );
    }

    #[test]
    fn qa_lookup_record_mutations_after_long_intervening_chain() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(200);
        let first = lifecycle_axes(47_001, Life::RequestTransfer, 1);
        record_ok(&mut ledger, first, at(1));
        // 56 mục trung gian trộn họ sau mục A.
        let (mut lifecycle_gen, mut config_gen, mut migration_gen) = (1_u64, 1_u64, 1_u64);
        let (mut membership_gen, mut audit_gen) = (2_u64, 2_u64);
        for index in 0..56_u128 {
            let uuid = 47_100 + index;
            let now = at(2 + index as i64);
            match index % 7 {
                0 => {
                    lifecycle_gen += 1;
                    record_ok(
                        &mut ledger,
                        lifecycle_axes(uuid, Life::ExtendSpace, lifecycle_gen),
                        now,
                    );
                }
                1 => {
                    record_ok(
                        &mut ledger,
                        item_axes(
                            uuid,
                            ItemSpaceOperationKind::Restore,
                            item(1_000 + index),
                            1,
                        ),
                        now,
                    );
                }
                2 => {
                    record_ok(
                        &mut ledger,
                        upload_axes(
                            uuid,
                            UploadSpaceOperationKind::Reserve,
                            upload(2_000 + index),
                            item(3_000 + index),
                        ),
                        now,
                    );
                }
                3 => {
                    config_gen += 1;
                    record_ok(&mut ledger, config_change_axes(uuid, config_gen), now);
                }
                4 => {
                    migration_gen += 1;
                    record_ok(
                        &mut ledger,
                        migration_axes(
                            uuid,
                            SpaceCloudMigrationOperationKind::Progress,
                            migration_gen,
                        ),
                        now,
                    );
                }
                5 => {
                    membership_gen += 1;
                    record_ok(&mut ledger, departure_axes(uuid, membership_gen), now);
                }
                _ => {
                    audit_gen += 1;
                    record_ok(&mut ledger, purge_axes(uuid, audit_gen), now);
                }
            }
        }
        let last_now = at(100);
        // A-B-...-A exact: tóm tắt nguyên trục, ghi lại không hiệu
        // ứng, lookup không xét trục kết quả.
        match ledger.lookup(&first.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.sequence(), 3);
                assert_eq!(summary.operation_uuid(), Uuid::from_u128(47_001));
                assert_eq!(summary.family(), SpaceOperationFamily::Lifecycle);
                assert_eq!(summary.kind(), first.kind);
                assert_eq!(summary.target(), first.target);
                assert_eq!(summary.actor(), Some(owner()));
                assert_eq!(summary.sensitive_action(), first.sensitive);
                assert_eq!(summary.outcome(), first.outcome);
                assert_eq!(summary.resulting_generation(), 1);
                assert_eq!(summary.recorded_at(), at(1));
            }
            _ => panic!("exact retry sau chuỗi dài"),
        }
        assert_eq!(
            ledger.record(first.record_assertion(), last_now).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        // Lệch từng trục của A sau chuỗi dài.
        let mut cases: Vec<(Axes, SpaceOperationLedgerError)> = Vec::new();
        let mut axes = first;
        axes.fingerprint = 99;
        cases.push((axes, SpaceOperationLedgerError::OperationConflict));
        let mut axes = first;
        axes.actor = Some(other());
        cases.push((axes, SpaceOperationLedgerError::OperationConflict));
        let mut axes = first;
        axes.actor = Some(member());
        cases.push((axes, SpaceOperationLedgerError::InvalidMatrix));
        let mut axes = first;
        axes.actor = None;
        cases.push((axes, SpaceOperationLedgerError::InvalidMatrix));
        let mut axes = first;
        axes.target = SpaceOperationTarget::LifecycleTransfer {
            space_id: space(),
            recipient: other(),
        };
        axes.sensitive = Some(SensitiveAction::TransferOwnership {
            space: space(),
            recipient: other(),
        });
        cases.push((axes, SpaceOperationLedgerError::OperationConflict));
        let mut axes = lifecycle_axes(47_001, Life::BeginTransferCopy, 1);
        axes.fingerprint = first.fingerprint;
        cases.push((axes, SpaceOperationLedgerError::OperationConflict));
        let mut axes = first;
        axes.family = SpaceOperationFamily::Item;
        cases.push((axes, SpaceOperationLedgerError::InvalidMatrix));
        let mut axes = first;
        axes.sensitive = None;
        cases.push((axes, SpaceOperationLedgerError::InvalidMatrix));
        let mut axes = first;
        axes.outcome = SpaceOperationRecordedOutcome::Lifecycle(
            LifecycleSpaceRecordedOutcome::NoChangeRecorded,
        );
        cases.push((axes, SpaceOperationLedgerError::OperationConflict));
        let mut axes = first;
        axes.generation = 2;
        cases.push((axes, SpaceOperationLedgerError::OperationConflict));
        for (axes, error) in cases {
            // Trục kết quả (outcome/generation) không vào lookup:
            // hai ca cuối lookup vẫn exact theo trục ý định.
            let lookup = ledger.lookup(&axes.lookup_assertion());
            if axes.outcome != first.outcome || axes.generation != first.generation {
                assert!(matches!(lookup, SpaceOperationLookupOutcome::ExactRetry(_)));
            } else {
                assert_eq!(lookup, SpaceOperationLookupOutcome::Conflict);
            }
            qa_record_err(&mut ledger, axes, last_now, error);
        }
        assert_eq!(
            ledger
                .record(first.record_assertion_for(other_space()), last_now)
                .err(),
            Some(SpaceOperationLedgerError::InvalidMatrix)
        );
        // Unseen hợp lệ / ngoài ma trận / genesis trên sổ dài.
        assert_eq!(
            ledger.lookup(
                &lifecycle_axes(47_900, Life::Recover, lifecycle_gen + 1).lookup_assertion()
            ),
            SpaceOperationLookupOutcome::Unseen
        );
        let mut invalid = lifecycle_axes(47_901, Life::Recover, lifecycle_gen + 1);
        invalid.actor = None;
        assert_eq!(
            ledger.lookup(&invalid.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
    }

    #[test]
    fn qa_fingerprint_and_uuid_byte_boundaries() {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(100);
        // Fingerprint chỉ một byte cuối khác 0 là hợp lệ; lệch đúng
        // một byte đầu/cuối là xung đột, không so mờ.
        let mut sparse = [0_u8; 32];
        sparse[31] = 1;
        let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
            space(),
            Uuid::from_u128(u128::MAX),
            SpaceOperationFamily::Lifecycle,
            SpaceOperationKind::Lifecycle(Life::Recover),
            SpaceOperationTarget::Space(space()),
            Some(owner()),
            None,
            OperationIntentFingerprint::from_bytes(sparse),
            SpaceOperationRecordedOutcome::Lifecycle(LifecycleSpaceRecordedOutcome::Applied),
            1,
        );
        assert!(matches!(
            ledger.record(assertion, at(1)).unwrap(),
            SpaceOperationLedgerOutcome::Applied { .. }
        ));
        for mutated in [
            {
                let mut bytes = sparse;
                bytes[31] = 2;
                bytes
            },
            {
                let mut bytes = sparse;
                bytes[0] = 1;
                bytes
            },
        ] {
            let lookup = SpaceOperationLookupAssertion::from_server_verification(
                space(),
                Uuid::from_u128(u128::MAX),
                SpaceOperationFamily::Lifecycle,
                SpaceOperationKind::Lifecycle(Life::Recover),
                SpaceOperationTarget::Space(space()),
                Some(owner()),
                None,
                OperationIntentFingerprint::from_bytes(mutated),
            );
            assert_eq!(
                ledger.lookup(&lookup),
                SpaceOperationLookupOutcome::Conflict
            );
        }
        let exact_lookup = SpaceOperationLookupAssertion::from_server_verification(
            space(),
            Uuid::from_u128(u128::MAX),
            SpaceOperationFamily::Lifecycle,
            SpaceOperationKind::Lifecycle(Life::Recover),
            SpaceOperationTarget::Space(space()),
            Some(owner()),
            None,
            OperationIntentFingerprint::from_bytes(sparse),
        );
        assert!(matches!(
            ledger.lookup(&exact_lookup),
            SpaceOperationLookupOutcome::ExactRetry(summary)
                if summary.operation_uuid() == Uuid::from_u128(u128::MAX)
        ));
        // UUID nhỏ nhất khác nil cũng ghi/tra được.
        let tiny = purge_axes(1, 3);
        record_ok(&mut ledger, tiny, at(2));
        assert!(matches!(
            ledger.lookup(&tiny.lookup_assertion()),
            SpaceOperationLookupOutcome::ExactRetry(_)
        ));
    }

    fn qa_rich_ledger() -> SpaceOperationLedger {
        use LifecycleSpaceOperationKind as Life;
        let mut ledger = genesis_ledger(100);
        record_ok(
            &mut ledger,
            lifecycle_axes(50_001, Life::RequestDelete, 1),
            at(1),
        );
        record_ok(
            &mut ledger,
            item_axes(
                50_002,
                ItemSpaceOperationKind::RequestDeletion {
                    cause: ItemDeletionCause::Ordinary,
                },
                item(400),
                1,
            ),
            at(2),
        );
        record_ok(&mut ledger, config_change_axes(50_003, 2), at(3));
        record_ok(
            &mut ledger,
            migration_axes(50_004, SpaceCloudMigrationOperationKind::Begin, 2),
            at(4),
        );
        record_ok(&mut ledger, departure_axes(50_005, 3), at(5));
        record_ok(&mut ledger, purge_axes(50_006, 3), at(6));
        record_ok(
            &mut ledger,
            upload_axes(
                50_007,
                UploadSpaceOperationKind::Reserve,
                upload(500),
                item(600),
            ),
            at(7),
        );
        record_ok(
            &mut ledger,
            upload_axes(
                50_008,
                UploadSpaceOperationKind::Commit,
                upload(500),
                item(600),
            ),
            at(8),
        );
        ledger
    }

    #[test]
    fn qa_rehydrate_tamper_every_axis_and_precedence() {
        use LifecycleSpaceOperationKind as Life;
        let base = qa_rich_ledger();
        assert_eq!(base.tracked_count(), 10);
        assert_eq!(base.generation(), 11);
        // Chế từng trục từng họ: mọi ca fail-closed InvalidRecord
        // khi hàng rào kỳ vọng khớp header bản ghi đã chế.
        let tampers: Vec<fn(&mut SpaceOperationLedgerRecord)> = vec![
            |record| record.entries[2].family = SpaceOperationFamily::Item,
            |record| {
                record.entries[2].kind = SpaceOperationKind::Lifecycle(Life::Recover);
            },
            |record| record.entries[2].target = SpaceOperationTarget::Space(other_space()),
            |record| record.entries[2].actor = None,
            |record| record.entries[2].sensitive_action = None,
            |record| {
                record.entries[2].sensitive_action = Some(SensitiveAction::DeleteSpace {
                    space: other_space(),
                });
            },
            |record| {
                record.entries[2].outcome = SpaceOperationRecordedOutcome::SpaceConfig(
                    SpaceConfigurationRecordedOutcome::Applied,
                );
            },
            |record| record.entries[2].resulting_generation = 0,
            |record| record.entries[3].target = SpaceOperationTarget::Item { item_id: item(401) },
            |record| {
                record.entries[3].sensitive_action = Some(SensitiveAction::DeleteItem {
                    space: space(),
                    item: item(401),
                });
            },
            |record| record.entries[3].actor = None,
            |record| record.entries[4].resulting_generation = 1,
            |record| {
                record.entries[4].outcome = SpaceOperationRecordedOutcome::SpaceConfig(
                    SpaceConfigurationRecordedOutcome::Genesis,
                );
            },
            |record| record.entries[4].actor = None,
            |record| record.entries[5].resulting_generation = 1,
            |record| {
                record.entries[5].kind = SpaceOperationKind::SpaceCloudMigration(
                    SpaceCloudMigrationOperationKind::Progress,
                );
            },
            |record| record.entries[5].target = SpaceOperationTarget::Space(space()),
            |record| record.entries[6].actor = Some(owner()),
            |record| record.entries[6].resulting_generation = 2,
            |record| record.entries[6].target = SpaceOperationTarget::Space(space()),
            |record| record.entries[7].actor = Some(owner()),
            |record| record.entries[7].resulting_generation = 2,
            |record| {
                record.entries[7].outcome =
                    SpaceOperationRecordedOutcome::Item(ItemSpaceRecordedOutcome::Applied);
            },
            |record| record.entries[8].resulting_generation = 1,
            |record| record.entries[9].resulting_generation = 2,
            |record| record.entries[9].actor = Some(other()),
            |record| {
                record.entries[9].target = SpaceOperationTarget::Upload {
                    upload_id: upload(500),
                    item_id: item(601),
                };
            },
            |record| record.entries[4].fingerprint = fp(0),
            |record| record.entries[4].recorded_at = at(1),
            |record| record.entries[4].recorded_at = at(100),
            |record| record.entries[4].sequence = 0,
            |record| record.entries[4].sequence = 6,
            |record| record.entries[4].sequence = 99,
            |record| record.entries[4].operation_uuid = Uuid::nil(),
            |record| record.entries[4].operation_uuid = Uuid::from_u128(1001),
            |record| record.entries[4].operation_uuid = Uuid::from_u128(50_004),
            |record| record.entries[0].actor = Some(other()),
            |record| record.entries[1].actor = Some(other()),
            |record| record.entries[0].recorded_at = at(-1),
            |record| record.entries[1].recorded_at = at(1),
            |record| record.entries[0].target = SpaceOperationTarget::Space(other_space()),
            |record| {
                record.entries[1].target = SpaceOperationTarget::Migration {
                    migration_id: migration(300),
                };
            },
            |record| {
                record.entries[0].kind =
                    SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Change);
            },
            |record| {
                record.entries[1].kind = SpaceOperationKind::SpaceCloudMigration(
                    SpaceCloudMigrationOperationKind::Begin,
                );
            },
            |record| {
                let first_kind = record.entries[0].kind;
                record.entries[0].kind = record.entries[1].kind;
                record.entries[1].kind = first_kind;
            },
            |record| record.entries.truncate(1),
            |record| record.entries.clear(),
            |record| record.entries.truncate(9),
            |record| record.generation = 0,
            |record| record.generation = 10,
            |record| record.generation = 12,
            |record| record.generation = u64::MAX,
            |record| record.policy = policy(9),
            |record| record.policy = policy(2),
            |record| record.space_id = other_space(),
        ];
        for (index, tamper) in tampers.into_iter().enumerate() {
            let mut record = base.to_record();
            tamper(&mut record);
            let expected = ExpectedSpaceOperationLedgerBinding {
                space_id: record.space_id,
                policy: record.policy,
                generation: record.generation,
            };
            assert_eq!(
                SpaceOperationLedger::rehydrate(record, expected).err(),
                Some(SpaceOperationLedgerError::InvalidRecord),
                "ca chế trục {index} phải fail-closed"
            );
        }
        // Thứ tự ưu tiên: chính sách 0 thắng lệch hàng rào; lệch
        // hàng rào thắng chế mục/trần.
        let mut record = base.to_record();
        record.policy = policy(0);
        record.entries[2].actor = None;
        let expected = ExpectedSpaceOperationLedgerBinding {
            space_id: other_space(),
            policy: policy(100),
            generation: 999,
        };
        assert_eq!(
            SpaceOperationLedger::rehydrate(record, expected).err(),
            Some(SpaceOperationLedgerError::InvalidPolicy)
        );
        let mut record = base.to_record();
        record.policy = policy(2);
        record.entries[2].actor = None;
        let expected = ExpectedSpaceOperationLedgerBinding {
            space_id: record.space_id,
            policy: policy(100),
            generation: record.generation,
        };
        assert_eq!(
            SpaceOperationLedger::rehydrate(record, expected).err(),
            Some(SpaceOperationLedgerError::SnapshotMismatch)
        );
        // Chế trong phạm vi ma trận/trục mờ phải được nhận: sổ
        // không tự suy chủ hiện tại, fingerprint mờ so-bằng, đích
        // instance khác nhất quán, khoảng nhảy ở mục cuối instance.
        let accepted: Vec<fn(&mut SpaceOperationLedgerRecord)> = vec![
            |record| record.entries[4].fingerprint = fp(77),
            |record| record.entries[4].actor = Some(other()),
            |record| record.entries[2].actor = Some(other()),
            |record| record.entries[5].actor = None,
            |record| {
                record.entries[5].target = SpaceOperationTarget::Migration {
                    migration_id: migration(301),
                };
            },
            |record| {
                record.entries[6].target =
                    SpaceOperationTarget::MembershipDeparture { member: other() };
            },
            |record| {
                record.entries[9].kind =
                    SpaceOperationKind::Upload(UploadSpaceOperationKind::CancelByActor);
            },
            |record| record.entries[7].resulting_generation = 999,
            |record| record.entries[9].recorded_at = at(1000),
            |record| {
                record.entries[3].target = SpaceOperationTarget::Item { item_id: item(401) };
                record.entries[3].sensitive_action = Some(SensitiveAction::DeleteItem {
                    space: space(),
                    item: item(401),
                });
            },
        ];
        for (index, tamper) in accepted.into_iter().enumerate() {
            let mut record = base.to_record();
            tamper(&mut record);
            let expected = ExpectedSpaceOperationLedgerBinding {
                space_id: record.space_id,
                policy: record.policy,
                generation: record.generation,
            };
            let restored = SpaceOperationLedger::rehydrate(record, expected)
                .unwrap_or_else(|_| panic!("ca chế hợp lệ {index} phải được nhận"));
            assert_eq!(restored.tracked_count(), 10);
            assert_eq!(restored.generation(), 11);
        }
    }

    #[test]
    fn qa_long_mixed_chain_independent_model_with_injected_failures() {
        use LifecycleSpaceOperationKind as Life;
        // Sinh trước chuỗi thao tác hợp lệ trộn họ bằng LCG xác
        // định; model độc lập theo dõi sequence/generation/trần và
        // dự đoán kết cục cả lỗi tiêm (exact trùng, lệch trục, stale
        // generation, đồng hồ lùi) tới đầy exact.
        let cap = 160_u64;
        let lifecycle_kinds = [
            Life::RequestDelete,
            Life::Recover,
            Life::RequestTransfer,
            Life::CancelTransfer,
            Life::BeginTransferCopy,
            Life::CommitTransfer,
            Life::BeginAccountClosureTransfer,
            Life::CloseAccountDeleteSpace,
            Life::ObserveSpaceExpiry,
            Life::ExtendSpace,
            Life::ResolveOverLimit,
            Life::SetSecurityLock,
            Life::ClearSecurityLock,
            Life::SetCloudLock,
            Life::ClearCloudLock,
            Life::MemberJoined,
            Life::MemberDeparted,
            Life::ChangeDeleteMode,
            Life::ObserveTime,
            Life::ConfirmProviderDeletion,
            Life::ConfirmSourceDeletion,
        ];
        let item_kinds = [
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::Ordinary,
            },
            ItemSpaceOperationKind::RequestDeletion {
                cause: ItemDeletionCause::WithdrawOnLeave,
            },
            ItemSpaceOperationKind::Restore,
            ItemSpaceOperationKind::ObserveTime,
            ItemSpaceOperationKind::ConfirmProviderDeletion,
        ];
        let migration_kinds = [
            SpaceCloudMigrationOperationKind::Begin,
            SpaceCloudMigrationOperationKind::Progress,
            SpaceCloudMigrationOperationKind::Verify,
            SpaceCloudMigrationOperationKind::Abort,
            SpaceCloudMigrationOperationKind::Commit,
            SpaceCloudMigrationOperationKind::ConfirmCleanup,
            SpaceCloudMigrationOperationKind::ObserveAuthorizationLost,
            SpaceCloudMigrationOperationKind::ObserveCopyExemptionExpiry,
            SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer,
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next_rand = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let (mut lifecycle_gen, mut config_gen, mut migration_gen) = (0_u64, 1_u64, 1_u64);
        let (mut membership_gen, mut audit_gen) = (2_u64, 2_u64);
        let (mut lifecycle_at, mut item_at, mut migration_at) = (0_usize, 0_usize, 0_usize);
        let mut planned: Vec<Axes> = Vec::new();
        for index in 0..220_u128 {
            let uuid = 60_000 + index;
            let axes = match next_rand() % 7 {
                0 => {
                    lifecycle_gen += 1 + next_rand() % 3;
                    let kind = lifecycle_kinds[lifecycle_at % lifecycle_kinds.len()];
                    lifecycle_at += 1;
                    lifecycle_axes(uuid, kind, lifecycle_gen)
                }
                1 => {
                    let kind = item_kinds[item_at % item_kinds.len()];
                    item_at += 1;
                    item_axes(uuid, kind, item(10_000 + index), 1 + next_rand() % 5)
                }
                2 => upload_axes(
                    uuid,
                    UploadSpaceOperationKind::Reserve,
                    upload(20_000 + index),
                    item(30_000 + index),
                ),
                3 => {
                    config_gen += 1 + next_rand() % 3;
                    config_change_axes(uuid, config_gen)
                }
                4 => {
                    migration_gen += 1 + next_rand() % 3;
                    let kind = migration_kinds[migration_at % migration_kinds.len()];
                    migration_at += 1;
                    migration_axes(uuid, kind, migration_gen)
                }
                5 => {
                    membership_gen += 1 + next_rand() % 3;
                    departure_axes(uuid, membership_gen)
                }
                _ => {
                    audit_gen += 1 + next_rand() % 3;
                    purge_axes(uuid, audit_gen)
                }
            };
            planned.push(axes);
        }
        let mut ledger = genesis_ledger(cap);
        let mut model: Vec<(Axes, u64)> = Vec::new();
        let mut attempt = 0_u64;
        let mut last_now = at(0);
        for axes in &planned {
            if ledger.tracked_count() >= cap - cap * 5 / 100 {
                break;
            }
            attempt += 1;
            let now = at(attempt as i64);
            // Lỗi tiêm theo chu kỳ, model dự đoán exact kết cục và
            // không mutate; UUID lỗi không bị tiêu hao.
            if attempt.is_multiple_of(17) && !model.is_empty() {
                let (recorded, sequence) = model[(attempt as usize) % model.len()];
                assert_eq!(
                    ledger.record(recorded.record_assertion(), now).unwrap(),
                    SpaceOperationLedgerOutcome::AlreadyApplied
                );
                assert!(matches!(
                    ledger.lookup(&recorded.lookup_assertion()),
                    SpaceOperationLookupOutcome::ExactRetry(summary)
                        if summary.sequence() == sequence
                ));
            } else if attempt.is_multiple_of(23) && !model.is_empty() {
                let (mut mutated, _) = model[(attempt as usize) % model.len()];
                mutated.fingerprint = if mutated.fingerprint == 99 { 98 } else { 99 };
                qa_record_err(
                    &mut ledger,
                    mutated,
                    now,
                    SpaceOperationLedgerError::OperationConflict,
                );
                assert_eq!(
                    ledger.lookup(&mutated.lookup_assertion()),
                    SpaceOperationLookupOutcome::Conflict
                );
            } else if attempt.is_multiple_of(29) {
                // Stale generation cùng instance vòng đời: lookup
                // Unseen nhưng ghi xung đột (nếu đã có mục vòng đời).
                if let Some((recorded, _)) = model
                    .iter()
                    .find(|(axes, _)| axes.family == SpaceOperationFamily::Lifecycle)
                {
                    let stale = lifecycle_axes(
                        69_000 + attempt as u128,
                        Life::Recover,
                        recorded.generation,
                    );
                    assert_eq!(
                        ledger.lookup(&stale.lookup_assertion()),
                        SpaceOperationLookupOutcome::Unseen
                    );
                    qa_record_err(
                        &mut ledger,
                        stale,
                        now,
                        SpaceOperationLedgerError::OperationConflict,
                    );
                }
            } else if attempt.is_multiple_of(31) {
                // Đồng hồ lùi chặn trước mọi kiểm khác; sửa giờ ghi
                // lại cùng UUID ở bước hợp lệ ngay dưới.
                let rollback = UnixSeconds::new(last_now.get() - 1);
                qa_record_err(
                    &mut ledger,
                    *axes,
                    rollback,
                    SpaceOperationLedgerError::ClockRollback,
                );
            }
            let sequence = record_ok(&mut ledger, *axes, now);
            assert_eq!(sequence, ledger.tracked_count());
            assert_eq!(ledger.generation(), sequence + 1);
            model.push((*axes, sequence));
            last_now = now;
        }
        assert_eq!(ledger.tracked_count(), cap - cap * 5 / 100);
        assert_eq!(model.len() as u64, cap - cap * 5 / 100 - 2);
        // Đầy exact: thao tác hợp lệ tiếp theo trong kế hoạch bị
        // LedgerFull, lookup vẫn Unseen; mọi mục model exact.
        let overflow_axes = lifecycle_axes(69_999, Life::Recover, 10_000);
        assert_eq!(
            ledger.lookup(&overflow_axes.lookup_assertion()),
            SpaceOperationLookupOutcome::Unseen
        );
        qa_record_err(
            &mut ledger,
            overflow_axes,
            at(1_000),
            SpaceOperationLedgerError::LedgerFull,
        );
        for (axes, sequence) in &model {
            assert!(matches!(
                ledger.lookup(&axes.lookup_assertion()),
                SpaceOperationLookupOutcome::ExactRetry(summary)
                    if summary.sequence() == *sequence
                        && summary.resulting_generation() == axes.generation
            ));
        }
        // Rehydrate sổ đầy: exact/conflict/full giữ nguyên.
        let expected = expected_binding(&ledger);
        let mut restored = SpaceOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(restored.tracked_count(), cap - cap * 5 / 100);
        for (axes, sequence) in &model {
            assert!(matches!(
                restored.lookup(&axes.lookup_assertion()),
                SpaceOperationLookupOutcome::ExactRetry(summary)
                    if summary.sequence() == *sequence
            ));
        }
        let (first_axes, _) = model[0];
        assert_eq!(
            restored
                .record(first_axes.record_assertion(), at(1_001))
                .unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        qa_record_err(
            &mut restored,
            overflow_axes,
            at(1_001),
            SpaceOperationLedgerError::LedgerFull,
        );
    }

    /// Kind quan sát hết TTL miễn trừ: làn thường (không khẩn cấp),
    /// actor hệ thống, đích `migration_id`, chỉ ghi sau kết cục
    /// `Applied` phía nguồn; trục ngoài ma trận bị từ chối ở ghi/tra
    /// cứu/dựng lại.
    #[test]
    fn migration_exemption_expiry_kind_normal_lane_system_actor() {
        let kind = SpaceCloudMigrationOperationKind::ObserveCopyExemptionExpiry;
        assert!(!is_emergency_kind(SpaceOperationKind::SpaceCloudMigration(
            kind
        )));
        let mut ledger = genesis_ledger(100);
        let axes = migration_axes(2001, kind, 3);
        assert_eq!(axes.actor, None);
        assert_eq!(
            axes.target,
            SpaceOperationTarget::Migration {
                migration_id: migration(300)
            }
        );
        assert_eq!(
            ledger.lookup(&axes.lookup_assertion()),
            SpaceOperationLookupOutcome::Unseen
        );
        record_ok(&mut ledger, axes, at(10));
        match ledger.lookup(&axes.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.sequence(), 3);
                assert_eq!(
                    summary.kind(),
                    SpaceOperationKind::SpaceCloudMigration(kind)
                );
                assert_eq!(summary.actor(), None);
                assert_eq!(
                    summary.target(),
                    SpaceOperationTarget::Migration {
                        migration_id: migration(300)
                    }
                );
                assert_eq!(summary.resulting_generation(), 3);
            }
            _ => panic!("expiry kind exact phải ExactRetry"),
        }
        // Ghi lại exact AlreadyApplied; cùng UUID khác đích xung đột.
        assert_eq!(
            ledger.record(axes.record_assertion(), at(11)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        let mut conflict = axes;
        conflict.target = SpaceOperationTarget::Migration {
            migration_id: migration(301),
        };
        assert_eq!(
            ledger.lookup(&conflict.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        // Actor người dùng/đích space/cặp nhạy cảm ngoài ma trận.
        for mutate in [
            (|axes: &mut Axes| axes.actor = Some(owner())) as fn(&mut Axes),
            |axes: &mut Axes| axes.target = SpaceOperationTarget::Space(space()),
            |axes: &mut Axes| {
                axes.sensitive = Some(SensitiveAction::DeleteSpace { space: space() })
            },
        ] {
            let mut ledger = genesis_ledger(100);
            let mut invalid = migration_axes(2001, kind, 3);
            mutate(&mut invalid);
            assert_eq!(
                ledger.lookup(&invalid.lookup_assertion()),
                SpaceOperationLookupOutcome::Conflict
            );
            assert_eq!(
                ledger.record(invalid.record_assertion(), at(10)).err(),
                Some(SpaceOperationLedgerError::InvalidMatrix)
            );
            assert_unchanged(&ledger, 2, 3);
        }
        // Dựng lại giữ mục; sửa actor trong bản ghi bị từ chối.
        let expected = expected_binding(&ledger);
        let record = ledger.to_record();
        let restored = SpaceOperationLedger::rehydrate(record, expected).unwrap();
        assert!(matches!(
            restored.lookup(&axes.lookup_assertion()),
            SpaceOperationLookupOutcome::ExactRetry(_)
        ));
        let mut record = ledger.to_record();
        record.entries[2].actor = Some(owner());
        assert_eq!(
            SpaceOperationLedger::rehydrate(record, expected).err(),
            Some(SpaceOperationLedgerError::InvalidRecord)
        );
    }

    /// QA biên kind hết TTL: từ chối ma trận/generation nguồn
    /// trùng không tiêu hao UUID; generation nguồn tăng nghiêm
    /// ngặt Begin(2) -> hết TTL(3) -> dọn(4); ghi lại exact
    /// `AlreadyApplied`, lệch fingerprint/generation cùng UUID
    /// xung đột; generation nguồn `MAX` ghi/dựng lại được và chặn
    /// mục cùng instance kế tiếp.
    #[test]
    fn qa_migration_exemption_expiry_id_reuse_and_generation_sequence() {
        let kind = SpaceCloudMigrationOperationKind::ObserveCopyExemptionExpiry;
        let mut ledger = genesis_ledger(100);
        record_ok(
            &mut ledger,
            migration_axes(2000, SpaceCloudMigrationOperationKind::Begin, 2),
            at(10),
        );
        // Actor người dùng ngoài ma trận: từ chối, UUID chưa tiêu hao.
        let mut invalid = migration_axes(2001, kind, 3);
        invalid.actor = Some(owner());
        assert_eq!(
            ledger.record(invalid.record_assertion(), at(11)).err(),
            Some(SpaceOperationLedgerError::InvalidMatrix)
        );
        assert_unchanged(&ledger, 3, 4);
        // Generation nguồn trùng Begin (2): xung đột lịch sử, UUID
        // vẫn chưa tiêu hao.
        assert_eq!(
            ledger
                .record(migration_axes(2001, kind, 2).record_assertion(), at(11))
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        assert_unchanged(&ledger, 3, 4);
        // Đúng generation kế tiếp với cùng UUID: ghi được.
        let axes = migration_axes(2001, kind, 3);
        record_ok(&mut ledger, axes, at(11));
        assert_eq!(
            ledger.record(axes.record_assertion(), at(12)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        // Cùng UUID lệch fingerprint hoặc generation kết quả: xung
        // đột, sổ không đổi.
        let mut conflict = axes;
        conflict.fingerprint = 26;
        assert_eq!(
            ledger.lookup(&conflict.lookup_assertion()),
            SpaceOperationLookupOutcome::Conflict
        );
        assert_eq!(
            ledger.record(conflict.record_assertion(), at(12)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        let mut conflict = axes;
        conflict.generation = 4;
        assert_eq!(
            ledger.record(conflict.record_assertion(), at(12)).err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        assert_unchanged(&ledger, 4, 5);
        // Dọn terminal cùng instance phải tăng generation tiếp:
        // trùng 3 xung đột (UUID chưa tiêu hao), 4 ghi được.
        let cleanup = SpaceCloudMigrationOperationKind::ConfirmCleanup;
        assert_eq!(
            ledger
                .record(migration_axes(2002, cleanup, 3).record_assertion(), at(13))
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        record_ok(&mut ledger, migration_axes(2002, cleanup, 4), at(13));

        // Generation nguồn cực đại: hết TTL tại MAX ghi và dựng lại
        // được, thử lại exact qua, mục cùng instance kế tiếp không
        // còn generation lớn hơn nên xung đột.
        let mut ledger = genesis_ledger(100);
        let axes = migration_axes(2001, kind, u64::MAX);
        record_ok(&mut ledger, axes, at(10));
        assert_eq!(
            ledger.record(axes.record_assertion(), at(11)).unwrap(),
            SpaceOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            ledger
                .record(
                    migration_axes(2002, cleanup, u64::MAX).record_assertion(),
                    at(11),
                )
                .err(),
            Some(SpaceOperationLedgerError::OperationConflict)
        );
        let expected = expected_binding(&ledger);
        let restored = SpaceOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        match restored.lookup(&axes.lookup_assertion()) {
            SpaceOperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.resulting_generation(), u64::MAX);
            }
            _ => panic!("expiry generation MAX phải ExactRetry sau dựng lại"),
        }
    }
}
