//! Sổ nhật ký của một space (§11): aggregate [`SpaceAuditLog`] là đích
//! tiêu thụ phía server của các hiệu ứng audit mà các aggregate nguồn
//! đã phát — vòng đời ([`crate::lifecycle::LifecycleEffect::Audit`] và
//! cặp `Audit(SpaceDeleted)` + `DeleteAuditLog` ở `Deleted`), xóa từng
//! tệp ([`crate::item_deletion::ItemDeletionEffect::Audit`]), tải lên
//! ([`crate::upload::UploadEffect::Audit`]), cấu hình
//! ([`crate::space_config::SpaceConfigEffect::RecordAudit`]) và chuyển
//! cloud ([`crate::space_cloud_migration::SpaceCloudMigrationEffect::RecordAudit`])
//! — trừ duy nhất `Audit(SourceDeletionConfirmed)`/
//! `Audit(SourceDeletionFailed)` phát sau khi vòng đời đã `Deleted`:
//! hai hiệu ứng đó không tiêu thụ vào sổ space (xem mục bốn điểm
//! không định danh bên dưới).
//! Phạm vi thu hẹp có chủ đích: chỉ nhật ký phía server của đúng một
//! space. Module này **không** tuyên bố AC nào đạt; thông báo/push/
//! email, nhật ký cấp tài khoản, chống sửa/hash-chain/chữ ký (G2),
//! múi giờ/i18n, xuất nhật ký, job purge thật, DB/HTTP và mật mã đều
//! ngoài phạm vi (không mật mã sản phẩm trước G2, không tự chế
//! hash-chain ở domain).
//!
//! Domain **cấm** nhận tên tệp, nội dung, email, token, đường dẫn
//! provider, hash hay PII vào aggregate, bản ghi, khẳng định, hiệu
//! ứng, lỗi hay log. Entry chỉ giữ payload tối thiểu đóng: sequence,
//! nguồn (định danh thao tác nguồn), kind (union đóng bọc nguyên các
//! enum kind hiện có), actor đóng, `item_id` chỉ khi nguồn tệp/upload,
//! `recovery_deadline` chỉ ở yêu cầu xóa tệp chế độ giữ 24 giờ, và
//! `occurred_at`. Trường thừa của sự kiện nguồn
//! ([`crate::upload::UploadAuditEvent::quota_bytes`]/`epoch`,
//! `added_by`/`requested_by`/`cause`/`mode` của
//! [`crate::item_deletion::ItemAuditEvent`]) bị loại tại biên append
//! sau đối chiếu chéo, không lưu. Không biến thể lượt xem: xem nhật ký
//! không ghi entry (spec §11: không ghi từng lượt xem), không kind tự
//! do/chuỗi.
//!
//! # Pha đóng, genesis, entry đầu tiên
//!
//! Aggregate gắn bất biến một [`SpaceId`], pha đóng `Open -> Deleted`
//! (terminal). Genesis nguyên tử cùng giao dịch tạo space
//! (space/vòng đời/ô lời mời/cấu hình/tư cách thành viên/đích cloud),
//! rỗng, `generation = 1`, không tự cấp quyền tạo space. Entry đầu
//! tiên (sequence 1) là `SpaceCreated` của cấu hình qua append thường
//! trong cùng giao dịch tạo đó; append đầu tiên khác `SpaceCreated`,
//! hoặc `SpaceCreated` ở sequence khác 1, đều bị từ chối fail-closed.
//! `Deleted` là tombstone: toàn bộ entry đã xóa, chỉ giữ
//! `last_sequence`, `purged_count`, `first_sequence`, mốc sự kiện cuối
//! và binding thao tác đóng để thử lại exact không hồi sinh sổ; append/
//! purge sau `Deleted` bị từ chối, thành viên cũ/tài khoản khác không
//! xem được.
//!
//! Bốn điểm code hiện hữu không mang định danh thao tác nguồn, đóng
//! fail-closed bằng nghĩa vụ tầng gọi (không đổi aggregate nguồn ở
//! phần này): (1) [`crate::space_config::SpaceConfiguration::create`]
//! không nhận `SpaceConfigOperationId`; (2) `observe_time` của vòng
//! đời/xóa tệp; (3) `confirm_provider_deletion` của vòng đời/xóa tệp;
//! và (4) `confirm_source_deletion` của vòng đời — ba đường hệ thống
//! sau không nhận `LifecycleOperationId`/`ItemOperationId`. Với mỗi
//! giao dịch `Applied` phát audit (kể cả giao dịch đóng sổ từ
//! `confirm_provider_deletion` của vòng đời, và giao dịch
//! `confirm_source_deletion` khi vòng đời chưa `Deleted`), tầng gọi
//! mint đúng một định danh thao tác nguồn cho giao dịch đó — hai giao
//! dịch `SourceDeletionFailed` rồi `SourceDeletionConfirmed` là hai
//! định danh khác nhau — tiêu hao/khử trùng lặp vĩnh viễn theo khóa
//! append `(space_id, source UUID, kind)` cùng giao dịch với hiệu ứng
//! nguồn + append/đóng sổ, không tái dùng cho thao tác khác. Kết cục
//! `NoChange` không mint/không tiêu hao định danh nào (áp dụng cả
//! `observe_time`/`confirm_provider_deletion` của vòng đời/xóa tệp và
//! `confirm_source_deletion` khi `NoChange`). Ngoại lệ duy nhất:
//! `confirm_source_deletion` khi vòng đời đã `Deleted` phát
//! `Audit(SourceDeletionConfirmed)`/`Audit(SourceDeletionFailed)`
//! không tiêu thụ vào sổ space — tầng gọi không mint định danh/khẳng
//! định, không append, không hồi sinh tombstone, không trì hoãn
//! `Deleted`/đóng sổ; hiệu ứng `Notify`/hủy token đi kèm vẫn thực thi
//! và chuyển trạng thái vẫn commit. Không có định danh nguồn thì
//! không mint được khẳng định append — không đường append không
//! assertion.
//!
//! # Append: chỉ từ kết cục `Applied` của aggregate nguồn
//!
//! [`SpaceAuditLog::append`] chỉ nhận
//! [`VerifiedSpaceAuditAppendAssertion`] (trường riêng tư, không
//! `Clone`, tiêu hao theo giá trị kể cả khi bị từ chối). Bất biến tầng
//! gọi: chỉ mint khẳng định từ kết cục `Applied` của aggregate nguồn
//! trong **cùng giao dịch** mà hiệu ứng audit của kết cục đó chứa đúng
//! kind này, với actor/`occurred_at` là chủ thể/mốc của chính thao tác
//! nguồn đó; constructor `from_server_verification` là khẳng định của
//! tầng gọi sau khi đã kiểm điều đó, tự thân không chứng minh được
//! (rủi ro tồn dư như mọi khẳng định `from_server_verification` khác).
//! Ngoại lệ đã đóng trong domain: đổi cấu hình qua composite năm
//! aggregate
//! [`crate::space_config::SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`]
//! tự mint khẳng định `ConfigurationChanged` trong domain từ kế
//! hoạch cấu hình đã kiểm thẩm quyền (nguồn/actor/`occurred_at` suy
//! từ aggregate), lập kế hoạch append qua `plan_append`
//! (`pub(crate)`) cùng kế hoạch mọi đích rồi commit tất cả; tầng gọi
//! không mint khẳng định cấu hình nữa. Thành viên tham gia qua
//! composite hai aggregate
//! [`crate::lifecycle::SpaceLifecycle::observe_member_joined_with_audit`]
//! cũng tự mint khẳng định `MemberJoined` trong domain (nguồn
//! `Lifecycle(operation_id)`, actor ứng viên vừa tham gia,
//! `occurred_at` mốc tham gia, không item/deadline/sự kiện),
//! lập kế hoạch append trước quan sát vòng đời và chỉ commit khi
//! quan sát `Applied` đúng bốn hiệu ứng exact; kế hoạch thử lại
//! exact/quan sát không `Applied` là xung đột không commit/
//! không ack lặng, tầng gọi không mint khẳng định/không append
//! trực tiếp cho lần tham gia và kết cục không mang audit
//! sequence.
//! Domain tự đối chiếu chéo mọi trục trình bày: space khớp aggregate,
//! biến thể nguồn khớp biến thể kind, sự kiện tệp/upload đính kèm khớp
//! space/actor/`item_id`/kind/`occurred_at`/`recovery_deadline` (nguồn
//! khác đính kèm sự kiện là lệch), `recovery_deadline` có đúng khi
//! kind là yêu cầu xóa tệp chế độ giữ 24 giờ và bằng
//! `occurred_at + 24 giờ` checked, tập trường cấu hình đã đổi không
//! rỗng, actor cấu hình/upload là tài khoản, `SpaceDeleted` không
//! append thường (chỉ đóng sổ). `occurred_at` không lùi so với entry
//! cuối, không trước genesis, không sau `now` phía server.
//!
//! Một giao dịch thao tác nguồn có thể phát hai hiệu ứng audit: đúng
//! ba cặp theo thứ tự hiệu ứng — (`TransferCommitted`,
//! `OverLimitStarted`) của commit chuyển chủ vượt hạn mức, và
//! (`ProviderDeletionStarted`, `OverLimitOverdue`)/
//! (`TransferTimedOut`, `OverLimitOverdue`) của `observe_time` vừa
//! chuyển pha vừa ghi nhận quá hạn. Cả hai append dùng chung một định
//! danh thao tác nguồn, cùng `occurred_at`, append cả hai trong cùng
//! giao dịch thao tác nguồn theo đúng thứ tự hiệu ứng đó (actor hai
//! entry không ép bằng nhau); entry thứ hai lỗi vì bất kỳ lý do nào
//! (kể cả [`SpaceAuditLogError::LogFull`]) thì tầng gọi rollback toàn
//! giao dịch, không ghi nửa cặp. Ngoài ba cặp này một UUID nguồn chỉ
//! mang một entry.
//!
//! Sequence `u64` đơn điệu checked bắt đầu 1, không tái dùng kể cả sau
//! purge/đóng. Trần theo dõi
//! [`SpaceAuditLogPolicy::max_tracked_entries`] do tầng gọi cấp toàn
//! bộ, dương, lưu cùng bản ghi, không hằng số/`Default` trong domain;
//! giá trị trần và chặn trên của nó chờ Smith/tầng cấu hình. Sổ đầy mà
//! không purge được thì append fail-closed
//! ([`SpaceAuditLogError::LogFull`]): không bỏ, không ghi đè entry cũ,
//! không tự purge trong append. Đóng sổ không bị trần chặn (entry cuối
//! không lưu, toàn bộ entry bị xóa).
//!
//! # Purge 90 ngày, đóng sổ, xem nhật ký
//!
//! [`SpaceAuditLog::purge_expired`] xóa tiền tố entry có
//! `occurred_at + 90 ngày <= now` (90 ngày là hằng số §11 đã chốt,
//! cộng checked; tràn thì entry chưa hết hạn, giữ lại). Chỉ purge khi
//! vòng đời không ở recovery hold, không chờ xóa provider và chưa
//! `Deleted` (nhật ký giữ tới khi xóa hoàn tất; vòng đời `Deleted` mà
//! sổ còn `Open` là mâu thuẫn liên aggregate, đường đúng là đóng sổ,
//! không purge). Không entry hết hạn là `NoChange` không ghi, không
//! tăng `generation`, không tiêu hao định danh purge. Purge không tái
//! dùng sequence: `purged_count`/`first_sequence` giữ trong bản ghi,
//! entry còn lại giữ nguyên sequence.
//!
//! [`SpaceAuditLog::close_with_final_entry`] tiêu thụ nguyên tử cặp
//! hiệu ứng `Audit(SpaceDeleted)` + `DeleteAuditLog` của vòng đời:
//! ghi entry cuối `SpaceDeleted` (sequence kế tiếp) vào fingerprint/
//! tombstone rồi xóa toàn bộ entry, sang `Deleted` terminal.
//! `entry_count` của hiệu ứng đóng đếm mọi entry bị xóa gồm entry cuối
//! đó. Sổ rỗng chưa có `SpaceCreated` không đóng được (genesis +
//! `SpaceCreated` cùng giao dịch tạo, rỗng khi đóng là mâu thuẫn).
//!
//! [`SpaceAuditLog::entries_visible`] chỉ trả entry khi
//! [`crate::lifecycle::SpaceLifecycle::authorize_action`] với
//! [`crate::permission::Action::ViewAuditLog`] đúng trên ảnh chụp thẩm
//! quyền hiện tại suy từ CSDL/server trong cùng giao dịch — không suy
//! quyền từ trạng thái trần, không [`crate::permission::authorize`]
//! trần. Thành viên đã rời/bị thu hồi, tài khoản khác, ảnh chụp lệch
//! space/chủ/thành viên/epoch/`policy_version`, và sổ `Deleted` đều
//! không xem được. `limit` do tầng gọi cấp tường minh, không mặc định
//! trang trong domain; `limit = 0` bị từ chối fail-closed. Xem không
//! ghi entry, không đổi `generation`.
//!
//! # Hiệu ứng đóng, phi-hiệu-ứng
//!
//! Hiệu ứng enum đóng, thứ tự cố định, đúng một hiệu ứng mỗi lần ghi
//! `Applied`: `AuditEntryRecorded { sequence }`,
//! `AuditEntriesPurged { count, through_sequence }`,
//! `AuditLogDeleted { entry_count }`. Phi-hiệu-ứng tường minh: không
//! thông báo/push/email, không xoay epoch, không hủy lease/lời mời,
//! không giải phóng quota, không xóa nội dung/đối tượng provider —
//! các nghĩa vụ đó thuộc aggregate nguồn phát hiệu ứng của chúng,
//! sổ này chỉ ghi/xóa nhật ký của chính nó. Tầng gọi ghi bản ghi CAS
//! `generation` + bản ghi aggregate nguồn + outbox hiệu ứng trong cùng
//! một giao dịch, rate-limit endpoint xem nhật ký/nộp khẳng định.
//!
//! # Idempotency, bản ghi, thứ tự kiểm
//!
//! Khóa khử trùng lặp append là `(source UUID, kind)` với kind bằng
//! nhau toàn bộ gồm payload (`ConfigurationChanged` khác
//! `changed_fields` là khác kind, xung đột): cùng khóa exact mọi trục
//! còn lại (nguồn nguyên vẹn, actor, `occurred_at`, `item_id`,
//! `recovery_deadline`) nhận `AlreadyApplied` không hiệu ứng/không
//! tăng `generation` (kể cả sổ đầy/`generation` cực đại, và thử lại
//! entry đầu của một cặp sau khi cả hai đã ghi), cùng khóa khác trục
//! là xung đột. Cùng UUID khác kind chỉ append entry thứ hai khi đủ:
//! cặp (kind đã có, kind mới) thuộc đúng ba cặp hợp lệ theo thứ tự
//! hiệu ứng ở trên, nguồn bằng nhau nguyên vẹn, `occurred_at` bằng
//! entry đầu, entry đầu là entry cuối còn theo dõi và thao tác cuối
//! chính là fingerprint append của nó; ngoài điều kiện đó khác kind
//! cùng UUID, cặp ngược và entry thứ ba đều xung đột. Định danh
//! purge/đóng không nới theo kind: trùng UUID nguồn của bất kỳ entry
//! còn theo dõi nào (kể cả một trong hai entry của cặp) hay trùng thao
//! tác cuối khác loại đều xung đột, và UUID purge/đóng tách rời mọi
//! UUID nguồn đã tiêu hao và ngược lại — một UUID không tái dùng giữa
//! các loại định danh thao tác nguồn, định danh đóng và
//! [`SpaceAuditOperationId`] của purge. Tầng gọi khử trùng lặp vĩnh
//! viễn theo `(space_id, operation UUID, kind)` cho append (tối đa
//! hai bản ghi kind trên một UUID và chỉ cặp hợp lệ) và
//! `(space_id, operation UUID)` cho purge/đóng, bao cả A-B-A sau khi
//! entry đã purge/đóng (domain chỉ nhận diện thao tác cuối + entry
//! còn theo dõi). Bị từ chối không tiêu hao định danh nhưng khẳng
//! định đã trình bị cháy theo giá trị. Purge `NoChange` không
//! ghi/không tiêu hao nên trình lại đúng định danh cho lần purge sau
//! vẫn được tới khi có entry hết hạn ghi đúng một lần.
//!
//! [`SpaceAuditLog::to_record`]/`SpaceAuditLog::rehydrate`: binding
//! kỳ vọng độc lập (space + policy) suy từ hàng space/CSDL, không chép
//! từ bản ghi; lệch space/policy là `SnapshotMismatch` (đổi trần là
//! ghi lại bản ghi + binding kỳ vọng mới cùng giao dịch ở tầng gọi,
//! domain không tự nới trần). Dựng lại fail-closed mọi bản ghi bất khả
//! thi: sequence không liên tục từ `first_sequence`, `occurred_at`
//! giảm/trước genesis/sau `now`, entry mang `SpaceDeleted`/
//! `SpaceCreated` sai vị trí/`item_id`/`recovery_deadline`/actor sai
//! nguồn, trùng `(UUID, kind)` trong sổ, quá hai entry một UUID, hai
//! entry một UUID không phải cặp hợp lệ đúng thứ tự/không liên tiếp
//! sequence/khác `occurred_at` (entry đơn lẻ nửa cặp hợp lệ),
//! `purged_count`/`first_sequence` lệch sequence, pha `Deleted` còn
//! entry hoặc thao tác cuối không phải đóng (và ngược lại),
//! fingerprint thao tác cuối lệch entry cuối/`generation`, fingerprint
//! purge không khả thi tại mốc purge của nó (mốc biên + 90 ngày
//! checked vượt mốc purge, mốc biên là `last_occurred_at` khi entry
//! rỗng và `created_at` khi còn entry), `generation` ngoài khoảng
//! khả thi exact suy từ genesis + số entry đã ghi (append/đóng) + số
//! lần purge — mỗi lần purge xóa ít nhất một entry nên số lần purge
//! suy từ `generation` không quá `purged_count` (trần, không chỉ sàn)
//! và fingerprint purge cuối không xóa quá số entry còn lại sau các
//! lần purge trước, mỗi lần trước cũng xóa ít nhất một entry; nếu chỉ
//! có đúng một lần purge thì lần đó phải xóa toàn bộ `purged_count`
//! (`count` chế xuống là bất khả thi).
//! Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục/fingerprint không
//! `Clone`/`Copy`/`Default`/`Serialize`; entry/policy/actor/source/
//! kind không `Default`/`Serialize` (policy/actor/source/kind
//! `Clone`/`Copy` là trục giá trị cố ý, entry không `Clone`), không
//! cache qua request; `Debug` che actor/`item_id`/space/định danh
//! thao tác, lỗi ra ngoài chỉ `public_code` generic duy nhất
//! `space.audit_log_not_available`.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::space_operation_ledger::SpaceOperationLedger`] của
//! space, khóa `(space_id, operation UUID)` — chỉ purge ghi mục
//! riêng; append/đóng sổ không mục riêng vì UUID nguồn của chúng
//! chính là UUID thao tác chính đã có mục ở họ của nó. Module này
//! không đổi hành vi/API vì đích đó.
//!
//! # Điểm chờ Smith, đóng fail-closed
//!
//! Chống sửa/hash-chain/chữ ký và hiển thị phân biệt sự kiện hệ thống
//! quan sát được (G2, hiện không hash-chain, actor `System` chỉ là
//! trục trình bày của khẳng định); giá trị + chặn trên trần entry theo
//! dõi (hiện tầng gọi cấp, đầy là fail-closed không bỏ entry); actor
//! của kind vòng đời/chuyển cloud suy từ kết cục nguồn (ngoại lệ
//! `MemberJoined` đã chốt actor ứng viên trong composite vòng đời
//! và audit; các kind còn lại hiện không tự suy bảng actor theo
//! kind, chỉ cấu hình/upload bắt buộc tài khoản); định danh
//! nguồn cho `create` cấu hình và các đường hệ
//! thống không mang operation id (hiện tầng gọi mint như trên); tập
//! người nhận/nội dung thông báo đi kèm sự kiện (thuộc aggregate
//! nguồn/outbox, sổ này không phát thông báo); lưu bằng chứng xóa
//! nguồn sau `Deleted` ở nhật ký cấp tài khoản/sink nền hay không
//! (hiện mặc định không lưu vào sổ space, không mint định danh/khẳng
//! định cho `SourceDeletionConfirmed`/`Failed` sau `Deleted`); xuất
//! nhật ký, múi giờ
//! hiển thị, nhật ký cấp tài khoản, xem nhật ký của thành viên cũ
//! (hiện đều không có đường, thành viên cũ không xem được); lịch/job
//! purge thật và retention khác 90 ngày (hiện chỉ purge khi tầng gọi
//! gọi, đúng 90 ngày §11).
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLog;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceAuditLog>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLogRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceAuditLogRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::VerifiedSpaceAuditAppendAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedSpaceAuditAppendAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceAuditEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceAuditOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditOperationFingerprint;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceAuditOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLog;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<SpaceAuditLog>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditEntry;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceAuditEntry>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLog;
//! let _log = SpaceAuditLog::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLogRecord;
//! let _record = SpaceAuditLogRecord::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::VerifiedSpaceAuditAppendAssertion;
//! let _assertion = VerifiedSpaceAuditAppendAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLogPolicy;
//! let _policy = SpaceAuditLogPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLog;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditLog>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLogRecord;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditLogRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::VerifiedSpaceAuditAppendAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedSpaceAuditAppendAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditEffect;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditEffect;
//! let _value = SpaceAuditEffect::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditOutcome;
//! let _value = SpaceAuditOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditOperationFingerprint;
//! let _value = SpaceAuditOperationFingerprint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditEntry;
//! let _value = SpaceAuditEntry::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditActor;
//! let _value = SpaceAuditActor::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditSource;
//! let _value = SpaceAuditSource::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditKind;
//! let _value = SpaceAuditKind::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditOutcome;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditOperationFingerprint;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditEntry;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditEntry>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLogPolicy;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditLogPolicy>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditActor;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditActor>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditSource;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditSource>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditKind;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceAuditKind>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `SpaceAuditLogRecord::from_storage` (arity 11),
//! `SpaceAuditLog::rehydrate` (arity 3)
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
//! use duovault_domain::space_audit_log::SpaceAuditLogRecord;
//! let _ = SpaceAuditLogRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLog;
//! let _ = SpaceAuditLog::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier A)
//!
//! `VerifiedSpaceAuditAppendAssertion::from_server_verification`,
//! `SpaceAuditLog::create` đã thu xuống `pub(crate)`: caller hợp lệ
//! ngoài crate hiện không có; chỉ nội bộ domain (gồm domain test) gọi.
//! Không blanket-seal, không feature/re-export mở lại. Mỗi block
//! `compile_fail` dưới đây là một path-expression đúng tên hàm đó từ
//! crate ngoài (doctest là external crate nên bắt visibility): nếu
//! mutation mở lại `pub`, path resolve được và block biên dịch thành
//! công, doctest `compile_fail` sẽ đỏ. Disclaimer blindness trung thực:
//! doctest không phân biệt hàm vắng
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
//! let _ = duovault_domain::space_audit_log::VerifiedSpaceAuditAppendAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_audit_log::SpaceAuditLog::create;
//! ```
//!
//! # Tripwire visibility plan/commit append nội bộ
//!
//! `SpaceAuditLog::plan_append` (arity 2), `commit_append` (arity 1)
//! và kiểu kế hoạch `SpaceAuditAppendPlan` là `pub(crate)` opaque
//! không `Clone`: chỉ composite nguyên tử nội bộ crate lập kế hoạch
//! mọi đích trước rồi commit tất cả; đường công khai duy nhất vẫn là
//! `append` nguyên khối. Disclaimer blindness như mục trên: doctest
//! không phân biệt vắng mặt/private/`pub(crate)`, không chặn
//! rename/wrapper khác; re-widen chỉ khi có caller hợp lệ ngoài
//! crate + cross-review, không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLog;
//! fn call(log: &SpaceAuditLog) {
//!     let _ = log.plan_append(todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_audit_log::SpaceAuditLog;
//! fn call(mut log: SpaceAuditLog) {
//!     let _ = log.commit_append(todo!());
//! }
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_audit_log::SpaceAuditAppendPlan;
//! ```

use std::collections::HashMap;
use std::fmt;

use thiserror::Error;
use uuid::Uuid;

use crate::ids::{
    AccountId, ItemId, ItemOperationId, LifecycleOperationId, SpaceAuditOperationId,
    SpaceCloudMigrationOperationId, SpaceConfigOperationId, SpaceId, UploadOperationId,
};
use crate::invite::UnixSeconds;
use crate::item_deletion::{ItemAuditActor, ItemAuditEvent, ItemAuditKind};
use crate::lifecycle::{
    DeleteMode, LifecycleEventKind, LifecyclePhase, LifecycleSnapshot, RECOVERY_HOLD_SECS,
    SpaceLifecycle,
};
use crate::permission::Action;
use crate::space_cloud_migration::SpaceCloudMigrationAuditKind;
use crate::space_config::SpaceConfigAuditKind;
use crate::upload::{UploadAuditEvent, UploadAuditKind};

const PUBLIC_CODE: &str = "space.audit_log_not_available";

/// Retention nhật ký §11 đã chốt: giữ 90 ngày khi space tồn tại;
/// alias của [`crate::cto_policy::SPACE_AUDIT_RETENTION_SECS`]
/// (CTO-LOG-01, một nguồn hằng số ở [`crate::cto_policy`]).
pub(crate) const RETENTION_SECS: i64 = crate::cto_policy::SPACE_AUDIT_RETENTION_SECS;

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Trần số entry theo dõi do tầng gọi cấp toàn bộ và lưu cùng bản ghi.
/// Giá trị đã chốt ở [`crate::cto_policy::SPACE_AUDIT_MAX_ENTRIES`]
/// (CTO-LEDGER-01/CTO-LOG-01, constructor
/// [`SpaceAuditLogPolicy::cto`]; retention
/// [`crate::cto_policy::SPACE_AUDIT_RETENTION_SECS`]); không
/// `Default`; genesis/dựng lại/mọi mutation kiểm
/// `0 < trần <= hằng CTO` trong `validate`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceAuditLogPolicy {
    pub max_tracked_entries: u64,
}

impl SpaceAuditLogPolicy {
    fn validate(self) -> Result<(), SpaceAuditLogError> {
        if self.max_tracked_entries == 0
            || self.max_tracked_entries > crate::cto_policy::SPACE_AUDIT_MAX_ENTRIES
        {
            return Err(SpaceAuditLogError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Ai gây ra sự kiện: tài khoản thực hiện thao tác nguồn, hoặc hệ
/// thống (hết hold, tiến độ/lỗi/hoàn tất provider, hết hạn, chuyển
/// cloud tự động). Đóng, không biến thể tự do.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceAuditActor {
    Account(AccountId),
    System,
}

impl From<ItemAuditActor> for SpaceAuditActor {
    fn from(actor: ItemAuditActor) -> Self {
        match actor {
            ItemAuditActor::Account(account) => Self::Account(account),
            ItemAuditActor::System => Self::System,
        }
    }
}

/// Nguồn của một entry: đúng định danh thao tác của aggregate nguồn
/// đã phát hiệu ứng audit. Một UUID không tái dùng giữa các biến thể
/// này và [`SpaceAuditOperationId`] (xem doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceAuditSource {
    Lifecycle(LifecycleOperationId),
    Item(ItemOperationId),
    Upload(UploadOperationId),
    Config(SpaceConfigOperationId),
    Migration(SpaceCloudMigrationOperationId),
}

impl SpaceAuditSource {
    pub(crate) const fn operation_uuid(self) -> Uuid {
        match self {
            Self::Lifecycle(id) => id.as_uuid(),
            Self::Item(id) => id.as_uuid(),
            Self::Upload(id) => id.as_uuid(),
            Self::Config(id) => id.as_uuid(),
            Self::Migration(id) => id.as_uuid(),
        }
    }
}

/// Loại sự kiện của entry: union đóng bọc nguyên các enum kind hiện
/// có của aggregate nguồn, không sao chép biến thể, không kind tự
/// do/chuỗi, không biến thể lượt xem.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceAuditKind {
    Lifecycle(LifecycleEventKind),
    Item(ItemAuditKind),
    Upload(UploadAuditKind),
    Config(SpaceConfigAuditKind),
    Migration(SpaceCloudMigrationAuditKind),
}

impl SpaceAuditKind {
    const fn is_space_created(self) -> bool {
        matches!(self, Self::Config(SpaceConfigAuditKind::SpaceCreated))
    }

    const fn is_space_deleted(self) -> bool {
        matches!(self, Self::Lifecycle(LifecycleEventKind::SpaceDeleted))
    }
}

/// Pha đóng của sổ: `Open` ghi/xem/purge được theo luật từng đường;
/// `Deleted` terminal tombstone, không hồi sinh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceAuditLogPhase {
    Open,
    Deleted,
}

/// Một entry nhật ký đã ghi, payload tối thiểu đóng. Không tên tệp/
/// nội dung/email/token/đường dẫn provider/hash. `item_id` chỉ `Some`
/// khi nguồn tệp/upload; `recovery_deadline` chỉ `Some` ở yêu cầu xóa
/// tệp chế độ giữ 24 giờ. Không `Clone`: tầng gọi đọc qua
/// [`SpaceAuditLog::entries_visible`]/bản ghi và tự ánh xạ sang lưu
/// trữ trong cùng giao dịch.
#[derive(PartialEq, Eq)]
pub struct SpaceAuditEntry {
    pub sequence: u64,
    pub source: SpaceAuditSource,
    pub kind: SpaceAuditKind,
    pub actor: SpaceAuditActor,
    pub item_id: Option<ItemId>,
    pub recovery_deadline: Option<UnixSeconds>,
    pub occurred_at: UnixSeconds,
}

impl SpaceAuditEntry {
    const fn axes(&self) -> EntryAxes {
        EntryAxes {
            source: self.source,
            kind: self.kind,
            actor: self.actor,
            item_id: self.item_id,
            recovery_deadline: self.recovery_deadline,
            occurred_at: self.occurred_at,
        }
    }
}

/// Khẳng định append/đóng sổ trường riêng tư, không `Clone`, tiêu hao
/// theo giá trị kể cả khi bị từ chối. Chỉ mint từ kết cục `Applied`
/// của aggregate nguồn trong cùng giao dịch mà hiệu ứng audit chứa
/// đúng kind này (bất biến tầng gọi ở doc module); sự kiện tệp/upload
/// đính kèm nguyên văn để domain đối chiếu chéo rồi loại trường thừa
/// tại biên, không lưu.
pub struct VerifiedSpaceAuditAppendAssertion {
    space_id: SpaceId,
    source: SpaceAuditSource,
    kind: SpaceAuditKind,
    actor: SpaceAuditActor,
    item_id: Option<ItemId>,
    recovery_deadline: Option<UnixSeconds>,
    occurred_at: UnixSeconds,
    item_event: Option<ItemAuditEvent>,
    upload_event: Option<UploadAuditEvent>,
}

impl VerifiedSpaceAuditAppendAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied` của
    /// aggregate nguồn + hiệu ứng audit đúng kind trong cùng giao
    /// dịch. Hàm này không tự kiểm được kết cục đó; nghĩa vụ mint đúng
    /// và khử trùng lặp định danh nguồn thuộc tầng gọi (doc module).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn from_server_verification(
        space_id: SpaceId,
        source: SpaceAuditSource,
        kind: SpaceAuditKind,
        actor: SpaceAuditActor,
        item_id: Option<ItemId>,
        recovery_deadline: Option<UnixSeconds>,
        occurred_at: UnixSeconds,
        item_event: Option<ItemAuditEvent>,
        upload_event: Option<UploadAuditEvent>,
    ) -> Self {
        Self {
            space_id,
            source,
            kind,
            actor,
            item_id,
            recovery_deadline,
            occurred_at,
            item_event,
            upload_event,
        }
    }

    const fn axes(&self) -> EntryAxes {
        EntryAxes {
            source: self.source,
            kind: self.kind,
            actor: self.actor,
            item_id: self.item_id,
            recovery_deadline: self.recovery_deadline,
            occurred_at: self.occurred_at,
        }
    }
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần sau lần ghi `Applied`,
/// enum đóng thứ tự cố định. Phi-hiệu-ứng ở doc module: không biến
/// thể thông báo/xoay epoch/hủy lease-lời mời/giải phóng quota/xóa
/// nội dung.
#[derive(PartialEq, Eq)]
pub enum SpaceAuditEffect {
    AuditEntryRecorded {
        sequence: u64,
    },
    AuditEntriesPurged {
        count: u64,
        through_sequence: u64,
    },
    /// `entry_count` đếm mọi entry bị xóa gồm entry cuối
    /// `SpaceDeleted` ghi vào tombstone.
    AuditLogDeleted {
        entry_count: u64,
    },
}

/// Kết cục một lần ghi sổ.
#[derive(PartialEq, Eq)]
pub enum SpaceAuditOutcome {
    Applied {
        effects: Vec<SpaceAuditEffect>,
    },
    /// Thử lại exact theo khóa khử trùng lặp (append:
    /// `(source UUID, kind)` exact mọi trục; purge/đóng: exact thao
    /// tác cuối): không hiệu ứng mới, không ghi.
    AlreadyApplied,
    /// Purge không entry hết hạn: không ghi, không tiêu hao định danh.
    NoChange,
}

/// Fingerprint thao tác cuối đã ghi, mọi trục trình bày, cho
/// idempotency thử lại ngay sau nó. Tầng gọi vẫn khử trùng lặp vĩnh
/// viễn theo `(space_id, operation UUID, kind)` cho append và
/// `(space_id, operation UUID)` cho purge/đóng (A-B-A).
#[derive(PartialEq, Eq)]
pub enum SpaceAuditOperationFingerprint {
    Append {
        source: SpaceAuditSource,
        kind: SpaceAuditKind,
        actor: SpaceAuditActor,
        item_id: Option<ItemId>,
        recovery_deadline: Option<UnixSeconds>,
        occurred_at: UnixSeconds,
        sequence: u64,
        resulting_generation: u64,
    },
    Purge {
        operation_id: SpaceAuditOperationId,
        now: UnixSeconds,
        count: u64,
        through_sequence: u64,
        resulting_generation: u64,
    },
    Close {
        source: LifecycleOperationId,
        actor: SpaceAuditActor,
        occurred_at: UnixSeconds,
        sequence: u64,
        entry_count: u64,
        resulting_generation: u64,
    },
}

impl SpaceAuditOperationFingerprint {
    pub(crate) const fn operation_uuid(&self) -> Uuid {
        match self {
            Self::Append { source, .. } => source.operation_uuid(),
            Self::Purge { operation_id, .. } => operation_id.as_uuid(),
            Self::Close { source, .. } => source.as_uuid(),
        }
    }

    /// Sáu trục của fingerprint append; `None` cho purge/đóng (hai
    /// loại đó không nới theo kind khi đối chiếu thử lại).
    const fn append_axes(&self) -> Option<EntryAxes> {
        match *self {
            Self::Append {
                source,
                kind,
                actor,
                item_id,
                recovery_deadline,
                occurred_at,
                ..
            } => Some(EntryAxes {
                source,
                kind,
                actor,
                item_id,
                recovery_deadline,
                occurred_at,
            }),
            Self::Purge { .. } | Self::Close { .. } => None,
        }
    }

    const fn from_axes(axes: EntryAxes, sequence: u64, resulting_generation: u64) -> Self {
        Self::Append {
            source: axes.source,
            kind: axes.kind,
            actor: axes.actor,
            item_id: axes.item_id,
            recovery_deadline: axes.recovery_deadline,
            occurred_at: axes.occurred_at,
            sequence,
            resulting_generation,
        }
    }

    const fn resulting_generation(&self) -> u64 {
        match self {
            Self::Append {
                resulting_generation,
                ..
            }
            | Self::Purge {
                resulting_generation,
                ..
            }
            | Self::Close {
                resulting_generation,
                ..
            } => *resulting_generation,
        }
    }

    /// Nhân bản nội bộ cho `to_record` (kiểu công khai cố ý không
    /// `Clone`).
    fn duplicate(&self) -> Self {
        match *self {
            Self::Append {
                source,
                kind,
                actor,
                item_id,
                recovery_deadline,
                occurred_at,
                sequence,
                resulting_generation,
            } => Self::Append {
                source,
                kind,
                actor,
                item_id,
                recovery_deadline,
                occurred_at,
                sequence,
                resulting_generation,
            },
            Self::Purge {
                operation_id,
                now,
                count,
                through_sequence,
                resulting_generation,
            } => Self::Purge {
                operation_id,
                now,
                count,
                through_sequence,
                resulting_generation,
            },
            Self::Close {
                source,
                actor,
                occurred_at,
                sequence,
                entry_count,
                resulting_generation,
            } => Self::Close {
                source,
                actor,
                occurred_at,
                sequence,
                entry_count,
                resulting_generation,
            },
        }
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: space + policy suy
/// từ hàng space/CSDL, không lấy từ chính bản ghi hay request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedSpaceAuditLogBinding {
    pub space_id: SpaceId,
    pub policy: SpaceAuditLogPolicy,
}

/// Lỗi sổ nhật ký. Mọi biến thể cùng một `public_code` generic và cùng
/// thông điệp hiển thị: không oracle phân biệt space/entry/actor tồn
/// tại hay lý do từ chối ra ngoài.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum SpaceAuditLogError {
    #[error("space audit log not available")]
    InvalidPolicy,
    #[error("space audit log not available")]
    ClockRollback,
    #[error("space audit log not available")]
    SnapshotMismatch,
    #[error("space audit log not available")]
    AssertionMismatch,
    #[error("space audit log not available")]
    OperationConflict,
    #[error("space audit log not available")]
    InvalidPhase,
    #[error("space audit log not available")]
    LogFull,
    #[error("space audit log not available")]
    NotAuthorized,
    #[error("space audit log not available")]
    InvalidLimit,
    #[error("space audit log not available")]
    SequenceExhausted,
    #[error("space audit log not available")]
    GenerationExhausted,
    #[error("space audit log not available")]
    InvalidRecord,
}

impl SpaceAuditLogError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    SpaceAuditLogPolicy,
    SpaceAuditActor,
    SpaceAuditSource,
    SpaceAuditKind,
    SpaceAuditEntry,
    VerifiedSpaceAuditAppendAssertion,
    SpaceAuditEffect,
    SpaceAuditOutcome,
    SpaceAuditOperationFingerprint,
    ExpectedSpaceAuditLogBinding,
    SpaceAuditLogError,
);

/// Sáu trục trình bày của một entry (nguồn, kind, actor, item,
/// deadline, mốc sự kiện) gộp một chỗ dùng chung cho khẳng định,
/// entry lưu trữ/công khai và fingerprint append: đối chiếu exact khi
/// thử lại/cặp audit/dựng lại là so một giá trị này thay vì liệt kê
/// từng trường ở mỗi nơi.
#[derive(Clone, Copy, PartialEq, Eq)]
struct EntryAxes {
    source: SpaceAuditSource,
    kind: SpaceAuditKind,
    actor: SpaceAuditActor,
    item_id: Option<ItemId>,
    recovery_deadline: Option<UnixSeconds>,
    occurred_at: UnixSeconds,
}

/// Entry nội bộ `Copy` để aggregate giữ và dựng entry công khai tươi
/// mỗi lần trả ra (entry công khai cố ý không `Clone`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct StoredEntry {
    sequence: u64,
    axes: EntryAxes,
}

impl StoredEntry {
    const fn to_entry(self) -> SpaceAuditEntry {
        SpaceAuditEntry {
            sequence: self.sequence,
            source: self.axes.source,
            kind: self.axes.kind,
            actor: self.axes.actor,
            item_id: self.axes.item_id,
            recovery_deadline: self.axes.recovery_deadline,
            occurred_at: self.axes.occurred_at,
        }
    }

    const fn from_entry(entry: &SpaceAuditEntry) -> Self {
        Self {
            sequence: entry.sequence,
            axes: entry.axes(),
        }
    }
}

/// Kết cục thử lại một thao tác đã ghi: exact mọi trục là
/// `AlreadyApplied` không hiệu ứng, lệch bất kỳ trục nào là xung đột.
fn retry_outcome(exact: bool) -> Result<SpaceAuditOutcome, SpaceAuditLogError> {
    if exact {
        Ok(SpaceAuditOutcome::AlreadyApplied)
    } else {
        Err(SpaceAuditLogError::OperationConflict)
    }
}

/// Mốc sự kiện/mốc biên đã hết retention 90 ngày tại `now` chưa, cộng
/// checked: tràn thì chưa hết hạn, giữ lại. Dùng chung cho purge và
/// kiểm khả thi fingerprint purge khi dựng lại.
fn retention_expired(occurred_at: UnixSeconds, now: UnixSeconds) -> bool {
    occurred_at
        .get()
        .checked_add(RETENTION_SECS)
        .is_some_and(|deadline| deadline <= now.get())
}

/// Ba cặp kind audit duy nhất một thao tác nguồn vòng đời phát trong
/// cùng một giao dịch `Applied` theo đúng thứ tự hiệu ứng, nên cùng
/// một UUID nguồn mang tối đa hai entry theo khóa khử trùng lặp
/// `(source UUID, kind)`: commit chuyển chủ vượt hạn mức
/// (`TransferCommitted` rồi `OverLimitStarted`), và `observe_time`
/// vừa chuyển pha vừa ghi nhận quá hạn vượt hạn mức
/// (`ProviderDeletionStarted`/`TransferTimedOut` rồi
/// `OverLimitOverdue`). Mọi cặp khác, cặp ngược thứ tự và entry thứ
/// ba cùng UUID đều xung đột. Dùng chung cho append và dựng lại.
const fn is_valid_audit_pair(first: SpaceAuditKind, second: SpaceAuditKind) -> bool {
    matches!(
        (first, second),
        (
            SpaceAuditKind::Lifecycle(LifecycleEventKind::TransferCommitted),
            SpaceAuditKind::Lifecycle(LifecycleEventKind::OverLimitStarted),
        ) | (
            SpaceAuditKind::Lifecycle(LifecycleEventKind::ProviderDeletionStarted),
            SpaceAuditKind::Lifecycle(LifecycleEventKind::OverLimitOverdue),
        ) | (
            SpaceAuditKind::Lifecycle(LifecycleEventKind::TransferTimedOut),
            SpaceAuditKind::Lifecycle(LifecycleEventKind::OverLimitOverdue),
        )
    )
}

impl EntryAxes {
    /// Nhất quán nội tại của các trục đã trình bày, dùng chung cho
    /// khẳng định append/đóng và entry dựng lại từ bản ghi: biến thể
    /// nguồn khớp kind, `item_id` đúng nguồn tệp/upload, deadline
    /// đúng yêu cầu xóa tệp giữ 24 giờ, tập trường cấu hình đã đổi
    /// không rỗng, actor cấu hình/upload là tài khoản.
    fn validate(self) -> Result<(), SpaceAuditLogError> {
        let Self {
            source,
            kind,
            actor,
            item_id,
            recovery_deadline,
            occurred_at,
        } = self;
        let mismatch = SpaceAuditLogError::AssertionMismatch;
        match (source, kind) {
            (SpaceAuditSource::Lifecycle(_), SpaceAuditKind::Lifecycle(_))
            | (SpaceAuditSource::Migration(_), SpaceAuditKind::Migration(_)) => {
                if item_id.is_some() || recovery_deadline.is_some() {
                    return Err(mismatch);
                }
            }
            (SpaceAuditSource::Item(_), SpaceAuditKind::Item(item_kind)) => {
                if item_id.is_none() {
                    return Err(mismatch);
                }
                match (item_kind, recovery_deadline) {
                    (ItemAuditKind::DeletionRequested, Some(deadline)) => {
                        let expected = occurred_at
                            .get()
                            .checked_add(RECOVERY_HOLD_SECS)
                            .map(UnixSeconds::new);
                        if expected != Some(deadline) {
                            return Err(mismatch);
                        }
                    }
                    (ItemAuditKind::DeletionRequested, None) => {}
                    (_, None) => {}
                    (_, Some(_)) => return Err(mismatch),
                }
            }
            (SpaceAuditSource::Upload(_), SpaceAuditKind::Upload(_)) => {
                if item_id.is_none()
                    || recovery_deadline.is_some()
                    || !matches!(actor, SpaceAuditActor::Account(_))
                {
                    return Err(mismatch);
                }
            }
            (SpaceAuditSource::Config(_), SpaceAuditKind::Config(config_kind)) => {
                if item_id.is_some()
                    || recovery_deadline.is_some()
                    || !matches!(actor, SpaceAuditActor::Account(_))
                {
                    return Err(mismatch);
                }
                if let SpaceConfigAuditKind::ConfigurationChanged { changed_fields } = config_kind
                    && changed_fields.is_empty()
                {
                    return Err(mismatch);
                }
            }
            _ => return Err(mismatch),
        }
        Ok(())
    }
}

/// Đối chiếu chéo khẳng định với sự kiện nguồn đính kèm và loại trường
/// thừa tại biên: nguồn tệp/upload bắt buộc đính kèm đúng sự kiện của
/// nó khớp mọi trục lưu trữ; nguồn khác đính kèm sự kiện là lệch.
fn validate_assertion(
    assertion: &VerifiedSpaceAuditAppendAssertion,
) -> Result<(), SpaceAuditLogError> {
    let mismatch = SpaceAuditLogError::AssertionMismatch;
    assertion.axes().validate()?;
    match assertion.source {
        SpaceAuditSource::Item(_) => {
            if assertion.upload_event.is_some() {
                return Err(mismatch);
            }
            let event = assertion.item_event.ok_or(mismatch)?;
            // Chế độ xóa của sự kiện quyết định deadline: giữ 24 giờ
            // thì deadline bắt buộc có (đã kiểm bằng occurred + 24 giờ
            // ở `EntryAxes::validate`), xóa ngay thì bắt buộc không.
            // added_by/requested_by/cause bị loại tại đây, không lưu.
            let deadline_consistent = match (event.kind, event.mode) {
                (ItemAuditKind::DeletionRequested, DeleteMode::Recovery24h) => {
                    event.recovery_deadline.is_some()
                }
                _ => event.recovery_deadline.is_none(),
            };
            if event.space_id != assertion.space_id
                || SpaceAuditKind::Item(event.kind) != assertion.kind
                || SpaceAuditActor::from(event.actor) != assertion.actor
                || assertion.item_id != Some(event.item_id)
                || assertion.recovery_deadline != event.recovery_deadline
                || assertion.occurred_at != event.occurred_at
                || !deadline_consistent
            {
                return Err(mismatch);
            }
        }
        SpaceAuditSource::Upload(_) => {
            if assertion.item_event.is_some() {
                return Err(mismatch);
            }
            let event = assertion.upload_event.ok_or(mismatch)?;
            // quota_bytes/epoch/added_by bị loại tại đây, không lưu.
            if event.space_id != assertion.space_id
                || SpaceAuditKind::Upload(event.kind) != assertion.kind
                || assertion.actor != SpaceAuditActor::Account(event.actor)
                || assertion.item_id != Some(event.item_id)
                || assertion.recovery_deadline.is_some()
                || assertion.occurred_at != event.occurred_at
            {
                return Err(mismatch);
            }
        }
        _ => {
            if assertion.item_event.is_some() || assertion.upload_event.is_some() {
                return Err(mismatch);
            }
        }
    }
    Ok(())
}

/// Kế hoạch append đã qua **mọi** kiểm tra của
/// [`SpaceAuditLog::append`] mà chưa mutate sổ: composite nội bộ
/// crate (đổi cấu hình nguyên tử năm aggregate) lập kế hoạch cho mọi
/// đích trước, rồi mới commit tất cả vô điều kiện, nên lỗi ở bất kỳ
/// đích nào cũng không để lại mutation dở. Chỉ nội bộ crate dựng/giữ
/// (`pub(crate)`, trường riêng tư, không `Clone`, `Debug` che);
/// commit qua `SpaceAuditLog::commit_append` không trả `Result`,
/// không panic vì mọi giá trị checked (sequence/`generation`) đã
/// tính sẵn trong kế hoạch và caller giữ `&mut` sổ suốt khoảng giữa.
pub(crate) struct SpaceAuditAppendPlan {
    kind: SpaceAuditAppendPlanKind,
}

enum SpaceAuditAppendPlanKind {
    /// Append tươi: entry sẽ ghi ở `sequence` này, `generation` sổ
    /// sau ghi là giá trị này.
    Fresh {
        axes: EntryAxes,
        sequence: u64,
        generation: u64,
    },
    /// Thử lại exact theo khóa `(source UUID, kind)`: commit không
    /// ghi gì, trả `AlreadyApplied` như `append` hiện hữu.
    AlreadyApplied,
}

impl SpaceAuditAppendPlan {
    /// Sequence entry sẽ ghi khi commit; `None` ở thử lại exact
    /// (không entry mới).
    pub(crate) const fn sequence(&self) -> Option<u64> {
        match self.kind {
            SpaceAuditAppendPlanKind::Fresh { sequence, .. } => Some(sequence),
            SpaceAuditAppendPlanKind::AlreadyApplied => None,
        }
    }
}

impl fmt::Debug for SpaceAuditAppendPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceAuditAppendPlan(..)")
    }
}

/// Aggregate sổ nhật ký của một space. Không `Clone`/`Copy`/`Default`/
/// `Serialize`, không cache qua request: dựng lại từ bản ghi trong
/// giao dịch, ghi CAS `generation` cùng aggregate nguồn + outbox.
pub struct SpaceAuditLog {
    space_id: SpaceId,
    policy: SpaceAuditLogPolicy,
    phase: SpaceAuditLogPhase,
    entries: Vec<StoredEntry>,
    first_sequence: u64,
    last_sequence: u64,
    purged_count: u64,
    created_at: UnixSeconds,
    last_occurred_at: Option<UnixSeconds>,
    generation: u64,
    last_operation: Option<SpaceAuditOperationFingerprint>,
}

impl fmt::Debug for SpaceAuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpaceAuditLog")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl SpaceAuditLog {
    /// Genesis rỗng cho space mới tạo: `generation` 1, chưa entry/thao
    /// tác cuối, mốc tạo là `now` phía server. Kế hoạch
    /// [`crate::space_creation::plan_space_creation`] dựng genesis
    /// này trong bundle tạo space và append `SpaceCreated` sequence 1
    /// tại chỗ; genesis rỗng tự thân không cấp quyền tạo space.
    ///
    /// # Errors
    ///
    /// [`SpaceAuditLogError::InvalidPolicy`] khi trần không dương.
    pub(crate) fn create(
        space_id: SpaceId,
        policy: SpaceAuditLogPolicy,
        now: UnixSeconds,
    ) -> Result<Self, SpaceAuditLogError> {
        policy.validate()?;
        Ok(Self {
            space_id,
            policy,
            phase: SpaceAuditLogPhase::Open,
            entries: Vec::new(),
            first_sequence: 1,
            last_sequence: 0,
            purged_count: 0,
            created_at: now,
            last_occurred_at: None,
            generation: 1,
            last_operation: None,
        })
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn policy(&self) -> SpaceAuditLogPolicy {
        self.policy
    }

    #[must_use]
    pub const fn phase(&self) -> SpaceAuditLogPhase {
        self.phase
    }

    /// Phiên bản bản ghi cho CAS: genesis 1, tăng checked mỗi lần ghi
    /// `Applied` (append/purge/đóng); `AlreadyApplied`/`NoChange`/
    /// xem không tăng.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Sequence entry cuối đã ghi (kể cả entry đóng trong tombstone);
    /// 0 khi chưa entry nào. Không tái dùng sau purge/đóng.
    #[must_use]
    pub const fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Sequence entry còn theo dõi đầu tiên; khi không còn entry là
    /// `last_sequence + 1` (bão hòa ở `u64::MAX`, append sau đó fail
    /// checked).
    #[must_use]
    pub const fn first_sequence(&self) -> u64 {
        self.first_sequence
    }

    /// Tổng số entry đã purge theo retention 90 ngày (không gồm entry
    /// bị xóa khi đóng sổ, số đó nằm ở fingerprint đóng).
    #[must_use]
    pub const fn purged_count(&self) -> u64 {
        self.purged_count
    }

    #[must_use]
    pub fn tracked_count(&self) -> u64 {
        u64::try_from(self.entries.len()).unwrap_or(u64::MAX)
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), SpaceAuditLogError> {
        if now < self.created_at || self.last_occurred_at.is_some_and(|last| now < last) {
            return Err(SpaceAuditLogError::ClockRollback);
        }
        Ok(())
    }

    fn check_occurred_at(
        &self,
        occurred_at: UnixSeconds,
        now: UnixSeconds,
    ) -> Result<(), SpaceAuditLogError> {
        if occurred_at < self.created_at
            || occurred_at > now
            || self.last_occurred_at.is_some_and(|last| occurred_at < last)
        {
            return Err(SpaceAuditLogError::AssertionMismatch);
        }
        Ok(())
    }

    /// Tiền kiểm chung append/đóng theo đúng thứ tự cố định: policy →
    /// đồng hồ → space → nhất quán khẳng định/đối chiếu sự kiện nguồn.
    fn check_assertion_preamble(
        &self,
        assertion: &VerifiedSpaceAuditAppendAssertion,
        now: UnixSeconds,
    ) -> Result<(), SpaceAuditLogError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        if assertion.space_id != self.space_id {
            return Err(SpaceAuditLogError::AssertionMismatch);
        }
        validate_assertion(assertion)
    }

    fn has_tracked_source_uuid(&self, uuid: Uuid) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.axes.source.operation_uuid() == uuid)
    }

    fn next_generation(&self) -> Result<u64, SpaceAuditLogError> {
        self.generation
            .checked_add(1)
            .ok_or(SpaceAuditLogError::GenerationExhausted)
    }

    fn next_sequence(&self) -> Result<u64, SpaceAuditLogError> {
        self.last_sequence
            .checked_add(1)
            .ok_or(SpaceAuditLogError::SequenceExhausted)
    }

    /// Ghi một entry từ kết cục `Applied` của aggregate nguồn. Thứ tự
    /// kiểm cố định: policy → đồng hồ → space → nhất quán khẳng định/
    /// đối chiếu sự kiện nguồn → nhận diện thử lại/xung đột → pha →
    /// mốc sự kiện → vị trí `SpaceCreated` → trần → sequence/
    /// `generation` checked. `SpaceDeleted` không append thường.
    /// Khóa khử trùng lặp là `(source UUID, kind)`; cùng UUID khác
    /// kind chỉ đi tiếp khi là entry thứ hai của một trong ba cặp hợp
    /// lệ trong cùng giao dịch thao tác nguồn (doc module), lỗi ở
    /// entry thứ hai (kể cả `LogFull`) buộc tầng gọi rollback toàn
    /// giao dịch đó.
    ///
    /// # Errors
    ///
    /// Mọi lý do từ chối đều là biến thể của [`SpaceAuditLogError`]
    /// với cùng `public_code` generic; sổ không đổi khi lỗi, khẳng
    /// định đã trình bị cháy.
    pub fn append(
        &mut self,
        assertion: VerifiedSpaceAuditAppendAssertion,
        now: UnixSeconds,
    ) -> Result<SpaceAuditOutcome, SpaceAuditLogError> {
        let plan = self.plan_append(assertion, now)?;
        Ok(self.commit_append(plan))
    }

    /// Entry còn theo dõi mang đúng UUID nguồn này (mọi biến thể
    /// nguồn), cho composite nội bộ crate đối chiếu danh tính audit
    /// của một thao tác trước khi lập kế hoạch ghi: entry vắng mặt
    /// (đã purge) phân biệt được với entry còn theo dõi lệch trục.
    /// Thuần đọc, không cấp quyền xem nhật ký.
    pub(crate) fn tracked_entries_for_source_uuid(&self, uuid: Uuid) -> Vec<SpaceAuditEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.axes.source.operation_uuid() == uuid)
            .map(|entry| entry.to_entry())
            .collect()
    }

    /// Fingerprint thao tác cuối đã ghi, cho composite nội bộ crate
    /// đối chiếu danh tính khi entry tương ứng đã purge khỏi sổ.
    pub(crate) const fn last_operation_fingerprint(
        &self,
    ) -> Option<&SpaceAuditOperationFingerprint> {
        self.last_operation.as_ref()
    }

    /// Lập kế hoạch append: **toàn bộ** kiểm tra của
    /// [`SpaceAuditLog::append`] (cùng thứ tự cố định, cùng lỗi) mà
    /// không mutate sổ; khẳng định vẫn tiêu hao theo giá trị kể cả
    /// khi bị từ chối. Kế hoạch tươi mang sequence/`generation` đã
    /// checked; thử lại exact là kế hoạch không ghi. Chỉ nội bộ
    /// crate: composite nguyên tử lập kế hoạch mọi đích trước rồi
    /// commit tất cả, `append` công khai giữ nguyên hành vi qua
    /// đúng cặp plan/commit này.
    ///
    /// # Errors
    ///
    /// Như [`SpaceAuditLog::append`]; sổ không đổi khi lỗi.
    pub(crate) fn plan_append(
        &self,
        assertion: VerifiedSpaceAuditAppendAssertion,
        now: UnixSeconds,
    ) -> Result<SpaceAuditAppendPlan, SpaceAuditLogError> {
        self.check_assertion_preamble(&assertion, now)?;
        if assertion.kind.is_space_deleted() {
            return Err(SpaceAuditLogError::AssertionMismatch);
        }
        // Khóa khử trùng lặp append là `(source UUID, kind)` với kind
        // bằng nhau toàn bộ gồm payload (vd `ConfigurationChanged`
        // khác `changed_fields` là khác kind). Cùng khóa khác
        // actor/`occurred_at`/`item_id`/`recovery_deadline` xung đột,
        // exact là `AlreadyApplied`. Cùng UUID khác kind chỉ là entry
        // thứ hai của một cặp hợp lệ (xem `is_valid_audit_pair`) khi
        // nguồn bằng nhau nguyên vẹn, cùng `occurred_at` với entry
        // đầu, entry đầu là entry cuối còn theo dõi và thao tác cuối
        // chính là fingerprint append của nó; không ép actor bằng
        // nhau. Ngoài các điều kiện đó khác kind cùng UUID, cặp ngược
        // và entry thứ ba đều xung đột.
        let source_uuid = assertion.source.operation_uuid();
        if let Some(last) = &self.last_operation
            && last.operation_uuid() == source_uuid
        {
            match last {
                // Khác kind với append cuối chưa kết luận ngay: có thể
                // là entry thứ hai của cặp hợp lệ, hoặc thử lại exact
                // entry đầu sau khi cả cặp đã ghi; rơi xuống quét entry
                // còn theo dõi theo `(UUID, kind)` rồi xét cặp.
                SpaceAuditOperationFingerprint::Append { kind, .. } if *kind != assertion.kind => {}
                // Cùng khóa với append cuối, hoặc UUID trùng thao tác
                // purge/đóng cuối (không nới theo kind): exact append
                // là kế hoạch `AlreadyApplied`, còn lại xung đột.
                _ => {
                    return if last.append_axes() == Some(assertion.axes()) {
                        Ok(SpaceAuditAppendPlan {
                            kind: SpaceAuditAppendPlanKind::AlreadyApplied,
                        })
                    } else {
                        Err(SpaceAuditLogError::OperationConflict)
                    };
                }
            }
        }
        let same_uuid: Vec<&StoredEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.axes.source.operation_uuid() == source_uuid)
            .collect();
        if let Some(tracked) = same_uuid
            .iter()
            .find(|entry| entry.axes.kind == assertion.kind)
        {
            return if tracked.axes == assertion.axes() {
                Ok(SpaceAuditAppendPlan {
                    kind: SpaceAuditAppendPlanKind::AlreadyApplied,
                })
            } else {
                Err(SpaceAuditLogError::OperationConflict)
            };
        }
        if !same_uuid.is_empty() {
            // Khác kind với mọi entry cùng UUID còn theo dõi: chỉ
            // entry thứ hai của cặp hợp lệ mới đi tiếp được xuống các
            // kiểm pha/trần bên dưới (sổ đầy vẫn `LogFull` và tầng gọi
            // rollback toàn giao dịch thao tác nguồn).
            let eligible_second = same_uuid.len() == 1 && {
                let first = same_uuid[0];
                is_valid_audit_pair(first.axes.kind, assertion.kind)
                    && first.axes.source == assertion.source
                    && first.axes.occurred_at == assertion.occurred_at
                    && self.entries.last().is_some_and(|last| {
                        last.sequence == first.sequence && last.sequence == self.last_sequence
                    })
                    && matches!(
                        &self.last_operation,
                        Some(
                            fingerprint @ SpaceAuditOperationFingerprint::Append {
                                sequence,
                                resulting_generation,
                                ..
                            },
                        ) if fingerprint.append_axes() == Some(first.axes)
                            && *sequence == first.sequence
                            && *resulting_generation == self.generation
                    )
            };
            if !eligible_second {
                return Err(SpaceAuditLogError::OperationConflict);
            }
        } else if matches!(
            &self.last_operation,
            Some(SpaceAuditOperationFingerprint::Append { source, .. })
                if source.operation_uuid() == source_uuid
        ) {
            // Append cuối trùng UUID khác kind nhưng entry của nó
            // không còn theo dõi (đã purge): không đủ điều kiện cặp,
            // tái dùng UUID khác kind là xung đột, không phải append
            // tươi.
            return Err(SpaceAuditLogError::OperationConflict);
        }
        if self.phase != SpaceAuditLogPhase::Open {
            return Err(SpaceAuditLogError::InvalidPhase);
        }
        self.check_occurred_at(assertion.occurred_at, now)?;
        if (self.last_sequence == 0) != assertion.kind.is_space_created() {
            return Err(SpaceAuditLogError::AssertionMismatch);
        }
        if self.tracked_count() >= self.policy.max_tracked_entries {
            return Err(SpaceAuditLogError::LogFull);
        }
        let sequence = self.next_sequence()?;
        let generation = self.next_generation()?;
        Ok(SpaceAuditAppendPlan {
            kind: SpaceAuditAppendPlanKind::Fresh {
                axes: assertion.axes(),
                sequence,
                generation,
            },
        })
    }

    /// Commit kế hoạch append đã tiền kiểm: ghi đúng một entry (hoặc
    /// không ghi gì ở thử lại exact) và trả kết cục như `append`.
    /// Vô điều kiện, không `Result`, không panic: mọi điều kiện khả
    /// thi đã kiểm ở `plan_append` và caller giữ `&mut` sổ suốt
    /// khoảng giữa nên kế hoạch không stale. Chỉ nội bộ crate.
    pub(crate) fn commit_append(&mut self, plan: SpaceAuditAppendPlan) -> SpaceAuditOutcome {
        match plan.kind {
            SpaceAuditAppendPlanKind::AlreadyApplied => SpaceAuditOutcome::AlreadyApplied,
            SpaceAuditAppendPlanKind::Fresh {
                axes,
                sequence,
                generation,
            } => {
                if self.entries.is_empty() {
                    self.first_sequence = sequence;
                }
                self.entries.push(StoredEntry { sequence, axes });
                self.last_sequence = sequence;
                self.last_occurred_at = Some(axes.occurred_at);
                self.generation = generation;
                self.last_operation = Some(SpaceAuditOperationFingerprint::from_axes(
                    axes, sequence, generation,
                ));
                SpaceAuditOutcome::Applied {
                    effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence }],
                }
            }
        }
    }

    /// Purge tiền tố entry hết retention 90 ngày tại `now` phía
    /// server. `lifecycle` là aggregate vòng đời hiện tại của cùng
    /// space đọc trong cùng giao dịch: recovery hold/chờ xóa
    /// provider/`Deleted` chặn purge. Không entry hết hạn là
    /// `NoChange` không ghi/không tiêu hao `operation_id`.
    ///
    /// # Errors
    ///
    /// Mọi lý do từ chối đều là biến thể của [`SpaceAuditLogError`]
    /// với cùng `public_code` generic; sổ không đổi khi lỗi.
    pub fn purge_expired(
        &mut self,
        operation_id: SpaceAuditOperationId,
        lifecycle: &SpaceLifecycle,
        now: UnixSeconds,
    ) -> Result<SpaceAuditOutcome, SpaceAuditLogError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        if lifecycle.space_id() != self.space_id {
            return Err(SpaceAuditLogError::SnapshotMismatch);
        }
        if let Some(last) = &self.last_operation
            && last.operation_uuid() == operation_id.as_uuid()
        {
            let exact = matches!(
                last,
                SpaceAuditOperationFingerprint::Purge {
                    operation_id: recorded,
                    now: recorded_now,
                    ..
                } if *recorded == operation_id && *recorded_now == now
            );
            return retry_outcome(exact);
        }
        if self.has_tracked_source_uuid(operation_id.as_uuid()) {
            return Err(SpaceAuditLogError::OperationConflict);
        }
        if self.phase != SpaceAuditLogPhase::Open {
            return Err(SpaceAuditLogError::InvalidPhase);
        }
        if matches!(
            lifecycle.phase(),
            LifecyclePhase::RecoveryHold { .. }
                | LifecyclePhase::DeletePendingProvider { .. }
                | LifecyclePhase::Deleted { .. }
        ) {
            return Err(SpaceAuditLogError::InvalidPhase);
        }
        let expired = self
            .entries
            .iter()
            .take_while(|entry| retention_expired(entry.axes.occurred_at, now))
            .count();
        if expired == 0 {
            return Ok(SpaceAuditOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        let through_sequence = self.entries[expired - 1].sequence;
        let count = u64::try_from(expired).map_err(|_| SpaceAuditLogError::InvalidRecord)?;
        self.purged_count = self
            .purged_count
            .checked_add(count)
            .ok_or(SpaceAuditLogError::InvalidRecord)?;
        self.entries.drain(..expired);
        self.first_sequence = self
            .entries
            .first()
            .map_or_else(|| self.last_sequence.saturating_add(1), |e| e.sequence);
        self.generation = generation;
        self.last_operation = Some(SpaceAuditOperationFingerprint::Purge {
            operation_id,
            now,
            count,
            through_sequence,
            resulting_generation: generation,
        });
        Ok(SpaceAuditOutcome::Applied {
            effects: vec![SpaceAuditEffect::AuditEntriesPurged {
                count,
                through_sequence,
            }],
        })
    }

    /// Đóng sổ tiêu thụ cặp `Audit(SpaceDeleted)` + `DeleteAuditLog`
    /// của vòng đời: ghi entry cuối vào tombstone rồi xóa toàn bộ
    /// entry, sang `Deleted` terminal. Thử lại exact thao tác đóng
    /// nhận `AlreadyApplied` không hiệu ứng; append/purge sau đó bị
    /// từ chối. Trần entry không chặn đóng.
    ///
    /// # Errors
    ///
    /// Mọi lý do từ chối đều là biến thể của [`SpaceAuditLogError`]
    /// với cùng `public_code` generic; sổ không đổi khi lỗi, khẳng
    /// định đã trình bị cháy.
    pub fn close_with_final_entry(
        &mut self,
        assertion: VerifiedSpaceAuditAppendAssertion,
        now: UnixSeconds,
    ) -> Result<SpaceAuditOutcome, SpaceAuditLogError> {
        self.check_assertion_preamble(&assertion, now)?;
        let SpaceAuditSource::Lifecycle(source) = assertion.source else {
            return Err(SpaceAuditLogError::AssertionMismatch);
        };
        if !assertion.kind.is_space_deleted() {
            return Err(SpaceAuditLogError::AssertionMismatch);
        }
        if let Some(last) = &self.last_operation
            && last.operation_uuid() == source.as_uuid()
        {
            let exact = matches!(
                last,
                SpaceAuditOperationFingerprint::Close {
                    source: recorded,
                    actor,
                    occurred_at,
                    ..
                } if *recorded == source
                    && *actor == assertion.actor
                    && *occurred_at == assertion.occurred_at
            );
            return retry_outcome(exact);
        }
        if self.has_tracked_source_uuid(source.as_uuid()) {
            return Err(SpaceAuditLogError::OperationConflict);
        }
        if self.phase != SpaceAuditLogPhase::Open || self.last_sequence == 0 {
            return Err(SpaceAuditLogError::InvalidPhase);
        }
        self.check_occurred_at(assertion.occurred_at, now)?;
        let sequence = self.next_sequence()?;
        let generation = self.next_generation()?;
        let entry_count = self
            .tracked_count()
            .checked_add(1)
            .ok_or(SpaceAuditLogError::InvalidRecord)?;
        self.entries.clear();
        self.phase = SpaceAuditLogPhase::Deleted;
        self.last_sequence = sequence;
        self.first_sequence = sequence.saturating_add(1);
        self.last_occurred_at = Some(assertion.occurred_at);
        self.generation = generation;
        self.last_operation = Some(SpaceAuditOperationFingerprint::Close {
            source,
            actor: assertion.actor,
            occurred_at: assertion.occurred_at,
            sequence,
            entry_count,
            resulting_generation: generation,
        });
        Ok(SpaceAuditOutcome::Applied {
            effects: vec![SpaceAuditEffect::AuditLogDeleted { entry_count }],
        })
    }

    /// Entry còn theo dõi với sequence lớn hơn `after_sequence`, tăng
    /// dần, tối đa `limit` (tầng gọi cấp, không mặc định trang). Chỉ
    /// trả khi vòng đời cấp quyền `ViewAuditLog` trên ảnh chụp hiện
    /// tại; xem không ghi entry/không đổi `generation`.
    ///
    /// # Errors
    ///
    /// [`SpaceAuditLogError::InvalidLimit`] khi `limit = 0`;
    /// [`SpaceAuditLogError::NotAuthorized`] khi sổ `Deleted` hoặc
    /// vòng đời không cấp quyền trên ảnh chụp này; các lý do còn lại
    /// cùng `public_code` generic.
    pub fn entries_visible(
        &self,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        now: UnixSeconds,
        after_sequence: u64,
        limit: usize,
    ) -> Result<Vec<SpaceAuditEntry>, SpaceAuditLogError> {
        if limit == 0 {
            return Err(SpaceAuditLogError::InvalidLimit);
        }
        if self.phase != SpaceAuditLogPhase::Open {
            return Err(SpaceAuditLogError::NotAuthorized);
        }
        if lifecycle.space_id() != self.space_id || snapshot.space_id != self.space_id {
            return Err(SpaceAuditLogError::SnapshotMismatch);
        }
        self.check_clock(now)?;
        if !lifecycle.authorize_action(snapshot, Action::ViewAuditLog, now) {
            return Err(SpaceAuditLogError::NotAuthorized);
        }
        Ok(self
            .entries
            .iter()
            .filter(|entry| entry.sequence > after_sequence)
            .take(limit)
            .map(|entry| entry.to_entry())
            .collect())
    }
}

/// Bản ghi lưu trữ của sổ nhật ký. Trường riêng tư, không
/// `Clone`/`Copy`/`Default`/`Serialize`: tầng gọi ánh xạ hàng CSDL qua
/// `SpaceAuditLogRecord::from_storage` và tính nhất quán kiểm ở
/// `SpaceAuditLog::rehydrate`, không ở đây. Entry trong bản ghi là
/// entry còn theo dõi (tombstone `Deleted` rỗng); entry đã purge/đóng
/// không còn trong bản ghi, chỉ `purged_count`/`first_sequence`/
/// fingerprint thao tác cuối giữ dấu vết.
pub struct SpaceAuditLogRecord {
    space_id: SpaceId,
    policy: SpaceAuditLogPolicy,
    phase: SpaceAuditLogPhase,
    entries: Vec<SpaceAuditEntry>,
    first_sequence: u64,
    last_sequence: u64,
    purged_count: u64,
    created_at: UnixSeconds,
    last_occurred_at: Option<UnixSeconds>,
    generation: u64,
    last_operation: Option<SpaceAuditOperationFingerprint>,
}

impl fmt::Debug for SpaceAuditLogRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpaceAuditLogRecord")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl SpaceAuditLogRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `SpaceAuditLog::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_storage(
        space_id: SpaceId,
        policy: SpaceAuditLogPolicy,
        phase: SpaceAuditLogPhase,
        entries: Vec<SpaceAuditEntry>,
        first_sequence: u64,
        last_sequence: u64,
        purged_count: u64,
        created_at: UnixSeconds,
        last_occurred_at: Option<UnixSeconds>,
        generation: u64,
        last_operation: Option<SpaceAuditOperationFingerprint>,
    ) -> Self {
        Self {
            space_id,
            policy,
            phase,
            entries,
            first_sequence,
            last_sequence,
            purged_count,
            created_at,
            last_occurred_at,
            generation,
            last_operation,
        }
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn policy(&self) -> SpaceAuditLogPolicy {
        self.policy
    }

    #[must_use]
    pub const fn phase(&self) -> SpaceAuditLogPhase {
        self.phase
    }

    #[must_use]
    pub fn entries(&self) -> &[SpaceAuditEntry] {
        &self.entries
    }

    #[must_use]
    pub const fn first_sequence(&self) -> u64 {
        self.first_sequence
    }

    #[must_use]
    pub const fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    #[must_use]
    pub const fn purged_count(&self) -> u64 {
        self.purged_count
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    #[must_use]
    pub const fn last_occurred_at(&self) -> Option<UnixSeconds> {
        self.last_occurred_at
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<&SpaceAuditOperationFingerprint> {
        self.last_operation.as_ref()
    }
}

impl SpaceAuditLog {
    /// Bản ghi hiện tại để tầng gọi ghi CAS `generation` trong cùng
    /// giao dịch với aggregate nguồn + outbox hiệu ứng.
    #[must_use]
    pub fn to_record(&self) -> SpaceAuditLogRecord {
        SpaceAuditLogRecord {
            space_id: self.space_id,
            policy: self.policy,
            phase: self.phase,
            entries: self.entries.iter().map(|entry| entry.to_entry()).collect(),
            first_sequence: self.first_sequence,
            last_sequence: self.last_sequence,
            purged_count: self.purged_count,
            created_at: self.created_at,
            last_occurred_at: self.last_occurred_at,
            generation: self.generation,
            last_operation: self
                .last_operation
                .as_ref()
                .map(SpaceAuditOperationFingerprint::duplicate),
        }
    }

    /// Dựng lại aggregate từ bản ghi đối chiếu binding kỳ vọng độc lập
    /// (space + policy) và giờ server `now`. Mọi bản ghi bất khả thi
    /// fail-closed [`SpaceAuditLogError::InvalidRecord`] (lệch binding
    /// là `SnapshotMismatch`, policy không dương là `InvalidPolicy`):
    /// sequence liên tục từ `first_sequence`, `occurred_at` không
    /// giảm và trong `[created_at, now]`, trục entry nhất quán nguồn,
    /// không trùng `(UUID, kind)` và hai entry một UUID chỉ là cặp
    /// hợp lệ đúng thứ tự/liên tiếp/cùng mốc, `purged_count`/
    /// `first_sequence` khớp sequence, pha khớp thao tác cuối,
    /// fingerprint khớp entry cuối/`generation` và fingerprint purge
    /// khả thi tại mốc purge của nó, `generation` trong khoảng khả
    /// thi exact từ genesis + entry đã ghi (append/đóng) + số lần
    /// purge (sàn + trần: mỗi lần purge xóa ít nhất một entry nên số
    /// lần purge suy từ `generation` không quá `purged_count`,
    /// fingerprint purge cuối không xóa quá số entry còn lại sau các
    /// lần purge trước, và nếu chỉ có đúng một lần purge thì lần đó
    /// xóa toàn bộ `purged_count`).
    ///
    /// # Errors
    ///
    /// Biến thể của [`SpaceAuditLogError`] với cùng `public_code`
    /// generic; không aggregate nào được dựng khi lỗi.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: SpaceAuditLogRecord,
        expected: ExpectedSpaceAuditLogBinding,
        now: UnixSeconds,
    ) -> Result<Self, SpaceAuditLogError> {
        let invalid = SpaceAuditLogError::InvalidRecord;
        record.policy.validate()?;
        if record.space_id != expected.space_id || record.policy != expected.policy {
            return Err(SpaceAuditLogError::SnapshotMismatch);
        }
        if record.generation == 0
            || record.first_sequence == 0
            || record.created_at > now
            || record
                .last_occurred_at
                .is_some_and(|last| last < record.created_at || last > now)
            || u64::try_from(record.entries.len()).unwrap_or(u64::MAX)
                > record.policy.max_tracked_entries
        {
            return Err(invalid);
        }
        // Genesis rỗng: trạng thái duy nhất không thao tác cuối.
        if record.last_sequence == 0 {
            if record.phase != SpaceAuditLogPhase::Open
                || !record.entries.is_empty()
                || record.first_sequence != 1
                || record.purged_count != 0
                || record.last_occurred_at.is_some()
                || record.generation != 1
                || record.last_operation.is_some()
            {
                return Err(invalid);
            }
            return Ok(Self::from_record(record));
        }
        if record.last_occurred_at.is_none() || record.last_operation.is_none() {
            return Err(invalid);
        }
        // Entry còn theo dõi: sequence liên tục, mốc không giảm, trục
        // nhất quán, SpaceCreated đúng sequence 1 và SpaceDeleted
        // không bao giờ nằm trong sổ. UUID nguồn theo khóa
        // `(UUID, kind)`: tối đa hai entry một UUID và chỉ khi là cặp
        // hợp lệ đúng thứ tự hiệu ứng, sequence liên tiếp, cùng
        // `occurred_at`; trùng `(UUID, kind)` (kind tính cả payload),
        // quá hai entry, cặp ngoài danh sách/ngược thứ tự, không liên
        // tiếp hoặc khác mốc đều bất khả thi. Entry đơn lẻ nửa cặp
        // vẫn hợp lệ (giao dịch nguồn có thể chỉ phát một audit).
        let mut seen_sources: HashMap<Uuid, Vec<(SpaceAuditKind, u64, UnixSeconds)>> =
            HashMap::new();
        let mut previous_occurred: Option<UnixSeconds> = None;
        for (index, entry) in record.entries.iter().enumerate() {
            let offset = u64::try_from(index).map_err(|_| invalid)?;
            let expected_sequence = record.first_sequence.checked_add(offset).ok_or(invalid)?;
            if entry.sequence != expected_sequence
                || entry.occurred_at < record.created_at
                || entry.occurred_at > now
                || previous_occurred.is_some_and(|prev| entry.occurred_at < prev)
                || entry.kind.is_space_deleted()
                || entry.kind.is_space_created() != (entry.sequence == 1)
            {
                return Err(invalid);
            }
            let seen = seen_sources
                .entry(entry.source.operation_uuid())
                .or_default();
            let pair_ok = match seen.as_slice() {
                [] => true,
                [(first_kind, first_sequence, first_occurred)] => {
                    *first_kind != entry.kind
                        && is_valid_audit_pair(*first_kind, entry.kind)
                        && first_sequence.checked_add(1) == Some(entry.sequence)
                        && *first_occurred == entry.occurred_at
                }
                _ => false,
            };
            if !pair_ok {
                return Err(invalid);
            }
            seen.push((entry.kind, entry.sequence, entry.occurred_at));
            entry.axes().validate().map_err(|_| invalid)?;
            previous_occurred = Some(entry.occurred_at);
        }
        match record.entries.last() {
            Some(last) => {
                if record.phase != SpaceAuditLogPhase::Open
                    || last.sequence != record.last_sequence
                    || Some(last.occurred_at) != record.last_occurred_at
                    || record.purged_count != record.first_sequence - 1
                {
                    return Err(invalid);
                }
            }
            None => {
                if record.first_sequence != record.last_sequence.saturating_add(1) {
                    return Err(invalid);
                }
                match record.phase {
                    // Purge hết entry còn theo dõi: mọi sequence đã
                    // ghi đều đã purge.
                    SpaceAuditLogPhase::Open => {
                        if record.purged_count != record.last_sequence {
                            return Err(invalid);
                        }
                    }
                    SpaceAuditLogPhase::Deleted => {
                        if record.purged_count >= record.last_sequence {
                            return Err(invalid);
                        }
                    }
                }
            }
        }
        // Khoảng generation khả thi exact: generation tăng đúng một
        // mỗi lần ghi Applied nên generation = genesis 1 + mỗi entry
        // đã ghi một lần ghi (entry đóng tính trong last_sequence, lần
        // ghi đóng là chính nó) + số lần ghi purge. Sàn: ít nhất một
        // lần purge nếu đã purge entry nào. Trần: mỗi lần purge xóa ít
        // nhất một entry nên số lần purge không quá purged_count, tức
        // generation <= 1 + last_sequence + purged_count; vượt trần
        // (kể cả generation chế u64::MAX) là bất khả thi, không dựng
        // sổ đóng băng GenerationExhausted vĩnh viễn. Suy số lần purge
        // bằng phép trừ sau khi sàn đã qua (sàn bảo đảm không âm) thay
        // vì cộng trần trực tiếp, tránh tràn ở cực trị u64.
        // Nhánh fingerprint Append/Close: mọi lần purge đều trước thao
        // tác cuối và không count từng lần purge nào được lưu, nên
        // sàn + trần là toàn bộ ràng buộc khả thi của số lần purge suy
        // ra (0 khi purged_count = 0 do trần, từ 1 tới purged_count
        // khi purged_count > 0 do sàn + trần) — không hệ quả count
        // riêng như fingerprint Purge ở dưới. Không thao tác cuối chỉ
        // là genesis rỗng generation 1 đã exact ở trên.
        let generation_floor = 1_u64
            .checked_add(record.last_sequence)
            .and_then(|floor| floor.checked_add(u64::from(record.purged_count > 0)))
            .ok_or(invalid)?;
        if record.generation < generation_floor {
            return Err(invalid);
        }
        let purge_writes = record.generation - 1 - record.last_sequence;
        if purge_writes > record.purged_count {
            return Err(invalid);
        }
        let last_operation = record.last_operation.as_ref().ok_or(invalid)?;
        if last_operation.resulting_generation() != record.generation {
            return Err(invalid);
        }
        match last_operation {
            SpaceAuditOperationFingerprint::Append { sequence, .. } => {
                let last = record.entries.last().ok_or(invalid)?;
                if record.phase != SpaceAuditLogPhase::Open
                    || *sequence != record.last_sequence
                    || last_operation.append_axes() != Some(last.axes())
                {
                    return Err(invalid);
                }
            }
            SpaceAuditOperationFingerprint::Purge {
                operation_id,
                now: purge_now,
                count,
                through_sequence,
                ..
            } => {
                // Purge chỉ xóa tiền tố: through là sequence purge cuối
                // (= purged_count vì sequence bắt đầu 1 không lỗ), entry
                // còn lại đầu tiên chưa hết hạn tại mốc purge, định
                // danh purge không trùng nguồn entry còn lại. Purge
                // phải khả thi tại mốc của nó: mốc biên cộng retention
                // 90 ngày checked không vượt `purge_now`, với mốc biên
                // là `last_occurred_at` khi đã purge hết entry còn theo
                // dõi (entry cuối bị xóa ở chính lần purge này) và là
                // `created_at` khi còn entry (entry đầu tiên đã purge
                // không trước genesis); tràn cộng là bất khả thi.
                let first_remaining_not_expired = record
                    .entries
                    .first()
                    .is_none_or(|first| !retention_expired(first.occurred_at, *purge_now));
                let boundary = if record.entries.is_empty() {
                    record.last_occurred_at.ok_or(invalid)?
                } else {
                    record.created_at
                };
                let purge_feasible = retention_expired(boundary, *purge_now);
                // Count purge cuối exact theo số lần purge suy từ
                // generation: purged_count - count là số entry các lần
                // purge trước đã xóa. Nó bằng 0 iff purge_writes = 1
                // (lần purge duy nhất phải xóa toàn bộ purged_count,
                // count chế xuống là bất khả thi); khi purge_writes >
                // 1, purge_writes - 1 lần purge trước mỗi lần xóa ít
                // nhất một entry nên purged_count - count >=
                // purge_writes - 1, tức lần cuối xóa tối đa
                // purged_count - (purge_writes - 1) (chặt hơn count <=
                // purged_count khi đã purge nhiều lần). Fingerprint
                // purge mà purge_writes = 0 là bất khả thi; trần ở trên
                // bảo đảm purge_writes <= purged_count nên phép trừ
                // còn lại không âm.
                let prior_purge_writes = purge_writes.checked_sub(1).ok_or(invalid)?;
                let max_last_purge_count = record.purged_count - prior_purge_writes;
                if record.phase != SpaceAuditLogPhase::Open
                    || *count == 0
                    || *through_sequence != record.purged_count
                    || *count > max_last_purge_count
                    || (purge_writes == 1 && *count != record.purged_count)
                    || *purge_now < record.created_at
                    || *purge_now > now
                    || record
                        .last_occurred_at
                        .is_some_and(|last| *purge_now < last)
                    || !first_remaining_not_expired
                    || !purge_feasible
                    || seen_sources.contains_key(&operation_id.as_uuid())
                {
                    return Err(invalid);
                }
            }
            SpaceAuditOperationFingerprint::Close {
                source,
                occurred_at,
                sequence,
                entry_count,
                ..
            } => {
                if record.phase != SpaceAuditLogPhase::Deleted
                    || !record.entries.is_empty()
                    || *sequence != record.last_sequence
                    || Some(*occurred_at) != record.last_occurred_at
                    || *entry_count != record.last_sequence - record.purged_count
                    || seen_sources.contains_key(&source.as_uuid())
                {
                    return Err(invalid);
                }
            }
        }
        Ok(Self::from_record(record))
    }

    fn from_record(record: SpaceAuditLogRecord) -> Self {
        Self {
            space_id: record.space_id,
            policy: record.policy,
            phase: record.phase,
            entries: record.entries.iter().map(StoredEntry::from_entry).collect(),
            first_sequence: record.first_sequence,
            last_sequence: record.last_sequence,
            purged_count: record.purged_count,
            created_at: record.created_at,
            last_occurred_at: record.last_occurred_at,
            generation: record.generation,
            last_operation: record.last_operation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::DeviceId;
    use crate::item_deletion::ItemDeletionCause;
    use crate::lease::{AccountState, DeviceState, MembershipState, PolicyVersion};
    use crate::lifecycle::{
        ProviderDeletionEvidence, ProviderDeletionOutcome, SensitiveOperationEvidence,
        SensitiveOperationKind,
    };
    use crate::permission::{DeviceContext, MemberPermissions};
    use crate::quota::ByteCount;
    use crate::sensitive_action::AccountRestriction;
    use crate::space::{Epoch, Role};
    use crate::space_cloud_migration::SpaceCloudMigrationMode;
    use crate::space_config::ChangedFields;

    const DAY: i64 = 24 * 60 * 60;
    const ALL: MemberPermissions = MemberPermissions {
        can_view: true,
        can_add: true,
        can_delete_own_items: true,
        can_delete_space: true,
    };

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }

    fn account(n: u128) -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn owner() -> AccountId {
        account(1)
    }

    fn member() -> AccountId {
        account(2)
    }

    fn space() -> SpaceId {
        SpaceId::from_uuid(Uuid::from_u128(100)).unwrap()
    }

    fn item(n: u128) -> ItemId {
        ItemId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn policy(max: u64) -> SpaceAuditLogPolicy {
        SpaceAuditLogPolicy {
            max_tracked_entries: max,
        }
    }

    fn config_op(n: u128) -> SpaceConfigOperationId {
        SpaceConfigOperationId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn lifecycle_op(n: u128) -> LifecycleOperationId {
        LifecycleOperationId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn item_op(n: u128) -> ItemOperationId {
        ItemOperationId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn upload_op(n: u128) -> UploadOperationId {
        UploadOperationId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn migration_op(n: u128) -> SpaceCloudMigrationOperationId {
        SpaceCloudMigrationOperationId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn audit_op(n: u128) -> SpaceAuditOperationId {
        SpaceAuditOperationId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn assertion(
        source: SpaceAuditSource,
        kind: SpaceAuditKind,
        actor: SpaceAuditActor,
        occurred_at: i64,
    ) -> VerifiedSpaceAuditAppendAssertion {
        VerifiedSpaceAuditAppendAssertion::from_server_verification(
            space(),
            source,
            kind,
            actor,
            None,
            None,
            at(occurred_at),
            None,
            None,
        )
    }

    fn space_created_assertion() -> VerifiedSpaceAuditAppendAssertion {
        assertion(
            SpaceAuditSource::Config(config_op(1000)),
            SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
            SpaceAuditActor::Account(owner()),
            0,
        )
    }

    fn created_log(max: u64) -> SpaceAuditLog {
        let mut log = SpaceAuditLog::create(space(), policy(max), at(0)).unwrap();
        let outcome = log.append(space_created_assertion(), at(0)).unwrap();
        assert_eq!(
            outcome,
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 1 }]
            }
        );
        log
    }

    fn item_event(
        kind: ItemAuditKind,
        actor: ItemAuditActor,
        mode: DeleteMode,
        recovery_deadline: Option<i64>,
        occurred_at: i64,
    ) -> ItemAuditEvent {
        ItemAuditEvent {
            kind,
            space_id: space(),
            item_id: item(50),
            actor,
            added_by: member(),
            requested_by: owner(),
            cause: ItemDeletionCause::Ordinary,
            mode,
            recovery_deadline: recovery_deadline.map(at),
            occurred_at: at(occurred_at),
        }
    }

    fn item_assertion(op: u128, event: ItemAuditEvent) -> VerifiedSpaceAuditAppendAssertion {
        VerifiedSpaceAuditAppendAssertion::from_server_verification(
            space(),
            SpaceAuditSource::Item(item_op(op)),
            SpaceAuditKind::Item(event.kind),
            SpaceAuditActor::from(event.actor),
            Some(event.item_id),
            event.recovery_deadline,
            event.occurred_at,
            Some(event),
            None,
        )
    }

    fn upload_event(occurred_at: i64) -> UploadAuditEvent {
        UploadAuditEvent {
            kind: UploadAuditKind::ItemAdded,
            space_id: space(),
            item_id: item(51),
            actor: member(),
            added_by: member(),
            quota_bytes: ByteCount::new(12345),
            epoch: Epoch::INITIAL,
            occurred_at: at(occurred_at),
        }
    }

    fn upload_assertion(op: u128, event: UploadAuditEvent) -> VerifiedSpaceAuditAppendAssertion {
        VerifiedSpaceAuditAppendAssertion::from_server_verification(
            space(),
            SpaceAuditSource::Upload(upload_op(op)),
            SpaceAuditKind::Upload(event.kind),
            SpaceAuditActor::Account(event.actor),
            Some(event.item_id),
            None,
            event.occurred_at,
            None,
            Some(event),
        )
    }

    fn lifecycle() -> SpaceLifecycle {
        SpaceLifecycle::new(
            space(),
            owner(),
            Some(member()),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap()
    }

    fn snapshot(lc: &SpaceLifecycle, actor: AccountId) -> LifecycleSnapshot {
        let role = if actor == lc.owner() {
            Role::Owner
        } else {
            Role::Member
        };
        LifecycleSnapshot {
            space_id: space(),
            actor,
            device_id: DeviceId::from_uuid(Uuid::from_u128(201)).unwrap(),
            account: AccountState::Active,
            membership: MembershipState::Active(role),
            member_permissions: ALL,
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: lc.owner(),
            expected_member: lc.member(),
            epoch: lc.epoch(),
            policy_version: lc.policy_version(),
            restriction: AccountRestriction::None,
        }
    }

    fn visible(log: &SpaceAuditLog, now: i64) -> Vec<SpaceAuditEntry> {
        let lc = lifecycle();
        log.entries_visible(&lc, &snapshot(&lc, owner()), at(now), 0, 100)
            .unwrap()
    }

    fn lc_assertion(
        op: u128,
        kind: LifecycleEventKind,
        actor: SpaceAuditActor,
        occurred_at: i64,
    ) -> VerifiedSpaceAuditAppendAssertion {
        assertion(
            SpaceAuditSource::Lifecycle(lifecycle_op(op)),
            SpaceAuditKind::Lifecycle(kind),
            actor,
            occurred_at,
        )
    }

    /// Ba cặp đa-audit hợp lệ theo thứ tự hiệu ứng, kèm actor hai
    /// entry (cặp đầu cố ý khác actor: không ép actor bằng nhau).
    fn valid_pairs() -> [(
        LifecycleEventKind,
        LifecycleEventKind,
        SpaceAuditActor,
        SpaceAuditActor,
    ); 3] {
        [
            (
                LifecycleEventKind::TransferCommitted,
                LifecycleEventKind::OverLimitStarted,
                SpaceAuditActor::Account(member()),
                SpaceAuditActor::System,
            ),
            (
                LifecycleEventKind::ProviderDeletionStarted,
                LifecycleEventKind::OverLimitOverdue,
                SpaceAuditActor::System,
                SpaceAuditActor::System,
            ),
            (
                LifecycleEventKind::TransferTimedOut,
                LifecycleEventKind::OverLimitOverdue,
                SpaceAuditActor::System,
                SpaceAuditActor::System,
            ),
        ]
    }

    fn other_actor(actor: SpaceAuditActor) -> SpaceAuditActor {
        match actor {
            SpaceAuditActor::System => SpaceAuditActor::Account(owner()),
            SpaceAuditActor::Account(_) => SpaceAuditActor::System,
        }
    }

    #[test]
    fn genesis_empty_generation_one_and_policy_must_be_positive() {
        let log = SpaceAuditLog::create(space(), policy(10), at(5)).unwrap();
        assert_eq!(log.phase(), SpaceAuditLogPhase::Open);
        assert_eq!(log.generation(), 1);
        assert_eq!(log.last_sequence(), 0);
        assert_eq!(log.first_sequence(), 1);
        assert_eq!(log.purged_count(), 0);
        assert_eq!(log.tracked_count(), 0);
        assert_eq!(
            SpaceAuditLog::create(space(), policy(0), at(0)).err(),
            Some(SpaceAuditLogError::InvalidPolicy)
        );
    }

    #[test]
    fn cto_policy_bound_entries_cap_plus_minus_one_extreme() {
        for (cap, ok) in [
            (49_999_u64, true),
            (50_000, true),
            (50_001, false),
            (u64::MAX, false),
        ] {
            let result = SpaceAuditLog::create(space(), policy(cap), at(0));
            assert_eq!(result.is_ok(), ok, "cap={cap}");
            if !ok {
                assert_eq!(result.map(|_| ()), Err(SpaceAuditLogError::InvalidPolicy));
            }
        }
    }

    /// QA độc lập: record sửa policy vượt trần CTO bị rehydrate
    /// từ chối `InvalidPolicy` kể cả khi binding kỳ vọng cũng bị
    /// sửa khớp; đúng trần dựng lại được.
    #[test]
    fn qa_rehydrate_record_policy_above_cto_cap_rejected_even_if_binding_matches() {
        let log = created_log(10);
        for cap in [50_001_u64, u64::MAX] {
            let mut record = log.to_record();
            record.policy = policy(cap);
            assert_eq!(
                SpaceAuditLog::rehydrate(
                    record,
                    ExpectedSpaceAuditLogBinding {
                        space_id: space(),
                        policy: policy(cap),
                    },
                    at(0),
                )
                .map(|_| ()),
                Err(SpaceAuditLogError::InvalidPolicy),
                "cap={cap}"
            );
        }
        let mut record = log.to_record();
        record.policy = policy(50_000);
        assert!(
            SpaceAuditLog::rehydrate(
                record,
                ExpectedSpaceAuditLogBinding {
                    space_id: space(),
                    policy: policy(50_000),
                },
                at(0),
            )
            .is_ok()
        );
    }

    #[test]
    fn space_created_is_first_entry_and_only_first() {
        let mut log = SpaceAuditLog::create(space(), policy(10), at(0)).unwrap();
        // Entry đầu tiên khác SpaceCreated bị từ chối, sổ không đổi.
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member()),
                    0,
                ),
                at(0),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(log.generation(), 1);
        assert_eq!(log.last_sequence(), 0);
        let outcome = log.append(space_created_assertion(), at(0)).unwrap();
        assert_eq!(
            outcome,
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 1 }]
            }
        );
        assert_eq!(log.generation(), 2);
        // SpaceCreated lần hai (định danh khác) ở sequence 2 bị từ chối.
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Config(config_op(1001)),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                    SpaceAuditActor::Account(owner()),
                    1,
                ),
                at(1),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(log.last_sequence(), 1);
    }

    #[test]
    fn append_wraps_every_source_kind_with_minimal_payload() {
        let mut log = created_log(10);
        let cases: Vec<VerifiedSpaceAuditAppendAssertion> = vec![
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                SpaceAuditActor::Account(member()),
                10,
            ),
            upload_assertion(3000, upload_event(20)),
            item_assertion(
                4000,
                item_event(
                    ItemAuditKind::DeletionRequested,
                    ItemAuditActor::Account(owner()),
                    DeleteMode::Recovery24h,
                    Some(30 + DAY),
                    30,
                ),
            ),
            assertion(
                SpaceAuditSource::Config(config_op(1002)),
                SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                    changed_fields: ChangedFields::CACHE_ENABLED,
                }),
                SpaceAuditActor::Account(owner()),
                40,
            ),
            assertion(
                SpaceAuditSource::Migration(migration_op(5000)),
                SpaceAuditKind::Migration(SpaceCloudMigrationAuditKind::Begun {
                    mode: SpaceCloudMigrationMode::Manual,
                }),
                SpaceAuditActor::Account(owner()),
                50,
            ),
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2001)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::CloudLockSet),
                SpaceAuditActor::System,
                60,
            ),
        ];
        for (index, case) in cases.into_iter().enumerate() {
            let sequence = u64::try_from(index).unwrap() + 2;
            let outcome = log.append(case, at(60)).unwrap();
            assert_eq!(
                outcome,
                SpaceAuditOutcome::Applied {
                    effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence }]
                }
            );
        }
        assert_eq!(log.generation(), 8);
        let entries = visible(&log, 60);
        assert_eq!(entries.len(), 7);
        // item_id chỉ ở nguồn upload/tệp; deadline chỉ ở yêu cầu xóa
        // giữ 24 giờ; trường thừa quota/epoch/added_by không tồn tại
        // trong entry (kiểu đóng chỉ có các trường này).
        assert_eq!(entries[2].item_id, Some(item(51)));
        assert_eq!(entries[2].recovery_deadline, None);
        assert_eq!(entries[3].item_id, Some(item(50)));
        assert_eq!(entries[3].recovery_deadline, Some(at(30 + DAY)));
        for entry in [
            &entries[0],
            &entries[1],
            &entries[4],
            &entries[5],
            &entries[6],
        ] {
            assert_eq!(entry.item_id, None);
            assert_eq!(entry.recovery_deadline, None);
        }
        assert_eq!(entries[6].actor, SpaceAuditActor::System);
    }

    #[test]
    fn append_rejects_space_and_source_kind_mismatch() {
        let mut log = created_log(10);
        let wrong_space = VerifiedSpaceAuditAppendAssertion::from_server_verification(
            SpaceId::from_uuid(Uuid::from_u128(999)).unwrap(),
            SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
            SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
            SpaceAuditActor::Account(member()),
            None,
            None,
            at(10),
            None,
            None,
        );
        assert_eq!(
            log.append(wrong_space, at(10)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        // Nguồn vòng đời nhưng kind cấu hình.
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2001)),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::EXPIRY,
                    }),
                    SpaceAuditActor::Account(owner()),
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        // item_id trình bày ở nguồn vòng đời.
        let stray_item = VerifiedSpaceAuditAppendAssertion::from_server_verification(
            space(),
            SpaceAuditSource::Lifecycle(lifecycle_op(2002)),
            SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
            SpaceAuditActor::Account(member()),
            Some(item(50)),
            None,
            at(10),
            None,
            None,
        );
        assert_eq!(
            log.append(stray_item, at(10)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(log.last_sequence(), 1);
        assert_eq!(log.generation(), 2);
    }

    #[test]
    fn append_item_event_cross_check_fail_closed() {
        let mut log = created_log(10);
        let hold = item_event(
            ItemAuditKind::DeletionRequested,
            ItemAuditActor::Account(owner()),
            DeleteMode::Recovery24h,
            Some(10 + DAY),
            10,
        );
        // Thiếu sự kiện đính kèm.
        let missing = VerifiedSpaceAuditAppendAssertion::from_server_verification(
            space(),
            SpaceAuditSource::Item(item_op(4000)),
            SpaceAuditKind::Item(ItemAuditKind::DeletionRequested),
            SpaceAuditActor::Account(owner()),
            Some(item(50)),
            Some(at(10 + DAY)),
            at(10),
            None,
            None,
        );
        assert_eq!(
            log.append(missing, at(10)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        // Actor khẳng định lệch actor sự kiện.
        let wrong_actor = VerifiedSpaceAuditAppendAssertion::from_server_verification(
            space(),
            SpaceAuditSource::Item(item_op(4001)),
            SpaceAuditKind::Item(hold.kind),
            SpaceAuditActor::Account(member()),
            Some(hold.item_id),
            hold.recovery_deadline,
            hold.occurred_at,
            Some(hold),
            None,
        );
        assert_eq!(
            log.append(wrong_actor, at(10)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        // Giữ 24 giờ mà thiếu deadline; xóa ngay mà có deadline;
        // deadline sai mốc occurred + 24 giờ.
        for (op, event) in [
            (
                4002,
                item_event(
                    ItemAuditKind::DeletionRequested,
                    ItemAuditActor::Account(owner()),
                    DeleteMode::Recovery24h,
                    None,
                    10,
                ),
            ),
            (
                4003,
                item_event(
                    ItemAuditKind::DeletionRequested,
                    ItemAuditActor::Account(owner()),
                    DeleteMode::Immediate,
                    Some(10 + DAY),
                    10,
                ),
            ),
            (
                4004,
                item_event(
                    ItemAuditKind::DeletionRequested,
                    ItemAuditActor::Account(owner()),
                    DeleteMode::Recovery24h,
                    Some(10 + DAY + 1),
                    10,
                ),
            ),
            (
                4005,
                item_event(
                    ItemAuditKind::Restored,
                    ItemAuditActor::Account(owner()),
                    DeleteMode::Recovery24h,
                    Some(10 + DAY),
                    10,
                ),
            ),
        ] {
            assert_eq!(
                log.append(item_assertion(op, event), at(10)).err(),
                Some(SpaceAuditLogError::AssertionMismatch),
                "op {op}"
            );
        }
        // Xóa ngay không deadline và khôi phục hệ thống hợp lệ.
        assert!(matches!(
            log.append(
                item_assertion(
                    4006,
                    item_event(
                        ItemAuditKind::DeletionRequested,
                        ItemAuditActor::Account(member()),
                        DeleteMode::Immediate,
                        None,
                        10,
                    ),
                ),
                at(10),
            ),
            Ok(SpaceAuditOutcome::Applied { .. })
        ));
        assert!(matches!(
            log.append(
                item_assertion(
                    4007,
                    item_event(
                        ItemAuditKind::DeletionCompleted,
                        ItemAuditActor::System,
                        DeleteMode::Immediate,
                        None,
                        11,
                    ),
                ),
                at(11),
            ),
            Ok(SpaceAuditOutcome::Applied { .. })
        ));
    }

    #[test]
    fn append_upload_event_cross_check_and_excess_stripped() {
        let mut log = created_log(10);
        let event = upload_event(10);
        // Actor lệch sự kiện.
        let wrong_actor = VerifiedSpaceAuditAppendAssertion::from_server_verification(
            space(),
            SpaceAuditSource::Upload(upload_op(3000)),
            SpaceAuditKind::Upload(event.kind),
            SpaceAuditActor::Account(owner()),
            Some(event.item_id),
            None,
            event.occurred_at,
            None,
            Some(event),
        );
        assert_eq!(
            log.append(wrong_actor, at(10)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        // Thiếu sự kiện; đính kèm sự kiện tệp vào nguồn upload.
        let missing = VerifiedSpaceAuditAppendAssertion::from_server_verification(
            space(),
            SpaceAuditSource::Upload(upload_op(3001)),
            SpaceAuditKind::Upload(UploadAuditKind::ItemAdded),
            SpaceAuditActor::Account(member()),
            Some(item(51)),
            None,
            at(10),
            None,
            None,
        );
        assert_eq!(
            log.append(missing, at(10)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        // quota_bytes/epoch bất kỳ đều bị loại tại biên, không lưu:
        // hai sự kiện chỉ khác trường thừa cho cùng payload entry.
        let mut other = upload_event(10);
        other.quota_bytes = ByteCount::new(999);
        other.epoch = Epoch::from_raw(7).unwrap();
        other.added_by = owner();
        assert!(matches!(
            log.append(upload_assertion(3002, other), at(10)),
            Ok(SpaceAuditOutcome::Applied { .. })
        ));
        let entries = visible(&log, 10);
        assert_eq!(entries[1].actor, SpaceAuditActor::Account(member()));
        assert_eq!(entries[1].item_id, Some(item(51)));
    }

    #[test]
    fn append_config_requires_account_actor_and_changed_fields() {
        let mut log = created_log(10);
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Config(config_op(1002)),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::EXPIRY,
                    }),
                    SpaceAuditActor::System,
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Config(config_op(1003)),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::EMPTY,
                    }),
                    SpaceAuditActor::Account(owner()),
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
    }

    #[test]
    fn space_deleted_only_via_close_and_close_only_space_deleted() {
        let mut log = created_log(10);
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::SpaceDeleted),
                    SpaceAuditActor::System,
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(
            log.close_with_final_entry(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2001)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::DeleteRequested),
                    SpaceAuditActor::Account(owner()),
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(
            log.close_with_final_entry(
                assertion(
                    SpaceAuditSource::Config(config_op(1002)),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::EXPIRY,
                    }),
                    SpaceAuditActor::Account(owner()),
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(log.phase(), SpaceAuditLogPhase::Open);
    }

    #[test]
    fn occurred_at_monotonic_not_future_not_before_genesis() {
        let mut log = SpaceAuditLog::create(space(), policy(10), at(100)).unwrap();
        // SpaceCreated trước genesis.
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Config(config_op(1000)),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                    SpaceAuditActor::Account(owner()),
                    99,
                ),
                at(100),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        log.append(
            assertion(
                SpaceAuditSource::Config(config_op(1000)),
                SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                SpaceAuditActor::Account(owner()),
                100,
            ),
            at(100),
        )
        .unwrap();
        // occurred_at sau now.
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member()),
                    200,
                ),
                at(150),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        log.append(
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                SpaceAuditActor::Account(member()),
                150,
            ),
            at(150),
        )
        .unwrap();
        // occurred_at lùi so với entry cuối; now lùi so với mốc cuối.
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2001)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted),
                    SpaceAuditActor::Account(member()),
                    149,
                ),
                at(160),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2001)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted),
                    SpaceAuditActor::Account(member()),
                    150,
                ),
                at(149),
            )
            .err(),
            Some(SpaceAuditLogError::ClockRollback)
        );
        // Cùng mốc entry cuối hợp lệ.
        assert!(matches!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2001)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted),
                    SpaceAuditActor::Account(member()),
                    150,
                ),
                at(150),
            ),
            Ok(SpaceAuditOutcome::Applied { .. })
        ));
    }

    fn lifecycle_in_recovery_hold() -> SpaceLifecycle {
        let mut lc = lifecycle();
        let snap = snapshot(&lc, owner());
        let evidence = SensitiveOperationEvidence {
            actor: owner(),
            device_id: snap.device_id,
            space_id: space(),
            operation_id: lifecycle_op(9000),
            kind: SensitiveOperationKind::DeleteSpace,
            observed_at: at(0),
            valid_until: at(300),
        };
        lc.request_delete(&snap, lifecycle_op(9000), &evidence, at(10))
            .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::RecoveryHold { .. }));
        lc
    }

    #[test]
    fn log_full_fail_closed_no_overwrite_retry_still_recognized() {
        let mut log = created_log(2);
        log.append(
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        // Đầy trần: append mới fail-closed, entry cũ nguyên vẹn.
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2001)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted),
                    SpaceAuditActor::Account(member()),
                    20,
                ),
                at(20),
            )
            .err(),
            Some(SpaceAuditLogError::LogFull)
        );
        let entries = visible(&log, 20);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].sequence, 1);
        assert_eq!(entries[1].sequence, 2);
        // Thử lại exact thao tác cuối khi đầy vẫn AlreadyApplied.
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member()),
                    10,
                ),
                at(20),
            )
            .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(log.generation(), 3);
    }

    #[test]
    fn append_retry_exact_conflict_and_uuid_reuse_across_types() {
        let mut log = created_log(10);
        let joined = || {
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                SpaceAuditActor::Account(member()),
                10,
            )
        };
        log.append(joined(), at(10)).unwrap();
        let generation = log.generation();
        assert_eq!(
            log.append(joined(), at(11)).unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(log.generation(), generation);
        // Cùng nguồn khác kind/actor/mốc là xung đột.
        for case in [
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted),
                SpaceAuditActor::Account(member()),
                10,
            ),
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                SpaceAuditActor::Account(owner()),
                10,
            ),
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                SpaceAuditActor::Account(member()),
                11,
            ),
            // Cùng UUID nhưng loại định danh nguồn khác.
            assertion(
                SpaceAuditSource::Migration(migration_op(2000)),
                SpaceAuditKind::Migration(SpaceCloudMigrationAuditKind::Committed),
                SpaceAuditActor::System,
                10,
            ),
        ] {
            assert_eq!(
                log.append(case, at(11)).err(),
                Some(SpaceAuditLogError::OperationConflict)
            );
        }
        // Thao tác khác chen giữa: entry còn theo dõi nên thử lại exact
        // vẫn nhận diện, khác trục vẫn xung đột (A-B-A sau purge thuộc
        // tầng gọi khử trùng lặp vĩnh viễn).
        log.append(
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2001)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::CloudLockSet),
                SpaceAuditActor::System,
                12,
            ),
            at(12),
        )
        .unwrap();
        assert_eq!(
            log.append(joined(), at(12)).unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(log.last_sequence(), 3);
    }

    #[test]
    fn purge_boundary_90_days_and_nochange_does_not_consume_id() {
        let mut log = created_log(10);
        let lc = lifecycle();
        let expiry = 90 * DAY;
        // Một giây trước hạn: NoChange, không ghi, định danh chưa tiêu.
        let generation = log.generation();
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(expiry - 1))
                .unwrap(),
            SpaceAuditOutcome::NoChange
        );
        assert_eq!(log.generation(), generation);
        assert_eq!(log.tracked_count(), 1);
        // Đúng mốc occurred + 90 ngày: purge đúng một lần, cùng định
        // danh trình lại cho lần purge thật vẫn được.
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(expiry)).unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntriesPurged {
                    count: 1,
                    through_sequence: 1,
                }]
            }
        );
        assert_eq!(log.purged_count(), 1);
        assert_eq!(log.first_sequence(), 2);
        assert_eq!(log.last_sequence(), 1);
        assert_eq!(log.tracked_count(), 0);
        // Thử lại exact purge; khác now cùng định danh là xung đột.
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(expiry)).unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(expiry + 1)).err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        // Sequence không tái dùng sau purge hết; SpaceCreated không
        // ghi lại được; occurred_at không lùi so với mốc cuối đã purge.
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Config(config_op(1001)),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                    SpaceAuditActor::Account(owner()),
                    expiry,
                ),
                at(expiry),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member()),
                    -1,
                ),
                at(expiry),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        let outcome = log
            .append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member()),
                    expiry,
                ),
                at(expiry),
            )
            .unwrap();
        assert_eq!(
            outcome,
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 2 }]
            }
        );
        assert_eq!(log.first_sequence(), 2);
    }

    #[test]
    fn purge_removes_only_expired_prefix() {
        let mut log = created_log(10);
        for (op, occurred) in [(2000, 10 * DAY), (2001, 20 * DAY)] {
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(op)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::CloudLockSet),
                    SpaceAuditActor::System,
                    occurred,
                ),
                at(occurred),
            )
            .unwrap();
        }
        let lc = lifecycle();
        // Tại 90 ngày: chỉ entry sequence 1 (mốc 0) hết hạn.
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(90 * DAY))
                .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntriesPurged {
                    count: 1,
                    through_sequence: 1,
                }]
            }
        );
        let entries = visible(&log, 90 * DAY);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].sequence, 2);
        assert_eq!(entries[1].sequence, 3);
        // Tại 110 ngày: entry mốc 20 ngày chưa hết (20+90=110 đúng mốc
        // thì hết), entry mốc 10 ngày hết ở 100 ngày.
        assert_eq!(
            log.purge_expired(audit_op(6001), &lc, at(109 * DAY))
                .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntriesPurged {
                    count: 1,
                    through_sequence: 2,
                }]
            }
        );
        assert_eq!(log.purged_count(), 2);
        assert_eq!(log.first_sequence(), 3);
    }

    #[test]
    fn purge_blocked_in_recovery_hold_delete_pending_and_deleted() {
        let mut log = created_log(10);
        let mut lc = lifecycle_in_recovery_hold();
        // Entry đã quá 90 ngày nhưng recovery hold giữ nhật ký.
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(100 * DAY)).err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        assert_eq!(log.tracked_count(), 1);
        // Hết hold chuyển chờ xóa provider: vẫn chặn purge.
        lc.observe_time(at(10 + DAY)).unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(100 * DAY)).err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        // Vòng đời Deleted mà sổ còn Open: purge bị chặn, đường đúng
        // là đóng sổ.
        let evidence = ProviderDeletionEvidence {
            space_id: space(),
            total: ByteCount::new(10),
            deleted: ByteCount::new(10),
            outcome: ProviderDeletionOutcome::Complete,
            observed_at: at(20 + DAY),
            valid_until: at(20 + DAY + 900),
        };
        lc.confirm_provider_deletion(&evidence, at(20 + DAY))
            .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::Deleted { .. }));
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(100 * DAY)).err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        assert_eq!(log.tracked_count(), 1);
    }

    #[test]
    fn purge_rejects_wrong_space_and_uuid_collision_with_source() {
        let mut log = created_log(10);
        let other = SpaceLifecycle::new(
            SpaceId::from_uuid(Uuid::from_u128(999)).unwrap(),
            owner(),
            Some(member()),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        assert_eq!(
            log.purge_expired(audit_op(6000), &other, at(100 * DAY))
                .err(),
            Some(SpaceAuditLogError::SnapshotMismatch)
        );
        // Định danh purge trùng UUID nguồn SpaceCreated còn theo dõi.
        let lc = lifecycle();
        assert_eq!(
            log.purge_expired(audit_op(1000), &lc, at(100 * DAY)).err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(log.tracked_count(), 1);
    }

    fn close_assertion(op: u128, occurred_at: i64) -> VerifiedSpaceAuditAppendAssertion {
        assertion(
            SpaceAuditSource::Lifecycle(lifecycle_op(op)),
            SpaceAuditKind::Lifecycle(LifecycleEventKind::SpaceDeleted),
            SpaceAuditActor::System,
            occurred_at,
        )
    }

    #[test]
    fn close_writes_final_entry_to_tombstone_and_deletes_all() {
        let mut log = created_log(10);
        log.append(
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        let generation = log.generation();
        // entry_count gồm entry cuối SpaceDeleted: 2 còn theo dõi + 1.
        assert_eq!(
            log.close_with_final_entry(close_assertion(2001, 20), at(20))
                .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditLogDeleted { entry_count: 3 }]
            }
        );
        assert_eq!(log.phase(), SpaceAuditLogPhase::Deleted);
        assert_eq!(log.tracked_count(), 0);
        assert_eq!(log.last_sequence(), 3);
        assert_eq!(log.first_sequence(), 4);
        assert_eq!(log.purged_count(), 0);
        assert_eq!(log.generation(), generation + 1);
        // Thử lại exact thao tác đóng: AlreadyApplied, không hồi sinh.
        assert_eq!(
            log.close_with_final_entry(close_assertion(2001, 20), at(21))
                .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(log.generation(), generation + 1);
        // Cùng định danh đóng khác trục là xung đột; đóng khác định
        // danh, append, purge sau Deleted đều bị từ chối.
        assert_eq!(
            log.close_with_final_entry(close_assertion(2001, 21), at(21))
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(
            log.close_with_final_entry(close_assertion(2002, 21), at(21))
                .err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2003)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member()),
                    21,
                ),
                at(21),
            )
            .err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        let lc = lifecycle();
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(200 * DAY)).err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        assert_eq!(log.phase(), SpaceAuditLogPhase::Deleted);
    }

    #[test]
    fn close_empty_log_rejected_and_full_log_close_allowed() {
        let mut empty = SpaceAuditLog::create(space(), policy(10), at(0)).unwrap();
        assert_eq!(
            empty
                .close_with_final_entry(close_assertion(2000, 0), at(0))
                .err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        // Sổ đầy trần vẫn đóng được: entry cuối không lưu.
        let mut full = created_log(1);
        assert_eq!(
            full.close_with_final_entry(close_assertion(2000, 10), at(10))
                .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditLogDeleted { entry_count: 2 }]
            }
        );
        // Định danh đóng trùng nguồn entry còn theo dõi là xung đột.
        let mut log = created_log(10);
        assert_eq!(
            log.close_with_final_entry(close_assertion(1000, 10), at(10))
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(log.phase(), SpaceAuditLogPhase::Open);
    }

    #[test]
    fn entries_visible_only_for_current_owner_and_member() {
        let mut log = created_log(10);
        for (op, occurred) in [(2000, 10), (2001, 20), (2002, 30)] {
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(op)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::CloudLockSet),
                    SpaceAuditActor::System,
                    occurred,
                ),
                at(occurred),
            )
            .unwrap();
        }
        let lc = lifecycle();
        let generation = log.generation();
        // Chủ và thành viên hiện tại xem được; phân trang bằng
        // after_sequence + limit tầng gọi cấp.
        let page = log
            .entries_visible(&lc, &snapshot(&lc, owner()), at(30), 0, 2)
            .unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[1].sequence, 2);
        let page = log
            .entries_visible(&lc, &snapshot(&lc, member()), at(30), 2, 100)
            .unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].sequence, 3);
        assert!(
            log.entries_visible(&lc, &snapshot(&lc, owner()), at(30), 4, 100)
                .unwrap()
                .is_empty()
        );
        assert_eq!(log.generation(), generation);
        // limit 0 bị từ chối fail-closed.
        assert_eq!(
            log.entries_visible(&lc, &snapshot(&lc, owner()), at(30), 0, 0)
                .err(),
            Some(SpaceAuditLogError::InvalidLimit)
        );
        // Tài khoản khác không xem được.
        assert_eq!(
            log.entries_visible(&lc, &snapshot(&lc, account(3)), at(30), 0, 10)
                .err(),
            Some(SpaceAuditLogError::NotAuthorized)
        );
        // Thành viên đã rời/bị thu hồi: ảnh chụp NotMember.
        let mut departed = snapshot(&lc, member());
        departed.membership = MembershipState::NotMember;
        assert_eq!(
            log.entries_visible(&lc, &departed, at(30), 0, 10).err(),
            Some(SpaceAuditLogError::NotAuthorized)
        );
        // Ảnh chụp lệch epoch/policy_version/space không xem được.
        let mut stale = snapshot(&lc, owner());
        stale.policy_version = PolicyVersion::new(2);
        assert_eq!(
            log.entries_visible(&lc, &stale, at(30), 0, 10).err(),
            Some(SpaceAuditLogError::NotAuthorized)
        );
        let mut wrong_space = snapshot(&lc, owner());
        wrong_space.space_id = SpaceId::from_uuid(Uuid::from_u128(999)).unwrap();
        assert_eq!(
            log.entries_visible(&lc, &wrong_space, at(30), 0, 10).err(),
            Some(SpaceAuditLogError::SnapshotMismatch)
        );
    }

    #[test]
    fn entries_visible_in_recovery_hold_but_not_after_deleted() {
        let mut log = created_log(10);
        let lc = lifecycle_in_recovery_hold();
        // Recovery hold: cả hai bên còn xem nhật ký được.
        assert_eq!(
            log.entries_visible(&lc, &snapshot(&lc, owner()), at(20), 0, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            log.entries_visible(&lc, &snapshot(&lc, member()), at(20), 0, 10)
                .unwrap()
                .len(),
            1
        );
        log.close_with_final_entry(close_assertion(2000, 30), at(30))
            .unwrap();
        let lc = lifecycle();
        assert_eq!(
            log.entries_visible(&lc, &snapshot(&lc, owner()), at(30), 0, 10)
                .err(),
            Some(SpaceAuditLogError::NotAuthorized)
        );
    }

    fn binding(max: u64) -> ExpectedSpaceAuditLogBinding {
        ExpectedSpaceAuditLogBinding {
            space_id: space(),
            policy: policy(max),
        }
    }

    #[test]
    fn rehydrate_round_trips_genesis_open_purged_and_deleted() {
        let genesis = SpaceAuditLog::create(space(), policy(10), at(0)).unwrap();
        let restored = SpaceAuditLog::rehydrate(genesis.to_record(), binding(10), at(0)).unwrap();
        assert_eq!(restored.generation(), 1);
        assert_eq!(restored.last_sequence(), 0);

        let mut log = created_log(10);
        log.append(upload_assertion(3000, upload_event(10)), at(10))
            .unwrap();
        let record = log.to_record();
        assert_eq!(record.entries().len(), 2);
        assert_eq!(record.generation(), 3);
        let mut restored = SpaceAuditLog::rehydrate(record, binding(10), at(10)).unwrap();
        // Thử lại exact thao tác cuối sau dựng lại vẫn nhận diện.
        assert_eq!(
            restored
                .append(upload_assertion(3000, upload_event(10)), at(11))
                .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );

        let lc = lifecycle();
        restored
            .purge_expired(audit_op(6000), &lc, at(90 * DAY))
            .unwrap();
        let restored =
            SpaceAuditLog::rehydrate(restored.to_record(), binding(10), at(90 * DAY)).unwrap();
        assert_eq!(restored.purged_count(), 1);
        assert_eq!(restored.first_sequence(), 2);

        let mut log = created_log(10);
        log.close_with_final_entry(close_assertion(2000, 10), at(10))
            .unwrap();
        let mut restored = SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(10)).unwrap();
        assert_eq!(restored.phase(), SpaceAuditLogPhase::Deleted);
        assert_eq!(
            restored
                .close_with_final_entry(close_assertion(2000, 10), at(11))
                .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
    }

    #[test]
    fn rehydrate_rejects_binding_mismatch() {
        let log = created_log(10);
        assert_eq!(
            SpaceAuditLog::rehydrate(log.to_record(), binding(11), at(0)).err(),
            Some(SpaceAuditLogError::SnapshotMismatch)
        );
        let wrong_space = ExpectedSpaceAuditLogBinding {
            space_id: SpaceId::from_uuid(Uuid::from_u128(999)).unwrap(),
            policy: policy(10),
        };
        assert_eq!(
            SpaceAuditLog::rehydrate(log.to_record(), wrong_space, at(0)).err(),
            Some(SpaceAuditLogError::SnapshotMismatch)
        );
    }

    #[test]
    fn rehydrate_rejects_impossible_records() {
        // Mỗi trường hợp sửa đúng một trục của bản ghi thật.
        let base = || {
            let mut log = created_log(10);
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member()),
                    10,
                ),
                at(10),
            )
            .unwrap();
            log.to_record()
        };
        let mut cases: Vec<SpaceAuditLogRecord> = Vec::new();
        let mut record = base();
        record.entries[1].sequence = 3; // lỗ sequence
        cases.push(record);
        let mut record = base();
        record.entries[1].occurred_at = at(-1); // mốc giảm/trước genesis
        cases.push(record);
        let mut record = base();
        record.purged_count = 1; // purged lệch first_sequence
        cases.push(record);
        let mut record = base();
        record.first_sequence = 2; // first lệch entry đầu
        cases.push(record);
        let mut record = base();
        record.phase = SpaceAuditLogPhase::Deleted; // Deleted còn entry
        cases.push(record);
        let mut record = base();
        record.generation = 2; // dưới sàn + lệch fingerprint
        cases.push(record);
        let mut record = base();
        record.last_operation = None; // có entry mà không thao tác cuối
        cases.push(record);
        let mut record = base();
        record.entries[1].source = SpaceAuditSource::Config(config_op(1000)); // trùng UUID nguồn
        cases.push(record);
        let mut record = base();
        record.entries[1].kind = SpaceAuditKind::Lifecycle(LifecycleEventKind::SpaceDeleted);
        cases.push(record);
        let mut record = base();
        record.entries[1].item_id = Some(item(50)); // item ở nguồn vòng đời
        cases.push(record);
        let mut record = base();
        record.entries[0].kind =
            SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                changed_fields: ChangedFields::EXPIRY,
            }); // sequence 1 không phải SpaceCreated
        cases.push(record);
        let mut record = base();
        record.policy = policy(1); // theo dõi vượt trần (binding khớp)
        cases.push(record);
        for (index, record) in cases.into_iter().enumerate() {
            let max = record.policy.max_tracked_entries;
            assert_eq!(
                SpaceAuditLog::rehydrate(record, binding(max), at(10)).err(),
                Some(SpaceAuditLogError::InvalidRecord),
                "case {index}"
            );
        }
        // Fingerprint append lệch entry cuối.
        let mut record = base();
        if let Some(SpaceAuditOperationFingerprint::Append { actor, .. }) =
            &mut record.last_operation
        {
            *actor = SpaceAuditActor::Account(owner());
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(10)).err(),
            Some(SpaceAuditLogError::InvalidRecord)
        );
        // Fingerprint đóng lệch entry_count.
        let mut log = created_log(10);
        log.close_with_final_entry(close_assertion(2000, 10), at(10))
            .unwrap();
        let mut record = log.to_record();
        if let Some(SpaceAuditOperationFingerprint::Close { entry_count, .. }) =
            &mut record.last_operation
        {
            *entry_count = 99;
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(10)).err(),
            Some(SpaceAuditLogError::InvalidRecord)
        );
        // Pha Open nhưng thao tác cuối là đóng.
        let mut record = log.to_record();
        record.phase = SpaceAuditLogPhase::Open;
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(10)).err(),
            Some(SpaceAuditLogError::InvalidRecord)
        );
    }

    #[test]
    fn sequence_and_generation_exhaustion_fail_closed() {
        let mut log = created_log(10);
        log.generation = u64::MAX;
        // Thử lại exact ở generation cực đại vẫn AlreadyApplied.
        assert_eq!(
            log.append(space_created_assertion(), at(0)).unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member()),
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::GenerationExhausted)
        );
        let mut log = created_log(10);
        log.last_sequence = u64::MAX;
        assert_eq!(
            log.append(
                assertion(
                    SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member()),
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::SequenceExhausted)
        );
        assert_eq!(
            log.close_with_final_entry(close_assertion(2000, 10), at(10))
                .err(),
            Some(SpaceAuditLogError::SequenceExhausted)
        );
    }

    #[test]
    fn retention_and_deadline_overflow_keep_entry_and_reject() {
        // Entry mốc gần i64::MAX: occurred + 90 ngày tràn thì chưa hết
        // hạn, purge giữ lại (NoChange).
        let mut log = SpaceAuditLog::create(space(), policy(10), at(i64::MAX - 10)).unwrap();
        log.append(
            assertion(
                SpaceAuditSource::Config(config_op(1000)),
                SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                SpaceAuditActor::Account(owner()),
                i64::MAX - 10,
            ),
            at(i64::MAX - 10),
        )
        .unwrap();
        let lc = SpaceLifecycle::new(
            space(),
            owner(),
            Some(member()),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(i64::MAX - 10),
        )
        .unwrap();
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(i64::MAX))
                .unwrap(),
            SpaceAuditOutcome::NoChange
        );
        assert_eq!(log.tracked_count(), 1);
    }

    #[test]
    fn multi_audit_pairs_append_both_and_retry_exact_each() {
        for (first, second, actor1, actor2) in valid_pairs() {
            let mut log = created_log(10);
            let generation_before = log.generation();
            // Cùng một định danh thao tác nguồn, cùng occurred_at,
            // append cả hai theo thứ tự hiệu ứng: sequence liên tiếp,
            // generation +2.
            assert_eq!(
                log.append(lc_assertion(2000, first, actor1, 10), at(10))
                    .unwrap(),
                SpaceAuditOutcome::Applied {
                    effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 2 }]
                },
                "{first:?}"
            );
            assert_eq!(
                log.append(lc_assertion(2000, second, actor2, 10), at(10))
                    .unwrap(),
                SpaceAuditOutcome::Applied {
                    effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 3 }]
                },
                "{second:?}"
            );
            assert_eq!(log.generation(), generation_before + 2);
            assert_eq!(log.last_sequence(), 3);
            let entries = visible(&log, 10);
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[1].kind, SpaceAuditKind::Lifecycle(first));
            assert_eq!(entries[2].kind, SpaceAuditKind::Lifecycle(second));
            assert_eq!(entries[1].occurred_at, entries[2].occurred_at);
            // Thử lại exact từng entry (kể cả entry đầu sau khi cả
            // cặp đã ghi): AlreadyApplied, không tăng generation.
            for (kind, actor) in [(first, actor1), (second, actor2)] {
                assert_eq!(
                    log.append(lc_assertion(2000, kind, actor, 10), at(10))
                        .unwrap(),
                    SpaceAuditOutcome::AlreadyApplied,
                    "{kind:?}"
                );
            }
            assert_eq!(log.generation(), generation_before + 2);
            // Cùng khóa (UUID, kind) khác actor/occurred_at xung đột.
            for (kind, actor) in [(first, actor1), (second, actor2)] {
                assert_eq!(
                    log.append(lc_assertion(2000, kind, other_actor(actor), 10), at(10))
                        .err(),
                    Some(SpaceAuditLogError::OperationConflict),
                    "{kind:?} actor"
                );
                assert_eq!(
                    log.append(lc_assertion(2000, kind, actor, 11), at(11))
                        .err(),
                    Some(SpaceAuditLogError::OperationConflict),
                    "{kind:?} occurred"
                );
            }
            assert_eq!(log.generation(), generation_before + 2);
            assert_eq!(log.last_sequence(), 3);
        }
    }

    #[test]
    fn multi_audit_pair_conflicts_reversed_third_occurred_intervening_full() {
        // Cặp ngược thứ tự hiệu ứng xung đột (entry đơn lẻ nửa cặp
        // vẫn ghi được, entry ngược cặp thì không).
        for (first, second, actor1, actor2) in valid_pairs() {
            let mut log = created_log(10);
            log.append(lc_assertion(2000, second, actor2, 10), at(10))
                .unwrap();
            assert_eq!(
                log.append(lc_assertion(2000, first, actor1, 10), at(10))
                    .err(),
                Some(SpaceAuditLogError::OperationConflict),
                "{second:?} -> {first:?}"
            );
            assert_eq!(log.last_sequence(), 2);
        }
        // Entry thứ ba cùng UUID sau cặp hợp lệ xung đột.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::TransferCommitted,
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::OverLimitStarted,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        assert_eq!(
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::CloudLockSet,
                    SpaceAuditActor::System,
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(log.last_sequence(), 3);
        // Entry thứ hai khác occurred_at với entry đầu xung đột.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::ProviderDeletionStarted,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        assert_eq!(
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::OverLimitOverdue,
                    SpaceAuditActor::System,
                    11,
                ),
                at(11),
            )
            .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(log.last_sequence(), 2);
        // Thao tác chen giữa entry đầu và entry thứ hai: entry đầu
        // không còn là thao tác cuối nên cặp không còn hợp lệ.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::TransferTimedOut,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        log.append(
            lc_assertion(
                2001,
                LifecycleEventKind::CloudLockSet,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        assert_eq!(
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::OverLimitOverdue,
                    SpaceAuditActor::System,
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(log.last_sequence(), 3);
        // Purge chen giữa cũng vậy: entry đầu còn là entry cuối còn
        // theo dõi nhưng thao tác cuối là purge, không phải
        // fingerprint append của nó.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::ProviderDeletionStarted,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        let lc = lifecycle();
        log.purge_expired(audit_op(6000), &lc, at(90 * DAY))
            .unwrap();
        assert_eq!(log.tracked_count(), 1);
        assert_eq!(
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::OverLimitOverdue,
                    SpaceAuditActor::System,
                    10,
                ),
                at(90 * DAY),
            )
            .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        // ConfigurationChanged khác changed_fields cùng UUID: kind
        // khác nhau toàn bộ gồm payload nên xung đột, exact thì
        // AlreadyApplied.
        let mut log = created_log(10);
        let changed = |fields| {
            assertion(
                SpaceAuditSource::Config(config_op(1002)),
                SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                    changed_fields: fields,
                }),
                SpaceAuditActor::Account(owner()),
                10,
            )
        };
        log.append(changed(ChangedFields::CACHE_ENABLED), at(10))
            .unwrap();
        assert_eq!(
            log.append(changed(ChangedFields::CACHE_ENABLED), at(10))
                .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.append(changed(ChangedFields::EXPIRY), at(10)).err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        // Entry thứ hai khi sổ đầy: LogFull, sổ không đổi (tầng gọi
        // rollback toàn giao dịch thao tác nguồn).
        let mut log = created_log(2);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::TransferCommitted,
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        let generation = log.generation();
        assert_eq!(
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::OverLimitStarted,
                    SpaceAuditActor::System,
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::LogFull)
        );
        assert_eq!(log.generation(), generation);
        assert_eq!(log.last_sequence(), 2);
        assert_eq!(log.tracked_count(), 2);
    }

    #[test]
    fn rehydrate_valid_pair_round_trip_and_single_half_pair() {
        for (first, second, actor1, actor2) in valid_pairs() {
            let mut log = created_log(10);
            log.append(lc_assertion(2000, first, actor1, 10), at(10))
                .unwrap();
            log.append(lc_assertion(2000, second, actor2, 10), at(10))
                .unwrap();
            let generation = log.generation();
            let mut restored =
                SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(10)).unwrap();
            assert_eq!(restored.generation(), generation);
            assert_eq!(restored.last_sequence(), 3);
            // Thử lại exact cả hai entry sau dựng lại.
            for (kind, actor) in [(first, actor1), (second, actor2)] {
                assert_eq!(
                    restored
                        .append(lc_assertion(2000, kind, actor, 10), at(10))
                        .unwrap(),
                    SpaceAuditOutcome::AlreadyApplied,
                    "{kind:?}"
                );
            }
            assert_eq!(restored.generation(), generation);
        }
        // Entry đơn lẻ nửa cặp hợp lệ khi dựng lại.
        for kind in [
            LifecycleEventKind::TransferCommitted,
            LifecycleEventKind::OverLimitStarted,
            LifecycleEventKind::ProviderDeletionStarted,
            LifecycleEventKind::TransferTimedOut,
            LifecycleEventKind::OverLimitOverdue,
        ] {
            let mut log = created_log(10);
            log.append(
                lc_assertion(2000, kind, SpaceAuditActor::System, 10),
                at(10),
            )
            .unwrap();
            let restored = SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(10)).unwrap();
            assert_eq!(restored.last_sequence(), 2, "{kind:?}");
        }
    }

    #[test]
    fn rehydrate_rejects_impossible_multi_audit_records() {
        // Bản ghi thật của cặp (ProviderDeletionStarted,
        // OverLimitOverdue) cùng UUID 2000, mốc 10; mỗi trường hợp
        // chế đúng một trục và đồng bộ fingerprint theo entry cuối để
        // lỗi duy nhất là luật cặp.
        let pair_log = || {
            let mut log = created_log(10);
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::ProviderDeletionStarted,
                    SpaceAuditActor::System,
                    10,
                ),
                at(10),
            )
            .unwrap();
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::OverLimitOverdue,
                    SpaceAuditActor::System,
                    10,
                ),
                at(10),
            )
            .unwrap();
            log
        };
        let mut cases: Vec<(SpaceAuditLogRecord, i64)> = Vec::new();
        // Trùng (UUID, kind).
        let mut record = pair_log().to_record();
        record.entries[2].kind =
            SpaceAuditKind::Lifecycle(LifecycleEventKind::ProviderDeletionStarted);
        if let Some(SpaceAuditOperationFingerprint::Append { kind, .. }) =
            &mut record.last_operation
        {
            *kind = SpaceAuditKind::Lifecycle(LifecycleEventKind::ProviderDeletionStarted);
        }
        cases.push((record, 10));
        // Hai entry cùng UUID ngoài ba cặp hợp lệ.
        let mut record = pair_log().to_record();
        record.entries[2].kind = SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted);
        if let Some(SpaceAuditOperationFingerprint::Append { kind, .. }) =
            &mut record.last_operation
        {
            *kind = SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted);
        }
        cases.push((record, 10));
        // Cặp ngược thứ tự hiệu ứng.
        let mut record = pair_log().to_record();
        record.entries[1].kind = SpaceAuditKind::Lifecycle(LifecycleEventKind::OverLimitOverdue);
        record.entries[2].kind =
            SpaceAuditKind::Lifecycle(LifecycleEventKind::ProviderDeletionStarted);
        if let Some(SpaceAuditOperationFingerprint::Append { kind, .. }) =
            &mut record.last_operation
        {
            *kind = SpaceAuditKind::Lifecycle(LifecycleEventKind::ProviderDeletionStarted);
        }
        cases.push((record, 10));
        // Cặp khác occurred_at.
        let mut record = pair_log().to_record();
        record.entries[2].occurred_at = at(11);
        record.last_occurred_at = Some(at(11));
        if let Some(SpaceAuditOperationFingerprint::Append { occurred_at, .. }) =
            &mut record.last_operation
        {
            *occurred_at = at(11);
        }
        cases.push((record, 11));
        // Quá hai entry một UUID.
        let mut log = pair_log();
        log.append(
            lc_assertion(
                2001,
                LifecycleEventKind::CloudLockSet,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        let mut record = log.to_record();
        record.entries[3].source = SpaceAuditSource::Lifecycle(lifecycle_op(2000));
        if let Some(SpaceAuditOperationFingerprint::Append { source, .. }) =
            &mut record.last_operation
        {
            *source = SpaceAuditSource::Lifecycle(lifecycle_op(2000));
        }
        cases.push((record, 10));
        // Cặp không liên tiếp sequence (entry chen giữa).
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::ProviderDeletionStarted,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        log.append(
            lc_assertion(
                2001,
                LifecycleEventKind::CloudLockSet,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        log.append(
            lc_assertion(
                2002,
                LifecycleEventKind::CloudLockSet,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        let mut record = log.to_record();
        record.entries[3].source = SpaceAuditSource::Lifecycle(lifecycle_op(2000));
        record.entries[3].kind = SpaceAuditKind::Lifecycle(LifecycleEventKind::OverLimitOverdue);
        if let Some(SpaceAuditOperationFingerprint::Append { source, kind, .. }) =
            &mut record.last_operation
        {
            *source = SpaceAuditSource::Lifecycle(lifecycle_op(2000));
            *kind = SpaceAuditKind::Lifecycle(LifecycleEventKind::OverLimitOverdue);
        }
        cases.push((record, 10));
        for (index, (record, now)) in cases.into_iter().enumerate() {
            assert_eq!(
                SpaceAuditLog::rehydrate(record, binding(10), at(now)).err(),
                Some(SpaceAuditLogError::InvalidRecord),
                "case {index}"
            );
        }
    }

    #[test]
    fn purge_and_close_uuid_collision_with_pair_conflicts() {
        // Định danh purge/đóng không nới theo kind: trùng UUID của
        // cặp đa-audit còn theo dõi vẫn xung đột, kể cả khi thao tác
        // cuối đã là entry khác chen sau cặp.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::TransferCommitted,
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::OverLimitStarted,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        log.append(
            lc_assertion(
                2001,
                LifecycleEventKind::CloudLockSet,
                SpaceAuditActor::System,
                10,
            ),
            at(10),
        )
        .unwrap();
        let lc = lifecycle();
        assert_eq!(
            log.purge_expired(audit_op(2000), &lc, at(100 * DAY)).err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(log.tracked_count(), 4);
        assert_eq!(
            log.close_with_final_entry(close_assertion(2000, 20), at(20))
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(log.phase(), SpaceAuditLogPhase::Open);
        assert_eq!(log.last_sequence(), 4);
    }

    #[test]
    fn source_deletion_failed_then_confirmed_open_and_rejected_after_close() {
        // Chưa Deleted: Failed rồi Confirmed là hai giao dịch, hai
        // định danh nguồn khác nhau, cả hai append vào sổ Open.
        let mut log = created_log(10);
        assert_eq!(
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::SourceDeletionFailed,
                    SpaceAuditActor::System,
                    10,
                ),
                at(10),
            )
            .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 2 }]
            }
        );
        assert_eq!(
            log.append(
                lc_assertion(
                    2001,
                    LifecycleEventKind::SourceDeletionConfirmed,
                    SpaceAuditActor::System,
                    20,
                ),
                at(20),
            )
            .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 3 }]
            }
        );
        // Sau đóng sổ: tầng gọi không mint/append hai kind này nữa;
        // nếu vẫn trình khẳng định định danh tươi thì sổ từ chối
        // InvalidPhase, generation/last_sequence không đổi, tombstone
        // không hồi sinh.
        log.close_with_final_entry(close_assertion(2002, 30), at(30))
            .unwrap();
        let generation = log.generation();
        let last_sequence = log.last_sequence();
        for (op, kind) in [
            (2003, LifecycleEventKind::SourceDeletionFailed),
            (2004, LifecycleEventKind::SourceDeletionConfirmed),
        ] {
            assert_eq!(
                log.append(lc_assertion(op, kind, SpaceAuditActor::System, 30), at(30))
                    .err(),
                Some(SpaceAuditLogError::InvalidPhase),
                "{kind:?}"
            );
        }
        assert_eq!(log.generation(), generation);
        assert_eq!(log.last_sequence(), last_sequence);
        assert_eq!(log.phase(), SpaceAuditLogPhase::Deleted);
    }

    #[test]
    fn rehydrate_purge_feasibility_checked() {
        // Purge thật đúng mốc 90 ngày, purge hết entry: round-trip qua
        // (mốc biên last_occurred_at 0 + 90 ngày = mốc purge).
        let mut log = created_log(10);
        let lc = lifecycle();
        log.purge_expired(audit_op(6000), &lc, at(90 * DAY))
            .unwrap();
        let restored =
            SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(90 * DAY)).unwrap();
        assert_eq!(restored.purged_count(), 1);
        assert_eq!(restored.tracked_count(), 0);
        // Chế fingerprint purge hết entry với mốc purge 10 trong khi
        // last_occurred_at 0: chưa đủ 90 ngày, bất khả thi.
        let mut log = created_log(10);
        log.purge_expired(audit_op(6000), &lc, at(90 * DAY))
            .unwrap();
        let mut record = log.to_record();
        if let Some(SpaceAuditOperationFingerprint::Purge { now, .. }) = &mut record.last_operation
        {
            *now = at(10);
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(90 * DAY)).err(),
            Some(SpaceAuditLogError::InvalidRecord)
        );
        // Còn entry sau purge tiền tố đúng 90 ngày: round-trip qua
        // (mốc biên created_at 0 + 90 ngày = mốc purge); chế mốc
        // purge thành 10 thì bất khả thi dù entry còn lại chưa hết
        // hạn tại mốc chế.
        let remaining_purged_log = || {
            let mut log = created_log(10);
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::CloudLockSet,
                    SpaceAuditActor::System,
                    10,
                ),
                at(10),
            )
            .unwrap();
            log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
                .unwrap();
            log
        };
        let restored = SpaceAuditLog::rehydrate(
            remaining_purged_log().to_record(),
            binding(10),
            at(90 * DAY),
        )
        .unwrap();
        assert_eq!(restored.purged_count(), 1);
        assert_eq!(restored.tracked_count(), 1);
        let mut record = remaining_purged_log().to_record();
        if let Some(SpaceAuditOperationFingerprint::Purge { now, .. }) = &mut record.last_operation
        {
            *now = at(10);
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(90 * DAY)).err(),
            Some(SpaceAuditLogError::InvalidRecord)
        );
    }

    #[test]
    fn public_code_single_and_debug_redacted() {
        use SpaceAuditLogError as E;
        let errors = [
            E::InvalidPolicy,
            E::ClockRollback,
            E::SnapshotMismatch,
            E::AssertionMismatch,
            E::OperationConflict,
            E::InvalidPhase,
            E::LogFull,
            E::NotAuthorized,
            E::InvalidLimit,
            E::SequenceExhausted,
            E::GenerationExhausted,
            E::InvalidRecord,
        ];
        for error in errors {
            assert_eq!(error.public_code(), "space.audit_log_not_available");
            assert_eq!(error.to_string(), "space audit log not available");
            assert_eq!(format!("{error:?}"), "SpaceAuditLogError(..)");
        }
        let log = created_log(10);
        let record = log.to_record();
        for rendered in [
            format!("{log:?}"),
            format!("{record:?}"),
            format!("{:?}", record.entries()[0]),
            format!("{:?}", SpaceAuditActor::Account(owner())),
            format!("{:?}", space_created_assertion()),
            format!("{:?}", SpaceAuditEffect::AuditEntryRecorded { sequence: 1 }),
        ] {
            assert!(
                !rendered.contains(&owner().as_uuid().to_string()),
                "{rendered}"
            );
            assert!(
                !rendered.contains(&space().as_uuid().to_string()),
                "{rendered}"
            );
            assert!(
                !rendered.contains(&config_op(1000).as_uuid().to_string()),
                "{rendered}"
            );
        }
    }

    #[test]
    fn security_poc_rehydrate_generation_ceiling_and_purge_count_exact() {
        // Generation chỉ tăng đúng một mỗi lần ghi Applied: genesis 1
        // + last_sequence lần append/đóng + số lần purge (mỗi lần xóa
        // ít nhất một entry nên không quá purged_count). Bản ghi
        // generation vượt trần khả thi đó là bất khả thi; ở u64::MAX
        // nó đóng băng sổ vĩnh viễn (append/purge/đóng đều
        // GenerationExhausted, nhật ký không xóa cùng space được).
        for generation in [3, u64::MAX] {
            let log = created_log(10);
            let mut record = log.to_record();
            record.generation = generation;
            if let Some(SpaceAuditOperationFingerprint::Append {
                resulting_generation,
                ..
            }) = &mut record.last_operation
            {
                *resulting_generation = generation;
            }
            assert_eq!(
                SpaceAuditLog::rehydrate(record, binding(10), at(0)).err(),
                Some(SpaceAuditLogError::InvalidRecord),
                "generation {generation} vượt trần 2 của last_sequence=1, purged=0"
            );
        }
        // Số lần purge suy exact từ generation: generation 6,
        // last_sequence 3 nghĩa là đã purge hai lần, lần purge cuối
        // không thể xóa cả hai entry đã purge (lần đầu xóa ít nhất
        // một) nên fingerprint count=2, purged_count=2 bất khả thi.
        let mut log = created_log(10);
        log.append(
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::CloudLockSet),
                SpaceAuditActor::System,
                0,
            ),
            at(0),
        )
        .unwrap();
        log.append(
            assertion(
                SpaceAuditSource::Lifecycle(lifecycle_op(2001)),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::CloudLockCleared),
                SpaceAuditActor::System,
                91 * DAY,
            ),
            at(91 * DAY),
        )
        .unwrap();
        log.purge_expired(audit_op(6000), &lifecycle(), at(91 * DAY))
            .unwrap();
        assert_eq!(log.generation(), 5);
        assert_eq!(log.purged_count(), 2);
        assert!(SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(91 * DAY)).is_ok());
        // Lịch sử thật trên có purge_writes = 5 - 1 - 3 = 1: lần purge
        // duy nhất phải xóa toàn bộ purged_count = 2. Chế fingerprint
        // count 2 xuống 1 (giữ nguyên generation/through) là bất khả
        // thi, không dựng lại được.
        let mut record = log.to_record();
        if let Some(SpaceAuditOperationFingerprint::Purge { count, .. }) =
            &mut record.last_operation
        {
            assert_eq!(*count, 2);
            *count = 1;
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(91 * DAY)).err(),
            Some(SpaceAuditLogError::InvalidRecord)
        );
        let mut record = log.to_record();
        record.generation = 6;
        if let Some(SpaceAuditOperationFingerprint::Purge {
            count,
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            assert_eq!(*count, 2);
            *resulting_generation = 6;
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(91 * DAY)).err(),
            Some(SpaceAuditLogError::InvalidRecord)
        );
    }

    #[test]
    fn security_poc_pair_second_after_rehydrate_and_third_conflict() {
        // Nửa cặp dựng lại từ bản ghi: entry hai hợp lệ vẫn ghi được
        // đúng một lần; entry ba cùng UUID khác kind, và entry hai
        // trình lại khác actor, đều xung đột không ghi đè.
        let (first, second, actor1, actor2) = valid_pairs()[0];
        let mut log = created_log(10);
        log.append(lc_assertion(2000, first, actor1, 10), at(10))
            .unwrap();
        let mut restored = SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(10)).unwrap();
        assert!(matches!(
            restored.append(lc_assertion(2000, second, actor2, 10), at(10)),
            Ok(SpaceAuditOutcome::Applied { .. })
        ));
        let generation = restored.generation();
        assert_eq!(
            restored
                .append(
                    lc_assertion(2000, LifecycleEventKind::CloudLockSet, actor2, 10),
                    at(10),
                )
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(
            restored
                .append(lc_assertion(2000, second, other_actor(actor2), 10), at(10))
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(restored.generation(), generation);
        assert_eq!(restored.tracked_count(), 3);
    }

    #[test]
    fn security_poc_entries_visible_extreme_pagination_and_oracle() {
        // limit/after_sequence cực trị không tràn/cấp phát khổng lồ;
        // lỗi limit 0 trên sổ Deleted và lỗi không quyền cùng
        // public_code/thông điệp ra ngoài, không oracle phân biệt.
        let mut log = created_log(10);
        let lc = lifecycle();
        let snap = snapshot(&lc, owner());
        assert_eq!(
            log.entries_visible(&lc, &snap, at(0), 0, usize::MAX)
                .unwrap()
                .len(),
            1
        );
        assert!(
            log.entries_visible(&lc, &snap, at(0), u64::MAX, usize::MAX)
                .unwrap()
                .is_empty()
        );
        log.close_with_final_entry(close_assertion(2000, 10), at(10))
            .unwrap();
        let limit_err = log.entries_visible(&lc, &snap, at(10), 0, 0).err().unwrap();
        let auth_err = log
            .entries_visible(&lc, &snap, at(10), 0, 10)
            .err()
            .unwrap();
        assert_eq!(limit_err.public_code(), auth_err.public_code());
        assert_eq!(limit_err.to_string(), auth_err.to_string());
    }

    #[test]
    fn security_poc_purge_retry_exact_in_recovery_hold_no_double() {
        // Purge đã ghi rồi vòng đời vào recovery hold: thử lại exact
        // nhận AlreadyApplied không xóa thêm bằng chứng; định danh
        // purge mới trong hold bị chặn.
        let mut log = created_log(10);
        let expiry = 90 * DAY;
        log.purge_expired(audit_op(6000), &lifecycle(), at(expiry))
            .unwrap();
        let generation = log.generation();
        let hold = lifecycle_in_recovery_hold();
        assert_eq!(
            log.purge_expired(audit_op(6000), &hold, at(expiry))
                .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.purge_expired(audit_op(6001), &hold, at(expiry)).err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        assert_eq!(log.generation(), generation);
        assert_eq!(log.purged_count(), 1);
    }

    #[test]
    fn security_poc_rehydrate_generation_exact_boundaries_and_forged_variants() {
        // Biên khả thi exact: generation = 1 + last_sequence +
        // purge_writes, purge_writes = 0 khi chưa purge, từ 1 tới
        // purged_count khi đã purge. Mọi lịch sử thật ở sàn/trần/giữa
        // khoảng phải dựng lại được; chế ra ngoài khoảng, count purge
        // vượt trần theo purge_writes, entry_count đóng lệch, và cực
        // trị u64 bất khả thi phải fail-closed không tràn/panic.
        let append_day = |log: &mut SpaceAuditLog, op: u128, day: i64| {
            log.append(
                lc_assertion(
                    op,
                    LifecycleEventKind::CloudLockSet,
                    SpaceAuditActor::System,
                    day * DAY,
                ),
                at(day * DAY),
            )
            .unwrap();
        };
        // Purge nhiều lần, mỗi lần đúng một entry: trần exact
        // (L=4, C=3, purge_writes=3, generation=8, count cuối=1 là
        // trần C-(purge_writes-1)).
        let purge_each_one = || {
            let mut log = created_log(10);
            append_day(&mut log, 2000, 10);
            append_day(&mut log, 2001, 20);
            append_day(&mut log, 2002, 30);
            for (op, day) in [(6000, 90), (6001, 100), (6002, 110)] {
                assert!(matches!(
                    log.purge_expired(audit_op(op), &lifecycle(), at(day * DAY))
                        .unwrap(),
                    SpaceAuditOutcome::Applied { .. }
                ));
            }
            assert_eq!(log.generation(), 8);
            assert_eq!(log.purged_count(), 3);
            log
        };
        let restored =
            SpaceAuditLog::rehydrate(purge_each_one().to_record(), binding(10), at(110 * DAY))
                .unwrap();
        assert_eq!(restored.generation(), 8);
        assert_eq!(restored.tracked_count(), 1);
        // Purge một lần nhiều entry: sàn exact (L=3, C=2,
        // purge_writes=1, generation=5, count=2=C).
        let purge_once_many = || {
            let mut log = created_log(10);
            append_day(&mut log, 2000, 0);
            append_day(&mut log, 2001, 91);
            log.purge_expired(audit_op(6000), &lifecycle(), at(91 * DAY))
                .unwrap();
            assert_eq!(log.generation(), 5);
            assert_eq!(log.purged_count(), 2);
            log
        };
        assert!(
            SpaceAuditLog::rehydrate(purge_once_many().to_record(), binding(10), at(91 * DAY))
                .is_ok()
        );
        // Giữa khoảng, count cuối dưới trần và đúng trần đều là lịch
        // sử thật: purge 2 rồi 1 (count=1 < trần 2) và purge 1 rồi 2
        // (count=2 = trần), cùng L=4, C=3, purge_writes=2, gen=7.
        for (days, purge_days) in [([0, 10, 20], [90, 100]), ([10, 10, 20], [90, 100])] {
            let mut log = created_log(10);
            for (index, day) in days.into_iter().enumerate() {
                append_day(&mut log, 2000 + index as u128, day);
            }
            for (index, day) in purge_days.into_iter().enumerate() {
                log.purge_expired(audit_op(6000 + index as u128), &lifecycle(), at(day * DAY))
                    .unwrap();
            }
            assert_eq!(log.generation(), 7);
            assert_eq!(log.purged_count(), 3);
            assert!(SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(100 * DAY)).is_ok());
        }
        // Append sau purge ở trần và đóng sau purge ở trần/sàn đều
        // dựng lại được; generation giữa khoảng ở nhánh Append/Close
        // cũng khả thi (không count từng lần purge nào được lưu).
        let mut log = purge_each_one();
        append_day(&mut log, 2003, 110);
        assert_eq!(log.generation(), 9);
        assert!(SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(110 * DAY)).is_ok());
        let mut log = purge_each_one();
        log.close_with_final_entry(close_assertion(2003, 110 * DAY), at(110 * DAY))
            .unwrap();
        assert_eq!(log.generation(), 9);
        let restored =
            SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(110 * DAY)).unwrap();
        assert_eq!(restored.phase(), SpaceAuditLogPhase::Deleted);
        let mut log = purge_once_many();
        log.close_with_final_entry(close_assertion(2002, 91 * DAY), at(91 * DAY))
            .unwrap();
        assert_eq!(log.generation(), 6);
        assert!(SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(91 * DAY)).is_ok());

        // Chế generation/count/entry_count ở mọi nhánh fingerprint.
        let forged = |mut record: SpaceAuditLogRecord,
                      generation: u64,
                      now: i64|
         -> Option<SpaceAuditLogError> {
            record.generation = generation;
            match &mut record.last_operation {
                Some(
                    SpaceAuditOperationFingerprint::Append {
                        resulting_generation,
                        ..
                    }
                    | SpaceAuditOperationFingerprint::Purge {
                        resulting_generation,
                        ..
                    }
                    | SpaceAuditOperationFingerprint::Close {
                        resulting_generation,
                        ..
                    },
                ) => *resulting_generation = generation,
                None => {}
            }
            SpaceAuditLog::rehydrate(record, binding(10), at(now)).err()
        };
        let invalid = Some(SpaceAuditLogError::InvalidRecord);
        // Nhánh Purge trần: gen 9 (purge_writes=4>C=3), sàn-1 gen 5
        // (purge_writes=0 nhưng C=3), gen u64::MAX.
        for generation in [9, 5, u64::MAX] {
            assert_eq!(
                forged(purge_each_one().to_record(), generation, 110 * DAY),
                invalid,
                "purge trần gen {generation}"
            );
        }
        // Nhánh Purge sàn: gen 4 (dưới sàn), 6 (purge_writes=2,
        // count=2 vượt trần 1), 7 (purge_writes=3>C=2), MAX.
        for generation in [4, 6, 7, u64::MAX] {
            assert_eq!(
                forged(purge_once_many().to_record(), generation, 91 * DAY),
                invalid,
                "purge sàn gen {generation}"
            );
        }
        // Count/through chế tại generation hợp lệ: count 0, count
        // vượt trần (2 ở trần purge_writes=3; 3 khi C=2), count chế
        // xuống 1 khi purge_writes=1/C=2 (lần purge duy nhất phải xóa
        // toàn bộ C), count u64::MAX, through lệch purged_count.
        for (make, now, count, through) in [
            (0, 110 * DAY, 0, 3),
            (0, 110 * DAY, 2, 3),
            (0, 110 * DAY, u64::MAX, 3),
            (0, 110 * DAY, 1, 2),
            (0, 110 * DAY, 1, 4),
            (1, 91 * DAY, 0, 2),
            (1, 91 * DAY, 1, 2),
            (1, 91 * DAY, 3, 2),
            (1, 91 * DAY, u64::MAX, 2),
            (1, 91 * DAY, 2, 1),
        ] {
            let mut record = if make == 0 {
                purge_each_one().to_record()
            } else {
                purge_once_many().to_record()
            };
            if let Some(SpaceAuditOperationFingerprint::Purge {
                count: recorded_count,
                through_sequence,
                ..
            }) = &mut record.last_operation
            {
                *recorded_count = count;
                *through_sequence = through;
            }
            assert_eq!(
                SpaceAuditLog::rehydrate(record, binding(10), at(now)).err(),
                invalid,
                "count {count} through {through}"
            );
        }
        // Fingerprint Purge khi chưa purge entry nào (C=0,
        // purge_writes=0): bất khả thi dù generation khớp sàn/trần.
        let mut record = created_log(10).to_record();
        record.last_operation = Some(SpaceAuditOperationFingerprint::Purge {
            operation_id: audit_op(6000),
            now: at(90 * DAY),
            count: 1,
            through_sequence: 0,
            resulting_generation: 2,
        });
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(90 * DAY)).err(),
            invalid
        );
        // Nhánh Append sau purge trần: gen 10 vượt trần, gen 6 dưới
        // sàn 7, MAX; gen 7/8 giữa khoảng khả thi.
        let append_after_purge = || {
            let mut log = purge_each_one();
            append_day(&mut log, 2003, 110);
            log
        };
        for generation in [10, 6, u64::MAX] {
            assert_eq!(
                forged(append_after_purge().to_record(), generation, 110 * DAY),
                invalid,
                "append gen {generation}"
            );
        }
        for generation in [7, 8] {
            assert_eq!(
                forged(append_after_purge().to_record(), generation, 110 * DAY),
                None,
                "append gen {generation} giữa khoảng"
            );
        }
        // Nhánh Close sau purge trần: gen 10/6/MAX chế, gen 7/8 khả
        // thi, entry_count lệch L-C=2 bị từ chối.
        let close_after_purge = || {
            let mut log = purge_each_one();
            log.close_with_final_entry(close_assertion(2003, 110 * DAY), at(110 * DAY))
                .unwrap();
            log
        };
        for generation in [10, 6, u64::MAX] {
            assert_eq!(
                forged(close_after_purge().to_record(), generation, 110 * DAY),
                invalid,
                "close gen {generation}"
            );
        }
        for generation in [7, 8] {
            assert_eq!(
                forged(close_after_purge().to_record(), generation, 110 * DAY),
                None,
                "close gen {generation} giữa khoảng"
            );
        }
        for entry_count in [0, 1, 3, u64::MAX] {
            let mut record = close_after_purge().to_record();
            if let Some(SpaceAuditOperationFingerprint::Close {
                entry_count: recorded,
                ..
            }) = &mut record.last_operation
            {
                *recorded = entry_count;
            }
            assert_eq!(
                SpaceAuditLog::rehydrate(record, binding(10), at(110 * DAY)).err(),
                invalid,
                "entry_count {entry_count}"
            );
        }
        // Genesis và append chưa purge: sàn=trần exact.
        for generation in [0, 2, u64::MAX] {
            let mut record = SpaceAuditLog::create(space(), policy(10), at(0))
                .unwrap()
                .to_record();
            record.generation = generation;
            assert_eq!(
                SpaceAuditLog::rehydrate(record, binding(10), at(0)).err(),
                invalid,
                "genesis gen {generation}"
            );
        }
        assert_eq!(forged(created_log(10).to_record(), 1, 0), invalid);

        // Cực trị u64 dựng thẳng từ storage: lịch sử khả thi ở
        // generation u64::MAX dựng lại được (cạn generation thật,
        // không phải chế), lịch sử cần generation vượt u64::MAX bị
        // từ chối, không tràn/panic ở phép trừ/cộng nào.
        let extreme = |phase,
                       entries: Vec<SpaceAuditEntry>,
                       first_sequence,
                       last_sequence,
                       purged_count,
                       generation,
                       last_operation| {
            SpaceAuditLogRecord::from_storage(
                space(),
                policy(10),
                phase,
                entries,
                first_sequence,
                last_sequence,
                purged_count,
                at(0),
                Some(at(0)),
                generation,
                last_operation,
            )
        };
        // Đóng không purge: L=MAX-1, gen=MAX=1+L exact, thử lại đóng
        // exact vẫn AlreadyApplied.
        let mut restored = SpaceAuditLog::rehydrate(
            extreme(
                SpaceAuditLogPhase::Deleted,
                Vec::new(),
                u64::MAX,
                u64::MAX - 1,
                0,
                u64::MAX,
                Some(SpaceAuditOperationFingerprint::Close {
                    source: lifecycle_op(2000),
                    actor: SpaceAuditActor::System,
                    occurred_at: at(0),
                    sequence: u64::MAX - 1,
                    entry_count: u64::MAX - 1,
                    resulting_generation: u64::MAX,
                }),
            ),
            binding(10),
            at(0),
        )
        .unwrap();
        assert_eq!(
            restored
                .close_with_final_entry(close_assertion(2000, 0), at(0))
                .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        // Purge một lần hết entry: L=C=MAX-2, gen=MAX,
        // purge_writes=1, count=C exact; count chế xuống C-1 hoặc 1
        // cũng bất khả thi như count vượt C.
        let purge_extreme = |generation, count| {
            extreme(
                SpaceAuditLogPhase::Open,
                Vec::new(),
                u64::MAX - 1,
                u64::MAX - 2,
                u64::MAX - 2,
                generation,
                Some(SpaceAuditOperationFingerprint::Purge {
                    operation_id: audit_op(6000),
                    now: at(90 * DAY),
                    count,
                    through_sequence: u64::MAX - 2,
                    resulting_generation: generation,
                }),
            )
        };
        assert!(
            SpaceAuditLog::rehydrate(
                purge_extreme(u64::MAX, u64::MAX - 2),
                binding(10),
                at(90 * DAY)
            )
            .is_ok()
        );
        for (generation, count) in [
            (u64::MAX - 1, u64::MAX - 2),
            (u64::MAX, u64::MAX - 3),
            (u64::MAX, 1),
            (u64::MAX, u64::MAX - 1),
            (u64::MAX, u64::MAX),
        ] {
            assert_eq!(
                SpaceAuditLog::rehydrate(
                    purge_extreme(generation, count),
                    binding(10),
                    at(90 * DAY)
                )
                .err(),
                invalid,
                "purge cực trị gen {generation} count {count}"
            );
        }
        // Append/Close sau một lần purge ở gen MAX: L=MAX-2,
        // C=MAX-3, purge_writes=1.
        let last_entry = SpaceAuditEntry {
            sequence: u64::MAX - 2,
            source: SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
            kind: SpaceAuditKind::Lifecycle(LifecycleEventKind::CloudLockSet),
            actor: SpaceAuditActor::System,
            item_id: None,
            recovery_deadline: None,
            occurred_at: at(0),
        };
        assert!(
            SpaceAuditLog::rehydrate(
                extreme(
                    SpaceAuditLogPhase::Open,
                    vec![last_entry],
                    u64::MAX - 2,
                    u64::MAX - 2,
                    u64::MAX - 3,
                    u64::MAX,
                    Some(SpaceAuditOperationFingerprint::Append {
                        source: SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                        kind: SpaceAuditKind::Lifecycle(LifecycleEventKind::CloudLockSet),
                        actor: SpaceAuditActor::System,
                        item_id: None,
                        recovery_deadline: None,
                        occurred_at: at(0),
                        sequence: u64::MAX - 2,
                        resulting_generation: u64::MAX,
                    }),
                ),
                binding(10),
                at(0),
            )
            .is_ok()
        );
        assert!(
            SpaceAuditLog::rehydrate(
                extreme(
                    SpaceAuditLogPhase::Deleted,
                    Vec::new(),
                    u64::MAX - 1,
                    u64::MAX - 2,
                    u64::MAX - 3,
                    u64::MAX,
                    Some(SpaceAuditOperationFingerprint::Close {
                        source: lifecycle_op(2000),
                        actor: SpaceAuditActor::System,
                        occurred_at: at(0),
                        sequence: u64::MAX - 2,
                        entry_count: 1,
                        resulting_generation: u64::MAX,
                    }),
                ),
                binding(10),
                at(0),
            )
            .is_ok()
        );
        // Cần generation vượt MAX: đóng L=MAX/C=MAX-1, purge hết
        // L=C=MAX-1 và L=C=MAX đều bất khả thi.
        for (phase, first, last, purged, fingerprint) in [
            (
                SpaceAuditLogPhase::Deleted,
                u64::MAX,
                u64::MAX,
                u64::MAX - 1,
                SpaceAuditOperationFingerprint::Close {
                    source: lifecycle_op(2000),
                    actor: SpaceAuditActor::System,
                    occurred_at: at(0),
                    sequence: u64::MAX,
                    entry_count: 1,
                    resulting_generation: u64::MAX,
                },
            ),
            (
                SpaceAuditLogPhase::Open,
                u64::MAX,
                u64::MAX - 1,
                u64::MAX - 1,
                SpaceAuditOperationFingerprint::Purge {
                    operation_id: audit_op(6000),
                    now: at(90 * DAY),
                    count: u64::MAX - 1,
                    through_sequence: u64::MAX - 1,
                    resulting_generation: u64::MAX,
                },
            ),
            (
                SpaceAuditLogPhase::Open,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                SpaceAuditOperationFingerprint::Purge {
                    operation_id: audit_op(6000),
                    now: at(90 * DAY),
                    count: u64::MAX,
                    through_sequence: u64::MAX,
                    resulting_generation: u64::MAX,
                },
            ),
        ] {
            assert_eq!(
                SpaceAuditLog::rehydrate(
                    extreme(
                        phase,
                        Vec::new(),
                        first,
                        last,
                        purged,
                        u64::MAX,
                        Some(fingerprint)
                    ),
                    binding(10),
                    at(90 * DAY),
                )
                .err(),
                invalid,
                "last {last} purged {purged}"
            );
        }
    }

    #[test]
    fn qa_every_source_kind_representatives_append_in_order() {
        use crate::space_cloud_migration::{
            MigrationAborter, MigrationCleanupKind, MigrationFailureCause,
        };
        let mut log = created_log(100);
        let mut occurred = 10_i64;
        let mut next_op = 10_000_u128;
        let mut expected: Vec<SpaceAuditKind> =
            vec![SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated)];
        // Mọi kind vòng đời trừ SpaceDeleted (chỉ qua đóng sổ).
        for kind in [
            LifecycleEventKind::DeleteRequested,
            LifecycleEventKind::SpaceRecovered,
            LifecycleEventKind::ProviderDeletionStarted,
            LifecycleEventKind::ProviderDeletionProgress,
            LifecycleEventKind::ProviderDeletionFailed,
            LifecycleEventKind::TransferRequested,
            LifecycleEventKind::TransferCancelled,
            LifecycleEventKind::TransferCopyStarted,
            LifecycleEventKind::TransferCommitted,
            LifecycleEventKind::TransferTimedOut,
            LifecycleEventKind::SourceDeletionConfirmed,
            LifecycleEventKind::SourceDeletionFailed,
            LifecycleEventKind::AccountClosureTransferStarted,
            LifecycleEventKind::AccountClosedDeletingSpace,
            LifecycleEventKind::SpaceExpiredAccessCeased,
            LifecycleEventKind::SpaceExtended,
            LifecycleEventKind::OverLimitStarted,
            LifecycleEventKind::OverLimitResolved,
            LifecycleEventKind::OverLimitOverdue,
            LifecycleEventKind::SecurityLockSet,
            LifecycleEventKind::SecurityLockCleared,
            LifecycleEventKind::CloudLockSet,
            LifecycleEventKind::CloudLockCleared,
            LifecycleEventKind::MemberJoined,
            LifecycleEventKind::MemberDeparted,
            LifecycleEventKind::DeleteModeChanged,
        ] {
            log.append(
                lc_assertion(next_op, kind, SpaceAuditActor::System, occurred),
                at(occurred),
            )
            .unwrap();
            expected.push(SpaceAuditKind::Lifecycle(kind));
            next_op += 1;
            occurred += 1;
        }
        // Mọi kind tệp.
        for kind in [
            ItemAuditKind::DeletionRequested,
            ItemAuditKind::Restored,
            ItemAuditKind::ProviderDeletionStarted,
            ItemAuditKind::ProviderDeletionProgress,
            ItemAuditKind::ProviderDeletionFailed,
            ItemAuditKind::DeletionCompleted,
        ] {
            log.append(
                item_assertion(
                    next_op,
                    item_event(
                        kind,
                        ItemAuditActor::System,
                        DeleteMode::Immediate,
                        None,
                        occurred,
                    ),
                ),
                at(occurred),
            )
            .unwrap();
            expected.push(SpaceAuditKind::Item(kind));
            next_op += 1;
            occurred += 1;
        }
        // Kind upload duy nhất + kind cấu hình còn lại.
        log.append(
            upload_assertion(next_op, upload_event(occurred)),
            at(occurred),
        )
        .unwrap();
        expected.push(SpaceAuditKind::Upload(UploadAuditKind::ItemAdded));
        next_op += 1;
        occurred += 1;
        let changed = SpaceConfigAuditKind::ConfigurationChanged {
            changed_fields: ChangedFields::EXPIRY,
        };
        log.append(
            assertion(
                SpaceAuditSource::Config(config_op(next_op)),
                SpaceAuditKind::Config(changed),
                SpaceAuditActor::Account(owner()),
                occurred,
            ),
            at(occurred),
        )
        .unwrap();
        expected.push(SpaceAuditKind::Config(changed));
        next_op += 1;
        occurred += 1;
        // Mọi biến thể kind chuyển cloud gồm payload đóng.
        for kind in [
            SpaceCloudMigrationAuditKind::Begun {
                mode: SpaceCloudMigrationMode::Manual,
            },
            SpaceCloudMigrationAuditKind::Begun {
                mode: SpaceCloudMigrationMode::Automatic,
            },
            SpaceCloudMigrationAuditKind::ProgressRecorded,
            SpaceCloudMigrationAuditKind::Verified,
            SpaceCloudMigrationAuditKind::Failed {
                cause: MigrationFailureCause::VerificationMissing,
            },
            SpaceCloudMigrationAuditKind::Aborted {
                by: MigrationAborter::Owner,
            },
            SpaceCloudMigrationAuditKind::Committed,
            SpaceCloudMigrationAuditKind::CleanupAuthorizationLost {
                kind: MigrationCleanupKind::SourceCopy,
            },
            SpaceCloudMigrationAuditKind::CleanupConfirmed {
                kind: MigrationCleanupKind::PartialDestinationCopy,
            },
        ] {
            log.append(
                assertion(
                    SpaceAuditSource::Migration(migration_op(next_op)),
                    SpaceAuditKind::Migration(kind),
                    SpaceAuditActor::System,
                    occurred,
                ),
                at(occurred),
            )
            .unwrap();
            expected.push(SpaceAuditKind::Migration(kind));
            next_op += 1;
            occurred += 1;
        }
        let entries = visible(&log, occurred);
        assert_eq!(entries.len(), expected.len());
        for (index, (entry, kind)) in entries.iter().zip(&expected).enumerate() {
            assert_eq!(entry.sequence, u64::try_from(index).unwrap() + 1);
            assert_eq!(&entry.kind, kind);
        }
        assert_eq!(log.generation(), u64::try_from(expected.len()).unwrap() + 1);
    }

    #[test]
    fn qa_occurred_and_deadline_exact_plus_minus_one() {
        let mut log = SpaceAuditLog::create(space(), policy(10), at(100)).unwrap();
        let created = |occurred: i64| {
            assertion(
                SpaceAuditSource::Config(config_op(1000)),
                SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                SpaceAuditActor::Account(owner()),
                occurred,
            )
        };
        // Trước genesis 1 giây và sau now 1 giây đều từ chối; đúng
        // genesis = đúng now thì ghi.
        assert_eq!(
            log.append(created(99), at(100)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(
            log.append(created(101), at(100)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        log.append(created(100), at(100)).unwrap();
        let joined = |op: u128, occurred: i64| {
            lc_assertion(
                op,
                LifecycleEventKind::MemberJoined,
                SpaceAuditActor::Account(member()),
                occurred,
            )
        };
        log.append(joined(2000, 150), at(150)).unwrap();
        // Lùi 1 giây so với entry cuối; sau now 1 giây.
        assert_eq!(
            log.append(joined(2001, 149), at(150)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(
            log.append(joined(2001, 151), at(150)).err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        // Bằng entry cuối và bằng now đều hợp lệ.
        log.append(joined(2001, 150), at(150)).unwrap();
        log.append(joined(2002, 151), at(151)).unwrap();
        // Deadline giữ 24 giờ: lệch -1/+1 giây từ chối, đúng mốc ghi.
        for (op, deadline) in [(4000, 200 + DAY - 1), (4001, 200 + DAY + 1)] {
            assert_eq!(
                log.append(
                    item_assertion(
                        op,
                        item_event(
                            ItemAuditKind::DeletionRequested,
                            ItemAuditActor::Account(owner()),
                            DeleteMode::Recovery24h,
                            Some(deadline),
                            200,
                        ),
                    ),
                    at(200),
                )
                .err(),
                Some(SpaceAuditLogError::AssertionMismatch),
                "deadline {deadline}"
            );
        }
        log.append(
            item_assertion(
                4002,
                item_event(
                    ItemAuditKind::DeletionRequested,
                    ItemAuditActor::Account(owner()),
                    DeleteMode::Recovery24h,
                    Some(200 + DAY),
                    200,
                ),
            ),
            at(200),
        )
        .unwrap();
        // Deadline đúng i64::MAX khi occurred = MAX - 24 giờ hợp lệ;
        // occurred muộn hơn 1 giây thì deadline MAX không còn đúng
        // occurred + 24 giờ (tràn checked) nên từ chối.
        let mut log = SpaceAuditLog::create(space(), policy(10), at(i64::MAX - DAY)).unwrap();
        log.append(
            assertion(
                SpaceAuditSource::Config(config_op(1000)),
                SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                SpaceAuditActor::Account(owner()),
                i64::MAX - DAY,
            ),
            at(i64::MAX - DAY),
        )
        .unwrap();
        log.append(
            item_assertion(
                4000,
                item_event(
                    ItemAuditKind::DeletionRequested,
                    ItemAuditActor::Account(owner()),
                    DeleteMode::Recovery24h,
                    Some(i64::MAX),
                    i64::MAX - DAY,
                ),
            ),
            at(i64::MAX - DAY),
        )
        .unwrap();
        assert_eq!(
            log.append(
                item_assertion(
                    4001,
                    item_event(
                        ItemAuditKind::DeletionRequested,
                        ItemAuditActor::Account(owner()),
                        DeleteMode::Recovery24h,
                        Some(i64::MAX),
                        i64::MAX - DAY + 1,
                    ),
                ),
                at(i64::MAX - DAY + 1),
            )
            .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
    }

    #[test]
    fn qa_retention_stepwise_exact_plus_minus_one_second() {
        let mut log = created_log(10);
        for (op, occurred) in [(2000, 1), (2001, 2)] {
            log.append(
                lc_assertion(
                    op,
                    LifecycleEventKind::CloudLockSet,
                    SpaceAuditActor::System,
                    occurred,
                ),
                at(occurred),
            )
            .unwrap();
        }
        let lc = lifecycle();
        let expiry = 90 * DAY;
        // expiry - 1: chưa entry nào hết hạn.
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc, at(expiry - 1))
                .unwrap(),
            SpaceAuditOutcome::NoChange
        );
        assert_eq!(log.tracked_count(), 3);
        // Đúng expiry: chỉ entry mốc 0; expiry + 1: chỉ entry mốc 1
        // (1 + 90 ngày đúng mốc); expiry + 2: entry mốc 2 còn lại.
        for (op, now, through) in [
            (6000, expiry, 1),
            (6001, expiry + 1, 2),
            (6002, expiry + 2, 3),
        ] {
            assert_eq!(
                log.purge_expired(audit_op(op), &lc, at(now)).unwrap(),
                SpaceAuditOutcome::Applied {
                    effects: vec![SpaceAuditEffect::AuditEntriesPurged {
                        count: 1,
                        through_sequence: through,
                    }]
                },
                "now {now}"
            );
        }
        assert_eq!(log.purged_count(), 3);
        assert_eq!(log.tracked_count(), 0);
        assert_eq!(log.first_sequence(), 4);
        // Purge tiếp khi rỗng là NoChange, không tiêu hao định danh.
        assert_eq!(
            log.purge_expired(audit_op(6003), &lc, at(expiry + 3))
                .unwrap(),
            SpaceAuditOutcome::NoChange
        );
    }

    #[test]
    fn qa_cap_exact_full_purge_frees_one_slot_then_refill() {
        // Trần 1: SpaceCreated lấp đúng trần, append kế đầy.
        let mut log = created_log(1);
        assert_eq!(
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::MemberJoined,
                    SpaceAuditActor::Account(member()),
                    10,
                ),
                at(10),
            )
            .err(),
            Some(SpaceAuditLogError::LogFull)
        );
        // Trần 2 đầy, purge tiền tố giải phóng đúng một ô, append lấp
        // lại đúng trần với sequence mới, append nữa lại đầy và không
        // entry cũ nào bị ghi đè.
        let mut log = created_log(2);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::MemberJoined,
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        assert_eq!(log.tracked_count(), 2);
        assert_eq!(
            log.append(
                lc_assertion(
                    2001,
                    LifecycleEventKind::CloudLockSet,
                    SpaceAuditActor::System,
                    20,
                ),
                at(20),
            )
            .err(),
            Some(SpaceAuditLogError::LogFull)
        );
        log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
            .unwrap();
        assert_eq!(log.tracked_count(), 1);
        assert_eq!(
            log.append(
                lc_assertion(
                    2001,
                    LifecycleEventKind::CloudLockSet,
                    SpaceAuditActor::System,
                    90 * DAY,
                ),
                at(90 * DAY),
            )
            .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 3 }]
            }
        );
        assert_eq!(log.tracked_count(), 2);
        assert_eq!(
            log.append(
                lc_assertion(
                    2002,
                    LifecycleEventKind::CloudLockCleared,
                    SpaceAuditActor::System,
                    90 * DAY,
                ),
                at(90 * DAY),
            )
            .err(),
            Some(SpaceAuditLogError::LogFull)
        );
        let entries = visible(&log, 90 * DAY);
        assert_eq!(
            entries.iter().map(|e| e.sequence).collect::<Vec<_>>(),
            vec![2, 3]
        );
    }

    #[test]
    fn qa_pagination_chain_no_duplicate_no_gap_across_purge() {
        let mut log = created_log(10);
        for index in 0..6_u128 {
            let occurred = 10 * (i64::try_from(index).unwrap() + 1);
            log.append(
                lc_assertion(
                    2000 + index,
                    LifecycleEventKind::CloudLockSet,
                    SpaceAuditActor::System,
                    occurred,
                ),
                at(occurred),
            )
            .unwrap();
        }
        let lc = lifecycle();
        let snap = snapshot(&lc, owner());
        // Nối trang limit = 1: đủ 1..=7 đúng một lần, trang sau cuối rỗng.
        let mut after = 0;
        let mut collected = Vec::new();
        loop {
            let page = log.entries_visible(&lc, &snap, at(60), after, 1).unwrap();
            if page.is_empty() {
                break;
            }
            after = page[0].sequence;
            collected.push(after);
        }
        assert_eq!(collected, vec![1, 2, 3, 4, 5, 6, 7]);
        // Trang limit = 3: [1..3] [4..6] [7] [].
        let mut after = 0;
        let mut pages = Vec::new();
        loop {
            let page = log.entries_visible(&lc, &snap, at(60), after, 3).unwrap();
            if page.is_empty() {
                break;
            }
            after = page.last().unwrap().sequence;
            pages.push(page.iter().map(|e| e.sequence).collect::<Vec<_>>());
        }
        assert_eq!(pages, vec![vec![1, 2, 3], vec![4, 5, 6], vec![7]]);
        // limit vượt phần còn lại trả đúng phần còn lại.
        assert_eq!(
            log.entries_visible(&lc, &snap, at(60), 5, 100)
                .unwrap()
                .iter()
                .map(|e| e.sequence)
                .collect::<Vec<_>>(),
            vec![6, 7]
        );
        // Purge hai entry đầu: after nằm trong vùng đã purge vẫn nối
        // đúng từ entry còn theo dõi đầu tiên, không trùng/thiếu.
        log.purge_expired(audit_op(6000), &lc, at(90 * DAY + 10))
            .unwrap();
        assert_eq!(log.first_sequence(), 3);
        for after in [0, 1, 2] {
            assert_eq!(
                log.entries_visible(&lc, &snap, at(90 * DAY + 10), after, 1)
                    .unwrap()[0]
                    .sequence,
                3,
                "after {after}"
            );
        }
        let mut after = 0;
        let mut collected = Vec::new();
        loop {
            let page = log
                .entries_visible(&lc, &snap, at(90 * DAY + 10), after, 2)
                .unwrap();
            if page.is_empty() {
                break;
            }
            after = page.last().unwrap().sequence;
            collected.extend(page.iter().map(|e| e.sequence));
        }
        assert_eq!(collected, vec![3, 4, 5, 6, 7]);
    }

    #[test]
    fn qa_entries_visible_lifecycle_phases_roles_and_devices() {
        let log = created_log(10);
        let secondary = |lc: &SpaceLifecycle, actor: AccountId| {
            let mut snap = snapshot(lc, actor);
            snap.device = DeviceState::Active(DeviceContext::Secondary);
            snap
        };
        let former = |lc: &SpaceLifecycle| {
            let mut snap = snapshot(lc, member());
            snap.membership = MembershipState::NotMember;
            snap
        };
        let assert_matrix = |lc: &SpaceLifecycle, now: i64, allowed: bool| {
            for actor in [owner(), member()] {
                for snap in [snapshot(lc, actor), secondary(lc, actor)] {
                    let result = log.entries_visible(lc, &snap, at(now), 0, 10);
                    if allowed {
                        assert_eq!(result.unwrap().len(), 1, "actor {actor:?} now {now}");
                    } else {
                        assert_eq!(
                            result.err(),
                            Some(SpaceAuditLogError::NotAuthorized),
                            "actor {actor:?} now {now}"
                        );
                    }
                }
            }
            // Thành viên cũ và tài khoản khác không xem ở mọi pha.
            for snap in [
                former(lc),
                snapshot(lc, account(3)),
                secondary(lc, account(3)),
            ] {
                assert_eq!(
                    log.entries_visible(lc, &snap, at(now), 0, 10).err(),
                    Some(SpaceAuditLogError::NotAuthorized),
                    "now {now}"
                );
            }
        };
        // Open/Active: cả hai bên, thiết bị chính lẫn phụ.
        let lc = lifecycle();
        assert_matrix(&lc, 0, true);
        // Thành viên không grant nào vẫn xem nhật ký (cả hai thành
        // viên còn quyền theo §11, không phụ thuộc can_view).
        let mut no_grants = snapshot(&lc, member());
        no_grants.member_permissions = MemberPermissions {
            can_view: false,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        };
        assert_eq!(
            log.entries_visible(&lc, &no_grants, at(0), 0, 10)
                .unwrap()
                .len(),
            1
        );
        // Chưa có thành viên (Draft): chủ xem, người sắp mời không.
        let solo = SpaceLifecycle::new(
            space(),
            owner(),
            None,
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        assert_eq!(
            log.entries_visible(&solo, &snapshot(&solo, owner()), at(0), 0, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            log.entries_visible(&solo, &snapshot(&solo, member()), at(0), 0, 10)
                .err(),
            Some(SpaceAuditLogError::NotAuthorized)
        );
        // Chuyển chủ chờ/đang chép: cả hai bên vẫn xem nhật ký.
        use crate::ids::TransferId;
        use crate::lifecycle::{RecipientCloudReadiness, RecipientCloudReadinessEvidence};
        let mut lc = lifecycle();
        let snap = snapshot(&lc, owner());
        let evidence = SensitiveOperationEvidence {
            actor: owner(),
            device_id: snap.device_id,
            space_id: space(),
            operation_id: lifecycle_op(9001),
            kind: SensitiveOperationKind::TransferOwnership,
            observed_at: at(10),
            valid_until: at(310),
        };
        lc.request_transfer(
            &snap,
            lifecycle_op(9001),
            TransferId::new(),
            &evidence,
            at(10),
        )
        .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::TransferWaiting { .. }));
        assert_matrix(&lc, 10, true);
        let snap = snapshot(&lc, member());
        let evidence = SensitiveOperationEvidence {
            actor: member(),
            device_id: snap.device_id,
            space_id: space(),
            operation_id: lifecycle_op(9002),
            kind: SensitiveOperationKind::BeginTransferCopy,
            observed_at: at(20),
            valid_until: at(320),
        };
        let readiness = RecipientCloudReadinessEvidence {
            space_id: space(),
            recipient: member(),
            state: RecipientCloudReadiness::Ready {
                available: ByteCount::new(1000),
                required: ByteCount::new(500),
            },
            observed_at: at(20),
            valid_until: at(920),
        };
        lc.begin_transfer_copy(&snap, lifecycle_op(9002), &evidence, &readiness, at(20))
            .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::TransferCopying { .. }));
        assert_matrix(&lc, 20, true);
        // Chờ chuyển chủ do đóng tài khoản: cả hai bên vẫn xem.
        let mut lc = lifecycle();
        let snap = snapshot(&lc, owner());
        let evidence = SensitiveOperationEvidence {
            actor: owner(),
            device_id: snap.device_id,
            space_id: space(),
            operation_id: lifecycle_op(9003),
            kind: SensitiveOperationKind::AccountClosureTransfer,
            observed_at: at(10),
            valid_until: at(310),
        };
        lc.begin_account_closure_transfer(
            &snap,
            lifecycle_op(9003),
            TransferId::new(),
            &evidence,
            at(10),
        )
        .unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::TransferPendingClosure { .. }
        ));
        assert_matrix(&lc, 10, true);
        // Recovery hold và chờ xóa provider: nhật ký giữ tới khi xóa
        // hoàn tất nên cả hai bên vẫn xem được.
        let mut lc = lifecycle_in_recovery_hold();
        assert_matrix(&lc, 20, true);
        lc.observe_time(at(10 + DAY)).unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
        assert_matrix(&lc, 10 + DAY, true);
        // Vòng đời Deleted mà sổ chưa đóng: không ai xem qua đường này
        // nữa (đường đúng là đóng sổ), sổ vẫn Open nguyên vẹn.
        let evidence = ProviderDeletionEvidence {
            space_id: space(),
            total: ByteCount::new(10),
            deleted: ByteCount::new(10),
            outcome: ProviderDeletionOutcome::Complete,
            observed_at: at(20 + DAY),
            valid_until: at(20 + DAY + 900),
        };
        lc.confirm_provider_deletion(&evidence, at(20 + DAY))
            .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::Deleted { .. }));
        assert_matrix(&lc, 20 + DAY, false);
        assert_eq!(log.phase(), SpaceAuditLogPhase::Open);
        assert_eq!(log.tracked_count(), 1);
    }

    #[test]
    fn qa_close_after_partial_and_full_purge_and_boundaries() {
        // Đóng sau purge một phần: entry_count đếm entry còn theo dõi
        // + entry cuối, purged_count giữ nguyên.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::MemberJoined,
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
            .unwrap();
        assert_eq!(
            log.close_with_final_entry(close_assertion(2001, 90 * DAY), at(90 * DAY))
                .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditLogDeleted { entry_count: 2 }]
            }
        );
        assert_eq!(log.purged_count(), 1);
        assert_eq!(log.last_sequence(), 3);
        // Đóng khi purge toàn bộ (tracked rỗng nhưng đã có
        // SpaceCreated): hợp lệ, entry_count chỉ entry cuối.
        let mut log = created_log(10);
        log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
            .unwrap();
        assert_eq!(log.tracked_count(), 0);
        assert_eq!(
            log.close_with_final_entry(close_assertion(2000, 90 * DAY), at(90 * DAY))
                .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditLogDeleted { entry_count: 1 }]
            }
        );
        assert_eq!(
            log.close_with_final_entry(close_assertion(2000, 90 * DAY), at(90 * DAY))
                .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        // Tái dùng UUID đóng cho append/purge là xung đột, định danh
        // tươi sau Deleted là InvalidPhase.
        assert_eq!(
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::MemberJoined,
                    SpaceAuditActor::Account(member()),
                    90 * DAY,
                ),
                at(90 * DAY),
            )
            .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(
            log.purge_expired(audit_op(2000), &lifecycle(), at(90 * DAY))
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(
            log.append(
                lc_assertion(
                    2001,
                    LifecycleEventKind::MemberJoined,
                    SpaceAuditActor::Account(member()),
                    90 * DAY,
                ),
                at(90 * DAY),
            )
            .err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        // Biên mốc đóng: lùi 1 giây / sau now 1 giây từ chối, bằng
        // mốc entry cuối hợp lệ.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::MemberJoined,
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        assert_eq!(
            log.close_with_final_entry(close_assertion(2001, 9), at(10))
                .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(
            log.close_with_final_entry(close_assertion(2001, 11), at(10))
                .err(),
            Some(SpaceAuditLogError::AssertionMismatch)
        );
        assert_eq!(log.phase(), SpaceAuditLogPhase::Open);
        log.close_with_final_entry(close_assertion(2001, 10), at(10))
            .unwrap();
    }

    #[test]
    fn qa_retry_every_operation_type_after_rehydrate() {
        // Purge: thử lại exact/xung đột sau dựng lại; append tái dùng
        // UUID purge và đóng tái dùng UUID purge đều xung đột.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::MemberJoined,
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
            .unwrap();
        let mut restored =
            SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(90 * DAY)).unwrap();
        let generation = restored.generation();
        assert_eq!(
            restored
                .purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
                .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            restored
                .purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY + 1))
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(
            restored
                .append(
                    lc_assertion(
                        6000,
                        LifecycleEventKind::CloudLockSet,
                        SpaceAuditActor::System,
                        90 * DAY,
                    ),
                    at(90 * DAY),
                )
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(
            restored
                .close_with_final_entry(close_assertion(6000, 90 * DAY), at(90 * DAY))
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(restored.generation(), generation);
        // Purge NoChange không tiêu hao định danh kể cả qua dựng lại:
        // cùng định danh purge thật sau đó ghi đúng một lần.
        let mut log = created_log(10);
        assert_eq!(
            log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY - 1))
                .unwrap(),
            SpaceAuditOutcome::NoChange
        );
        let mut restored =
            SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(90 * DAY - 1)).unwrap();
        assert!(matches!(
            restored
                .purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
                .unwrap(),
            SpaceAuditOutcome::Applied { .. }
        ));
        // Đóng: thử lại exact sau dựng lại, cùng UUID khác actor xung đột.
        let mut log = created_log(10);
        log.close_with_final_entry(close_assertion(2000, 10), at(10))
            .unwrap();
        let mut restored = SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(10)).unwrap();
        assert_eq!(
            restored
                .close_with_final_entry(close_assertion(2000, 10), at(11))
                .unwrap(),
            SpaceAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            restored
                .close_with_final_entry(
                    assertion(
                        SpaceAuditSource::Lifecycle(lifecycle_op(2000)),
                        SpaceAuditKind::Lifecycle(LifecycleEventKind::SpaceDeleted),
                        SpaceAuditActor::Account(owner()),
                        10,
                    ),
                    at(11),
                )
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
    }

    #[test]
    fn qa_multi_audit_intervening_nochange_failed_and_purge_breaks_pair() {
        for (first, second, actor1, actor2) in valid_pairs() {
            let mut log = created_log(10);
            log.append(lc_assertion(2000, first, actor1, 10), at(10))
                .unwrap();
            // Entry hai lệch mốc -1/+1 giây đều xung đột, không ghi.
            for occurred in [9, 11] {
                assert_eq!(
                    log.append(lc_assertion(2000, second, actor2, occurred), at(11))
                        .err(),
                    Some(SpaceAuditLogError::OperationConflict),
                    "{second:?} occurred {occurred}"
                );
            }
            // Chen purge NoChange, xem nhật ký và append thất bại
            // (xung đột kind thứ ba cùng UUID) đều không phá cặp:
            // thao tác cuối vẫn là fingerprint entry đầu.
            assert_eq!(
                log.purge_expired(audit_op(6000), &lifecycle(), at(10))
                    .unwrap(),
                SpaceAuditOutcome::NoChange
            );
            assert_eq!(visible(&log, 10).len(), 2);
            assert_eq!(
                log.append(
                    lc_assertion(
                        2000,
                        LifecycleEventKind::CloudLockSet,
                        SpaceAuditActor::System,
                        10,
                    ),
                    at(10),
                )
                .err(),
                Some(SpaceAuditLogError::OperationConflict)
            );
            assert_eq!(
                log.append(lc_assertion(2000, second, actor2, 10), at(10))
                    .unwrap(),
                SpaceAuditOutcome::Applied {
                    effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 3 }]
                },
                "{second:?}"
            );
        }
        // Sổ đầy chặn entry hai (LogFull); purge giải phóng ô nhưng
        // chen thao tác purge nên cặp không còn hợp lệ nữa — tầng gọi
        // phải rollback toàn giao dịch nguồn, không ghi nửa cặp muộn.
        let (first, second, actor1, actor2) = valid_pairs()[0];
        let mut log = created_log(2);
        log.append(lc_assertion(2000, first, actor1, 10), at(10))
            .unwrap();
        assert_eq!(
            log.append(lc_assertion(2000, second, actor2, 10), at(10))
                .err(),
            Some(SpaceAuditLogError::LogFull)
        );
        log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
            .unwrap();
        assert_eq!(log.tracked_count(), 1);
        assert_eq!(
            log.append(lc_assertion(2000, second, actor2, 10), at(90 * DAY))
                .err(),
            Some(SpaceAuditLogError::OperationConflict)
        );
        assert_eq!(log.last_sequence(), 2);
    }

    #[test]
    fn qa_rehydrate_then_continue_every_phase_and_forged_boundaries() {
        // Genesis dựng lại rồi append SpaceCreated như thường.
        let genesis = SpaceAuditLog::create(space(), policy(10), at(0)).unwrap();
        let mut restored =
            SpaceAuditLog::rehydrate(genesis.to_record(), binding(10), at(0)).unwrap();
        restored.append(space_created_assertion(), at(0)).unwrap();
        assert_eq!(restored.last_sequence(), 1);
        // Purge một phần dựng lại rồi purge tiếp + append tiếp sequence.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::MemberJoined,
                SpaceAuditActor::Account(member()),
                10 * DAY,
            ),
            at(10 * DAY),
        )
        .unwrap();
        log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
            .unwrap();
        let mut restored =
            SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(90 * DAY)).unwrap();
        restored
            .purge_expired(audit_op(6001), &lifecycle(), at(100 * DAY))
            .unwrap();
        assert_eq!(restored.tracked_count(), 0);
        assert_eq!(
            restored
                .append(
                    lc_assertion(
                        2001,
                        LifecycleEventKind::CloudLockSet,
                        SpaceAuditActor::System,
                        100 * DAY,
                    ),
                    at(100 * DAY),
                )
                .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditEntryRecorded { sequence: 3 }]
            }
        );
        // Deleted dựng lại: append/purge định danh tươi đều bị từ chối.
        let mut log = created_log(10);
        log.close_with_final_entry(close_assertion(2000, 10), at(10))
            .unwrap();
        let mut restored = SpaceAuditLog::rehydrate(log.to_record(), binding(10), at(10)).unwrap();
        assert_eq!(
            restored
                .append(
                    lc_assertion(
                        2001,
                        LifecycleEventKind::MemberJoined,
                        SpaceAuditActor::Account(member()),
                        10,
                    ),
                    at(10),
                )
                .err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        assert_eq!(
            restored
                .purge_expired(audit_op(6000), &lifecycle(), at(100 * DAY))
                .err(),
            Some(SpaceAuditLogError::InvalidPhase)
        );
        // Bản ghi chế biên: mỗi trường hợp sửa đúng một trục.
        let base = || {
            let mut log = created_log(10);
            log.append(
                lc_assertion(
                    2000,
                    LifecycleEventKind::MemberJoined,
                    SpaceAuditActor::Account(member()),
                    10,
                ),
                at(10),
            )
            .unwrap();
            log.to_record()
        };
        let invalid = Some(SpaceAuditLogError::InvalidRecord);
        let mut record = base();
        record.created_at = at(11); // genesis sau now/entry đầu
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(10)).err(),
            invalid
        );
        let mut record = base();
        record.entries[1].occurred_at = at(11); // entry sau now
        record.last_occurred_at = Some(at(11));
        if let Some(SpaceAuditOperationFingerprint::Append { occurred_at, .. }) =
            &mut record.last_operation
        {
            *occurred_at = at(11);
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(10)).err(),
            invalid
        );
        let mut record = base();
        record.first_sequence = 0;
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(10)).err(),
            invalid
        );
        let mut record = base();
        if let Some(SpaceAuditOperationFingerprint::Append { sequence, .. }) =
            &mut record.last_operation
        {
            *sequence = 99; // fingerprint lệch entry cuối
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(10)).err(),
            invalid
        );
        // Policy không dương trong bản ghi: InvalidPolicy.
        let mut record = base();
        record.policy = policy(0);
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(0), at(10)).err(),
            Some(SpaceAuditLogError::InvalidPolicy)
        );
        // Open rỗng nhưng purged_count lệch last_sequence.
        let mut log = created_log(10);
        log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
            .unwrap();
        let mut record = log.to_record();
        record.purged_count = 0;
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(90 * DAY)).err(),
            invalid
        );
        // Fingerprint purge trùng UUID entry còn theo dõi.
        let mut log = created_log(10);
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::MemberJoined,
                SpaceAuditActor::Account(member()),
                10,
            ),
            at(10),
        )
        .unwrap();
        log.purge_expired(audit_op(6000), &lifecycle(), at(90 * DAY))
            .unwrap();
        let mut record = log.to_record();
        if let Some(SpaceAuditOperationFingerprint::Purge { operation_id, .. }) =
            &mut record.last_operation
        {
            *operation_id = audit_op(2000);
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(90 * DAY)).err(),
            invalid
        );
        // Deleted nhưng purged_count >= last_sequence; fingerprint
        // đóng lệch mốc cuối.
        let mut log = created_log(10);
        log.close_with_final_entry(close_assertion(2000, 10), at(10))
            .unwrap();
        let mut record = log.to_record();
        record.purged_count = record.last_sequence;
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(10)).err(),
            invalid
        );
        let mut record = log.to_record();
        if let Some(SpaceAuditOperationFingerprint::Close { occurred_at, .. }) =
            &mut record.last_operation
        {
            *occurred_at = at(9);
        }
        assert_eq!(
            SpaceAuditLog::rehydrate(record, binding(10), at(10)).err(),
            invalid
        );
    }

    #[test]
    fn qa_extreme_time_and_policy_boundaries() {
        // Genesis tại i64::MIN: append cùng mốc, purge NoChange (chưa
        // tới hạn), xem và đóng cùng mốc đều không tràn.
        let mut log = SpaceAuditLog::create(space(), policy(10), at(i64::MIN)).unwrap();
        log.append(
            assertion(
                SpaceAuditSource::Config(config_op(1000)),
                SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                SpaceAuditActor::Account(owner()),
                i64::MIN,
            ),
            at(i64::MIN),
        )
        .unwrap();
        log.append(
            lc_assertion(
                2000,
                LifecycleEventKind::MemberJoined,
                SpaceAuditActor::Account(member()),
                i64::MIN,
            ),
            at(i64::MIN),
        )
        .unwrap();
        let lc_min = SpaceLifecycle::new(
            space(),
            owner(),
            Some(member()),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(i64::MIN),
        )
        .unwrap();
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc_min, at(i64::MIN))
                .unwrap(),
            SpaceAuditOutcome::NoChange
        );
        assert_eq!(
            log.entries_visible(&lc_min, &snapshot(&lc_min, owner()), at(i64::MIN), 0, 10)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            log.close_with_final_entry(close_assertion(2001, i64::MIN), at(i64::MIN))
                .unwrap(),
            SpaceAuditOutcome::Applied {
                effects: vec![SpaceAuditEffect::AuditLogDeleted { entry_count: 3 }]
            }
        );
        // Genesis tại i64::MAX: retention tràn checked giữ entry,
        // đóng tại MAX hợp lệ.
        let mut log = SpaceAuditLog::create(space(), policy(10), at(i64::MAX)).unwrap();
        log.append(
            assertion(
                SpaceAuditSource::Config(config_op(1000)),
                SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                SpaceAuditActor::Account(owner()),
                i64::MAX,
            ),
            at(i64::MAX),
        )
        .unwrap();
        let lc_max = SpaceLifecycle::new(
            space(),
            owner(),
            Some(member()),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(i64::MAX),
        )
        .unwrap();
        assert_eq!(
            log.purge_expired(audit_op(6000), &lc_max, at(i64::MAX))
                .unwrap(),
            SpaceAuditOutcome::NoChange
        );
        assert_eq!(log.tracked_count(), 1);
        log.close_with_final_entry(close_assertion(2000, i64::MAX), at(i64::MAX))
            .unwrap();
        // Trần đúng trần CTO: genesis/append thường.
        let mut log = SpaceAuditLog::create(space(), policy(50_000), at(0)).unwrap();
        log.append(space_created_assertion(), at(0)).unwrap();
        assert_eq!(log.tracked_count(), 1);
        assert_eq!(log.policy().max_tracked_entries, 50_000);
    }
}
