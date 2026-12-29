//! Sổ chỉ thị thiết bị bền vững: aggregate
//! [`DeviceDirectiveLedger`] là đích tiêu thụ phía server của họ
//! hiệu ứng máy-phải-thực-thi-lần-kết-nối-kế-tiếp mà năm họ
//! aggregate hiện có phát đúng một lần nhưng chưa nơi nào sở hữu
//! vòng đời ghi/giao/xác nhận (ack)/dọn: xóa két
//! (`RequireVaultWipeOnNextConnect` của [`crate::device_registry`],
//! `RequireVaultWipeOnDevice` của [`crate::vault_transfer`]), xóa
//! cache space (`ClearDeviceCacheOnNextConnect` của
//! [`crate::lifecycle`], `ClearMemberCacheOnNextConnect` của
//! [`crate::space_config`]) và xóa cache tệp
//! (`ClearItemCacheOnNextConnect` của [`crate::item_deletion`]).
//! Một sổ cho đúng một tài khoản; mỗi mục là chỉ thị cho đúng một
//! thiết bị đích đã chốt tại thời điểm sự kiện. Sổ không pha đóng:
//! nó sống lâu hơn phiên/thiết bị/space nguồn và cả sau đóng tài
//! khoản — thiết bị của tài khoản đã đóng kết nối lại vẫn phải
//! nhận chỉ thị wipe/xóa cache, và giao chỉ thị không cấp
//! phiên/nội dung. Không `close`/`delete`/`expire` API.
//!
//! Đây là chỉ thị **máy-thực-thi**, không phải thông báo cho người
//! dùng: không nội dung hiển thị, không mẫu thư, không trạng thái
//! đã đọc, không push token/provider (APNs/FCM), không địa chỉ
//! email, không khóa vật liệu. Chỉ thị là bản ghi server giao khi
//! thiết bị tự kết nối; ack là khẳng định mờ server đã xác minh
//! (cơ chế xác thực thiết bị/ký ack thuộc G2 như mọi khẳng định
//! hiện hữu), domain không tự viết mật mã, không chọn thuật toán.
//! [`crate::space_config::SpaceConfigEffect::NotifyMemberBeforeNextView`]
//! (thông báo cấu hình trước lần xem, chờ Smith) bị loại trừ tường
//! minh: trình nó vào sổ này là ngoài ma trận, bị từ chối. Sổ
//! không vô hiệu phiên/lease/vé/key-binding/epoch, không cấp/khôi
//! phục quyền nội dung, không thay cổng §4.4, không quyết định
//! giới hạn/LRU/TTL/khóa bộ đệm FR-09a (chỉ sở hữu chỉ thị xóa),
//! không watermark/FR-10, không hàng đợi/worker/claim nền/backoff/
//! dead-letter (giao là máy trạng thái thuần lúc thiết bị kết
//! nối), không DB/schema/HTTP/UI, không rate-limit thật. Module
//! này **không** tuyên bố AC nào đạt (FR-02a/FR-04/FR-09a chỉ là
//! biên).
//!
//! # Kind, phạm vi, nguyên nhân, nguồn (ma trận đóng)
//!
//! Mỗi mục mang `sequence`, `directive_id`
//! ([`crate::ids::DeviceDirectiveId`]), kind đóng
//! [`DeviceDirectiveKind`], phạm vi đóng [`DeviceDirectiveScope`],
//! `device_id` đích, nguyên nhân đóng [`DeviceDirectiveCause`], họ
//! nguồn đóng [`DeviceDirectiveSource`] + UUID thao tác nguồn,
//! `enqueued_at`, trạng thái [`DeviceDirectiveState`]
//! (`Pending | Delivered | Acknowledged`), `delivered_count`,
//! `last_delivered_at`, `acknowledged_at`. Chỉ ghi đúng chỉ thị từ
//! hiệu ứng nguồn đã phát ở kết cục `Applied`; ngoài bảng là từ
//! chối ở cả ghi lẫn dựng lại:
//!
//! - **`WipeVault`** (phạm vi két của tài khoản sổ, không
//!   space/item): nguồn `DeviceRegistry`, nguyên nhân
//!   `PrimaryRevoked` (thu hồi máy chính) hoặc
//!   `FormerPrimaryDemoted` (máy chính cũ bị hạ vai sau chuyển máy
//!   chính); nguồn `VaultTransfer`, nguyên nhân
//!   `ReceivedVaultDestinationRevoked` (máy đích đã nhận két toàn
//!   vẹn rồi bị thu hồi trước promote), hoặc
//!   `ReceivedVaultTransferCancelled` / `ReceivedVaultTransferExpired`
//!   (đã nhận két toàn vẹn nhưng hủy/hết hạn trước promote).
//! - **`ClearSpaceCache`** (phạm vi một space): nguồn `Lifecycle`,
//!   nguyên nhân bọc nguyên
//!   [`crate::lifecycle::LifecycleEventKind`] của thao tác phát
//!   hiệu ứng — chỉ các kind thật sự phát
//!   `ClearDeviceCacheOnNextConnect` (`DeleteRequested`,
//!   `AccountClosedDeletingSpace`, `SpaceRecovered`,
//!   `ProviderDeletionStarted`, `TransferTimedOut`, `SpaceDeleted`,
//!   `TransferCommitted`, `AccountClosureTransferStarted`,
//!   `SpaceExpiredAccessCeased`, `SecurityLockSet`, `CloudLockSet`,
//!   `MemberDeparted`); nguồn `SpaceConfig`, nguyên nhân
//!   `CacheDisabled` (tắt bộ đệm khi đã có thành viên). Hai hiệu
//!   ứng nguồn này là hiệu ứng **trần** không mang đích:
//!   `space_id` + tài khoản/thiết bị đích do khẳng định ghi mang,
//!   chốt tại thời điểm sự kiện (từng thiết bị của tài khoản đích
//!   tại thời điểm đó, gồm máy của thành viên cũ/chủ cũ còn giữ
//!   ciphertext bộ đệm), không suy đích lúc giao từ vai trò hiện
//!   tại, không suy thiết bị đích từ trường chủ thể của hiệu ứng,
//!   không một mục gộp "mọi thiết bị", không fan-out ẩn trong
//!   domain.
//! - **`ClearItemCache`** (phạm vi một tệp trong một space): nguồn
//!   `ItemDeletion`, nguyên nhân bọc nguyên
//!   [`crate::item_deletion::ItemAuditKind`] của thao tác phát
//!   hiệu ứng — chỉ `DeletionRequested` thật sự phát
//!   `ClearItemCacheOnNextConnect`; `space_id` từ ngữ cảnh giao
//!   dịch nguồn trong khẳng định.
//!
//! Mặc định không ghi: mọi hiệu ứng khác (`Notify*`,
//! `NotifyMemberBeforeNextView`, `Invalidate*`, `Revoke*`,
//! `RotateEpoch`, `DeletePushTokens`…) trình vào sổ này là ngoài
//! ma trận. Đích thiết bị không cần còn `Active`/còn phiên/còn
//! thành viên tại lúc ghi hay lúc giao — đó chính là trường hợp
//! chỉ thị tồn tại; domain không tự kiểm tồn tại thiết bị (sổ
//! thiết bị là nguồn sự thật, khẳng định ghi/kết nối ràng buộc
//! đích). Ghi chỉ thị cho tài khoản khác tài khoản sổ,
//! kind/phạm vi/nguyên nhân lệch họ nguồn, UUID nguồn nil, hoặc
//! `directive_id` trùng UUID nguồn đều từ chối.
//!
//! # Gộp trùng và trần
//!
//! Ghi trùng trục `(device_id, kind, phạm vi)` khi mục cũ còn
//! `Pending` là `AlreadyPending`: không mục mới, không hiệu ứng,
//! không tăng `generation`, kể cả UUID/nguyên nhân nguồn khác (một
//! lần xóa lúc giao bao phủ mọi sự kiện trước đó; nguyên nhân/UUID
//! của mục đầu giữ nguyên; `directive_id` đã trình bị cháy, không
//! tái dùng). `ClearItemCache` khi đã có `ClearSpaceCache` cùng
//! thiết bị + space còn `Pending` cũng `AlreadyPending` (phạm vi
//! rộng bao phủ); chiều ngược lại ghi mục mới (mục item cũ giữ
//! nguyên, ack riêng). Mục cũ đã `Delivered` chưa ack thì ghi mới
//! tạo mục riêng (thiết bị có thể đã thực thi bản giao trước và
//! cache lại nội dung mới trước ack; gộp vào mục đã giao sẽ làm
//! ack cũ bao phủ sự kiện mới chưa thực thi). Mục đã
//! `Acknowledged` không gộp: sự kiện mới ghi mục mới.
//!
//! Chính sách [`DeviceDirectivePolicy`] (trần mục, retention bản
//! ghi đã ack, trần cửa sổ khẳng định kết nối/ack/purge) do tầng
//! gọi truyền tường minh, lưu cùng bản ghi, mọi trường dương,
//! không `Default`: trần mục và trần cửa sổ khẳng định
//! [`crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS`] 900 giây đã
//! chốt CTO (CTO bổ sung bằng chứng thiết bị; constructor
//! `DeviceDirectivePolicy::cto_with` chỉ nhận retention), retention
//! terminal chưa chốt trần. `validate` thực thi ở genesis/mọi ghi/
//! rehydrate (chính sách lưu trong bản ghi kiểm trước hàng rào).
//! Đổi chính sách là di trú tường minh từng sổ như các sổ hiện
//! hữu; thu hẹp trần dưới số mục không-phải-wipe hiện có thì dựng
//! lại từ chối fail-closed. Ghi mới không-phải-`WipeVault` khi số
//! mục tracked không-phải-wipe đã đạt `max_tracked_entries` là
//! `LedgerFull` (hủy giao dịch nguồn, như các sổ hiện hữu;
//! giao/ack/purge vẫn được). **`WipeVault` không bị trần chặn**:
//! chỉ thị an toàn không được kẹt sau spam chỉ thị cache (thành
//! viên xóa nhiều tệp lấp sổ chủ rồi thu hồi máy chính không ghi
//! được wipe là lỗ hổng), và gộp trùng giới hạn tối đa một wipe
//! `Pending` mỗi thiết bị. Bất biến trần vì vậy là: mục
//! không-phải-wipe ≤ trần; mục wipe ngoài trần hợp lệ ở cả ghi
//! lẫn dựng lại. Không eviction khi đầy.
//!
//! # Giao lúc kết nối và ack
//!
//! [`DeviceDirectiveLedger::deliver_on_connect`] chỉ nhận
//! [`VerifiedDeviceConnectionAssertion`] trường riêng tư, không
//! `Clone`/`Serialize`, tiêu hao theo giá trị, mint duy nhất từ
//! xác thực danh tính thiết bị phía server cho lần kết nối này (kể
//! cả thiết bị đã thu hồi/tài khoản đã đóng — xác thực để giao chỉ
//! thị, không cấp phiên/nội dung; cơ chế xác thực thiết bị G2),
//! gắn `account_id`/`device_id`, cửa sổ `observed_at <= now <
//! valid_until` và độ dài cửa sổ ≤ trần chính sách. Trả tóm tắt
//! chỉ thị của đúng thiết bị đó còn `Pending`/`Delivered`, thứ tự
//! `WipeVault` trước rồi `sequence` tăng dần; mục `Pending`
//! chuyển `Delivered` (`delivered_count` +1, `last_delivered_at =
//! now`), mục `Delivered` chưa ack được giao lại nguyên trạng
//! thái (at-least-once, `delivered_count` +1). Không mục nào cho
//! thiết bị là `NoChange` không hiệu ứng/không tăng `generation`.
//! Tóm tắt giao chỉ mang `directive_id`/kind/phạm vi — không tên
//! tệp/space/thành viên/nội dung. Hợp đồng tầng gọi: giao và thực
//! thi chỉ thị **trước khi hiển thị bất cứ nội dung nào** của lần
//! kết nối (FR-09a), và thiết bị không cache/hiển thị nội dung
//! space thuộc phạm vi chỉ thị chưa ack trong cùng lần kết nối;
//! domain không tự cưỡng chế phía máy khách, Security kiểm
//! call-site khi nối thật. Xác thực thiết bị để giao chỉ thị
//! không được nâng thành phiên/nội dung cho thiết bị đã thu
//! hồi/tài khoản đã đóng.
//!
//! [`DeviceDirectiveLedger::acknowledge`] chỉ nhận
//! [`VerifiedDirectiveAckAssertion`] trường riêng tư, tiêu hao
//! theo giá trị, mint duy nhất từ ack thiết bị server đã xác minh
//! (cơ chế G2), gắn exact `account_id`/`device_id`/`directive_id`/
//! kind/phạm vi, cửa sổ như trên. Chỉ mục `Delivered` của đúng
//! thiết bị/kind/phạm vi mới chuyển `Acknowledged`
//! (`acknowledged_at = now`, một hiệu ứng). Ack mục `Pending`
//! chưa từng giao bị từ chối fail-closed (không ack chỉ thị chưa
//! thấy); ack lệch thiết bị/kind/phạm vi/tài khoản bị từ chối; ack
//! lại exact mục đã `Acknowledged` là `AlreadyApplied` không hiệu
//! ứng. Mục đã purge không còn để đối chiếu: ack trình lại sau
//! purge là từ chối generic — tầng gọi không ack lại sau khi đã
//! nhận kết cục ack. Chưa ack thì không nơi nào được báo đã xóa
//! két/cache: kết cục giao không phải bằng chứng thực thi, chỉ
//! `Acknowledged` mới là mốc domain ghi nhận thiết bị đã xác
//! nhận.
//!
//! # Purge, genesis, idempotency, thứ tự kiểm
//!
//! [`DeviceDirectiveLedger::purge_acknowledged`] chỉ xóa mục
//! `Acknowledged` có `acknowledged_at +
//! terminal_retention_seconds <= now` (checked overflow: tràn là
//! chưa đủ điều kiện, giữ lại fail-closed), một hiệu ứng
//! `DirectiveEntriesPurged { count }`; không mục đủ điều kiện là
//! `NoChange`. Mục `Pending`/`Delivered` không bao giờ purge bất
//! kể tuổi — chỉ thị đang chờ **không hết hạn, không purge** (chưa
//! ack không báo đã xóa; máy không kết nối lại thì chỉ thị chờ
//! vĩnh viễn, không tự tuyên bố đã thực thi), kể cả sau đóng tài
//! khoản/thu hồi thiết bị/space `Deleted`. Khẳng định purge là
//! biên nhận server (tác vụ nền), gắn `account_id`, cửa sổ như
//! trên.
//!
//! Genesis: [`crate::account_creation::plan_account_creation`]
//! dựng sổ là aggregate **thứ tám** của bundle tạo tài khoản,
//! rỗng, `generation = 1`, `created_at = now`, chính sách từ
//! `directive_policy` của yêu cầu (chính sách hỏng ở bước cấu
//! trúc thắng gắn kết thẩm quyền, như sổ nhật ký/quota; không trục
//! fingerprint ý định). Thử lại tạo tài khoản giữ nguyên đường
//! hiện hữu, không dựng lại sổ. Đăng ký thiết bị phụ sau genesis
//! không tạo sổ mới (sổ theo tài khoản). Di trú sổ cho tài khoản
//! tạo trước module này là việc tầng gọi/Smith quyết lịch; domain
//! không tự dựng sổ rỗng cho tài khoản cũ (thiếu sổ là fail-closed
//! khi nối thật tới khi có di trú tường minh). Genesis không qua
//! bundle tạo tài khoản bị cấm: constructor genesis không công
//! khai.
//!
//! Idempotency: ghi chỉ thị khử trùng bằng gộp trùng theo trục
//! đích (trên), không định danh thao tác riêng và không thêm họ
//! vào sổ thao tác tài khoản/space — chỉ thị là hiệu ứng phụ của
//! thao tác nguồn đã có mục ở sổ thao tác của nó, UUID nguồn ghi
//! trong mục để truy vết. Giao lại là at-least-once có chủ đích;
//! ack exact thử lại `AlreadyApplied`; purge lặp `NoChange`.
//! `sequence` từ 1 không tái dùng (mục đã purge để lại khoảng
//! trống sequence được đối chiếu bằng `last_sequence` +
//! `purged_count` trong bản ghi); `generation` tăng đúng 1 mỗi
//! lần ghi thật (ghi mới, giao có mục, ack, purge có mục bị xóa),
//! `NoChange`/`AlreadyApplied`/`AlreadyPending` không tăng. Mốc
//! thời gian sự kiện đơn điệu không lùi theo `now` trình vào từng
//! thao tác ghi. Thứ tự kiểm cố định mọi thao tác ghi: (1) cấu
//! trúc/chính sách, (2) đồng hồ không lùi, (3) ma trận/gắn kết
//! khẳng định + cửa sổ, (4) gộp trùng/trạng thái, (5) trần, (6)
//! mutate đúng một bước; lỗi không mutate dở, khẳng định đã trình
//! bị cháy.
//!
//! [`DeviceDirectiveLedger::record_directive`] chỉ nhận
//! [`VerifiedDeviceDirectiveAssertion`] trường riêng tư, tiêu hao
//! theo giá trị kể cả khi bị từ chối, mint duy nhất từ kết cục
//! `Applied` của aggregate nguồn phát đúng hiệu ứng chỉ thị đó
//! trong cùng giao dịch, đích tài khoản/thiết bị chốt tại thời
//! điểm sự kiện. Khẳng định tự thân không chứng minh hiệu ứng
//! nguồn thật; Security kiểm call-site khi nối thật. Hiệu ứng
//! đóng duy nhất mỗi ghi thật:
//! [`DeviceDirectiveEffect::DirectiveRecorded`],
//! [`DeviceDirectiveEffect::DirectivesDelivered`],
//! [`DeviceDirectiveEffect::DirectiveAcknowledged`],
//! [`DeviceDirectiveEffect::DirectiveEntriesPurged`].
//! Phi-hiệu-ứng tường minh: không phát lại hiệu ứng
//! nguồn/audit/thông báo/quota, không cấp phiên/quyền, không vô
//! hiệu lease/vé. Getter tối thiểu: `account_id()`, `policy()`,
//! `generation()`, `tracked_count()`, `pending_count(device_id)`
//! (số chỉ thị chưa ack của thiết bị, cho tầng gọi quyết định
//! giao; không liệt kê mục ra API người dùng — sổ là hạ tầng chỉ
//! thị, không phải nhật ký hiển thị).
//!
//! # Dựng lại, lỗi, Debug
//!
//! `DeviceDirectiveLedger::rehydrate` đối chiếu hàng rào kỳ vọng
//! độc lập (`account_id` + chính sách + `generation` exact, suy
//! từ hàng CSDL không lấy từ chính bản ghi/request) và từ chối
//! fail-closed: sequence trùng/lùi/vượt `last_sequence` hoặc số
//! mục tracked + `purged_count` lệch `last_sequence` (khoảng
//! trống chỉ hợp lệ đúng bằng số mục đã purge),
//! `directive_id` trùng, UUID nguồn nil, trùng `directive_id`
//! hoặc tái dùng chéo giữa `directive_id`/UUID nguồn của các mục
//! tracked hay trùng định danh tài khoản/thiết bị/space/item của
//! sự kiện, hai mục cùng tuple nguồn (họ nguồn + UUID nguồn +
//! thiết bị + kind + phạm vi — phát lại hiệu ứng nguồn đã tiêu
//! thụ sau giao/ack cũng bị từ chối ngay ở ghi, mục còn
//! `Pending` thì gộp trùng), kind/phạm vi/nguyên nhân/họ nguồn
//! ngoài ma trận, hai mục `Pending` trùng trục gộp (kể cả mục
//! item ghi sau mục space `Pending` cùng thiết bị + space — mục
//! item ghi trước mục space là lịch sử hợp lệ), trạng thái/mốc
//! thời gian bất khả (`Acknowledged` thiếu mốc giao/ack,
//! `Pending` có mốc giao/ack, mốc lùi so với `enqueued_at`,
//! `delivered_count` 0 ở `Delivered`/`Acknowledged` hoặc > 0 ở
//! `Pending`, mốc ngoài `[created_at, last_event_at]`, lịch sử
//! giao cùng thiết bị bất khả — mục `Pending` đứng trước mục đã
//! giao/ack hoặc ghi sớm hơn lần giao cuối của thiết bị, mục
//! `Delivered` ghi trước không bao phủ `delivered_count`/mốc
//! giao cuối của mục ghi sau, mục ghi trước lần giao của mục
//! khác cùng thiết bị mà chưa ack tại thời điểm đó lại mang
//! mốc giao cuối sớm hơn lần giao đó — và `last_event_at` lệch
//! mốc mục lớn nhất khi chưa purge mục nào), mục không-phải-wipe vượt
//! trần lưu kèm (kiểm sau khi hàng rào kỳ vọng khớp exact; hàng
//! rào lệch vẫn `SnapshotMismatch` trước), `generation` lệch sàn
//! suy từ lịch sử tối thiểu của bản ghi (genesis + mỗi mục đã ghi
//! một lần ghi + mỗi ack một lần ghi + số lần giao tối thiểu suy
//! từ `delivered_count` theo thiết bị, cộng dồn các cửa sổ giao
//! rời nhau, + ít nhất một lần purge nếu đã purge). Ghi/giao/ack
//! tiếp sau rehydrate hợp lệ qua đủ thứ tự
//! kiểm như thường. Aggregate/bản ghi/khẳng định/hiệu ứng/kết
//! cục/tóm tắt không `Clone`/`Copy`/`Default`/`Serialize`, không
//! cache qua request; trục giá trị không `Default`/`Serialize`.
//!
//! Lỗi nội bộ phân biệt lý do cho test; ra ngoài chỉ một
//! `public_code` generic duy nhất `device.directive_not_available`
//! cho mọi lý do, cấm đưa `Display`/`Debug` nội bộ ra API hay
//! log; endpoint giao/ack không được thành oracle tồn tại tài
//! khoản/thiết bị/chỉ thị. `Debug` mọi kiểu công khai che toàn bộ
//! (kể cả định danh/phạm vi), chỉ tên kiểu.
//!
//! # Hợp đồng tầng gọi / DB, thứ tự khóa
//!
//! Một giao dịch duy nhất cho mỗi thao tác nguồn phát hiệu ứng chỉ
//! thị: aggregate nguồn (CAS `generation`) + audit/outbox + ghi
//! sổ thao tác/quota liên quan + ghi chỉ thị vào sổ của **tài
//! khoản đích** (CAS `generation`); lỗi bất kỳ bước nào rollback
//! toàn bộ, không để thao tác đã áp dụng mà chỉ thị chưa ghi. Ghi
//! chỉ thị lỗi kể cả `LedgerFull` hủy giao dịch nguồn (trừ wipe
//! không bị trần chặn, trên). Khóa duy nhất trong CSDL:
//! `(account_id, directive_id)` và ràng buộc một mục `Pending`
//! mỗi trục gộp là hàng rào cuối chống hai giao dịch đồng thời;
//! xung đột khóa là từ chối generic, không ghi đè. Không xóa mục
//! chờ kể cả sau đóng tài khoản/thu hồi thiết bị. **Thứ tự khóa
//! khi một giao dịch chạm nhiều sổ**: (1) sổ thao tác tài khoản
//! theo thứ tự byte UUID `account_id` tăng dần, (2) sổ thao tác
//! space, (3) sổ quota tài khoản theo thứ tự byte UUID tăng dần,
//! (4) sổ chỉ thị thiết bị theo thứ tự byte UUID `account_id`
//! tăng dần, (5) aggregate nguồn còn lại theo thứ tự cố định của
//! giao dịch đó. Không giao dịch nào khóa ngược thứ tự này; khóa
//! bảo mật space (chỉ thị cho cả chủ + thành viên) và tắt bộ đệm
//! (chỉ thị tài khoản thành viên) là ca kiểm chứng chính. Mọi giá
//! trị thẩm quyền (đích, nguyên nhân, UUID nguồn, ack, kết nối)
//! suy từ CSDL/server trong cùng giao dịch, không từ request.
//! Rate-limit endpoint giao/ack/ghi thuộc tầng gọi.
//!
//! # Điểm chờ Smith, đóng fail-closed / tham số hóa
//!
//! Giá trị `terminal_retention_seconds` (chưa chốt trần) và hành vi
//! sản phẩm khi sổ đầy chỉ thị cache (hiện fail-closed chặn giao
//! dịch nguồn; wipe không bị chặn); cơ chế xác thực thiết
//! bị lúc kết nối + ký ack (G2) và hợp đồng máy khách thực thi
//! trước hiển thị; tập thiết bị đích khi nối dây cho hiệu ứng
//! trần (mọi thiết bị của tài khoản đích tại thời điểm sự kiện
//! hay chỉ thiết bị đã xem/cache — domain nhận từng thiết bị
//! tường minh, không tự fan-out); đóng tài khoản chưa phát hiệu
//! ứng xóa cache thiết bị (FR-09a đòi xóa khi xóa tài khoản;
//! [`crate::account_closure`] hiện chỉ vô hiệu phiên/thiết bị/
//! push token) — thêm hiệu ứng nguồn là quyết định riêng, phần
//! này không tự thêm; retention bản ghi đã ack sau đóng tài khoản
//! đối chiếu R15; di trú sổ cho tài khoản tạo trước module này;
//! ánh xạ kết cục giao/ack thành giao thức endpoint.
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveLedger;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<DeviceDirectiveLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveLedger;
//! let _ledger = DeviceDirectiveLedger::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveLedger;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<DeviceDirectiveLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveLedgerRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<DeviceDirectiveLedgerRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveEntryRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<DeviceDirectiveEntryRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::VerifiedDeviceDirectiveAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedDeviceDirectiveAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::VerifiedDeviceDirectiveAssertion;
//! let _assertion = VerifiedDeviceDirectiveAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::VerifiedDeviceConnectionAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedDeviceConnectionAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::VerifiedDirectiveAckAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedDirectiveAckAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::VerifiedDirectivePurgeAssertion;
//! let _assertion = VerifiedDirectivePurgeAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<DeviceDirectiveEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<DeviceDirectiveOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveDeliveryOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<DeviceDirectiveDeliveryOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeliveredDirectiveSummary;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<DeliveredDirectiveSummary>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectivePolicy;
//! let _policy = DeviceDirectivePolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectivePolicy;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<DeviceDirectivePolicy>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveKind;
//! let _kind = DeviceDirectiveKind::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveScope;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<DeviceDirectiveScope>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveSource;
//! let _source = DeviceDirectiveSource::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveCause;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<DeviceDirectiveCause>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_directive::DeviceDirectiveState;
//! let _state = DeviceDirectiveState::default();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `DeviceDirectiveLedger::rehydrate` (arity 2)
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
//! use duovault_domain::device_directive::DeviceDirectiveLedger;
//! let _ = DeviceDirectiveLedger::rehydrate(todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier B)
//!
//! `VerifiedDeviceDirectiveAssertion::from_server_verification`,
//! `VerifiedDeviceConnectionAssertion::from_server_verification`,
//! `VerifiedDirectiveAckAssertion::from_server_verification`,
//! `VerifiedDirectivePurgeAssertion::from_server_verification` đã thu
//! xuống `pub(crate)`: caller hợp lệ ngoài crate hiện không có; chỉ nội
//! bộ domain (gồm domain test) gọi. Không blanket-seal, không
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
//! let _ = duovault_domain::device_directive::VerifiedDeviceDirectiveAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::device_directive::VerifiedDeviceConnectionAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::device_directive::VerifiedDirectiveAckAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::device_directive::VerifiedDirectivePurgeAssertion::from_server_verification;
//! ```

use std::collections::{HashMap, HashSet};
use std::fmt;

use thiserror::Error;
use uuid::Uuid;

use crate::ids::{AccountId, DeviceDirectiveId, DeviceId, ItemId, SpaceId};
use crate::invite::UnixSeconds;
use crate::item_deletion::ItemAuditKind;
use crate::lifecycle::LifecycleEventKind;

const PUBLIC_CODE: &str = "device.directive_not_available";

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

/// Chính sách sổ chỉ thị thiết bị do tầng gọi truyền tường minh và
/// lưu cùng bản ghi: trần số mục tracked không-phải-wipe,
/// retention (giây) của bản ghi đã ack trước khi purge được, trần
/// độ dài cửa sổ (giây) của khẳng định kết nối/ack/purge. Trần số
/// mục đã chốt ở [`crate::cto_policy::DEVICE_DIRECTIVE_MAX_ENTRIES`]
/// (CTO-LEDGER-01) và trần cửa sổ khẳng định đã chốt
/// [`crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS`] 900 giây
/// (CTO-AUTH-01, CTO bổ sung bằng chứng thiết bị; constructor
/// [`DeviceDirectivePolicy::cto_with`] chỉ nhận retention); chỉ
/// retention terminal chưa chốt trần nên tầng gọi truyền; không
/// `Default`; mọi trường dương, trần mục/cửa sổ không vượt hằng
/// CTO trong `validate`, kiểm ở genesis, mọi lần ghi và dựng lại
/// (chính sách lưu trong bản ghi kiểm trước hàng rào, nên 901 là
/// `InvalidPolicy` trước `SnapshotMismatch`). Trần nhỏ là brick
/// ghi cache mới khi đầy (giao dịch nguồn phải hủy cùng lúc, wipe
/// vẫn ghi được); retention chưa chốt là residual tầng cấu hình.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceDirectivePolicy {
    pub max_tracked_entries: u64,
    pub terminal_retention_seconds: i64,
    pub max_assertion_window_seconds: i64,
}

impl DeviceDirectivePolicy {
    pub(crate) fn validate(self) -> Result<(), DeviceDirectiveLedgerError> {
        if self.max_tracked_entries == 0
            || self.max_tracked_entries > crate::cto_policy::DEVICE_DIRECTIVE_MAX_ENTRIES
            || self.terminal_retention_seconds <= 0
            || self.max_assertion_window_seconds <= 0
            || self.max_assertion_window_seconds > crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS
        {
            return Err(DeviceDirectiveLedgerError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Kind chỉ thị đóng (bảng ma trận ở doc module). Không
/// `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceDirectiveKind {
    /// Xóa két cục bộ của tài khoản sổ trên thiết bị đích và khóa
    /// vật liệu khóa thiết bị (FR-02a).
    WipeVault,
    /// Xóa bộ đệm của một space trên thiết bị đích (FR-09a).
    ClearSpaceCache,
    /// Xóa bộ đệm của một tệp trên thiết bị đích.
    ClearItemCache,
}

/// Phạm vi đóng của một chỉ thị, khớp exact kind theo ma trận ở
/// doc module. Chỉ định danh, không tên tệp/space/thành viên/nội
/// dung. Không `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceDirectiveScope {
    /// Két của tài khoản sổ.
    Vault,
    /// Một space.
    Space { space_id: SpaceId },
    /// Một tệp trong một space.
    Item { space_id: SpaceId, item_id: ItemId },
}

/// Họ aggregate nguồn đóng phát hiệu ứng chỉ thị (bảng ma trận ở
/// doc module). Không `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceDirectiveSource {
    DeviceRegistry,
    VaultTransfer,
    Lifecycle,
    SpaceConfig,
    ItemDeletion,
}

/// Nguyên nhân đóng của một chỉ thị, khớp exact kind/phạm vi/họ
/// nguồn theo ma trận ở doc module. Không `Default`/`Serialize`,
/// `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceDirectiveCause {
    /// Thu hồi máy chính (`RequireVaultWipeOnNextConnect`).
    PrimaryRevoked,
    /// Máy chính cũ còn hoạt động bị hạ vai sau chuyển máy chính
    /// (`RequireVaultWipeOnNextConnect`).
    FormerPrimaryDemoted,
    /// Máy đích đã nhận két toàn vẹn rồi bị thu hồi trước promote
    /// (`RequireVaultWipeOnDevice`).
    ReceivedVaultDestinationRevoked,
    /// A verified received vault was cancelled before promotion.
    ReceivedVaultTransferCancelled,
    /// A verified received vault expired before promotion.
    ReceivedVaultTransferExpired,
    /// Sự kiện vòng đời phát `ClearDeviceCacheOnNextConnect`, bọc
    /// nguyên kind nguồn.
    Lifecycle(LifecycleEventKind),
    /// Tắt bộ đệm space khi đã có thành viên
    /// (`ClearMemberCacheOnNextConnect`).
    CacheDisabled,
    /// Sự kiện tệp phát `ClearItemCacheOnNextConnect`, bọc nguyên
    /// kind nguồn.
    ItemDeletion(ItemAuditKind),
}

/// Trạng thái giao đóng của một mục, tiến một chiều
/// `Pending -> Delivered -> Acknowledged`. Không
/// `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceDirectiveState {
    /// Đã ghi, chưa giao lần nào. Không hết hạn, không purge.
    Pending,
    /// Đã giao ít nhất một lần, chưa ack: giao lại ở lần kết nối
    /// kế tiếp (at-least-once), không purge, chưa được báo đã
    /// thực thi.
    Delivered,
    /// Thiết bị đã ack thực thi qua khẳng định server đã xác
    /// minh; purge được sau retention chính sách.
    Acknowledged,
}

/// Trục ý định đóng của một mục/trình lại: thiết bị đích, kind,
/// phạm vi, nguyên nhân, họ nguồn, UUID thao tác nguồn là **một**
/// định nghĩa duy nhất dùng chung cho khẳng định ghi, mục đã ghi,
/// ma trận trục và đối chiếu trùng `directive_id`, thay vì chép
/// sáu trường qua từng kiểu/hàm.
#[derive(Clone, Copy, PartialEq, Eq)]
struct DirectiveAxes {
    device_id: DeviceId,
    kind: DeviceDirectiveKind,
    scope: DeviceDirectiveScope,
    cause: DeviceDirectiveCause,
    source: DeviceDirectiveSource,
    source_operation_uuid: Uuid,
}

impl DirectiveAxes {
    /// Trục gộp trùng `(device_id, kind, phạm vi)`.
    const fn coalescing_axis(self) -> (DeviceId, DeviceDirectiveKind, DeviceDirectiveScope) {
        (self.device_id, self.kind, self.scope)
    }

    const fn is_wipe(self) -> bool {
        matches!(self.kind, DeviceDirectiveKind::WipeVault)
    }

    /// Tuple nguồn đã tiêu thụ `(họ nguồn, UUID nguồn, thiết bị,
    /// kind, phạm vi)`: một định nghĩa duy nhất cho đối chiếu
    /// phát lại lúc ghi và trùng tuple lúc dựng lại.
    const fn source_tuple(
        self,
    ) -> (
        DeviceDirectiveSource,
        Uuid,
        DeviceId,
        DeviceDirectiveKind,
        DeviceDirectiveScope,
    ) {
        (
            self.source,
            self.source_operation_uuid,
            self.device_id,
            self.kind,
            self.scope,
        )
    }
}

impl From<&DeviceDirectiveEntryRecord> for DirectiveAxes {
    fn from(record: &DeviceDirectiveEntryRecord) -> Self {
        Self {
            device_id: record.device_id,
            kind: record.kind,
            scope: record.scope,
            cause: record.cause,
            source: record.source,
            source_operation_uuid: record.source_operation_uuid,
        }
    }
}

/// Khẳng định ghi chỉ thị đã được **server xác minh**: kết cục
/// `Applied` của aggregate nguồn trong cùng giao dịch phát đúng
/// hiệu ứng chỉ thị này, đích tài khoản/thiết bị chốt tại thời
/// điểm sự kiện (không suy từ vai trò hiện tại lúc giao, không
/// suy thiết bị đích từ trường chủ thể của hiệu ứng khi hiệu ứng
/// mang chủ thể). Trường riêng tư, không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che, tiêu hao
/// theo giá trị kể cả khi bị từ chối; đường dựng duy nhất
/// `VerifiedDeviceDirectiveAssertion::from_server_verification`.
/// Khẳng định tự thân không chứng minh hiệu ứng nguồn thật: cấm
/// mint từ cờ/bool máy khách hay kết cục chưa commit, Security
/// kiểm call-site khi nối thật.
pub struct VerifiedDeviceDirectiveAssertion {
    account_id: AccountId,
    directive_id: DeviceDirectiveId,
    axes: DirectiveAxes,
}

impl VerifiedDeviceDirectiveAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied`
    /// của aggregate nguồn + hiệu ứng chỉ thị đúng trục trong cùng
    /// giao dịch (doc module).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        device_id: DeviceId,
        directive_id: DeviceDirectiveId,
        kind: DeviceDirectiveKind,
        scope: DeviceDirectiveScope,
        cause: DeviceDirectiveCause,
        source: DeviceDirectiveSource,
        source_operation_uuid: Uuid,
    ) -> Self {
        Self {
            account_id,
            directive_id,
            axes: DirectiveAxes {
                device_id,
                kind,
                scope,
                cause,
                source,
                source_operation_uuid,
            },
        }
    }
}

/// Khẳng định kết nối thiết bị đã được **server xác minh** danh
/// tính cho lần kết nối này, gắn `account_id`/`device_id` trong
/// cửa sổ `observed_at <= now < valid_until`. Trường riêng tư,
/// không `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che, tiêu
/// hao theo giá trị kể cả khi bị từ chối; đường dựng duy nhất
/// `VerifiedDeviceConnectionAssertion::from_server_verification`.
/// Mint kể cả cho thiết bị đã thu hồi/tài khoản đã đóng — xác
/// thực để giao chỉ thị, không cấp phiên/nội dung; cấm mint trước
/// xác thực danh tính thiết bị (oracle tồn tại chỉ thị, doc
/// module) và cấm nâng khẳng định này thành phiên.
pub struct VerifiedDeviceConnectionAssertion {
    account_id: AccountId,
    device_id: DeviceId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedDeviceConnectionAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác thực danh tính
    /// thiết bị phía server cho lần kết nối này (doc module).
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        device_id: DeviceId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            observed_at,
            valid_until,
        }
    }
}

/// Khẳng định ack chỉ thị đã được **server xác minh**: thiết bị
/// đã xác nhận thực thi đúng chỉ thị này, gắn exact
/// `account_id`/`device_id`/`directive_id`/kind/phạm vi trong cửa
/// sổ `observed_at <= now < valid_until`. Trường riêng tư, không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che, tiêu hao
/// theo giá trị kể cả khi bị từ chối; đường dựng duy nhất
/// `VerifiedDirectiveAckAssertion::from_server_verification`.
/// Cấm mint từ cờ/bool máy khách tự khai chưa xác minh; cơ chế ký
/// ack thuộc G2, Security kiểm call-site khi nối thật.
pub struct VerifiedDirectiveAckAssertion {
    account_id: AccountId,
    device_id: DeviceId,
    directive_id: DeviceDirectiveId,
    kind: DeviceDirectiveKind,
    scope: DeviceDirectiveScope,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedDirectiveAckAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác minh ack của thiết
    /// bị phía server (doc module).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        device_id: DeviceId,
        directive_id: DeviceDirectiveId,
        kind: DeviceDirectiveKind,
        scope: DeviceDirectiveScope,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            directive_id,
            kind,
            scope,
            observed_at,
            valid_until,
        }
    }
}

/// Khẳng định purge là biên nhận server (tác vụ nền) gắn
/// `account_id` trong cửa sổ `observed_at <= now < valid_until`.
/// Trường riêng tư, không `Clone`/`Copy`/`Default`/`Serialize`,
/// `Debug` che, tiêu hao theo giá trị kể cả khi bị từ chối; đường
/// dựng duy nhất
/// `VerifiedDirectivePurgeAssertion::from_server_verification`.
pub struct VerifiedDirectivePurgeAssertion {
    account_id: AccountId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedDirectivePurgeAssertion {
    /// Mint khẳng định từ tác vụ nền phía server (doc module).
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            observed_at,
            valid_until,
        }
    }
}

/// Tóm tắt một chỉ thị trong lần giao lúc kết nối: chỉ
/// `directive_id`/kind/phạm vi, không tên tệp/space/thành
/// viên/nội dung. Không `Clone`/`Copy`/`Default`/`Serialize`,
/// `Debug` che; chỉ trả cho đúng thiết bị đích sau xác thực danh
/// tính, cấm đưa ra API/log ngoài thiết bị đó.
#[derive(PartialEq, Eq)]
pub struct DeliveredDirectiveSummary {
    directive_id: DeviceDirectiveId,
    kind: DeviceDirectiveKind,
    scope: DeviceDirectiveScope,
}

copy_getters!(
    DeliveredDirectiveSummary;
    directive_id: DeviceDirectiveId,
    kind: DeviceDirectiveKind,
    scope: DeviceDirectiveScope,
);

/// Hiệu ứng đóng duy nhất của một lần ghi thật, tiêu thụ tại chỗ
/// trong giao dịch ghi bản ghi sổ, không thực thi lần hai và
/// không phát lại hiệu ứng nguồn/audit/thông báo/quota. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum DeviceDirectiveEffect {
    /// Mục chỉ thị mới đã ghi ở sequence này.
    DirectiveRecorded { sequence: u64 },
    /// `count` chỉ thị đã giao trong lần kết nối này, trong đó
    /// `redelivered_count` mục đã `Delivered` chưa ack được giao
    /// lại (phần còn lại chuyển `Pending -> Delivered`).
    DirectivesDelivered { count: u64, redelivered_count: u64 },
    /// Mục ở sequence này đã chuyển `Acknowledged`.
    DirectiveAcknowledged { sequence: u64 },
    /// `count` bản ghi đã ack quá retention đã bị purge.
    DirectiveEntriesPurged { count: u64 },
}

/// Kết cục một lần ghi/ack/purge sổ. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum DeviceDirectiveOutcome {
    /// Đã mutate đúng một bước, đúng một hiệu ứng.
    Applied { effects: Vec<DeviceDirectiveEffect> },
    /// Ghi trùng trục gộp với mục `Pending` đã có (gồm item dưới
    /// space `Pending`): không mục mới, không hiệu ứng, không
    /// tăng `generation`.
    AlreadyPending,
    /// Ack lại exact mục đã `Acknowledged`: không hiệu ứng,
    /// không tăng `generation`.
    AlreadyApplied,
    /// Purge không mục đã ack quá retention: không hiệu ứng,
    /// không tăng `generation`.
    NoChange,
}

/// Kết cục một lần giao lúc kết nối. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum DeviceDirectiveDeliveryOutcome {
    /// Đã giao các chỉ thị này theo thứ tự `WipeVault` trước rồi
    /// `sequence` tăng dần, đúng một hiệu ứng
    /// `DirectivesDelivered`. Giao không phải bằng chứng thực
    /// thi: chưa ack thì không báo đã xóa két/cache.
    Delivered {
        directives: Vec<DeliveredDirectiveSummary>,
        effects: Vec<DeviceDirectiveEffect>,
    },
    /// Thiết bị không có chỉ thị chưa ack: không hiệu ứng, không
    /// tăng `generation`.
    NoChange,
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: tài khoản +
/// chính sách + `generation` exact suy từ hàng CSDL, không lấy từ
/// chính bản ghi hay request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedDeviceDirectiveLedgerBinding {
    pub account_id: AccountId,
    pub policy: DeviceDirectivePolicy,
    pub generation: u64,
}

/// Lỗi sổ chỉ thị thiết bị. Phân biệt lý do cho nội bộ; ra ngoài
/// chỉ [`DeviceDirectiveLedgerError::public_code`] generic duy
/// nhất, `Display`/`Debug` che, cấm đưa ra API/log — nhất là
/// không lộ tài khoản/thiết bị/chỉ thị có tồn tại hay không.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum DeviceDirectiveLedgerError {
    #[error("device directive not available")]
    InvalidPolicy,
    #[error("device directive not available")]
    ClockRollback,
    /// Ma trận/gắn kết khẳng định/cửa sổ/trạng thái ngoài bảng
    /// đóng (doc module), gồm ack lệch trục, ack mục chưa giao,
    /// ack sau purge, `directive_id` tái dùng.
    #[error("device directive not available")]
    DirectiveConflict,
    #[error("device directive not available")]
    LedgerFull,
    #[error("device directive not available")]
    Overflow,
    #[error("device directive not available")]
    SnapshotMismatch,
    #[error("device directive not available")]
    InvalidRecord,
}

impl DeviceDirectiveLedgerError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống
    /// nhau cho mọi biến thể.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Một mục bản ghi sổ cho ánh xạ lưu trữ tầng gọi. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che; dựng lại
/// kiểm mọi trục fail-closed.
pub struct DeviceDirectiveEntryRecord {
    pub sequence: u64,
    pub directive_id: DeviceDirectiveId,
    pub device_id: DeviceId,
    pub kind: DeviceDirectiveKind,
    pub scope: DeviceDirectiveScope,
    pub cause: DeviceDirectiveCause,
    pub source: DeviceDirectiveSource,
    pub source_operation_uuid: Uuid,
    pub enqueued_at: UnixSeconds,
    pub state: DeviceDirectiveState,
    pub delivered_count: u64,
    pub last_delivered_at: Option<UnixSeconds>,
    pub acknowledged_at: Option<UnixSeconds>,
}

/// Bản ghi sổ cho ánh xạ lưu trữ tầng gọi. `last_sequence` là
/// sequence lớn nhất từng ghi (0 khi chưa mục nào) và
/// `purged_count` tổng số mục đã ack đã purge: số mục tracked +
/// `purged_count` phải bằng `last_sequence`, khoảng trống
/// sequence chỉ hợp lệ đúng bằng số mục đã purge. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
pub struct DeviceDirectiveLedgerRecord {
    pub account_id: AccountId,
    pub policy: DeviceDirectivePolicy,
    pub generation: u64,
    pub created_at: UnixSeconds,
    pub last_event_at: UnixSeconds,
    pub last_sequence: u64,
    pub purged_count: u64,
    pub entries: Vec<DeviceDirectiveEntryRecord>,
}

redacted_debug!(
    DeviceDirectivePolicy,
    DeviceDirectiveKind,
    DeviceDirectiveScope,
    DeviceDirectiveSource,
    DeviceDirectiveCause,
    DeviceDirectiveState,
    VerifiedDeviceDirectiveAssertion,
    VerifiedDeviceConnectionAssertion,
    VerifiedDirectiveAckAssertion,
    VerifiedDirectivePurgeAssertion,
    DeliveredDirectiveSummary,
    DeviceDirectiveEffect,
    DeviceDirectiveOutcome,
    DeviceDirectiveDeliveryOutcome,
    ExpectedDeviceDirectiveLedgerBinding,
    DeviceDirectiveLedgerError,
    DeviceDirectiveEntryRecord,
    DeviceDirectiveLedgerRecord,
);

/// Kind vòng đời thật sự phát `ClearDeviceCacheOnNextConnect`
/// phía [`crate::lifecycle`] (bảng ma trận ở doc module): nguyên
/// nhân vòng đời ngoài tập này là lịch sử không thể xảy ra.
const fn lifecycle_cause_emits_clear_cache(kind: LifecycleEventKind) -> bool {
    matches!(
        kind,
        LifecycleEventKind::DeleteRequested
            | LifecycleEventKind::AccountClosedDeletingSpace
            | LifecycleEventKind::SpaceRecovered
            | LifecycleEventKind::ProviderDeletionStarted
            | LifecycleEventKind::TransferTimedOut
            | LifecycleEventKind::SpaceDeleted
            | LifecycleEventKind::TransferCommitted
            | LifecycleEventKind::AccountClosureTransferStarted
            | LifecycleEventKind::SpaceExpiredAccessCeased
            | LifecycleEventKind::SecurityLockSet
            | LifecycleEventKind::CloudLockSet
            | LifecycleEventKind::MemberDeparted
    )
}

/// Ma trận kind/phạm vi/nguyên nhân/họ nguồn đóng (bảng ở doc
/// module), một định nghĩa duy nhất cho ghi và dựng lại.
fn axes_matrix_valid(axes: DirectiveAxes) -> bool {
    use DeviceDirectiveCause as Cause;
    use DeviceDirectiveKind as Kind;
    use DeviceDirectiveScope as Scope;
    use DeviceDirectiveSource as Source;
    match (axes.kind, axes.scope, axes.source, axes.cause) {
        (
            Kind::WipeVault,
            Scope::Vault,
            Source::DeviceRegistry,
            Cause::PrimaryRevoked | Cause::FormerPrimaryDemoted,
        )
        | (
            Kind::WipeVault,
            Scope::Vault,
            Source::VaultTransfer,
            Cause::ReceivedVaultDestinationRevoked
            | Cause::ReceivedVaultTransferCancelled
            | Cause::ReceivedVaultTransferExpired,
        )
        | (Kind::ClearSpaceCache, Scope::Space { .. }, Source::SpaceConfig, Cause::CacheDisabled) => {
            true
        }
        (Kind::ClearSpaceCache, Scope::Space { .. }, Source::Lifecycle, Cause::Lifecycle(kind)) => {
            lifecycle_cause_emits_clear_cache(kind)
        }
        (
            Kind::ClearItemCache,
            Scope::Item { .. },
            Source::ItemDeletion,
            Cause::ItemDeletion(ItemAuditKind::DeletionRequested),
        ) => true,
        _ => false,
    }
}

/// UUID của directive/nguồn va chạm định danh của chính sự kiện
/// (tài khoản/thiết bị/space/item) hay không: một UUID không tái
/// dùng giữa các không gian định danh của cùng sự kiện (doc
/// [`crate::ids::DeviceDirectiveId`]), kiểm ở cả ghi lẫn dựng
/// lại.
fn event_uuid_collision(account_id: AccountId, directive_uuid: Uuid, axes: DirectiveAxes) -> bool {
    let scope_uuids = match axes.scope {
        DeviceDirectiveScope::Vault => [None, None],
        DeviceDirectiveScope::Space { space_id } => [Some(space_id.as_uuid()), None],
        DeviceDirectiveScope::Item { space_id, item_id } => {
            [Some(space_id.as_uuid()), Some(item_id.as_uuid())]
        }
    };
    [Some(account_id.as_uuid()), Some(axes.device_id.as_uuid())]
        .into_iter()
        .chain(scope_uuids)
        .flatten()
        .any(|event_uuid| event_uuid == directive_uuid || event_uuid == axes.source_operation_uuid)
}

/// Cửa sổ khẳng định dùng chung kết nối/ack/purge: độ dài checked
/// không vượt trần chính sách (đúng trần qua được, tràn checked
/// là xung đột), chứa `now` theo `observed_at <= now <
/// valid_until`, không dung sai đồng hồ.
fn check_assertion_window(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    cap_seconds: i64,
    now: UnixSeconds,
) -> Result<(), DeviceDirectiveLedgerError> {
    match valid_until.get().checked_sub(observed_at.get()) {
        Some(window) if window <= cap_seconds => {}
        Some(_) | None => return Err(DeviceDirectiveLedgerError::DirectiveConflict),
    }
    if !(observed_at <= now && now < valid_until) {
        return Err(DeviceDirectiveLedgerError::DirectiveConflict);
    }
    Ok(())
}

/// Mốc ack đã hết retention chính sách tại `now` chưa, cộng
/// checked: tràn thì chưa hết hạn, giữ lại fail-closed.
fn retention_expired(
    acknowledged_at: UnixSeconds,
    retention_seconds: i64,
    now: UnixSeconds,
) -> bool {
    acknowledged_at
        .get()
        .checked_add(retention_seconds)
        .is_some_and(|deadline| deadline <= now.get())
}

/// Lịch sử giao của một thiết bị có khả thi không: giao là giao
/// mọi mục chưa ack của thiết bị, nên mục ghi trước lần giao
/// cuối `t` của một mục khác cùng thiết bị mà tại `t` chưa ack
/// (ack sau `t` hoặc chưa ack) phải mang mốc giao cuối không
/// sớm hơn `t` — mốc sớm hơn là lịch sử không thể xảy ra. Ack
/// đúng tại `t` hợp lệ (ack rồi giao mục sau trong cùng giây),
/// mục ghi đúng tại `t` hợp lệ (ghi sau lần giao trong cùng
/// giây). Quét các mốc giao tăng dần, cây Fenwick theo mốc ghi
/// giữ ack muộn nhất của các mục đã có mốc giao cuối sớm hơn.
/// (mốc ghi, mốc giao cuối, mốc ack) của một mục cho kiểm lịch
/// sử giao khả thi khi dựng lại.
type DeliveryHistoryEntry = (UnixSeconds, Option<UnixSeconds>, Option<UnixSeconds>);

fn delivery_history_feasible(entries: &[DeliveryHistoryEntry]) -> bool {
    fn bit_update(bit: &mut [i128], mut index: usize, value: i128) {
        index += 1;
        while index < bit.len() {
            if value > bit[index] {
                bit[index] = value;
            }
            index += index & index.wrapping_neg();
        }
    }
    fn bit_query(bit: &[i128], mut count: usize) -> i128 {
        let mut best = i128::MIN;
        while count > 0 {
            best = best.max(bit[count]);
            count -= count & count.wrapping_neg();
        }
        best
    }
    // Chưa ack là ack ở vô cực, sau mọi mốc giao trình được.
    let ack_value = |acknowledged_at: Option<UnixSeconds>| {
        acknowledged_at.map_or(i128::from(i64::MAX) + 1, |at| i128::from(at.get()))
    };
    let mut coords: Vec<i64> = entries.iter().map(|entry| entry.0.get()).collect();
    coords.sort_unstable();
    coords.dedup();
    let mut bit = vec![i128::MIN; coords.len() + 1];
    let add = |bit: &mut [i128], entry: &DeliveryHistoryEntry| {
        let index = coords.partition_point(|&coord| coord < entry.0.get());
        bit_update(bit, index, ack_value(entry.2));
    };
    // Mục chưa giao lần nào có mốc giao cuối sớm hơn mọi mốc.
    for entry in entries.iter().filter(|entry| entry.1.is_none()) {
        add(&mut bit, entry);
    }
    let mut delivered: Vec<&DeliveryHistoryEntry> =
        entries.iter().filter(|entry| entry.1.is_some()).collect();
    delivered.sort_by_key(|entry| entry.1.map_or(i64::MIN, |at| at.get()));
    let mut start = 0;
    while start < delivered.len() {
        let delivered_at = delivered[start].1.unwrap_or(delivered[start].0);
        let mut end = start + 1;
        while end < delivered.len() && delivered[end].1 == Some(delivered_at) {
            end += 1;
        }
        let enqueued_before = coords.partition_point(|&coord| coord < delivered_at.get());
        if bit_query(&bit, enqueued_before) > i128::from(delivered_at.get()) {
            return false;
        }
        for entry in &delivered[start..end] {
            add(&mut bit, entry);
        }
        start = end;
    }
    true
}

/// Một mục đã ghi trong aggregate. Trường riêng tư; tầng gọi ghi
/// bản ghi qua [`DeviceDirectiveLedger::to_record`].
#[derive(Clone, Copy)]
struct LedgerEntry {
    sequence: u64,
    directive_id: DeviceDirectiveId,
    axes: DirectiveAxes,
    enqueued_at: UnixSeconds,
    state: DeviceDirectiveState,
    delivered_count: u64,
    last_delivered_at: Option<UnixSeconds>,
    acknowledged_at: Option<UnixSeconds>,
}

impl LedgerEntry {
    fn to_entry_record(self) -> DeviceDirectiveEntryRecord {
        DeviceDirectiveEntryRecord {
            sequence: self.sequence,
            directive_id: self.directive_id,
            device_id: self.axes.device_id,
            kind: self.axes.kind,
            scope: self.axes.scope,
            cause: self.axes.cause,
            source: self.axes.source,
            source_operation_uuid: self.axes.source_operation_uuid,
            enqueued_at: self.enqueued_at,
            state: self.state,
            delivered_count: self.delivered_count,
            last_delivered_at: self.last_delivered_at,
            acknowledged_at: self.acknowledged_at,
        }
    }

    fn from_entry_record(record: DeviceDirectiveEntryRecord) -> Self {
        Self {
            sequence: record.sequence,
            directive_id: record.directive_id,
            axes: DirectiveAxes::from(&record),
            enqueued_at: record.enqueued_at,
            state: record.state,
            delivered_count: record.delivered_count,
            last_delivered_at: record.last_delivered_at,
            acknowledged_at: record.acknowledged_at,
        }
    }

    const fn is_wipe(&self) -> bool {
        self.axes.is_wipe()
    }

    /// Mục chưa ack của đúng thiết bị đích (giao lúc kết nối/đếm
    /// chờ): một định nghĩa duy nhất cho cả hai nơi.
    fn awaits_ack_on(&self, device_id: DeviceId) -> bool {
        self.axes.device_id == device_id && self.state != DeviceDirectiveState::Acknowledged
    }

    /// Mục đã ack quá retention tại `now`, đủ điều kiện purge:
    /// một định nghĩa duy nhất cho đếm và lọc purge.
    fn is_purge_eligible(&self, retention_seconds: i64, now: UnixSeconds) -> bool {
        self.state == DeviceDirectiveState::Acknowledged
            && self.acknowledged_at.is_some_and(|acknowledged_at| {
                retention_expired(acknowledged_at, retention_seconds, now)
            })
    }
}

/// Đếm `usize` sang `u64` bão hòa trần cho các getter đếm mục.
fn count_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Aggregate sổ chỉ thị thiết bị của một tài khoản. Trường riêng
/// tư, không `Clone`/`Copy`/`Default`/`Serialize`, không cache
/// qua request, `Debug` che; dựng genesis duy nhất qua kế hoạch
/// tạo tài khoản
/// [`crate::account_creation::plan_account_creation`] (aggregate
/// thứ tám của bundle) hoặc `DeviceDirectiveLedger::rehydrate`
/// từ bản ghi CSDL trong giao dịch của thao tác. Không pha
/// đóng/xóa: chỉ thị chờ không hết hạn kể cả sau đóng tài khoản.
pub struct DeviceDirectiveLedger {
    account_id: AccountId,
    policy: DeviceDirectivePolicy,
    generation: u64,
    created_at: UnixSeconds,
    last_event_at: UnixSeconds,
    last_sequence: u64,
    purged_count: u64,
    entries: Vec<LedgerEntry>,
}

impl fmt::Debug for DeviceDirectiveLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceDirectiveLedger(..)")
    }
}

copy_getters!(
    DeviceDirectiveLedger;
    account_id: AccountId,
    policy: DeviceDirectivePolicy,
    generation: u64,
);

impl DeviceDirectiveLedger {
    /// Genesis sổ rỗng (`generation` 1, chưa mục) cho tài khoản
    /// mới tạo. Chỉ kế hoạch tạo tài khoản gọi được: genesis
    /// không qua bundle bị cấm (doc module), hàm này tự thân
    /// không cấp quyền tạo tài khoản.
    ///
    /// # Errors
    ///
    /// [`DeviceDirectiveLedgerError::InvalidPolicy`] khi bất kỳ
    /// trường chính sách nào không dương.
    pub(crate) fn create_genesis(
        account_id: AccountId,
        policy: DeviceDirectivePolicy,
        now: UnixSeconds,
    ) -> Result<Self, DeviceDirectiveLedgerError> {
        policy.validate()?;
        Ok(Self {
            account_id,
            policy,
            generation: 1,
            created_at: now,
            last_event_at: now,
            last_sequence: 0,
            purged_count: 0,
            entries: Vec::new(),
        })
    }

    /// Số mục còn tracked (mọi trạng thái, gồm wipe ngoài trần).
    #[must_use]
    pub fn tracked_count(&self) -> u64 {
        count_u64(self.entries.len())
    }

    /// Số chỉ thị chưa ack (`Pending` hoặc `Delivered`) của thiết
    /// bị, cho tầng gọi quyết định giao lúc kết nối. Không liệt
    /// kê mục: sổ không phải nhật ký hiển thị (doc module).
    #[must_use]
    pub fn pending_count(&self, device_id: DeviceId) -> u64 {
        count_u64(
            self.entries
                .iter()
                .filter(|entry| entry.awaits_ack_on(device_id))
                .count(),
        )
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), DeviceDirectiveLedgerError> {
        if now < self.last_event_at {
            return Err(DeviceDirectiveLedgerError::ClockRollback);
        }
        Ok(())
    }

    fn next_generation(&self) -> Result<u64, DeviceDirectiveLedgerError> {
        self.generation
            .checked_add(1)
            .ok_or(DeviceDirectiveLedgerError::Overflow)
    }

    /// Mở đầu dùng chung của giao/ack/purge theo đúng thứ tự kiểm
    /// cố định: chính sách → đồng hồ → gắn kết tài khoản → cửa sổ
    /// khẳng định.
    fn check_windowed_write_preamble(
        &self,
        account_id: AccountId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        now: UnixSeconds,
    ) -> Result<(), DeviceDirectiveLedgerError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        if account_id != self.account_id {
            return Err(DeviceDirectiveLedgerError::DirectiveConflict);
        }
        check_assertion_window(
            observed_at,
            valid_until,
            self.policy.max_assertion_window_seconds,
            now,
        )
    }

    /// Đuôi ghi thật dùng chung: chốt `generation` đã checked và
    /// mốc sự kiện cuối sau khi mutate đúng một bước.
    fn commit_write(&mut self, generation: u64, now: UnixSeconds) {
        self.generation = generation;
        self.last_event_at = now;
    }

    fn non_wipe_tracked_count(&self) -> u64 {
        count_u64(self.entries.iter().filter(|entry| !entry.is_wipe()).count())
    }

    /// Ghi một chỉ thị từ hiệu ứng nguồn đã phát ở kết cục
    /// `Applied`, theo thứ tự kiểm cố định ở doc module. Khẳng
    /// định tiêu hao theo giá trị kể cả khi bị từ chối; lỗi không
    /// mutate dở. Trùng trục gộp với mục `Pending` là
    /// `AlreadyPending` không hiệu ứng (kể cả khi sổ đầy); ghi
    /// mới không-phải-wipe khi đầy trần là `LedgerFull` và giao
    /// dịch nguồn phải hủy cùng lúc phía tầng gọi, `WipeVault`
    /// không bị trần chặn.
    ///
    /// # Errors
    ///
    /// [`DeviceDirectiveLedgerError`] phân biệt lý do nội bộ theo
    /// thứ tự: chính sách, đồng hồ, ma trận/gắn kết, trần, tràn
    /// `sequence`/`generation`; ra ngoài chỉ `public_code`.
    pub fn record_directive(
        &mut self,
        assertion: VerifiedDeviceDirectiveAssertion,
        now: UnixSeconds,
    ) -> Result<DeviceDirectiveOutcome, DeviceDirectiveLedgerError> {
        // 1. Cấu trúc/chính sách.
        self.policy.validate()?;
        // 2. Đồng hồ không lùi, kể cả ghi trùng trục.
        self.check_clock(now)?;
        // 3. Ma trận/gắn kết khẳng định: đúng tài khoản sổ, trục
        // trong ma trận đóng, UUID nguồn không nil và khác
        // directive_id (không tái dùng UUID trong mọi không gian
        // định danh thao tác của cùng sự kiện).
        if assertion.account_id != self.account_id
            || assertion.axes.source_operation_uuid.is_nil()
            || assertion.directive_id.as_uuid() == assertion.axes.source_operation_uuid
            || event_uuid_collision(
                self.account_id,
                assertion.directive_id.as_uuid(),
                assertion.axes,
            )
            || !axes_matrix_valid(assertion.axes)
        {
            return Err(DeviceDirectiveLedgerError::DirectiveConflict);
        }
        // directive_id đã tracked: chỉ trình lại exact mọi trục
        // trên chính mục Pending đó mới là AlreadyPending (thử lại
        // cùng khẳng định); tái dùng directive_id cho trục khác,
        // nguồn/nguyên nhân khác, hoặc mục đã giao/ack là xung
        // đột — ack không bao giờ mơ hồ giữa hai mục.
        if let Some(entry) = self
            .entries
            .iter()
            .find(|entry| entry.directive_id == assertion.directive_id)
        {
            if entry.axes == assertion.axes && entry.state == DeviceDirectiveState::Pending {
                return Ok(DeviceDirectiveOutcome::AlreadyPending);
            }
            return Err(DeviceDirectiveLedgerError::DirectiveConflict);
        }
        // 4. Gộp trùng: trùng trục (device, kind, phạm vi) với
        // mục Pending, hoặc ClearItemCache dưới ClearSpaceCache
        // Pending cùng thiết bị + space, là AlreadyPending. Mục
        // Delivered/Acknowledged không gộp.
        let coalesced = self.entries.iter().any(|entry| {
            entry.state == DeviceDirectiveState::Pending
                && (entry.axes.coalescing_axis() == assertion.axes.coalescing_axis()
                    || (assertion.axes.kind == DeviceDirectiveKind::ClearItemCache
                        && entry.axes.kind == DeviceDirectiveKind::ClearSpaceCache
                        && entry.axes.device_id == assertion.axes.device_id
                        && matches!(
                            (entry.axes.scope, assertion.axes.scope),
                            (
                                DeviceDirectiveScope::Space { space_id: pending_space },
                                DeviceDirectiveScope::Item { space_id, .. },
                            ) if pending_space == space_id
                        )))
        });
        // UUID không tái dùng chéo các mục đã tracked:
        // directive_id trình vào trùng UUID nguồn đã tracked,
        // hoặc UUID nguồn trình vào trùng directive_id đã
        // tracked, là xung đột kể cả khi trục gộp trùng.
        if self.entries.iter().any(|entry| {
            entry.axes.source_operation_uuid == assertion.directive_id.as_uuid()
                || entry.directive_id.as_uuid() == assertion.axes.source_operation_uuid
        }) {
            return Err(DeviceDirectiveLedgerError::DirectiveConflict);
        }
        if coalesced {
            return Ok(DeviceDirectiveOutcome::AlreadyPending);
        }
        // Phát lại đúng tuple nguồn (họ nguồn + UUID nguồn +
        // thiết bị + kind + phạm vi) của mục đã giao/ack là tái
        // tiêu thụ một hiệu ứng nguồn đã tiêu thụ: xung đột.
        // Mục còn Pending đã gộp trùng ở trên; fan-out cùng UUID
        // nguồn sang thiết bị/kind/phạm vi khác vẫn hợp lệ.
        if self.entries.iter().any(|entry| {
            entry.state != DeviceDirectiveState::Pending
                && entry.axes.source_tuple() == assertion.axes.source_tuple()
        }) {
            return Err(DeviceDirectiveLedgerError::DirectiveConflict);
        }
        // 5. Trần: chỉ chặn ghi mới không-phải-wipe; wipe không
        // bị trần chặn (doc module).
        if !assertion.axes.is_wipe()
            && self.non_wipe_tracked_count() >= self.policy.max_tracked_entries
        {
            return Err(DeviceDirectiveLedgerError::LedgerFull);
        }
        // 6. Mutate đúng một bước, sequence/generation checked
        // trước mọi ghi.
        let sequence = self
            .last_sequence
            .checked_add(1)
            .ok_or(DeviceDirectiveLedgerError::Overflow)?;
        let generation = self.next_generation()?;
        self.entries.push(LedgerEntry {
            sequence,
            directive_id: assertion.directive_id,
            axes: assertion.axes,
            enqueued_at: now,
            state: DeviceDirectiveState::Pending,
            delivered_count: 0,
            last_delivered_at: None,
            acknowledged_at: None,
        });
        self.last_sequence = sequence;
        self.commit_write(generation, now);
        Ok(DeviceDirectiveOutcome::Applied {
            effects: vec![DeviceDirectiveEffect::DirectiveRecorded { sequence }],
        })
    }

    /// Giao chỉ thị chưa ack của đúng thiết bị đã xác thực danh
    /// tính ở lần kết nối này, theo thứ tự kiểm cố định ở doc
    /// module: `WipeVault` trước rồi `sequence` tăng dần, mục
    /// `Pending` chuyển `Delivered`, mục `Delivered` giao lại
    /// at-least-once. Không mục nào là `NoChange`. Khẳng định
    /// tiêu hao theo giá trị kể cả khi bị từ chối; lỗi không
    /// mutate dở. Giao không cấp phiên/nội dung và không phải
    /// bằng chứng thực thi.
    ///
    /// # Errors
    ///
    /// [`DeviceDirectiveLedgerError`] phân biệt lý do nội bộ theo
    /// thứ tự: chính sách, đồng hồ, gắn kết tài khoản + cửa sổ
    /// khẳng định, tràn `generation`/`delivered_count`; ra ngoài
    /// chỉ `public_code`.
    pub fn deliver_on_connect(
        &mut self,
        assertion: VerifiedDeviceConnectionAssertion,
        now: UnixSeconds,
    ) -> Result<DeviceDirectiveDeliveryOutcome, DeviceDirectiveLedgerError> {
        self.check_windowed_write_preamble(
            assertion.account_id,
            assertion.observed_at,
            assertion.valid_until,
            now,
        )?;
        // Chỉ mục của đúng thiết bị đích còn chưa ack, wipe trước
        // rồi sequence tăng dần (entries đã theo sequence, sort
        // ổn định theo wipe).
        let mut indices: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.awaits_ack_on(assertion.device_id))
            .map(|(index, _)| index)
            .collect();
        if indices.is_empty() {
            return Ok(DeviceDirectiveDeliveryOutcome::NoChange);
        }
        indices.sort_by_key(|&index| !self.entries[index].is_wipe());
        // Checked mọi bộ đếm trước mutate: generation và từng
        // delivered_count.
        let generation = self.next_generation()?;
        let mut redelivered_count: u64 = 0;
        for &index in &indices {
            let entry = &self.entries[index];
            entry
                .delivered_count
                .checked_add(1)
                .ok_or(DeviceDirectiveLedgerError::Overflow)?;
            if entry.state == DeviceDirectiveState::Delivered {
                redelivered_count = redelivered_count
                    .checked_add(1)
                    .ok_or(DeviceDirectiveLedgerError::Overflow)?;
            }
        }
        let count =
            u64::try_from(indices.len()).map_err(|_| DeviceDirectiveLedgerError::Overflow)?;
        let mut directives = Vec::with_capacity(indices.len());
        for &index in &indices {
            let entry = &mut self.entries[index];
            entry.state = DeviceDirectiveState::Delivered;
            entry.delivered_count += 1;
            entry.last_delivered_at = Some(now);
            directives.push(DeliveredDirectiveSummary {
                directive_id: entry.directive_id,
                kind: entry.axes.kind,
                scope: entry.axes.scope,
            });
        }
        self.commit_write(generation, now);
        Ok(DeviceDirectiveDeliveryOutcome::Delivered {
            directives,
            effects: vec![DeviceDirectiveEffect::DirectivesDelivered {
                count,
                redelivered_count,
            }],
        })
    }

    /// Ghi ack thực thi của đúng thiết bị cho đúng chỉ thị, theo
    /// thứ tự kiểm cố định ở doc module. Chỉ mục `Delivered`
    /// chuyển `Acknowledged`; ack lại exact là `AlreadyApplied`;
    /// ack mục `Pending`, lệch thiết bị/kind/phạm vi/tài khoản,
    /// hoặc ack sau purge là xung đột generic. Khẳng định tiêu
    /// hao theo giá trị kể cả khi bị từ chối; lỗi không mutate dở.
    ///
    /// # Errors
    ///
    /// [`DeviceDirectiveLedgerError`] phân biệt lý do nội bộ theo
    /// thứ tự: chính sách, đồng hồ, gắn kết + cửa sổ khẳng định,
    /// trạng thái, tràn `generation`; ra ngoài chỉ `public_code`.
    pub fn acknowledge(
        &mut self,
        assertion: VerifiedDirectiveAckAssertion,
        now: UnixSeconds,
    ) -> Result<DeviceDirectiveOutcome, DeviceDirectiveLedgerError> {
        self.check_windowed_write_preamble(
            assertion.account_id,
            assertion.observed_at,
            assertion.valid_until,
            now,
        )?;
        let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.directive_id == assertion.directive_id)
        else {
            // Không mục nào (gồm đã purge): từ chối generic,
            // không oracle tồn tại chỉ thị.
            return Err(DeviceDirectiveLedgerError::DirectiveConflict);
        };
        let entry = &self.entries[index];
        if entry.axes.device_id != assertion.device_id
            || entry.axes.kind != assertion.kind
            || entry.axes.scope != assertion.scope
        {
            return Err(DeviceDirectiveLedgerError::DirectiveConflict);
        }
        match entry.state {
            DeviceDirectiveState::Pending => Err(DeviceDirectiveLedgerError::DirectiveConflict),
            DeviceDirectiveState::Acknowledged => Ok(DeviceDirectiveOutcome::AlreadyApplied),
            DeviceDirectiveState::Delivered => {
                let generation = self.next_generation()?;
                let sequence = entry.sequence;
                let entry = &mut self.entries[index];
                entry.state = DeviceDirectiveState::Acknowledged;
                entry.acknowledged_at = Some(now);
                self.commit_write(generation, now);
                Ok(DeviceDirectiveOutcome::Applied {
                    effects: vec![DeviceDirectiveEffect::DirectiveAcknowledged { sequence }],
                })
            }
        }
    }

    /// Purge bản ghi đã ack quá retention chính sách tại `now`,
    /// theo thứ tự kiểm cố định ở doc module. Mục
    /// `Pending`/`Delivered` không bao giờ purge bất kể tuổi;
    /// không mục đủ điều kiện là `NoChange`. Khẳng định tiêu hao
    /// theo giá trị kể cả khi bị từ chối; lỗi không mutate dở.
    ///
    /// # Errors
    ///
    /// [`DeviceDirectiveLedgerError`] phân biệt lý do nội bộ theo
    /// thứ tự: chính sách, đồng hồ, gắn kết + cửa sổ khẳng định,
    /// tràn `generation`/`purged_count`; ra ngoài chỉ
    /// `public_code`.
    pub fn purge_acknowledged(
        &mut self,
        assertion: VerifiedDirectivePurgeAssertion,
        now: UnixSeconds,
    ) -> Result<DeviceDirectiveOutcome, DeviceDirectiveLedgerError> {
        self.check_windowed_write_preamble(
            assertion.account_id,
            assertion.observed_at,
            assertion.valid_until,
            now,
        )?;
        let retention = self.policy.terminal_retention_seconds;
        let eligible = self
            .entries
            .iter()
            .filter(|entry| entry.is_purge_eligible(retention, now))
            .count();
        if eligible == 0 {
            return Ok(DeviceDirectiveOutcome::NoChange);
        }
        let count = u64::try_from(eligible).map_err(|_| DeviceDirectiveLedgerError::Overflow)?;
        let purged_count = self
            .purged_count
            .checked_add(count)
            .ok_or(DeviceDirectiveLedgerError::Overflow)?;
        let generation = self.next_generation()?;
        self.entries
            .retain(|entry| !entry.is_purge_eligible(retention, now));
        self.purged_count = purged_count;
        self.commit_write(generation, now);
        Ok(DeviceDirectiveOutcome::Applied {
            effects: vec![DeviceDirectiveEffect::DirectiveEntriesPurged { count }],
        })
    }

    /// Bản ghi hiện tại cho tầng gọi ghi trong cùng giao dịch/CAS
    /// `generation` với aggregate nguồn.
    #[must_use]
    pub fn to_record(&self) -> DeviceDirectiveLedgerRecord {
        DeviceDirectiveLedgerRecord {
            account_id: self.account_id,
            policy: self.policy,
            generation: self.generation,
            created_at: self.created_at,
            last_event_at: self.last_event_at,
            last_sequence: self.last_sequence,
            purged_count: self.purged_count,
            entries: self
                .entries
                .iter()
                .map(|entry| entry.to_entry_record())
                .collect(),
        }
    }

    /// Dựng lại từ bản ghi CSDL đối chiếu hàng rào kỳ vọng độc
    /// lập exact, fail-closed mọi điều kiện ở doc module. Mục
    /// không-phải-wipe vượt `policy.max_tracked_entries` lưu kèm
    /// bị từ chối `InvalidRecord` sau khi hàng rào khớp exact:
    /// di trú trần mới phải lớn hơn hoặc bằng số mục
    /// không-phải-wipe hiện có, không evict; mục wipe ngoài trần
    /// hợp lệ.
    ///
    /// # Errors
    ///
    /// `SnapshotMismatch` khi hàng rào lệch tài khoản/chính
    /// sách/`generation`; `InvalidPolicy` chính sách không dương;
    /// `InvalidRecord` mọi bất nhất quán nội tại của bản ghi.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: DeviceDirectiveLedgerRecord,
        expected: ExpectedDeviceDirectiveLedgerBinding,
    ) -> Result<Self, DeviceDirectiveLedgerError> {
        let invalid = DeviceDirectiveLedgerError::InvalidRecord;
        record.policy.validate()?;
        if record.account_id != expected.account_id
            || record.policy != expected.policy
            || record.generation != expected.generation
        {
            return Err(DeviceDirectiveLedgerError::SnapshotMismatch);
        }
        // Sau binding exact: vượt trần không-phải-wipe lưu kèm là
        // InvalidRecord (thu hẹp dưới số mục hiện có không dựng
        // lại được); wipe ngoài trần hợp lệ.
        let non_wipe_count = record
            .entries
            .iter()
            .filter(|entry| entry.kind != DeviceDirectiveKind::WipeVault)
            .count();
        let non_wipe_count = u64::try_from(non_wipe_count).map_err(|_| invalid)?;
        if non_wipe_count > record.policy.max_tracked_entries {
            return Err(invalid);
        }
        if record.generation == 0 || record.created_at > record.last_event_at {
            return Err(invalid);
        }
        // Genesis rỗng: trạng thái duy nhất generation 1.
        if record.last_sequence == 0 {
            if !record.entries.is_empty()
                || record.purged_count != 0
                || record.generation != 1
                || record.last_event_at != record.created_at
            {
                return Err(invalid);
            }
            return Ok(Self::from_record(record));
        }
        // Khoảng trống sequence chỉ đúng bằng số mục đã purge:
        // tracked + purged = last_sequence.
        let tracked_count = u64::try_from(record.entries.len()).map_err(|_| invalid)?;
        if tracked_count.checked_add(record.purged_count) != Some(record.last_sequence) {
            return Err(invalid);
        }
        let mut seen_directive_ids: HashSet<DeviceDirectiveId> = HashSet::new();
        let mut seen_directive_uuids: HashSet<Uuid> = HashSet::new();
        let mut seen_source_uuids: HashSet<Uuid> = HashSet::new();
        // Tuple nguồn đã tiêu thụ: hai mục tracked không cùng
        // (họ nguồn, UUID nguồn, thiết bị, kind, phạm vi).
        let mut seen_source_tuples = HashSet::new();
        let mut previous_sequence: u64 = 0;
        let mut previous_enqueued_at: Option<UnixSeconds> = None;
        // Trục gộp của mục Pending đã thấy + mục space Pending
        // theo (thiết bị, space) để bắt mục item ghi sau nó.
        let mut pending_axes: HashSet<(DeviceId, DeviceDirectiveKind, DeviceDirectiveScope)> =
            HashSet::new();
        let mut pending_space_scopes: HashSet<(DeviceId, SpaceId)> = HashSet::new();
        // Lịch sử giao theo thiết bị: giao là giao mọi mục chưa
        // ack của thiết bị, nên mục Pending không đứng trước mục
        // đã giao/ack cùng thiết bị, mốc ghi của mục Pending
        // không sớm hơn lần giao cuối đã biết của thiết bị, và
        // mục Delivered ghi trước bao phủ count/mốc giao của mọi
        // mục ghi sau cùng thiết bị. Sàn generation giao tối
        // thiểu theo thiết bị là max của delivered_count lớn
        // nhất và tổng count của chuỗi cửa sổ giao rời nhau
        // (mục đã ack xong trước khi mục kế tiếp được ghi).
        #[derive(Default)]
        struct DeviceHistory {
            pending_seen: bool,
            max_last_delivered_at: Option<UnixSeconds>,
            min_delivered_count: Option<u64>,
            min_delivered_last_at: Option<UnixSeconds>,
            max_delivered_count: u64,
            disjoint_chain_sum: u64,
            disjoint_chain_last_ack: Option<UnixSeconds>,
            disjoint_chain_closed: bool,
        }
        let mut history_by_device: HashMap<DeviceId, DeviceHistory> = HashMap::new();
        // (mốc ghi, mốc giao cuối, mốc ack) theo thiết bị cho
        // kiểm lịch sử giao khả thi sau vòng lặp.
        let mut delivery_history_by_device: HashMap<DeviceId, Vec<DeliveryHistoryEntry>> =
            HashMap::new();
        let mut acknowledged_tracked: u64 = 0;
        let mut any_delivered_or_acknowledged = record.purged_count > 0;
        let mut max_entry_at: Option<UnixSeconds> = None;
        for entry in &record.entries {
            let axes = DirectiveAxes::from(entry);
            if entry.sequence == 0
                || entry.sequence <= previous_sequence
                || entry.sequence > record.last_sequence
                || !seen_directive_ids.insert(entry.directive_id)
                || entry.source_operation_uuid.is_nil()
                || entry.directive_id.as_uuid() == entry.source_operation_uuid
                || seen_source_uuids.contains(&entry.directive_id.as_uuid())
                || seen_directive_uuids.contains(&entry.source_operation_uuid)
                || event_uuid_collision(record.account_id, entry.directive_id.as_uuid(), axes)
                || !seen_source_tuples.insert(axes.source_tuple())
                || !axes_matrix_valid(axes)
                || entry.enqueued_at < record.created_at
                || entry.enqueued_at > record.last_event_at
                || previous_enqueued_at.is_some_and(|prev| entry.enqueued_at < prev)
            {
                return Err(invalid);
            }
            // Trạng thái/mốc thời gian khả thi exact theo trạng
            // thái (doc module).
            let state_times_valid = match entry.state {
                DeviceDirectiveState::Pending => {
                    entry.delivered_count == 0
                        && entry.last_delivered_at.is_none()
                        && entry.acknowledged_at.is_none()
                }
                DeviceDirectiveState::Delivered => {
                    entry.delivered_count >= 1
                        && entry.last_delivered_at.is_some_and(|delivered_at| {
                            delivered_at >= entry.enqueued_at
                                && delivered_at <= record.last_event_at
                        })
                        && entry.acknowledged_at.is_none()
                }
                DeviceDirectiveState::Acknowledged => {
                    entry.delivered_count >= 1
                        && matches!(
                            (entry.last_delivered_at, entry.acknowledged_at),
                            (Some(delivered_at), Some(acknowledged_at))
                                if delivered_at >= entry.enqueued_at
                                    && acknowledged_at >= delivered_at
                                    && acknowledged_at <= record.last_event_at
                        )
                }
            };
            if !state_times_valid {
                return Err(invalid);
            }
            seen_directive_uuids.insert(entry.directive_id.as_uuid());
            seen_source_uuids.insert(entry.source_operation_uuid);
            max_entry_at = [
                max_entry_at,
                Some(entry.enqueued_at),
                entry.last_delivered_at,
                entry.acknowledged_at,
            ]
            .into_iter()
            .flatten()
            .max();
            delivery_history_by_device
                .entry(entry.device_id)
                .or_default()
                .push((
                    entry.enqueued_at,
                    entry.last_delivered_at,
                    entry.acknowledged_at,
                ));
            // Lịch sử giao cùng thiết bị khả thi (xem khai báo
            // DeviceHistory ở trên).
            let history = history_by_device.entry(entry.device_id).or_default();
            match entry.state {
                DeviceDirectiveState::Pending => {
                    if history
                        .max_last_delivered_at
                        .is_some_and(|delivered_at| entry.enqueued_at < delivered_at)
                    {
                        return Err(invalid);
                    }
                    history.pending_seen = true;
                }
                DeviceDirectiveState::Delivered | DeviceDirectiveState::Acknowledged => {
                    if history.pending_seen
                        || history
                            .min_delivered_count
                            .is_some_and(|min_count| entry.delivered_count > min_count)
                        || matches!(
                            (history.min_delivered_last_at, entry.last_delivered_at),
                            (Some(min_last), Some(last)) if last > min_last
                        )
                    {
                        return Err(invalid);
                    }
                    history.max_last_delivered_at =
                        history.max_last_delivered_at.max(entry.last_delivered_at);
                    history.max_delivered_count =
                        history.max_delivered_count.max(entry.delivered_count);
                    if entry.state == DeviceDirectiveState::Delivered {
                        history.min_delivered_count = history
                            .min_delivered_count
                            .into_iter()
                            .chain([entry.delivered_count])
                            .min();
                        history.min_delivered_last_at =
                            [history.min_delivered_last_at, entry.last_delivered_at]
                                .into_iter()
                                .flatten()
                                .min();
                    }
                    // Chuỗi cửa sổ giao rời nhau cho sàn generation.
                    if !history.disjoint_chain_closed
                        && history
                            .disjoint_chain_last_ack
                            .is_none_or(|last_ack| entry.enqueued_at > last_ack)
                    {
                        history.disjoint_chain_sum = history
                            .disjoint_chain_sum
                            .checked_add(entry.delivered_count)
                            .ok_or(invalid)?;
                        match entry.acknowledged_at {
                            Some(acknowledged_at) => {
                                history.disjoint_chain_last_ack = Some(acknowledged_at);
                            }
                            None => history.disjoint_chain_closed = true,
                        }
                    }
                }
            }
            if entry.state == DeviceDirectiveState::Pending {
                if !pending_axes.insert(axes.coalescing_axis()) {
                    return Err(invalid);
                }
                match entry.scope {
                    DeviceDirectiveScope::Space { space_id }
                        if entry.kind == DeviceDirectiveKind::ClearSpaceCache =>
                    {
                        pending_space_scopes.insert((entry.device_id, space_id));
                    }
                    DeviceDirectiveScope::Item { space_id, .. }
                        if entry.kind == DeviceDirectiveKind::ClearItemCache
                            && pending_space_scopes.contains(&(entry.device_id, space_id)) =>
                    {
                        // Mục item ghi sau mục space Pending cùng
                        // thiết bị + space lẽ ra đã gộp
                        // AlreadyPending, không thành mục riêng.
                        return Err(invalid);
                    }
                    _ => {}
                }
            }
            if entry.state == DeviceDirectiveState::Acknowledged {
                acknowledged_tracked = acknowledged_tracked.checked_add(1).ok_or(invalid)?;
            }
            if entry.state != DeviceDirectiveState::Pending {
                any_delivered_or_acknowledged = true;
            }
            previous_sequence = entry.sequence;
            previous_enqueued_at = Some(entry.enqueued_at);
        }
        // Lịch sử giao từng thiết bị khả thi: mục ghi trước lần
        // giao của mục khác cùng thiết bị mà chưa ack tại thời
        // điểm đó phải mang mốc giao cuối không sớm hơn lần giao
        // đó (giao là giao mọi mục chưa ack của thiết bị).
        if delivery_history_by_device
            .values()
            .any(|entries| !delivery_history_feasible(entries))
        {
            return Err(invalid);
        }
        // Chưa purge mục nào thì lần ghi thật cuối là ghi/giao/
        // ack của một mục tracked: last_event_at đúng bằng mốc
        // mục lớn nhất, không chế vọt tương lai đầu độc đồng hồ.
        // Đã purge thì mốc purge không lưu trong mục còn lại nên
        // chỉ còn ràng buộc mốc mục <= last_event_at ở trên.
        if record.purged_count == 0
            && max_entry_at.is_some_and(|max_at| record.last_event_at != max_at)
        {
            return Err(invalid);
        }
        // Sàn generation suy từ lịch sử tối thiểu: genesis 1 +
        // mỗi mục từng ghi một lần ghi (last_sequence) + mỗi ack
        // một lần ghi (tracked đã ack + đã purge) + số lần giao
        // tối thiểu + ít nhất một lần purge nếu đã purge. Giao
        // lại nhiều lần làm generation cao hơn sàn là hợp lệ,
        // không trần.
        let mut delivery_floor: u64 = 0;
        for history in history_by_device.values() {
            delivery_floor = delivery_floor
                .checked_add(history.max_delivered_count.max(history.disjoint_chain_sum))
                .ok_or(invalid)?;
        }
        if any_delivered_or_acknowledged {
            delivery_floor = delivery_floor.max(1);
        }
        let generation_floor = 1_u64
            .checked_add(record.last_sequence)
            .and_then(|floor| floor.checked_add(acknowledged_tracked))
            .and_then(|floor| floor.checked_add(record.purged_count))
            .and_then(|floor| floor.checked_add(delivery_floor))
            .and_then(|floor| floor.checked_add(u64::from(record.purged_count > 0)))
            .ok_or(invalid)?;
        if record.generation < generation_floor {
            return Err(invalid);
        }
        Ok(Self::from_record(record))
    }

    fn from_record(record: DeviceDirectiveLedgerRecord) -> Self {
        Self {
            account_id: record.account_id,
            policy: record.policy,
            generation: record.generation,
            created_at: record.created_at,
            last_event_at: record.last_event_at,
            last_sequence: record.last_sequence,
            purged_count: record.purged_count,
            entries: record
                .entries
                .into_iter()
                .map(LedgerEntry::from_entry_record)
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_700_000_000;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset_secs)
    }

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }

    fn account() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn other_account() -> AccountId {
        id(2, AccountId::from_uuid)
    }
    fn device() -> DeviceId {
        id(10, DeviceId::from_uuid)
    }
    fn other_device() -> DeviceId {
        id(11, DeviceId::from_uuid)
    }
    fn third_device() -> DeviceId {
        id(12, DeviceId::from_uuid)
    }
    fn space() -> SpaceId {
        id(20, SpaceId::from_uuid)
    }
    fn other_space() -> SpaceId {
        id(21, SpaceId::from_uuid)
    }
    fn item() -> ItemId {
        id(30, ItemId::from_uuid)
    }
    fn other_item() -> ItemId {
        id(31, ItemId::from_uuid)
    }
    fn directive(raw: u128) -> DeviceDirectiveId {
        id(raw, DeviceDirectiveId::from_uuid)
    }
    fn source_uuid(raw: u128) -> Uuid {
        Uuid::from_u128(raw)
    }

    fn policy() -> DeviceDirectivePolicy {
        DeviceDirectivePolicy {
            max_tracked_entries: 10,
            terminal_retention_seconds: 100,
            max_assertion_window_seconds: 600,
        }
    }

    fn empty_ledger() -> DeviceDirectiveLedger {
        DeviceDirectiveLedger::create_genesis(account(), policy(), at(0)).unwrap()
    }

    fn ledger_with(policy: DeviceDirectivePolicy) -> DeviceDirectiveLedger {
        DeviceDirectiveLedger::create_genesis(account(), policy, at(0)).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_assertion(
        account_id: AccountId,
        device_id: DeviceId,
        directive_raw: u128,
        kind: DeviceDirectiveKind,
        scope: DeviceDirectiveScope,
        cause: DeviceDirectiveCause,
        source: DeviceDirectiveSource,
        source_raw: u128,
    ) -> VerifiedDeviceDirectiveAssertion {
        VerifiedDeviceDirectiveAssertion::from_server_verification(
            account_id,
            device_id,
            directive(directive_raw),
            kind,
            scope,
            cause,
            source,
            source_uuid(source_raw),
        )
    }

    fn wipe(
        device_id: DeviceId,
        directive_raw: u128,
        cause: DeviceDirectiveCause,
        source: DeviceDirectiveSource,
        source_raw: u128,
    ) -> VerifiedDeviceDirectiveAssertion {
        record_assertion(
            account(),
            device_id,
            directive_raw,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            cause,
            source,
            source_raw,
        )
    }

    fn primary_revoked_wipe(
        device_id: DeviceId,
        directive_raw: u128,
        source_raw: u128,
    ) -> VerifiedDeviceDirectiveAssertion {
        wipe(
            device_id,
            directive_raw,
            DeviceDirectiveCause::PrimaryRevoked,
            DeviceDirectiveSource::DeviceRegistry,
            source_raw,
        )
    }

    fn space_cache(
        device_id: DeviceId,
        directive_raw: u128,
        space_id: SpaceId,
        cause: DeviceDirectiveCause,
        source: DeviceDirectiveSource,
        source_raw: u128,
    ) -> VerifiedDeviceDirectiveAssertion {
        record_assertion(
            account(),
            device_id,
            directive_raw,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id },
            cause,
            source,
            source_raw,
        )
    }

    fn lifecycle_space_cache(
        device_id: DeviceId,
        directive_raw: u128,
        space_id: SpaceId,
        kind: LifecycleEventKind,
        source_raw: u128,
    ) -> VerifiedDeviceDirectiveAssertion {
        space_cache(
            device_id,
            directive_raw,
            space_id,
            DeviceDirectiveCause::Lifecycle(kind),
            DeviceDirectiveSource::Lifecycle,
            source_raw,
        )
    }

    fn item_cache(
        device_id: DeviceId,
        directive_raw: u128,
        space_id: SpaceId,
        item_id: ItemId,
        source_raw: u128,
    ) -> VerifiedDeviceDirectiveAssertion {
        record_assertion(
            account(),
            device_id,
            directive_raw,
            DeviceDirectiveKind::ClearItemCache,
            DeviceDirectiveScope::Item { space_id, item_id },
            DeviceDirectiveCause::ItemDeletion(ItemAuditKind::DeletionRequested),
            DeviceDirectiveSource::ItemDeletion,
            source_raw,
        )
    }

    fn connect(
        device_id: DeviceId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> VerifiedDeviceConnectionAssertion {
        VerifiedDeviceConnectionAssertion::from_server_verification(
            account(),
            device_id,
            observed_at,
            valid_until,
        )
    }

    fn connect_at(device_id: DeviceId, now: UnixSeconds) -> VerifiedDeviceConnectionAssertion {
        connect(device_id, now, UnixSeconds::new(now.get() + 60))
    }

    fn ack_assertion(
        device_id: DeviceId,
        directive_raw: u128,
        kind: DeviceDirectiveKind,
        scope: DeviceDirectiveScope,
        now: UnixSeconds,
    ) -> VerifiedDirectiveAckAssertion {
        VerifiedDirectiveAckAssertion::from_server_verification(
            account(),
            device_id,
            directive(directive_raw),
            kind,
            scope,
            now,
            UnixSeconds::new(now.get() + 60),
        )
    }

    fn purge_assertion(now: UnixSeconds) -> VerifiedDirectivePurgeAssertion {
        VerifiedDirectivePurgeAssertion::from_server_verification(
            account(),
            now,
            UnixSeconds::new(now.get() + 60),
        )
    }

    fn record_ok(
        ledger: &mut DeviceDirectiveLedger,
        assertion: VerifiedDeviceDirectiveAssertion,
        now: UnixSeconds,
    ) -> u64 {
        match ledger.record_directive(assertion, now).unwrap() {
            DeviceDirectiveOutcome::Applied { effects } => match effects.as_slice() {
                [DeviceDirectiveEffect::DirectiveRecorded { sequence }] => *sequence,
                _ => panic!("đúng một hiệu ứng DirectiveRecorded"),
            },
            _ => panic!("phải Applied"),
        }
    }

    fn deliver_ok(
        ledger: &mut DeviceDirectiveLedger,
        device_id: DeviceId,
        now: UnixSeconds,
    ) -> (
        Vec<(DeviceDirectiveId, DeviceDirectiveKind, DeviceDirectiveScope)>,
        u64,
        u64,
    ) {
        match ledger
            .deliver_on_connect(connect_at(device_id, now), now)
            .unwrap()
        {
            DeviceDirectiveDeliveryOutcome::Delivered {
                directives,
                effects,
            } => {
                let (count, redelivered_count) = match effects.as_slice() {
                    [
                        DeviceDirectiveEffect::DirectivesDelivered {
                            count,
                            redelivered_count,
                        },
                    ] => (*count, *redelivered_count),
                    _ => panic!("đúng một hiệu ứng DirectivesDelivered"),
                };
                (
                    directives
                        .iter()
                        .map(|summary| (summary.directive_id(), summary.kind(), summary.scope()))
                        .collect(),
                    count,
                    redelivered_count,
                )
            }
            DeviceDirectiveDeliveryOutcome::NoChange => panic!("phải Delivered"),
        }
    }

    fn ack_ok(
        ledger: &mut DeviceDirectiveLedger,
        device_id: DeviceId,
        directive_raw: u128,
        kind: DeviceDirectiveKind,
        scope: DeviceDirectiveScope,
        now: UnixSeconds,
    ) -> u64 {
        match ledger
            .acknowledge(
                ack_assertion(device_id, directive_raw, kind, scope, now),
                now,
            )
            .unwrap()
        {
            DeviceDirectiveOutcome::Applied { effects } => match effects.as_slice() {
                [DeviceDirectiveEffect::DirectiveAcknowledged { sequence }] => *sequence,
                _ => panic!("đúng một hiệu ứng DirectiveAcknowledged"),
            },
            _ => panic!("phải Applied"),
        }
    }

    fn assert_unchanged(ledger: &DeviceDirectiveLedger, generation: u64, tracked: u64) {
        assert_eq!(ledger.generation(), generation);
        assert_eq!(ledger.tracked_count(), tracked);
    }

    fn expected_binding(ledger: &DeviceDirectiveLedger) -> ExpectedDeviceDirectiveLedgerBinding {
        ExpectedDeviceDirectiveLedgerBinding {
            account_id: ledger.account_id(),
            policy: ledger.policy(),
            generation: ledger.generation(),
        }
    }

    #[test]
    fn cto_window_cap_matrix_entry_boundaries_and_rehydrate() {
        // Ma trận trần CTO 900 qua entry thật create_genesis:
        // 899/900 qua, 901/0/-1/i64::MAX InvalidPolicy;
        // struct-literal và gán lại trường pub đều bị chặn.
        for cap in [899, 900] {
            assert!(
                DeviceDirectiveLedger::create_genesis(
                    account(),
                    DeviceDirectivePolicy {
                        max_assertion_window_seconds: cap,
                        ..policy()
                    },
                    at(0),
                )
                .is_ok(),
                "cap={cap}"
            );
        }
        let mut pub_policy = DeviceDirectivePolicy::cto_with(100);
        pub_policy.max_assertion_window_seconds = 901;
        for policy_value in [
            DeviceDirectivePolicy {
                max_assertion_window_seconds: 901,
                ..policy()
            },
            DeviceDirectivePolicy {
                max_assertion_window_seconds: 0,
                ..policy()
            },
            DeviceDirectivePolicy {
                max_assertion_window_seconds: -1,
                ..policy()
            },
            DeviceDirectivePolicy {
                max_assertion_window_seconds: i64::MAX,
                ..policy()
            },
            pub_policy,
        ] {
            assert_eq!(
                DeviceDirectiveLedger::create_genesis(account(), policy_value, at(0)).err(),
                Some(DeviceDirectiveLedgerError::InvalidPolicy)
            );
        }
        // Biên cửa sổ kết nối ở trần 900: độ dài đúng trần qua,
        // 901 quá dài, now = valid-1 qua, now = valid và
        // observed > now ngoài cửa sổ, tràn MIN..MAX không panic
        // (lỗi cửa sổ gộp DirectiveConflict).
        let cap_policy = DeviceDirectivePolicy {
            max_assertion_window_seconds: 900,
            ..policy()
        };
        let deliver = |observed: UnixSeconds, valid: UnixSeconds, now: UnixSeconds| {
            let mut ledger =
                DeviceDirectiveLedger::create_genesis(account(), cap_policy, at(0)).unwrap();
            let generation = ledger.generation();
            let result = ledger
                .deliver_on_connect(connect(device(), observed, valid), now)
                .map(|_| ());
            (result, ledger.generation(), generation)
        };
        assert!(deliver(at(10), at(910), at(10)).0.is_ok());
        let (result, generation, before) = deliver(at(10), at(911), at(10));
        assert_eq!(result, Err(DeviceDirectiveLedgerError::DirectiveConflict));
        assert_eq!(generation, before);
        assert!(deliver(at(10), at(110), at(109)).0.is_ok());
        for (observed, valid, now) in [(at(10), at(110), at(110)), (at(11), at(110), at(10))] {
            assert_eq!(
                deliver(observed, valid, now).0,
                Err(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        assert_eq!(
            deliver(
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MAX),
                at(10),
            )
            .0,
            Err(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        // Rehydrate: chính sách lưu 901 là InvalidPolicy trước
        // hàng rào (kể cả hàng rào lệch SnapshotMismatch).
        let ledger = empty_ledger();
        let binding = expected_binding(&ledger);
        let mut record = ledger.to_record();
        record.policy.max_assertion_window_seconds = 901;
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, binding).err(),
            Some(DeviceDirectiveLedgerError::InvalidPolicy)
        );
        let mut record = ledger.to_record();
        record.policy.max_assertion_window_seconds = 900;
        assert!(DeviceDirectiveLedger::rehydrate(record, binding).is_err());
        let ledger900 =
            DeviceDirectiveLedger::create_genesis(account(), cap_policy, at(0)).unwrap();
        assert!(
            DeviceDirectiveLedger::rehydrate(ledger900.to_record(), expected_binding(&ledger900),)
                .is_ok()
        );
    }

    #[test]
    fn genesis_empty_and_invalid_policy_rejected() {
        let mut ledger = empty_ledger();
        assert_eq!(ledger.account_id(), account());
        assert_eq!(ledger.policy(), policy());
        assert_eq!(ledger.generation(), 1);
        assert_eq!(ledger.tracked_count(), 0);
        assert_eq!(ledger.pending_count(device()), 0);
        // Giao khi rỗng là NoChange, không tăng generation.
        assert_eq!(
            ledger.deliver_on_connect(connect_at(device(), at(1)), at(1)),
            Ok(DeviceDirectiveDeliveryOutcome::NoChange)
        );
        assert_unchanged(&ledger, 1, 0);
        for invalid in [
            DeviceDirectivePolicy {
                max_tracked_entries: 0,
                ..policy()
            },
            DeviceDirectivePolicy {
                terminal_retention_seconds: 0,
                ..policy()
            },
            DeviceDirectivePolicy {
                terminal_retention_seconds: -1,
                ..policy()
            },
            DeviceDirectivePolicy {
                max_assertion_window_seconds: 0,
                ..policy()
            },
            DeviceDirectivePolicy {
                max_assertion_window_seconds: -1,
                ..policy()
            },
        ] {
            assert_eq!(
                DeviceDirectiveLedger::create_genesis(account(), invalid, at(0)).err(),
                Some(DeviceDirectiveLedgerError::InvalidPolicy)
            );
        }
        // Entries/assertion đúng trần CTO; retention cực trị chưa
        // chốt trần CTO nên vẫn hợp lệ.
        let extreme = DeviceDirectiveLedger::create_genesis(
            account(),
            DeviceDirectivePolicy {
                max_tracked_entries: 50_000,
                terminal_retention_seconds: i64::MAX,
                max_assertion_window_seconds: 900,
            },
            at(0),
        )
        .unwrap();
        assert_eq!(extreme.generation(), 1);
    }

    #[test]
    fn cto_policy_bound_entries_cap_plus_minus_one_extreme() {
        for (cap, ok) in [
            (49_999_u64, true),
            (50_000, true),
            (50_001, false),
            (u64::MAX, false),
        ] {
            let result = DeviceDirectiveLedger::create_genesis(
                account(),
                DeviceDirectivePolicy {
                    max_tracked_entries: cap,
                    ..policy()
                },
                at(0),
            );
            assert_eq!(result.is_ok(), ok, "cap={cap}");
            if !ok {
                assert_eq!(
                    result.map(|_| ()),
                    Err(DeviceDirectiveLedgerError::InvalidPolicy)
                );
            }
        }
    }

    /// QA độc lập: record sửa policy vượt trần CTO bị rehydrate
    /// từ chối `InvalidPolicy` kể cả khi binding kỳ vọng cũng bị
    /// sửa khớp; đúng trần dựng lại được.
    #[test]
    fn qa_rehydrate_record_policy_above_cto_cap_rejected_even_if_binding_matches() {
        let ledger = empty_ledger();
        for cap in [50_001_u64, u64::MAX] {
            let bad = DeviceDirectivePolicy {
                max_tracked_entries: cap,
                ..policy()
            };
            let mut record = ledger.to_record();
            record.policy = bad;
            assert_eq!(
                DeviceDirectiveLedger::rehydrate(
                    record,
                    ExpectedDeviceDirectiveLedgerBinding {
                        account_id: account(),
                        policy: bad,
                        generation: ledger.generation(),
                    },
                )
                .map(|_| ()),
                Err(DeviceDirectiveLedgerError::InvalidPolicy),
                "cap={cap}"
            );
        }
        let at_cap = DeviceDirectivePolicy {
            max_tracked_entries: 50_000,
            ..policy()
        };
        let mut record = ledger.to_record();
        record.policy = at_cap;
        assert!(
            DeviceDirectiveLedger::rehydrate(
                record,
                ExpectedDeviceDirectiveLedgerBinding {
                    account_id: account(),
                    policy: at_cap,
                    generation: ledger.generation(),
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn matrix_valid_each_source_and_cause_records_one_effect() {
        // Wipe: hai nguyên nhân sổ thiết bị + một chuyển két.
        for (cause, source) in [
            (
                DeviceDirectiveCause::PrimaryRevoked,
                DeviceDirectiveSource::DeviceRegistry,
            ),
            (
                DeviceDirectiveCause::FormerPrimaryDemoted,
                DeviceDirectiveSource::DeviceRegistry,
            ),
            (
                DeviceDirectiveCause::ReceivedVaultDestinationRevoked,
                DeviceDirectiveSource::VaultTransfer,
            ),
        ] {
            let mut ledger = empty_ledger();
            assert_eq!(
                record_ok(&mut ledger, wipe(device(), 100, cause, source, 1000), at(1)),
                1
            );
            assert_unchanged(&ledger, 2, 1);
            assert_eq!(ledger.pending_count(device()), 1);
        }
        // Cache space: mọi kind vòng đời thật sự phát hiệu ứng +
        // tắt bộ đệm cấu hình.
        for kind in [
            LifecycleEventKind::DeleteRequested,
            LifecycleEventKind::AccountClosedDeletingSpace,
            LifecycleEventKind::SpaceRecovered,
            LifecycleEventKind::ProviderDeletionStarted,
            LifecycleEventKind::TransferTimedOut,
            LifecycleEventKind::SpaceDeleted,
            LifecycleEventKind::TransferCommitted,
            LifecycleEventKind::AccountClosureTransferStarted,
            LifecycleEventKind::SpaceExpiredAccessCeased,
            LifecycleEventKind::SecurityLockSet,
            LifecycleEventKind::CloudLockSet,
            LifecycleEventKind::MemberDeparted,
        ] {
            let mut ledger = empty_ledger();
            assert_eq!(
                record_ok(
                    &mut ledger,
                    lifecycle_space_cache(device(), 100, space(), kind, 1000),
                    at(1)
                ),
                1,
                "{kind:?}"
            );
        }
        let mut ledger = empty_ledger();
        assert_eq!(
            record_ok(
                &mut ledger,
                space_cache(
                    device(),
                    100,
                    space(),
                    DeviceDirectiveCause::CacheDisabled,
                    DeviceDirectiveSource::SpaceConfig,
                    1000
                ),
                at(1)
            ),
            1
        );
        // Cache tệp: DeletionRequested.
        let mut ledger = empty_ledger();
        assert_eq!(
            record_ok(
                &mut ledger,
                item_cache(device(), 100, space(), item(), 1000),
                at(1)
            ),
            1
        );
        // Kind vòng đời không phát hiệu ứng cache là ngoài ma
        // trận, kể cả khi bọc nguyên enum nguồn.
        for kind in [
            LifecycleEventKind::ProviderDeletionProgress,
            LifecycleEventKind::ProviderDeletionFailed,
            LifecycleEventKind::TransferRequested,
            LifecycleEventKind::TransferCancelled,
            LifecycleEventKind::TransferCopyStarted,
            LifecycleEventKind::SourceDeletionConfirmed,
            LifecycleEventKind::SourceDeletionFailed,
            LifecycleEventKind::SpaceExtended,
            LifecycleEventKind::OverLimitStarted,
            LifecycleEventKind::OverLimitResolved,
            LifecycleEventKind::OverLimitOverdue,
            LifecycleEventKind::SecurityLockCleared,
            LifecycleEventKind::CloudLockCleared,
            LifecycleEventKind::MemberJoined,
            LifecycleEventKind::DeleteModeChanged,
        ] {
            let mut ledger = empty_ledger();
            assert_eq!(
                ledger
                    .record_directive(
                        lifecycle_space_cache(device(), 100, space(), kind, 1000),
                        at(1)
                    )
                    .err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict),
                "{kind:?}"
            );
            assert_unchanged(&ledger, 1, 0);
        }
    }

    #[test]
    fn matrix_negative_each_axis_rejected_without_mutation() {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        let (generation, tracked) = (ledger.generation(), ledger.tracked_count());
        let cases: Vec<VerifiedDeviceDirectiveAssertion> = vec![
            // Tài khoản khác tài khoản sổ.
            record_assertion(
                other_account(),
                other_device(),
                200,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                DeviceDirectiveCause::PrimaryRevoked,
                DeviceDirectiveSource::DeviceRegistry,
                2000,
            ),
            // Wipe lệch phạm vi/nguồn/nguyên nhân.
            record_assertion(
                account(),
                other_device(),
                201,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Space { space_id: space() },
                DeviceDirectiveCause::PrimaryRevoked,
                DeviceDirectiveSource::DeviceRegistry,
                2001,
            ),
            wipe(
                other_device(),
                202,
                DeviceDirectiveCause::PrimaryRevoked,
                DeviceDirectiveSource::VaultTransfer,
                2002,
            ),
            wipe(
                other_device(),
                203,
                DeviceDirectiveCause::ReceivedVaultDestinationRevoked,
                DeviceDirectiveSource::DeviceRegistry,
                2003,
            ),
            wipe(
                other_device(),
                204,
                DeviceDirectiveCause::CacheDisabled,
                DeviceDirectiveSource::DeviceRegistry,
                2004,
            ),
            // Cache space lệch phạm vi/nguồn/nguyên nhân. Nguyên
            // nhân CacheDisabled chỉ thuộc SpaceConfig; hiệu ứng
            // NotifyMemberBeforeNextView không có biến thể nguyên
            // nhân nào trình được vào sổ này.
            record_assertion(
                account(),
                other_device(),
                205,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Vault,
                DeviceDirectiveCause::CacheDisabled,
                DeviceDirectiveSource::SpaceConfig,
                2005,
            ),
            space_cache(
                other_device(),
                206,
                other_space(),
                DeviceDirectiveCause::CacheDisabled,
                DeviceDirectiveSource::Lifecycle,
                2006,
            ),
            space_cache(
                other_device(),
                207,
                other_space(),
                DeviceDirectiveCause::Lifecycle(LifecycleEventKind::SecurityLockSet),
                DeviceDirectiveSource::SpaceConfig,
                2007,
            ),
            space_cache(
                other_device(),
                208,
                other_space(),
                DeviceDirectiveCause::PrimaryRevoked,
                DeviceDirectiveSource::Lifecycle,
                2008,
            ),
            // Cache tệp lệch phạm vi/nguồn/nguyên nhân (chỉ
            // DeletionRequested phát hiệu ứng).
            record_assertion(
                account(),
                other_device(),
                209,
                DeviceDirectiveKind::ClearItemCache,
                DeviceDirectiveScope::Space { space_id: space() },
                DeviceDirectiveCause::ItemDeletion(ItemAuditKind::DeletionRequested),
                DeviceDirectiveSource::ItemDeletion,
                2009,
            ),
            record_assertion(
                account(),
                other_device(),
                210,
                DeviceDirectiveKind::ClearItemCache,
                DeviceDirectiveScope::Item {
                    space_id: space(),
                    item_id: item(),
                },
                DeviceDirectiveCause::ItemDeletion(ItemAuditKind::Restored),
                DeviceDirectiveSource::ItemDeletion,
                2010,
            ),
            record_assertion(
                account(),
                other_device(),
                211,
                DeviceDirectiveKind::ClearItemCache,
                DeviceDirectiveScope::Item {
                    space_id: space(),
                    item_id: item(),
                },
                DeviceDirectiveCause::ItemDeletion(ItemAuditKind::DeletionCompleted),
                DeviceDirectiveSource::Lifecycle,
                2011,
            ),
            // UUID nguồn nil.
            record_assertion(
                account(),
                other_device(),
                212,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                DeviceDirectiveCause::PrimaryRevoked,
                DeviceDirectiveSource::DeviceRegistry,
                0,
            ),
            // directive_id trùng UUID nguồn của cùng sự kiện.
            primary_revoked_wipe(other_device(), 213, 213),
        ];
        for assertion in cases {
            assert_eq!(
                ledger.record_directive(assertion, at(2)).err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
            assert_unchanged(&ledger, generation, tracked);
        }
    }

    #[test]
    fn coalescing_pending_item_under_space_and_space_after_item() {
        let mut ledger = empty_ledger();
        // Item trước, space sau: cả hai mục riêng, ack riêng.
        assert_eq!(
            record_ok(
                &mut ledger,
                item_cache(device(), 100, space(), item(), 1000),
                at(1)
            ),
            1
        );
        assert_eq!(
            record_ok(
                &mut ledger,
                lifecycle_space_cache(
                    device(),
                    101,
                    space(),
                    LifecycleEventKind::MemberDeparted,
                    1001
                ),
                at(2)
            ),
            2
        );
        let (generation, tracked) = (ledger.generation(), ledger.tracked_count());
        // Trùng trục Pending (nguyên nhân/UUID nguồn khác) gộp.
        assert_eq!(
            ledger
                .record_directive(
                    space_cache(
                        device(),
                        102,
                        space(),
                        DeviceDirectiveCause::CacheDisabled,
                        DeviceDirectiveSource::SpaceConfig,
                        1002
                    ),
                    at(3)
                )
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyPending
        );
        // Item khác dưới space Pending cùng thiết bị + space gộp.
        assert_eq!(
            ledger
                .record_directive(
                    item_cache(device(), 103, space(), other_item(), 1003),
                    at(3)
                )
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyPending
        );
        assert_unchanged(&ledger, generation, tracked);
        // Item của space khác / thiết bị khác không gộp.
        assert_eq!(
            record_ok(
                &mut ledger,
                item_cache(device(), 104, other_space(), item(), 1004),
                at(4)
            ),
            3
        );
        assert_eq!(
            record_ok(
                &mut ledger,
                item_cache(other_device(), 105, space(), item(), 1005),
                at(5)
            ),
            4
        );
        // Wipe Pending trùng trục gộp một mục mỗi thiết bị, kể cả
        // nguyên nhân nguồn khác; thiết bị khác ghi riêng.
        assert_eq!(
            record_ok(
                &mut ledger,
                primary_revoked_wipe(device(), 106, 1006),
                at(6)
            ),
            5
        );
        let (generation, tracked) = (ledger.generation(), ledger.tracked_count());
        assert_eq!(
            ledger
                .record_directive(
                    wipe(
                        device(),
                        107,
                        DeviceDirectiveCause::ReceivedVaultDestinationRevoked,
                        DeviceDirectiveSource::VaultTransfer,
                        1007
                    ),
                    at(7)
                )
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyPending
        );
        assert_unchanged(&ledger, generation, tracked);
        assert_eq!(
            record_ok(
                &mut ledger,
                primary_revoked_wipe(other_device(), 108, 1008),
                at(8)
            ),
            6
        );
    }

    #[test]
    fn coalescing_delivered_or_acknowledged_records_new_entry() {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        let (delivered, count, redelivered) = deliver_ok(&mut ledger, device(), at(2));
        assert_eq!((count, redelivered), (1, 0));
        assert_eq!(delivered[0].0, directive(100));
        // Sự kiện mới khi mục cũ Delivered chưa ack: mục riêng,
        // ack mục cũ không bao phủ mục mới.
        assert_eq!(
            record_ok(
                &mut ledger,
                lifecycle_space_cache(
                    device(),
                    101,
                    space(),
                    LifecycleEventKind::CloudLockSet,
                    1001
                ),
                at(3)
            ),
            2
        );
        let (delivered, count, redelivered) = deliver_ok(&mut ledger, device(), at(4));
        assert_eq!((count, redelivered), (2, 1));
        assert_eq!(delivered.len(), 2);
        assert_eq!(
            ack_ok(
                &mut ledger,
                device(),
                100,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                at(5)
            ),
            1
        );
        assert_eq!(ledger.pending_count(device()), 1);
        assert_eq!(
            ack_ok(
                &mut ledger,
                device(),
                101,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                at(6)
            ),
            2
        );
        assert_eq!(ledger.pending_count(device()), 0);
        // Sự kiện mới sau ack: mục mới, không gộp vào mục đã ack.
        assert_eq!(
            record_ok(
                &mut ledger,
                lifecycle_space_cache(
                    device(),
                    102,
                    space(),
                    LifecycleEventKind::MemberDeparted,
                    1002
                ),
                at(7)
            ),
            3
        );
        assert_eq!(ledger.pending_count(device()), 1);
    }

    #[test]
    fn directive_id_reuse_is_conflict_except_exact_pending_retry() {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        // Trình lại exact mọi trục trên mục Pending: AlreadyPending.
        assert_eq!(
            ledger
                .record_directive(primary_revoked_wipe(device(), 100, 1000), at(2))
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyPending
        );
        let (generation, tracked) = (ledger.generation(), ledger.tracked_count());
        // Cùng directive_id, trục/nguồn/nguyên nhân khác: xung đột.
        for assertion in [
            primary_revoked_wipe(other_device(), 100, 1000),
            primary_revoked_wipe(device(), 100, 1001),
            wipe(
                device(),
                100,
                DeviceDirectiveCause::FormerPrimaryDemoted,
                DeviceDirectiveSource::DeviceRegistry,
                1000,
            ),
        ] {
            assert_eq!(
                ledger.record_directive(assertion, at(2)).err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
            assert_unchanged(&ledger, generation, tracked);
        }
        // Sau khi đã giao, trình lại cùng directive_id là xung
        // đột: sự kiện mới phải mang directive_id mới.
        deliver_ok(&mut ledger, device(), at(3));
        assert_eq!(
            ledger
                .record_directive(primary_revoked_wipe(device(), 100, 1000), at(4))
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
    }

    #[test]
    fn cap_exact_blocks_cache_but_not_wipe_or_delivery_ack_purge() {
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_tracked_entries: 2,
            ..policy()
        });
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            item_cache(device(), 101, other_space(), item(), 1001),
            at(2),
        );
        // Đầy exact: cache mới LedgerFull, không mutate.
        let (generation, tracked) = (ledger.generation(), ledger.tracked_count());
        assert_eq!(
            ledger
                .record_directive(
                    lifecycle_space_cache(
                        other_device(),
                        102,
                        other_space(),
                        LifecycleEventKind::CloudLockSet,
                        1002
                    ),
                    at(3)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::LedgerFull)
        );
        assert_unchanged(&ledger, generation, tracked);
        // Gộp trùng khi đầy vẫn AlreadyPending; wipe vẫn ghi được
        // ngoài trần (spam cache không chặn chỉ thị an toàn).
        assert_eq!(
            ledger
                .record_directive(
                    lifecycle_space_cache(
                        device(),
                        103,
                        space(),
                        LifecycleEventKind::MemberDeparted,
                        1003
                    ),
                    at(3)
                )
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyPending
        );
        assert_eq!(
            record_ok(
                &mut ledger,
                primary_revoked_wipe(device(), 104, 1004),
                at(4)
            ),
            3
        );
        assert_eq!(ledger.tracked_count(), 3);
        // Giao/ack/purge vẫn được khi đầy.
        let (_, count, _) = deliver_ok(&mut ledger, device(), at(5));
        assert_eq!(count, 3);
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(6),
        );
        // Acked chưa purge vẫn tính trần: cache mới vẫn đầy.
        assert_eq!(
            ledger
                .record_directive(
                    lifecycle_space_cache(
                        other_device(),
                        105,
                        other_space(),
                        LifecycleEventKind::CloudLockSet,
                        1005
                    ),
                    at(7)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::LedgerFull)
        );
        // Purge sau retention giải phóng đúng một suất cache.
        match ledger
            .purge_acknowledged(purge_assertion(at(106)), at(106))
            .unwrap()
        {
            DeviceDirectiveOutcome::Applied { effects } => assert_eq!(
                effects,
                [DeviceDirectiveEffect::DirectiveEntriesPurged { count: 1 }]
            ),
            _ => panic!("phải purge Applied"),
        }
        assert_eq!(
            record_ok(
                &mut ledger,
                lifecycle_space_cache(
                    other_device(),
                    106,
                    other_space(),
                    LifecycleEventKind::CloudLockSet,
                    1006
                ),
                at(107)
            ),
            4
        );
    }

    #[test]
    fn deliver_order_wipe_first_then_sequence_only_target_device() {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            item_cache(device(), 101, other_space(), item(), 1001),
            at(2),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 102, 1002),
            at(3),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                other_device(),
                103,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1003,
            ),
            at(4),
        );
        let (delivered, count, redelivered) = deliver_ok(&mut ledger, device(), at(5));
        assert_eq!((count, redelivered), (3, 0));
        assert_eq!(
            delivered,
            [
                (
                    directive(102),
                    DeviceDirectiveKind::WipeVault,
                    DeviceDirectiveScope::Vault
                ),
                (
                    directive(100),
                    DeviceDirectiveKind::ClearSpaceCache,
                    DeviceDirectiveScope::Space { space_id: space() }
                ),
                (
                    directive(101),
                    DeviceDirectiveKind::ClearItemCache,
                    DeviceDirectiveScope::Item {
                        space_id: other_space(),
                        item_id: item()
                    }
                ),
            ]
        );
        // Chưa ack: pending_count vẫn đếm cả ba; thiết bị khác
        // không nhận chỉ thị của thiết bị này.
        assert_eq!(ledger.pending_count(device()), 3);
        assert_eq!(ledger.pending_count(other_device()), 1);
        assert_eq!(ledger.pending_count(third_device()), 0);
        let generation = ledger.generation();
        assert_eq!(
            ledger
                .deliver_on_connect(connect_at(third_device(), at(6)), at(6))
                .unwrap(),
            DeviceDirectiveDeliveryOutcome::NoChange
        );
        assert_eq!(ledger.generation(), generation);
        // Giao lại chưa ack: at-least-once, redelivered đủ ba.
        let (delivered, count, redelivered) = deliver_ok(&mut ledger, device(), at(7));
        assert_eq!((count, redelivered), (3, 3));
        assert_eq!(delivered[0].0, directive(102));
        // Tài khoản khác trong khẳng định kết nối: xung đột.
        assert_eq!(
            ledger
                .deliver_on_connect(
                    VerifiedDeviceConnectionAssertion::from_server_verification(
                        other_account(),
                        device(),
                        at(8),
                        at(68),
                    ),
                    at(8)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
    }

    #[test]
    fn ack_flow_mismatch_pending_and_exact_replay() {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        // Ack mục Pending chưa giao: fail-closed.
        assert_eq!(
            ledger
                .acknowledge(
                    ack_assertion(
                        device(),
                        100,
                        DeviceDirectiveKind::WipeVault,
                        DeviceDirectiveScope::Vault,
                        at(2)
                    ),
                    at(2)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        deliver_ok(&mut ledger, device(), at(3));
        let (generation, tracked) = (ledger.generation(), ledger.tracked_count());
        // Ack lệch thiết bị/kind/phạm vi/tài khoản/id không tồn
        // tại đều xung đột generic, không mutate.
        for assertion in [
            ack_assertion(
                other_device(),
                100,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                at(4),
            ),
            ack_assertion(
                device(),
                100,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Vault,
                at(4),
            ),
            ack_assertion(
                device(),
                100,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Space { space_id: space() },
                at(4),
            ),
            ack_assertion(
                device(),
                999,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                at(4),
            ),
            VerifiedDirectiveAckAssertion::from_server_verification(
                other_account(),
                device(),
                directive(100),
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                at(4),
                at(64),
            ),
        ] {
            assert_eq!(
                ledger.acknowledge(assertion, at(4)).err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
            assert_unchanged(&ledger, generation, tracked);
        }
        assert_eq!(
            ack_ok(
                &mut ledger,
                device(),
                100,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                at(5)
            ),
            1
        );
        assert_eq!(ledger.pending_count(device()), 0);
        // Ack lại exact: AlreadyApplied, không hiệu ứng/generation.
        let generation = ledger.generation();
        assert_eq!(
            ledger
                .acknowledge(
                    ack_assertion(
                        device(),
                        100,
                        DeviceDirectiveKind::WipeVault,
                        DeviceDirectiveScope::Vault,
                        at(6)
                    ),
                    at(6)
                )
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyApplied
        );
        assert_eq!(ledger.generation(), generation);
        // Đã ack thì giao lại không còn mục: NoChange.
        assert_eq!(
            ledger
                .deliver_on_connect(connect_at(device(), at(7)), at(7))
                .unwrap(),
            DeviceDirectiveDeliveryOutcome::NoChange
        );
    }

    #[test]
    fn assertion_window_boundaries_for_connect_ack_purge() {
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_assertion_window_seconds: 60,
            ..policy()
        });
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        // Cửa sổ đúng trần, observed_at == now: qua.
        match ledger
            .deliver_on_connect(connect(device(), at(2), at(62)), at(2))
            .unwrap()
        {
            DeviceDirectiveDeliveryOutcome::Delivered { .. } => {}
            _ => panic!("phải Delivered"),
        }
        // valid_until == now (ngoài cửa sổ), observed_at > now,
        // cửa sổ vượt trần: xung đột.
        for (observed, valid, now) in [
            (at(3), at(63), at(63)),
            (at(10), at(70), at(5)),
            (at(3), at(64), at(3)),
            (at(3), at(3), at(3)),
        ] {
            assert_eq!(
                ledger
                    .deliver_on_connect(connect(device(), observed, valid), now)
                    .err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        // Ack cửa sổ vượt trần / ngoài cửa sổ: xung đột; đúng
        // biên valid_until - 1 qua.
        for (observed, valid, now) in [(at(3), at(64), at(3)), (at(3), at(63), at(63))] {
            assert_eq!(
                ledger
                    .acknowledge(
                        VerifiedDirectiveAckAssertion::from_server_verification(
                            account(),
                            device(),
                            directive(100),
                            DeviceDirectiveKind::WipeVault,
                            DeviceDirectiveScope::Vault,
                            observed,
                            valid,
                        ),
                        now
                    )
                    .err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        assert_eq!(
            ledger
                .acknowledge(
                    VerifiedDirectiveAckAssertion::from_server_verification(
                        account(),
                        device(),
                        directive(100),
                        DeviceDirectiveKind::WipeVault,
                        DeviceDirectiveScope::Vault,
                        at(3),
                        at(63),
                    ),
                    at(62)
                )
                .unwrap(),
            DeviceDirectiveOutcome::Applied {
                effects: vec![DeviceDirectiveEffect::DirectiveAcknowledged { sequence: 1 }]
            }
        );
        // Purge cửa sổ vượt trần: xung đột, mục đã ack còn nguyên.
        assert_eq!(
            ledger
                .purge_acknowledged(
                    VerifiedDirectivePurgeAssertion::from_server_verification(
                        account(),
                        at(200),
                        at(261),
                    ),
                    at(200)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        assert_eq!(ledger.tracked_count(), 1);
    }

    #[test]
    fn clock_rollback_blocks_every_write() {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(10),
        );
        let (generation, tracked) = (ledger.generation(), ledger.tracked_count());
        assert_eq!(
            ledger
                .record_directive(primary_revoked_wipe(other_device(), 101, 1001), at(9))
                .err(),
            Some(DeviceDirectiveLedgerError::ClockRollback)
        );
        // Kể cả ghi trùng trục lẽ ra AlreadyPending.
        assert_eq!(
            ledger
                .record_directive(primary_revoked_wipe(device(), 101, 1001), at(9))
                .err(),
            Some(DeviceDirectiveLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger
                .deliver_on_connect(connect_at(device(), at(9)), at(9))
                .err(),
            Some(DeviceDirectiveLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger
                .acknowledge(
                    ack_assertion(
                        device(),
                        100,
                        DeviceDirectiveKind::WipeVault,
                        DeviceDirectiveScope::Vault,
                        at(9)
                    ),
                    at(9)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger
                .purge_acknowledged(purge_assertion(at(9)), at(9))
                .err(),
            Some(DeviceDirectiveLedgerError::ClockRollback)
        );
        assert_unchanged(&ledger, generation, tracked);
        // now bằng mốc sự kiện cuối qua được.
        deliver_ok(&mut ledger, device(), at(10));
    }

    #[test]
    fn purge_only_acknowledged_at_retention_boundary_pending_never() {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                other_device(),
                101,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1001,
            ),
            at(2),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                third_device(),
                102,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1002,
            ),
            at(3),
        );
        deliver_ok(&mut ledger, device(), at(4));
        deliver_ok(&mut ledger, third_device(), at(4));
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            at(5),
        );
        // Trước biên retention (ack 5 + 100): NoChange.
        assert_eq!(
            ledger
                .purge_acknowledged(purge_assertion(at(104)), at(104))
                .unwrap(),
            DeviceDirectiveOutcome::NoChange
        );
        // Đúng biên: purge đúng mục đã ack; mục Pending già và mục
        // Delivered chưa ack không bao giờ purge.
        match ledger
            .purge_acknowledged(purge_assertion(at(105)), at(105))
            .unwrap()
        {
            DeviceDirectiveOutcome::Applied { effects } => assert_eq!(
                effects,
                [DeviceDirectiveEffect::DirectiveEntriesPurged { count: 1 }]
            ),
            _ => panic!("phải purge Applied"),
        }
        assert_eq!(ledger.tracked_count(), 2);
        assert_eq!(ledger.pending_count(other_device()), 1);
        assert_eq!(ledger.pending_count(third_device()), 1);
        // Purge lặp: NoChange. Ack trình lại sau purge: xung đột
        // generic.
        assert_eq!(
            ledger
                .purge_acknowledged(purge_assertion(at(1_000_000)), at(1_000_000))
                .unwrap(),
            DeviceDirectiveOutcome::NoChange
        );
        assert_eq!(
            ledger
                .acknowledge(
                    ack_assertion(
                        device(),
                        100,
                        DeviceDirectiveKind::WipeVault,
                        DeviceDirectiveScope::Vault,
                        at(1_000_001)
                    ),
                    at(1_000_001)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        assert_eq!(ledger.tracked_count(), 2);
    }

    #[test]
    fn purge_retention_overflow_keeps_acknowledged_entry() {
        let start = UnixSeconds::new(i64::MAX - 100);
        let mut ledger = DeviceDirectiveLedger::create_genesis(account(), policy(), start).unwrap();
        let ack_at = UnixSeconds::new(i64::MAX - 10);
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            ack_at,
        );
        match ledger
            .deliver_on_connect(
                connect(device(), ack_at, UnixSeconds::new(i64::MAX)),
                ack_at,
            )
            .unwrap()
        {
            DeviceDirectiveDeliveryOutcome::Delivered { .. } => {}
            _ => panic!("phải Delivered"),
        }
        match ledger
            .acknowledge(
                VerifiedDirectiveAckAssertion::from_server_verification(
                    account(),
                    device(),
                    directive(100),
                    DeviceDirectiveKind::WipeVault,
                    DeviceDirectiveScope::Vault,
                    ack_at,
                    UnixSeconds::new(i64::MAX),
                ),
                ack_at,
            )
            .unwrap()
        {
            DeviceDirectiveOutcome::Applied { .. } => {}
            _ => panic!("phải ack Applied"),
        }
        // acknowledged_at + retention tràn i64: chưa đủ điều
        // kiện, giữ lại fail-closed kể cả ở now cực đại.
        let now = UnixSeconds::new(i64::MAX - 1);
        assert_eq!(
            ledger
                .purge_acknowledged(
                    VerifiedDirectivePurgeAssertion::from_server_verification(
                        account(),
                        now,
                        UnixSeconds::new(i64::MAX),
                    ),
                    now
                )
                .unwrap(),
            DeviceDirectiveOutcome::NoChange
        );
        assert_eq!(ledger.tracked_count(), 1);
    }

    /// Sổ trộn trạng thái: seq1 item Pending, seq2 space Pending
    /// (ghi sau item, hợp lệ), seq3 wipe Delivered, seq4 cache
    /// thiết bị khác Acknowledged.
    fn populated_ledger() -> DeviceDirectiveLedger {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            item_cache(device(), 100, space(), item(), 1000),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                space(),
                LifecycleEventKind::MemberDeparted,
                1001,
            ),
            at(2),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(other_device(), 102, 1002),
            at(3),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                third_device(),
                103,
                other_space(),
                LifecycleEventKind::SecurityLockSet,
                1003,
            ),
            at(4),
        );
        deliver_ok(&mut ledger, other_device(), at(5));
        deliver_ok(&mut ledger, third_device(), at(5));
        ack_ok(
            &mut ledger,
            third_device(),
            103,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space {
                space_id: other_space(),
            },
            at(6),
        );
        ledger
    }

    #[test]
    fn rehydrate_round_trip_then_record_deliver_ack_continue() {
        let ledger = populated_ledger();
        let expected = expected_binding(&ledger);
        let mut restored = DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(restored.generation(), ledger.generation());
        assert_eq!(restored.tracked_count(), 4);
        assert_eq!(restored.pending_count(device()), 2);
        assert_eq!(restored.pending_count(other_device()), 1);
        assert_eq!(restored.pending_count(third_device()), 0);
        // Ghi/giao/ack tiếp qua đủ thứ tự kiểm như thường.
        assert_eq!(
            record_ok(
                &mut restored,
                item_cache(other_device(), 104, space(), other_item(), 1004),
                at(7)
            ),
            5
        );
        let (delivered, count, redelivered) = deliver_ok(&mut restored, device(), at(8));
        assert_eq!((count, redelivered), (2, 0));
        assert_eq!(delivered[0].0, directive(100));
        assert_eq!(delivered[1].0, directive(101));
        assert_eq!(
            ack_ok(
                &mut restored,
                device(),
                101,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                at(9)
            ),
            2
        );
        // Genesis rỗng round-trip.
        let empty = empty_ledger();
        let restored_empty =
            DeviceDirectiveLedger::rehydrate(empty.to_record(), expected_binding(&empty)).unwrap();
        assert_eq!(restored_empty.generation(), 1);
        assert_eq!(restored_empty.tracked_count(), 0);
        // Sau purge khoảng trống sequence đúng bằng purged_count
        // vẫn dựng lại được và sequence không tái dùng.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1001,
            ),
            at(2),
        );
        deliver_ok(&mut ledger, device(), at(3));
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            at(4),
        );
        ledger
            .purge_acknowledged(purge_assertion(at(104)), at(104))
            .unwrap();
        let mut restored =
            DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected_binding(&ledger))
                .unwrap();
        assert_eq!(restored.tracked_count(), 1);
        assert_eq!(
            record_ok(
                &mut restored,
                primary_revoked_wipe(other_device(), 102, 1002),
                at(105)
            ),
            3
        );
    }

    #[test]
    fn rehydrate_tampered_records_fail_closed() {
        let ledger = populated_ledger();
        let binding = expected_binding(&ledger);
        // Hàng rào kỳ vọng lệch: SnapshotMismatch.
        for expected in [
            ExpectedDeviceDirectiveLedgerBinding {
                account_id: other_account(),
                ..binding
            },
            ExpectedDeviceDirectiveLedgerBinding {
                policy: DeviceDirectivePolicy {
                    max_tracked_entries: 9,
                    ..policy()
                },
                ..binding
            },
            ExpectedDeviceDirectiveLedgerBinding {
                generation: binding.generation + 1,
                ..binding
            },
        ] {
            assert_eq!(
                DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected).err(),
                Some(DeviceDirectiveLedgerError::SnapshotMismatch)
            );
        }
        // Chế từng điều kiện nội tại: InvalidRecord. Hàng rào
        // giữ exact trừ ca generation sàn (hàng rào đi theo giá
        // trị chế để sàn là thứ bắt lỗi).
        type TamperCase = (fn(&mut DeviceDirectiveLedgerRecord), Option<u64>);
        let tamper_cases: Vec<TamperCase> = vec![
            // Sequence trùng/lùi.
            (|r| r.entries[1].sequence = 1, None),
            // Sequence vượt last_sequence.
            (|r| r.entries[3].sequence = 99, None),
            // Khoảng trống không khớp purged_count.
            (|r| r.purged_count = 1, None),
            (|r| r.last_sequence = 5, None),
            // directive_id trùng.
            (
                |r| r.entries[1].directive_id = r.entries[0].directive_id,
                None,
            ),
            // UUID nguồn nil / trùng directive_id.
            (|r| r.entries[0].source_operation_uuid = Uuid::nil(), None),
            (
                |r| {
                    r.entries[0].source_operation_uuid = r.entries[0].directive_id.as_uuid();
                },
                None,
            ),
            // Ma trận sai: nguyên nhân không thuộc họ nguồn.
            (
                |r| r.entries[1].cause = DeviceDirectiveCause::CacheDisabled,
                None,
            ),
            // Hai Pending trùng trục gộp: mục item đổi thành trục
            // của mục space Pending.
            (
                |r| {
                    r.entries[0].kind = DeviceDirectiveKind::ClearSpaceCache;
                    r.entries[0].scope = DeviceDirectiveScope::Space { space_id: space() };
                    r.entries[0].cause =
                        DeviceDirectiveCause::Lifecycle(LifecycleEventKind::SecurityLockSet);
                    r.entries[0].source = DeviceDirectiveSource::Lifecycle;
                },
                None,
            ),
            // Item ghi sau space Pending cùng thiết bị + space lẽ
            // ra đã gộp: hoán sequence/mốc của hai mục đầu.
            (
                |r| {
                    r.entries[0].sequence = 2;
                    r.entries[0].enqueued_at = at(2);
                    r.entries[1].sequence = 1;
                    r.entries[1].enqueued_at = at(1);
                    r.entries.swap(0, 1);
                },
                None,
            ),
            // Hai wipe Pending cùng thiết bị: mục cache đã ack
            // chế thành wipe Pending của thiết bị wipe.
            (
                |r| {
                    r.entries[3].device_id = other_device();
                    r.entries[3].kind = DeviceDirectiveKind::WipeVault;
                    r.entries[3].scope = DeviceDirectiveScope::Vault;
                    r.entries[3].cause = DeviceDirectiveCause::PrimaryRevoked;
                    r.entries[3].source = DeviceDirectiveSource::DeviceRegistry;
                    r.entries[3].state = DeviceDirectiveState::Pending;
                    r.entries[3].delivered_count = 0;
                    r.entries[3].last_delivered_at = None;
                    r.entries[3].acknowledged_at = None;
                    r.entries[2].state = DeviceDirectiveState::Pending;
                    r.entries[2].delivered_count = 0;
                    r.entries[2].last_delivered_at = None;
                },
                None,
            ),
            // Trạng thái/mốc bất khả.
            (|r| r.entries[0].delivered_count = 1, None),
            (|r| r.entries[0].last_delivered_at = Some(at(1)), None),
            (|r| r.entries[2].delivered_count = 0, None),
            (|r| r.entries[2].last_delivered_at = None, None),
            (|r| r.entries[3].acknowledged_at = None, None),
            (|r| r.entries[3].acknowledged_at = Some(at(4)), None),
            (|r| r.entries[2].last_delivered_at = Some(at(2)), None),
            (|r| r.entries[0].enqueued_at = at(99), None),
            (|r| r.created_at = at(99), None),
            // Generation dưới sàn lịch sử tối thiểu.
            (|r| r.generation = 2, Some(2)),
        ];
        for (tamper, generation_override) in tamper_cases {
            let mut record = ledger.to_record();
            tamper(&mut record);
            let expected = ExpectedDeviceDirectiveLedgerBinding {
                generation: generation_override.unwrap_or(binding.generation),
                ..binding
            };
            assert_eq!(
                DeviceDirectiveLedger::rehydrate(record, expected).err(),
                Some(DeviceDirectiveLedgerError::InvalidRecord)
            );
        }
        // Genesis chế: rỗng nhưng generation/mốc lệch.
        let empty = empty_ledger();
        for tamper in [
            (|r: &mut DeviceDirectiveLedgerRecord| r.generation = 2) as fn(&mut _),
            |r: &mut DeviceDirectiveLedgerRecord| r.last_event_at = at(1),
            |r: &mut DeviceDirectiveLedgerRecord| r.purged_count = 1,
        ] {
            let mut record = empty.to_record();
            tamper(&mut record);
            let expected = ExpectedDeviceDirectiveLedgerBinding {
                generation: record.generation,
                ..expected_binding(&empty)
            };
            assert_eq!(
                DeviceDirectiveLedger::rehydrate(record, expected).err(),
                Some(DeviceDirectiveLedgerError::InvalidRecord)
            );
        }
    }

    #[test]
    fn rehydrate_cap_non_wipe_and_snapshot_mismatch_precedes_cap() {
        // Trần 1 với hai mục cache: vượt trần lưu kèm là
        // InvalidRecord sau khi hàng rào khớp exact.
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_tracked_entries: 2,
            ..policy()
        });
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                other_device(),
                101,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1001,
            ),
            at(2),
        );
        let shrunk_policy = DeviceDirectivePolicy {
            max_tracked_entries: 1,
            ..policy()
        };
        let mut record = ledger.to_record();
        record.policy = shrunk_policy;
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(
                record,
                ExpectedDeviceDirectiveLedgerBinding {
                    account_id: account(),
                    policy: shrunk_policy,
                    generation: ledger.generation(),
                }
            )
            .err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );
        // Hàng rào lệch vẫn SnapshotMismatch trước kiểm trần.
        let mut record = ledger.to_record();
        record.policy = shrunk_policy;
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(
                record,
                ExpectedDeviceDirectiveLedgerBinding {
                    account_id: account(),
                    policy: shrunk_policy,
                    generation: ledger.generation() + 1,
                }
            )
            .err(),
            Some(DeviceDirectiveLedgerError::SnapshotMismatch)
        );
        // Wipe ngoài trần hợp lệ ở dựng lại: trần 1, một cache +
        // hai wipe hai thiết bị.
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_tracked_entries: 1,
            ..policy()
        });
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 101, 1001),
            at(2),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(other_device(), 102, 1002),
            at(3),
        );
        let restored =
            DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected_binding(&ledger))
                .unwrap();
        assert_eq!(restored.tracked_count(), 3);
    }

    #[test]
    fn generation_overflow_fails_closed_without_mutation() {
        // Bản ghi generation cực đại nhưng sàn lịch sử khả thi:
        // dựng lại được (giao lại nhiều lần không trần), mọi ghi
        // thật sau đó tràn checked, không mutate dở.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        let mut record = ledger.to_record();
        record.generation = u64::MAX;
        let mut restored = DeviceDirectiveLedger::rehydrate(
            record,
            ExpectedDeviceDirectiveLedgerBinding {
                account_id: account(),
                policy: policy(),
                generation: u64::MAX,
            },
        )
        .unwrap();
        assert_eq!(
            restored
                .record_directive(primary_revoked_wipe(other_device(), 101, 1001), at(2))
                .err(),
            Some(DeviceDirectiveLedgerError::Overflow)
        );
        assert_eq!(
            restored
                .deliver_on_connect(connect_at(device(), at(2)), at(2))
                .err(),
            Some(DeviceDirectiveLedgerError::Overflow)
        );
        assert_unchanged(&restored, u64::MAX, 1);
        assert_eq!(restored.pending_count(device()), 1);
    }

    #[test]
    fn mixed_chain_model_to_exact_cap() {
        // Chuỗi trộn nhiều họ/thiết bị đối chiếu model độc lập:
        // model giữ (thiết bị -> tập directive_id chưa ack, số
        // mục tracked, generation) tính tay theo từng bước đóng.
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_tracked_entries: 3,
            ..policy()
        });
        let mut model_pending: HashMap<DeviceId, HashSet<u128>> = HashMap::new();
        let mut model_generation: u64 = 1;
        let mut model_tracked: u64 = 0;
        let check = |ledger: &DeviceDirectiveLedger,
                     model_pending: &HashMap<DeviceId, HashSet<u128>>,
                     generation: u64,
                     tracked: u64| {
            assert_eq!(ledger.generation(), generation);
            assert_eq!(ledger.tracked_count(), tracked);
            for dev in [device(), other_device(), third_device()] {
                let expected =
                    u64::try_from(model_pending.get(&dev).map_or(0, HashSet::len)).unwrap();
                assert_eq!(ledger.pending_count(dev), expected);
            }
        };
        // 1) Cache space cho device, item cho other, cache space
        // khác cho third: đầy exact trần 3.
        for (assertion, dev, raw) in [
            (
                lifecycle_space_cache(
                    device(),
                    100,
                    space(),
                    LifecycleEventKind::SecurityLockSet,
                    1000,
                ),
                device(),
                100_u128,
            ),
            (
                item_cache(other_device(), 101, space(), item(), 1001),
                other_device(),
                101,
            ),
            (
                space_cache(
                    third_device(),
                    102,
                    other_space(),
                    DeviceDirectiveCause::CacheDisabled,
                    DeviceDirectiveSource::SpaceConfig,
                    1002,
                ),
                third_device(),
                102,
            ),
        ] {
            record_ok(&mut ledger, assertion, at(1));
            model_pending.entry(dev).or_default().insert(raw);
            model_generation += 1;
            model_tracked += 1;
            check(&ledger, &model_pending, model_generation, model_tracked);
        }
        // 2) Đầy exact: cache mới bị chặn, wipe vẫn vào ngoài
        // trần cho cả ba thiết bị.
        assert_eq!(
            ledger
                .record_directive(
                    item_cache(device(), 103, other_space(), item(), 1003),
                    at(2)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::LedgerFull)
        );
        check(&ledger, &model_pending, model_generation, model_tracked);
        for (dev, raw) in [
            (device(), 104_u128),
            (other_device(), 105),
            (third_device(), 106),
        ] {
            record_ok(
                &mut ledger,
                primary_revoked_wipe(dev, raw, 1000 + raw),
                at(2),
            );
            model_pending.entry(dev).or_default().insert(raw);
            model_generation += 1;
            model_tracked += 1;
            check(&ledger, &model_pending, model_generation, model_tracked);
        }
        // 3) Giao + ack từng thiết bị: pending model rút đúng
        // mục đã ack, generation tăng đúng một mỗi ghi thật.
        for (round, (dev, cache_raw, cache_kind, cache_scope, wipe_raw)) in [
            (
                device(),
                100_u128,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                104_u128,
            ),
            (
                other_device(),
                101,
                DeviceDirectiveKind::ClearItemCache,
                DeviceDirectiveScope::Item {
                    space_id: space(),
                    item_id: item(),
                },
                105,
            ),
            (
                third_device(),
                102,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space {
                    space_id: other_space(),
                },
                106,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let deliver_at = at(3 + i64::try_from(round).unwrap() * 2);
            let ack_at = at(4 + i64::try_from(round).unwrap() * 2);
            let (delivered, count, redelivered) = deliver_ok(&mut ledger, dev, deliver_at);
            assert_eq!((count, redelivered), (2, 0));
            assert_eq!(delivered[0].0, directive(wipe_raw));
            model_generation += 1;
            check(&ledger, &model_pending, model_generation, model_tracked);
            ack_ok(
                &mut ledger,
                dev,
                wipe_raw,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                ack_at,
            );
            model_pending.get_mut(&dev).unwrap().remove(&wipe_raw);
            model_generation += 1;
            check(&ledger, &model_pending, model_generation, model_tracked);
            ack_ok(&mut ledger, dev, cache_raw, cache_kind, cache_scope, ack_at);
            model_pending.get_mut(&dev).unwrap().remove(&cache_raw);
            model_generation += 1;
            check(&ledger, &model_pending, model_generation, model_tracked);
        }
        // 4) Purge toàn bộ đã ack sau retention: sổ rỗng tracked,
        // sequence không tái dùng ở ghi kế tiếp.
        match ledger
            .purge_acknowledged(purge_assertion(at(108)), at(108))
            .unwrap()
        {
            DeviceDirectiveOutcome::Applied { effects } => assert_eq!(
                effects,
                [DeviceDirectiveEffect::DirectiveEntriesPurged { count: 6 }]
            ),
            _ => panic!("phải purge Applied"),
        }
        model_generation += 1;
        model_tracked = 0;
        check(&ledger, &model_pending, model_generation, model_tracked);
        assert_eq!(
            record_ok(
                &mut ledger,
                lifecycle_space_cache(
                    device(),
                    107,
                    space(),
                    LifecycleEventKind::MemberDeparted,
                    1007
                ),
                at(109)
            ),
            7
        );
    }

    #[test]
    fn debug_redacts_every_public_type_and_public_code_is_unique() {
        let ledger = populated_ledger();
        let rendered = [
            format!("{:?}", ledger),
            format!("{:?}", ledger.policy()),
            format!("{:?}", DeviceDirectiveKind::WipeVault),
            format!(
                "{:?}",
                DeviceDirectiveScope::Item {
                    space_id: space(),
                    item_id: item()
                }
            ),
            format!("{:?}", DeviceDirectiveSource::Lifecycle),
            format!(
                "{:?}",
                DeviceDirectiveCause::Lifecycle(LifecycleEventKind::SecurityLockSet)
            ),
            format!("{:?}", DeviceDirectiveState::Pending),
            format!("{:?}", primary_revoked_wipe(device(), 100, 1000)),
            format!("{:?}", connect_at(device(), at(1))),
            format!(
                "{:?}",
                ack_assertion(
                    device(),
                    100,
                    DeviceDirectiveKind::WipeVault,
                    DeviceDirectiveScope::Vault,
                    at(1)
                )
            ),
            format!("{:?}", purge_assertion(at(1))),
            format!(
                "{:?}",
                DeviceDirectiveEffect::DirectiveRecorded { sequence: 1 }
            ),
            format!("{:?}", DeviceDirectiveOutcome::AlreadyPending),
            format!("{:?}", DeviceDirectiveDeliveryOutcome::NoChange),
            format!("{:?}", expected_binding(&ledger)),
            format!("{:?}", ledger.to_record()),
            format!("{:?}", ledger.to_record().entries[0]),
        ];
        for text in &rendered {
            assert!(text.ends_with("(..)"), "Debug phải che: {text}");
            assert!(!text.contains(&account().to_string()), "{text}");
            assert!(!text.contains(&device().to_string()), "{text}");
            assert!(!text.contains(&space().to_string()), "{text}");
            assert!(!text.contains(&item().to_string()), "{text}");
        }
        // Tóm tắt giao cũng che.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        match ledger
            .deliver_on_connect(connect_at(device(), at(2)), at(2))
            .unwrap()
        {
            DeviceDirectiveDeliveryOutcome::Delivered { directives, .. } => {
                assert_eq!(
                    format!("{:?}", directives[0]),
                    "DeliveredDirectiveSummary(..)"
                );
            }
            _ => panic!("phải Delivered"),
        }
        for error in [
            DeviceDirectiveLedgerError::InvalidPolicy,
            DeviceDirectiveLedgerError::ClockRollback,
            DeviceDirectiveLedgerError::DirectiveConflict,
            DeviceDirectiveLedgerError::LedgerFull,
            DeviceDirectiveLedgerError::Overflow,
            DeviceDirectiveLedgerError::SnapshotMismatch,
            DeviceDirectiveLedgerError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "device.directive_not_available");
            assert_eq!(format!("{error}"), "device directive not available");
            assert_eq!(format!("{error:?}"), "DeviceDirectiveLedgerError(..)");
        }
    }

    /// PoC Security: bản ghi chế lịch sử giao bất khả trên cùng
    /// một thiết bị (giao là giao mọi mục chưa ack của thiết bị
    /// đó) và mốc `last_event_at` đầu độc đồng hồ phải fail-closed
    /// khi dựng lại, kể cả khi hàng rào kỳ vọng đi theo giá trị
    /// chế. Dữ liệu giả.
    #[test]
    fn security_poc_rehydrate_impossible_delivery_history_same_device() {
        // (a) Mục Pending ghi trước mục Delivered cùng thiết bị:
        // lần giao mục sau lẽ ra đã giao cả mục trước.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                other_space(),
                LifecycleEventKind::SecurityLockSet,
                1001,
            ),
            at(2),
        );
        deliver_ok(&mut ledger, device(), at(3));
        let mut record = ledger.to_record();
        record.entries[0].state = DeviceDirectiveState::Pending;
        record.entries[0].delivered_count = 0;
        record.entries[0].last_delivered_at = None;
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected_binding(&ledger)).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );

        // (b) Mục Pending ghi (theo mốc chế) trước lần giao cuối
        // của thiết bị: lần giao đó lẽ ra đã giao cả mục này.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(10));
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                other_space(),
                LifecycleEventKind::SecurityLockSet,
                1001,
            ),
            at(10),
        );
        // Đối chứng hợp lệ: ghi cùng mốc với lần giao cuối (ghi
        // sau giao trong cùng giây) dựng lại được.
        assert!(
            DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected_binding(&ledger)).is_ok()
        );
        let mut record = ledger.to_record();
        record.entries[1].enqueued_at = at(5);
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected_binding(&ledger)).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );

        // (c) Mục Delivered ghi trước có delivered_count nhỏ hơn
        // mục ghi sau cùng thiết bị: mọi lần giao mục sau đều
        // giao lại mục trước chưa ack.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                other_space(),
                LifecycleEventKind::SecurityLockSet,
                1001,
            ),
            at(2),
        );
        deliver_ok(&mut ledger, device(), at(3));
        let mut record = ledger.to_record();
        record.entries[1].delivered_count = 5;
        record.generation = 8;
        let expected = ExpectedDeviceDirectiveLedgerBinding {
            generation: 8,
            ..expected_binding(&ledger)
        };
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );

        // (d) Mục Delivered ghi trước có last_delivered_at sớm
        // hơn mục ghi sau cùng thiết bị.
        let mut record = ledger.to_record();
        record.entries[1].last_delivered_at = Some(at(9));
        record.last_event_at = at(9);
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected_binding(&ledger)).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );

        // (e) last_event_at chế vọt tương lai khi chưa purge mục
        // nào: đầu độc hàng rào đồng hồ, mọi ghi thật sau đó đều
        // ClockRollback.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        let mut record = ledger.to_record();
        record.last_event_at = at(9999);
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected_binding(&ledger)).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );

        // (f) Sàn generation: hai cửa sổ giao rời nhau (mục đã
        // ack xong trước khi mục sau được ghi) cộng dồn số lần
        // giao tối thiểu, không chỉ lấy max theo thiết bị.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(2));
        deliver_ok(&mut ledger, device(), at(3));
        deliver_ok(&mut ledger, device(), at(4));
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(10),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                other_space(),
                LifecycleEventKind::SecurityLockSet,
                1001,
            ),
            at(20),
        );
        deliver_ok(&mut ledger, device(), at(21));
        deliver_ok(&mut ledger, device(), at(22));
        deliver_ok(&mut ledger, device(), at(23));
        assert_eq!(ledger.generation(), 10);
        let mut record = ledger.to_record();
        record.generation = 7;
        let expected = ExpectedDeviceDirectiveLedgerBinding {
            generation: 7,
            ..expected_binding(&ledger)
        };
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );

        // Đối chứng hợp lệ: đã purge thì last_event_at là mốc
        // purge, sau mọi mốc mục còn lại, vẫn dựng lại được.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(2));
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(3),
        );
        assert!(matches!(
            ledger.purge_acknowledged(purge_assertion(at(200)), at(200)),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
        assert!(
            DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected_binding(&ledger)).is_ok()
        );
    }

    /// PoC Security: UUID không tái dùng chéo không gian định
    /// danh trong các mục đã tracked (directive_id của mục này =
    /// UUID nguồn của mục kia và ngược lại, hoặc trùng
    /// account/device/space/item) phải bị từ chối ở ghi lẫn dựng
    /// lại; fan-out cùng UUID nguồn sang thiết bị khác vẫn hợp
    /// lệ. Dữ liệu giả.
    #[test]
    fn security_poc_cross_uuid_reuse_tracked_entries() {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        let generation = ledger.generation();
        // directive_id trùng UUID nguồn đã tracked.
        assert_eq!(
            ledger
                .record_directive(
                    lifecycle_space_cache(
                        device(),
                        1000,
                        space(),
                        LifecycleEventKind::SecurityLockSet,
                        1001,
                    ),
                    at(2),
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        // UUID nguồn trùng directive_id đã tracked.
        assert_eq!(
            ledger
                .record_directive(
                    lifecycle_space_cache(
                        device(),
                        101,
                        space(),
                        LifecycleEventKind::SecurityLockSet,
                        100,
                    ),
                    at(2),
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        // UUID nguồn trùng account_id / directive_id trùng
        // device_id của chính sự kiện.
        assert_eq!(
            ledger
                .record_directive(
                    lifecycle_space_cache(
                        device(),
                        102,
                        space(),
                        LifecycleEventKind::SecurityLockSet,
                        1,
                    ),
                    at(2),
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        assert_eq!(
            ledger
                .record_directive(primary_revoked_wipe(other_device(), 11, 1002), at(2))
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        assert_unchanged(&ledger, generation, 1);
        // Đối chứng hợp lệ: cùng UUID nguồn fan-out thiết bị khác.
        record_ok(
            &mut ledger,
            primary_revoked_wipe(other_device(), 103, 1000),
            at(2),
        );
        // Dựng lại bản ghi chế UUID chéo.
        let mut record = ledger.to_record();
        record.entries[1].source_operation_uuid = record.entries[0].directive_id.as_uuid();
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected_binding(&ledger)).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );
    }

    /// PoC Security: phát lại đúng tuple nguồn (họ nguồn + UUID
    /// nguồn + thiết bị + kind + phạm vi) sau khi mục đã giao/ack
    /// là tái tiêu thụ một hiệu ứng nguồn đã tiêu thụ (ví dụ wipe
    /// cũ phát lại cho máy đã đăng ký lại) — phải xung đột; khi
    /// mục còn Pending thì gộp trùng AlreadyPending như brief,
    /// fan-out thiết bị khác vẫn hợp lệ. Dữ liệu giả.
    #[test]
    fn security_poc_source_tuple_replay_after_delivery_or_ack() {
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        // Đối chứng: còn Pending, cùng tuple nguồn gộp trùng.
        assert!(matches!(
            ledger.record_directive(primary_revoked_wipe(device(), 101, 1000), at(1)),
            Ok(DeviceDirectiveOutcome::AlreadyPending)
        ));
        deliver_ok(&mut ledger, device(), at(2));
        let generation = ledger.generation();
        assert_eq!(
            ledger
                .record_directive(primary_revoked_wipe(device(), 102, 1000), at(3))
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            at(4),
        );
        assert_eq!(
            ledger
                .record_directive(primary_revoked_wipe(device(), 103, 1000), at(5))
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        assert_eq!(ledger.tracked_count(), 1);
        assert_eq!(ledger.generation(), generation + 1);
        // Đối chứng hợp lệ: cùng UUID nguồn, thiết bị khác.
        record_ok(
            &mut ledger,
            primary_revoked_wipe(other_device(), 104, 1000),
            at(5),
        );
        // Dựng lại bản ghi chế hai mục cùng tuple nguồn.
        let mut record = ledger.to_record();
        record.entries[1].device_id = device();
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected_binding(&ledger)).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );
    }

    /// PoC Security (khóa trục đã săn, không lỗ): ack tráo thiết
    /// bị/kind/phạm vi, ack trước giao và ack phát lại sau purge
    /// đều xung đột generic; spam cache lấp trần không chặn wipe;
    /// gộp trùng không nuốt sự kiện sau giao/ack; giao chỉ đúng
    /// thiết bị đích. Dữ liệu giả.
    #[test]
    fn security_poc_ack_swap_spam_cap_and_coalescing_axes_hold() {
        // Ack tráo/trước giao/sau purge.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        assert_eq!(
            ledger
                .acknowledge(
                    ack_assertion(
                        device(),
                        100,
                        DeviceDirectiveKind::WipeVault,
                        DeviceDirectiveScope::Vault,
                        at(2),
                    ),
                    at(2),
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        let (directives, _, _) = deliver_ok(&mut ledger, device(), at(2));
        assert_eq!(directives.len(), 1);
        // Giao cho thiết bị khác: NoChange, không lộ mục.
        assert!(matches!(
            ledger.deliver_on_connect(connect_at(other_device(), at(2)), at(2)),
            Ok(DeviceDirectiveDeliveryOutcome::NoChange)
        ));
        for assertion in [
            ack_assertion(
                other_device(),
                100,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                at(3),
            ),
            ack_assertion(
                device(),
                100,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                at(3),
            ),
            ack_assertion(
                device(),
                999,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                at(3),
            ),
        ] {
            assert_eq!(
                ledger.acknowledge(assertion, at(3)).err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            at(3),
        );
        assert!(matches!(
            ledger.purge_acknowledged(purge_assertion(at(200)), at(200)),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
        assert_eq!(
            ledger
                .acknowledge(
                    ack_assertion(
                        device(),
                        100,
                        DeviceDirectiveKind::WipeVault,
                        DeviceDirectiveScope::Vault,
                        at(201),
                    ),
                    at(201),
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );

        // Spam cache lấp trần exact: cache mới LedgerFull, wipe
        // vẫn ghi/giao/ack được, wipe Pending trùng gộp một mục.
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_tracked_entries: 1,
            ..policy()
        });
        record_ok(
            &mut ledger,
            item_cache(device(), 100, space(), item(), 1000),
            at(1),
        );
        assert_eq!(
            ledger
                .record_directive(
                    item_cache(device(), 101, space(), other_item(), 1001),
                    at(2)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::LedgerFull)
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 102, 1002),
            at(2),
        );
        assert!(matches!(
            ledger.record_directive(primary_revoked_wipe(device(), 103, 1003), at(2)),
            Ok(DeviceDirectiveOutcome::AlreadyPending)
        ));
        assert_eq!(ledger.pending_count(device()), 2);

        // Gộp trùng không nuốt sự kiện sau giao/ack: item dưới
        // space Pending gộp, nhưng item mới sau khi space đã giao
        // (và sau ack) ghi mục riêng.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::MemberDeparted,
                1000,
            ),
            at(1),
        );
        assert!(matches!(
            ledger.record_directive(item_cache(device(), 101, space(), item(), 1001), at(2)),
            Ok(DeviceDirectiveOutcome::AlreadyPending)
        ));
        deliver_ok(&mut ledger, device(), at(3));
        record_ok(
            &mut ledger,
            item_cache(device(), 102, space(), item(), 1002),
            at(4),
        );
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(5),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                103,
                space(),
                LifecycleEventKind::MemberDeparted,
                1003,
            ),
            at(6),
        );
        assert_eq!(ledger.tracked_count(), 3);
        assert_eq!(ledger.pending_count(device()), 2);
    }

    // --- QA biên độc lập DeviceDirectiveLedger (dữ liệu giả). ---

    #[test]
    fn qa_matrix_exhaustive_record_and_rehydrate_both_directions() {
        use DeviceDirectiveCause as Cause;
        use DeviceDirectiveKind as Kind;
        use DeviceDirectiveScope as Scope;
        use DeviceDirectiveSource as Source;
        let kinds = [Kind::WipeVault, Kind::ClearSpaceCache, Kind::ClearItemCache];
        let scopes = [
            Scope::Vault,
            Scope::Space { space_id: space() },
            Scope::Item {
                space_id: space(),
                item_id: item(),
            },
        ];
        let sources = [
            Source::DeviceRegistry,
            Source::VaultTransfer,
            Source::Lifecycle,
            Source::SpaceConfig,
            Source::ItemDeletion,
        ];
        let mut causes = vec![
            Cause::PrimaryRevoked,
            Cause::FormerPrimaryDemoted,
            Cause::ReceivedVaultDestinationRevoked,
            Cause::ReceivedVaultTransferCancelled,
            Cause::ReceivedVaultTransferExpired,
            Cause::CacheDisabled,
        ];
        for kind in [
            LifecycleEventKind::DeleteRequested,
            LifecycleEventKind::SpaceRecovered,
            LifecycleEventKind::ProviderDeletionStarted,
            LifecycleEventKind::ProviderDeletionProgress,
            LifecycleEventKind::ProviderDeletionFailed,
            LifecycleEventKind::SpaceDeleted,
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
            causes.push(Cause::Lifecycle(kind));
        }
        for kind in [
            ItemAuditKind::DeletionRequested,
            ItemAuditKind::Restored,
            ItemAuditKind::ProviderDeletionStarted,
            ItemAuditKind::ProviderDeletionProgress,
            ItemAuditKind::ProviderDeletionFailed,
            ItemAuditKind::DeletionCompleted,
        ] {
            causes.push(Cause::ItemDeletion(kind));
        }
        // Bảng hợp lệ độc lập theo brief: 3 wipe + 12 vòng đời +
        // tắt bộ đệm + 1 tệp = 17 tổ hợp.
        let valid = |kind: Kind, scope: Scope, source: Source, cause: Cause| match (
            kind, scope, source, cause,
        ) {
            (
                Kind::WipeVault,
                Scope::Vault,
                Source::DeviceRegistry,
                Cause::PrimaryRevoked | Cause::FormerPrimaryDemoted,
            )
            | (
                Kind::WipeVault,
                Scope::Vault,
                Source::VaultTransfer,
                Cause::ReceivedVaultDestinationRevoked
                | Cause::ReceivedVaultTransferCancelled
                | Cause::ReceivedVaultTransferExpired,
            )
            | (
                Kind::ClearSpaceCache,
                Scope::Space { .. },
                Source::SpaceConfig,
                Cause::CacheDisabled,
            )
            | (
                Kind::ClearItemCache,
                Scope::Item { .. },
                Source::ItemDeletion,
                Cause::ItemDeletion(ItemAuditKind::DeletionRequested),
            ) => true,
            (
                Kind::ClearSpaceCache,
                Scope::Space { .. },
                Source::Lifecycle,
                Cause::Lifecycle(lifecycle_kind),
            ) => matches!(
                lifecycle_kind,
                LifecycleEventKind::DeleteRequested
                    | LifecycleEventKind::AccountClosedDeletingSpace
                    | LifecycleEventKind::SpaceRecovered
                    | LifecycleEventKind::ProviderDeletionStarted
                    | LifecycleEventKind::TransferTimedOut
                    | LifecycleEventKind::SpaceDeleted
                    | LifecycleEventKind::TransferCommitted
                    | LifecycleEventKind::AccountClosureTransferStarted
                    | LifecycleEventKind::SpaceExpiredAccessCeased
                    | LifecycleEventKind::SecurityLockSet
                    | LifecycleEventKind::CloudLockSet
                    | LifecycleEventKind::MemberDeparted
            ),
            _ => false,
        };
        let mut valid_count = 0_u64;
        let mut total = 0_u64;
        for kind in kinds {
            for scope in scopes {
                for source in sources {
                    for cause in &causes {
                        total += 1;
                        let expected_valid = valid(kind, scope, source, *cause);
                        valid_count += u64::from(expected_valid);
                        // Chiều ghi.
                        let mut ledger = empty_ledger();
                        let result = ledger.record_directive(
                            record_assertion(
                                account(),
                                device(),
                                100,
                                kind,
                                scope,
                                *cause,
                                source,
                                1000,
                            ),
                            at(1),
                        );
                        // Chiều dựng lại: bản ghi một mục Pending.
                        let record = DeviceDirectiveLedgerRecord {
                            account_id: account(),
                            policy: policy(),
                            generation: 2,
                            created_at: at(0),
                            last_event_at: at(1),
                            last_sequence: 1,
                            purged_count: 0,
                            entries: vec![DeviceDirectiveEntryRecord {
                                sequence: 1,
                                directive_id: directive(100),
                                device_id: device(),
                                kind,
                                scope,
                                cause: *cause,
                                source,
                                source_operation_uuid: source_uuid(1000),
                                enqueued_at: at(1),
                                state: DeviceDirectiveState::Pending,
                                delivered_count: 0,
                                last_delivered_at: None,
                                acknowledged_at: None,
                            }],
                        };
                        let restored = DeviceDirectiveLedger::rehydrate(
                            record,
                            ExpectedDeviceDirectiveLedgerBinding {
                                account_id: account(),
                                policy: policy(),
                                generation: 2,
                            },
                        );
                        if expected_valid {
                            assert!(matches!(result, Ok(DeviceDirectiveOutcome::Applied { .. })));
                            assert_unchanged(&ledger, 2, 1);
                            let restored = restored.unwrap();
                            assert_eq!(restored.tracked_count(), 1);
                            assert_eq!(restored.pending_count(device()), 1);
                        } else {
                            assert_eq!(
                                result.err(),
                                Some(DeviceDirectiveLedgerError::DirectiveConflict)
                            );
                            assert_unchanged(&ledger, 1, 0);
                            assert_eq!(
                                restored.err(),
                                Some(DeviceDirectiveLedgerError::InvalidRecord)
                            );
                        }
                    }
                }
            }
        }
        assert_eq!(total, 3 * 3 * 5 * 39);
        assert_eq!(valid_count, 19);
    }

    #[test]
    fn qa_coalescing_state_kind_cross_matrix() {
        // Trục theo kind: (kind, scope, khẳng định gốc, khẳng
        // định trùng trục nguyên nhân/UUID nguồn khác).
        type AxisCase = (
            DeviceDirectiveKind,
            DeviceDirectiveScope,
            fn(u128, u128) -> VerifiedDeviceDirectiveAssertion,
            fn(u128, u128) -> VerifiedDeviceDirectiveAssertion,
        );
        let axes: [AxisCase; 3] = [
            (
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                |d, s| primary_revoked_wipe(device(), d, s),
                |d, s| {
                    wipe(
                        device(),
                        d,
                        DeviceDirectiveCause::FormerPrimaryDemoted,
                        DeviceDirectiveSource::DeviceRegistry,
                        s,
                    )
                },
            ),
            (
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                |d, s| {
                    lifecycle_space_cache(
                        device(),
                        d,
                        space(),
                        LifecycleEventKind::SecurityLockSet,
                        s,
                    )
                },
                |d, s| {
                    space_cache(
                        device(),
                        d,
                        space(),
                        DeviceDirectiveCause::CacheDisabled,
                        DeviceDirectiveSource::SpaceConfig,
                        s,
                    )
                },
            ),
            (
                DeviceDirectiveKind::ClearItemCache,
                DeviceDirectiveScope::Item {
                    space_id: space(),
                    item_id: item(),
                },
                |d, s| item_cache(device(), d, space(), item(), s),
                |d, s| item_cache(device(), d, space(), item(), s),
            ),
        ];
        for (kind, scope, first, second) in axes {
            for state in [
                DeviceDirectiveState::Pending,
                DeviceDirectiveState::Delivered,
                DeviceDirectiveState::Acknowledged,
            ] {
                let mut ledger = empty_ledger();
                record_ok(&mut ledger, first(100, 1000), at(1));
                if state != DeviceDirectiveState::Pending {
                    deliver_ok(&mut ledger, device(), at(2));
                }
                if state == DeviceDirectiveState::Acknowledged {
                    ack_ok(&mut ledger, device(), 100, kind, scope, at(3));
                }
                let generation = ledger.generation();
                let outcome = ledger.record_directive(second(101, 1001), at(4)).unwrap();
                if state == DeviceDirectiveState::Pending {
                    assert_eq!(outcome, DeviceDirectiveOutcome::AlreadyPending);
                    assert_unchanged(&ledger, generation, 1);
                    assert_eq!(ledger.pending_count(device()), 1);
                } else {
                    // Đã giao/ack không gộp: mục riêng, ack cũ
                    // không bao phủ sự kiện mới.
                    assert!(matches!(outcome, DeviceDirectiveOutcome::Applied { .. }));
                    assert_unchanged(&ledger, generation + 1, 2);
                    let expected_pending = if state == DeviceDirectiveState::Delivered {
                        2
                    } else {
                        1
                    };
                    assert_eq!(ledger.pending_count(device()), expected_pending);
                }
            }
        }
        // Item dưới space theo trạng thái của mục space: chỉ
        // Pending mới gộp.
        for state in [
            DeviceDirectiveState::Pending,
            DeviceDirectiveState::Delivered,
            DeviceDirectiveState::Acknowledged,
        ] {
            let mut ledger = empty_ledger();
            record_ok(
                &mut ledger,
                lifecycle_space_cache(
                    device(),
                    100,
                    space(),
                    LifecycleEventKind::MemberDeparted,
                    1000,
                ),
                at(1),
            );
            if state != DeviceDirectiveState::Pending {
                deliver_ok(&mut ledger, device(), at(2));
            }
            if state == DeviceDirectiveState::Acknowledged {
                ack_ok(
                    &mut ledger,
                    device(),
                    100,
                    DeviceDirectiveKind::ClearSpaceCache,
                    DeviceDirectiveScope::Space { space_id: space() },
                    at(3),
                );
            }
            let outcome = ledger
                .record_directive(item_cache(device(), 101, space(), item(), 1001), at(4))
                .unwrap();
            if state == DeviceDirectiveState::Pending {
                assert_eq!(outcome, DeviceDirectiveOutcome::AlreadyPending);
                assert_eq!(ledger.tracked_count(), 1);
            } else {
                assert!(matches!(outcome, DeviceDirectiveOutcome::Applied { .. }));
                assert_eq!(ledger.tracked_count(), 2);
            }
        }
        // Space sau item ghi mục mới ở mọi trạng thái của item.
        for state in [
            DeviceDirectiveState::Pending,
            DeviceDirectiveState::Delivered,
            DeviceDirectiveState::Acknowledged,
        ] {
            let mut ledger = empty_ledger();
            record_ok(
                &mut ledger,
                item_cache(device(), 100, space(), item(), 1000),
                at(1),
            );
            if state != DeviceDirectiveState::Pending {
                deliver_ok(&mut ledger, device(), at(2));
            }
            if state == DeviceDirectiveState::Acknowledged {
                ack_ok(
                    &mut ledger,
                    device(),
                    100,
                    DeviceDirectiveKind::ClearItemCache,
                    DeviceDirectiveScope::Item {
                        space_id: space(),
                        item_id: item(),
                    },
                    at(3),
                );
            }
            assert_eq!(
                record_ok(
                    &mut ledger,
                    lifecycle_space_cache(
                        device(),
                        101,
                        space(),
                        LifecycleEventKind::MemberDeparted,
                        1001
                    ),
                    at(4)
                ),
                2
            );
        }
        // Trục kề không gộp: item khác cùng space, space khác,
        // wipe thiết bị khác khi mục gốc còn Pending.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            item_cache(device(), 100, space(), item(), 1000),
            at(1),
        );
        assert_eq!(
            record_ok(
                &mut ledger,
                item_cache(device(), 101, space(), other_item(), 1001),
                at(2)
            ),
            2
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 102, 1002),
            at(3),
        );
        assert_eq!(
            record_ok(
                &mut ledger,
                primary_revoked_wipe(other_device(), 103, 1003),
                at(4)
            ),
            4
        );
    }

    #[test]
    fn qa_cap_exact_plus_minus_wipe_bypass_purge_frees_exact_slots() {
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_tracked_entries: 3,
            ..policy()
        });
        // Trần - 1, rồi đúng trần.
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            item_cache(other_device(), 101, other_space(), item(), 1001),
            at(2),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                third_device(),
                102,
                other_space(),
                LifecycleEventKind::CloudLockSet,
                1002,
            ),
            at(3),
        );
        // Trần + 1: LedgerFull không mutate; gộp trùng khi đầy
        // vẫn AlreadyPending (trục exact + item dưới space).
        let (generation, tracked) = (ledger.generation(), ledger.tracked_count());
        assert_eq!(
            ledger
                .record_directive(
                    lifecycle_space_cache(
                        device(),
                        103,
                        other_space(),
                        LifecycleEventKind::MemberDeparted,
                        1003
                    ),
                    at(4)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::LedgerFull)
        );
        for assertion in [
            lifecycle_space_cache(
                device(),
                104,
                space(),
                LifecycleEventKind::MemberDeparted,
                1004,
            ),
            item_cache(device(), 105, space(), other_item(), 1005),
        ] {
            assert_eq!(
                ledger.record_directive(assertion, at(4)).unwrap(),
                DeviceDirectiveOutcome::AlreadyPending
            );
        }
        assert_unchanged(&ledger, generation, tracked);
        // Wipe bypass trần cho cả ba thiết bị; wipe trùng gộp.
        for (dev, raw) in [
            (device(), 106_u128),
            (other_device(), 107),
            (third_device(), 108),
        ] {
            record_ok(
                &mut ledger,
                primary_revoked_wipe(dev, raw, 1000 + raw),
                at(4),
            );
        }
        assert_eq!(
            ledger
                .record_directive(primary_revoked_wipe(device(), 109, 1009), at(4))
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyPending
        );
        assert_eq!(ledger.tracked_count(), 6);
        // Purge wipe đã ack không giải phóng suất cache.
        deliver_ok(&mut ledger, device(), at(5));
        ack_ok(
            &mut ledger,
            device(),
            106,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            at(6),
        );
        assert!(matches!(
            ledger.purge_acknowledged(purge_assertion(at(106)), at(106)),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
        assert_eq!(ledger.tracked_count(), 5);
        assert_eq!(
            ledger
                .record_directive(
                    lifecycle_space_cache(
                        device(),
                        110,
                        other_space(),
                        LifecycleEventKind::MemberDeparted,
                        1010
                    ),
                    at(107)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::LedgerFull)
        );
        // Purge cache đã ack giải phóng đúng một suất: ghi một
        // mục tới đúng trần, mục kế tiếp lại đầy.
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(107),
        );
        assert!(matches!(
            ledger.purge_acknowledged(purge_assertion(at(207)), at(207)),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                110,
                other_space(),
                LifecycleEventKind::MemberDeparted,
                1010,
            ),
            at(208),
        );
        assert_eq!(
            ledger
                .record_directive(
                    lifecycle_space_cache(
                        third_device(),
                        111,
                        space(),
                        LifecycleEventKind::SecurityLockSet,
                        1011
                    ),
                    at(209)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::LedgerFull)
        );
        // Mục Delivered/Acknowledged chưa purge vẫn tính trần.
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_tracked_entries: 1,
            ..policy()
        });
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(2));
        assert_eq!(
            ledger
                .record_directive(
                    item_cache(other_device(), 101, space(), item(), 1001),
                    at(3)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::LedgerFull)
        );
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(4),
        );
        assert_eq!(
            ledger
                .record_directive(
                    item_cache(other_device(), 101, space(), item(), 1001),
                    at(5)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::LedgerFull)
        );
        assert!(matches!(
            ledger.purge_acknowledged(purge_assertion(at(104)), at(104)),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
        record_ok(
            &mut ledger,
            item_cache(other_device(), 101, space(), item(), 1001),
            at(105),
        );
    }

    #[test]
    fn qa_delivery_order_multi_wipe_multi_device_redelivery_mixed() {
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_assertion_window_seconds: 60,
            ..policy()
        });
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 101, 1001),
            at(2),
        );
        let (delivered, count, redelivered) = deliver_ok(&mut ledger, device(), at(3));
        assert_eq!((count, redelivered), (2, 0));
        assert_eq!(delivered[0].0, directive(101));
        assert_eq!(delivered[1].0, directive(100));
        // Wipe thứ hai cùng thiết bị (mục đầu đã Delivered) +
        // cache mới; thiết bị khác có cache + wipe riêng.
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                102,
                other_space(),
                LifecycleEventKind::CloudLockSet,
                1002,
            ),
            at(4),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 103, 1003),
            at(5),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                other_device(),
                104,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1004,
            ),
            at(6),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(other_device(), 105, 1005),
            at(7),
        );
        // Hai wipe trước (theo sequence), rồi cache theo
        // sequence; giao lại đúng hai mục đã giao trước đó.
        let (delivered, count, redelivered) = deliver_ok(&mut ledger, device(), at(8));
        assert_eq!((count, redelivered), (4, 2));
        assert_eq!(
            delivered.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [
                directive(101),
                directive(103),
                directive(100),
                directive(102)
            ]
        );
        let (delivered, count, redelivered) = deliver_ok(&mut ledger, other_device(), at(9));
        assert_eq!((count, redelivered), (2, 0));
        assert_eq!(
            delivered.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [directive(105), directive(104)]
        );
        assert_eq!(ledger.pending_count(device()), 4);
        // Giao lại toàn bộ chưa ack, thứ tự giữ nguyên.
        let (delivered, count, redelivered) = deliver_ok(&mut ledger, device(), at(10));
        assert_eq!((count, redelivered), (4, 4));
        assert_eq!(delivered[0].0, directive(101));
        // Ack wipe đầu: lần giao kế tiếp bỏ đúng mục đó.
        ack_ok(
            &mut ledger,
            device(),
            101,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            at(11),
        );
        let (delivered, count, redelivered) = deliver_ok(&mut ledger, device(), at(12));
        assert_eq!((count, redelivered), (3, 3));
        assert_eq!(
            delivered.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [directive(103), directive(100), directive(102)]
        );
        // Cửa sổ đúng trần, now = valid_until - 1: giao lại được.
        match ledger
            .deliver_on_connect(connect(other_device(), at(13), at(73)), at(72))
            .unwrap()
        {
            DeviceDirectiveDeliveryOutcome::Delivered {
                directives,
                effects,
            } => {
                assert_eq!(directives.len(), 2);
                assert_eq!(
                    effects,
                    [DeviceDirectiveEffect::DirectivesDelivered {
                        count: 2,
                        redelivered_count: 2
                    }]
                );
            }
            _ => panic!("phải Delivered"),
        }
        // NoChange không ghi: không tăng generation, không đẩy
        // mốc đồng hồ sự kiện (ghi ở mốc sau ghi thật cuối vẫn
        // qua dù NoChange trình now xa hơn).
        let generation = ledger.generation();
        assert_eq!(
            ledger
                .deliver_on_connect(connect_at(third_device(), at(1000)), at(1000))
                .unwrap(),
            DeviceDirectiveDeliveryOutcome::NoChange
        );
        assert_eq!(ledger.generation(), generation);
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                third_device(),
                106,
                space(),
                LifecycleEventKind::MemberDeparted,
                1006,
            ),
            at(73),
        );
    }

    #[test]
    fn qa_ack_axis_time_boundaries_and_same_axis_pair() {
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            max_assertion_window_seconds: 60,
            ..policy()
        });
        // Cặp cùng trục: mục cũ Delivered, mục mới Pending.
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(2));
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                space(),
                LifecycleEventKind::CloudLockSet,
                1001,
            ),
            at(3),
        );
        // Ack mục Pending mới (chưa thấy) và ack lệch thiết bị
        // đều xung đột; ack mục cũ đúng trục qua.
        for assertion in [
            ack_assertion(
                device(),
                101,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                at(4),
            ),
            ack_assertion(
                other_device(),
                100,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                at(4),
            ),
        ] {
            assert_eq!(
                ledger.acknowledge(assertion, at(4)).err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(4),
        );
        // Ack lại exact AlreadyApplied; ack lại lệch trục vẫn
        // xung đột, không AlreadyApplied.
        assert_eq!(
            ledger
                .acknowledge(
                    ack_assertion(
                        device(),
                        100,
                        DeviceDirectiveKind::ClearSpaceCache,
                        DeviceDirectiveScope::Space { space_id: space() },
                        at(5)
                    ),
                    at(5)
                )
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyApplied
        );
        assert_eq!(
            ledger
                .acknowledge(
                    ack_assertion(
                        other_device(),
                        100,
                        DeviceDirectiveKind::ClearSpaceCache,
                        DeviceDirectiveScope::Space { space_id: space() },
                        at(5)
                    ),
                    at(5)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        // Giao mục mới; ack lệch space/kind/thiết bị xung đột
        // không đẩy đồng hồ, ack exact cùng mốc giao qua.
        deliver_ok(&mut ledger, device(), at(6));
        for assertion in [
            ack_assertion(
                device(),
                101,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space {
                    space_id: other_space(),
                },
                at(7),
            ),
            ack_assertion(
                device(),
                101,
                DeviceDirectiveKind::ClearItemCache,
                DeviceDirectiveScope::Space { space_id: space() },
                at(7),
            ),
            ack_assertion(
                third_device(),
                101,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                at(7),
            ),
        ] {
            assert_eq!(
                ledger.acknowledge(assertion, at(7)).err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        ack_ok(
            &mut ledger,
            device(),
            101,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(6),
        );
        // Trục item: lệch item/space/kind đều xung đột.
        record_ok(
            &mut ledger,
            item_cache(device(), 102, space(), item(), 1002),
            at(8),
        );
        deliver_ok(&mut ledger, device(), at(9));
        for (kind, scope) in [
            (
                DeviceDirectiveKind::ClearItemCache,
                DeviceDirectiveScope::Item {
                    space_id: space(),
                    item_id: other_item(),
                },
            ),
            (
                DeviceDirectiveKind::ClearItemCache,
                DeviceDirectiveScope::Item {
                    space_id: other_space(),
                    item_id: item(),
                },
            ),
            (
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Item {
                    space_id: space(),
                    item_id: item(),
                },
            ),
        ] {
            assert_eq!(
                ledger
                    .acknowledge(ack_assertion(device(), 102, kind, scope, at(10)), at(10))
                    .err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        ack_ok(
            &mut ledger,
            device(),
            102,
            DeviceDirectiveKind::ClearItemCache,
            DeviceDirectiveScope::Item {
                space_id: space(),
                item_id: item(),
            },
            at(10),
        );
        // Biên cửa sổ ack: observed > now, cửa sổ trần + 1,
        // now = valid_until đều xung đột; now = valid_until - 1
        // với cửa sổ đúng trần qua.
        record_ok(
            &mut ledger,
            primary_revoked_wipe(other_device(), 103, 1003),
            at(11),
        );
        deliver_ok(&mut ledger, other_device(), at(12));
        for (observed, valid, now) in [
            (at(20), at(80), at(19)),
            (at(13), at(74), at(13)),
            (at(13), at(73), at(73)),
        ] {
            assert_eq!(
                ledger
                    .acknowledge(
                        VerifiedDirectiveAckAssertion::from_server_verification(
                            account(),
                            other_device(),
                            directive(103),
                            DeviceDirectiveKind::WipeVault,
                            DeviceDirectiveScope::Vault,
                            observed,
                            valid,
                        ),
                        now
                    )
                    .err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        assert!(matches!(
            ledger.acknowledge(
                VerifiedDirectiveAckAssertion::from_server_verification(
                    account(),
                    other_device(),
                    directive(103),
                    DeviceDirectiveKind::WipeVault,
                    DeviceDirectiveScope::Vault,
                    at(13),
                    at(73),
                ),
                at(72)
            ),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
    }

    #[test]
    fn qa_purge_subset_boundaries_retention_one_and_window_axis() {
        let fourth_device = id(13, DeviceId::from_uuid);
        let fifth_device = id(14, DeviceId::from_uuid);
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                other_device(),
                101,
                other_space(),
                LifecycleEventKind::CloudLockSet,
                1001,
            ),
            at(2),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(third_device(), 102, 1002),
            at(3),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                fourth_device,
                103,
                space(),
                LifecycleEventKind::MemberDeparted,
                1003,
            ),
            at(4),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                fifth_device,
                104,
                other_space(),
                LifecycleEventKind::SecurityLockSet,
                1004,
            ),
            at(5),
        );
        deliver_ok(&mut ledger, fifth_device, at(6));
        deliver_ok(&mut ledger, device(), at(7));
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(10),
        );
        deliver_ok(&mut ledger, other_device(), at(11));
        ack_ok(
            &mut ledger,
            other_device(),
            101,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space {
                space_id: other_space(),
            },
            at(20),
        );
        deliver_ok(&mut ledger, third_device(), at(21));
        ack_ok(
            &mut ledger,
            third_device(),
            102,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            at(30),
        );
        // Trục khẳng định purge: tài khoản khác, cửa sổ trần
        // + 1, now = valid_until đều xung đột không mutate.
        let (generation, tracked) = (ledger.generation(), ledger.tracked_count());
        for assertion in [
            VerifiedDirectivePurgeAssertion::from_server_verification(
                other_account(),
                at(109),
                at(169),
            ),
            VerifiedDirectivePurgeAssertion::from_server_verification(account(), at(109), at(710)),
            VerifiedDirectivePurgeAssertion::from_server_verification(account(), at(49), at(109)),
        ] {
            assert_eq!(
                ledger.purge_acknowledged(assertion, at(109)).err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        assert_unchanged(&ledger, generation, tracked);
        // Biên exact từng mục: deadline - 1 NoChange, đúng
        // deadline purge đúng một mục, mục chờ già không purge.
        for (now, expected) in [
            (109_i64, None),
            (110, Some(1_u64)),
            (119, None),
            (120, Some(1)),
            (129, None),
            (130, Some(1)),
            (10_000, None),
        ] {
            let outcome = ledger
                .purge_acknowledged(purge_assertion(at(now)), at(now))
                .unwrap();
            match expected {
                None => assert_eq!(outcome, DeviceDirectiveOutcome::NoChange),
                Some(count) => assert_eq!(
                    outcome,
                    DeviceDirectiveOutcome::Applied {
                        effects: vec![DeviceDirectiveEffect::DirectiveEntriesPurged { count }]
                    }
                ),
            }
        }
        assert_eq!(ledger.tracked_count(), 2);
        assert_eq!(ledger.pending_count(fourth_device), 1);
        assert_eq!(ledger.pending_count(fifth_device), 1);
        // Retention tối thiểu 1 giây: biên exact như trên.
        let mut ledger = ledger_with(DeviceDirectivePolicy {
            terminal_retention_seconds: 1,
            ..policy()
        });
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(2));
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            at(5),
        );
        assert_eq!(
            ledger
                .purge_acknowledged(purge_assertion(at(5)), at(5))
                .unwrap(),
            DeviceDirectiveOutcome::NoChange
        );
        assert!(matches!(
            ledger.purge_acknowledged(purge_assertion(at(6)), at(6)),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
        assert_eq!(ledger.tracked_count(), 0);
    }

    #[test]
    fn qa_rehydrate_tamper_each_axis_and_generation_floor_exact() {
        // Sàn generation exact = 5: genesis 1 + 2 ghi + 1 ack +
        // 1 giao.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(2));
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(3),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(other_device(), 101, 1001),
            at(4),
        );
        assert_eq!(ledger.generation(), 5);
        let binding = expected_binding(&ledger);
        // Đúng sàn và trên sàn (giao lại nhiều lần) đều dựng
        // được; dưới sàn một đơn vị là InvalidRecord.
        assert!(DeviceDirectiveLedger::rehydrate(ledger.to_record(), binding).is_ok());
        let mut record = ledger.to_record();
        record.generation = 6;
        assert!(
            DeviceDirectiveLedger::rehydrate(
                record,
                ExpectedDeviceDirectiveLedgerBinding {
                    generation: 6,
                    ..binding
                }
            )
            .is_ok()
        );
        type TamperCase = (fn(&mut DeviceDirectiveLedgerRecord), Option<u64>);
        let tamper_cases: Vec<TamperCase> = vec![
            (|r| r.generation = 4, Some(4)),
            (|r| r.generation = 0, Some(0)),
            (|r| r.created_at = at(5), None),
            (|r| r.entries[0].sequence = 0, None),
            (|r| r.entries[0].enqueued_at = at(-1), None),
            // Mốc ghi lùi theo sequence.
            (|r| r.entries[1].enqueued_at = at(0), None),
            (|r| r.entries[0].last_delivered_at = Some(at(99)), None),
            (|r| r.entries[0].acknowledged_at = Some(at(99)), None),
            // Ack trước giao / giao trước ghi.
            (|r| r.entries[0].acknowledged_at = Some(at(1)), None),
            (|r| r.entries[0].last_delivered_at = Some(at(0)), None),
            // Pending mang mốc ack; Delivered mang mốc ack.
            (|r| r.entries[1].acknowledged_at = Some(at(4)), None),
            (
                |r| {
                    r.entries[1].state = DeviceDirectiveState::Delivered;
                    r.entries[1].delivered_count = 1;
                    r.entries[1].last_delivered_at = Some(at(4));
                    r.entries[1].acknowledged_at = Some(at(4));
                },
                None,
            ),
            (|r| r.entries[0].delivered_count = 0, None),
            (|r| r.entries[0].last_delivered_at = None, None),
            (|r| r.entries[1].delivered_count = 2, None),
            // UUID nguồn trùng định danh sự kiện.
            (
                |r| r.entries[0].source_operation_uuid = source_uuid(1),
                None,
            ),
            (
                |r| r.entries[0].source_operation_uuid = source_uuid(10),
                None,
            ),
            (
                |r| r.entries[0].source_operation_uuid = source_uuid(20),
                None,
            ),
            // directive_id trùng space của sự kiện.
            (|r| r.entries[0].directive_id = directive(20), None),
            // directive_id mục sau trùng UUID nguồn mục trước.
            (|r| r.entries[1].directive_id = directive(1000), None),
            // Rỗng tracked nhưng khoảng trống sequence không
            // khớp purged_count.
            (
                |r| {
                    r.entries.clear();
                    r.purged_count = 1;
                },
                None,
            ),
            // Genesis chế còn mục.
            (|r| r.last_sequence = 0, None),
        ];
        for (tamper, generation_override) in tamper_cases {
            let mut record = ledger.to_record();
            tamper(&mut record);
            let expected = ExpectedDeviceDirectiveLedgerBinding {
                generation: generation_override.unwrap_or(binding.generation),
                ..binding
            };
            assert_eq!(
                DeviceDirectiveLedger::rehydrate(record, expected).err(),
                Some(DeviceDirectiveLedgerError::InvalidRecord)
            );
        }
        // Chính sách hỏng thắng hàng rào lệch (cấu trúc trước).
        let invalid_policy = DeviceDirectivePolicy {
            max_tracked_entries: 0,
            ..policy()
        };
        let mut record = ledger.to_record();
        record.policy = invalid_policy;
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(
                record,
                ExpectedDeviceDirectiveLedgerBinding {
                    account_id: other_account(),
                    policy: policy(),
                    generation: 999,
                }
            )
            .err(),
            Some(DeviceDirectiveLedgerError::InvalidPolicy)
        );
        // Hai Pending trùng trục item exact.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            item_cache(device(), 100, space(), item(), 1000),
            at(1),
        );
        record_ok(
            &mut ledger,
            item_cache(device(), 101, space(), other_item(), 1001),
            at(2),
        );
        let mut record = ledger.to_record();
        record.entries[1].scope = DeviceDirectiveScope::Item {
            space_id: space(),
            item_id: item(),
        };
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected_binding(&ledger)).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );
        // Purge toàn bộ: rỗng tracked, last_sequence/purged giữ
        // nguyên, dựng lại được và sequence không tái dùng.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(2));
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::WipeVault,
            DeviceDirectiveScope::Vault,
            at(3),
        );
        assert!(matches!(
            ledger.purge_acknowledged(purge_assertion(at(103)), at(103)),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
        let mut restored =
            DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected_binding(&ledger))
                .unwrap();
        assert_eq!(restored.tracked_count(), 0);
        assert_eq!(
            record_ok(
                &mut restored,
                primary_revoked_wipe(other_device(), 101, 1001),
                at(104)
            ),
            2
        );
    }

    #[test]
    fn qa_rehydrate_long_history_model_round_trip_each_round() {
        let devices = [device(), other_device(), third_device()];
        let mut ledger = empty_ledger();
        let mut model_generation: u64 = 1;
        for round in 0_i64..12 {
            let base = round * 200;
            let space_dev = devices[usize::try_from(round % 3).unwrap()];
            let item_dev = devices[usize::try_from((round + 1) % 3).unwrap()];
            let wipe_dev = devices[usize::try_from((round + 2) % 3).unwrap()];
            let raw_base = 1000 + u128::try_from(round).unwrap() * 10;
            record_ok(
                &mut ledger,
                lifecycle_space_cache(
                    space_dev,
                    raw_base,
                    space(),
                    LifecycleEventKind::SecurityLockSet,
                    raw_base + 5000,
                ),
                at(base + 1),
            );
            record_ok(
                &mut ledger,
                item_cache(item_dev, raw_base + 1, space(), item(), raw_base + 5001),
                at(base + 2),
            );
            record_ok(
                &mut ledger,
                primary_revoked_wipe(wipe_dev, raw_base + 2, raw_base + 5002),
                at(base + 3),
            );
            model_generation += 3;
            // Gộp trùng khi Pending không tăng generation.
            assert_eq!(
                ledger
                    .record_directive(
                        lifecycle_space_cache(
                            space_dev,
                            raw_base + 3,
                            space(),
                            LifecycleEventKind::MemberDeparted,
                            raw_base + 5003
                        ),
                        at(base + 3)
                    )
                    .unwrap(),
                DeviceDirectiveOutcome::AlreadyPending
            );
            for dev in devices {
                let (_, count, redelivered) = deliver_ok(&mut ledger, dev, at(base + 4));
                assert_eq!((count, redelivered), (1, 0));
                model_generation += 1;
            }
            if round % 3 == 0 {
                let (_, count, redelivered) = deliver_ok(&mut ledger, space_dev, at(base + 5));
                assert_eq!((count, redelivered), (1, 1));
                model_generation += 1;
            }
            // Round-trip giữa vòng và tiếp tục trên bản dựng lại.
            let before = ledger.to_record();
            ledger =
                DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected_binding(&ledger))
                    .unwrap();
            let after = ledger.to_record();
            assert_eq!(after.generation, before.generation);
            assert_eq!(after.last_sequence, before.last_sequence);
            assert_eq!(after.purged_count, before.purged_count);
            assert_eq!(after.entries.len(), before.entries.len());
            for (restored_entry, original_entry) in after.entries.iter().zip(before.entries.iter())
            {
                assert_eq!(restored_entry.sequence, original_entry.sequence);
                assert_eq!(restored_entry.directive_id, original_entry.directive_id);
                assert_eq!(restored_entry.state, original_entry.state);
                assert_eq!(
                    restored_entry.delivered_count,
                    original_entry.delivered_count
                );
                assert_eq!(restored_entry.enqueued_at, original_entry.enqueued_at);
                assert_eq!(
                    restored_entry.last_delivered_at,
                    original_entry.last_delivered_at
                );
            }
            ack_ok(
                &mut ledger,
                space_dev,
                raw_base,
                DeviceDirectiveKind::ClearSpaceCache,
                DeviceDirectiveScope::Space { space_id: space() },
                at(base + 10),
            );
            ack_ok(
                &mut ledger,
                item_dev,
                raw_base + 1,
                DeviceDirectiveKind::ClearItemCache,
                DeviceDirectiveScope::Item {
                    space_id: space(),
                    item_id: item(),
                },
                at(base + 10),
            );
            ack_ok(
                &mut ledger,
                wipe_dev,
                raw_base + 2,
                DeviceDirectiveKind::WipeVault,
                DeviceDirectiveScope::Vault,
                at(base + 10),
            );
            model_generation += 3;
            if round % 4 == 0 {
                assert_eq!(
                    ledger
                        .acknowledge(
                            ack_assertion(
                                space_dev,
                                raw_base,
                                DeviceDirectiveKind::ClearSpaceCache,
                                DeviceDirectiveScope::Space { space_id: space() },
                                at(base + 11)
                            ),
                            at(base + 11)
                        )
                        .unwrap(),
                    DeviceDirectiveOutcome::AlreadyApplied
                );
            }
            // Purge đúng biên retention (ack base+10, retention
            // 100) toàn bộ ba mục của vòng.
            match ledger
                .purge_acknowledged(purge_assertion(at(base + 110)), at(base + 110))
                .unwrap()
            {
                DeviceDirectiveOutcome::Applied { effects } => assert_eq!(
                    effects,
                    [DeviceDirectiveEffect::DirectiveEntriesPurged { count: 3 }]
                ),
                _ => panic!("phải purge Applied"),
            }
            model_generation += 1;
            assert_eq!(ledger.generation(), model_generation);
            assert_eq!(ledger.tracked_count(), 0);
            for dev in devices {
                assert_eq!(ledger.pending_count(dev), 0);
            }
            let record = ledger.to_record();
            let expected_sequence = u64::try_from((round + 1) * 3).unwrap();
            assert_eq!(record.last_sequence, expected_sequence);
            assert_eq!(record.purged_count, expected_sequence);
            ledger =
                DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected_binding(&ledger))
                    .unwrap();
            assert_eq!(ledger.generation(), model_generation);
        }
    }

    #[test]
    fn qa_clock_and_counter_extremes_i64_generation_sequence() {
        // Đồng hồ cực tiểu: ghi/giao/ack/purge tại i64::MIN.
        let start = UnixSeconds::new(i64::MIN);
        let mut ledger = DeviceDirectiveLedger::create_genesis(account(), policy(), start).unwrap();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            start,
        );
        match ledger
            .deliver_on_connect(
                connect(device(), start, UnixSeconds::new(i64::MIN + 60)),
                start,
            )
            .unwrap()
        {
            DeviceDirectiveDeliveryOutcome::Delivered { .. } => {}
            _ => panic!("phải Delivered"),
        }
        assert!(matches!(
            ledger.acknowledge(
                VerifiedDirectiveAckAssertion::from_server_verification(
                    account(),
                    device(),
                    directive(100),
                    DeviceDirectiveKind::WipeVault,
                    DeviceDirectiveScope::Vault,
                    start,
                    UnixSeconds::new(i64::MIN + 60),
                ),
                start
            ),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
        let purge_at = UnixSeconds::new(i64::MIN + 100);
        assert!(matches!(
            ledger.purge_acknowledged(
                VerifiedDirectivePurgeAssertion::from_server_verification(
                    account(),
                    purge_at,
                    UnixSeconds::new(i64::MIN + 160),
                ),
                purge_at
            ),
            Ok(DeviceDirectiveOutcome::Applied { .. })
        ));
        // Cửa sổ đúng trần ở thời gian âm.
        let mut ledger =
            DeviceDirectiveLedger::create_genesis(account(), policy(), UnixSeconds::new(-1000))
                .unwrap();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            UnixSeconds::new(-1000),
        );
        match ledger
            .deliver_on_connect(
                connect(device(), UnixSeconds::new(-600), UnixSeconds::new(0)),
                UnixSeconds::new(-1),
            )
            .unwrap()
        {
            DeviceDirectiveDeliveryOutcome::Delivered { .. } => {}
            _ => panic!("phải Delivered"),
        }
        // Cửa sổ tràn checked_sub (MIN..MAX, -5..MAX) xung đột.
        let mut ledger =
            DeviceDirectiveLedger::create_genesis(account(), policy(), UnixSeconds::new(0))
                .unwrap();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            UnixSeconds::new(1),
        );
        for (observed, valid) in [(i64::MIN, i64::MAX), (-5, i64::MAX)] {
            assert_eq!(
                ledger
                    .deliver_on_connect(
                        connect(
                            device(),
                            UnixSeconds::new(observed),
                            UnixSeconds::new(valid)
                        ),
                        UnixSeconds::new(1)
                    )
                    .err(),
                Some(DeviceDirectiveLedgerError::DirectiveConflict)
            );
        }
        assert_eq!(ledger.pending_count(device()), 1);
        // Ghi tại i64::MAX: không cửa sổ nào chứa now nên giao/
        // ack đều fail-closed, mục vẫn chờ.
        let mut ledger =
            DeviceDirectiveLedger::create_genesis(account(), policy(), UnixSeconds::new(i64::MAX))
                .unwrap();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            UnixSeconds::new(i64::MAX),
        );
        assert_eq!(
            ledger
                .deliver_on_connect(
                    connect(
                        device(),
                        UnixSeconds::new(i64::MAX - 60),
                        UnixSeconds::new(i64::MAX)
                    ),
                    UnixSeconds::new(i64::MAX)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::DirectiveConflict)
        );
        assert_eq!(ledger.pending_count(device()), 1);
        // Deadline retention đúng i64::MAX - 1 purge được ở
        // now cực đại trình được; deadline đúng i64::MAX thì
        // chưa purge được (now < valid_until <= MAX).
        for (ack_offset, expected_purged) in [(101_i64, true), (100, false)] {
            let ack_at = UnixSeconds::new(i64::MAX - ack_offset);
            let mut ledger = DeviceDirectiveLedger::create_genesis(
                account(),
                policy(),
                UnixSeconds::new(i64::MAX - 200),
            )
            .unwrap();
            record_ok(
                &mut ledger,
                primary_revoked_wipe(device(), 100, 1000),
                UnixSeconds::new(i64::MAX - 150),
            );
            match ledger
                .deliver_on_connect(
                    connect(
                        device(),
                        UnixSeconds::new(i64::MAX - 150),
                        UnixSeconds::new(i64::MAX - 90),
                    ),
                    UnixSeconds::new(i64::MAX - 150),
                )
                .unwrap()
            {
                DeviceDirectiveDeliveryOutcome::Delivered { .. } => {}
                _ => panic!("phải Delivered"),
            }
            assert!(matches!(
                ledger.acknowledge(
                    VerifiedDirectiveAckAssertion::from_server_verification(
                        account(),
                        device(),
                        directive(100),
                        DeviceDirectiveKind::WipeVault,
                        DeviceDirectiveScope::Vault,
                        ack_at,
                        UnixSeconds::new(i64::MAX - 40),
                    ),
                    ack_at
                ),
                Ok(DeviceDirectiveOutcome::Applied { .. })
            ));
            let now = UnixSeconds::new(i64::MAX - 1);
            let outcome = ledger
                .purge_acknowledged(
                    VerifiedDirectivePurgeAssertion::from_server_verification(
                        account(),
                        now,
                        UnixSeconds::new(i64::MAX),
                    ),
                    now,
                )
                .unwrap();
            if expected_purged {
                assert!(matches!(outcome, DeviceDirectiveOutcome::Applied { .. }));
                assert_eq!(ledger.tracked_count(), 0);
            } else {
                assert_eq!(outcome, DeviceDirectiveOutcome::NoChange);
                assert_eq!(ledger.tracked_count(), 1);
            }
        }
        // Generation cực đại: phi-ghi vẫn qua, mọi ghi thật tràn
        // checked không mutate dở.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            primary_revoked_wipe(other_device(), 101, 1001),
            at(2),
        );
        deliver_ok(&mut ledger, device(), at(3));
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(4),
        );
        let mut record = ledger.to_record();
        record.generation = u64::MAX;
        let mut restored = DeviceDirectiveLedger::rehydrate(
            record,
            ExpectedDeviceDirectiveLedgerBinding {
                account_id: account(),
                policy: policy(),
                generation: u64::MAX,
            },
        )
        .unwrap();
        assert_eq!(
            restored
                .acknowledge(
                    ack_assertion(
                        device(),
                        100,
                        DeviceDirectiveKind::ClearSpaceCache,
                        DeviceDirectiveScope::Space { space_id: space() },
                        at(5)
                    ),
                    at(5)
                )
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyApplied
        );
        assert_eq!(
            restored
                .deliver_on_connect(connect_at(third_device(), at(6)), at(6))
                .unwrap(),
            DeviceDirectiveDeliveryOutcome::NoChange
        );
        assert_eq!(
            restored
                .purge_acknowledged(purge_assertion(at(50)), at(50))
                .unwrap(),
            DeviceDirectiveOutcome::NoChange
        );
        assert_eq!(
            restored
                .record_directive(primary_revoked_wipe(other_device(), 102, 1002), at(51))
                .unwrap(),
            DeviceDirectiveOutcome::AlreadyPending
        );
        assert_eq!(
            restored
                .deliver_on_connect(connect_at(other_device(), at(53)), at(53))
                .err(),
            Some(DeviceDirectiveLedgerError::Overflow)
        );
        assert_eq!(
            restored
                .purge_acknowledged(purge_assertion(at(104)), at(104))
                .err(),
            Some(DeviceDirectiveLedgerError::Overflow)
        );
        assert_eq!(
            restored
                .record_directive(
                    lifecycle_space_cache(
                        third_device(),
                        103,
                        space(),
                        LifecycleEventKind::SecurityLockSet,
                        1003
                    ),
                    at(105)
                )
                .err(),
            Some(DeviceDirectiveLedgerError::Overflow)
        );
        assert_unchanged(&restored, u64::MAX, 2);
        assert_eq!(restored.pending_count(other_device()), 1);
        // delivered_count gần trần: dựng lại được khi sàn
        // generation khả thi, giao tràn generation không tăng
        // count; count cực đại làm sàn tràn là InvalidRecord.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(2));
        let mut record = ledger.to_record();
        record.entries[0].delivered_count = u64::MAX - 3;
        record.generation = u64::MAX;
        let mut restored = DeviceDirectiveLedger::rehydrate(
            record,
            ExpectedDeviceDirectiveLedgerBinding {
                account_id: account(),
                policy: policy(),
                generation: u64::MAX,
            },
        )
        .unwrap();
        assert_eq!(
            restored
                .deliver_on_connect(connect_at(device(), at(3)), at(3))
                .err(),
            Some(DeviceDirectiveLedgerError::Overflow)
        );
        assert_eq!(
            restored.to_record().entries[0].delivered_count,
            u64::MAX - 3
        );
        let mut record = ledger.to_record();
        record.entries[0].delivered_count = u64::MAX;
        record.generation = u64::MAX;
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(
                record,
                ExpectedDeviceDirectiveLedgerBinding {
                    account_id: account(),
                    policy: policy(),
                    generation: u64::MAX,
                }
            )
            .err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );
        // Sequence gần trần: sàn generation tràn nên bản ghi
        // chế sequence cực đại fail-closed.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            primary_revoked_wipe(device(), 100, 1000),
            at(1),
        );
        let mut record = ledger.to_record();
        record.entries[0].sequence = u64::MAX;
        record.last_sequence = u64::MAX;
        record.purged_count = u64::MAX - 1;
        record.generation = u64::MAX;
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(
                record,
                ExpectedDeviceDirectiveLedgerBinding {
                    account_id: account(),
                    policy: policy(),
                    generation: u64::MAX,
                }
            )
            .err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn qa_rehydrate_impossible_delivery_time_history_same_device() {
        // Giao là giao mọi mục chưa ack của thiết bị: mục Y ghi
        // trước lần giao t của mục X cùng thiết bị và chưa ack
        // tại t (ack sau t hoặc chưa ack) thì mốc giao cuối của
        // Y không thể sớm hơn t.
        // (a) Hai mục Delivered lệch mốc giao cuối.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                other_space(),
                LifecycleEventKind::CloudLockSet,
                1001,
            ),
            at(4),
        );
        deliver_ok(&mut ledger, device(), at(5));
        let mut record = ledger.to_record();
        record.entries[0].last_delivered_at = Some(at(10));
        record.last_event_at = at(10);
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected_binding(&ledger)).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );
        // (b) Mục Acknowledged giao muộn hơn mốc giao cuối của
        // mục Delivered ghi trước chưa ack.
        let mut record = ledger.to_record();
        record.entries[1].state = DeviceDirectiveState::Acknowledged;
        record.entries[1].last_delivered_at = Some(at(10));
        record.entries[1].acknowledged_at = Some(at(11));
        record.last_event_at = at(11);
        record.generation = 5;
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(
                record,
                ExpectedDeviceDirectiveLedgerBinding {
                    generation: 5,
                    ..expected_binding(&ledger)
                }
            )
            .err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );
        // (c) Hai mục Acknowledged: mục đầu ack sau lần giao
        // cuối của mục sau nhưng mốc giao cuối lại sớm hơn.
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                other_space(),
                LifecycleEventKind::CloudLockSet,
                1001,
            ),
            at(2),
        );
        deliver_ok(&mut ledger, device(), at(3));
        ack_ok(
            &mut ledger,
            device(),
            101,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space {
                space_id: other_space(),
            },
            at(4),
        );
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(5),
        );
        let mut record = ledger.to_record();
        record.entries[1].last_delivered_at = Some(at(4));
        record.entries[1].acknowledged_at = Some(at(6));
        record.last_event_at = at(6);
        assert_eq!(
            DeviceDirectiveLedger::rehydrate(record, expected_binding(&ledger)).err(),
            Some(DeviceDirectiveLedgerError::InvalidRecord)
        );
        // Đối chứng hợp lệ: ack mục đầu rồi giao mục sau trong
        // cùng một giây (ack_at == lần giao của mục sau).
        let mut ledger = empty_ledger();
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                100,
                space(),
                LifecycleEventKind::SecurityLockSet,
                1000,
            ),
            at(1),
        );
        deliver_ok(&mut ledger, device(), at(3));
        record_ok(
            &mut ledger,
            lifecycle_space_cache(
                device(),
                101,
                other_space(),
                LifecycleEventKind::CloudLockSet,
                1001,
            ),
            at(4),
        );
        ack_ok(
            &mut ledger,
            device(),
            100,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space { space_id: space() },
            at(5),
        );
        deliver_ok(&mut ledger, device(), at(5));
        ack_ok(
            &mut ledger,
            device(),
            101,
            DeviceDirectiveKind::ClearSpaceCache,
            DeviceDirectiveScope::Space {
                space_id: other_space(),
            },
            at(6),
        );
        assert!(
            DeviceDirectiveLedger::rehydrate(ledger.to_record(), expected_binding(&ledger)).is_ok()
        );
    }
}
