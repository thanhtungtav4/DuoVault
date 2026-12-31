//! Sổ giao thông báo push/email §11: aggregate [`NotificationDelivery`]
//! là đích tiêu thụ phía server của mọi hiệu ứng thông báo mà mười một họ
//! aggregate nguồn đã phát — vòng đời space
//! ([`crate::lifecycle::LifecycleEffect::Notify`]), xóa từng tệp
//! ([`crate::item_deletion::ItemDeletionEffect::Notify`]), tải lên
//! ([`crate::upload::UploadEffect::Notify`]), đổi email
//! (`NotifyOldEmailAddress`/`NotifyNewEmailAddress`/
//! `NotifyAllTrustedDevices`/
//! `NotifySpaceCounterpartsEmailDisplayChanged` của
//! [`crate::email_change`]), sổ thiết bị
//! (`NotifyPendingDeviceBegun`/`NotifyPendingDeviceCancelled`/
//! `NotifyDeviceEnrolled`/`NotifyDeviceRevoked`/
//! `NotifyPrimaryTransferred` của [`crate::device_registry`]),
//! kết nối cloud (`NotifyOwner`/
//! `NotifyOwnerSecurityEvent` của [`crate::cloud_connection`]), sao
//! lưu két (`NotifyOwner`/`NotifyOwnerSecurityEvent` của
//! [`crate::vault_backup`]), chuyển két (`NotifyTransferEvent` của
//! [`crate::vault_transfer`]), chuyển cloud space
//! (`NotifySpaceMembers` của [`crate::space_cloud_migration`]) và
//! đóng tài khoản (`SendClosureResultEmail` của
//! [`crate::account_closure`]), khóa tạm khóa khôi phục
//! ([`crate::recovery_key_attempts::RecoveryKeyAttemptEffect::NotifyRecoveryKeyAttemptLockout`])
//! và nhân chứng đốt OTP
//! ([`crate::otp_passkey_defence::OtpDefenceEffect::NotifyOtpChallengeBurned`],
//! CTO-AUTH-01/CTO-NOTIFY-01 bổ sung 22/12/2026). Ngoại lệ duy nhất có chủ đích:
//! `NotifyMemberBeforeNextView` của cấu hình space là thông báo
//! trong ứng dụng chặn trước lần xem kế tiếp, ngữ nghĩa trình
//! diện/xác nhận chờ Smith chốt thông báo cấu hình, **không** vào sổ
//! này. Module này không tuyên bố AC nào đạt: còn thiếu DB/hàng
//! đợi/provider/UI và quyết định tập thông báo của Smith (riêng
//! bảng người nhận năm kind thiết bị — ba kind đăng ký AC-28,
//! thu hồi, chuyển máy chính — đã đóng, đoạn ma trận dưới).
//!
//! Một bản ghi giao cho đúng một bộ ba (hiệu ứng thông báo nguồn,
//! người nhận cụ thể đã chốt lúc sự kiện, kênh suy từ dạng người
//! nhận). Aggregate nguồn đã quyết định vai trò đích; tầng gọi chốt
//! tài khoản/thiết bị/danh tính email người nhận cụ thể **tại thời
//! điểm sự kiện trong cùng giao dịch** với lần ghi `Applied` của
//! nguồn và trình người nhận đã chốt đó qua
//! [`VerifiedNotificationEnqueueAssertion`], mỗi người nhận × kênh
//! là một bản ghi tường minh. Domain không fan-out ẩn, không suy
//! người nhận từ trường chủ thể của hiệu ứng (thiết bị trong
//! `NotifyDeviceEnrolled`, cặp máy chuyển két là chủ thể, không phải
//! người nhận), không tự chọn tập người nhận/kênh theo kind ngoài
//! bảng đã đóng của năm kind thiết bị: nối dây sản phẩm
//! (kind nào gửi push, kind nào gửi email, gửi cho thiết bị nào)
//! của các kind còn lại vẫn đóng fail-closed chờ Smith chốt tập
//! thông báo; domain chỉ ép ràng buộc cấu trúc dạng người nhận ↔
//! họ hiệu ứng (ma trận
//! dưới) và nội dung allowlist.
//! Ma trận không chứng minh vai trò owner/member/former hoặc danh
//! tính email cũ/mới từ chính bản ghi giao. Adapter phải resolve từ
//! ảnh chụp aggregate nguồn có thẩm quyền trong giao dịch nguồn,
//! không dùng lại người nhận trình để tự làm bằng chứng, không suy
//! former từ vai trò hiện tại. Giữ residual này đến khi từng resolver
//! thật được nối và kiểm thử; không mở đường enqueue tổng quát.
//!
//! Bản ghi chỉ giữ kind đóng bọc nguyên các enum kind hiện có
//! cùng định danh ngữ cảnh tối thiểu: không chuỗi tự do, không kind lượt xem (§11 không push từng lượt xem), không
//! `item_id` (hiệu ứng xóa tệp/tải lên cố ý không mang; deep link tối
//! đa tới space), không tên tệp/ảnh/tên space/tên thành viên/địa chỉ
//! email/token push/IP/PII trong bản ghi, khẳng định, hiệu ứng, lỗi
//! hay log. Mẫu thư/push, tiêu đề, ngôn ngữ, deep link cụ thể, nhà
//! cung cấp email/APNs/FCM, tên miền gửi/DKIM (D11), sổ push token,
//! webhook bounce/complaint, theo dõi mở/đọc, hộp thư, tùy chọn
//! thông báo và gom nhóm/digest đều ngoài phạm vi.
//!
//! Đây là máy trạng thái giao thuần trong domain, không phụ thuộc
//! driver hàng đợi: không PostgreSQL/Redis, không SQL claim, không
//! worker. ADR-0004 (hàng đợi PostgreSQL) vẫn chờ xác nhận ở G1
//! trước khi nối hàng đợi thật; ngữ nghĩa claim/thử lại ở đây không
//! chọn driver nào. Số liệu là tham số chính sách tầng gọi truyền
//! tường minh ([`NotificationDeliveryPolicy`]: số lần thử tối đa,
//! backoff đầu/trần, phần trăm jitter, TTL claim, tuổi giao tối đa,
//! retention bản ghi terminal), không `Default`; mọi giá trị đã
//! chốt CTO-NOTIFY-01 (attempts/backoff/claim/tuổi giao/retention
//! terminal và jitter ±20% backoff từng lần thử, hằng/constructor
//! tầng A [`NotificationDeliveryPolicy::cto`] ở
//! [`crate::cto_policy`]). `validate` thực thi mọi trần CTO đã
//! chốt (attempts/backoff/`jitter_percent`/claim/tuổi giao/
//! retention) ở enqueue và rehydrate, phủ trường `pub` gán lại sau
//! khi dựng. Chính sách là ảnh chụp lưu cùng bản ghi lúc enqueue:
//! đổi cấu hình không đổi lịch thử lại của bản ghi đang bay.
//!
//! # Ma trận nguồn/kind/người nhận/ngữ cảnh/đủ điều kiện đóng
//!
//! Domain đối chiếu chéo mọi trục trình bày lúc enqueue và dựng lại;
//! lệch là [`NotificationDeliveryError::AssertionMismatch`] (enqueue)
//! hoặc bản ghi bất khả thi (rehydrate). Lớp đủ điều kiện suy đóng từ
//! kind: [`NotificationEligibilityClass::RecipientStillEligible`]
//! (người nhận còn đủ điều kiện lúc claim) hoặc
//! [`NotificationEligibilityClass::FormerRecipientNotice`] (thông
//! báo cố ý gửi cựu người nhận: thành viên/chủ cũ, email cũ, email
//! chủ cũ đã đóng, email kết quả đóng tài khoản).
//!
//! | Nguồn / kind | Người nhận | Ngữ cảnh | Lớp |
//! |---|---|---|---|
//! | Lifecycle target `Owner`/`Member` (mọi kind) | `PushDevice`/`EmailIdentity` | `Space` | còn đủ điều kiện |
//! | Lifecycle target `FormerOwner` (chỉ `TransferCommitted`/`SourceDeletionConfirmed`/`SourceDeletionFailed`) | `PushDevice`/`EmailIdentity` | `Space` | cựu người nhận |
//! | Lifecycle target `FormerOwnerEmail(a)` (chỉ 9 kind đóng tài khoản/chuyển chủ/xóa space ở dưới) | `FormerOwnerEmail { account_id: a }` đúng tài khoản đó | `Space` | cựu người nhận |
//! | Lifecycle target `FormerMember` (mọi kind) | — bị từ chối — | — | — |
//!
//! Bảng đóng H4 đích cựu người nhận × kind vòng đời là predicate
//! exhaustive duy nhất `lifecycle::notify_target_event_allowed`
//! (27 kind): `FormerMember` 0/27 (chưa có dòng bảng quy tắc đóng
//! nào được ban hành; gửi thủ công sau này đi kind/nguồn riêng với
//! ID một lần, không qua bảng này), `FormerOwner` đúng 3,
//! `FormerOwnerEmail` đúng 9 (`AccountClosedDeletingSpace`,
//! `AccountClosureTransferStarted`, `TransferCopyStarted`,
//! `TransferCommitted`, `TransferTimedOut`,
//! `SourceDeletionConfirmed`, `SourceDeletionFailed`,
//! `ProviderDeletionFailed`, `SpaceDeleted`). Cặp ngoài bảng bị
//! từ chối ở cả enqueue (`AssertionMismatch`) lẫn rehydrate
//! (`InvalidRecord`), không grandfather bản ghi cũ.
//! | ItemDeletion (chỉ `DeletionRequested`/`Restored`/`ProviderDeletionFailed`) | `PushDevice`/`EmailIdentity` | `Space` | còn đủ điều kiện |
//! | Upload `ItemAdded` | `PushDevice`/`EmailIdentity` | `Space` | còn đủ điều kiện |
//! | EmailChange `OldEmailAddress` | `EmailIdentity` (danh tính cũ) | `Account` chủ tài khoản | cựu người nhận |
//! | EmailChange `NewEmailAddress` | `EmailIdentity` (danh tính mới) | `Account` | còn đủ điều kiện |
//! | EmailChange `AllTrustedDevices` | `PushDevice` từng thiết bị | `Account` | còn đủ điều kiện |
//! | EmailChange `SpaceCounterparts…` | `PushDevice`/`EmailIdentity` phía còn lại, khác tài khoản ngữ cảnh | `Account` tài khoản đã đổi | còn đủ điều kiện |
//! | Device `PendingBegun`/`PendingCancelled` (nguồn `PendingDevice(id)`, `id` khớp kind) | `PushDevice`/`EmailIdentity` cùng tài khoản, push ứng viên bị từ chối | `Account` đúng tài khoản | còn đủ điều kiện |
//! | Device `Enrolled` (nguồn `DeviceRegistry`) | `PushDevice`/`EmailIdentity` cùng tài khoản, push thiết bị chủ thể bị từ chối | `Account` đúng tài khoản | còn đủ điều kiện |
//! | Device `Revoked` (nguồn `DeviceRegistry`) | `PushDevice`/`EmailIdentity` cùng tài khoản, push thiết bị bị thu hồi bị từ chối | `Account` đúng tài khoản | còn đủ điều kiện |
//! | Device `PrimaryTransferred` (nguồn `DeviceRegistry`, cặp máy khác nhau) | `PushDevice`/`EmailIdentity` cùng tài khoản, push cả máy chính cũ lẫn máy chính mới bị từ chối | `Account` đúng tài khoản | còn đủ điều kiện |
//! | Device `EnrollmentRateLimitWarning` | `EmailIdentity` của tài khoản, hoặc `PushDevice` đúng máy chính trong kind | `Account` đúng tài khoản | còn đủ điều kiện |
//! | Cloud/Backup `Owner`/`OwnerSecurityEvent` | `PushDevice`/`EmailIdentity` | `Account` | còn đủ điều kiện |
//! | VaultTransfer (mọi kind thông báo) | `PushDevice`/`EmailIdentity` | `Account` | còn đủ điều kiện |
//! | SpaceCloudMigration | `PushDevice`/`EmailIdentity` | `Space` | còn đủ điều kiện |
//! | ClosureResultEmail | `RetainedClosureContact` đúng `closure_id` | `Account` | cựu người nhận |
//! | RecoveryKeyAttemptLockout (chỉ sai liên tiếp 5 và 9, nguồn đúng `attempt_id` lần sai gây khóa tạm) | `PushDevice`/`EmailIdentity` của đúng tài khoản ngữ cảnh | `Account` | còn đủ điều kiện |
//! | OtpChallengeBurned (đốt lần sai thứ 5, witness tối đa 1/24 giờ/tài khoản, nguồn đúng `attempt_id` lần thử gây đốt) | `PushDevice`/`EmailIdentity` của đúng tài khoản ngữ cảnh | `Account` | còn đủ điều kiện |
//! | AccountLock (pha khóa/khởi tạo mở/hủy mở/effectuate, payload chỉ pha, nguồn đúng thao tác khóa/mở) | `PushDevice`/`EmailIdentity` của đúng tài khoản ngữ cảnh | `Account` | còn đủ điều kiện |
//!
//! Ràng buộc kind con đóng thêm: email cũ nhận cả ba kind thông báo
//! đổi email, email mới chỉ `PendingChangeCancelled`/
//! `ChangeCompleted`, thiết bị tin cậy cả ba; `OwnerSecurityEvent`
//! cloud chỉ `DisconnectedByOwner`, sao lưu chỉ `BackupDisabled`,
//! `Owner` không mang hai kind bảo mật đó; `ClosureResultEmail` nhất
//! quán `AllObligationsCompleted` ⟺ `undeleted` rỗng,
//! `SomeObjectsUndeleted` ⟺ không rỗng, `undeleted` không trùng phần
//! tử (`Backup` tối đa một lần, `SpaceId` không lặp); cặp máy chủ
//! thể chuyển máy chính/chuyển két không trùng nhau. Người nhận
//! `PushDevice`/`EmailIdentity` của kind cấp tài khoản phải cùng
//! `account_id` với ngữ cảnh, trừ phía còn lại đổi email (khác tài
//! khoản và danh tính email người nhận khác danh tính đích `to` của
//! tài khoản đã đổi); kind cấp space domain không tự chứng minh
//! người nhận là chủ/thành viên đúng vai trò — khẳng định enqueue
//! chịu trách nhiệm
//! đó (rủi ro tồn dư dưới).
//!
//! Bảng người nhận năm kind thiết bị (`PendingBegun`/
//! `PendingCancelled`/`Enrolled` AC-28, `Revoked`,
//! `PrimaryTransferred`) đã đóng phía sổ thiết bị: ảnh chụp tại
//! sự kiện trong cùng giao dịch `Applied`, push mọi thiết bị
//! `Active` của đúng tài khoản trừ chủ thể (máy chính + máy phụ
//! tin cậy, trần 10; chuyển máy chính trừ cả máy cũ lẫn máy
//! mới) + đúng một danh tính email hiện tại; chủ thể không bao
//! giờ nhận push của chính sự kiện đó — ứng viên kể cả sau đăng
//! ký, máy bị thu hồi không được báo trước qua push khi
//! phiên/token đang bị vô hiệu, máy chính cũ còn `Active` thành
//! phụ không được báo trước việc hạ vai + xóa két đang chờ qua
//! push (chống máy cũ bị chiếm tẩu tán trước khi xóa; nó biết
//! qua lần kết nối kế tiếp), máy chính mới là phía tham gia
//! chuyển/khôi phục nên push không thêm giá trị nhân chứng; loại
//! tuyệt đối `Revoked`/máy lạ/OTP/thành viên-cựu thành viên
//! space/ops/tài khoản khác; actor không bị loại; máy chính
//! `Revoked` thì máy phụ + email, không máy `Active` nào ngoài
//! chủ thể thì chỉ email, không chặn begin/đăng ký/thu hồi/
//! chuyển máy chính; người nhận đóng băng tại sự kiện, ức chế
//! lúc claim theo cơ chế sẵn có dưới đây. Pending hết hạn theo
//! đồng hồ **không thông báo** (suy đồng hồ, không transition);
//! mismatch/rejected/retry không enqueue. Ma trận trên ép phần
//! kiểm được từ bản ghi giao (nguồn/kind/ngữ cảnh/tài khoản
//! người nhận/cấm push chủ thể) ở cả enqueue lẫn rehydrate,
//! không grandfather bản ghi cũ vi phạm: nguồn `DeviceRegistry`
//! cộng kind pending, nguồn `PendingDevice` cộng kind
//! `Enrolled`/`Revoked`/`PrimaryTransferred`/cảnh báo tần suất,
//! ngữ cảnh `Space`, `FormerOwnerEmail`/`RetainedClosureContact`
//! và push ứng viên/chủ thể (gồm cả hai máy của cặp chuyển máy
//! chính) đều bị từ chối. Cảnh báo tần suất
//! đăng ký giữ nguyên bảng riêng email + push máy chính. Bảng
//! cựu người nhận H4 giữ nguyên (`FormerMember` 0/27,
//! `FormerOwner` 3, `FormerOwnerEmail` 9), không kind/nguồn/
//! người nhận former mới, `SendFormerMemberNotice` chưa consumer
//! giữ nguyên và interim không gửi; ops không nhận thông báo.
//!
//! Bảng người nhận nhân chứng đốt OTP (`OtpChallengeBurned`) và
//! khóa tạm khóa khôi phục (`RecoveryKeyAttemptLockout`) đã đóng
//! phía aggregate nguồn: ảnh chụp tại sự kiện trong cùng giao
//! dịch phát hiệu ứng — push mọi thiết bị tin cậy `Active` của
//! đúng tài khoản (trần
//! [`crate::cto_policy::MAX_TRUSTED_DEVICES`] = 10) cộng đúng
//! một danh tính email hiện tại của tài khoản; không thiết bị
//! `Active` nào thì chỉ email; không chặn sự kiện nguồn khi
//! thiếu máy `Active`. Cấm tuyệt đối email đích
//! `NewEmailForChange` chưa chứng minh, `FormerOwnerEmail`,
//! `RetainedClosureContact`, thành viên/cựu thành viên space,
//! ops và tài khoản khác; người nhận đóng băng tại sự kiện, ức
//! chế lúc claim theo cơ chế sẵn có. Ma trận ép phần kiểm được
//! từ bản ghi giao (nguồn/kind/dạng người nhận push-email/cùng
//! tài khoản ngữ cảnh/lớp còn đủ điều kiện/ưu tiên `Security`)
//! ở cả enqueue lẫn rehydrate, không grandfather bản ghi cũ:
//! ngữ cảnh `Space`, `FormerOwnerEmail`/`RetainedClosureContact`,
//! người nhận khác tài khoản và nguồn họ khác đều bị từ chối.
//! Email là danh tính **hiện tại** (không phải đích chưa chứng
//! minh) và tập push **đầy đủ** mọi máy `Active` là nghĩa vụ
//! tầng gọi tại ảnh chụp sự kiện (residual: domain không tự
//! chứng minh được hai trục đó từ bản ghi giao).
//!
//! Bảng người nhận khóa/mở tài khoản (`AccountLock`) đã đóng
//! phía aggregate nguồn qua
//! [`crate::account_lock::account_lock_notification_recipients`]:
//! ảnh chụp tại sự kiện trong cùng giao dịch phát hiệu ứng —
//! push mọi thiết bị tin cậy `Active` của đúng tài khoản, gồm
//! actor (trần [`crate::cto_policy::MAX_TRUSTED_DEVICES`] = 10),
//! rồi đúng một danh tính email hiện tại ở cuối; không thiết bị
//! `Active` nào thì chỉ email. Cấm tuyệt đối người nhận former
//! (`FormerOwnerEmail`/`RetainedClosureContact`/thành viên-cựu
//! thành viên space), ops và tài khoản khác; người nhận đóng
//! băng tại sự kiện, ức chế lúc claim theo cơ chế sẵn có.
//! Residual rõ: tập push **đầy đủ** mọi máy `Active`, gồm actor,
//! và email là danh tính **hiện tại** là nghĩa vụ tầng gọi tại
//! ảnh chụp sự kiện — domain chỉ ép phần kiểm được từ bản ghi
//! giao (dạng người nhận push/email, cùng tài khoản ngữ cảnh,
//! lớp còn đủ điều kiện, ưu tiên `Security`) ở cả enqueue lẫn
//! rehydrate, không hứa domain ép được đủ tập người nhận.
//!
//! Ưu tiên suy đóng từ kind ([`NotificationPriority`], không bool
//! tầng gọi trình): sự kiện bảo mật gồm mọi kind thiết bị, đổi
//! email, chuyển két, đóng tài khoản, khóa tạm đường trình khóa
//! khôi phục `RecoveryKeyAttemptLockout`, nhân chứng đốt OTP
//! `OtpChallengeBurned`, khóa/mở tài khoản `AccountLock`,
//! `OwnerSecurityEvent` của cloud/sao lưu và vòng đời
//! `SecurityLockSet`/`SecurityLockCleared`/
//! `AccountClosedDeletingSpace`; còn lại `Standard`. Tầng gọi xếp
//! hàng ưu tiên `Security` và thao tác tương tác hơn tác vụ nền
//! (§12.1).
//!
//! # Enqueue: chỉ từ kết cục `Applied` của aggregate nguồn
//!
//! `NotificationDelivery::create` chỉ nhận
//! [`VerifiedNotificationEnqueueAssertion`] (trường riêng tư, không
//! `Clone`, tiêu hao theo giá trị kể cả khi bị từ chối). Bất biến
//! tầng gọi: chỉ mint khẳng định từ kết cục `Applied` của aggregate
//! nguồn trong **cùng giao dịch** mà hiệu ứng thông báo của kết cục
//! đó bằng đúng kind này, người nhận/ngữ cảnh/chính sách chốt tại
//! thời điểm sự kiện trong giao dịch đó; không mint từ request/kết
//! cục `NoChange`/`AlreadyApplied`/thất bại của nguồn. Constructor
//! `from_server_verification` là khẳng định của tầng gọi sau khi đã
//! kiểm điều đó, tự thân không chứng minh được (rủi ro tồn dư như
//! mọi khẳng định `from_server_verification` khác). Create kiểm
//! chính sách → ma trận → `occurred_at <= now` và
//! `now <= occurred_at + max_delivery_age_seconds` checked: enqueue
//! thông báo đã quá tuổi giao là lỗi fail-closed, không tạo bản ghi
//! chết. Bản ghi mới `generation = 1`, trạng thái `Pending` đến hạn
//! tại `occurred_at`, chưa lần thử nào, không tự cấp quyền gửi.
//! Khử trùng lặp enqueue thuộc khóa CSDL tầng gọi (mục Idempotency);
//! domain không có đường tạo thứ hai cho cùng bản ghi.
//!
//! Đường nguồn không mang định danh thao tác trong chữ ký hiện có
//! đóng fail-closed bằng nghĩa vụ tầng gọi (không đổi aggregate
//! nguồn ở phần này), đúng mẫu hai sổ nhật ký:
//! `observe_time`/`confirm_provider_deletion`/
//! `confirm_source_deletion` của vòng đời, `observe_time`/
//! `confirm_provider_deletion` của xóa tệp, ba đường quan sát của
//! đóng tài khoản — mỗi giao dịch `Applied` phát thông báo mint
//! đúng một định danh thao tác nguồn cho giao dịch đó, tiêu hao/khử
//! trùng lặp vĩnh viễn như dưới. Thông báo vòng đời phát sau khi
//! space đã `Deleted` (xác nhận xóa nguồn, chủ cũ qua email) vẫn
//! enqueue bình thường: bản ghi giao độc lập vòng đời space.
//!
//! # Vòng đời giao, thứ tự kiểm cố định
//!
//! Mọi thao tác kiểm đúng thứ tự, lỗi ở bước nào dừng ở đó, bản ghi
//! không đổi khi lỗi, khẳng định đã trình bị cháy: (1) chính sách
//! lưu cùng bản ghi còn hợp lệ + đồng hồ (`now` không trước
//! `occurred_at`, không trước mốc tạo và không trước mốc sự kiện
//! cuối của bản ghi; rollback bị từ chối kể cả thử lại); (2) nhận
//! diện thử lại/xung đột: cùng [`NotificationOperationId`] exact mọi
//! trục với fingerprint thao tác cuối là `AlreadyApplied` không hiệu
//! ứng/không tăng `generation` (kể cả bản ghi terminal/tombstone,
//! `generation` cực đại), cùng UUID khác trục/thao tác là xung đột,
//! UUID trùng định danh nguồn/delivery/claim của bản ghi cũng xung
//! đột; (3) trạng thái + mốc theo từng thao tác, sai trạng thái là
//! `InvalidState`, chưa đến hạn là `NoChange` (claim/observe/purge)
//! không ghi/không tiêu hao định danh; (4) `generation` tăng checked
//! đúng 1 mỗi lần ghi `Applied`, tràn là lỗi không mutate. Sequence
//! lần thử đơn điệu từ 1, không tái dùng.
//!
//! - **Claim** chỉ từ `Pending`/`RetryScheduled` khi
//!   `next_attempt_at <= now <= occurred_at +
//!   max_delivery_age_seconds`, hoặc từ `Claimed` đã hết hạn claim
//!   (`now >= claim_expires_at`) để thu hồi: lần thử bị thu hồi tính
//!   là đã tiêu hao với `ClaimExpiredUnknownOutcome`; nếu đó là lần
//!   thử cuối thì claim thu hồi chuyển thẳng `DeadLetter` (cặp hiệu
//!   ứng dead-letter) thay vì cấp claim mới, kể cả đã quá tuổi giao
//!   (không gửi nữa). Quá tuổi giao, email bảo mật chuyển Expired và
//!   báo vận hành một lần. Kênh/loại khác từ chối claim mới bằng
//!   `InvalidState` (không gửi thông báo quá cũ; tầng gọi
//!   `observe_time` để hết hạn). Khẳng định đủ điều kiện
//!   ([`VerifiedNotificationEligibilityAssertion`]) phải đúng
//!   `delivery_id`/người nhận/lớp theo ma trận và `observed_at`
//!   **bằng đúng `now` của claim** (CTO-NOTIFY-01 bổ sung
//!   23/12/2026, dung sai 0 giây): tầng gọi kiểm lại trạng thái
//!   thật (tài khoản/thiết bị/danh tính email/tư cách thành viên)
//!   trong cùng giao dịch claim tại chính mốc `now` đó và mint
//!   đúng lớp; quan sát cũ hơn `now` — kể cả quan sát tại enqueue,
//!   tại kết cục lần trước hay tại claim trước — bị từ chối
//!   `AssertionMismatch` không mutate/không tiêu hao định danh,
//!   vì người nhận có thể đã bị thu hồi/rời space/đổi email sau
//!   quan sát đó mà trước claim. Không đủ điều kiện tại mốc claim
//!   thì tầng gọi `suppress` bản ghi `Pending`/`RetryScheduled`/
//!   `Claimed` trong chính giao dịch đó theo ma trận lý do dưới,
//!   không claim. Lớp cựu người nhận cũng đòi quan sát đúng mốc
//!   claim (trạng thái cựu người nhận được kiểm lại tại claim,
//!   không suy từ ảnh chụp enqueue). Domain đối chiếu lớp + mốc
//!   quan sát với kind/`now` nhưng không tự chứng minh được trạng
//!   thái thật (rủi ro tồn dư). Claim cấp `attempt =
//!   attempts_done + 1`, `claim_expires_at = now +
//!   claim_ttl_seconds` checked, hiệu ứng `Dispatch` duy nhất; tầng
//!   gọi chỉ gửi sau khi ghi claim nguyên tử. Hai claim sống cùng
//!   lúc trên một bản ghi là bất khả thi.
//! - **Record outcome** chỉ claim hiện hành đúng `claim_id` và
//!   `now < claim_expires_at` (cửa sổ nửa mở). Tại hoặc sau mốc
//!   hết hạn, kể cả chưa thu hồi, từ chối generic không mutate;
//!   exact-retry kết cục đã commit vẫn được nhận. `Delivered` nghĩa là **provider đã
//!   chấp nhận giao** (APNs/FCM/email provider nhận), không phải đã
//!   tới thiết bị/đã đọc; không trạng thái đã đọc/mở ở bất kỳ đường
//!   nào. Thất bại: `RecipientUnreachable` → `Suppressed` (+
//!   `InvalidatePushToken` nếu push); `PermanentProvider` →
//!   `DeadLetter` ngay bất kể số lần thử còn lại; lớp còn lại → nếu
//!   `attempt == max_attempts` thì `DeadLetter`, ngược lại
//!   `RetryScheduled` với `backoff = min(max_backoff_seconds,
//!   initial_backoff_seconds * 2^(attempt-1))` tính checked bão hòa
//!   tại trần backoff, biên jitter `bound = floor(backoff *
//!   jitter_percent / 100)` (floor, không ceil), `jitter_seconds`
//!   có dấu trong `[-bound, bound]` do **tầng gọi sinh ngẫu nhiên
//!   đều** trên khoảng đó rồi trình vào (domain tất định, chỉ kiểm
//!   biên; nguồn ngẫu nhiên thuộc tầng gọi, residual ở hợp đồng
//!   tầng gọi dưới), và `next_attempt_at = now +
//!   max(retry_after_seconds || 0, backoff + jitter_seconds)`
//!   checked: `retry_after_seconds` của `RateLimited` là **sàn**
//!   độ trễ, không bị jitter cộng thêm, không tính phần trăm trên
//!   nó và không bị trần backoff cắt, còn `backoff + jitter` được
//!   vượt trần backoff tối đa `jitter_percent`% (không clamp về
//!   trần). Nếu `next_attempt_at` vượt tuổi giao thì chuyển
//!   `Expired` thay vì hẹn thử lại quá tuổi. Thứ tự kiểm của
//!   `record_outcome`: exact-retry precheck → claim hiện hành →
//!   lớp thất bại trình được → jitter (biên theo backoff của lần
//!   thử đó); kết cục không hẹn thử lại đòi `jitter_seconds == 0`.
//!   Lệch jitter là `AssertionMismatch`, không mutate, không tiêu
//!   hao định danh thao tác. Lớp `ClaimExpiredUnknownOutcome` chỉ
//!   domain tự ghi khi claim hết hạn bị thu hồi, tầng gọi trình vào
//!   bị từ chối.
//! - **Suppress** từ `Pending`/`RetryScheduled`/`Claimed` (claim
//!   đang bay bị ức chế thì kết cục ghi sau của claim đó bị từ chối
//!   sai trạng thái; tầng gọi phải ức chế trong giao dịch kiểm điều
//!   kiện trước khi gửi. Ức chế chỉ chặn lần gửi mới, không xác
//!   nhận thu hồi hay hủy mail/push đã bay tới provider). Lý do phải
//!   khớp dạng người nhận: `DeviceRevokedOrLoggedOut`/
//!   `PushTokenMissing` chỉ push, `EmailIdentitySuperseded` chỉ
//!   `EmailIdentity` lớp còn đủ điều kiện (không áp cựu người nhận:
//!   email cũ cố ý gửi danh tính đã bị thay), `NoLongerSpaceMember`
//!   chỉ kind cấp space lớp còn đủ điều kiện, `AccountClosed` không
//!   áp cho lớp cựu người
//!   nhận, `RecipientUnreachable` chỉ qua `record_outcome` (không
//!   trình trực tiếp ở `suppress`). Không lý do tùy chọn/bật-tắt
//!   (chờ Smith). Riêng hai kind pending đăng ký thiết bị: **không
//!   ức chế chỉ vì pending đã hết hạn/bị hủy** (hay đã đăng ký) —
//!   bản ghi giao muộn vẫn là nhân chứng của sự kiện bắt đầu/hủy
//!   đã xảy ra, theo mẫu thư quá khứ; chỉ ức chế theo lý do đóng
//!   trên (thiết bị người nhận bị thu hồi/đăng xuất, mất push
//!   token, danh tính email đã bị thay trước claim, tài khoản
//!   đóng).
//! - **Observe time**: `Pending`/`RetryScheduled` quá tuổi giao
//!   (`now > occurred_at + max_delivery_age_seconds`) → `Expired`;
//!   `Claimed` hết hạn claim ở lần thử cuối → `DeadLetter` như claim
//!   thu hồi; `Claimed` hết hạn claim, chưa phải lần cuối và đã quá
//!   tuổi giao → `Expired` (lần thử đang bay tính đã tiêu hao, không
//!   cấp claim mới quá tuổi); còn lại `NoChange`, kể cả bản ghi
//!   terminal/tombstone. Không tự gửi, không tự claim.
//! - **Purge terminal** chỉ `Delivered`/`DeadLetter`/`Suppressed`/
//!   `Expired` khi `terminal_at + terminal_retention_seconds <=
//!   now` (cộng checked; tràn thì chưa hết retention, giữ lại) →
//!   `Deleted` tombstone chỉ giữ khóa khử trùng lặp + tóm tắt
//!   terminal + fingerprint thao tác cuối để thử lại exact không hồi
//!   sinh, hiệu ứng `NotificationRecordPurged`; chưa tới mốc là
//!   `NoChange` không tiêu hao định danh, bản ghi chưa terminal là
//!   `InvalidState`. Đổi chính sách là ghi lại bản ghi + binding kỳ
//!   vọng mới cùng giao dịch ở tầng gọi; domain không tự nới và
//!   không có đường xóa tombstone.
//!
//! Đúng một hiệu ứng mỗi lần ghi `Applied`, trừ ba cặp đóng theo
//! thứ tự cố định. Email bảo mật hết hạn phát NotificationExpired rồi
//! AlertOperations (§11). Dead-letter phát `NotificationDeadLettered` rồi
//! `AlertOperations` (§12.1 hàng chờ lỗi có cảnh báo, không im lặng
//! bỏ qua); `RecipientUnreachable` trên push phát
//! `NotificationSuppressed` rồi `InvalidatePushToken` (xóa push
//! token khi provider báo token chết). Phi-hiệu-ứng tường minh:
//! không đánh dấu đã đọc/mở, không thu hồi phiên/thiết bị/lease,
//! không xoay epoch, không hủy lời mời, không giải phóng quota,
//! không xóa nội dung/đối tượng provider, không đổi tùy chọn thông
//! báo, không xóa push token ngoài hiệu ứng `InvalidatePushToken`
//! đúng thiết bị/lần thử đó.
//!
//! # Idempotency / rehydrate fail-closed
//!
//! Khóa khử trùng lặp enqueue là `(source UUID, kind exact, người
//! nhận exact)` — kênh suy từ người nhận nên không trục kênh riêng;
//! cùng hiệu ứng fan-out nhiều người nhận/kênh là nhiều bản ghi khác
//! khóa, thử lại giao dịch nguồn exact không tạo bản ghi trùng.
//! Tầng gọi giữ chỉ mục duy nhất trên khóa đó + `delivery_id` duy
//! nhất, khử trùng lặp **vĩnh viễn** kể cả sau purge tombstone (bao
//! A-B-A), cùng giao dịch với lần ghi aggregate nguồn + mọi bản ghi
//! giao của hiệu ứng đó (fan-out tất-cả-hoặc-không: một bản ghi lỗi
//! rollback toàn giao dịch nguồn). Một UUID không tái dùng giữa các
//! biến thể nguồn, [`NotificationDeliveryId`],
//! [`NotificationOperationId`] và [`NotificationClaimId`] của cùng
//! sự kiện. Domain chỉ nhận diện thao tác cuối của chính bản ghi; bị
//! từ chối không tiêu hao định danh nhưng khẳng định đã trình bị
//! cháy.
//!
//! Giao là **ít-nhất-một-lần**, không hứa đúng-một-lần tuyệt đối:
//! claim ghi trước khi gửi, kết cục ghi sau khi provider trả lời;
//! crash giữa hai mốc làm lần thử sau gửi lại có thể trùng phía
//! người nhận. Tầng gọi truyền khóa khử trùng lặp phía provider suy
//! từ `delivery_id` nếu provider hỗ trợ (ví dụ Message-ID email)
//! nhưng không hứa provider khử trùng lặp được. Khử trùng lặp ở
//! khóa enqueue, không ở phía provider.
//!
//! [`NotificationDelivery::to_record`]/`NotificationDelivery::rehydrate`:
//! binding kỳ vọng độc lập (delivery, nguồn, kind, người nhận, ngữ
//! cảnh, chính sách) suy từ hàng CSDL/khóa khử trùng lặp, không chép
//! từ bản ghi; lệch là `SnapshotMismatch`, chính sách không hợp lệ
//! là `InvalidPolicy`. Dựng lại fail-closed mọi bản ghi bất khả thi:
//! ma trận lệch; trạng thái lệch số lần thử (`Claimed.attempt =
//! attempts_done + 1 <= max_attempts`, `Delivered.attempts >= 1`,
//! `DeadLetter` do cạn lần thử thì `attempts == max_attempts`, do
//! `PermanentProvider`/claim hết hạn thì lớp thất bại cuối phải
//! khớp, `Expired`/`Suppressed` không vượt `max_attempts`); mốc
//! thời gian giảm/trước `occurred_at`/sau `now` hoặc sớm hơn mốc
//! khả thi của số lần thử đã ghi (chuyển lần thử hoặc thu hồi sau
//! `claim_ttl` hoặc chờ hết `backoff - bound` của lần trước —
//! jitter âm rút ngắn được tới biên đó, claim theo đúng đường
//! fingerprint đã ghi, dead-letter claim hết hạn sau
//! `claim_expires_at` lần cuối, tombstone hết hạn chưa lần thử nào
//! phải quá tuổi giao);
//! `next_attempt_at`
//! lệch lịch exact suy từ fingerprint kết cục cuối (backoff đã áp,
//! jitter có dấu, sàn `retry_after`); claim hết hạn trước khi
//! claim; terminal còn claim
//! sống; tombstone còn trạng thái giao chi tiết hoặc thao tác cuối
//! không phải purge; fingerprint thao tác cuối lệch trạng
//! thái/`generation`; `generation` ngoài khoảng khả thi exact suy
//! từ tạo + số lần ghi đã áp (mỗi lần thử tối đa claim + kết cục, ức
//! chế/hết hạn/purge tối đa một lần mỗi loại — trần, không chỉ sàn).
//! Rehydrate chỉ chứng minh tính khả thi của bản ghi, không chứng
//! minh toàn bộ lịch sử — hàng rào binding + CSDL tầng gọi là chịu
//! lực (rủi ro tồn dư như các aggregate khác).
//!
//! Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục/fingerprint không
//! `Clone`/`Copy`/`Default`/`Serialize`; chính sách/nguồn/kind/
//! người nhận/ngữ cảnh/trạng thái/lớp thất bại/lý do ức chế/ưu tiên
//! không `Default`/`Serialize` (trục giá trị `Clone`/`Copy` là cố
//! ý, trừ kind đóng tài khoản mang `Vec` thì không `Copy`), không
//! cache qua request. `Debug` che toàn bộ (chỉ tên kiểu/
//! `generation`, `claim_id` không bao giờ lộ); ra ngoài chỉ
//! `public_code` generic duy nhất `notification.delivery_not_available`
//! cho mọi lỗi, không oracle phân biệt bản ghi/người nhận tồn tại.
//!
//! # Hợp đồng tầng gọi / DB
//!
//! Một giao dịch duy nhất cho mỗi thao tác nguồn: ghi bản ghi
//! aggregate nguồn CAS `generation` + mọi bản ghi giao enqueue từ
//! hiệu ứng thông báo của kết cục đó + outbox hiệu ứng còn lại + sổ
//! khử trùng lặp vĩnh viễn; lỗi bất kỳ bước nào rollback toàn bộ,
//! không để hiệu ứng nguồn đã commit mà thông báo thiếu, và ngược
//! lại. Người nhận/ngữ cảnh/chính sách/`now` suy từ CSDL/server
//! trong giao dịch đó, không từ request/đồng hồ máy khách; chỉ mint
//! khẳng định enqueue sau khi kiểm kết cục `Applied` + hiệu ứng
//! đúng kind của chính giao dịch đó.
//!
//! Worker (khi nối thật, sau G1/ADR-0004): chọn bản ghi đến hạn theo
//! `next_attempt_at`, ưu tiên `Security`, claim nguyên tử CAS
//! `generation` trong giao dịch kiểm lại đủ điều kiện người nhận
//! tại chính mốc `now` của claim (tài khoản còn hoạt động, thiết
//! bị còn tin cậy + còn push token, danh tính email còn hiện tại,
//! tư cách thành viên còn đúng — hoặc lớp cựu người nhận theo ma
//! trận; `observed_at` bằng đúng `now`, dung sai 0 giây, quan sát
//! từ enqueue/kết cục trước không dùng lại được); không đủ điều
//! kiện thì `suppress` bản ghi đang chờ/đang claim trong chính
//! giao dịch đó, không gửi. Địa chỉ email/
//! push token giải quyết lúc dispatch từ CSDL, không nằm trong
//! domain; token đã xoay từ lúc enqueue thì gửi token hiện tại của
//! đúng thiết bị đó, và `InvalidatePushToken` chỉ xóa token nếu còn
//! đúng token đã dùng ở lần thử đó (tầng gọi so phiên bản token
//! trong CSDL), không xóa token mới. Payload phía provider theo
//! allowlist data map mục 7: push chỉ mã loại thông báo + tham
//! chiếu mờ cần mở app; email chỉ địa chỉ nhận + mẫu cố định theo
//! kind; cấm ảnh, tên tệp, tên space, tên thành viên, nội dung
//! nhạy cảm, pixel theo dõi mở. Riêng năm kind thiết bị:
//! payload provider chỉ mã kind + tham chiếu mờ, cấm
//! `pending_id`/ứng viên/chủ thể bị thu hồi/cặp máy cũ-mới/digest
//! fingerprint-nền tảng/tên thiết bị/`SpaceId`/tên space/thành
//! viên/tệp — các định danh đó chỉ nằm trong bản ghi domain,
//! mẫu thư không nêu tên/định danh thiết bị chủ thể. Payload
//! `AlertOperations` khi email bảo mật hết hạn chỉ chuyển loại và ID
//! delivery vào hàng đợi nội bộ, cấm ghi ID ra log/nhãn. Dead-letter chỉ số
//! lần thử + lớp thất bại (tối đa mã kind/kênh aggregate), cấm
//! mọi định danh. Rate-limit enqueue/dispatch và trần fan-out mỗi
//! hiệu ứng thuộc tầng gọi/cấu hình (chờ Smith). Số đo/log phía vận
//! hành chỉ trường allowlist (mã loại, kênh, lớp kết cục, độ trễ),
//! nhãn không chứa định danh người dùng/space/thiết bị; dead-letter
//! phải tới cảnh báo vận hành thật khi nối dây, không im lặng.
//! Retention bản ghi terminal + số phận hàng tombstone ghi vào data
//! map công bố trước G6 (metadata giao thông báo là dữ liệu cá nhân,
//! §4.2); xóa hàng tombstone là quyết định vận hành/pháp lý sau.
//!
//! Jitter: tầng gọi sinh `jitter_seconds` ngẫu nhiên **đều** trên
//! `[-bound, bound]` của lần thử đó (bound ở mục vòng đời trên)
//! bằng nguồn ngẫu nhiên phía server và trình vào `record_outcome`;
//! domain không tự sinh ngẫu nhiên và không kiểm được tính đều —
//! nguồn ngẫu nhiên + phân phối đều là residual của tầng gọi,
//! domain chỉ từ chối giá trị ngoài biên. Cảnh báo tần suất đăng
//! ký thiết bị (`EnrollmentRateLimitWarning`): tầng gọi enqueue
//! **email + push máy chính** trong cùng giao dịch với lần đăng ký
//! phát hiệu ứng cảnh báo; máy chính đã `Revoked` thì chỉ enqueue
//! email (không push tới máy đã thu hồi, không đổi sang máy phụ).
//!
//! # Điểm chờ Smith (đóng fail-closed / tham số hóa)
//!
//! Tập thông báo sản phẩm ngoài năm kind thiết bị đã đóng
//! bảng người nhận (kind nào gửi push/email/cả hai, gửi cho thiết
//! bị nào, phía còn lại nhận kênh nào) kèm mẫu thư/push, tiêu
//! đề, ngôn ngữ, deep link và nhà cung cấp email/push (D11); kênh
//! cảnh báo vận hành cho dead-letter và email bảo mật hết hạn; ma trận ức chế khi người nhận
//! đổi trạng thái trước lúc gửi (hiện đóng theo trên) và tùy chọn/
//! bật-tắt thông báo (hiện không đường ức chế theo tùy chọn);
//! bounce/complaint muộn, sổ push token, thông báo cấu hình trước
//! lần xem kế tiếp, hộp thư/gom nhóm; xác nhận cấm theo dõi mở/đọc
//! vĩnh viễn (hiện không trạng thái đã đọc, không pixel) và
//! retention metadata giao trong data map trước G6 cùng số phận hàng
//! tombstone.
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryPolicy;
//! let _value = NotificationDeliveryPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationSource;
//! let _value = NotificationSource::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationKind;
//! let _value = NotificationKind::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationRecipient;
//! let _value = NotificationRecipient::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationContext;
//! let _value = NotificationContext::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryState;
//! let _value = NotificationDeliveryState::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationFailureClass;
//! let _value = NotificationFailureClass::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationSuppressionReason;
//! let _value = NotificationSuppressionReason::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationPriority;
//! let _value = NotificationPriority::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDelivery;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<NotificationDelivery>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<NotificationDeliveryRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::VerifiedNotificationEnqueueAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedNotificationEnqueueAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::VerifiedNotificationEligibilityAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedNotificationEligibilityAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<NotificationDeliveryEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<NotificationDeliveryOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationOperationFingerprint;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<NotificationOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDelivery;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationDelivery>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryPolicy;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationDeliveryPolicy>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationKind;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationKind>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryState;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationDeliveryState>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryEffect;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationDeliveryEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryOutcome;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationDeliveryOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationOperationFingerprint;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDelivery;
//! let _value = NotificationDelivery::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryRecord;
//! let _value = NotificationDeliveryRecord::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::VerifiedNotificationEnqueueAssertion;
//! let _value = VerifiedNotificationEnqueueAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::VerifiedNotificationEligibilityAssertion;
//! let _value = VerifiedNotificationEligibilityAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryEffect;
//! let _value = NotificationDeliveryEffect::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryOutcome;
//! let _value = NotificationDeliveryOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationOperationFingerprint;
//! let _value = NotificationOperationFingerprint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDeliveryRecord;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationDeliveryRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::VerifiedNotificationEnqueueAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedNotificationEnqueueAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::VerifiedNotificationEligibilityAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedNotificationEligibilityAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationSource;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationSource>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationRecipient;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationRecipient>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationContext;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationContext>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationFailureClass;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationFailureClass>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationSuppressionReason;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationSuppressionReason>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationPriority;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<NotificationPriority>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `NotificationDeliveryRecord::from_storage` (arity 11),
//! `NotificationDelivery::rehydrate` (arity 3)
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
//! use duovault_domain::notification_delivery::NotificationDeliveryRecord;
//! let _ = NotificationDeliveryRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::notification_delivery::NotificationDelivery;
//! let _ = NotificationDelivery::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier B)
//!
//! `VerifiedNotificationEnqueueAssertion::from_server_verification`,
//! `VerifiedNotificationEligibilityAssertion::from_server_verification`
//! đã thu xuống `pub(crate)`: caller hợp lệ ngoài crate hiện không có;
//! chỉ nội bộ domain (gồm domain test) gọi. Không blanket-seal, không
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
//! let _ = duovault_domain::notification_delivery::VerifiedNotificationEnqueueAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::notification_delivery::VerifiedNotificationEligibilityAssertion::from_server_verification;
//! ```
//!
//! # Tripwire visibility constructor aggregate đã thu hẹp
//!
//! `NotificationDelivery::create` đã thu xuống `pub(crate)`: caller hợp lệ ngoài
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
//! let _ = duovault_domain::notification_delivery::NotificationDelivery::create;
//! ```

use std::fmt;

use thiserror::Error;
use uuid::Uuid;

use crate::account_closure::{DeletionTaskOutcome, ObligationRef};
use crate::account_lock::AccountLockNotificationPhase;
use crate::cloud_connection::CloudConnectionNotificationKind;
use crate::device_registry::PendingDeviceCanceller;
use crate::email_change::EmailChangeNotificationKind;
use crate::ids::{
    AccountClosureId, AccountClosureOperationId, AccountId, AccountLockOperationId,
    CloudConnectionOperationId, DeviceId, DeviceOperationId, EmailChangeOperationId,
    EmailIdentityId, ItemOperationId, LifecycleOperationId, NotificationClaimId,
    NotificationDeliveryId, NotificationOperationId, OtpVerificationAttemptId,
    PendingDeviceEnrollmentId, RecoveryKeyAttemptId, SpaceCloudMigrationOperationId, SpaceId,
    UploadOperationId, VaultBackupOperationId, VaultTransferOperationId,
};
use crate::invite::UnixSeconds;
use crate::item_deletion::{ItemAuditKind, ItemNotifyTarget};
use crate::lifecycle::{LifecycleEventKind, NotifyTarget, notify_target_event_allowed};
use crate::otp_passkey_defence::OtpPurpose;
use crate::space_cloud_migration::SpaceCloudMigrationNotificationKind;
use crate::upload::{UploadAuditKind, UploadNotifyTarget};
use crate::vault_backup::VaultBackupNotificationKind;
use crate::vault_transfer::VaultTransferNotificationKind;

const PUBLIC_CODE: &str = "notification.delivery_not_available";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Getter `Copy`/tham chiếu cùng tên trường cho aggregate và bản ghi
/// của nó: một định nghĩa duy nhất thay vì chép từng getter giống
/// hệt ở hai kiểu (getter có doc riêng vẫn viết tường minh).
macro_rules! field_getters {
    (copy $name:ident; $($field:ident: $ty:ty),+ $(,)?) => {
        impl $name {
            $(
                #[must_use]
                pub const fn $field(&self) -> $ty {
                    self.$field
                }
            )+
        }
    };
    (ref $name:ident; $($field:ident: $ty:ty),+ $(,)?) => {
        impl $name {
            $(
                #[must_use]
                pub const fn $field(&self) -> &$ty {
                    &self.$field
                }
            )+
        }
    };
}

/// Trục fingerprint có cùng tên ở cả năm biến thể: một macro sinh
/// getter thay match viết tay từng trục.
macro_rules! fingerprint_field {
    ($($name:ident: $ty:ty),+ $(,)?) => {$(
        const fn $name(&self) -> $ty {
            match self {
                Self::Claim { $name, .. }
                | Self::RecordOutcome { $name, .. }
                | Self::Suppress { $name, .. }
                | Self::ObserveTime { $name, .. }
                | Self::PurgeTerminal { $name, .. } => *$name,
            }
        }
    )+};
}

/// Chính sách giao do tầng gọi truyền tường minh và lưu cùng bản ghi
/// lúc enqueue (ảnh chụp: đổi cấu hình không đổi lịch của bản ghi
/// đang bay). Mọi giá trị đã chốt ở [`crate::cto_policy`]
/// (CTO-NOTIFY-01, constructor tầng A
/// [`NotificationDeliveryPolicy::cto`]): jitter là
/// `jitter_percent` phần trăm của backoff từng lần thử, biên
/// `floor(backoff * jitter_percent / 100)` giây, tầng gọi sinh
/// ngẫu nhiên đều trong `[-bound, bound]`; không `Default`. Hợp lệ
/// khi `max_attempts >= 1`, mọi giây dương, `jitter_percent` không
/// vượt trần CTO, `max_backoff_seconds >=
/// initial_backoff_seconds`, và mọi trục không vượt trần CTO tương
/// ứng trong `validate`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NotificationDeliveryPolicy {
    pub max_attempts: u32,
    pub initial_backoff_seconds: i64,
    pub max_backoff_seconds: i64,
    pub jitter_percent: u32,
    pub claim_ttl_seconds: i64,
    pub max_delivery_age_seconds: i64,
    pub terminal_retention_seconds: i64,
}

impl NotificationDeliveryPolicy {
    fn validate(self) -> Result<(), NotificationDeliveryError> {
        if self.max_attempts == 0
            || self.max_attempts > crate::cto_policy::NOTIFICATION_MAX_ATTEMPTS
            || self.initial_backoff_seconds <= 0
            || self.initial_backoff_seconds > crate::cto_policy::NOTIFICATION_INITIAL_BACKOFF_SECS
            || self.max_backoff_seconds < self.initial_backoff_seconds
            || self.max_backoff_seconds > crate::cto_policy::NOTIFICATION_MAX_BACKOFF_SECS
            || self.jitter_percent > crate::cto_policy::NOTIFICATION_JITTER_PERCENT
            || self.claim_ttl_seconds <= 0
            || self.claim_ttl_seconds > crate::cto_policy::NOTIFICATION_CLAIM_TTL_SECS
            || self.max_delivery_age_seconds <= 0
            || self.max_delivery_age_seconds > crate::cto_policy::NOTIFICATION_MAX_DELIVERY_AGE_SECS
            || self.terminal_retention_seconds <= 0
            || self.terminal_retention_seconds
                > crate::cto_policy::NOTIFICATION_TERMINAL_RETENTION_SECS
        {
            return Err(NotificationDeliveryError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Nguồn của một bản ghi giao: đúng định danh thao tác của aggregate
/// nguồn đã phát hiệu ứng thông báo. Một UUID không tái dùng giữa
/// các biến thể này, [`NotificationDeliveryId`],
/// [`NotificationOperationId`] và [`NotificationClaimId`] của cùng
/// sự kiện.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationSource {
    Lifecycle(LifecycleOperationId),
    ItemDeletion(ItemOperationId),
    Upload(UploadOperationId),
    EmailChange(EmailChangeOperationId),
    DeviceRegistry(DeviceOperationId),
    /// Pending đăng ký thiết bị bắt đầu/bị hủy: nguồn là đúng
    /// định danh pending của sự kiện (begin/hủy không có định
    /// danh thao tác sổ thiết bị), chỉ cặp kind pending của
    /// [`DeviceNotificationKind`] qua ma trận và định danh trong
    /// kind phải khớp exact nguồn này.
    PendingDevice(PendingDeviceEnrollmentId),
    CloudConnection(CloudConnectionOperationId),
    VaultBackup(VaultBackupOperationId),
    VaultTransfer(VaultTransferOperationId),
    SpaceCloudMigration(SpaceCloudMigrationOperationId),
    AccountClosure(AccountClosureOperationId),
    RecoveryKeyAttempt(RecoveryKeyAttemptId),
    /// Đúng lần thử kiểm mã OTP gây đốt challenge nhân chứng;
    /// chỉ trục nguồn khử trùng lặp, payload kind không mang
    /// challenge/email/passkey ID.
    OtpAttempt(OtpVerificationAttemptId),
    /// Đúng thao tác khóa/mở tài khoản gây sự kiện; payload kind
    /// chỉ pha, không lý do/actor/đích.
    AccountLock(AccountLockOperationId),
}

impl NotificationSource {
    const fn operation_uuid(self) -> Uuid {
        match self {
            Self::Lifecycle(id) => id.as_uuid(),
            Self::ItemDeletion(id) => id.as_uuid(),
            Self::Upload(id) => id.as_uuid(),
            Self::EmailChange(id) => id.as_uuid(),
            Self::DeviceRegistry(id) => id.as_uuid(),
            Self::PendingDevice(id) => id.as_uuid(),
            Self::CloudConnection(id) => id.as_uuid(),
            Self::VaultBackup(id) => id.as_uuid(),
            Self::VaultTransfer(id) => id.as_uuid(),
            Self::SpaceCloudMigration(id) => id.as_uuid(),
            Self::AccountClosure(id) => id.as_uuid(),
            Self::RecoveryKeyAttempt(id) => id.as_uuid(),
            Self::OtpAttempt(id) => id.as_uuid(),
            Self::AccountLock(id) => id.as_uuid(),
        }
    }
}

/// Bốn biến thể hiệu ứng thông báo đổi email, gương đúng hiệu ứng
/// nguồn; người nhận cụ thể chốt lúc sự kiện, không nằm ở đây ngoài
/// danh tính đích của phía còn lại.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailChangeNotificationDeliveryKind {
    OldEmailAddress { kind: EmailChangeNotificationKind },
    NewEmailAddress { kind: EmailChangeNotificationKind },
    AllTrustedDevices { kind: EmailChangeNotificationKind },
    SpaceCounterpartsEmailDisplayChanged { to: EmailIdentityId },
}

/// Hiệu ứng thông báo sổ thiết bị; `device_id`/cặp máy/
/// `candidate_device_id` là chủ thể sự kiện, **không phải người
/// nhận** (trừ ràng buộc người nhận đóng của cảnh báo tần suất
/// đăng ký và cấm push tới chủ thể ở năm kind thiết bị,
/// ghi ở từng biến thể).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceNotificationKind {
    /// Pending đăng ký thiết bị vừa bắt đầu (AC-28): nguồn bắt
    /// buộc `PendingDevice(pending_id)` khớp exact, ngữ cảnh
    /// `Account` của tài khoản, người nhận push/email của đúng
    /// tài khoản đó và push tới `candidate_device_id` bị từ chối
    /// — ứng viên không bao giờ nhận thông báo này. Bảng người
    /// nhận đóng (mọi máy `Active` trừ ứng viên + đúng một email
    /// hiện tại) do
    /// [`crate::device_registry::AccountDeviceRegistry::device_enrollment_notification_recipients`]
    /// chốt tại sự kiện; ma trận ở đây ép phần kiểm được từ bản
    /// ghi giao. Pending hết hạn theo đồng hồ không có kind
    /// thông báo: hết hạn không phải transition.
    PendingBegun {
        pending_id: PendingDeviceEnrollmentId,
        candidate_device_id: DeviceId,
    },
    /// Pending đăng ký thiết bị vừa bị hủy: như
    /// [`DeviceNotificationKind::PendingBegun`], thêm lớp actor
    /// hủy (không định danh actor). Không ức chế bản ghi này hay
    /// bản ghi bắt đầu chỉ vì pending đã hủy/hết hạn: giao muộn
    /// vẫn là nhân chứng của sự kiện đã xảy ra (mẫu thư quá khứ).
    PendingCancelled {
        pending_id: PendingDeviceEnrollmentId,
        candidate_device_id: DeviceId,
        cancelled_by: PendingDeviceCanceller,
    },
    /// Thiết bị vừa đăng ký: nguồn `DeviceRegistry`, người nhận
    /// push/email của đúng tài khoản ngữ cảnh, push tới chính
    /// `device_id` chủ thể bị từ chối (email và push máy khác
    /// qua) — thiết bị mới không nhận thông báo đăng ký của
    /// chính nó.
    Enrolled { device_id: DeviceId },
    /// Thiết bị vừa bị thu hồi: nguồn `DeviceRegistry`, người
    /// nhận push/email của đúng tài khoản ngữ cảnh, push tới
    /// chính `device_id` bị thu hồi bị từ chối — máy bị thu hồi
    /// không nhận push sau thu hồi, nhân chứng là máy `Active`
    /// còn lại (gồm actor) + email hiện tại theo bảng đóng
    /// [`crate::device_registry::AccountDeviceRegistry::device_revoked_notification_recipients`].
    Revoked { device_id: DeviceId },
    /// Máy chính vừa chuyển: nguồn `DeviceRegistry`, cặp máy
    /// khác nhau, người nhận push/email của đúng tài khoản ngữ
    /// cảnh, push tới cả `from_device_id` (máy cũ còn `Active`
    /// thành phụ hay đã `Revoked`) lẫn `to_device_id` (máy mới
    /// `Active`) đều bị từ chối — nhân chứng là máy `Active`
    /// còn lại ngoài cặp chủ thể + email hiện tại theo bảng
    /// đóng
    /// [`crate::device_registry::AccountDeviceRegistry::primary_transferred_notification_recipients`].
    PrimaryTransferred {
        from_device_id: DeviceId,
        to_device_id: DeviceId,
    },
    /// Cảnh báo gần trần tần suất đăng ký thiết bị (đăng ký thành
    /// công làm số đếm cửa sổ bằng đúng ngưỡng cảnh báo CTO):
    /// `device_id` là thiết bị vừa đăng ký, `primary_device_id` là
    /// con trỏ máy chính lúc đăng ký, hai máy khác nhau. Người
    /// nhận đóng theo ma trận: email của đúng tài khoản ngữ cảnh,
    /// hoặc push đúng `primary_device_id` (push máy phụ bị từ
    /// chối); tầng gọi enqueue email + push máy chính cùng giao
    /// dịch, máy chính đã thu hồi thì chỉ email.
    EnrollmentRateLimitWarning {
        device_id: DeviceId,
        primary_device_id: DeviceId,
    },
}

/// Hiệu ứng thông báo kết nối cloud: thường hoặc sự kiện bảo mật
/// (chỉ `DisconnectedByOwner`, ma trận đóng ở doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudNotificationDeliveryKind {
    Owner(CloudConnectionNotificationKind),
    OwnerSecurityEvent(CloudConnectionNotificationKind),
}

/// Hiệu ứng thông báo sao lưu két: thường hoặc sự kiện bảo mật (chỉ
/// `BackupDisabled`, ma trận đóng ở doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultBackupNotificationDeliveryKind {
    Owner(VaultBackupNotificationKind),
    OwnerSecurityEvent(VaultBackupNotificationKind),
}

/// Loại thông báo của bản ghi: union đóng bọc nguyên payload hiệu
/// ứng nguồn, không sao chép biến thể kind con, không kind lượt xem,
/// không chuỗi tự do. Chỉ biến thể đóng tài khoản mang `Vec` nên
/// kiểu này `Clone` nhưng không `Copy`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum NotificationKind {
    Lifecycle {
        target: NotifyTarget,
        kind: LifecycleEventKind,
    },
    ItemDeletion {
        target: ItemNotifyTarget,
        kind: ItemAuditKind,
    },
    Upload {
        target: UploadNotifyTarget,
        kind: UploadAuditKind,
    },
    EmailChange(EmailChangeNotificationDeliveryKind),
    Device(DeviceNotificationKind),
    CloudConnection(CloudNotificationDeliveryKind),
    VaultBackup(VaultBackupNotificationDeliveryKind),
    VaultTransfer {
        kind: VaultTransferNotificationKind,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
    },
    SpaceCloudMigration {
        kind: SpaceCloudMigrationNotificationKind,
    },
    ClosureResultEmail {
        outcome: DeletionTaskOutcome,
        undeleted: Vec<ObligationRef>,
    },
    /// Khóa tạm đường trình khóa khôi phục (CTO-AUTH-01 bổ
    /// sung 22/12/2026): chỉ phát ở lần sai liên tiếp thứ 5 và
    /// thứ 9 của một chuỗi sai, người nhận là email/push của
    /// đúng tài khoản ngữ cảnh.
    RecoveryKeyAttemptLockout {
        consecutive_failures: u32,
    },
    /// Nhân chứng đốt challenge OTP ở lần sai thứ 5
    /// (CTO-AUTH-01/CTO-NOTIFY-01 bổ sung 22/12/2026): tối đa
    /// một lần witness mỗi tài khoản trong cửa sổ 24 giờ,
    /// payload báo số lần đốt đã nén từ lần witness trước;
    /// người nhận là email/push của đúng tài khoản ngữ cảnh
    /// theo bảng nhân chứng ở doc module. Không
    /// challenge/email/passkey ID, mã OTP, thẻ HMAC, địa chỉ
    /// email, IP hay thiết bị.
    OtpChallengeBurned {
        purpose: OtpPurpose,
        suppressed_burns_since_last_witness: u32,
    },
    /// Khóa/mở tài khoản phòng thủ (CTO-AUTH-01/CTO-NOTIFY-01
    /// bổ sung 22/12/2026): payload chỉ pha, người nhận push/
    /// email của đúng tài khoản ngữ cảnh theo bảng người nhận
    /// `AccountLock` ở doc module. Không lý do khóa, actor,
    /// email/IP/passkey trong payload.
    AccountLock {
        phase: AccountLockNotificationPhase,
    },
}

impl NotificationKind {
    /// Ưu tiên suy đóng từ kind (bảng ở doc module); tầng gọi xếp
    /// hàng `Security` trước `Standard`, không trình bool.
    #[must_use]
    pub const fn priority(&self) -> NotificationPriority {
        match self {
            Self::Lifecycle { kind, .. } => match kind {
                LifecycleEventKind::SecurityLockSet
                | LifecycleEventKind::SecurityLockCleared
                | LifecycleEventKind::AccountClosedDeletingSpace => NotificationPriority::Security,
                _ => NotificationPriority::Standard,
            },
            Self::EmailChange(_)
            | Self::Device(_)
            | Self::VaultTransfer { .. }
            | Self::ClosureResultEmail { .. }
            | Self::RecoveryKeyAttemptLockout { .. }
            | Self::OtpChallengeBurned { .. }
            | Self::AccountLock { .. } => NotificationPriority::Security,
            Self::CloudConnection(CloudNotificationDeliveryKind::OwnerSecurityEvent(_))
            | Self::VaultBackup(VaultBackupNotificationDeliveryKind::OwnerSecurityEvent(_)) => {
                NotificationPriority::Security
            }
            Self::ItemDeletion { .. }
            | Self::Upload { .. }
            | Self::CloudConnection(CloudNotificationDeliveryKind::Owner(_))
            | Self::VaultBackup(VaultBackupNotificationDeliveryKind::Owner(_))
            | Self::SpaceCloudMigration { .. } => NotificationPriority::Standard,
        }
    }

    const fn is_space_level(&self) -> bool {
        matches!(
            self,
            Self::Lifecycle { .. }
                | Self::ItemDeletion { .. }
                | Self::Upload { .. }
                | Self::SpaceCloudMigration { .. }
        )
    }
}

/// Người nhận cụ thể đã chốt tại thời điểm sự kiện, đóng theo dạng;
/// kênh suy từ dạng ([`NotificationRecipient::channel`]), không
/// trường kênh riêng để lệch được. Không địa chỉ email/token push
/// trong bất kỳ biến thể nào: địa chỉ/token giải quyết lúc dispatch
/// từ CSDL phía tầng gọi.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationRecipient {
    /// Push tới đúng thiết bị này của tài khoản (token hiện tại của
    /// thiết bị lúc dispatch).
    PushDevice {
        account_id: AccountId,
        device_id: DeviceId,
    },
    /// Email tới đúng danh tính email này của tài khoản.
    EmailIdentity {
        account_id: AccountId,
        email_identity_id: EmailIdentityId,
    },
    /// Email đã đăng ký của chủ cũ đã đóng tài khoản (địa chỉ tầng
    /// gọi giữ tách khỏi tài khoản đã đóng).
    FormerOwnerEmail { account_id: AccountId },
    /// Email liên hệ giữ lại của tác vụ đóng tài khoản cho email kết
    /// quả duy nhất.
    RetainedClosureContact {
        account_id: AccountId,
        closure_id: AccountClosureId,
    },
}

/// Kênh giao suy đóng từ dạng người nhận.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationChannel {
    Push,
    Email,
}

impl NotificationRecipient {
    #[must_use]
    pub const fn channel(self) -> NotificationChannel {
        match self {
            Self::PushDevice { .. } => NotificationChannel::Push,
            Self::EmailIdentity { .. }
            | Self::FormerOwnerEmail { .. }
            | Self::RetainedClosureContact { .. } => NotificationChannel::Email,
        }
    }

    const fn account_id(self) -> AccountId {
        match self {
            Self::PushDevice { account_id, .. }
            | Self::EmailIdentity { account_id, .. }
            | Self::FormerOwnerEmail { account_id }
            | Self::RetainedClosureContact { account_id, .. } => account_id,
        }
    }

    const fn is_push_or_email_identity(self) -> bool {
        matches!(self, Self::PushDevice { .. } | Self::EmailIdentity { .. })
    }

    /// Push tới đúng thiết bị này (chủ thể bị loại khỏi bảng người
    /// nhận năm kind thiết bị, máy chính nhận cảnh báo tần suất).
    fn is_push_to(self, device_id: DeviceId) -> bool {
        matches!(self, Self::PushDevice { device_id: recipient, .. } if recipient == device_id)
    }
}

/// Ngữ cảnh tối thiểu cho mẫu thư/deep link (mã loại + ID nội bộ):
/// space của sự kiện cấp space, hoặc tài khoản của sự kiện cấp tài
/// khoản (phía còn lại đổi email: tài khoản đã đổi). Không
/// `item_id`, không tên space.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationContext {
    Space(SpaceId),
    Account(AccountId),
}

/// Lớp đủ điều kiện của người nhận lúc claim, suy đóng từ kind theo
/// ma trận ở doc module; tầng gọi kiểm trạng thái thật trong giao
/// dịch claim và mint đúng lớp qua
/// [`VerifiedNotificationEligibilityAssertion`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationEligibilityClass {
    /// Người nhận còn đủ điều kiện hiện tại (tài khoản hoạt động,
    /// thiết bị tin cậy, danh tính email hiện tại, tư cách thành
    /// viên còn đúng).
    RecipientStillEligible,
    /// Thông báo cố ý gửi cựu người nhận (thành viên/chủ cũ, email
    /// cũ, chủ cũ đã đóng, kết quả đóng tài khoản): không ức chế vì
    /// đã rời/đã đóng/đã thay danh tính.
    FormerRecipientNotice,
}

/// Ưu tiên xếp hàng suy đóng từ kind.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationPriority {
    Security,
    Standard,
}

/// Lớp thất bại của một lần thử, đóng, không chuỗi lỗi provider.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationFailureClass {
    /// Lỗi provider tạm thời, thử lại theo backoff.
    TransientProvider,
    /// Provider giới hạn tần suất (429 lùi lại, §12.1);
    /// `retry_after_seconds` dương nếu provider cho biết.
    RateLimited { retry_after_seconds: Option<i64> },
    /// Lỗi provider vĩnh viễn: dead-letter ngay.
    PermanentProvider,
    /// Người nhận không tới được (token chết/hộp thư không tồn tại):
    /// ức chế, push thì vô hiệu token.
    RecipientUnreachable,
    /// Timeout sau khi đã gửi: kết cục không rõ, thử lại có thể
    /// trùng phía người nhận (giao ít-nhất-một-lần).
    UnknownOutcome,
    /// Chỉ domain tự ghi khi claim hết hạn bị thu hồi; tầng gọi
    /// không trình được lớp này ở `record_outcome`.
    ClaimExpiredUnknownOutcome,
    /// Chỉ định tuyến và chống trùng cảnh báo nội bộ §11.
    /// Không phải kết cục provider, không lưu vào trạng thái thất bại.
    SecurityEmailExpired { delivery_id: NotificationDeliveryId },
}

/// Lý do ức chế một bản ghi chưa terminal, đóng. Không lý do tùy
/// chọn/bật-tắt thông báo (chờ Smith).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationSuppressionReason {
    AccountClosed,
    DeviceRevokedOrLoggedOut,
    EmailIdentitySuperseded,
    NoLongerSpaceMember,
    PushTokenMissing,
    /// Chỉ qua `record_outcome` khi provider báo không tới được,
    /// không trình trực tiếp ở `suppress`.
    RecipientUnreachable,
}

/// Kết cục một lần thử do tầng gọi trình sau khi provider trả lời.
/// `Delivered` là provider đã chấp nhận giao, không phải đã tới
/// thiết bị/đã đọc.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationAttemptOutcome {
    Delivered,
    Failed(NotificationFailureClass),
}

/// Tóm tắt terminal giữ lại trong tombstone `Deleted` sau purge:
/// chỉ loại kết cục + lớp thất bại/lý do, không trạng thái giao chi
/// tiết.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationTerminalSummary {
    Delivered,
    DeadLetter {
        last_failure: NotificationFailureClass,
    },
    Suppressed {
        reason: NotificationSuppressionReason,
    },
    Expired,
}

/// Trạng thái giao đóng. Không trạng thái đã đọc/mở: provider chấp
/// nhận không phải đã đọc (§11).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationDeliveryState {
    Pending {
        next_attempt_at: UnixSeconds,
    },
    Claimed {
        attempt: u32,
        claim_id: NotificationClaimId,
        claimed_at: UnixSeconds,
        claim_expires_at: UnixSeconds,
    },
    RetryScheduled {
        attempts_done: u32,
        next_attempt_at: UnixSeconds,
        last_failure: NotificationFailureClass,
    },
    Delivered {
        attempts: u32,
        delivered_at: UnixSeconds,
    },
    DeadLetter {
        attempts: u32,
        last_failure: NotificationFailureClass,
        dead_at: UnixSeconds,
    },
    Suppressed {
        reason: NotificationSuppressionReason,
        attempts_done: u32,
        suppressed_at: UnixSeconds,
    },
    Expired {
        attempts_done: u32,
        expired_at: UnixSeconds,
    },
    /// Tombstone sau purge: chỉ tóm tắt terminal + số lần thử đã
    /// tiêu hao + mốc terminal (khóa khử trùng lặp và fingerprint
    /// thao tác cuối giữ ở aggregate), không hồi sinh.
    Deleted {
        attempts: u32,
        terminal_at: UnixSeconds,
        terminal: NotificationTerminalSummary,
    },
}

impl NotificationDeliveryState {
    const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Delivered { .. }
                | Self::DeadLetter { .. }
                | Self::Suppressed { .. }
                | Self::Expired { .. }
        )
    }

    /// Số lần thử đã tiêu hao (claim đang bay chưa tính; ức chế/
    /// hết hạn từ claim đang bay tính lần thử đó vào
    /// `attempts_done` của trạng thái đích).
    const fn attempts_done(self) -> u32 {
        match self {
            Self::Pending { .. } => 0,
            Self::Claimed { attempt, .. } => attempt.saturating_sub(1),
            Self::RetryScheduled { attempts_done, .. }
            | Self::Suppressed { attempts_done, .. }
            | Self::Expired { attempts_done, .. } => attempts_done,
            Self::Delivered { attempts, .. }
            | Self::DeadLetter { attempts, .. }
            | Self::Deleted { attempts, .. } => attempts,
        }
    }

    const fn terminal_at(self) -> Option<UnixSeconds> {
        match self {
            Self::Delivered { delivered_at, .. } => Some(delivered_at),
            Self::DeadLetter { dead_at, .. } => Some(dead_at),
            Self::Suppressed { suppressed_at, .. } => Some(suppressed_at),
            Self::Expired { expired_at, .. } => Some(expired_at),
            Self::Deleted { terminal_at, .. } => Some(terminal_at),
            Self::Pending { .. } | Self::Claimed { .. } | Self::RetryScheduled { .. } => None,
        }
    }
}

/// Khẳng định enqueue trường riêng tư, không `Clone`, tiêu hao theo
/// giá trị kể cả khi bị từ chối. Chỉ mint từ kết cục `Applied` của
/// aggregate nguồn trong cùng giao dịch mà hiệu ứng thông báo của
/// kết cục đó bằng đúng kind này, người nhận/ngữ cảnh chốt tại thời
/// điểm sự kiện trong giao dịch đó (bất biến tầng gọi ở doc module).
pub struct VerifiedNotificationEnqueueAssertion {
    delivery_id: NotificationDeliveryId,
    source: NotificationSource,
    kind: NotificationKind,
    recipient: NotificationRecipient,
    context: NotificationContext,
    occurred_at: UnixSeconds,
    policy: NotificationDeliveryPolicy,
}

impl VerifiedNotificationEnqueueAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied`
    /// của aggregate nguồn + hiệu ứng thông báo đúng kind + người
    /// nhận/ngữ cảnh chốt lúc sự kiện trong cùng giao dịch. Hàm này
    /// không tự kiểm được kết cục đó; nghĩa vụ mint đúng và khử
    /// trùng lặp khóa enqueue thuộc tầng gọi (doc module).
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_server_verification(
        delivery_id: NotificationDeliveryId,
        source: NotificationSource,
        kind: NotificationKind,
        recipient: NotificationRecipient,
        context: NotificationContext,
        occurred_at: UnixSeconds,
        policy: NotificationDeliveryPolicy,
    ) -> Self {
        Self {
            delivery_id,
            source,
            kind,
            recipient,
            context,
            occurred_at,
            policy,
        }
    }
}

/// Khẳng định đủ điều kiện lúc claim, trường riêng tư, không
/// `Clone`, tiêu hao theo giá trị kể cả khi bị từ chối. Tầng gọi
/// kiểm lại trạng thái thật của người nhận trong cùng giao dịch
/// claim tại chính mốc `now` của claim và mint đúng lớp theo ma
/// trận với `observed_at` bằng đúng mốc đó (dung sai 0 giây,
/// CTO-NOTIFY-01 bổ sung 23/12/2026); quan sát cũ hơn mốc claim
/// bị từ chối fail-closed. Domain đối chiếu lớp với kind và mốc
/// quan sát với `now`, không tự chứng minh được trạng thái thật
/// (rủi ro tồn dư ở doc module).
pub struct VerifiedNotificationEligibilityAssertion {
    delivery_id: NotificationDeliveryId,
    recipient: NotificationRecipient,
    eligibility_class: NotificationEligibilityClass,
    observed_at: UnixSeconds,
}

impl VerifiedNotificationEligibilityAssertion {
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        delivery_id: NotificationDeliveryId,
        recipient: NotificationRecipient,
        eligibility_class: NotificationEligibilityClass,
        observed_at: UnixSeconds,
    ) -> Self {
        Self {
            delivery_id,
            recipient,
            eligibility_class,
            observed_at,
        }
    }
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần sau lần ghi
/// `Applied`, thứ tự ba cặp hiệu ứng được quy định ở doc module.
#[derive(PartialEq, Eq)]
pub enum NotificationDeliveryEffect {
    /// Gửi lần thử này tới người nhận đã chốt (địa chỉ/token giải
    /// quyết lúc dispatch từ CSDL, payload allowlist ở doc module).
    Dispatch {
        attempt: u32,
        claim_id: NotificationClaimId,
        claim_expires_at: UnixSeconds,
        priority: NotificationPriority,
    },
    NotificationDelivered {
        attempt: u32,
    },
    NotificationRetryScheduled {
        attempt: u32,
        next_attempt_at: UnixSeconds,
    },
    NotificationDeadLettered {
        attempts: u32,
        last_failure: NotificationFailureClass,
    },
    /// Với SecurityEmailExpired, payload nội bộ là lớp và delivery_id.
    /// attempts chỉ là metadata domain. Không xuất ID ra log hoặc nhãn.
    /// Với dead-letter, cảnh báo phát ngay sau
    /// `NotificationDeadLettered` (§12.1, không im lặng bỏ qua).
    /// Ops **không** là người nhận thông báo của bất kỳ kind nào:
    /// payload cảnh báo vận hành chỉ gồm số lần thử + lớp thất
    /// bại (cộng tối đa mã kind/kênh dạng aggregate), cấm mọi
    /// định danh — tài khoản/thiết bị/pending/space/delivery/
    /// người nhận — trong payload/log/nhãn vận hành.
    AlertOperations {
        attempts: u32,
        last_failure: NotificationFailureClass,
    },
    NotificationSuppressed {
        reason: NotificationSuppressionReason,
    },
    NotificationExpired {
        attempts_done: u32,
    },
    /// Xóa push token của đúng thiết bị/lần thử này nếu còn đúng
    /// token đã dùng (tầng gọi so phiên bản token trong CSDL).
    InvalidatePushToken {
        account_id: AccountId,
        device_id: DeviceId,
        attempt: u32,
    },
    NotificationRecordPurged,
}

/// Kết cục một lần ghi sổ giao.
#[derive(PartialEq, Eq)]
pub enum NotificationDeliveryOutcome {
    Applied {
        effects: Vec<NotificationDeliveryEffect>,
    },
    /// Thử lại exact thao tác cuối: không hiệu ứng mới, không ghi.
    AlreadyApplied,
    /// Chưa đến hạn (claim/observe/purge): không ghi, không tiêu
    /// hao định danh.
    NoChange,
}

/// Fingerprint thao tác cuối đã ghi, mọi trục trình bày +
/// `resulting_generation`, cho idempotency thử lại ngay sau nó;
/// kết cục thất bại mang backoff/jitter đã áp để rehydrate kiểm
/// lịch exact. Tầng gọi vẫn khử trùng lặp vĩnh viễn theo khóa enqueue +
/// định danh thao tác (A-B-A).
#[derive(PartialEq, Eq)]
pub enum NotificationOperationFingerprint {
    Claim {
        operation_id: NotificationOperationId,
        claim_id: NotificationClaimId,
        eligibility_class: NotificationEligibilityClass,
        observed_at: UnixSeconds,
        now: UnixSeconds,
        /// Lần thử được cấp, hoặc số lần đã tiêu hao khi
        /// `claim_expires_at` là `None` (dead-letter hoặc Expired, có thể 0).
        attempt: u32,
        claim_expires_at: Option<UnixSeconds>,
        /// Lần thử claim hết hạn bị thu hồi trong chính thao tác
        /// này, nếu có.
        reclaimed_attempt: Option<u32>,
        resulting_generation: u64,
    },
    RecordOutcome {
        operation_id: NotificationOperationId,
        claim_id: NotificationClaimId,
        outcome: NotificationAttemptOutcome,
        jitter_seconds: i64,
        now: UnixSeconds,
        attempt: u32,
        /// Backoff đã áp của lần thử đó (trước jitter có dấu và
        /// sàn `retry_after`); chỉ có ở kết cục hẹn thử lại hoặc
        /// hết tuổi giao vì lịch vượt tuổi.
        applied_backoff_seconds: Option<i64>,
        /// Mốc hẹn thử lại đã tính (kể cả khi vượt tuổi giao thành
        /// `Expired`); `None` khi không hẹn hoặc cộng tràn i64.
        next_attempt_at: Option<UnixSeconds>,
        resulting_generation: u64,
    },
    Suppress {
        operation_id: NotificationOperationId,
        reason: NotificationSuppressionReason,
        now: UnixSeconds,
        attempts_done: u32,
        resulting_generation: u64,
    },
    ObserveTime {
        operation_id: NotificationOperationId,
        now: UnixSeconds,
        attempts_done: u32,
        resulting_generation: u64,
    },
    PurgeTerminal {
        operation_id: NotificationOperationId,
        now: UnixSeconds,
        resulting_generation: u64,
    },
}

impl NotificationOperationFingerprint {
    fingerprint_field!(
        operation_id: NotificationOperationId,
        now: UnixSeconds,
        resulting_generation: u64
    );

    const fn claim_id(&self) -> Option<NotificationClaimId> {
        match self {
            Self::Claim { claim_id, .. } | Self::RecordOutcome { claim_id, .. } => Some(*claim_id),
            Self::Suppress { .. } | Self::ObserveTime { .. } | Self::PurgeTerminal { .. } => None,
        }
    }

    /// Nhân bản nội bộ cho `to_record` (kiểu công khai cố ý không
    /// `Clone`).
    fn duplicate(&self) -> Self {
        match *self {
            Self::Claim {
                operation_id,
                claim_id,
                eligibility_class,
                observed_at,
                now,
                attempt,
                claim_expires_at,
                reclaimed_attempt,
                resulting_generation,
            } => Self::Claim {
                operation_id,
                claim_id,
                eligibility_class,
                observed_at,
                now,
                attempt,
                claim_expires_at,
                reclaimed_attempt,
                resulting_generation,
            },
            Self::RecordOutcome {
                operation_id,
                claim_id,
                outcome,
                jitter_seconds,
                now,
                attempt,
                applied_backoff_seconds,
                next_attempt_at,
                resulting_generation,
            } => Self::RecordOutcome {
                operation_id,
                claim_id,
                outcome,
                jitter_seconds,
                now,
                attempt,
                applied_backoff_seconds,
                next_attempt_at,
                resulting_generation,
            },
            Self::Suppress {
                operation_id,
                reason,
                now,
                attempts_done,
                resulting_generation,
            } => Self::Suppress {
                operation_id,
                reason,
                now,
                attempts_done,
                resulting_generation,
            },
            Self::ObserveTime {
                operation_id,
                now,
                attempts_done,
                resulting_generation,
            } => Self::ObserveTime {
                operation_id,
                now,
                attempts_done,
                resulting_generation,
            },
            Self::PurgeTerminal {
                operation_id,
                now,
                resulting_generation,
            } => Self::PurgeTerminal {
                operation_id,
                now,
                resulting_generation,
            },
        }
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: delivery,
/// nguồn, kind, người nhận, ngữ cảnh, chính sách suy từ hàng
/// CSDL/khóa khử trùng lặp, không chép từ chính bản ghi hay request.
#[derive(Clone, PartialEq, Eq)]
pub struct ExpectedNotificationDeliveryBinding {
    pub delivery_id: NotificationDeliveryId,
    pub source: NotificationSource,
    pub kind: NotificationKind,
    pub recipient: NotificationRecipient,
    pub context: NotificationContext,
    pub policy: NotificationDeliveryPolicy,
}

/// Lỗi sổ giao thông báo. Mọi biến thể cùng một `public_code`
/// generic và cùng thông điệp hiển thị: không oracle phân biệt bản
/// ghi/người nhận tồn tại hay lý do từ chối ra ngoài.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum NotificationDeliveryError {
    #[error("notification delivery not available")]
    InvalidPolicy,
    #[error("notification delivery not available")]
    ClockRollback,
    #[error("notification delivery not available")]
    SnapshotMismatch,
    #[error("notification delivery not available")]
    AssertionMismatch,
    #[error("notification delivery not available")]
    OperationConflict,
    #[error("notification delivery not available")]
    InvalidState,
    #[error("notification delivery not available")]
    GenerationExhausted,
    #[error("notification delivery not available")]
    Overflow,
    #[error("notification delivery not available")]
    InvalidRecord,
}

impl NotificationDeliveryError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    NotificationDeliveryPolicy,
    NotificationSource,
    EmailChangeNotificationDeliveryKind,
    DeviceNotificationKind,
    CloudNotificationDeliveryKind,
    VaultBackupNotificationDeliveryKind,
    NotificationKind,
    NotificationRecipient,
    NotificationChannel,
    NotificationContext,
    NotificationEligibilityClass,
    NotificationPriority,
    NotificationFailureClass,
    NotificationSuppressionReason,
    NotificationAttemptOutcome,
    NotificationTerminalSummary,
    NotificationDeliveryState,
    VerifiedNotificationEnqueueAssertion,
    VerifiedNotificationEligibilityAssertion,
    NotificationDeliveryEffect,
    NotificationDeliveryOutcome,
    NotificationOperationFingerprint,
    ExpectedNotificationDeliveryBinding,
    NotificationDeliveryError,
);

/// Ma trận đóng nguồn/kind/người nhận/ngữ cảnh (doc module): trả
/// lớp đủ điều kiện suy từ kind, lệch bất kỳ trục nào là
/// `AssertionMismatch`. Một định nghĩa duy nhất cho enqueue +
/// rehydrate (rehydrate ánh xạ sang `InvalidRecord`).
fn validate_matrix(
    source: NotificationSource,
    kind: &NotificationKind,
    recipient: NotificationRecipient,
    context: NotificationContext,
) -> Result<NotificationEligibilityClass, NotificationDeliveryError> {
    use NotificationEligibilityClass::{FormerRecipientNotice, RecipientStillEligible};
    let mismatch = NotificationDeliveryError::AssertionMismatch;
    let space_context = matches!(context, NotificationContext::Space(_));
    // Người nhận push/email của kind cấp tài khoản phải cùng tài
    // khoản ngữ cảnh (trừ phía còn lại đổi email, kiểm riêng).
    let account_context_matches = matches!(
        context,
        NotificationContext::Account(account_id) if account_id == recipient.account_id()
    );
    // Hai trục người nhận/ngữ cảnh dùng chung phần lớn họ nguồn:
    // push/email trong ngữ cảnh space, hoặc push/email của đúng tài
    // khoản ngữ cảnh.
    let space_recipient_ok = space_context && recipient.is_push_or_email_identity();
    let account_recipient_ok = account_context_matches && recipient.is_push_or_email_identity();
    match (source, kind) {
        (NotificationSource::Lifecycle(_), NotificationKind::Lifecycle { target, kind }) => {
            if !space_context {
                return Err(mismatch);
            }
            // Bảng đóng H4 (predicate exhaustive ở lifecycle,
            // dùng chung enqueue + rehydrate qua hàm này): cặp
            // đích cựu người nhận × kind ngoài bảng bị từ chối,
            // không grandfather bản ghi cũ.
            if !notify_target_event_allowed(*target, *kind) {
                return Err(mismatch);
            }
            match target {
                NotifyTarget::Owner | NotifyTarget::Member
                    if recipient.is_push_or_email_identity() =>
                {
                    Ok(RecipientStillEligible)
                }
                NotifyTarget::FormerOwner | NotifyTarget::FormerMember
                    if recipient.is_push_or_email_identity() =>
                {
                    Ok(FormerRecipientNotice)
                }
                NotifyTarget::FormerOwnerEmail(account_id)
                    if recipient
                        == (NotificationRecipient::FormerOwnerEmail {
                            account_id: *account_id,
                        }) =>
                {
                    Ok(FormerRecipientNotice)
                }
                _ => Err(mismatch),
            }
        }
        (NotificationSource::ItemDeletion(_), NotificationKind::ItemDeletion { kind, .. }) => {
            // Chỉ ba kind này bao giờ thông báo; kind audit tiến
            // trình xóa khác không vào sổ giao.
            if space_recipient_ok
                && matches!(
                    kind,
                    ItemAuditKind::DeletionRequested
                        | ItemAuditKind::Restored
                        | ItemAuditKind::ProviderDeletionFailed
                )
            {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (NotificationSource::Upload(_), NotificationKind::Upload { kind, .. }) => {
            if space_recipient_ok && *kind == UploadAuditKind::ItemAdded {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (NotificationSource::EmailChange(_), NotificationKind::EmailChange(sub)) => match sub {
            EmailChangeNotificationDeliveryKind::OldEmailAddress { .. } => {
                if matches!(recipient, NotificationRecipient::EmailIdentity { .. })
                    && account_context_matches
                {
                    Ok(FormerRecipientNotice)
                } else {
                    Err(mismatch)
                }
            }
            EmailChangeNotificationDeliveryKind::NewEmailAddress { kind } => {
                // Email mới không nhận `PendingChangeInitiated`.
                if matches!(recipient, NotificationRecipient::EmailIdentity { .. })
                    && account_context_matches
                    && *kind != EmailChangeNotificationKind::PendingChangeInitiated
                {
                    Ok(RecipientStillEligible)
                } else {
                    Err(mismatch)
                }
            }
            EmailChangeNotificationDeliveryKind::AllTrustedDevices { .. } => {
                if matches!(recipient, NotificationRecipient::PushDevice { .. })
                    && account_context_matches
                {
                    Ok(RecipientStillEligible)
                } else {
                    Err(mismatch)
                }
            }
            EmailChangeNotificationDeliveryKind::SpaceCounterpartsEmailDisplayChanged { to } => {
                // Phía còn lại khác tài khoản đã đổi (ngữ cảnh) và
                // danh tính email người nhận không phải danh tính
                // đích `to` của chính tài khoản đã đổi.
                if recipient.is_push_or_email_identity()
                    && !matches!(
                        recipient,
                        NotificationRecipient::EmailIdentity {
                            email_identity_id,
                            ..
                        } if email_identity_id == *to
                    )
                    && matches!(
                        context,
                        NotificationContext::Account(account_id)
                            if account_id != recipient.account_id()
                    )
                {
                    Ok(RecipientStillEligible)
                } else {
                    Err(mismatch)
                }
            }
        },
        (NotificationSource::PendingDevice(source_pending_id), NotificationKind::Device(sub)) => {
            // Hai kind pending chỉ đi với nguồn đúng định danh
            // pending của chúng, ngữ cảnh tài khoản, người nhận
            // push/email cùng tài khoản và không push tới ứng
            // viên chủ thể. Mọi kind thiết bị khác với nguồn này
            // (đã đăng ký/thu hồi/chuyển máy chính/cảnh báo tần
            // suất) là lệch ma trận, không grandfather.
            let (pending_id, candidate_device_id) = match sub {
                DeviceNotificationKind::PendingBegun {
                    pending_id,
                    candidate_device_id,
                }
                | DeviceNotificationKind::PendingCancelled {
                    pending_id,
                    candidate_device_id,
                    ..
                } => (pending_id, candidate_device_id),
                DeviceNotificationKind::Enrolled { .. }
                | DeviceNotificationKind::Revoked { .. }
                | DeviceNotificationKind::PrimaryTransferred { .. }
                | DeviceNotificationKind::EnrollmentRateLimitWarning { .. } => {
                    return Err(mismatch);
                }
            };
            if *pending_id == source_pending_id
                && account_recipient_ok
                && !recipient.is_push_to(*candidate_device_id)
            {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (NotificationSource::DeviceRegistry(_), NotificationKind::Device(sub)) => {
            // Cảnh báo tần suất đăng ký: hai máy chủ thể khác nhau,
            // ngữ cảnh đúng tài khoản người nhận, và người nhận là
            // email của tài khoản đó hoặc push đúng máy chính
            // trong kind — push máy phụ (kể cả thiết bị vừa đăng
            // ký) là lệch ma trận. Hai kind pending không đi với
            // nguồn thao tác sổ thiết bị. Đã đăng ký/đã thu hồi:
            // push tới chính thiết bị chủ thể bị từ chối. Đã
            // chuyển máy chính: push tới cả máy cũ lẫn máy mới đều
            // bị từ chối — chủ thể không bao giờ nhận push của
            // chính sự kiện đó, nhân chứng là máy Active còn lại
            // + email hiện tại theo bảng đóng phía sổ thiết bị.
            let device_ok = match sub {
                DeviceNotificationKind::PendingBegun { .. }
                | DeviceNotificationKind::PendingCancelled { .. } => false,
                DeviceNotificationKind::PrimaryTransferred {
                    from_device_id,
                    to_device_id,
                } => {
                    from_device_id != to_device_id
                        && account_recipient_ok
                        && !recipient.is_push_to(*from_device_id)
                        && !recipient.is_push_to(*to_device_id)
                }
                DeviceNotificationKind::Enrolled { device_id }
                | DeviceNotificationKind::Revoked { device_id } => {
                    account_recipient_ok && !recipient.is_push_to(*device_id)
                }
                DeviceNotificationKind::EnrollmentRateLimitWarning {
                    device_id,
                    primary_device_id,
                } => {
                    device_id != primary_device_id
                        && account_recipient_ok
                        && (matches!(recipient, NotificationRecipient::EmailIdentity { .. })
                            || recipient.is_push_to(*primary_device_id))
                }
            };
            if device_ok {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (NotificationSource::CloudConnection(_), NotificationKind::CloudConnection(sub)) => {
            let kind_ok = match sub {
                CloudNotificationDeliveryKind::Owner(kind) => {
                    *kind != CloudConnectionNotificationKind::DisconnectedByOwner
                }
                CloudNotificationDeliveryKind::OwnerSecurityEvent(kind) => {
                    *kind == CloudConnectionNotificationKind::DisconnectedByOwner
                }
            };
            if kind_ok && account_recipient_ok {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (NotificationSource::VaultBackup(_), NotificationKind::VaultBackup(sub)) => {
            let kind_ok = match sub {
                VaultBackupNotificationDeliveryKind::Owner(kind) => {
                    *kind != VaultBackupNotificationKind::BackupDisabled
                }
                VaultBackupNotificationDeliveryKind::OwnerSecurityEvent(kind) => {
                    *kind == VaultBackupNotificationKind::BackupDisabled
                }
            };
            if kind_ok && account_recipient_ok {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (
            NotificationSource::VaultTransfer(_),
            NotificationKind::VaultTransfer {
                source_device_id,
                destination_device_id,
                ..
            },
        ) => {
            if source_device_id != destination_device_id && account_recipient_ok {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (
            NotificationSource::SpaceCloudMigration(_),
            NotificationKind::SpaceCloudMigration { .. },
        ) => {
            if space_recipient_ok {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (
            NotificationSource::AccountClosure(_),
            NotificationKind::ClosureResultEmail { outcome, undeleted },
        ) => {
            let consistent = match outcome {
                DeletionTaskOutcome::AllObligationsCompleted => undeleted.is_empty(),
                DeletionTaskOutcome::SomeObjectsUndeleted => !undeleted.is_empty(),
            };
            // Không trùng phần tử: `Backup` tối đa một lần,
            // `SpaceId` không lặp. Kiểm bằng tập băm tuyến tính:
            // danh sách dài theo số space chưa xóa, kiểm bậc hai là
            // đường DoS lúc enqueue/rehydrate.
            let mut seen = std::collections::HashSet::with_capacity(undeleted.len());
            let distinct = undeleted.iter().all(|item| seen.insert(*item));
            if consistent
                && distinct
                && matches!(
                    recipient,
                    NotificationRecipient::RetainedClosureContact { .. }
                )
                && account_context_matches
            {
                Ok(FormerRecipientNotice)
            } else {
                Err(mismatch)
            }
        }
        (
            NotificationSource::RecoveryKeyAttempt(_),
            NotificationKind::RecoveryKeyAttemptLockout {
                consecutive_failures,
            },
        ) => {
            // Chỉ hai mốc thông báo của một chuỗi sai (5 và 9)
            // vào sổ giao; số đếm khác là lệch ma trận.
            if account_recipient_ok
                && (*consecutive_failures == crate::cto_policy::RECOVERY_KEY_NOTIFY_FIRST_FAILURES
                    || *consecutive_failures
                        == crate::cto_policy::RECOVERY_KEY_NOTIFY_SECOND_FAILURES)
            {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (NotificationSource::OtpAttempt(_), NotificationKind::OtpChallengeBurned { .. }) => {
            // Nhân chứng đốt OTP: chỉ push/email của đúng tài
            // khoản ngữ cảnh, lớp còn đủ điều kiện; dạng cựu
            // người nhận/giữ lại, ngữ cảnh space và người nhận
            // khác tài khoản đều lệch (bảng người nhận đầy đủ
            // ở doc module, phần hiện tại/đầy đủ là nghĩa vụ
            // tầng gọi).
            if account_recipient_ok {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        (NotificationSource::AccountLock(_), NotificationKind::AccountLock { .. }) => {
            // Khóa/mở tài khoản: chỉ push/email của đúng tài khoản
            // ngữ cảnh, lớp còn đủ điều kiện; dạng cựu người
            // nhận/giữ lại, ngữ cảnh space và người nhận khác tài
            // khoản đều lệch (bảng người nhận đầy đủ là nghĩa vụ
            // tầng gọi tại ảnh chụp sự kiện).
            if account_recipient_ok {
                Ok(RecipientStillEligible)
            } else {
                Err(mismatch)
            }
        }
        _ => Err(mismatch),
    }
}

/// Lý do ức chế khớp dạng người nhận/kind/lớp (doc module);
/// `RecipientUnreachable` không trình trực tiếp ở `suppress`.
fn suppression_reason_valid(
    reason: NotificationSuppressionReason,
    kind: &NotificationKind,
    recipient: NotificationRecipient,
    eligibility_class: NotificationEligibilityClass,
) -> bool {
    match reason {
        NotificationSuppressionReason::AccountClosed => {
            eligibility_class == NotificationEligibilityClass::RecipientStillEligible
        }
        NotificationSuppressionReason::DeviceRevokedOrLoggedOut
        | NotificationSuppressionReason::PushTokenMissing => {
            matches!(recipient, NotificationRecipient::PushDevice { .. })
        }
        NotificationSuppressionReason::EmailIdentitySuperseded => {
            // Không áp cho cựu người nhận: email cũ cố ý gửi danh
            // tính đã bị thay, ức chế vì chính lý do đó sẽ giết
            // thông báo bảo mật đổi email/thành viên-chủ cũ.
            matches!(recipient, NotificationRecipient::EmailIdentity { .. })
                && eligibility_class == NotificationEligibilityClass::RecipientStillEligible
        }
        NotificationSuppressionReason::NoLongerSpaceMember => {
            kind.is_space_level()
                && eligibility_class == NotificationEligibilityClass::RecipientStillEligible
        }
        NotificationSuppressionReason::RecipientUnreachable => false,
    }
}

/// Lớp thất bại trình được ở `record_outcome` và trục của nó hợp
/// lệ: `ClaimExpiredUnknownOutcome` chỉ domain tự ghi,
/// `retry_after_seconds` phải dương nếu có.
fn presented_failure_valid(failure: NotificationFailureClass) -> bool {
    match failure {
        NotificationFailureClass::ClaimExpiredUnknownOutcome
        | NotificationFailureClass::SecurityEmailExpired { .. } => false,
        NotificationFailureClass::RateLimited {
            retry_after_seconds,
        } => retry_after_seconds.is_none_or(|seconds| seconds > 0),
        NotificationFailureClass::TransientProvider
        | NotificationFailureClass::PermanentProvider
        | NotificationFailureClass::RecipientUnreachable
        | NotificationFailureClass::UnknownOutcome => true,
    }
}

/// Backoff exact của lần thử `attempt`: hàm mũ bão hòa tại trần
/// backoff, tách khỏi sàn `retry_after` (sàn không vào backoff,
/// không tính jitter trên sàn). Không clamp phần vượt trần do
/// jitter dương ở đây: trần chỉ chặn chính backoff.
fn backoff_delay_seconds(policy: NotificationDeliveryPolicy, attempt: u32) -> i64 {
    let mut delay = policy.initial_backoff_seconds;
    // Nhân đôi số dương bão hòa trong tối đa 63 bước; attempt lớn
    // hơn vẫn dừng ở trần.
    for _ in 0..attempt.saturating_sub(1).min(63) {
        if delay >= policy.max_backoff_seconds {
            break;
        }
        delay = delay.saturating_mul(2);
    }
    delay.min(policy.max_backoff_seconds)
}

/// Biên jitter của một lần thử: `floor(backoff * jitter_percent /
/// 100)` giây, tính i128 tràn-safe (chính sách đã qua `validate`
/// nên phần trăm không vượt trần CTO và backoff dương bị trần
/// backoff chặn; i128 giữ đúng floor kể cả giá trị cực trị).
/// `jitter_seconds` hợp lệ đúng khi nằm trong `[-bound, bound]`.
fn jitter_bound_seconds(policy: NotificationDeliveryPolicy, backoff_seconds: i64) -> i64 {
    let bound = i128::from(backoff_seconds) * i128::from(policy.jitter_percent) / 100;
    i64::try_from(bound).unwrap_or(if bound < 0 { i64::MIN } else { i64::MAX })
}

/// Độ trễ hẹn lại ngắn nhất khả thi của lần thử `attempt` khi
/// jitter âm chạm biên: `backoff - bound` (sàn `retry_after` chỉ
/// kéo dài thêm). Dùng cho feasibility khi dựng lại.
fn min_retry_delay_seconds(policy: NotificationDeliveryPolicy, attempt: u32) -> i64 {
    let backoff = backoff_delay_seconds(policy, attempt);
    backoff - jitter_bound_seconds(policy, backoff)
}

/// Sàn độ trễ `retry_after_seconds` của `RateLimited`, tách khỏi
/// backoff: jitter không cộng lên sàn, phần trăm không tính trên
/// sàn.
const fn retry_after_seconds(failure: NotificationFailureClass) -> Option<i64> {
    match failure {
        NotificationFailureClass::RateLimited {
            retry_after_seconds,
        } => retry_after_seconds,
        NotificationFailureClass::TransientProvider
        | NotificationFailureClass::PermanentProvider
        | NotificationFailureClass::RecipientUnreachable
        | NotificationFailureClass::UnknownOutcome
        | NotificationFailureClass::ClaimExpiredUnknownOutcome
        | NotificationFailureClass::SecurityEmailExpired { .. } => None,
    }
}

/// Mốc hẹn thử lại exact dùng chung `record_outcome` + rehydrate:
/// `now + max(retry_after || 0, backoff + jitter)` checked. `None`
/// khi cộng tràn i64 — ngữ nghĩa tràn cũ giữ nguyên ở chỗ gọi
/// (tuổi giao hữu hạn thì `Expired`, tuổi giao cũng tràn thì lỗi
/// `Overflow`/bản ghi bất khả thi).
fn retry_next_attempt_at(
    now: UnixSeconds,
    backoff_seconds: i64,
    jitter_seconds: i64,
    retry_after: Option<i64>,
) -> Option<UnixSeconds> {
    let jittered = backoff_seconds.checked_add(jitter_seconds)?;
    let delay = jittered.max(retry_after.unwrap_or(0));
    add_seconds(now, delay)
}

fn add_seconds(at: UnixSeconds, seconds: i64) -> Option<UnixSeconds> {
    at.get().checked_add(seconds).map(UnixSeconds::new)
}

/// Aggregate sổ giao của đúng một bộ ba (hiệu ứng nguồn, người nhận
/// đã chốt, kênh suy từ người nhận). Trường riêng tư, không
/// `Clone`/`Copy`/`Default`/`Serialize`, không cache qua request:
/// tầng gọi dựng lại bằng `NotificationDelivery::rehydrate` trong
/// giao dịch ghi CAS `generation`.
pub struct NotificationDelivery {
    delivery_id: NotificationDeliveryId,
    source: NotificationSource,
    kind: NotificationKind,
    recipient: NotificationRecipient,
    context: NotificationContext,
    policy: NotificationDeliveryPolicy,
    occurred_at: UnixSeconds,
    created_at: UnixSeconds,
    state: NotificationDeliveryState,
    generation: u64,
    last_operation: Option<NotificationOperationFingerprint>,
}

impl fmt::Debug for NotificationDelivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationDelivery")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

field_getters!(
    copy NotificationDelivery;
    delivery_id: NotificationDeliveryId,
    source: NotificationSource,
    recipient: NotificationRecipient,
    context: NotificationContext,
    policy: NotificationDeliveryPolicy,
    occurred_at: UnixSeconds,
    created_at: UnixSeconds,
    state: NotificationDeliveryState
);
field_getters!(ref NotificationDelivery; kind: NotificationKind);

impl NotificationDelivery {
    /// Enqueue một bản ghi giao từ khẳng định đã xác minh, theo thứ
    /// tự kiểm ở doc module: chính sách → ma trận → mốc tuổi giao.
    /// `generation = 1`, `Pending` đến hạn tại `occurred_at`, không
    /// tự cấp quyền gửi.
    ///
    /// # Errors
    ///
    /// [`NotificationDeliveryError::InvalidPolicy`] khi chính sách
    /// không hợp lệ; `AssertionMismatch` khi ma trận lệch, UUID
    /// delivery trùng UUID nguồn, `occurred_at` sau `now` hoặc
    /// enqueue đã quá tuổi giao. Khẳng định đã trình bị cháy kể cả
    /// khi lỗi.
    #[allow(dead_code)] // chỉ domain test gọi, chưa wiring ngoài crate; gỡ khi có caller production nội bộ hoặc re-widen theo tripwire doc module
    pub(crate) fn create(
        assertion: VerifiedNotificationEnqueueAssertion,
        now: UnixSeconds,
    ) -> Result<Self, NotificationDeliveryError> {
        assertion.policy.validate()?;
        validate_matrix(
            assertion.source,
            &assertion.kind,
            assertion.recipient,
            assertion.context,
        )?;
        if assertion.delivery_id.as_uuid() == assertion.source.operation_uuid()
            || assertion.occurred_at > now
            || add_seconds(
                assertion.occurred_at,
                assertion.policy.max_delivery_age_seconds,
            )
            .is_some_and(|deadline| now > deadline)
        {
            return Err(NotificationDeliveryError::AssertionMismatch);
        }
        Ok(Self {
            delivery_id: assertion.delivery_id,
            source: assertion.source,
            kind: assertion.kind,
            recipient: assertion.recipient,
            context: assertion.context,
            policy: assertion.policy,
            occurred_at: assertion.occurred_at,
            created_at: now,
            state: NotificationDeliveryState::Pending {
                next_attempt_at: assertion.occurred_at,
            },
            generation: 1,
            last_operation: None,
        })
    }

    /// Phiên bản bản ghi cho CAS: tạo 1, tăng checked mỗi lần ghi
    /// `Applied`; `AlreadyApplied`/`NoChange` không tăng.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn priority(&self) -> NotificationPriority {
        self.kind.priority()
    }

    #[must_use]
    pub const fn channel(&self) -> NotificationChannel {
        self.recipient.channel()
    }

    /// Số lần thử đã tiêu hao (claim đang bay chưa tính).
    #[must_use]
    pub const fn attempts_done(&self) -> u32 {
        self.state.attempts_done()
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<&NotificationOperationFingerprint> {
        self.last_operation.as_ref()
    }

    fn eligibility_class(&self) -> NotificationEligibilityClass {
        // Aggregate chỉ dựng được qua create/rehydrate đã qua ma
        // trận; nhánh lỗi không tới được, đóng fail-closed về lớp
        // cựu người nhận không cấp claim thường nếu có lỗi nội bộ.
        validate_matrix(self.source, &self.kind, self.recipient, self.context)
            .unwrap_or(NotificationEligibilityClass::FormerRecipientNotice)
    }

    fn last_event_at(&self) -> UnixSeconds {
        self.last_operation
            .as_ref()
            .map_or(self.created_at, NotificationOperationFingerprint::now)
    }

    /// Hạn tuổi giao `occurred_at + max_delivery_age_seconds`;
    /// `None` khi cộng tràn i64 (mọi `now` biểu diễn được đều trong
    /// tuổi giao).
    fn age_deadline(&self) -> Option<UnixSeconds> {
        add_seconds(self.occurred_at, self.policy.max_delivery_age_seconds)
    }

    fn past_age_deadline(&self, at: UnixSeconds) -> bool {
        self.age_deadline().is_some_and(|deadline| at > deadline)
    }

    /// Bước (1) chính sách + đồng hồ và bước (2) nhận diện thử
    /// lại/xung đột dùng chung mọi thao tác. `exact` cho biết trục
    /// trình bày có exact fingerprint thao tác cuối không (chỉ xét
    /// khi cùng định danh thao tác). Trả `Some(AlreadyApplied)` khi
    /// thử lại exact.
    fn precheck(
        &self,
        operation_id: NotificationOperationId,
        now: UnixSeconds,
        exact: impl FnOnce(&NotificationOperationFingerprint) -> bool,
    ) -> Result<Option<NotificationDeliveryOutcome>, NotificationDeliveryError> {
        self.check_policy_and_clock(now)?;
        if let Some(last) = &self.last_operation
            && last.operation_id() == operation_id
        {
            return if exact(last) {
                Ok(Some(NotificationDeliveryOutcome::AlreadyApplied))
            } else {
                Err(NotificationDeliveryError::OperationConflict)
            };
        }
        if self.uuid_is_reserved(operation_id.as_uuid(), None) {
            return Err(NotificationDeliveryError::OperationConflict);
        }
        Ok(None)
    }

    /// Bước (1) dùng chung: chính sách lưu cùng bản ghi còn hợp lệ
    /// và `now` không rollback trước mốc sự kiện cuối.
    fn check_policy_and_clock(&self, now: UnixSeconds) -> Result<(), NotificationDeliveryError> {
        self.policy.validate()?;
        if now < self.occurred_at || now < self.created_at || now < self.last_event_at() {
            return Err(NotificationDeliveryError::ClockRollback);
        }
        Ok(())
    }

    /// UUID đã chiếm bởi nguồn/delivery/claim hiện hành/claim thao
    /// tác cuối (và `also` nếu có, vd định danh thao tác đi kèm
    /// claim trình bày): không tái dùng cho trục khác của cùng sự
    /// kiện.
    fn uuid_is_reserved(&self, uuid: Uuid, also: Option<Uuid>) -> bool {
        let current_claim_uuid = match self.state {
            NotificationDeliveryState::Claimed { claim_id, .. } => Some(claim_id.as_uuid()),
            _ => None,
        };
        uuid == self.source.operation_uuid()
            || uuid == self.delivery_id.as_uuid()
            || Some(uuid) == current_claim_uuid
            || Some(uuid) == also
            || self
                .last_operation
                .as_ref()
                .and_then(NotificationOperationFingerprint::claim_id)
                .is_some_and(|claim_id| claim_id.as_uuid() == uuid)
    }

    /// Claim trình kèm không tái dùng UUID nguồn/delivery/thao tác/
    /// claim hiện hành/claim thao tác cuối.
    fn check_presented_claim_id(
        &self,
        operation_id: NotificationOperationId,
        claim_id: NotificationClaimId,
    ) -> Result<(), NotificationDeliveryError> {
        if self.uuid_is_reserved(claim_id.as_uuid(), Some(operation_id.as_uuid())) {
            return Err(NotificationDeliveryError::OperationConflict);
        }
        Ok(())
    }

    fn next_generation(&self) -> Result<u64, NotificationDeliveryError> {
        self.generation
            .checked_add(1)
            .ok_or(NotificationDeliveryError::GenerationExhausted)
    }

    fn is_security_email(&self) -> bool {
        self.channel() == NotificationChannel::Email
            && self.priority() == NotificationPriority::Security
    }

    /// Ghi một lần `Applied` duy nhất: trạng thái + `generation` +
    /// fingerprint thao tác cuối cùng lúc, trả hiệu ứng của lần ghi
    /// đó. Mọi kiểm tra/overflow phải xong trước khi gọi (lỗi không
    /// mutate).
    fn commit(
        &mut self,
        generation: u64,
        state: NotificationDeliveryState,
        fingerprint: NotificationOperationFingerprint,
        mut effects: Vec<NotificationDeliveryEffect>,
    ) -> NotificationDeliveryOutcome {
        // Exact retry returns before commit. All expiry paths converge here.
        if let NotificationDeliveryState::Expired { attempts_done, .. } = state
            && self.is_security_email()
        {
            effects.push(NotificationDeliveryEffect::AlertOperations {
                attempts: attempts_done,
                last_failure: NotificationFailureClass::SecurityEmailExpired {
                    delivery_id: self.delivery_id,
                },
            });
        }
        self.state = state;
        self.generation = generation;
        self.last_operation = Some(fingerprint);
        NotificationDeliveryOutcome::Applied { effects }
    }

    fn dead_letter_effects(
        attempts: u32,
        last_failure: NotificationFailureClass,
    ) -> Vec<NotificationDeliveryEffect> {
        vec![
            NotificationDeliveryEffect::NotificationDeadLettered {
                attempts,
                last_failure,
            },
            NotificationDeliveryEffect::AlertOperations {
                attempts,
                last_failure,
            },
        ]
    }

    /// Claim lần thử kế tiếp để dispatch, hoặc thu hồi claim hết
    /// hạn, theo thứ tự kiểm cố định ở doc module. Chưa đến hạn là
    /// `NoChange` không tiêu hao định danh (khẳng định đã trình vẫn
    /// cháy). Tầng gọi chỉ gửi sau khi ghi claim nguyên tử CAS
    /// `generation` trong giao dịch kiểm đủ điều kiện.
    ///
    /// # Errors
    ///
    /// Biến thể của [`NotificationDeliveryError`] với cùng
    /// `public_code` generic; bản ghi không đổi khi lỗi.
    pub fn claim(
        &mut self,
        operation_id: NotificationOperationId,
        claim_id: NotificationClaimId,
        eligibility: VerifiedNotificationEligibilityAssertion,
        now: UnixSeconds,
    ) -> Result<NotificationDeliveryOutcome, NotificationDeliveryError> {
        // Gắn kết khẳng định với chính bản ghi này trước nhận diện
        // thử lại: khẳng định của bản ghi/người nhận khác không bao
        // giờ là thử lại exact.
        if eligibility.delivery_id != self.delivery_id || eligibility.recipient != self.recipient {
            // Vẫn qua bước chính sách + đồng hồ trước để thứ tự lỗi
            // cố định.
            self.check_policy_and_clock(now)?;
            return Err(NotificationDeliveryError::AssertionMismatch);
        }
        if let Some(outcome) = self.precheck(operation_id, now, |last| {
            matches!(
                last,
                NotificationOperationFingerprint::Claim {
                    operation_id: recorded_operation,
                    claim_id: recorded_claim,
                    eligibility_class,
                    observed_at,
                    now: recorded_now,
                    ..
                } if *recorded_operation == operation_id
                    && *recorded_claim == claim_id
                    && *eligibility_class == eligibility.eligibility_class
                    && *observed_at == eligibility.observed_at
                    && *recorded_now == now
            )
        })? {
            return Ok(outcome);
        }
        self.check_presented_claim_id(operation_id, claim_id)?;
        // Trạng thái + mốc: xác định lần thử cấp mới, thu hồi
        // dead-letter, chưa đến hạn hay sai trạng thái.
        enum ClaimPlan {
            Expire {
                attempts_done: u32,
                reclaimed: Option<u32>,
            },
            Dispatch {
                attempt: u32,
                reclaimed: Option<u32>,
            },
            ReclaimDeadLetter {
                attempt: u32,
            },
        }
        let plan = match self.state {
            NotificationDeliveryState::Pending { next_attempt_at }
            | NotificationDeliveryState::RetryScheduled {
                next_attempt_at, ..
            } => {
                if now < next_attempt_at {
                    return Ok(NotificationDeliveryOutcome::NoChange);
                }
                if self.past_age_deadline(now) {
                    if !self.is_security_email() {
                        return Err(NotificationDeliveryError::InvalidState);
                    }
                    ClaimPlan::Expire {
                        attempts_done: self.state.attempts_done(),
                        reclaimed: None,
                    }
                } else {
                    ClaimPlan::Dispatch {
                        attempt: self.state.attempts_done() + 1,
                        reclaimed: None,
                    }
                }
            }
            NotificationDeliveryState::Claimed {
                attempt,
                claim_expires_at,
                ..
            } => {
                if now < claim_expires_at {
                    // Claim còn sống: không hai claim cùng lúc.
                    return Err(NotificationDeliveryError::InvalidState);
                }
                if attempt == self.policy.max_attempts {
                    ClaimPlan::ReclaimDeadLetter { attempt }
                } else if self.past_age_deadline(now) {
                    if !self.is_security_email() {
                        return Err(NotificationDeliveryError::InvalidState);
                    }
                    ClaimPlan::Expire {
                        attempts_done: attempt,
                        reclaimed: Some(attempt),
                    }
                } else {
                    ClaimPlan::Dispatch {
                        attempt: attempt + 1,
                        reclaimed: Some(attempt),
                    }
                }
            }
            NotificationDeliveryState::Delivered { .. }
            | NotificationDeliveryState::DeadLetter { .. }
            | NotificationDeliveryState::Suppressed { .. }
            | NotificationDeliveryState::Expired { .. }
            | NotificationDeliveryState::Deleted { .. } => {
                return Err(NotificationDeliveryError::InvalidState);
            }
        };
        // Khẳng định đủ điều kiện: đúng lớp ma trận và quan sát
        // tại đúng mốc claim (dung sai 0 giây). Quan sát cũ hơn
        // `now` là ảnh chụp trước khi người nhận có thể đã bị thu
        // hồi/rời space/đổi email, nên fail-closed; quan sát sau
        // `now` cũng bị chối. Không mutate, không tiêu hao định
        // danh thao tác/claim.
        if eligibility.eligibility_class != self.eligibility_class()
            || eligibility.observed_at != now
        {
            return Err(NotificationDeliveryError::AssertionMismatch);
        }
        let generation = self.next_generation()?;
        let (state, attempt, claim_expires_at, reclaimed_attempt, effects) = match plan {
            ClaimPlan::Expire {
                attempts_done,
                reclaimed,
            } => (
                NotificationDeliveryState::Expired {
                    attempts_done,
                    expired_at: now,
                },
                attempts_done,
                None,
                reclaimed,
                vec![NotificationDeliveryEffect::NotificationExpired { attempts_done }],
            ),
            ClaimPlan::Dispatch { attempt, reclaimed } => {
                let claim_expires_at = add_seconds(now, self.policy.claim_ttl_seconds)
                    .ok_or(NotificationDeliveryError::Overflow)?;
                (
                    NotificationDeliveryState::Claimed {
                        attempt,
                        claim_id,
                        claimed_at: now,
                        claim_expires_at,
                    },
                    attempt,
                    Some(claim_expires_at),
                    reclaimed,
                    vec![NotificationDeliveryEffect::Dispatch {
                        attempt,
                        claim_id,
                        claim_expires_at,
                        priority: self.priority(),
                    }],
                )
            }
            ClaimPlan::ReclaimDeadLetter { attempt } => {
                let last_failure = NotificationFailureClass::ClaimExpiredUnknownOutcome;
                (
                    NotificationDeliveryState::DeadLetter {
                        attempts: attempt,
                        last_failure,
                        dead_at: now,
                    },
                    attempt,
                    None,
                    Some(attempt),
                    Self::dead_letter_effects(attempt, last_failure),
                )
            }
        };
        Ok(self.commit(
            generation,
            state,
            NotificationOperationFingerprint::Claim {
                operation_id,
                claim_id,
                eligibility_class: eligibility.eligibility_class,
                observed_at: eligibility.observed_at,
                now,
                attempt,
                claim_expires_at,
                reclaimed_attempt,
                resulting_generation: generation,
            },
            effects,
        ))
    }

    /// Ghi kết cục của claim hiện hành sau khi provider trả lời,
    /// theo thứ tự kiểm cố định ở doc module. Chỉ ghi trước mốc hết
    /// hạn claim; exact retry đã commit còn hợp lệ.
    ///
    /// # Errors
    ///
    /// Biến thể của [`NotificationDeliveryError`] với cùng
    /// `public_code` generic; bản ghi không đổi khi lỗi.
    pub fn record_outcome(
        &mut self,
        operation_id: NotificationOperationId,
        claim_id: NotificationClaimId,
        outcome: NotificationAttemptOutcome,
        jitter_seconds: i64,
        now: UnixSeconds,
    ) -> Result<NotificationDeliveryOutcome, NotificationDeliveryError> {
        if let Some(retry) = self.precheck(operation_id, now, |last| {
            matches!(
                last,
                NotificationOperationFingerprint::RecordOutcome {
                    operation_id: recorded_operation,
                    claim_id: recorded_claim,
                    outcome: recorded_outcome,
                    jitter_seconds: recorded_jitter,
                    now: recorded_now,
                    ..
                } if *recorded_operation == operation_id
                    && *recorded_claim == claim_id
                    && *recorded_outcome == outcome
                    && *recorded_jitter == jitter_seconds
                    && *recorded_now == now
            )
        })? {
            return Ok(retry);
        }
        let attempt = match self.state {
            NotificationDeliveryState::Claimed {
                attempt,
                claim_id: current_claim,
                claim_expires_at,
                ..
            } => {
                if current_claim != claim_id {
                    return Err(NotificationDeliveryError::AssertionMismatch);
                }
                if now >= claim_expires_at {
                    return Err(NotificationDeliveryError::InvalidState);
                }
                attempt
            }
            _ => return Err(NotificationDeliveryError::InvalidState),
        };
        // Thứ tự cố định sau exact-retry precheck + claim hiện
        // hành: lớp thất bại trình được trước, jitter sau. Lệch
        // bất kỳ trục nào là `AssertionMismatch`, không mutate,
        // không tiêu hao định danh thao tác.
        let failure = match outcome {
            NotificationAttemptOutcome::Delivered => None,
            NotificationAttemptOutcome::Failed(failure) => {
                if !presented_failure_valid(failure) {
                    return Err(NotificationDeliveryError::AssertionMismatch);
                }
                Some(failure)
            }
        };
        let schedules_retry = matches!(
            failure,
            Some(
                NotificationFailureClass::TransientProvider
                    | NotificationFailureClass::RateLimited { .. }
                    | NotificationFailureClass::UnknownOutcome
            )
        ) && attempt < self.policy.max_attempts;
        // Jitter có dấu trong `[-bound, bound]` của backoff lần
        // thử này khi hẹn thử lại/hết tuổi vì lịch vượt tuổi; kết
        // cục không hẹn lại đòi jitter đúng 0.
        let jitter_ok = if schedules_retry {
            let bound =
                jitter_bound_seconds(self.policy, backoff_delay_seconds(self.policy, attempt));
            (-bound..=bound).contains(&jitter_seconds)
        } else {
            jitter_seconds == 0
        };
        if !jitter_ok {
            return Err(NotificationDeliveryError::AssertionMismatch);
        }
        let generation = self.next_generation()?;
        let mut applied_backoff_seconds = None;
        let mut next_attempt_at = None;
        let (state, effects) = match failure {
            None => (
                NotificationDeliveryState::Delivered {
                    attempts: attempt,
                    delivered_at: now,
                },
                vec![NotificationDeliveryEffect::NotificationDelivered { attempt }],
            ),
            Some(NotificationFailureClass::RecipientUnreachable) => {
                let mut effects = vec![NotificationDeliveryEffect::NotificationSuppressed {
                    reason: NotificationSuppressionReason::RecipientUnreachable,
                }];
                if let NotificationRecipient::PushDevice {
                    account_id,
                    device_id,
                } = self.recipient
                {
                    effects.push(NotificationDeliveryEffect::InvalidatePushToken {
                        account_id,
                        device_id,
                        attempt,
                    });
                }
                (
                    NotificationDeliveryState::Suppressed {
                        reason: NotificationSuppressionReason::RecipientUnreachable,
                        attempts_done: attempt,
                        suppressed_at: now,
                    },
                    effects,
                )
            }
            Some(failure)
                if failure == NotificationFailureClass::PermanentProvider
                    || attempt == self.policy.max_attempts =>
            {
                (
                    NotificationDeliveryState::DeadLetter {
                        attempts: attempt,
                        last_failure: failure,
                        dead_at: now,
                    },
                    Self::dead_letter_effects(attempt, failure),
                )
            }
            Some(failure) => {
                let backoff = backoff_delay_seconds(self.policy, attempt);
                applied_backoff_seconds = Some(backoff);
                let next = retry_next_attempt_at(
                    now,
                    backoff,
                    jitter_seconds,
                    retry_after_seconds(failure),
                );
                next_attempt_at = next;
                match next {
                    Some(next) if !self.past_age_deadline(next) => (
                        NotificationDeliveryState::RetryScheduled {
                            attempts_done: attempt,
                            next_attempt_at: next,
                            last_failure: failure,
                        },
                        vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                            attempt,
                            next_attempt_at: next,
                        }],
                    ),
                    // Mốc hẹn tràn i64 mà tuổi giao cũng tràn: mốc
                    // hẹn không biểu diễn được, fail-closed không
                    // mutate.
                    None if self.age_deadline().is_none() => {
                        return Err(NotificationDeliveryError::Overflow);
                    }
                    // Lịch thử lại vượt tuổi giao (kể cả cộng tràn
                    // với tuổi giao hữu hạn): hết hạn thay vì hẹn
                    // quá tuổi.
                    _ => (
                        NotificationDeliveryState::Expired {
                            attempts_done: attempt,
                            expired_at: now,
                        },
                        vec![NotificationDeliveryEffect::NotificationExpired {
                            attempts_done: attempt,
                        }],
                    ),
                }
            }
        };
        Ok(self.commit(
            generation,
            state,
            NotificationOperationFingerprint::RecordOutcome {
                operation_id,
                claim_id,
                outcome,
                jitter_seconds,
                now,
                attempt,
                applied_backoff_seconds,
                next_attempt_at,
                resulting_generation: generation,
            },
            effects,
        ))
    }

    /// Ức chế bản ghi chưa terminal vì người nhận không còn đủ điều
    /// kiện, trong giao dịch kiểm điều kiện trước khi gửi. Lý do
    /// phải khớp dạng người nhận/kind/lớp (doc module).
    ///
    /// # Errors
    ///
    /// Biến thể của [`NotificationDeliveryError`] với cùng
    /// `public_code` generic; bản ghi không đổi khi lỗi.
    pub fn suppress(
        &mut self,
        operation_id: NotificationOperationId,
        reason: NotificationSuppressionReason,
        now: UnixSeconds,
    ) -> Result<NotificationDeliveryOutcome, NotificationDeliveryError> {
        if let Some(retry) = self.precheck(operation_id, now, |last| {
            matches!(
                last,
                NotificationOperationFingerprint::Suppress {
                    operation_id: recorded_operation,
                    reason: recorded_reason,
                    now: recorded_now,
                    ..
                } if *recorded_operation == operation_id
                    && *recorded_reason == reason
                    && *recorded_now == now
            )
        })? {
            return Ok(retry);
        }
        let attempts_done = match self.state {
            NotificationDeliveryState::Pending { .. } => 0,
            NotificationDeliveryState::RetryScheduled { attempts_done, .. } => attempts_done,
            // Claim đang bay bị ức chế tính lần thử đó đã tiêu hao;
            // kết cục ghi sau của claim đó bị từ chối sai trạng thái.
            NotificationDeliveryState::Claimed { attempt, .. } => attempt,
            NotificationDeliveryState::Delivered { .. }
            | NotificationDeliveryState::DeadLetter { .. }
            | NotificationDeliveryState::Suppressed { .. }
            | NotificationDeliveryState::Expired { .. }
            | NotificationDeliveryState::Deleted { .. } => {
                return Err(NotificationDeliveryError::InvalidState);
            }
        };
        if !suppression_reason_valid(reason, &self.kind, self.recipient, self.eligibility_class()) {
            return Err(NotificationDeliveryError::AssertionMismatch);
        }
        let generation = self.next_generation()?;
        Ok(self.commit(
            generation,
            NotificationDeliveryState::Suppressed {
                reason,
                attempts_done,
                suppressed_at: now,
            },
            NotificationOperationFingerprint::Suppress {
                operation_id,
                reason,
                now,
                attempts_done,
                resulting_generation: generation,
            },
            vec![NotificationDeliveryEffect::NotificationSuppressed { reason }],
        ))
    }

    /// Quan sát thời gian: hết tuổi giao hoặc dead-letter claim hết
    /// hạn ở lần thử cuối (doc module); còn lại `NoChange` không
    /// tiêu hao định danh. Không tự gửi, không tự claim.
    ///
    /// # Errors
    ///
    /// Biến thể của [`NotificationDeliveryError`] với cùng
    /// `public_code` generic; bản ghi không đổi khi lỗi.
    pub fn observe_time(
        &mut self,
        operation_id: NotificationOperationId,
        now: UnixSeconds,
    ) -> Result<NotificationDeliveryOutcome, NotificationDeliveryError> {
        if let Some(retry) = self.precheck(operation_id, now, |last| {
            matches!(
                last,
                NotificationOperationFingerprint::ObserveTime {
                    operation_id: recorded_operation,
                    now: recorded_now,
                    ..
                } if *recorded_operation == operation_id && *recorded_now == now
            )
        })? {
            return Ok(retry);
        }
        enum ObservePlan {
            Expire { attempts_done: u32 },
            DeadLetter { attempt: u32 },
        }
        let plan = match self.state {
            NotificationDeliveryState::Pending { .. }
            | NotificationDeliveryState::RetryScheduled { .. } => {
                if self.past_age_deadline(now) {
                    ObservePlan::Expire {
                        attempts_done: self.state.attempts_done(),
                    }
                } else {
                    return Ok(NotificationDeliveryOutcome::NoChange);
                }
            }
            NotificationDeliveryState::Claimed {
                attempt,
                claim_expires_at,
                ..
            } => {
                if now >= claim_expires_at && attempt == self.policy.max_attempts {
                    ObservePlan::DeadLetter { attempt }
                } else if now >= claim_expires_at && self.past_age_deadline(now) {
                    ObservePlan::Expire {
                        attempts_done: attempt,
                    }
                } else {
                    return Ok(NotificationDeliveryOutcome::NoChange);
                }
            }
            NotificationDeliveryState::Delivered { .. }
            | NotificationDeliveryState::DeadLetter { .. }
            | NotificationDeliveryState::Suppressed { .. }
            | NotificationDeliveryState::Expired { .. }
            | NotificationDeliveryState::Deleted { .. } => {
                return Ok(NotificationDeliveryOutcome::NoChange);
            }
        };
        let generation = self.next_generation()?;
        let (state, attempts_done, effects) = match plan {
            ObservePlan::Expire { attempts_done } => (
                NotificationDeliveryState::Expired {
                    attempts_done,
                    expired_at: now,
                },
                attempts_done,
                vec![NotificationDeliveryEffect::NotificationExpired { attempts_done }],
            ),
            ObservePlan::DeadLetter { attempt } => {
                let last_failure = NotificationFailureClass::ClaimExpiredUnknownOutcome;
                (
                    NotificationDeliveryState::DeadLetter {
                        attempts: attempt,
                        last_failure,
                        dead_at: now,
                    },
                    attempt,
                    Self::dead_letter_effects(attempt, last_failure),
                )
            }
        };
        Ok(self.commit(
            generation,
            state,
            NotificationOperationFingerprint::ObserveTime {
                operation_id,
                now,
                attempts_done,
                resulting_generation: generation,
            },
            effects,
        ))
    }

    /// Purge bản ghi terminal hết retention thành tombstone
    /// `Deleted`; chưa hết retention là `NoChange` không tiêu hao
    /// định danh, chưa terminal là `InvalidState`.
    ///
    /// # Errors
    ///
    /// Biến thể của [`NotificationDeliveryError`] với cùng
    /// `public_code` generic; bản ghi không đổi khi lỗi.
    pub fn purge_terminal(
        &mut self,
        operation_id: NotificationOperationId,
        now: UnixSeconds,
    ) -> Result<NotificationDeliveryOutcome, NotificationDeliveryError> {
        if let Some(retry) = self.precheck(operation_id, now, |last| {
            matches!(
                last,
                NotificationOperationFingerprint::PurgeTerminal {
                    operation_id: recorded_operation,
                    now: recorded_now,
                    ..
                } if *recorded_operation == operation_id && *recorded_now == now
            )
        })? {
            return Ok(retry);
        }
        if !self.state.is_terminal() {
            return Err(NotificationDeliveryError::InvalidState);
        }
        let terminal_at = self
            .state
            .terminal_at()
            .ok_or(NotificationDeliveryError::InvalidState)?;
        // Cộng tràn retention thì chưa hết retention, giữ lại.
        let retention_reached = add_seconds(terminal_at, self.policy.terminal_retention_seconds)
            .is_some_and(|purge_at| purge_at <= now);
        if !retention_reached {
            return Ok(NotificationDeliveryOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        let (attempts, terminal) = match self.state {
            NotificationDeliveryState::Delivered { attempts, .. } => {
                (attempts, NotificationTerminalSummary::Delivered)
            }
            NotificationDeliveryState::DeadLetter {
                attempts,
                last_failure,
                ..
            } => (
                attempts,
                NotificationTerminalSummary::DeadLetter { last_failure },
            ),
            NotificationDeliveryState::Suppressed {
                reason,
                attempts_done,
                ..
            } => (
                attempts_done,
                NotificationTerminalSummary::Suppressed { reason },
            ),
            NotificationDeliveryState::Expired { attempts_done, .. } => {
                (attempts_done, NotificationTerminalSummary::Expired)
            }
            _ => return Err(NotificationDeliveryError::InvalidState),
        };
        Ok(self.commit(
            generation,
            NotificationDeliveryState::Deleted {
                attempts,
                terminal_at,
                terminal,
            },
            NotificationOperationFingerprint::PurgeTerminal {
                operation_id,
                now,
                resulting_generation: generation,
            },
            vec![NotificationDeliveryEffect::NotificationRecordPurged],
        ))
    }
}

/// Bản ghi lưu trữ của một bản ghi giao. Trường riêng tư, không
/// `Clone`/`Copy`/`Default`/`Serialize`: tầng gọi ánh xạ hàng CSDL
/// qua `NotificationDeliveryRecord::from_storage` và tính nhất
/// quán kiểm ở `NotificationDelivery::rehydrate`, không ở đây.
pub struct NotificationDeliveryRecord {
    delivery_id: NotificationDeliveryId,
    source: NotificationSource,
    kind: NotificationKind,
    recipient: NotificationRecipient,
    context: NotificationContext,
    policy: NotificationDeliveryPolicy,
    occurred_at: UnixSeconds,
    created_at: UnixSeconds,
    state: NotificationDeliveryState,
    generation: u64,
    last_operation: Option<NotificationOperationFingerprint>,
}

impl fmt::Debug for NotificationDeliveryRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationDeliveryRecord")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

field_getters!(
    copy NotificationDeliveryRecord;
    delivery_id: NotificationDeliveryId,
    source: NotificationSource,
    recipient: NotificationRecipient,
    context: NotificationContext,
    policy: NotificationDeliveryPolicy,
    occurred_at: UnixSeconds,
    created_at: UnixSeconds,
    state: NotificationDeliveryState
);
field_getters!(ref NotificationDeliveryRecord; kind: NotificationKind);

impl NotificationDeliveryRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `NotificationDelivery::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_storage(
        delivery_id: NotificationDeliveryId,
        source: NotificationSource,
        kind: NotificationKind,
        recipient: NotificationRecipient,
        context: NotificationContext,
        policy: NotificationDeliveryPolicy,
        occurred_at: UnixSeconds,
        created_at: UnixSeconds,
        state: NotificationDeliveryState,
        generation: u64,
        last_operation: Option<NotificationOperationFingerprint>,
    ) -> Self {
        Self {
            delivery_id,
            source,
            kind,
            recipient,
            context,
            policy,
            occurred_at,
            created_at,
            state,
            generation,
            last_operation,
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<&NotificationOperationFingerprint> {
        self.last_operation.as_ref()
    }
}

/// Lớp thất bại cuối khả thi cho `DeadLetter`/tóm tắt dead-letter
/// với số lần thử `attempts` theo chính sách: cạn lần thử hoặc
/// claim hết hạn thì đúng lần cuối, `PermanentProvider` bất kỳ lần
/// nào, `RecipientUnreachable` không bao giờ dead-letter.
fn dead_letter_failure_feasible(
    policy: NotificationDeliveryPolicy,
    attempts: u32,
    failure: NotificationFailureClass,
) -> bool {
    if attempts == 0 || attempts > policy.max_attempts {
        return false;
    }
    match failure {
        NotificationFailureClass::PermanentProvider => true,
        NotificationFailureClass::RecipientUnreachable
        | NotificationFailureClass::SecurityEmailExpired { .. } => false,
        NotificationFailureClass::RateLimited {
            retry_after_seconds,
        } => {
            attempts == policy.max_attempts && retry_after_seconds.is_none_or(|seconds| seconds > 0)
        }
        NotificationFailureClass::TransientProvider
        | NotificationFailureClass::UnknownOutcome
        | NotificationFailureClass::ClaimExpiredUnknownOutcome => attempts == policy.max_attempts,
    }
}

/// Mốc claim sớm nhất khả thi của lần thử `attempt`: claim lần 1
/// không trước mốc tạo; chuyển sang lần thử kế tiếp hoặc thu hồi
/// claim hết hạn (cách ít nhất `claim_ttl` giây) hoặc hẹn thử
/// lại (cách ít nhất `backoff - bound` của lần trước, jitter âm
/// rút ngắn tới biên đó), mỗi bước lấy đường nhanh hơn. Backoff
/// bão hòa tại trần sau tối đa 63 lần nhân đôi nên vòng lặp bị
/// chặn kể cả `attempt` cực lớn. Tính i128 để chính sách cực lớn
/// không tràn.
fn earliest_attempt_event_at(
    policy: NotificationDeliveryPolicy,
    created_at: UnixSeconds,
    attempt: u32,
) -> i128 {
    let mut at = i128::from(created_at.get());
    let mut remaining = u64::from(attempt.saturating_sub(1));
    let reclaim_step = i128::from(policy.claim_ttl_seconds);
    let cap = i128::from(policy.max_backoff_seconds);
    let mut backoff = i128::from(policy.initial_backoff_seconds);
    while remaining > 0 {
        // Hẹn lại nhanh nhất khi jitter âm chạm biên floor.
        let min_delay = backoff - backoff * i128::from(policy.jitter_percent) / 100;
        let step = reclaim_step.min(min_delay);
        if backoff >= cap {
            // Backoff đã bão hòa: mọi bước còn lại cùng độ dài.
            at += i128::from(remaining) * step;
            break;
        }
        at += step;
        remaining -= 1;
        backoff = cap.min(backoff * 2);
    }
    at
}

fn attempt_event_time_feasible(
    policy: NotificationDeliveryPolicy,
    created_at: UnixSeconds,
    attempt: u32,
    at: UnixSeconds,
) -> bool {
    attempt == 0 || i128::from(at.get()) >= earliest_attempt_event_at(policy, created_at, attempt)
}

/// Dead-letter vì claim lần cuối hết hạn chỉ khả thi từ
/// `claim_expires_at` của lần thử đó.
fn claim_expired_dead_letter_time_feasible(
    policy: NotificationDeliveryPolicy,
    created_at: UnixSeconds,
    attempts: u32,
    dead_at: UnixSeconds,
) -> bool {
    i128::from(dead_at.get())
        >= earliest_attempt_event_at(policy, created_at, attempts)
            + i128::from(policy.claim_ttl_seconds)
}

/// Khoảng số lần ghi `Applied` khả thi (sàn, trần) để tới trạng
/// thái qua đường fingerprint thao tác cuối đã cho; `generation =
/// 1 + số lần ghi`. Mỗi lần thử tối đa claim + kết cục, thu hồi
/// claim gộp tiêu hao lần thử cũ + cấp claim mới vào một lần ghi,
/// ức chế/hết hạn/purge tối đa một lần mỗi loại. `None` khi cặp
/// trạng thái/fingerprint bất khả thi về cấu trúc số lần thử.
fn feasible_write_range(
    policy: NotificationDeliveryPolicy,
    state: NotificationDeliveryState,
    last: &NotificationOperationFingerprint,
) -> Option<(u64, u64)> {
    let max = policy.max_attempts;
    // Đường qua kết cục claim lần `n` (claim + kết cục mỗi lần thử,
    // lần cuối không hẹn lại): sàn `n + 1`, trần `2n`.
    let outcome_range = |n: u32| Some((u64::from(n) + 1, 2 * u64::from(n)));
    // Đường ức chế/hết hạn trực tiếp sau `n` lần thử đã tiêu hao:
    // chưa lần nào đúng một lần ghi từ `Pending`, còn lại từ
    // `RetryScheduled`/claim đang bay nên trần thêm một.
    let direct_range = |n: u32| {
        if n == 0 {
            Some((1, 1))
        } else {
            Some((u64::from(n) + 1, 2 * u64::from(n) + 1))
        }
    };
    // Tombstone của terminal qua kết cục claim: khoảng kết cục cộng
    // một lần ghi purge.
    let purged_outcome_range = |n: u32| {
        (1..=max)
            .contains(&n)
            .then(|| (u64::from(n) + 2, 2 * u64::from(n) + 1))
    };
    match (state, last) {
        (
            NotificationDeliveryState::Claimed { attempt, .. },
            NotificationOperationFingerprint::Claim {
                claim_expires_at: Some(_),
                reclaimed_attempt,
                ..
            },
        ) if (1..=max).contains(&attempt) => {
            // Fingerprint phân biệt đường tới claim này nên khoảng
            // phải exact từng đường, không gộp lỏng: qua thu hồi
            // claim hết hạn của lần trước (lần trước không có kết
            // cục) sàn `attempt` lần ghi, trần `2*attempt - 2`; sau
            // kết cục hẹn thử lại của lần trước sàn `attempt + 1`,
            // trần `2*attempt - 1`; lần đầu đúng một lần ghi.
            match reclaimed_attempt {
                Some(_) if attempt >= 2 => Some((u64::from(attempt), 2 * u64::from(attempt) - 2)),
                Some(_) => None,
                None if attempt == 1 => Some((1, 1)),
                None => Some((u64::from(attempt) + 1, 2 * u64::from(attempt) - 1)),
            }
        }
        (
            NotificationDeliveryState::DeadLetter { attempts, .. },
            NotificationOperationFingerprint::Claim {
                claim_expires_at: None,
                ..
            },
        )
        | (
            NotificationDeliveryState::DeadLetter { attempts, .. },
            NotificationOperationFingerprint::ObserveTime { .. },
        ) if attempts == max => outcome_range(attempts),
        (
            NotificationDeliveryState::RetryScheduled { attempts_done, .. }
            | NotificationDeliveryState::Expired { attempts_done, .. },
            NotificationOperationFingerprint::RecordOutcome { .. },
        ) if attempts_done >= 1 && attempts_done < max => outcome_range(attempts_done),
        (
            NotificationDeliveryState::Delivered { attempts, .. },
            NotificationOperationFingerprint::RecordOutcome { .. },
        )
        | (
            NotificationDeliveryState::DeadLetter { attempts, .. },
            NotificationOperationFingerprint::RecordOutcome { .. },
        ) if (1..=max).contains(&attempts) => outcome_range(attempts),
        (
            NotificationDeliveryState::Suppressed {
                reason,
                attempts_done,
                ..
            },
            NotificationOperationFingerprint::RecordOutcome { .. },
        ) if reason == NotificationSuppressionReason::RecipientUnreachable
            && (1..=max).contains(&attempts_done) =>
        {
            outcome_range(attempts_done)
        }
        (
            NotificationDeliveryState::Suppressed { attempts_done, .. },
            NotificationOperationFingerprint::Suppress { .. },
        ) if attempts_done <= max => direct_range(attempts_done),
        (
            NotificationDeliveryState::Expired { attempts_done, .. },
            NotificationOperationFingerprint::Claim {
                claim_expires_at: None,
                reclaimed_attempt,
                ..
            },
        ) if attempts_done < max => match (attempts_done, reclaimed_attempt) {
            (0, None) => Some((1, 1)),
            (0, Some(_)) => None,
            (n, Some(previous)) if n == *previous => outcome_range(n),
            (_, Some(_)) => None,
            (n, None) => Some((u64::from(n) + 2, 2 * u64::from(n) + 1)),
        },
        (
            NotificationDeliveryState::Expired { attempts_done, .. },
            NotificationOperationFingerprint::ObserveTime { .. },
        ) if attempts_done < max => direct_range(attempts_done),
        (
            NotificationDeliveryState::Deleted {
                attempts, terminal, ..
            },
            NotificationOperationFingerprint::PurgeTerminal { .. },
        ) => match terminal {
            // `RecipientUnreachable` chỉ qua kết cục của claim:
            // không lỏng theo trần đường ức chế trực tiếp dưới đây.
            NotificationTerminalSummary::Delivered
            | NotificationTerminalSummary::DeadLetter { .. }
            | NotificationTerminalSummary::Suppressed {
                reason: NotificationSuppressionReason::RecipientUnreachable,
            } => purged_outcome_range(attempts),
            NotificationTerminalSummary::Suppressed { .. }
            | NotificationTerminalSummary::Expired => {
                if attempts == 0 {
                    Some((2, 2))
                } else if attempts <= max {
                    Some((u64::from(attempts) + 2, 2 * u64::from(attempts) + 2))
                } else {
                    None
                }
            }
        },
        _ => None,
    }
}

impl NotificationDelivery {
    /// Bản ghi hiện tại để tầng gọi ghi CAS `generation` trong cùng
    /// giao dịch với aggregate nguồn + outbox hiệu ứng.
    #[must_use]
    pub fn to_record(&self) -> NotificationDeliveryRecord {
        NotificationDeliveryRecord {
            delivery_id: self.delivery_id,
            source: self.source,
            kind: self.kind.clone(),
            recipient: self.recipient,
            context: self.context,
            policy: self.policy,
            occurred_at: self.occurred_at,
            created_at: self.created_at,
            state: self.state,
            generation: self.generation,
            last_operation: self
                .last_operation
                .as_ref()
                .map(NotificationOperationFingerprint::duplicate),
        }
    }

    /// Dựng lại aggregate từ bản ghi đối chiếu binding kỳ vọng độc
    /// lập và giờ server `now`, fail-closed mọi bản ghi bất khả thi
    /// (danh sách ở doc module): ma trận, số lần thử, lịch backoff
    /// exact từ fingerprint kết cục cuối, mốc thời gian không giảm,
    /// fingerprint khớp trạng thái, `generation` trong khoảng khả
    /// thi exact (sàn + trần) theo đường thao tác cuối.
    ///
    /// # Errors
    ///
    /// [`NotificationDeliveryError::InvalidPolicy`] khi chính sách
    /// không hợp lệ, `SnapshotMismatch` khi lệch binding,
    /// `InvalidRecord` khi bản ghi bất khả thi; cùng `public_code`
    /// generic, không aggregate nào được dựng khi lỗi.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: NotificationDeliveryRecord,
        expected: ExpectedNotificationDeliveryBinding,
        now: UnixSeconds,
    ) -> Result<Self, NotificationDeliveryError> {
        let invalid = NotificationDeliveryError::InvalidRecord;
        record.policy.validate()?;
        if record.delivery_id != expected.delivery_id
            || record.source != expected.source
            || record.kind != expected.kind
            || record.recipient != expected.recipient
            || record.context != expected.context
            || record.policy != expected.policy
        {
            return Err(NotificationDeliveryError::SnapshotMismatch);
        }
        let eligibility_class = validate_matrix(
            record.source,
            &record.kind,
            record.recipient,
            record.context,
        )
        .map_err(|_| invalid)?;
        let policy = record.policy;
        let deadline = add_seconds(record.occurred_at, policy.max_delivery_age_seconds);
        let past_deadline = |at: UnixSeconds| deadline.is_some_and(|limit| at > limit);
        if record.delivery_id.as_uuid() == record.source.operation_uuid()
            || record.generation == 0
            || record.occurred_at > record.created_at
            || record.created_at > now
            || past_deadline(record.created_at)
        {
            return Err(invalid);
        }
        // Pending là trạng thái duy nhất không thao tác cuối.
        let Some(last) = &record.last_operation else {
            if record.generation != 1
                || record.state
                    != (NotificationDeliveryState::Pending {
                        next_attempt_at: record.occurred_at,
                    })
            {
                return Err(invalid);
            }
            return Ok(Self::from_record(record));
        };
        if last.resulting_generation() != record.generation
            || last.now() < record.created_at
            || last.now() > now
            || last.operation_id().as_uuid() == record.source.operation_uuid()
            || last.operation_id().as_uuid() == record.delivery_id.as_uuid()
            || last.claim_id().is_some_and(|claim_id| {
                claim_id.as_uuid() == record.source.operation_uuid()
                    || claim_id.as_uuid() == record.delivery_id.as_uuid()
                    || claim_id.as_uuid() == last.operation_id().as_uuid()
            })
        {
            return Err(invalid);
        }
        // Generation trong khoảng khả thi exact theo đường thao tác
        // cuối (sàn + trần).
        let (floor, ceiling) = feasible_write_range(policy, record.state, last).ok_or(invalid)?;
        let writes = record.generation - 1;
        if writes < floor || writes > ceiling {
            return Err(invalid);
        }
        // Fingerprint khớp trạng thái exact từng đường.
        match (record.state, last) {
            (
                NotificationDeliveryState::Claimed {
                    attempt,
                    claim_id,
                    claimed_at,
                    claim_expires_at,
                },
                NotificationOperationFingerprint::Claim {
                    claim_id: recorded_claim,
                    eligibility_class: recorded_class,
                    observed_at,
                    now: recorded_now,
                    attempt: recorded_attempt,
                    claim_expires_at: recorded_expires,
                    reclaimed_attempt,
                    ..
                },
            ) => {
                let reclaimed_ok = match reclaimed_attempt {
                    None => true,
                    Some(reclaimed) => attempt >= 2 && *reclaimed == attempt - 1,
                };
                // Đường fingerprint đã chốt cách tới claim này nên
                // mốc claim phải khả thi theo đúng đường đó, không
                // chỉ theo đường nhanh nhất: thu hồi từ
                // `claim_expires_at` của lần trước, sau retry phải
                // chờ hết `backoff - bound` của lần trước. Quan sát đủ
                // điều kiện phải bằng đúng mốc claim đã ghi (dung
                // sai 0 giây): fingerprint quan sát cũ hơn mốc claim
                // là bản ghi bất khả thi, không grandfather.
                let previous_earliest = if attempt >= 2 {
                    earliest_attempt_event_at(policy, record.created_at, attempt - 1)
                } else {
                    i128::from(record.created_at.get())
                };
                let claimed_earliest = match reclaimed_attempt {
                    Some(_) => previous_earliest + i128::from(policy.claim_ttl_seconds),
                    None if attempt >= 2 => {
                        previous_earliest + i128::from(min_retry_delay_seconds(policy, attempt - 1))
                    }
                    None => i128::from(record.created_at.get()),
                };
                if claim_id != *recorded_claim
                    || *recorded_class != eligibility_class
                    || *observed_at != *recorded_now
                    || claimed_at != *recorded_now
                    || *recorded_attempt != attempt
                    || *recorded_expires != Some(claim_expires_at)
                    || add_seconds(claimed_at, policy.claim_ttl_seconds) != Some(claim_expires_at)
                    || past_deadline(claimed_at)
                    || i128::from(claimed_at.get()) < claimed_earliest
                    || !reclaimed_ok
                {
                    return Err(invalid);
                }
            }
            (
                NotificationDeliveryState::DeadLetter {
                    attempts,
                    last_failure,
                    dead_at,
                },
                NotificationOperationFingerprint::Claim {
                    eligibility_class: recorded_class,
                    observed_at,
                    now: recorded_now,
                    attempt: recorded_attempt,
                    claim_expires_at: None,
                    reclaimed_attempt,
                    ..
                },
            ) => {
                if attempts != policy.max_attempts
                    || last_failure != NotificationFailureClass::ClaimExpiredUnknownOutcome
                    || dead_at != *recorded_now
                    || !claim_expired_dead_letter_time_feasible(
                        policy,
                        record.created_at,
                        attempts,
                        dead_at,
                    )
                    || *recorded_class != eligibility_class
                    || *observed_at != *recorded_now
                    || *recorded_attempt != attempts
                    || *reclaimed_attempt != Some(attempts)
                {
                    return Err(invalid);
                }
            }
            (
                state,
                NotificationOperationFingerprint::RecordOutcome {
                    outcome,
                    jitter_seconds,
                    now: recorded_now,
                    attempt,
                    applied_backoff_seconds,
                    next_attempt_at,
                    ..
                },
            ) => {
                if *attempt == 0
                    || *attempt > policy.max_attempts
                    || !attempt_event_time_feasible(
                        policy,
                        record.created_at,
                        *attempt,
                        *recorded_now,
                    )
                {
                    return Err(invalid);
                }
                let attempt = *attempt;
                let recorded_now = *recorded_now;
                // Kết cục không hẹn thử lại: trạng thái exact tại
                // mốc ghi, jitter/backoff đã áp/mốc hẹn đều vắng.
                let exact_no_retry = |expected: NotificationDeliveryState| {
                    state == expected
                        && *jitter_seconds == 0
                        && applied_backoff_seconds.is_none()
                        && next_attempt_at.is_none()
                };
                match outcome {
                    NotificationAttemptOutcome::Delivered => {
                        if !exact_no_retry(NotificationDeliveryState::Delivered {
                            attempts: attempt,
                            delivered_at: recorded_now,
                        }) {
                            return Err(invalid);
                        }
                    }
                    NotificationAttemptOutcome::Failed(failure) => {
                        let failure = *failure;
                        if !presented_failure_valid(failure) {
                            return Err(invalid);
                        }
                        match failure {
                            NotificationFailureClass::RecipientUnreachable => {
                                if !exact_no_retry(NotificationDeliveryState::Suppressed {
                                    reason: NotificationSuppressionReason::RecipientUnreachable,
                                    attempts_done: attempt,
                                    suppressed_at: recorded_now,
                                }) {
                                    return Err(invalid);
                                }
                            }
                            NotificationFailureClass::PermanentProvider => {
                                if !exact_no_retry(NotificationDeliveryState::DeadLetter {
                                    attempts: attempt,
                                    last_failure: failure,
                                    dead_at: recorded_now,
                                }) {
                                    return Err(invalid);
                                }
                            }
                            NotificationFailureClass::TransientProvider
                            | NotificationFailureClass::RateLimited { .. }
                            | NotificationFailureClass::UnknownOutcome => {
                                if attempt == policy.max_attempts {
                                    if !exact_no_retry(NotificationDeliveryState::DeadLetter {
                                        attempts: attempt,
                                        last_failure: failure,
                                        dead_at: recorded_now,
                                    }) {
                                        return Err(invalid);
                                    }
                                } else {
                                    // Lịch exact từ backoff đã áp +
                                    // jitter có dấu + sàn
                                    // `retry_after`: sửa bất kỳ trục
                                    // nào (jitter ngoài biên, backoff
                                    // đã áp lệch, mốc hẹn lệch) đều
                                    // bất khả thi.
                                    let backoff = backoff_delay_seconds(policy, attempt);
                                    let bound = jitter_bound_seconds(policy, backoff);
                                    let next = retry_next_attempt_at(
                                        recorded_now,
                                        backoff,
                                        *jitter_seconds,
                                        retry_after_seconds(failure),
                                    );
                                    if !(-bound..=bound).contains(jitter_seconds)
                                        || *applied_backoff_seconds != Some(backoff)
                                        || *next_attempt_at != next
                                    {
                                        return Err(invalid);
                                    }
                                    let expired = NotificationDeliveryState::Expired {
                                        attempts_done: attempt,
                                        expired_at: recorded_now,
                                    };
                                    match next {
                                        Some(next) if !past_deadline(next) => {
                                            if state
                                                != (NotificationDeliveryState::RetryScheduled {
                                                    attempts_done: attempt,
                                                    next_attempt_at: next,
                                                    last_failure: failure,
                                                })
                                            {
                                                return Err(invalid);
                                            }
                                        }
                                        // Cộng tràn chỉ khả thi khi
                                        // tuổi giao hữu hạn (đã hết
                                        // hạn), như đường ghi thật.
                                        None if deadline.is_none() => {
                                            return Err(invalid);
                                        }
                                        _ => {
                                            if state != expired {
                                                return Err(invalid);
                                            }
                                        }
                                    }
                                }
                            }
                            NotificationFailureClass::ClaimExpiredUnknownOutcome
                            | NotificationFailureClass::SecurityEmailExpired { .. } => {
                                return Err(invalid);
                            }
                        }
                    }
                }
            }
            (
                NotificationDeliveryState::Suppressed {
                    reason,
                    attempts_done,
                    suppressed_at,
                },
                NotificationOperationFingerprint::Suppress {
                    reason: recorded_reason,
                    now: recorded_now,
                    attempts_done: recorded_attempts,
                    ..
                },
            ) => {
                if reason != *recorded_reason
                    || attempts_done != *recorded_attempts
                    || suppressed_at != *recorded_now
                    || !attempt_event_time_feasible(
                        policy,
                        record.created_at,
                        attempts_done,
                        suppressed_at,
                    )
                    || !suppression_reason_valid(
                        reason,
                        &record.kind,
                        record.recipient,
                        eligibility_class,
                    )
                {
                    return Err(invalid);
                }
            }
            (
                NotificationDeliveryState::Expired {
                    attempts_done,
                    expired_at,
                },
                NotificationOperationFingerprint::Claim {
                    eligibility_class: recorded_class,
                    observed_at,
                    now: recorded_now,
                    attempt,
                    claim_expires_at: None,
                    reclaimed_attempt,
                    ..
                },
            ) => {
                // Generation already distinguishes pending, retry and reclaim.
                let earliest = earliest_attempt_event_at(policy, record.created_at, attempts_done);
                let possible = attempts_done == 0
                    || deadline.is_some_and(|limit| {
                        let limit = i128::from(limit.get());
                        if reclaimed_attempt.is_some() {
                            earliest <= limit
                                && earliest + i128::from(policy.claim_ttl_seconds)
                                    <= i128::from(expired_at.get())
                        } else {
                            earliest + i128::from(min_retry_delay_seconds(policy, attempts_done))
                                <= limit
                        }
                    });
                if record.recipient.channel() != NotificationChannel::Email
                    || record.kind.priority() != NotificationPriority::Security
                    || *recorded_class != eligibility_class
                    || *observed_at != expired_at
                    || *recorded_now != expired_at
                    || *attempt != attempts_done
                    || !past_deadline(expired_at)
                    || !possible
                {
                    return Err(invalid);
                }
            }
            (
                NotificationDeliveryState::Expired {
                    attempts_done,
                    expired_at,
                },
                NotificationOperationFingerprint::ObserveTime {
                    now: recorded_now,
                    attempts_done: recorded_attempts,
                    ..
                },
            ) => {
                // Hết hạn qua quan sát từ lần thử đã tiêu hao chỉ
                // khả thi qua một trong hai đường thật: đang
                // `RetryScheduled` (lịch hẹn của lần đó từng nằm
                // trong tuổi giao) hoặc claim lần đó đã hết hạn.
                // Backoff/TTL đều vượt tuổi giao thì không đường
                // nào tới được trạng thái này tại mốc đã ghi.
                let path_feasible = attempts_done == 0 || {
                    let attempt_earliest =
                        earliest_attempt_event_at(policy, record.created_at, attempts_done);
                    let retry_path = deadline.is_some_and(|limit| {
                        attempt_earliest
                            + i128::from(min_retry_delay_seconds(policy, attempts_done))
                            <= i128::from(limit.get())
                    });
                    let claimed_path = i128::from(expired_at.get())
                        >= attempt_earliest + i128::from(policy.claim_ttl_seconds);
                    retry_path || claimed_path
                };
                if attempts_done != *recorded_attempts
                    || expired_at != *recorded_now
                    || !attempt_event_time_feasible(
                        policy,
                        record.created_at,
                        attempts_done,
                        expired_at,
                    )
                    || !past_deadline(*recorded_now)
                    || !path_feasible
                {
                    return Err(invalid);
                }
            }
            (
                NotificationDeliveryState::DeadLetter {
                    attempts,
                    last_failure,
                    dead_at,
                },
                NotificationOperationFingerprint::ObserveTime {
                    now: recorded_now,
                    attempts_done,
                    ..
                },
            ) => {
                if attempts != policy.max_attempts
                    || *attempts_done != attempts
                    || last_failure != NotificationFailureClass::ClaimExpiredUnknownOutcome
                    || dead_at != *recorded_now
                    || !claim_expired_dead_letter_time_feasible(
                        policy,
                        record.created_at,
                        attempts,
                        dead_at,
                    )
                {
                    return Err(invalid);
                }
            }
            (
                NotificationDeliveryState::Deleted {
                    attempts,
                    terminal_at,
                    terminal,
                },
                NotificationOperationFingerprint::PurgeTerminal {
                    now: recorded_now, ..
                },
            ) => {
                // Purge khả thi tại mốc của nó: retention đã tới
                // (cộng tràn là bất khả thi), mốc terminal trong
                // [created_at, purge].
                let retention_reached = add_seconds(terminal_at, policy.terminal_retention_seconds)
                    .is_some_and(|purge_at| purge_at <= *recorded_now);
                let summary_ok = match terminal {
                    NotificationTerminalSummary::Delivered => {
                        attempts >= 1 && attempts <= policy.max_attempts
                    }
                    NotificationTerminalSummary::DeadLetter { last_failure } => {
                        dead_letter_failure_feasible(policy, attempts, last_failure)
                    }
                    NotificationTerminalSummary::Suppressed { reason } => {
                        if reason == NotificationSuppressionReason::RecipientUnreachable {
                            attempts >= 1 && attempts <= policy.max_attempts
                        } else {
                            attempts <= policy.max_attempts
                                && suppression_reason_valid(
                                    reason,
                                    &record.kind,
                                    record.recipient,
                                    eligibility_class,
                                )
                        }
                    }
                    // Hết hạn chưa lần thử nào chỉ qua quan sát
                    // quá tuổi giao; có lần thử thì còn đường lịch
                    // thử lại vượt tuổi (retry-after không bị trần
                    // cắt) nên mốc terminal không bị chặn dưới bởi
                    // hạn tuổi giao.
                    NotificationTerminalSummary::Expired => {
                        attempts < policy.max_attempts
                            && (attempts >= 1 || past_deadline(terminal_at))
                    }
                };
                let terminal_time_ok = match terminal {
                    NotificationTerminalSummary::DeadLetter {
                        last_failure: NotificationFailureClass::ClaimExpiredUnknownOutcome,
                    } => claim_expired_dead_letter_time_feasible(
                        policy,
                        record.created_at,
                        attempts,
                        terminal_at,
                    ),
                    _ => attempt_event_time_feasible(
                        policy,
                        record.created_at,
                        attempts,
                        terminal_at,
                    ),
                };
                if !retention_reached
                    || terminal_at < record.created_at
                    || terminal_at > *recorded_now
                    || !summary_ok
                    || !terminal_time_ok
                {
                    return Err(invalid);
                }
            }
            _ => return Err(invalid),
        }
        Ok(Self::from_record(record))
    }

    fn from_record(record: NotificationDeliveryRecord) -> Self {
        Self {
            delivery_id: record.delivery_id,
            source: record.source,
            kind: record.kind,
            recipient: record.recipient,
            context: record.context,
            policy: record.policy,
            occurred_at: record.occurred_at,
            created_at: record.created_at,
            state: record.state,
            generation: record.generation,
            last_operation: record.last_operation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_connection::CloudConnectionNotificationKind as CloudKind;
    use crate::email_change::EmailChangeNotificationKind as EmailKind;
    use crate::ids::{
        AccountClosureId, AccountClosureOperationId, CloudConnectionOperationId, DeviceOperationId,
        EmailChangeOperationId, ItemOperationId, LifecycleOperationId,
        SpaceCloudMigrationOperationId, UploadOperationId, VaultBackupOperationId,
        VaultTransferOperationId,
    };
    use crate::vault_backup::VaultBackupNotificationKind as BackupKind;
    use crate::vault_transfer::VaultTransferNotificationKind as TransferKind;

    const OCC: i64 = 1_000;

    fn ts(value: i64) -> UnixSeconds {
        UnixSeconds::new(value)
    }

    fn account(n: u128) -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn device(n: u128) -> DeviceId {
        DeviceId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn space(n: u128) -> SpaceId {
        SpaceId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn email_identity(n: u128) -> EmailIdentityId {
        EmailIdentityId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn delivery_id(n: u128) -> NotificationDeliveryId {
        NotificationDeliveryId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn operation_id(n: u128) -> NotificationOperationId {
        NotificationOperationId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn claim_id(n: u128) -> NotificationClaimId {
        NotificationClaimId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn policy() -> NotificationDeliveryPolicy {
        NotificationDeliveryPolicy {
            max_attempts: 3,
            initial_backoff_seconds: 10,
            max_backoff_seconds: 25,
            jitter_percent: 20,
            claim_ttl_seconds: 60,
            max_delivery_age_seconds: 1_000,
            terminal_retention_seconds: 500,
        }
    }

    fn push_recipient() -> NotificationRecipient {
        NotificationRecipient::PushDevice {
            account_id: account(1),
            device_id: device(2),
        }
    }

    fn email_recipient() -> NotificationRecipient {
        NotificationRecipient::EmailIdentity {
            account_id: account(1),
            email_identity_id: email_identity(4),
        }
    }

    fn lifecycle_source() -> NotificationSource {
        NotificationSource::Lifecycle(
            LifecycleOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
        )
    }

    fn lifecycle_kind() -> NotificationKind {
        NotificationKind::Lifecycle {
            target: NotifyTarget::Owner,
            kind: LifecycleEventKind::DeleteRequested,
        }
    }

    fn assertion(
        source: NotificationSource,
        kind: NotificationKind,
        recipient: NotificationRecipient,
        context: NotificationContext,
    ) -> VerifiedNotificationEnqueueAssertion {
        VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(101),
            source,
            kind,
            recipient,
            context,
            ts(OCC),
            policy(),
        )
    }

    fn create_ok(
        source: NotificationSource,
        kind: NotificationKind,
        recipient: NotificationRecipient,
        context: NotificationContext,
    ) -> NotificationDelivery {
        NotificationDelivery::create(assertion(source, kind, recipient, context), ts(OCC)).unwrap()
    }

    fn default_delivery() -> NotificationDelivery {
        create_ok(
            lifecycle_source(),
            lifecycle_kind(),
            push_recipient(),
            NotificationContext::Space(space(3)),
        )
    }

    fn eligibility(
        delivery: &NotificationDelivery,
        class: NotificationEligibilityClass,
        observed_at: i64,
    ) -> VerifiedNotificationEligibilityAssertion {
        VerifiedNotificationEligibilityAssertion::from_server_verification(
            delivery.delivery_id(),
            delivery.recipient(),
            class,
            ts(observed_at),
        )
    }

    fn claim_as(
        delivery: &mut NotificationDelivery,
        op: u128,
        claim: u128,
        class: NotificationEligibilityClass,
        now: i64,
    ) -> Result<NotificationDeliveryOutcome, NotificationDeliveryError> {
        let assertion = eligibility(delivery, class, now);
        delivery.claim(operation_id(op), claim_id(claim), assertion, ts(now))
    }

    fn claim_still(
        delivery: &mut NotificationDelivery,
        op: u128,
        claim: u128,
        now: i64,
    ) -> Result<NotificationDeliveryOutcome, NotificationDeliveryError> {
        claim_as(
            delivery,
            op,
            claim,
            NotificationEligibilityClass::RecipientStillEligible,
            now,
        )
    }

    fn applied_effects(outcome: NotificationDeliveryOutcome) -> Vec<NotificationDeliveryEffect> {
        match outcome {
            NotificationDeliveryOutcome::Applied { effects } => effects,
            _ => panic!("expected Applied"),
        }
    }

    #[test]
    fn claim_eligibility_recheck_at_claim_instant_fail_closed() {
        // Pending: quan sát tại enqueue (OCC) không dùng lại được ở
        // claim muộn hơn — người nhận có thể đã bị thu hồi/rời
        // space/đổi email trong khoảng đó. Bị chối không mutate,
        // không tiêu hao định danh; tầng gọi ức chế bản ghi đang
        // chờ trong cùng giao dịch khi kiểm lại thấy không đủ điều
        // kiện, không dispatch.
        let mut pending = default_delivery();
        let stale = eligibility(
            &pending,
            NotificationEligibilityClass::RecipientStillEligible,
            OCC,
        );
        assert_eq!(
            pending
                .claim(operation_id(200), claim_id(300), stale, ts(OCC + 5))
                .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        assert_eq!(pending.generation(), 1);
        let effects = applied_effects(
            pending
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                    ts(OCC + 5),
                )
                .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationSuppressed {
                reason: NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
            }]
        );

        // Thu hồi claim hết hạn cũng đòi quan sát tươi tại mốc thu
        // hồi, không phải mốc claim trước.
        let mut reclaimed = default_delivery();
        applied_effects(claim_still(&mut reclaimed, 200, 300, OCC).unwrap());
        let stale = eligibility(
            &reclaimed,
            NotificationEligibilityClass::RecipientStillEligible,
            OCC,
        );
        assert_eq!(
            reclaimed
                .claim(operation_id(201), claim_id(301), stale, ts(OCC + 61))
                .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        let effects = applied_effects(claim_still(&mut reclaimed, 201, 301, OCC + 61).unwrap());
        assert!(matches!(
            effects.as_slice(),
            [NotificationDeliveryEffect::Dispatch { attempt: 2, .. }]
        ));

        // Lớp cựu người nhận cũng đòi quan sát đúng mốc claim.
        let mut former = create_ok(
            lifecycle_source(),
            NotificationKind::Lifecycle {
                target: NotifyTarget::FormerOwner,
                kind: LifecycleEventKind::TransferCommitted,
            },
            push_recipient(),
            NotificationContext::Space(space(3)),
        );
        let stale = eligibility(
            &former,
            NotificationEligibilityClass::FormerRecipientNotice,
            OCC,
        );
        assert_eq!(
            former
                .claim(operation_id(200), claim_id(300), stale, ts(OCC + 5))
                .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        applied_effects(
            claim_as(
                &mut former,
                200,
                300,
                NotificationEligibilityClass::FormerRecipientNotice,
                OCC + 5,
            )
            .unwrap(),
        );

        // Rehydrate: fingerprint claim quan sát cũ hơn mốc claim đã
        // ghi là bất khả thi (không grandfather), cả đường Claimed
        // lẫn dead-letter thu hồi lần cuối; bản ghi nguyên vẹn dựng
        // lại được và thử lại exact claim vẫn AlreadyApplied.
        let mut claimed = default_delivery();
        applied_effects(claim_still(&mut claimed, 200, 300, OCC + 5).unwrap());
        assert_eq!(
            claim_still(&mut claimed, 200, 300, OCC + 5).unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        let binding = binding_of(&claimed);
        let mut record = claimed.to_record();
        if let Some(NotificationOperationFingerprint::Claim { observed_at, .. }) =
            &mut record.last_operation
        {
            *observed_at = ts(OCC);
        }
        assert_eq!(
            NotificationDelivery::rehydrate(record, binding, ts(OCC + 5)).unwrap_err(),
            NotificationDeliveryError::InvalidRecord
        );

        let mut dead = default_delivery();
        applied_effects(claim_still(&mut dead, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut dead,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        applied_effects(claim_still(&mut dead, 202, 301, OCC + 10).unwrap());
        applied_effects(
            fail(
                &mut dead,
                203,
                301,
                NotificationFailureClass::TransientProvider,
                0,
                OCC + 10,
            )
            .unwrap(),
        );
        applied_effects(claim_still(&mut dead, 204, 302, OCC + 30).unwrap());
        applied_effects(claim_still(&mut dead, 205, 303, OCC + 91).unwrap());
        assert!(matches!(
            dead.state,
            NotificationDeliveryState::DeadLetter { attempts: 3, .. }
        ));
        let binding = binding_of(&dead);
        NotificationDelivery::rehydrate(dead.to_record(), binding_of(&dead), ts(OCC + 91)).unwrap();
        let mut record = dead.to_record();
        if let Some(NotificationOperationFingerprint::Claim { observed_at, .. }) =
            &mut record.last_operation
        {
            *observed_at = ts(OCC + 90);
        }
        assert_eq!(
            NotificationDelivery::rehydrate(record, binding, ts(OCC + 91)).unwrap_err(),
            NotificationDeliveryError::InvalidRecord
        );
    }

    #[test]
    fn enqueue_former_member_space_recovered_rejected_h4() {
        // Bảng đóng H4: FormerMember bị từ chối mọi kind ở enqueue
        // (rehydrate dùng chung validate_matrix), gồm SpaceRecovered
        // lẫn MemberDeparted; thành viên hiện tại nhận SpaceRecovered.
        let rejected = NotificationDelivery::create(
            assertion(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerMember,
                    kind: LifecycleEventKind::SpaceRecovered,
                },
                push_recipient(),
                NotificationContext::Space(space(3)),
            ),
            ts(OCC),
        );
        assert_eq!(
            rejected.map(|_| ()),
            Err(NotificationDeliveryError::AssertionMismatch)
        );
        create_ok(
            lifecycle_source(),
            NotificationKind::Lifecycle {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::SpaceRecovered,
            },
            push_recipient(),
            NotificationContext::Space(space(3)),
        );
        assert_eq!(
            NotificationDelivery::create(
                assertion(
                    lifecycle_source(),
                    NotificationKind::Lifecycle {
                        target: NotifyTarget::FormerMember,
                        kind: LifecycleEventKind::MemberDeparted,
                    },
                    push_recipient(),
                    NotificationContext::Space(space(3)),
                ),
                ts(OCC),
            )
            .map(|_| ()),
            Err(NotificationDeliveryError::AssertionMismatch)
        );
    }

    #[test]
    fn matrix_otp_burn_and_recovery_lockout_recipients_enqueue_and_rehydrate() {
        // Nhân chứng đốt OTP + khóa tạm khóa khôi phục: chỉ
        // push/email của đúng tài khoản ngữ cảnh, ưu tiên
        // Security, lớp còn đủ điều kiện (bảng người nhận đầy
        // đủ ở doc module; email hiện tại/tập push đầy đủ là
        // nghĩa vụ tầng gọi).
        let otp_source = NotificationSource::OtpAttempt(
            OtpVerificationAttemptId::from_uuid(Uuid::from_u128(700)).unwrap(),
        );
        let otp_kind = NotificationKind::OtpChallengeBurned {
            purpose: OtpPurpose::SignIn,
            suppressed_burns_since_last_witness: 3,
        };
        let recovery_source = NotificationSource::RecoveryKeyAttempt(
            RecoveryKeyAttemptId::from_uuid(Uuid::from_u128(701)).unwrap(),
        );
        let recovery_kind = NotificationKind::RecoveryKeyAttemptLockout {
            consecutive_failures: 5,
        };
        for (source, kind) in [
            (otp_source, otp_kind.clone()),
            (recovery_source, recovery_kind.clone()),
        ] {
            for recipient in [push_recipient(), email_recipient()] {
                let mut delivery = create_ok(
                    source,
                    kind.clone(),
                    recipient,
                    NotificationContext::Account(account(1)),
                );
                assert_eq!(delivery.priority(), NotificationPriority::Security);
                assert_eq!(
                    delivery.eligibility_class(),
                    NotificationEligibilityClass::RecipientStillEligible
                );
                // Lớp cựu người nhận không claim được.
                assert!(
                    claim_as(
                        &mut delivery,
                        710,
                        711,
                        NotificationEligibilityClass::FormerRecipientNotice,
                        OCC,
                    )
                    .is_err()
                );
                claim_still(&mut delivery, 712, 713, OCC).unwrap();
            }
        }
        // Lệch ma trận enqueue cả hai kind: dạng cựu người
        // nhận/giữ lại, người nhận khác tài khoản, ngữ cảnh
        // space/khác tài khoản, nguồn họ khác chéo nhau.
        let former = NotificationRecipient::FormerOwnerEmail {
            account_id: account(1),
        };
        let retained = NotificationRecipient::RetainedClosureContact {
            account_id: account(1),
            closure_id: AccountClosureId::from_uuid(Uuid::from_u128(702)).unwrap(),
        };
        let other_push = NotificationRecipient::PushDevice {
            account_id: account(9),
            device_id: device(2),
        };
        let other_email = NotificationRecipient::EmailIdentity {
            account_id: account(9),
            email_identity_id: email_identity(4),
        };
        for (source, kind) in [
            (otp_source, otp_kind.clone()),
            (recovery_source, recovery_kind.clone()),
        ] {
            for (recipient, context) in [
                (former, NotificationContext::Account(account(1))),
                (retained, NotificationContext::Account(account(1))),
                (other_push, NotificationContext::Account(account(1))),
                (other_email, NotificationContext::Account(account(1))),
                (push_recipient(), NotificationContext::Space(space(3))),
                (email_recipient(), NotificationContext::Account(account(9))),
            ] {
                assert_eq!(
                    NotificationDelivery::create(
                        assertion(source, kind.clone(), recipient, context),
                        ts(OCC),
                    )
                    .map(|_| ()),
                    Err(NotificationDeliveryError::AssertionMismatch)
                );
            }
        }
        for (source, kind) in [
            (recovery_source, otp_kind.clone()),
            (otp_source, recovery_kind.clone()),
        ] {
            assert_eq!(
                NotificationDelivery::create(
                    assertion(
                        source,
                        kind,
                        email_recipient(),
                        NotificationContext::Account(account(1)),
                    ),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
        }
        // Rehydrate: bản ghi chế nhất quán binding nhưng lệch
        // ma trận bị từ chối InvalidRecord; bản hợp lệ qua và
        // roundtrip giữ nguyên trục.
        let valid = create_ok(
            otp_source,
            otp_kind.clone(),
            email_recipient(),
            NotificationContext::Account(account(1)),
        );
        let restored = NotificationDelivery::rehydrate(
            valid.to_record(),
            ExpectedNotificationDeliveryBinding {
                delivery_id: valid.delivery_id(),
                source: otp_source,
                kind: otp_kind.clone(),
                recipient: email_recipient(),
                context: NotificationContext::Account(account(1)),
                policy: policy(),
            },
            ts(OCC),
        )
        .unwrap();
        assert_eq!(restored.kind(), &otp_kind);
        assert_eq!(restored.priority(), NotificationPriority::Security);
        for (recipient, context) in [
            (former, NotificationContext::Account(account(1))),
            (retained, NotificationContext::Account(account(1))),
            (other_email, NotificationContext::Account(account(1))),
            (email_recipient(), NotificationContext::Space(space(3))),
        ] {
            let mut record = valid.to_record();
            record.recipient = recipient;
            record.context = context;
            assert_eq!(
                NotificationDelivery::rehydrate(
                    record,
                    ExpectedNotificationDeliveryBinding {
                        delivery_id: valid.delivery_id(),
                        source: otp_source,
                        kind: otp_kind.clone(),
                        recipient,
                        context,
                        policy: policy(),
                    },
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::InvalidRecord)
            );
        }
    }

    #[test]
    fn matrix_account_lock_phases_recipients_priority_and_rejections() {
        // Khóa/mở tài khoản: mọi pha payload chỉ pha, push/email
        // đúng tài khoản ngữ cảnh, Security, còn đủ điều kiện;
        // cựu người nhận/ngữ cảnh space/tài khoản khác/nguồn lệch
        // bị từ chối.
        let source = NotificationSource::AccountLock(
            AccountLockOperationId::from_uuid(Uuid::from_u128(900)).unwrap(),
        );
        for phase in [
            AccountLockNotificationPhase::Locked,
            AccountLockNotificationPhase::UnlockInitiated,
            AccountLockNotificationPhase::UnlockCancelled,
            AccountLockNotificationPhase::UnlockEffectuated,
        ] {
            let kind = NotificationKind::AccountLock { phase };
            for recipient in [push_recipient(), email_recipient()] {
                let delivery = create_ok(
                    source,
                    kind.clone(),
                    recipient,
                    NotificationContext::Account(account(1)),
                );
                assert_eq!(delivery.kind(), &kind);
                assert_eq!(delivery.priority(), NotificationPriority::Security);
                assert_eq!(
                    delivery.eligibility_class(),
                    NotificationEligibilityClass::RecipientStillEligible
                );
            }
            for (recipient, context) in [
                (
                    NotificationRecipient::FormerOwnerEmail {
                        account_id: account(1),
                    },
                    NotificationContext::Account(account(1)),
                ),
                (email_recipient(), NotificationContext::Space(space(3))),
                (
                    NotificationRecipient::EmailIdentity {
                        account_id: account(9),
                        email_identity_id: email_identity(4),
                    },
                    NotificationContext::Account(account(1)),
                ),
            ] {
                assert_eq!(
                    NotificationDelivery::create(
                        assertion(source, kind.clone(), recipient, context),
                        ts(OCC),
                    )
                    .map(|_| ()),
                    Err(NotificationDeliveryError::AssertionMismatch)
                );
            }
            // Nguồn khác họ không mang kind khóa tài khoản.
            assert_eq!(
                NotificationDelivery::create(
                    assertion(
                        lifecycle_source(),
                        kind,
                        email_recipient(),
                        NotificationContext::Account(account(1)),
                    ),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
        }
    }

    #[test]
    fn qa_matrix_otp_burn_all_purposes_suppressed_bounds_recipients() {
        // QA độc lập: mọi mục đích OTP đóng + số nén biên
        // 0/MAX đều enqueue được cho push lẫn email đúng tài
        // khoản, ưu tiên Security, lớp còn đủ điều kiện.
        let mut raw = 800_u128;
        for purpose in OtpPurpose::ALL {
            for suppressed_burns_since_last_witness in [0, u32::MAX] {
                for recipient in [push_recipient(), email_recipient()] {
                    raw += 1;
                    let source = NotificationSource::OtpAttempt(
                        OtpVerificationAttemptId::from_uuid(Uuid::from_u128(raw)).unwrap(),
                    );
                    let kind = NotificationKind::OtpChallengeBurned {
                        purpose,
                        suppressed_burns_since_last_witness,
                    };
                    let delivery = create_ok(
                        source,
                        kind.clone(),
                        recipient,
                        NotificationContext::Account(account(1)),
                    );
                    assert_eq!(delivery.kind(), &kind);
                    assert_eq!(delivery.priority(), NotificationPriority::Security);
                    assert_eq!(
                        delivery.eligibility_class(),
                        NotificationEligibilityClass::RecipientStillEligible
                    );
                }
            }
        }
    }

    #[test]
    fn qa_former_member_space_recovered_email_enqueue_and_rehydrate_rejected_h4() {
        // QA độc lập AC-61: cặp (FormerMember, SpaceRecovered) bị
        // từ chối ở enqueue cả push lẫn email, và ở rehydrate bản
        // ghi giả (binding khớp kind giả để SnapshotMismatch không
        // che validate_matrix) là InvalidRecord. Bảng đóng cũng
        // chặn (FormerOwner, SpaceRecovered): ngoài 3 kind cho phép.
        for recipient in [push_recipient(), email_recipient()] {
            assert_eq!(
                NotificationDelivery::create(
                    assertion(
                        lifecycle_source(),
                        NotificationKind::Lifecycle {
                            target: NotifyTarget::FormerMember,
                            kind: LifecycleEventKind::SpaceRecovered,
                        },
                        recipient,
                        NotificationContext::Space(space(3)),
                    ),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
            let delivery = create_ok(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SpaceRecovered,
                },
                recipient,
                NotificationContext::Space(space(3)),
            );
            let mut record = delivery.to_record();
            record.kind = NotificationKind::Lifecycle {
                target: NotifyTarget::FormerMember,
                kind: LifecycleEventKind::SpaceRecovered,
            };
            let mut binding = binding_of(&delivery);
            binding.kind = record.kind.clone();
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding, ts(OCC)).map(|_| ()),
                Err(NotificationDeliveryError::InvalidRecord)
            );
        }
        assert_eq!(
            NotificationDelivery::create(
                assertion(
                    lifecycle_source(),
                    NotificationKind::Lifecycle {
                        target: NotifyTarget::FormerOwner,
                        kind: LifecycleEventKind::SpaceRecovered,
                    },
                    push_recipient(),
                    NotificationContext::Space(space(3)),
                ),
                ts(OCC),
            )
            .map(|_| ()),
            Err(NotificationDeliveryError::AssertionMismatch)
        );
    }

    #[test]
    fn former_recipient_closed_table_enqueue_and_rehydrate() {
        // Bảng đóng H4 qua validate_matrix: allow đúng 3 kind
        // FormerOwner + 9 kind FormerOwnerEmail enqueue + rehydrate
        // thành công; cặp ngoài bảng bị từ chối cả hai đường,
        // không grandfather.
        let space_context = NotificationContext::Space(space(3));
        let former_owner_email = NotificationRecipient::FormerOwnerEmail {
            account_id: account(1),
        };
        for kind in [
            LifecycleEventKind::TransferCommitted,
            LifecycleEventKind::SourceDeletionConfirmed,
            LifecycleEventKind::SourceDeletionFailed,
        ] {
            let delivery = create_ok(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwner,
                    kind,
                },
                push_recipient(),
                space_context,
            );
            rehydrate_ok(&delivery, OCC);
        }
        for kind in [
            LifecycleEventKind::AccountClosedDeletingSpace,
            LifecycleEventKind::AccountClosureTransferStarted,
            LifecycleEventKind::TransferCopyStarted,
            LifecycleEventKind::TransferCommitted,
            LifecycleEventKind::TransferTimedOut,
            LifecycleEventKind::SourceDeletionConfirmed,
            LifecycleEventKind::SourceDeletionFailed,
            LifecycleEventKind::ProviderDeletionFailed,
            LifecycleEventKind::SpaceDeleted,
        ] {
            let delivery = create_ok(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwnerEmail(account(1)),
                    kind,
                },
                former_owner_email,
                space_context,
            );
            rehydrate_ok(&delivery, OCC);
        }
        // Recipient lệch account với đích FormerOwnerEmail(a) vẫn
        // bị từ chối enqueue lẫn rehydrate dù kind trong bảng.
        assert_eq!(
            NotificationDelivery::create(
                assertion(
                    lifecycle_source(),
                    NotificationKind::Lifecycle {
                        target: NotifyTarget::FormerOwnerEmail(account(1)),
                        kind: LifecycleEventKind::SpaceDeleted,
                    },
                    NotificationRecipient::FormerOwnerEmail {
                        account_id: account(11),
                    },
                    space_context,
                ),
                ts(OCC),
            )
            .map(|_| ()),
            Err(NotificationDeliveryError::AssertionMismatch)
        );
        let delivery = create_ok(
            lifecycle_source(),
            NotificationKind::Lifecycle {
                target: NotifyTarget::FormerOwnerEmail(account(1)),
                kind: LifecycleEventKind::SpaceDeleted,
            },
            former_owner_email,
            space_context,
        );
        let mut record = delivery.to_record();
        record.recipient = NotificationRecipient::FormerOwnerEmail {
            account_id: account(11),
        };
        let mut binding = binding_of(&delivery);
        binding.recipient = record.recipient;
        assert_eq!(
            NotificationDelivery::rehydrate(record, binding, ts(OCC)).map(|_| ()),
            Err(NotificationDeliveryError::InvalidRecord)
        );
        // Cặp ngoài bảng: enqueue AssertionMismatch, bản ghi giả
        // nhất quán record+binding rehydrate InvalidRecord.
        // (đích, kind bị cấm, người nhận, kind nền hợp lệ để chế bản ghi)
        let denied = [
            (
                NotifyTarget::FormerMember,
                LifecycleEventKind::MemberDeparted,
                push_recipient(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::MemberDeparted,
                },
            ),
            (
                NotifyTarget::FormerMember,
                LifecycleEventKind::SpaceRecovered,
                push_recipient(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SpaceRecovered,
                },
            ),
            (
                NotifyTarget::FormerOwner,
                LifecycleEventKind::SpaceDeleted,
                push_recipient(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwner,
                    kind: LifecycleEventKind::TransferCommitted,
                },
            ),
            (
                NotifyTarget::FormerOwnerEmail(account(1)),
                LifecycleEventKind::MemberDeparted,
                former_owner_email,
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwnerEmail(account(1)),
                    kind: LifecycleEventKind::SpaceDeleted,
                },
            ),
        ];
        for (target, kind, recipient, base_kind) in denied {
            let denied_kind = NotificationKind::Lifecycle { target, kind };
            assert_eq!(
                NotificationDelivery::create(
                    assertion(
                        lifecycle_source(),
                        denied_kind.clone(),
                        recipient,
                        space_context,
                    ),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
            let delivery = create_ok(lifecycle_source(), base_kind, recipient, space_context);
            let mut record = delivery.to_record();
            record.kind = denied_kind;
            let mut binding = binding_of(&delivery);
            binding.kind = record.kind.clone();
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding, ts(OCC)).map(|_| ()),
                Err(NotificationDeliveryError::InvalidRecord)
            );
        }
    }

    #[test]
    fn matrix_all_ten_families_enqueue_and_claim_with_expected_class_and_priority() {
        use NotificationEligibilityClass::{FormerRecipientNotice, RecipientStillEligible};
        use NotificationPriority::{Security, Standard};
        let account_context = NotificationContext::Account(account(1));
        let space_context = NotificationContext::Space(space(3));
        let mut cases: Vec<(
            NotificationSource,
            NotificationKind,
            NotificationRecipient,
            NotificationContext,
            NotificationEligibilityClass,
            NotificationPriority,
        )> = vec![
            (
                lifecycle_source(),
                lifecycle_kind(),
                push_recipient(),
                space_context,
                RecipientStillEligible,
                Standard,
            ),
            (
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SecurityLockSet,
                },
                email_recipient(),
                space_context,
                RecipientStillEligible,
                Security,
            ),
            (
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SecurityLockCleared,
                },
                push_recipient(),
                space_context,
                RecipientStillEligible,
                Security,
            ),
            (
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::MemberDeparted,
                },
                push_recipient(),
                space_context,
                RecipientStillEligible,
                Standard,
            ),
            (
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwner,
                    kind: LifecycleEventKind::TransferCommitted,
                },
                email_recipient(),
                space_context,
                FormerRecipientNotice,
                Standard,
            ),
            (
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwnerEmail(account(1)),
                    kind: LifecycleEventKind::SourceDeletionConfirmed,
                },
                NotificationRecipient::FormerOwnerEmail {
                    account_id: account(1),
                },
                space_context,
                FormerRecipientNotice,
                Standard,
            ),
            (
                NotificationSource::Upload(
                    UploadOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::Upload {
                    target: UploadNotifyTarget::Member,
                    kind: UploadAuditKind::ItemAdded,
                },
                push_recipient(),
                space_context,
                RecipientStillEligible,
                Standard,
            ),
            (
                NotificationSource::EmailChange(
                    EmailChangeOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::EmailChange(
                    EmailChangeNotificationDeliveryKind::OldEmailAddress {
                        kind: EmailKind::PendingChangeInitiated,
                    },
                ),
                email_recipient(),
                account_context,
                FormerRecipientNotice,
                Security,
            ),
            (
                NotificationSource::EmailChange(
                    EmailChangeOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::EmailChange(
                    EmailChangeNotificationDeliveryKind::NewEmailAddress {
                        kind: EmailKind::ChangeCompleted,
                    },
                ),
                email_recipient(),
                account_context,
                RecipientStillEligible,
                Security,
            ),
            (
                NotificationSource::EmailChange(
                    EmailChangeOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::EmailChange(
                    EmailChangeNotificationDeliveryKind::AllTrustedDevices {
                        kind: EmailKind::PendingChangeCancelled,
                    },
                ),
                push_recipient(),
                account_context,
                RecipientStillEligible,
                Security,
            ),
            (
                NotificationSource::EmailChange(
                    EmailChangeOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::EmailChange(
                    EmailChangeNotificationDeliveryKind::SpaceCounterpartsEmailDisplayChanged {
                        to: email_identity(4),
                    },
                ),
                NotificationRecipient::PushDevice {
                    account_id: account(11),
                    device_id: device(12),
                },
                account_context,
                RecipientStillEligible,
                Security,
            ),
            (
                NotificationSource::DeviceRegistry(
                    DeviceOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::Device(DeviceNotificationKind::Enrolled {
                    device_id: device(12),
                }),
                push_recipient(),
                account_context,
                RecipientStillEligible,
                Security,
            ),
            (
                NotificationSource::DeviceRegistry(
                    DeviceOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::Device(DeviceNotificationKind::Revoked {
                    device_id: device(12),
                }),
                email_recipient(),
                account_context,
                RecipientStillEligible,
                Security,
            ),
            (
                NotificationSource::DeviceRegistry(
                    DeviceOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::Device(DeviceNotificationKind::PrimaryTransferred {
                    from_device_id: device(12),
                    to_device_id: device(13),
                }),
                push_recipient(),
                account_context,
                RecipientStillEligible,
                Security,
            ),
            (
                NotificationSource::CloudConnection(
                    CloudConnectionOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::CloudConnection(CloudNotificationDeliveryKind::Owner(
                    CloudKind::ConnectionLost,
                )),
                push_recipient(),
                account_context,
                RecipientStillEligible,
                Standard,
            ),
            (
                NotificationSource::CloudConnection(
                    CloudConnectionOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::CloudConnection(
                    CloudNotificationDeliveryKind::OwnerSecurityEvent(
                        CloudKind::DisconnectedByOwner,
                    ),
                ),
                email_recipient(),
                account_context,
                RecipientStillEligible,
                Security,
            ),
            (
                NotificationSource::VaultBackup(
                    VaultBackupOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::VaultBackup(VaultBackupNotificationDeliveryKind::Owner(
                    BackupKind::BackupFailed,
                )),
                push_recipient(),
                account_context,
                RecipientStillEligible,
                Standard,
            ),
            (
                NotificationSource::VaultBackup(
                    VaultBackupOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::VaultBackup(
                    VaultBackupNotificationDeliveryKind::OwnerSecurityEvent(
                        BackupKind::BackupDisabled,
                    ),
                ),
                email_recipient(),
                account_context,
                RecipientStillEligible,
                Security,
            ),
            (
                NotificationSource::VaultTransfer(
                    VaultTransferOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::VaultTransfer {
                    kind: TransferKind::Completed,
                    source_device_id: device(2),
                    destination_device_id: device(12),
                },
                push_recipient(),
                account_context,
                RecipientStillEligible,
                Security,
            ),
            (
                NotificationSource::SpaceCloudMigration(
                    SpaceCloudMigrationOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::SpaceCloudMigration {
                    kind: SpaceCloudMigrationNotificationKind::Committed,
                },
                email_recipient(),
                space_context,
                RecipientStillEligible,
                Standard,
            ),
            (
                NotificationSource::AccountClosure(
                    AccountClosureOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::ClosureResultEmail {
                    outcome: DeletionTaskOutcome::AllObligationsCompleted,
                    undeleted: vec![],
                },
                NotificationRecipient::RetainedClosureContact {
                    account_id: account(1),
                    closure_id: AccountClosureId::from_uuid(Uuid::from_u128(5)).unwrap(),
                },
                account_context,
                FormerRecipientNotice,
                Security,
            ),
            (
                NotificationSource::AccountClosure(
                    AccountClosureOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::ClosureResultEmail {
                    outcome: DeletionTaskOutcome::SomeObjectsUndeleted,
                    undeleted: vec![ObligationRef::OwnedSpace(space(3)), ObligationRef::Backup],
                },
                NotificationRecipient::RetainedClosureContact {
                    account_id: account(1),
                    closure_id: AccountClosureId::from_uuid(Uuid::from_u128(5)).unwrap(),
                },
                account_context,
                FormerRecipientNotice,
                Security,
            ),
        ];
        for kind in [
            ItemAuditKind::DeletionRequested,
            ItemAuditKind::Restored,
            ItemAuditKind::ProviderDeletionFailed,
        ] {
            cases.push((
                NotificationSource::ItemDeletion(
                    ItemOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::ItemDeletion {
                    target: ItemNotifyTarget::Member,
                    kind,
                },
                push_recipient(),
                space_context,
                RecipientStillEligible,
                Standard,
            ));
        }
        for (source, kind, recipient, context, class, priority) in cases {
            let mut delivery = create_ok(source, kind, recipient, context);
            assert_eq!(delivery.generation(), 1);
            assert_eq!(
                delivery.state(),
                NotificationDeliveryState::Pending {
                    next_attempt_at: ts(OCC)
                }
            );
            assert_eq!(delivery.priority(), priority);
            assert_eq!(
                delivery.channel(),
                if matches!(recipient, NotificationRecipient::PushDevice { .. }) {
                    NotificationChannel::Push
                } else {
                    NotificationChannel::Email
                }
            );
            let effects = applied_effects(claim_as(&mut delivery, 200, 300, class, OCC).unwrap());
            assert_eq!(
                effects,
                vec![NotificationDeliveryEffect::Dispatch {
                    attempt: 1,
                    claim_id: claim_id(300),
                    claim_expires_at: ts(OCC + 60),
                    priority,
                }]
            );
        }
    }

    #[test]
    fn cto_policy_bounds_every_axis_plus_minus_one_extremes() {
        let at_caps = NotificationDeliveryPolicy {
            max_attempts: 8,
            initial_backoff_seconds: 60,
            max_backoff_seconds: 21_600,
            jitter_percent: 20,
            claim_ttl_seconds: 60,
            max_delivery_age_seconds: 259_200,
            terminal_retention_seconds: 7_776_000,
        };
        let mut variants = vec![(at_caps, true)];
        for variant in [
            NotificationDeliveryPolicy {
                max_attempts: 7,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                initial_backoff_seconds: 59,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                max_backoff_seconds: 21_599,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                jitter_percent: 19,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                claim_ttl_seconds: 59,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                max_delivery_age_seconds: 259_199,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                terminal_retention_seconds: 7_775_999,
                ..at_caps
            },
        ] {
            variants.push((variant, true));
        }
        for variant in [
            NotificationDeliveryPolicy {
                max_attempts: 9,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                max_attempts: u32::MAX,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                initial_backoff_seconds: 61,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                max_backoff_seconds: 21_601,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                jitter_percent: 21,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                claim_ttl_seconds: 61,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                max_delivery_age_seconds: 259_201,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                terminal_retention_seconds: 7_776_001,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                max_backoff_seconds: i64::MAX,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                terminal_retention_seconds: i64::MAX,
                ..at_caps
            },
        ] {
            variants.push((variant, false));
        }
        for (variant, ok) in variants {
            let assertion = VerifiedNotificationEnqueueAssertion::from_server_verification(
                delivery_id(101),
                lifecycle_source(),
                lifecycle_kind(),
                push_recipient(),
                NotificationContext::Space(space(3)),
                ts(OCC),
                variant,
            );
            let result = NotificationDelivery::create(assertion, ts(OCC));
            assert_eq!(result.is_ok(), ok, "{variant:?}");
            if !ok {
                assert_eq!(
                    result.map(|_| ()),
                    Err(NotificationDeliveryError::InvalidPolicy)
                );
            }
        }
    }

    /// QA độc lập: record sửa policy vượt trần CTO ở từng trục bị
    /// rehydrate từ chối `InvalidPolicy` kể cả khi binding kỳ vọng
    /// cũng bị sửa khớp; policy đúng mọi trần dựng lại được.
    #[test]
    fn qa_rehydrate_record_policy_above_cto_cap_rejected_even_if_binding_matches() {
        let delivery = default_delivery();
        let at_caps = NotificationDeliveryPolicy {
            max_attempts: 8,
            initial_backoff_seconds: 60,
            max_backoff_seconds: 21_600,
            jitter_percent: 20,
            claim_ttl_seconds: 60,
            max_delivery_age_seconds: 259_200,
            terminal_retention_seconds: 7_776_000,
        };
        for bad in [
            NotificationDeliveryPolicy {
                max_attempts: 9,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                max_attempts: u32::MAX,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                initial_backoff_seconds: 61,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                max_backoff_seconds: 21_601,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                jitter_percent: 21,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                claim_ttl_seconds: 61,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                max_delivery_age_seconds: 259_201,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                terminal_retention_seconds: 7_776_001,
                ..at_caps
            },
            NotificationDeliveryPolicy {
                terminal_retention_seconds: i64::MAX,
                ..at_caps
            },
        ] {
            let mut record = delivery.to_record();
            record.policy = bad;
            let mut binding = binding_of(&delivery);
            binding.policy = bad;
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding, ts(OCC)).map(|_| ()),
                Err(NotificationDeliveryError::InvalidPolicy),
                "policy={bad:?}"
            );
        }
        let mut record = delivery.to_record();
        record.policy = at_caps;
        let mut binding = binding_of(&delivery);
        binding.policy = at_caps;
        assert!(NotificationDelivery::rehydrate(record, binding, ts(OCC)).is_ok());
    }

    #[test]
    fn matrix_mismatches_are_rejected_at_enqueue() {
        let account_context = NotificationContext::Account(account(1));
        let space_context = NotificationContext::Space(space(3));
        let email_source = NotificationSource::EmailChange(
            EmailChangeOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
        );
        let cloud_source = NotificationSource::CloudConnection(
            CloudConnectionOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
        );
        let backup_source = NotificationSource::VaultBackup(
            VaultBackupOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
        );
        let closure_source = NotificationSource::AccountClosure(
            AccountClosureOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
        );
        let retained = NotificationRecipient::RetainedClosureContact {
            account_id: account(1),
            closure_id: AccountClosureId::from_uuid(Uuid::from_u128(5)).unwrap(),
        };
        let cases: Vec<(
            NotificationSource,
            NotificationKind,
            NotificationRecipient,
            NotificationContext,
        )> = vec![
            // Nguồn họ khác kind.
            (
                NotificationSource::Upload(
                    UploadOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                lifecycle_kind(),
                push_recipient(),
                space_context,
            ),
            // Kind audit tiến trình xóa tệp không bao giờ thông báo.
            (
                NotificationSource::ItemDeletion(
                    ItemOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::ItemDeletion {
                    target: ItemNotifyTarget::Owner,
                    kind: ItemAuditKind::ProviderDeletionStarted,
                },
                push_recipient(),
                space_context,
            ),
            (
                NotificationSource::ItemDeletion(
                    ItemOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::ItemDeletion {
                    target: ItemNotifyTarget::Owner,
                    kind: ItemAuditKind::DeletionCompleted,
                },
                push_recipient(),
                space_context,
            ),
            // Email mới nhận PendingChangeInitiated.
            (
                email_source,
                NotificationKind::EmailChange(
                    EmailChangeNotificationDeliveryKind::NewEmailAddress {
                        kind: EmailKind::PendingChangeInitiated,
                    },
                ),
                email_recipient(),
                account_context,
            ),
            // Email cũ phải là EmailIdentity, thiết bị tin cậy phải push.
            (
                email_source,
                NotificationKind::EmailChange(
                    EmailChangeNotificationDeliveryKind::OldEmailAddress {
                        kind: EmailKind::ChangeCompleted,
                    },
                ),
                push_recipient(),
                account_context,
            ),
            (
                email_source,
                NotificationKind::EmailChange(
                    EmailChangeNotificationDeliveryKind::AllTrustedDevices {
                        kind: EmailKind::ChangeCompleted,
                    },
                ),
                email_recipient(),
                account_context,
            ),
            // Phía còn lại trùng tài khoản ngữ cảnh.
            (
                email_source,
                NotificationKind::EmailChange(
                    EmailChangeNotificationDeliveryKind::SpaceCounterpartsEmailDisplayChanged {
                        to: email_identity(4),
                    },
                ),
                push_recipient(),
                account_context,
            ),
            // Chủ cũ email sai tài khoản / sai dạng người nhận.
            (
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwnerEmail(account(1)),
                    kind: LifecycleEventKind::SpaceDeleted,
                },
                NotificationRecipient::FormerOwnerEmail {
                    account_id: account(11),
                },
                space_context,
            ),
            (
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwnerEmail(account(1)),
                    kind: LifecycleEventKind::SpaceDeleted,
                },
                email_recipient(),
                space_context,
            ),
            (
                lifecycle_source(),
                lifecycle_kind(),
                NotificationRecipient::FormerOwnerEmail {
                    account_id: account(1),
                },
                space_context,
            ),
            // Ngữ cảnh sai họ.
            (
                lifecycle_source(),
                lifecycle_kind(),
                push_recipient(),
                account_context,
            ),
            (
                NotificationSource::SpaceCloudMigration(
                    SpaceCloudMigrationOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::SpaceCloudMigration {
                    kind: SpaceCloudMigrationNotificationKind::Begun,
                },
                push_recipient(),
                account_context,
            ),
            // Người nhận cấp tài khoản khác tài khoản ngữ cảnh.
            (
                NotificationSource::DeviceRegistry(
                    DeviceOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::Device(DeviceNotificationKind::Enrolled {
                    device_id: device(12),
                }),
                NotificationRecipient::PushDevice {
                    account_id: account(11),
                    device_id: device(12),
                },
                account_context,
            ),
            // Cặp máy chủ thể trùng nhau.
            (
                NotificationSource::DeviceRegistry(
                    DeviceOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::Device(DeviceNotificationKind::PrimaryTransferred {
                    from_device_id: device(2),
                    to_device_id: device(2),
                }),
                push_recipient(),
                account_context,
            ),
            (
                NotificationSource::VaultTransfer(
                    VaultTransferOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::VaultTransfer {
                    kind: TransferKind::Initiated,
                    source_device_id: device(2),
                    destination_device_id: device(2),
                },
                push_recipient(),
                account_context,
            ),
            // OwnerSecurityEvent sai kind / Owner mang kind bảo mật.
            (
                cloud_source,
                NotificationKind::CloudConnection(CloudNotificationDeliveryKind::Owner(
                    CloudKind::DisconnectedByOwner,
                )),
                push_recipient(),
                account_context,
            ),
            (
                cloud_source,
                NotificationKind::CloudConnection(
                    CloudNotificationDeliveryKind::OwnerSecurityEvent(CloudKind::ConnectionLost),
                ),
                push_recipient(),
                account_context,
            ),
            (
                backup_source,
                NotificationKind::VaultBackup(VaultBackupNotificationDeliveryKind::Owner(
                    BackupKind::BackupDisabled,
                )),
                push_recipient(),
                account_context,
            ),
            (
                backup_source,
                NotificationKind::VaultBackup(
                    VaultBackupNotificationDeliveryKind::OwnerSecurityEvent(
                        BackupKind::BackupCompleted,
                    ),
                ),
                push_recipient(),
                account_context,
            ),
            // Kết quả đóng lệch undeleted / trùng phần tử / sai người nhận.
            (
                closure_source,
                NotificationKind::ClosureResultEmail {
                    outcome: DeletionTaskOutcome::AllObligationsCompleted,
                    undeleted: vec![ObligationRef::Backup],
                },
                retained,
                account_context,
            ),
            (
                closure_source,
                NotificationKind::ClosureResultEmail {
                    outcome: DeletionTaskOutcome::SomeObjectsUndeleted,
                    undeleted: vec![],
                },
                retained,
                account_context,
            ),
            (
                closure_source,
                NotificationKind::ClosureResultEmail {
                    outcome: DeletionTaskOutcome::SomeObjectsUndeleted,
                    undeleted: vec![ObligationRef::Backup, ObligationRef::Backup],
                },
                retained,
                account_context,
            ),
            (
                closure_source,
                NotificationKind::ClosureResultEmail {
                    outcome: DeletionTaskOutcome::SomeObjectsUndeleted,
                    undeleted: vec![
                        ObligationRef::OwnedSpace(space(3)),
                        ObligationRef::OwnedSpace(space(3)),
                    ],
                },
                retained,
                account_context,
            ),
            (
                closure_source,
                NotificationKind::ClosureResultEmail {
                    outcome: DeletionTaskOutcome::AllObligationsCompleted,
                    undeleted: vec![],
                },
                push_recipient(),
                account_context,
            ),
        ];
        for (source, kind, recipient, context) in cases {
            assert_eq!(
                NotificationDelivery::create(assertion(source, kind, recipient, context), ts(OCC))
                    .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
        }
    }

    #[test]
    fn policy_each_invalid_axis_and_enqueue_age_bounds() {
        let invalid_policies = [
            NotificationDeliveryPolicy {
                max_attempts: 0,
                ..policy()
            },
            NotificationDeliveryPolicy {
                initial_backoff_seconds: 0,
                ..policy()
            },
            NotificationDeliveryPolicy {
                initial_backoff_seconds: -1,
                ..policy()
            },
            NotificationDeliveryPolicy {
                max_backoff_seconds: 9,
                ..policy()
            },
            NotificationDeliveryPolicy {
                jitter_percent: 21,
                ..policy()
            },
            NotificationDeliveryPolicy {
                claim_ttl_seconds: 0,
                ..policy()
            },
            NotificationDeliveryPolicy {
                max_delivery_age_seconds: 0,
                ..policy()
            },
            NotificationDeliveryPolicy {
                terminal_retention_seconds: -5,
                ..policy()
            },
        ];
        for invalid in invalid_policies {
            let assertion = VerifiedNotificationEnqueueAssertion::from_server_verification(
                delivery_id(101),
                lifecycle_source(),
                lifecycle_kind(),
                push_recipient(),
                NotificationContext::Space(space(3)),
                ts(OCC),
                invalid,
            );
            assert_eq!(
                NotificationDelivery::create(assertion, ts(OCC)).unwrap_err(),
                NotificationDeliveryError::InvalidPolicy
            );
        }
        // `jitter_percent` 0 hợp lệ; biên tuổi giao enqueue đúng hạn được,
        // quá một giây bị chối; occurred_at tương lai bị chối.
        let zero_jitter = VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(101),
            lifecycle_source(),
            lifecycle_kind(),
            push_recipient(),
            NotificationContext::Space(space(3)),
            ts(OCC),
            NotificationDeliveryPolicy {
                jitter_percent: 0,
                ..policy()
            },
        );
        assert!(NotificationDelivery::create(zero_jitter, ts(OCC + 1_000)).is_ok());
        assert_eq!(
            NotificationDelivery::create(
                assertion(
                    lifecycle_source(),
                    lifecycle_kind(),
                    push_recipient(),
                    NotificationContext::Space(space(3)),
                ),
                ts(OCC + 1_001),
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        assert_eq!(
            NotificationDelivery::create(
                assertion(
                    lifecycle_source(),
                    lifecycle_kind(),
                    push_recipient(),
                    NotificationContext::Space(space(3)),
                ),
                ts(OCC - 1),
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        // UUID delivery trùng UUID nguồn bị chối.
        let colliding = VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(100),
            lifecycle_source(),
            lifecycle_kind(),
            push_recipient(),
            NotificationContext::Space(space(3)),
            ts(OCC),
            policy(),
        );
        assert_eq!(
            NotificationDelivery::create(colliding, ts(OCC)).unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
    }

    #[test]
    fn claim_due_boundary_two_claims_and_eligibility_mismatch() {
        let mut delivery = default_delivery();
        // Claim đúng mốc đến hạn (next_attempt_at = occurred_at).
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        assert_eq!(delivery.generation(), 2);
        // Claim thứ hai khi claim còn sống bị chối, không mutate.
        assert_eq!(
            claim_still(&mut delivery, 201, 301, OCC).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        assert_eq!(delivery.generation(), 2);
        // Thử lại exact claim là AlreadyApplied không hiệu ứng.
        assert_eq!(
            claim_still(&mut delivery, 200, 300, OCC).unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        // Cùng UUID khác claim_id là xung đột.
        assert_eq!(
            claim_still(&mut delivery, 200, 301, OCC).unwrap_err(),
            NotificationDeliveryError::OperationConflict
        );

        // Lớp đủ điều kiện sai / observed_at tương lai / gắn kết sai.
        let mut fresh = default_delivery();
        assert_eq!(
            claim_as(
                &mut fresh,
                200,
                300,
                NotificationEligibilityClass::FormerRecipientNotice,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        let future = eligibility(
            &fresh,
            NotificationEligibilityClass::RecipientStillEligible,
            OCC + 1,
        );
        assert_eq!(
            fresh
                .claim(operation_id(200), claim_id(300), future, ts(OCC))
                .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        let wrong_recipient = VerifiedNotificationEligibilityAssertion::from_server_verification(
            fresh.delivery_id(),
            email_recipient(),
            NotificationEligibilityClass::RecipientStillEligible,
            ts(OCC),
        );
        assert_eq!(
            fresh
                .claim(operation_id(200), claim_id(300), wrong_recipient, ts(OCC))
                .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        assert_eq!(fresh.generation(), 1);
        // Claim tại biên tuổi giao được; sau tuổi giao bị chối rồi
        // observe hết hạn.
        let mut at_deadline = default_delivery();
        applied_effects(claim_still(&mut at_deadline, 200, 300, OCC + 1_000).unwrap());
        let mut past_deadline = default_delivery();
        assert_eq!(
            claim_still(&mut past_deadline, 200, 300, OCC + 1_001).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        applied_effects(
            past_deadline
                .observe_time(operation_id(201), ts(OCC + 1_001))
                .unwrap(),
        );
        assert_eq!(
            past_deadline.state(),
            NotificationDeliveryState::Expired {
                attempts_done: 0,
                expired_at: ts(OCC + 1_001),
            }
        );
        // Đồng hồ rollback bị chối kể cả thử lại.
        assert_eq!(
            past_deadline
                .observe_time(operation_id(201), ts(OCC + 1_000))
                .unwrap_err(),
            NotificationDeliveryError::ClockRollback
        );
    }

    #[test]
    fn claim_expired_reclaim_consumes_attempt_and_last_attempt_dead_letters() {
        let mut delivery = default_delivery();
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        // Trước mốc hết hạn claim còn sống; đúng mốc thu hồi cấp
        // lần thử 2, lần thử 1 tính đã tiêu hao.
        assert_eq!(
            claim_still(&mut delivery, 201, 301, OCC + 59).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        let effects = applied_effects(claim_still(&mut delivery, 201, 301, OCC + 60).unwrap());
        assert!(matches!(
            effects[0],
            NotificationDeliveryEffect::Dispatch { attempt: 2, .. }
        ));
        assert_eq!(delivery.attempts_done(), 1);
        // Kết cục của claim cũ sau thu hồi bị chối; claim mới ghi được.
        assert_eq!(
            delivery
                .record_outcome(
                    operation_id(202),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 102),
                )
                .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        applied_effects(
            delivery
                .record_outcome(
                    operation_id(202),
                    claim_id(301),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 102),
                )
                .unwrap(),
        );
        assert_eq!(
            delivery.state(),
            NotificationDeliveryState::Delivered {
                attempts: 2,
                delivered_at: ts(OCC + 102),
            }
        );

        // Lần thử cuối hết hạn claim: claim thu hồi dead-letter +
        // cảnh báo, không cấp claim mới.
        let single = VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(101),
            lifecycle_source(),
            lifecycle_kind(),
            push_recipient(),
            NotificationContext::Space(space(3)),
            ts(OCC),
            NotificationDeliveryPolicy {
                max_attempts: 1,
                ..policy()
            },
        );
        let mut last = NotificationDelivery::create(single, ts(OCC)).unwrap();
        applied_effects(claim_still(&mut last, 200, 300, OCC).unwrap());
        let effects = applied_effects(claim_still(&mut last, 201, 301, OCC + 101).unwrap());
        assert_eq!(
            effects,
            vec![
                NotificationDeliveryEffect::NotificationDeadLettered {
                    attempts: 1,
                    last_failure: NotificationFailureClass::ClaimExpiredUnknownOutcome,
                },
                NotificationDeliveryEffect::AlertOperations {
                    attempts: 1,
                    last_failure: NotificationFailureClass::ClaimExpiredUnknownOutcome,
                },
            ]
        );
        assert!(matches!(
            last.state(),
            NotificationDeliveryState::DeadLetter { attempts: 1, .. }
        ));
    }

    #[test]
    fn record_outcome_expiry_half_open_and_exact_retry() {
        let mut delivery = default_delivery();
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        // Exact expiry and later times are rejected without consuming id or state.
        for at in [OCC + 60, OCC + 61, OCC + 500] {
            let before = delivery.to_record();
            assert_eq!(
                delivery
                    .record_outcome(
                        operation_id(201),
                        claim_id(300),
                        NotificationAttemptOutcome::Delivered,
                        0,
                        ts(at)
                    )
                    .unwrap_err(),
                NotificationDeliveryError::InvalidState
            );
            assert_eq!(delivery.state(), before.state());
            assert_eq!(delivery.generation(), before.generation());
            assert_eq!(
                delivery.to_record().last_operation(),
                before.last_operation()
            );
        }
        // The final live second is accepted. A committed exact retry is still valid.
        let effects = applied_effects(
            delivery
                .record_outcome(
                    operation_id(201),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 59),
                )
                .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationDelivered { attempt: 1 }]
        );
        // Terminal không hồi sinh: claim/suppress/record mới bị chối,
        // observe là NoChange.
        assert_eq!(
            claim_still(&mut delivery, 202, 301, OCC + 501).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        assert_eq!(
            delivery
                .suppress(
                    operation_id(203),
                    NotificationSuppressionReason::AccountClosed,
                    ts(OCC + 501),
                )
                .unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        assert_eq!(
            delivery
                .observe_time(operation_id(204), ts(OCC + 501))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        // Thử lại exact kết cục terminal là AlreadyApplied.
        assert_eq!(
            delivery
                .record_outcome(
                    operation_id(201),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 59),
                )
                .unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
    }

    fn delivery_with_policy(policy: NotificationDeliveryPolicy) -> NotificationDelivery {
        delivery_with_policy_at(policy, OCC)
    }

    fn delivery_with_policy_at(
        policy: NotificationDeliveryPolicy,
        occurred_at: i64,
    ) -> NotificationDelivery {
        let assertion = VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(101),
            lifecycle_source(),
            lifecycle_kind(),
            push_recipient(),
            NotificationContext::Space(space(3)),
            ts(occurred_at),
            policy,
        );
        NotificationDelivery::create(assertion, ts(occurred_at)).unwrap()
    }

    fn fail(
        delivery: &mut NotificationDelivery,
        op: u128,
        claim: u128,
        failure: NotificationFailureClass,
        jitter: i64,
        now: i64,
    ) -> Result<NotificationDeliveryOutcome, NotificationDeliveryError> {
        delivery.record_outcome(
            operation_id(op),
            claim_id(claim),
            NotificationAttemptOutcome::Failed(failure),
            jitter,
            ts(now),
        )
    }

    fn g4_security_email() -> NotificationDelivery {
        let assertion = VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(101),
            NotificationSource::DeviceRegistry(
                DeviceOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
            ),
            NotificationKind::Device(DeviceNotificationKind::EnrollmentRateLimitWarning {
                device_id: device(9),
                primary_device_id: device(2),
            }),
            email_recipient(),
            NotificationContext::Account(account(1)),
            ts(OCC),
            NotificationDeliveryPolicy {
                max_attempts: 8,
                initial_backoff_seconds: 60,
                max_backoff_seconds: 21600,
                jitter_percent: 20,
                claim_ttl_seconds: 60,
                max_delivery_age_seconds: 259200,
                terminal_retention_seconds: 7776000,
            },
        );
        let mail = NotificationDelivery::create(assertion, ts(OCC)).unwrap();
        assert_eq!(mail.priority(), NotificationPriority::Security);
        mail
    }

    #[test]
    fn g4_security_email_eight_attempts_across_restarts() {
        for sign in [-1, 1] {
            let mut mail = g4_security_email();
            let mut now = OCC;
            for attempt in 1_u32..=8 {
                let op = 200 + u128::from(attempt) * 2;
                let claim = 300 + u128::from(attempt);
                let effects = applied_effects(claim_still(&mut mail, op, claim, now).unwrap());
                assert!(matches!(
                    &effects[..],
                    [NotificationDeliveryEffect::Dispatch { attempt: n, claim_expires_at, .. }]
                        if *n == attempt && *claim_expires_at == ts(now + 60)
                ));
                mail = rehydrate_ok(&mail, now);
                let failure = NotificationFailureClass::TransientProvider;
                let delay = 60_i64 << (attempt - 1);
                let jitter = if attempt == 8 { 0 } else { sign * delay / 5 };
                let generation = mail.generation();
                let state = mail.state();
                assert_eq!(
                    fail(&mut mail, op + 1, claim, failure, jitter + sign, now),
                    Err(NotificationDeliveryError::AssertionMismatch)
                );
                assert_eq!(mail.generation(), generation);
                assert_eq!(mail.state(), state);
                let next = now + delay + jitter;
                let effects = if attempt == 8 {
                    vec![
                        NotificationDeliveryEffect::NotificationDeadLettered {
                            attempts: 8,
                            last_failure: failure,
                        },
                        NotificationDeliveryEffect::AlertOperations {
                            attempts: 8,
                            last_failure: failure,
                        },
                    ]
                } else {
                    vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                        attempt,
                        next_attempt_at: ts(next),
                    }]
                };
                assert_eq!(
                    fail(&mut mail, op + 1, claim, failure, jitter, now),
                    Ok(NotificationDeliveryOutcome::Applied { effects })
                );
                mail = rehydrate_ok(&mail, now);
                assert_eq!(
                    fail(&mut mail, op + 1, claim, failure, jitter, now),
                    Ok(NotificationDeliveryOutcome::AlreadyApplied)
                );
                assert_eq!(mail.attempts_done(), attempt);
                assert_eq!(mail.generation(), generation + 1);
                if attempt == 8 {
                    let terminal = mail.state();
                    assert_eq!(
                        claim_still(&mut mail, 500, 501, now + 1).unwrap_err(),
                        NotificationDeliveryError::InvalidState
                    );
                    assert_eq!(mail.state(), terminal);
                    assert_eq!(mail.generation(), generation + 1);
                } else {
                    now = next;
                    assert_eq!(
                        claim_still(&mut mail, op + 2, claim + 1, now - 1).unwrap(),
                        NotificationDeliveryOutcome::NoChange
                    );
                    assert_eq!(mail.generation(), generation + 1);
                }
            }
        }
    }

    #[test]
    fn g4_security_email_claim_and_age_edges() {
        for offset in [-1, 0, 1] {
            let mut mail = g4_security_email();
            applied_effects(claim_still(&mut mail, 200, 300, OCC).unwrap());
            let before = mail.state();
            let result = claim_still(&mut mail, 201, 301, OCC + 60 + offset);
            if offset < 0 {
                assert_eq!(result.unwrap_err(), NotificationDeliveryError::InvalidState);
                assert_eq!(mail.state(), before);
                assert_eq!(mail.generation(), 2);
            } else {
                assert!(matches!(
                    result,
                    Ok(NotificationDeliveryOutcome::Applied{effects})
                        if matches!(&effects[..], [NotificationDeliveryEffect::Dispatch { attempt: 2, .. }])
                ));
                assert_eq!(mail.attempts_done(), 1);
            }
            let mut mail = g4_security_email();
            let now = OCC + 259200 + offset;
            let result = mail.observe_time(operation_id(220), ts(now)).unwrap();
            if offset <= 0 {
                assert_eq!(result, NotificationDeliveryOutcome::NoChange);
                assert_eq!(mail.generation(), 1);
            } else {
                let effects = applied_effects(result);
                assert_eq!(
                    mail.state(),
                    NotificationDeliveryState::Expired {
                        attempts_done: 0,
                        expired_at: ts(now)
                    }
                );
                assert_eq!(
                    mail.observe_time(operation_id(220), ts(now)).unwrap(),
                    NotificationDeliveryOutcome::AlreadyApplied
                );
                assert!(
                    effects.contains(&NotificationDeliveryEffect::NotificationExpired {
                        attempts_done: 0
                    })
                );
            }
        }
    }

    fn assert_expiry_alert(outcome: NotificationDeliveryOutcome, n: u32) {
        assert_eq!(
            applied_effects(outcome),
            vec![
                NotificationDeliveryEffect::NotificationExpired { attempts_done: n },
                NotificationDeliveryEffect::AlertOperations {
                    attempts: n,
                    last_failure: NotificationFailureClass::SecurityEmailExpired {
                        delivery_id: delivery_id(101)
                    }
                }
            ]
        );
    }

    #[test]
    fn g4_expiry_from_wait_retry_and_abandoned_claim() {
        let now = OCC + 259_201;
        for via_claim in [false, true] {
            for stage in 0..3 {
                let mut mail = g4_security_email();
                if stage > 0 {
                    claim_still(&mut mail, 200, 300, OCC).unwrap();
                }
                if stage == 2 {
                    fail(
                        &mut mail,
                        201,
                        300,
                        NotificationFailureClass::TransientProvider,
                        0,
                        OCC,
                    )
                    .unwrap();
                }
                let expire = |m: &mut NotificationDelivery| {
                    if via_claim {
                        claim_still(m, 202, 301, now)
                    } else {
                        m.observe_time(operation_id(202), ts(now))
                    }
                };
                let n = u32::from(stage > 0);
                let result = expire(&mut mail);
                assert!(matches!(
                    result,
                    Ok(NotificationDeliveryOutcome::Applied { .. })
                ));
                assert_expiry_alert(result.unwrap(), n);
                assert_eq!(
                    mail.state(),
                    NotificationDeliveryState::Expired {
                        attempts_done: n,
                        expired_at: ts(now)
                    }
                );
                let mut restored = rehydrate_ok(&mail, now);
                assert_eq!(
                    expire(&mut restored),
                    Ok(NotificationDeliveryOutcome::AlreadyApplied)
                );
                assert_eq!(
                    restored.observe_time(operation_id(203), ts(now + 1)),
                    Ok(NotificationDeliveryOutcome::NoChange)
                );
                if via_claim {
                    for axis in 0..4 {
                        let mut record = mail.to_record();
                        if let Some(NotificationOperationFingerprint::Claim {
                            attempt,
                            observed_at,
                            now: recorded_now,
                            claim_expires_at,
                            ..
                        }) = &mut record.last_operation
                        {
                            match axis {
                                0 => *attempt += 1,
                                1 => *observed_at = ts(now - 1),
                                2 => *recorded_now = ts(now - 1),
                                _ => *claim_expires_at = Some(ts(now + 60)),
                            }
                        }
                        assert_eq!(
                            NotificationDelivery::rehydrate(record, binding_of(&mail), ts(now))
                                .err(),
                            Some(NotificationDeliveryError::InvalidRecord)
                        );
                    }
                    let mut bad = mail.to_record();
                    if let Some(NotificationOperationFingerprint::Claim {
                        reclaimed_attempt, ..
                    }) = &mut bad.last_operation
                    {
                        *reclaimed_attempt = if stage == 1 { None } else { Some(n) };
                    }
                    assert_eq!(
                        NotificationDelivery::rehydrate(bad, binding_of(&mail), ts(now)).err(),
                        Some(NotificationDeliveryError::InvalidRecord)
                    );
                }
            }
        }
    }

    #[test]
    fn g4_expiry_rejects_infeasible_claim_history() {
        let end = OCC + 259_200;
        for retry in [false, true] {
            let mut mail = g4_security_email();
            claim_still(&mut mail, 200, 300, OCC).unwrap();
            if retry {
                fail(
                    &mut mail,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    0,
                    OCC,
                )
                .unwrap();
            }
            assert_expiry_alert(claim_still(&mut mail, 202, 301, end + 1).unwrap(), 1);
            // No time for the first claim to lapse or schedule a retry.
            let mut record = mail.to_record();
            record.created_at = ts(end);
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding_of(&mail), ts(end + 1)).err(),
                Some(NotificationDeliveryError::InvalidRecord)
            );
        }
        let mut mail = g4_security_email();
        assert_expiry_alert(claim_still(&mut mail, 202, 301, end + 1).unwrap(), 0);
        let mut record = mail.to_record();
        record.state = NotificationDeliveryState::Expired {
            attempts_done: 0,
            expired_at: ts(end),
        };
        if let Some(NotificationOperationFingerprint::Claim {
            now, observed_at, ..
        }) = &mut record.last_operation
        {
            *now = ts(end);
            *observed_at = ts(end);
        }
        assert_eq!(
            NotificationDelivery::rehydrate(record, binding_of(&mail), ts(end)).err(),
            Some(NotificationDeliveryError::InvalidRecord)
        );
    }

    #[test]
    fn g4_expiry_respects_live_claim_and_retry_deadline() {
        let end = OCC + 259_200;
        let mut mail = g4_security_email();
        claim_still(&mut mail, 200, 300, end).unwrap();
        assert_eq!(
            claim_still(&mut mail, 201, 301, end + 59),
            Err(NotificationDeliveryError::InvalidState)
        );
        assert_eq!(
            mail.observe_time(operation_id(202), ts(end + 59)),
            Ok(NotificationDeliveryOutcome::NoChange)
        );
        assert_expiry_alert(claim_still(&mut mail, 201, 301, end + 60).unwrap(), 1);
        rehydrate_ok(&mail, end + 60);
        for (at, failure) in [
            (end - 59, NotificationFailureClass::TransientProvider),
            (
                OCC,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(259_201),
                },
            ),
        ] {
            let mut m = g4_security_email();
            claim_still(&mut m, 200, 300, at).unwrap();
            let presented = NotificationFailureClass::SecurityEmailExpired {
                delivery_id: delivery_id(101),
            };
            assert_eq!(
                fail(&mut m, 201, 300, presented, 0, at),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
            assert_expiry_alert(fail(&mut m, 201, 300, failure, 0, at).unwrap(), 1);
            let mut restored = rehydrate_ok(&m, at);
            assert_eq!(
                fail(&mut restored, 201, 300, failure, 0, at),
                Ok(NotificationDeliveryOutcome::AlreadyApplied)
            );
        }
    }

    #[test]
    fn g4_expiry_excludes_standard_email_and_security_push() {
        let mail = g4_security_email();
        for mut other in [
            create_ok(
                lifecycle_source(),
                lifecycle_kind(),
                email_recipient(),
                NotificationContext::Space(space(3)),
            ),
            create_ok(mail.source, mail.kind, push_recipient(), mail.context),
        ] {
            let now = OCC + 1001;
            assert_eq!(
                claim_still(&mut other, 202, 301, now),
                Err(NotificationDeliveryError::InvalidState)
            );
            assert_eq!(
                applied_effects(other.observe_time(operation_id(202), ts(now)).unwrap()),
                vec![NotificationDeliveryEffect::NotificationExpired { attempts_done: 0 }]
            );
            rehydrate_ok(&other, now);
        }
    }

    #[test]
    fn g4_security_email_expiry_alert() {
        let mut mail = g4_security_email();
        let effects = applied_effects(
            mail.observe_time(operation_id(220), ts(OCC + 259_201))
                .unwrap(),
        );
        assert_eq!(
            effects
                .iter()
                .filter(|effect| matches!(
                    effect,
                    NotificationDeliveryEffect::AlertOperations { .. }
                ))
                .count(),
            1,
            "CTO §11: security email expiry requires an alert"
        );
    }

    #[test]
    fn retry_backoff_formula_cap_jitter_bounds_and_not_due_nochange() {
        let mut delivery = delivery_with_policy(NotificationDeliveryPolicy {
            max_attempts: 5,
            ..policy()
        });
        // delay: 10, 20, 25 (trần), 25; lần 5 cạn -> dead-letter.
        let mut now = OCC;
        for (index, expected_delay) in [10_i64, 20, 25, 25].into_iter().enumerate() {
            let attempt = u32::try_from(index).unwrap() + 1;
            applied_effects(
                claim_still(&mut delivery, 200 + index as u128, 300 + index as u128, now).unwrap(),
            );
            // Backoff lần 1 là 10, bound floor(10*20/100) = 2.
            let jitter = if attempt == 1 { 2 } else { 0 };
            let effects = applied_effects(
                fail(
                    &mut delivery,
                    210 + index as u128,
                    300 + index as u128,
                    NotificationFailureClass::TransientProvider,
                    jitter,
                    now,
                )
                .unwrap(),
            );
            let next = now + expected_delay + jitter;
            assert_eq!(
                effects,
                vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                    attempt,
                    next_attempt_at: ts(next),
                }]
            );
            // Claim chưa đến hạn là NoChange không tiêu hao định
            // danh; claim sau bằng chính định danh đó được.
            assert_eq!(
                claim_still(
                    &mut delivery,
                    220 + index as u128,
                    310 + index as u128,
                    next - 1
                )
                .unwrap(),
                NotificationDeliveryOutcome::NoChange
            );
            now = next;
            // Dùng lại định danh NoChange ở vòng sau qua claim thật
            // bằng cách đổi op của vòng sau không cần: kiểm trực
            // tiếp ở vòng cuối dưới đây.
            if attempt == 4 {
                applied_effects(claim_still(&mut delivery, 223, 313, now).unwrap());
                let effects = applied_effects(
                    fail(
                        &mut delivery,
                        230,
                        313,
                        NotificationFailureClass::UnknownOutcome,
                        0,
                        now,
                    )
                    .unwrap(),
                );
                assert_eq!(effects.len(), 2);
                assert!(matches!(
                    delivery.state(),
                    NotificationDeliveryState::DeadLetter {
                        attempts: 5,
                        last_failure: NotificationFailureClass::UnknownOutcome,
                        ..
                    }
                ));
            }
        }

        // Jitter ngoài [-bound, bound] (bound lần 1 là 2) bị chối
        // không mutate; jitter khác 0 ở kết cục không hẹn thử lại
        // bị chối.
        let mut jitter_case = default_delivery();
        applied_effects(claim_still(&mut jitter_case, 200, 300, OCC).unwrap());
        for bad_jitter in [-3, 3] {
            assert_eq!(
                fail(
                    &mut jitter_case,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    bad_jitter,
                    OCC,
                )
                .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
        }
        assert_eq!(
            jitter_case
                .record_outcome(
                    operation_id(201),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    1,
                    ts(OCC),
                )
                .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        assert_eq!(
            fail(
                &mut jitter_case,
                201,
                300,
                NotificationFailureClass::PermanentProvider,
                1,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        assert_eq!(jitter_case.generation(), 2);
        // Lớp claim-hết-hạn tầng gọi trình vào bị chối; retry_after
        // không dương bị chối.
        assert_eq!(
            fail(
                &mut jitter_case,
                201,
                300,
                NotificationFailureClass::ClaimExpiredUnknownOutcome,
                0,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        assert_eq!(
            fail(
                &mut jitter_case,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(0),
                },
                0,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
    }

    #[test]
    fn retry_rate_limited_retry_after_and_expiry_past_delivery_age() {
        // retry_after lớn hơn backoff thắng (không bị trần cắt).
        let mut limited = default_delivery();
        applied_effects(claim_still(&mut limited, 200, 300, OCC).unwrap());
        let effects = applied_effects(
            fail(
                &mut limited,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(100),
                },
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 1,
                next_attempt_at: ts(OCC + 100),
            }]
        );
        // retry_after nhỏ hơn backoff thì backoff thắng.
        let mut limited_small = default_delivery();
        applied_effects(claim_still(&mut limited_small, 200, 300, OCC).unwrap());
        let effects = applied_effects(
            fail(
                &mut limited_small,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(1),
                },
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 1,
                next_attempt_at: ts(OCC + 10),
            }]
        );
        // Hẹn thử lại vượt tuổi giao -> Expired thay vì RetryScheduled.
        let mut aging = delivery_with_policy(NotificationDeliveryPolicy {
            max_delivery_age_seconds: 50,
            ..policy()
        });
        applied_effects(claim_still(&mut aging, 200, 300, OCC + 45).unwrap());
        let effects = applied_effects(
            fail(
                &mut aging,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC + 45,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationExpired { attempts_done: 1 }]
        );
        // retry_after cực lớn cộng tràn mốc hẹn, tuổi giao hữu hạn
        // -> Expired.
        let mut overflow_next = default_delivery();
        applied_effects(claim_still(&mut overflow_next, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut overflow_next,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(i64::MAX),
                },
                0,
                OCC,
            )
            .unwrap(),
        );
        assert!(matches!(
            overflow_next.state(),
            NotificationDeliveryState::Expired {
                attempts_done: 1,
                ..
            }
        ));
    }

    #[test]
    fn jitter_signed_floor_bounds_retry_after_floor_and_exact_retry_sign() {
        // Helper biên floor: backoff 60/61 bound 12 (không ceil),
        // backoff trần 21_600 bound 4_320.
        let cto = NotificationDeliveryPolicy::cto();
        assert_eq!(jitter_bound_seconds(cto, 60), 12);
        assert_eq!(jitter_bound_seconds(cto, 61), 12);
        assert_eq!(jitter_bound_seconds(cto, 21_600), 4_320);
        assert_eq!(min_retry_delay_seconds(cto, 1), 48);

        // Backoff 60: -13/+13 bị chối không mutate/không tiêu hao
        // định danh, -12 được và hẹn created+48.
        let mut negative = delivery_with_policy(cto);
        applied_effects(claim_still(&mut negative, 200, 300, OCC).unwrap());
        for bad_jitter in [-13, 13] {
            assert_eq!(
                fail(
                    &mut negative,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    bad_jitter,
                    OCC,
                )
                .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
        }
        assert_eq!(negative.generation(), 2);
        let effects = applied_effects(
            fail(
                &mut negative,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                -12,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 1,
                next_attempt_at: ts(OCC + 48),
            }]
        );
        // Exact-retry gồm dấu: cùng jitter âm AlreadyApplied, đổi
        // dấu cùng định danh là xung đột.
        assert_eq!(
            fail(
                &mut negative,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                -12,
                OCC,
            )
            .unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        assert_eq!(
            fail(
                &mut negative,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                12,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::OperationConflict
        );
        // Claim lần 2 tại created+48 khả thi và dựng lại được; sửa
        // mốc claim xuống created+47 là bất khả thi.
        applied_effects(claim_still(&mut negative, 202, 301, OCC + 48).unwrap());
        let _ = rehydrate_ok(&negative, OCC + 48);
        let mut early_record = negative.to_record();
        if let NotificationDeliveryState::Claimed {
            claimed_at,
            claim_expires_at,
            ..
        } = &mut early_record.state
        {
            *claimed_at = ts(OCC + 47);
            *claim_expires_at = ts(OCC + 47 + 60);
        }
        if let Some(NotificationOperationFingerprint::Claim {
            observed_at,
            now,
            claim_expires_at,
            ..
        }) = &mut early_record.last_operation
        {
            *observed_at = ts(OCC + 47);
            *now = ts(OCC + 47);
            *claim_expires_at = Some(ts(OCC + 47 + 60));
        }
        assert_eq!(
            NotificationDelivery::rehydrate(early_record, binding_of(&negative), ts(OCC + 48),)
                .unwrap_err(),
            NotificationDeliveryError::InvalidRecord
        );

        // +12 hẹn created+72; backoff+jitter vượt trần backoff
        // không bị clamp (trần 50, hẹn +60).
        let mut positive = delivery_with_policy(cto);
        applied_effects(claim_still(&mut positive, 200, 300, OCC).unwrap());
        let effects = applied_effects(
            fail(
                &mut positive,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                12,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 1,
                next_attempt_at: ts(OCC + 72),
            }]
        );
        let mut over_cap = delivery_with_policy(NotificationDeliveryPolicy {
            initial_backoff_seconds: 50,
            max_backoff_seconds: 50,
            ..cto
        });
        applied_effects(claim_still(&mut over_cap, 200, 300, OCC).unwrap());
        let effects = applied_effects(
            fail(
                &mut over_cap,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                10,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 1,
                next_attempt_at: ts(OCC + 60),
            }]
        );

        // Backoff 61 (trần 61 ở lần 2) bound vẫn 12: ±13 chối,
        // +12 được.
        let mut sixty_one = delivery_with_policy(NotificationDeliveryPolicy {
            max_backoff_seconds: 61,
            ..cto
        });
        applied_effects(claim_still(&mut sixty_one, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut sixty_one,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        applied_effects(claim_still(&mut sixty_one, 202, 301, OCC + 60).unwrap());
        for bad_jitter in [-13, 13] {
            assert_eq!(
                fail(
                    &mut sixty_one,
                    203,
                    301,
                    NotificationFailureClass::TransientProvider,
                    bad_jitter,
                    OCC + 60,
                )
                .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
        }
        let effects = applied_effects(
            fail(
                &mut sixty_one,
                203,
                301,
                NotificationFailureClass::TransientProvider,
                12,
                OCC + 60,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 2,
                next_attempt_at: ts(OCC + 60 + 73),
            }]
        );

        // Retry-after là sàn: sàn trên thắng nguyên giá trị (jitter
        // không cộng lên sàn), sàn giữa khoảng bị backoff+jitter
        // thắng, jitter âm không kéo mốc xuống dưới sàn.
        for (retry_after, jitter, expected_next) in [
            (100_i64, 12_i64, OCC + 100),
            (65, 12, OCC + 72),
            (65, -12, OCC + 65),
        ] {
            let mut limited = delivery_with_policy(cto);
            applied_effects(claim_still(&mut limited, 200, 300, OCC).unwrap());
            let effects = applied_effects(
                fail(
                    &mut limited,
                    201,
                    300,
                    NotificationFailureClass::RateLimited {
                        retry_after_seconds: Some(retry_after),
                    },
                    jitter,
                    OCC,
                )
                .unwrap(),
            );
            assert_eq!(
                effects,
                vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                    attempt: 1,
                    next_attempt_at: ts(expected_next),
                }],
                "retry_after {retry_after} jitter {jitter}"
            );
        }

        // Percent 21 struct-literal và gán lại trường `pub` đều bị
        // chối; percent 0 thì jitter khác 0 bị chối.
        for bad_policy in [
            NotificationDeliveryPolicy {
                jitter_percent: 21,
                ..cto
            },
            {
                let mut assigned = cto;
                assigned.jitter_percent = 21;
                assigned
            },
        ] {
            let assertion = VerifiedNotificationEnqueueAssertion::from_server_verification(
                delivery_id(101),
                lifecycle_source(),
                lifecycle_kind(),
                push_recipient(),
                NotificationContext::Space(space(3)),
                ts(OCC),
                bad_policy,
            );
            assert_eq!(
                NotificationDelivery::create(assertion, ts(OCC)).unwrap_err(),
                NotificationDeliveryError::InvalidPolicy
            );
        }
        let mut zero_percent = delivery_with_policy(NotificationDeliveryPolicy {
            jitter_percent: 0,
            ..cto
        });
        applied_effects(claim_still(&mut zero_percent, 200, 300, OCC).unwrap());
        assert_eq!(
            fail(
                &mut zero_percent,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                -1,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        applied_effects(
            fail(
                &mut zero_percent,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );

        // Jitter khác 0 ở kết cục không hẹn lại (không tới được,
        // lần thử cuối) bị chối.
        let mut unreachable = delivery_with_policy(cto);
        applied_effects(claim_still(&mut unreachable, 200, 300, OCC).unwrap());
        assert_eq!(
            fail(
                &mut unreachable,
                201,
                300,
                NotificationFailureClass::RecipientUnreachable,
                -1,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        let mut last_attempt = delivery_with_policy(NotificationDeliveryPolicy {
            max_attempts: 1,
            ..cto
        });
        applied_effects(claim_still(&mut last_attempt, 200, 300, OCC).unwrap());
        assert_eq!(
            fail(
                &mut last_attempt,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                -12,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );

        // Rehydrate sửa jitter/next/applied đều InvalidRecord;
        // percent sửa vượt trần InvalidPolicy kể cả binding khớp.
        let mut scheduled = delivery_with_policy(cto);
        applied_effects(claim_still(&mut scheduled, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut scheduled,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                -12,
                OCC,
            )
            .unwrap(),
        );
        let _ = rehydrate_ok(&scheduled, OCC);
        for mutate in [
            (|record: &mut NotificationDeliveryRecord| {
                if let Some(NotificationOperationFingerprint::RecordOutcome {
                    jitter_seconds,
                    ..
                }) = &mut record.last_operation
                {
                    *jitter_seconds = -11;
                }
            }) as fn(&mut NotificationDeliveryRecord),
            |record: &mut NotificationDeliveryRecord| {
                if let Some(NotificationOperationFingerprint::RecordOutcome {
                    jitter_seconds,
                    ..
                }) = &mut record.last_operation
                {
                    *jitter_seconds = 13;
                }
            },
            |record: &mut NotificationDeliveryRecord| {
                if let Some(NotificationOperationFingerprint::RecordOutcome {
                    next_attempt_at,
                    ..
                }) = &mut record.last_operation
                {
                    *next_attempt_at = Some(ts(OCC + 49));
                }
            },
            |record: &mut NotificationDeliveryRecord| {
                if let Some(NotificationOperationFingerprint::RecordOutcome {
                    applied_backoff_seconds,
                    ..
                }) = &mut record.last_operation
                {
                    *applied_backoff_seconds = Some(61);
                }
            },
            |record: &mut NotificationDeliveryRecord| {
                if let Some(NotificationOperationFingerprint::RecordOutcome {
                    applied_backoff_seconds,
                    ..
                }) = &mut record.last_operation
                {
                    *applied_backoff_seconds = None;
                }
            },
        ] {
            let mut record = scheduled.to_record();
            mutate(&mut record);
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding_of(&scheduled), ts(OCC))
                    .unwrap_err(),
                NotificationDeliveryError::InvalidRecord
            );
        }
        let mut bad_percent_record = scheduled.to_record();
        bad_percent_record.policy.jitter_percent = 21;
        let mut bad_percent_binding = binding_of(&scheduled);
        bad_percent_binding.policy.jitter_percent = 21;
        assert_eq!(
            NotificationDelivery::rehydrate(bad_percent_record, bad_percent_binding, ts(OCC),)
                .unwrap_err(),
            NotificationDeliveryError::InvalidPolicy
        );

        // Rehydrate sàn retry-after: mốc hẹn đúng sàn (jitter
        // không cộng lên sàn) dựng lại được; sửa mốc hẹn thành
        // sàn + jitter là bất khả thi.
        let mut floored = delivery_with_policy(cto);
        applied_effects(claim_still(&mut floored, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut floored,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(100),
                },
                12,
                OCC,
            )
            .unwrap(),
        );
        let _ = rehydrate_ok(&floored, OCC);
        let mut floored_record = floored.to_record();
        if let NotificationDeliveryState::RetryScheduled {
            next_attempt_at, ..
        } = &mut floored_record.state
        {
            *next_attempt_at = ts(OCC + 112);
        }
        if let Some(NotificationOperationFingerprint::RecordOutcome {
            next_attempt_at, ..
        }) = &mut floored_record.last_operation
        {
            *next_attempt_at = Some(ts(OCC + 112));
        }
        assert_eq!(
            NotificationDelivery::rehydrate(floored_record, binding_of(&floored), ts(OCC))
                .unwrap_err(),
            NotificationDeliveryError::InvalidRecord
        );

        // Feasibility Expired qua quan sát dùng delay-bound: tuổi
        // giao 48 đúng bằng backoff-bound khả thi, 47 bất khả thi.
        for (max_age, feasible) in [(48_i64, true), (47, false)] {
            let delivery = delivery_with_policy(NotificationDeliveryPolicy {
                max_delivery_age_seconds: max_age,
                ..cto
            });
            let mut record = delivery.to_record();
            record.state = NotificationDeliveryState::Expired {
                attempts_done: 1,
                expired_at: ts(OCC + 49),
            };
            record.generation = 3;
            record.last_operation = Some(NotificationOperationFingerprint::ObserveTime {
                operation_id: operation_id(201),
                now: ts(OCC + 49),
                attempts_done: 1,
                resulting_generation: 3,
            });
            let result =
                NotificationDelivery::rehydrate(record, binding_of(&delivery), ts(OCC + 49));
            assert_eq!(result.is_ok(), feasible, "max_age {max_age}");
        }
    }

    /// Security PoC (dữ liệu giả): jitter cực trị, phần trăm tính
    /// trên sàn retry-after, sàn tràn số, đổi sàn ở exact-retry và
    /// rehydrate giả mạo trục jitter/sàn đều fail-closed.
    #[test]
    fn security_poc_jitter_extremes_retry_after_overflow_and_forged_rehydrate() {
        let cto = NotificationDeliveryPolicy::cto();
        // Jitter i64::MIN/MAX và 20% của sàn retry-after (200 trên
        // sàn 1_000, bound thật 12) bị chối, không mutate.
        let mut extreme = delivery_with_policy(cto);
        applied_effects(claim_still(&mut extreme, 200, 300, OCC).unwrap());
        for bad_jitter in [i64::MIN, i64::MAX, -200, 200] {
            assert_eq!(
                fail(
                    &mut extreme,
                    201,
                    300,
                    NotificationFailureClass::RateLimited {
                        retry_after_seconds: Some(1_000),
                    },
                    bad_jitter,
                    OCC,
                )
                .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch,
                "jitter {bad_jitter}"
            );
        }
        assert_eq!(extreme.generation(), 2);
        // Sàn retry-after tràn i64: Expired (tuổi giao hữu hạn),
        // không wrap mốc hẹn về quá khứ; jitter âm chạm biên cũng
        // không kéo sàn tràn xuống được. Bản ghi dựng lại được.
        for jitter in [-12_i64, 0, 12] {
            let mut overflow = delivery_with_policy(cto);
            applied_effects(claim_still(&mut overflow, 200, 300, OCC).unwrap());
            let effects = applied_effects(
                fail(
                    &mut overflow,
                    201,
                    300,
                    NotificationFailureClass::RateLimited {
                        retry_after_seconds: Some(i64::MAX),
                    },
                    jitter,
                    OCC,
                )
                .unwrap(),
            );
            assert_eq!(
                effects,
                vec![NotificationDeliveryEffect::NotificationExpired { attempts_done: 1 }],
                "jitter {jitter}"
            );
            let _ = rehydrate_ok(&overflow, OCC);
        }
        // Sàn đúng mốc tuổi giao thì hẹn được tại mốc đó, sàn qua
        // mốc một giây thì Expired: jitter không cộng lên sàn ở
        // cả hai phía biên.
        for (retry_after, expired) in [(259_200_i64, false), (259_201, true)] {
            let mut boundary = delivery_with_policy(cto);
            applied_effects(claim_still(&mut boundary, 200, 300, OCC).unwrap());
            let effects = applied_effects(
                fail(
                    &mut boundary,
                    201,
                    300,
                    NotificationFailureClass::RateLimited {
                        retry_after_seconds: Some(retry_after),
                    },
                    12,
                    OCC,
                )
                .unwrap(),
            );
            assert_eq!(
                effects,
                if expired {
                    vec![NotificationDeliveryEffect::NotificationExpired { attempts_done: 1 }]
                } else {
                    vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                        attempt: 1,
                        next_attempt_at: ts(OCC + 259_200),
                    }]
                },
                "retry_after {retry_after}"
            );
        }
        // Exact-retry đổi riêng sàn retry-after (cùng định danh,
        // cùng jitter) là xung đột, không phải AlreadyApplied.
        let mut floored = delivery_with_policy(cto);
        applied_effects(claim_still(&mut floored, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut floored,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(100),
                },
                12,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            fail(
                &mut floored,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(101),
                },
                12,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::OperationConflict
        );
        // Claim trước mốc hẹn (jitter âm đã rút ngắn tới biên) là
        // NoChange, đúng mốc mới claim được.
        let mut early = delivery_with_policy(cto);
        applied_effects(claim_still(&mut early, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut early,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                -12,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            claim_still(&mut early, 202, 301, OCC + 47).unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(claim_still(&mut early, 202, 301, OCC + 48).unwrap());
        // Rehydrate giả mạo: sàn retry-after 0/âm trong fingerprint
        // RetryScheduled, và jitter ngoài biên trong fingerprint
        // Expired-vì-lịch-vượt-tuổi (mốc hẹn sửa nhất quán vẫn
        // hỏng vì biên kiểm độc lập với mốc hẹn).
        for bad_floor in [0_i64, -5] {
            let mut record = floored.to_record();
            if let Some(NotificationOperationFingerprint::RecordOutcome { outcome, .. }) =
                &mut record.last_operation
            {
                *outcome =
                    NotificationAttemptOutcome::Failed(NotificationFailureClass::RateLimited {
                        retry_after_seconds: Some(bad_floor),
                    });
            }
            if let NotificationDeliveryState::RetryScheduled { last_failure, .. } =
                &mut record.state
            {
                *last_failure = NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(bad_floor),
                };
            }
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding_of(&floored), ts(OCC)).unwrap_err(),
                NotificationDeliveryError::InvalidRecord,
                "floor {bad_floor}"
            );
        }
        let mut expired_by_schedule = delivery_with_policy(NotificationDeliveryPolicy {
            max_delivery_age_seconds: 70,
            ..cto
        });
        applied_effects(claim_still(&mut expired_by_schedule, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut expired_by_schedule,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                12,
                OCC,
            )
            .unwrap(),
        );
        let _ = rehydrate_ok(&expired_by_schedule, OCC);
        let mut forged = expired_by_schedule.to_record();
        if let Some(NotificationOperationFingerprint::RecordOutcome {
            jitter_seconds,
            next_attempt_at,
            ..
        }) = &mut forged.last_operation
        {
            *jitter_seconds = 13;
            *next_attempt_at = Some(ts(OCC + 73));
        }
        assert_eq!(
            NotificationDelivery::rehydrate(forged, binding_of(&expired_by_schedule), ts(OCC))
                .unwrap_err(),
            NotificationDeliveryError::InvalidRecord
        );
    }

    /// QA độc lập: floor ở backoff nhỏ, phần trăm dưới trần CTO,
    /// sàn `retry_after` bằng đúng `backoff + jitter`, mốc hẹn
    /// bằng đúng hạn tuổi giao, biên ở lần thử cuối theo CTO và
    /// tràn mốc hẹn khi hạn tuổi giao cũng tràn.
    #[test]
    fn qa_jitter_floor_small_backoff_percent_age_equality_and_overflow() {
        let cto = NotificationDeliveryPolicy::cto();
        // Floor, không ceil/round: 4->0, 5->1, 9->1, 59->11,
        // 64->12, 65->13.
        for (backoff, bound) in [(4_i64, 0_i64), (5, 1), (9, 1), (59, 11), (64, 12), (65, 13)] {
            assert_eq!(
                jitter_bound_seconds(cto, backoff),
                bound,
                "backoff {backoff}"
            );
        }
        // Backoff 4: bound 0 nên jitter ±1 đều bị chối, 0 hẹn +4.
        let mut tiny = delivery_with_policy(NotificationDeliveryPolicy {
            initial_backoff_seconds: 4,
            max_backoff_seconds: 4,
            ..cto
        });
        applied_effects(claim_still(&mut tiny, 200, 300, OCC).unwrap());
        for bad_jitter in [-1_i64, 1] {
            assert_eq!(
                fail(
                    &mut tiny,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    bad_jitter,
                    OCC,
                )
                .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
        }
        assert_eq!(tiny.generation(), 2);
        assert_eq!(
            applied_effects(
                fail(
                    &mut tiny,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    0,
                    OCC,
                )
                .unwrap(),
            ),
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 1,
                next_attempt_at: ts(OCC + 4),
            }]
        );
        // Phần trăm dưới trần CTO vẫn governing: 10% của 60 là 6
        // (±7 chối dù trong 20%), 19% của 60 floor là 11 (+12 chối).
        for (percent, bound) in [(10_u32, 6_i64), (19, 11)] {
            let mut delivery = delivery_with_policy(NotificationDeliveryPolicy {
                jitter_percent: percent,
                ..cto
            });
            applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
            for bad_jitter in [-bound - 1, bound + 1] {
                assert_eq!(
                    fail(
                        &mut delivery,
                        201,
                        300,
                        NotificationFailureClass::TransientProvider,
                        bad_jitter,
                        OCC,
                    )
                    .unwrap_err(),
                    NotificationDeliveryError::AssertionMismatch,
                    "percent {percent} jitter {bad_jitter}"
                );
            }
            assert_eq!(
                applied_effects(
                    fail(
                        &mut delivery,
                        201,
                        300,
                        NotificationFailureClass::TransientProvider,
                        -bound,
                        OCC,
                    )
                    .unwrap(),
                ),
                vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                    attempt: 1,
                    next_attempt_at: ts(OCC + 60 - bound),
                }]
            );
        }
        // Sàn bằng đúng backoff+jitter ở cả hai dấu; sàn hơn một
        // giây thắng jitter âm; `RateLimited` không sàn dùng
        // backoff+jitter như thường.
        for (retry_after, jitter, expected_next) in [
            (Some(72_i64), 12_i64, OCC + 72),
            (Some(48), -12, OCC + 48),
            (Some(49), -12, OCC + 49),
            (None, -12, OCC + 48),
        ] {
            let mut limited = delivery_with_policy(cto);
            applied_effects(claim_still(&mut limited, 200, 300, OCC).unwrap());
            assert_eq!(
                applied_effects(
                    fail(
                        &mut limited,
                        201,
                        300,
                        NotificationFailureClass::RateLimited {
                            retry_after_seconds: retry_after,
                        },
                        jitter,
                        OCC,
                    )
                    .unwrap(),
                ),
                vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                    attempt: 1,
                    next_attempt_at: ts(expected_next),
                }],
                "retry_after {retry_after:?} jitter {jitter}"
            );
        }
        // Mốc hẹn bằng đúng hạn tuổi giao thì hẹn được, qua một
        // giây thì Expired — cả jitter dương lẫn âm chạm biên.
        // Exact-retry Expired cùng jitter là AlreadyApplied, đổi
        // jitter là xung đột; bản ghi Expired dựng lại được.
        for (max_age, jitter, expired) in [
            (72_i64, 12_i64, false),
            (71, 12, true),
            (48, -12, false),
            (47, -12, true),
        ] {
            let mut delivery = delivery_with_policy(NotificationDeliveryPolicy {
                max_delivery_age_seconds: max_age,
                ..cto
            });
            applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
            let effects = applied_effects(
                fail(
                    &mut delivery,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    jitter,
                    OCC,
                )
                .unwrap(),
            );
            assert_eq!(
                effects,
                if expired {
                    vec![NotificationDeliveryEffect::NotificationExpired { attempts_done: 1 }]
                } else {
                    vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                        attempt: 1,
                        next_attempt_at: ts(OCC + max_age),
                    }]
                },
                "max_age {max_age} jitter {jitter}"
            );
            let _ = rehydrate_ok(&delivery, OCC);
            if expired {
                assert_eq!(
                    fail(
                        &mut delivery,
                        201,
                        300,
                        NotificationFailureClass::TransientProvider,
                        jitter,
                        OCC,
                    )
                    .unwrap(),
                    NotificationDeliveryOutcome::AlreadyApplied
                );
                assert_eq!(
                    fail(
                        &mut delivery,
                        201,
                        300,
                        NotificationFailureClass::TransientProvider,
                        -jitter,
                        OCC,
                    )
                    .unwrap_err(),
                    NotificationDeliveryError::OperationConflict
                );
            }
        }
        // Rehydrate: sửa mốc hẹn ±1 quanh lịch jitter dương chạm
        // biên (state + fingerprint nhất quán) đều bất khả thi.
        let mut scheduled = delivery_with_policy(cto);
        applied_effects(claim_still(&mut scheduled, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut scheduled,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                12,
                OCC,
            )
            .unwrap(),
        );
        for delta in [-1_i64, 1] {
            let mut record = scheduled.to_record();
            if let NotificationDeliveryState::RetryScheduled {
                next_attempt_at, ..
            } = &mut record.state
            {
                *next_attempt_at = ts(OCC + 72 + delta);
            }
            if let Some(NotificationOperationFingerprint::RecordOutcome {
                next_attempt_at, ..
            }) = &mut record.last_operation
            {
                *next_attempt_at = Some(ts(OCC + 72 + delta));
            }
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding_of(&scheduled), ts(OCC))
                    .unwrap_err(),
                NotificationDeliveryError::InvalidRecord,
                "delta {delta}"
            );
        }
        // Lần thử 7 theo CTO: backoff 60*2^6 = 3_840, bound 768;
        // ±769 chối, +768 hẹn vượt backoff đúng bound, không clamp.
        let mut late_attempt = delivery_with_policy(cto);
        let mut now = OCC;
        for attempt in 1..7_u128 {
            applied_effects(
                claim_still(&mut late_attempt, 200 + attempt, 300 + attempt, now).unwrap(),
            );
            applied_effects(
                fail(
                    &mut late_attempt,
                    210 + attempt,
                    300 + attempt,
                    NotificationFailureClass::TransientProvider,
                    0,
                    now,
                )
                .unwrap(),
            );
            now += 60_i64 << (attempt - 1);
        }
        applied_effects(claim_still(&mut late_attempt, 220, 320, now).unwrap());
        for bad_jitter in [-769_i64, 769] {
            assert_eq!(
                fail(
                    &mut late_attempt,
                    221,
                    320,
                    NotificationFailureClass::TransientProvider,
                    bad_jitter,
                    now,
                )
                .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
        }
        assert_eq!(
            applied_effects(
                fail(
                    &mut late_attempt,
                    221,
                    320,
                    NotificationFailureClass::TransientProvider,
                    768,
                    now,
                )
                .unwrap(),
            ),
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 7,
                next_attempt_at: ts(now + 3_840 + 768),
            }]
        );
        // Tràn mốc hẹn + hạn tuổi giao cũng tràn: Overflow
        // fail-closed, không mutate/không tiêu hao định danh —
        // cùng định danh ghi lại kết cục thường vẫn được.
        let near_max = i64::MAX - 100;
        let mut overflow = delivery_with_policy_at(cto, near_max);
        applied_effects(claim_still(&mut overflow, 200, 300, near_max).unwrap());
        assert_eq!(
            fail(
                &mut overflow,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(i64::MAX),
                },
                12,
                near_max,
            )
            .unwrap_err(),
            NotificationDeliveryError::Overflow
        );
        assert_eq!(overflow.generation(), 2);
        assert_eq!(
            applied_effects(
                fail(
                    &mut overflow,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    0,
                    near_max,
                )
                .unwrap(),
            ),
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 1,
                next_attempt_at: ts(near_max + 60),
            }]
        );
    }

    #[test]
    fn enrollment_rate_limit_warning_matrix_push_primary_email_security() {
        let source = NotificationSource::DeviceRegistry(
            DeviceOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
        );
        let kind = NotificationKind::Device(DeviceNotificationKind::EnrollmentRateLimitWarning {
            device_id: device(9),
            primary_device_id: device(2),
        });
        let account_context = NotificationContext::Account(account(1));
        // Push đúng máy chính + email đúng tài khoản đều được, ưu
        // tiên Security, lớp còn đủ điều kiện.
        for recipient in [
            NotificationRecipient::PushDevice {
                account_id: account(1),
                device_id: device(2),
            },
            email_recipient(),
        ] {
            let mut delivery = create_ok(source, kind.clone(), recipient, account_context);
            assert_eq!(delivery.priority(), NotificationPriority::Security);
            let effects = applied_effects(
                claim_as(
                    &mut delivery,
                    200,
                    300,
                    NotificationEligibilityClass::RecipientStillEligible,
                    OCC,
                )
                .unwrap(),
            );
            assert!(matches!(
                effects[0],
                NotificationDeliveryEffect::Dispatch {
                    priority: NotificationPriority::Security,
                    ..
                }
            ));
        }
        // Push máy phụ/máy vừa đăng ký, email tài khoản khác, ngữ
        // cảnh tài khoản khác, hai máy chủ thể trùng nhau đều lệch.
        for (bad_kind, recipient, context) in [
            (
                kind.clone(),
                NotificationRecipient::PushDevice {
                    account_id: account(1),
                    device_id: device(3),
                },
                account_context,
            ),
            (
                kind.clone(),
                NotificationRecipient::PushDevice {
                    account_id: account(1),
                    device_id: device(9),
                },
                account_context,
            ),
            (
                kind.clone(),
                NotificationRecipient::EmailIdentity {
                    account_id: account(2),
                    email_identity_id: email_identity(4),
                },
                account_context,
            ),
            (
                kind.clone(),
                NotificationRecipient::PushDevice {
                    account_id: account(1),
                    device_id: device(2),
                },
                NotificationContext::Account(account(2)),
            ),
            (
                NotificationKind::Device(DeviceNotificationKind::EnrollmentRateLimitWarning {
                    device_id: device(2),
                    primary_device_id: device(2),
                }),
                NotificationRecipient::PushDevice {
                    account_id: account(1),
                    device_id: device(2),
                },
                account_context,
            ),
        ] {
            assert_eq!(
                NotificationDelivery::create(
                    assertion(source, bad_kind, recipient, context),
                    ts(OCC),
                )
                .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
        }
    }

    #[test]
    fn permanent_dead_letters_immediately_and_unreachable_suppresses_with_token_effect() {
        let mut permanent = default_delivery();
        applied_effects(claim_still(&mut permanent, 200, 300, OCC).unwrap());
        let effects = applied_effects(
            fail(
                &mut permanent,
                201,
                300,
                NotificationFailureClass::PermanentProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![
                NotificationDeliveryEffect::NotificationDeadLettered {
                    attempts: 1,
                    last_failure: NotificationFailureClass::PermanentProvider,
                },
                NotificationDeliveryEffect::AlertOperations {
                    attempts: 1,
                    last_failure: NotificationFailureClass::PermanentProvider,
                },
            ]
        );

        // Push không tới được: ức chế rồi vô hiệu token đúng
        // thiết bị/lần thử.
        let mut push = default_delivery();
        applied_effects(claim_still(&mut push, 200, 300, OCC).unwrap());
        let effects = applied_effects(
            fail(
                &mut push,
                201,
                300,
                NotificationFailureClass::RecipientUnreachable,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![
                NotificationDeliveryEffect::NotificationSuppressed {
                    reason: NotificationSuppressionReason::RecipientUnreachable,
                },
                NotificationDeliveryEffect::InvalidatePushToken {
                    account_id: account(1),
                    device_id: device(2),
                    attempt: 1,
                },
            ]
        );
        // Email không tới được: không hiệu ứng token.
        let mut email = create_ok(
            lifecycle_source(),
            lifecycle_kind(),
            email_recipient(),
            NotificationContext::Space(space(3)),
        );
        applied_effects(claim_still(&mut email, 200, 300, OCC).unwrap());
        let effects = applied_effects(
            fail(
                &mut email,
                201,
                300,
                NotificationFailureClass::RecipientUnreachable,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(effects.len(), 1);
    }

    #[test]
    fn suppression_reasons_match_recipient_kind_and_class() {
        // Lý do hợp lệ từng dạng.
        let valid: Vec<(NotificationDelivery, NotificationSuppressionReason)> = vec![
            (
                default_delivery(),
                NotificationSuppressionReason::AccountClosed,
            ),
            (
                default_delivery(),
                NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
            ),
            (
                default_delivery(),
                NotificationSuppressionReason::PushTokenMissing,
            ),
            (
                default_delivery(),
                NotificationSuppressionReason::NoLongerSpaceMember,
            ),
            (
                create_ok(
                    lifecycle_source(),
                    lifecycle_kind(),
                    email_recipient(),
                    NotificationContext::Space(space(3)),
                ),
                NotificationSuppressionReason::EmailIdentitySuperseded,
            ),
        ];
        for (mut delivery, reason) in valid {
            let effects = applied_effects(
                delivery
                    .suppress(operation_id(200), reason, ts(OCC))
                    .unwrap(),
            );
            assert_eq!(
                effects,
                vec![NotificationDeliveryEffect::NotificationSuppressed { reason }]
            );
            // Thử lại exact ức chế là AlreadyApplied; khác lý do là
            // xung đột.
            assert_eq!(
                delivery
                    .suppress(operation_id(200), reason, ts(OCC))
                    .unwrap(),
                NotificationDeliveryOutcome::AlreadyApplied
            );
        }
        // Lý do sai dạng/lớp bị chối không mutate.
        let former = || {
            create_ok(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwner,
                    kind: LifecycleEventKind::TransferCommitted,
                },
                push_recipient(),
                NotificationContext::Space(space(3)),
            )
        };
        let invalid: Vec<(NotificationDelivery, NotificationSuppressionReason)> = vec![
            (
                create_ok(
                    lifecycle_source(),
                    lifecycle_kind(),
                    email_recipient(),
                    NotificationContext::Space(space(3)),
                ),
                NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
            ),
            (
                create_ok(
                    lifecycle_source(),
                    lifecycle_kind(),
                    email_recipient(),
                    NotificationContext::Space(space(3)),
                ),
                NotificationSuppressionReason::PushTokenMissing,
            ),
            (
                default_delivery(),
                NotificationSuppressionReason::EmailIdentitySuperseded,
            ),
            (former(), NotificationSuppressionReason::AccountClosed),
            (former(), NotificationSuppressionReason::NoLongerSpaceMember),
            (
                create_ok(
                    NotificationSource::DeviceRegistry(
                        DeviceOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                    ),
                    NotificationKind::Device(DeviceNotificationKind::Enrolled {
                        device_id: device(12),
                    }),
                    push_recipient(),
                    NotificationContext::Account(account(1)),
                ),
                NotificationSuppressionReason::NoLongerSpaceMember,
            ),
            (
                default_delivery(),
                NotificationSuppressionReason::RecipientUnreachable,
            ),
        ];
        for (mut delivery, reason) in invalid {
            assert_eq!(
                delivery
                    .suppress(operation_id(200), reason, ts(OCC))
                    .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
            assert_eq!(delivery.generation(), 1);
        }
        // Ức chế bản ghi đang claim: kết cục claim đó ghi sau bị chối.
        let mut claimed = default_delivery();
        applied_effects(claim_still(&mut claimed, 200, 300, OCC).unwrap());
        applied_effects(
            claimed
                .suppress(
                    operation_id(201),
                    NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                    ts(OCC + 1),
                )
                .unwrap(),
        );
        assert_eq!(
            claimed.state(),
            NotificationDeliveryState::Suppressed {
                reason: NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                attempts_done: 1,
                suppressed_at: ts(OCC + 1),
            }
        );
        assert_eq!(
            claimed
                .record_outcome(
                    operation_id(202),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 2),
                )
                .unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
    }

    #[test]
    fn observe_time_each_state_and_nochange_reuses_operation_id() {
        // Pending chưa quá tuổi: NoChange không tiêu hao định danh.
        let mut pending = default_delivery();
        assert_eq!(
            pending
                .observe_time(operation_id(200), ts(OCC + 1_000))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(
            pending
                .observe_time(operation_id(200), ts(OCC + 1_001))
                .unwrap(),
        );
        // Thử lại exact observe là AlreadyApplied, khác now xung đột.
        assert_eq!(
            pending
                .observe_time(operation_id(200), ts(OCC + 1_001))
                .unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        assert_eq!(
            pending
                .observe_time(operation_id(200), ts(OCC + 1_002))
                .unwrap_err(),
            NotificationDeliveryError::OperationConflict
        );
        // RetryScheduled quá tuổi -> Expired giữ attempts_done.
        let mut retry = default_delivery();
        applied_effects(claim_still(&mut retry, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut retry,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            retry
                .observe_time(operation_id(202), ts(OCC + 1_000))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(
            retry
                .observe_time(operation_id(202), ts(OCC + 1_001))
                .unwrap(),
        );
        assert_eq!(
            retry.state(),
            NotificationDeliveryState::Expired {
                attempts_done: 1,
                expired_at: ts(OCC + 1_001),
            }
        );
        // Claimed chưa hết hạn claim dù quá tuổi: NoChange, kết cục
        // muộn vẫn ghi được.
        let mut claimed = default_delivery();
        applied_effects(claim_still(&mut claimed, 200, 300, OCC + 950).unwrap());
        assert_eq!(
            claimed
                .observe_time(operation_id(201), ts(OCC + 1_001))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(
            claimed
                .record_outcome(
                    operation_id(202),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 1_002),
                )
                .unwrap(),
        );
        // Claimed hết hạn claim, chưa lần cuối, quá tuổi -> Expired.
        // Chưa quá tuổi thì NoChange (còn thu hồi claim được), không
        // tiêu hao định danh quan sát.
        let mut claimed_expired = default_delivery();
        applied_effects(claim_still(&mut claimed_expired, 200, 300, OCC).unwrap());
        assert_eq!(
            claimed_expired
                .observe_time(operation_id(201), ts(OCC + 101))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        // Claim thu hồi quá tuổi giao bị chối cấp claim mới; quan
        // sát bằng chính định danh NoChange trên hết hạn bản ghi.
        assert_eq!(
            claim_still(&mut claimed_expired, 202, 301, OCC + 1_001).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        applied_effects(
            claimed_expired
                .observe_time(operation_id(201), ts(OCC + 1_001))
                .unwrap(),
        );
        assert_eq!(
            claimed_expired.state(),
            NotificationDeliveryState::Expired {
                attempts_done: 1,
                expired_at: ts(OCC + 1_001),
            }
        );
        // Claimed hết hạn ở lần cuối -> DeadLetter + cảnh báo.
        let mut last = delivery_with_policy(NotificationDeliveryPolicy {
            max_attempts: 1,
            ..policy()
        });
        applied_effects(claim_still(&mut last, 200, 300, OCC).unwrap());
        assert_eq!(
            last.observe_time(operation_id(201), ts(OCC + 59)).unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        let effects = applied_effects(last.observe_time(operation_id(201), ts(OCC + 60)).unwrap());
        assert_eq!(effects.len(), 2);
        assert!(matches!(
            last.state(),
            NotificationDeliveryState::DeadLetter {
                attempts: 1,
                last_failure: NotificationFailureClass::ClaimExpiredUnknownOutcome,
                ..
            }
        ));
    }

    #[test]
    fn g4_security_mail_retention_starts_at_terminal_not_enqueue() {
        for delta in [-1, 0, 1] {
            let mut mail = g4_security_email();
            applied_effects(claim_still(&mut mail, 200, 300, OCC).unwrap());
            let terminal = OCC + 59;
            applied_effects(
                mail.record_outcome(
                    operation_id(201),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(terminal),
                )
                .unwrap(),
            );
            let now = terminal + 7_776_000 + delta;
            mail = rehydrate_ok(&mail, now);
            let before = mail.state();
            let generation = mail.generation();
            let result = mail.purge_terminal(operation_id(202), ts(now));
            if delta < 0 {
                assert_eq!(result, Ok(NotificationDeliveryOutcome::NoChange));
                assert_eq!(mail.state(), before);
                assert_eq!(mail.generation(), generation);
            } else {
                assert_eq!(
                    result,
                    Ok(NotificationDeliveryOutcome::Applied {
                        effects: vec![NotificationDeliveryEffect::NotificationRecordPurged]
                    })
                );
                mail = rehydrate_ok(&mail, now);
                assert_eq!(
                    mail.purge_terminal(operation_id(202), ts(now)),
                    Ok(NotificationDeliveryOutcome::AlreadyApplied)
                );
                assert_eq!(mail.generation(), generation + 1);
                assert_eq!(
                    mail.state(),
                    NotificationDeliveryState::Deleted {
                        attempts: 1,
                        terminal_at: ts(terminal),
                        terminal: NotificationTerminalSummary::Delivered
                    }
                );
            }
        }
    }

    #[test]
    fn purge_terminal_retention_boundary_tombstone_no_revive() {
        let mut delivery = default_delivery();
        // Chưa terminal bị chối.
        assert_eq!(
            delivery
                .purge_terminal(operation_id(200), ts(OCC))
                .unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        applied_effects(
            delivery
                .record_outcome(
                    operation_id(201),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 10),
                )
                .unwrap(),
        );
        // Biên retention từng giây: chưa tới là NoChange không tiêu
        // hao định danh, đúng mốc purge được bằng chính định danh đó.
        assert_eq!(
            delivery
                .purge_terminal(operation_id(202), ts(OCC + 509))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        let effects = applied_effects(
            delivery
                .purge_terminal(operation_id(202), ts(OCC + 510))
                .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationRecordPurged]
        );
        assert_eq!(
            delivery.state(),
            NotificationDeliveryState::Deleted {
                attempts: 1,
                terminal_at: ts(OCC + 10),
                terminal: NotificationTerminalSummary::Delivered,
            }
        );
        // Tombstone thử lại exact purge AlreadyApplied, khác now
        // xung đột, không hồi sinh qua claim/suppress/observe.
        assert_eq!(
            delivery
                .purge_terminal(operation_id(202), ts(OCC + 510))
                .unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        assert_eq!(
            delivery
                .purge_terminal(operation_id(202), ts(OCC + 511))
                .unwrap_err(),
            NotificationDeliveryError::OperationConflict
        );
        assert_eq!(
            claim_still(&mut delivery, 203, 301, OCC + 511).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        assert_eq!(
            delivery
                .observe_time(operation_id(204), ts(OCC + 511))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
    }

    #[test]
    fn operation_uuid_collisions_with_source_delivery_and_claim() {
        let mut delivery = default_delivery();
        // UUID thao tác trùng nguồn (100) / delivery (101).
        for colliding in [100_u128, 101] {
            assert_eq!(
                claim_still(&mut delivery, colliding, 300, OCC).unwrap_err(),
                NotificationDeliveryError::OperationConflict
            );
        }
        // UUID claim trùng nguồn/delivery/thao tác.
        for colliding_claim in [100_u128, 101, 200] {
            assert_eq!(
                claim_still(&mut delivery, 200, colliding_claim, OCC).unwrap_err(),
                NotificationDeliveryError::OperationConflict
            );
        }
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        // UUID thao tác trùng claim hiện hành.
        assert_eq!(
            delivery
                .record_outcome(
                    operation_id(300),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC),
                )
                .unwrap_err(),
            NotificationDeliveryError::OperationConflict
        );
        // Sau kết cục, UUID thao tác trùng claim thao tác cuối vẫn
        // xung đột; claim mới tái dùng claim cũ bị chối.
        applied_effects(
            fail(
                &mut delivery,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            claim_still(&mut delivery, 300, 301, OCC + 10).unwrap_err(),
            NotificationDeliveryError::OperationConflict
        );
        assert_eq!(
            claim_still(&mut delivery, 202, 300, OCC + 10).unwrap_err(),
            NotificationDeliveryError::OperationConflict
        );
        // Cùng UUID thao tác khác trục kết cục là xung đột.
        assert_eq!(
            fail(
                &mut delivery,
                201,
                300,
                NotificationFailureClass::UnknownOutcome,
                0,
                OCC,
            )
            .unwrap_err(),
            NotificationDeliveryError::OperationConflict
        );
    }

    #[test]
    fn exact_retry_at_generation_max_and_new_write_exhausted() {
        // `generation` cực đại: thử lại exact thao tác cuối vẫn
        // `AlreadyApplied` không cần tăng generation; thao tác mới
        // cần ghi bị `GenerationExhausted` không mutate.
        let mut delivery = default_delivery();
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        delivery.generation = u64::MAX;
        if let Some(NotificationOperationFingerprint::Claim {
            resulting_generation,
            ..
        }) = &mut delivery.last_operation
        {
            *resulting_generation = u64::MAX;
        }
        assert_eq!(
            claim_still(&mut delivery, 200, 300, OCC).unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        assert_eq!(
            delivery
                .record_outcome(
                    operation_id(201),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC),
                )
                .unwrap_err(),
            NotificationDeliveryError::GenerationExhausted
        );
        assert_eq!(delivery.generation(), u64::MAX);
        assert!(matches!(
            delivery.state(),
            NotificationDeliveryState::Claimed { attempt: 1, .. }
        ));
    }

    #[test]
    fn policy_snapshot_governs_schedule_and_binding_policy_mismatch() {
        // Lịch thử lại theo chính sách ảnh chụp lúc enqueue.
        let mut delivery = delivery_with_policy(NotificationDeliveryPolicy {
            initial_backoff_seconds: 42,
            max_backoff_seconds: 42,
            ..policy()
        });
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        let effects = applied_effects(
            fail(
                &mut delivery,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 1,
                next_attempt_at: ts(OCC + 42),
            }]
        );
        // Binding chính sách khác (cấu hình mới) không dựng lại được
        // bản ghi đang bay: đổi chính sách phải ghi lại bản ghi +
        // binding mới cùng giao dịch ở tầng gọi.
        let record = delivery.to_record();
        let mut binding = binding_of(&delivery);
        binding.policy = policy();
        assert_eq!(
            NotificationDelivery::rehydrate(record, binding, ts(OCC)).unwrap_err(),
            NotificationDeliveryError::SnapshotMismatch
        );
    }

    #[test]
    fn extreme_policy_overflow_fails_closed_without_mutation() {
        // Chính sách trong trần CTO nhưng mốc thời gian gần cực trị:
        // claim TTL tràn mốc hết hạn claim.
        let mut ttl_overflow = delivery_with_policy_at(policy(), i64::MAX - 1_000);
        assert_eq!(
            claim_still(&mut ttl_overflow, 200, 300, i64::MAX - 30).unwrap_err(),
            NotificationDeliveryError::Overflow
        );
        assert_eq!(ttl_overflow.generation(), 1);
        // Mốc hẹn thử lại tràn trong khi hạn tuổi giao cũng tràn
        // (occurred + tuổi giao trần không biểu diễn được) ->
        // Overflow không mutate.
        let mut backoff = delivery_with_policy_at(
            NotificationDeliveryPolicy {
                initial_backoff_seconds: 60,
                max_backoff_seconds: 21_600,
                jitter_percent: 20,
                max_delivery_age_seconds: 259_200,
                ..policy()
            },
            i64::MAX - 1_000,
        );
        applied_effects(claim_still(&mut backoff, 200, 300, i64::MAX - 1_000).unwrap());
        assert_eq!(
            fail(
                &mut backoff,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(i64::MAX),
                },
                // Backoff lần 1 là 60, bound 12; sàn retry-after
                // i64::MAX làm mốc hẹn tràn.
                12,
                i64::MAX - 1_000,
            )
            .unwrap_err(),
            NotificationDeliveryError::Overflow
        );
        assert_eq!(backoff.generation(), 2);
        assert!(matches!(
            backoff.state(),
            NotificationDeliveryState::Claimed { attempt: 1, .. }
        ));
    }

    fn binding_of(delivery: &NotificationDelivery) -> ExpectedNotificationDeliveryBinding {
        ExpectedNotificationDeliveryBinding {
            delivery_id: delivery.delivery_id(),
            source: delivery.source(),
            kind: delivery.kind().clone(),
            recipient: delivery.recipient(),
            context: delivery.context(),
            policy: delivery.policy(),
        }
    }

    fn rehydrate_ok(delivery: &NotificationDelivery, now: i64) -> NotificationDelivery {
        NotificationDelivery::rehydrate(delivery.to_record(), binding_of(delivery), ts(now))
            .unwrap()
    }

    #[test]
    fn rehydrate_continues_at_every_state() {
        // Pending -> claim.
        let pending = default_delivery();
        let mut restored = rehydrate_ok(&pending, OCC);
        applied_effects(claim_still(&mut restored, 200, 300, OCC).unwrap());
        // Claimed -> kết cục.
        let mut restored = rehydrate_ok(&restored, OCC);
        applied_effects(
            fail(
                &mut restored,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        // RetryScheduled -> claim lần 2.
        let mut restored = rehydrate_ok(&restored, OCC);
        applied_effects(claim_still(&mut restored, 202, 301, OCC + 10).unwrap());
        applied_effects(
            restored
                .record_outcome(
                    operation_id(203),
                    claim_id(301),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 10),
                )
                .unwrap(),
        );
        // Delivered -> purge.
        let mut restored = rehydrate_ok(&restored, OCC + 10);
        applied_effects(
            restored
                .purge_terminal(operation_id(204), ts(OCC + 510))
                .unwrap(),
        );
        // Deleted -> thử lại exact purge AlreadyApplied.
        let mut restored = rehydrate_ok(&restored, OCC + 510);
        assert_eq!(
            restored
                .purge_terminal(operation_id(204), ts(OCC + 510))
                .unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        // DeadLetter/Suppressed/Expired -> purge sau retention.
        let mut dead = default_delivery();
        applied_effects(claim_still(&mut dead, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut dead,
                201,
                300,
                NotificationFailureClass::PermanentProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        let mut dead = rehydrate_ok(&dead, OCC);
        applied_effects(
            dead.purge_terminal(operation_id(202), ts(OCC + 500))
                .unwrap(),
        );
        let mut suppressed = default_delivery();
        applied_effects(
            suppressed
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::AccountClosed,
                    ts(OCC),
                )
                .unwrap(),
        );
        let mut suppressed = rehydrate_ok(&suppressed, OCC);
        applied_effects(
            suppressed
                .purge_terminal(operation_id(201), ts(OCC + 500))
                .unwrap(),
        );
        let mut expired = default_delivery();
        applied_effects(
            expired
                .observe_time(operation_id(200), ts(OCC + 1_001))
                .unwrap(),
        );
        let mut expired = rehydrate_ok(&expired, OCC + 1_001);
        applied_effects(
            expired
                .purge_terminal(operation_id(201), ts(OCC + 1_501))
                .unwrap(),
        );
    }

    #[test]
    fn rehydrate_binding_mismatch_each_axis() {
        let delivery = default_delivery();
        let mutations: Vec<fn(&mut ExpectedNotificationDeliveryBinding)> = vec![
            |binding| binding.delivery_id = delivery_id(999),
            |binding| {
                binding.source = NotificationSource::Upload(
                    UploadOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                );
            },
            |binding| {
                binding.kind = NotificationKind::Lifecycle {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::DeleteRequested,
                };
            },
            |binding| binding.recipient = email_recipient(),
            |binding| binding.context = NotificationContext::Space(space(99)),
            |binding| binding.policy.max_attempts = 9,
        ];
        for mutate in mutations {
            let mut binding = binding_of(&delivery);
            mutate(&mut binding);
            assert_eq!(
                NotificationDelivery::rehydrate(delivery.to_record(), binding, ts(OCC))
                    .unwrap_err(),
                NotificationDeliveryError::SnapshotMismatch
            );
        }
    }

    #[test]
    fn rehydrate_rejects_infeasible_records() {
        // Helper: chế bản ghi từ một aggregate thật rồi sửa trường.
        fn rejected(
            delivery: &NotificationDelivery,
            now: i64,
            mutate: impl FnOnce(&mut NotificationDeliveryRecord),
        ) -> NotificationDeliveryError {
            let binding = binding_of(delivery);
            let mut record = delivery.to_record();
            mutate(&mut record);
            NotificationDelivery::rehydrate(record, binding, ts(now)).unwrap_err()
        }
        let invalid = NotificationDeliveryError::InvalidRecord;

        // Pending generation/next lệch.
        let pending = default_delivery();
        assert_eq!(
            rejected(&pending, OCC, |record| record.generation = 2),
            invalid
        );
        assert_eq!(
            rejected(&pending, OCC, |record| {
                record.state = NotificationDeliveryState::Pending {
                    next_attempt_at: ts(OCC + 1),
                };
            }),
            invalid
        );
        // Ma trận lệch nhất quán cả bản ghi + binding vẫn bất khả thi.
        let mut matrix_record = pending.to_record();
        matrix_record.recipient = NotificationRecipient::FormerOwnerEmail {
            account_id: account(1),
        };
        let mut matrix_binding = binding_of(&pending);
        matrix_binding.recipient = matrix_record.recipient;
        assert_eq!(
            NotificationDelivery::rehydrate(matrix_record, matrix_binding, ts(OCC)).unwrap_err(),
            invalid
        );
        // Chính sách không hợp lệ nhất quán là InvalidPolicy.
        let mut policy_record = pending.to_record();
        policy_record.policy.max_attempts = 0;
        let mut policy_binding = binding_of(&pending);
        policy_binding.policy.max_attempts = 0;
        assert_eq!(
            NotificationDelivery::rehydrate(policy_record, policy_binding, ts(OCC)).unwrap_err(),
            NotificationDeliveryError::InvalidPolicy
        );

        // Claimed: attempt vượt trần, generation sàn/trần, mốc giảm,
        // claim hết hạn lệch TTL, fingerprint generation lệch.
        let mut claimed = default_delivery();
        applied_effects(claim_still(&mut claimed, 200, 300, OCC).unwrap());
        assert_eq!(
            rejected(&claimed, OCC, |record| {
                if let NotificationDeliveryState::Claimed { attempt, .. } = &mut record.state {
                    *attempt = 4;
                }
            }),
            invalid
        );
        assert_eq!(
            rejected(&claimed, OCC, |record| {
                record.generation = 3;
                if let Some(NotificationOperationFingerprint::Claim {
                    resulting_generation,
                    ..
                }) = &mut record.last_operation
                {
                    *resulting_generation = 3;
                }
            }),
            invalid,
            "generation trần: claim lần 1 tối đa một lần ghi"
        );
        assert_eq!(
            rejected(&claimed, OCC, |record| {
                if let NotificationDeliveryState::Claimed {
                    claimed_at,
                    claim_expires_at,
                    ..
                } = &mut record.state
                {
                    *claimed_at = ts(OCC - 1);
                    *claim_expires_at = ts(OCC + 99);
                }
                if let Some(NotificationOperationFingerprint::Claim { now, .. }) =
                    &mut record.last_operation
                {
                    *now = ts(OCC - 1);
                }
            }),
            invalid,
            "mốc sự kiện giảm trước created_at"
        );
        assert_eq!(
            rejected(&claimed, OCC, |record| {
                if let NotificationDeliveryState::Claimed {
                    claim_expires_at, ..
                } = &mut record.state
                {
                    *claim_expires_at = ts(OCC + 99);
                }
            }),
            invalid
        );
        assert_eq!(
            rejected(&claimed, OCC, |record| {
                if let Some(NotificationOperationFingerprint::Claim {
                    resulting_generation,
                    ..
                }) = &mut record.last_operation
                {
                    *resulting_generation = 99;
                }
            }),
            invalid
        );
        // Generation sàn: claim lần 2 cần ít nhất hai lần ghi.
        assert_eq!(
            rejected(&claimed, OCC, |record| {
                if let NotificationDeliveryState::Claimed { attempt, .. } = &mut record.state {
                    *attempt = 2;
                }
                if let Some(NotificationOperationFingerprint::Claim {
                    attempt,
                    reclaimed_attempt,
                    ..
                }) = &mut record.last_operation
                {
                    *attempt = 2;
                    *reclaimed_attempt = Some(1);
                }
            }),
            invalid
        );
        // Định danh thao tác cuối trùng UUID nguồn.
        assert_eq!(
            rejected(&claimed, OCC, |record| {
                if let Some(NotificationOperationFingerprint::Claim { operation_id, .. }) =
                    &mut record.last_operation
                {
                    *operation_id =
                        NotificationOperationId::from_uuid(Uuid::from_u128(100)).unwrap();
                }
            }),
            invalid
        );
        // Khoảng generation exact theo đường fingerprint phân biệt
        // được: claim lần 2 qua thu hồi đúng hai lần ghi (claim +
        // thu hồi), qua retry đúng ba lần ghi (claim + kết cục +
        // claim); lệch một lần ghi theo cả hai hướng đều bất khả thi.
        let mut reclaimed = default_delivery();
        applied_effects(claim_still(&mut reclaimed, 200, 300, OCC).unwrap());
        applied_effects(claim_still(&mut reclaimed, 201, 301, OCC + 101).unwrap());
        assert_eq!(reclaimed.generation(), 3);
        assert_eq!(
            rejected(&reclaimed, OCC + 101, |record| {
                record.generation = 4;
                if let Some(NotificationOperationFingerprint::Claim {
                    resulting_generation,
                    ..
                }) = &mut record.last_operation
                {
                    *resulting_generation = 4;
                }
            }),
            invalid,
            "claim thu hồi lần 2 trần hai lần ghi"
        );
        let mut after_retry = default_delivery();
        applied_effects(claim_still(&mut after_retry, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut after_retry,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        applied_effects(claim_still(&mut after_retry, 202, 301, OCC + 10).unwrap());
        assert_eq!(after_retry.generation(), 4);
        assert_eq!(
            rejected(&after_retry, OCC + 10, |record| {
                record.generation = 3;
                if let Some(NotificationOperationFingerprint::Claim {
                    resulting_generation,
                    ..
                }) = &mut record.last_operation
                {
                    *resulting_generation = 3;
                }
            }),
            invalid,
            "claim sau retry lần 2 sàn ba lần ghi"
        );
        // Tombstone Suppressed do không tới được chỉ qua kết cục:
        // claim + kết cục + purge đúng ba lần ghi, trần không lỏng
        // theo đường ức chế trực tiếp.
        let mut unreachable = default_delivery();
        applied_effects(claim_still(&mut unreachable, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut unreachable,
                201,
                300,
                NotificationFailureClass::RecipientUnreachable,
                0,
                OCC,
            )
            .unwrap(),
        );
        applied_effects(
            unreachable
                .purge_terminal(operation_id(202), ts(OCC + 500))
                .unwrap(),
        );
        assert_eq!(unreachable.generation(), 4);
        assert_eq!(
            rejected(&unreachable, OCC + 500, |record| {
                record.generation = 5;
                if let Some(NotificationOperationFingerprint::PurgeTerminal {
                    resulting_generation,
                    ..
                }) = &mut record.last_operation
                {
                    *resulting_generation = 5;
                }
            }),
            invalid,
            "tombstone không tới được trần ba lần ghi"
        );

        // RetryScheduled: lịch backoff lệch một giây / attempts_done
        // bằng trần.
        let mut retry = default_delivery();
        applied_effects(claim_still(&mut retry, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut retry,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            rejected(&retry, OCC, |record| {
                if let NotificationDeliveryState::RetryScheduled {
                    next_attempt_at, ..
                } = &mut record.state
                {
                    *next_attempt_at = ts(OCC + 11);
                }
            }),
            invalid
        );
        assert_eq!(
            rejected(&retry, OCC, |record| {
                if let Some(NotificationOperationFingerprint::RecordOutcome {
                    applied_backoff_seconds,
                    ..
                }) = &mut record.last_operation
                {
                    *applied_backoff_seconds = Some(11);
                }
            }),
            invalid
        );

        // DeadLetter do transient chưa cạn lần thử bất khả thi.
        let mut dead = default_delivery();
        applied_effects(claim_still(&mut dead, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut dead,
                201,
                300,
                NotificationFailureClass::PermanentProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            rejected(&dead, OCC, |record| {
                if let NotificationDeliveryState::DeadLetter { last_failure, .. } =
                    &mut record.state
                {
                    *last_failure = NotificationFailureClass::TransientProvider;
                }
                if let Some(NotificationOperationFingerprint::RecordOutcome { outcome, .. }) =
                    &mut record.last_operation
                {
                    *outcome = NotificationAttemptOutcome::Failed(
                        NotificationFailureClass::TransientProvider,
                    );
                }
            }),
            invalid
        );
        // Terminal còn fingerprint claim sống bất khả thi.
        assert_eq!(
            rejected(&dead, OCC, |record| {
                record.last_operation = Some(NotificationOperationFingerprint::Claim {
                    operation_id: operation_id(201),
                    claim_id: claim_id(300),
                    eligibility_class: NotificationEligibilityClass::RecipientStillEligible,
                    observed_at: ts(OCC),
                    now: ts(OCC),
                    attempt: 1,
                    claim_expires_at: Some(ts(OCC + 100)),
                    reclaimed_attempt: None,
                    resulting_generation: record.generation,
                });
            }),
            invalid
        );

        // Suppressed lý do sai dạng người nhận.
        let mut suppressed = default_delivery();
        applied_effects(
            suppressed
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::AccountClosed,
                    ts(OCC),
                )
                .unwrap(),
        );
        assert_eq!(
            rejected(&suppressed, OCC, |record| {
                if let NotificationDeliveryState::Suppressed { reason, .. } = &mut record.state {
                    *reason = NotificationSuppressionReason::EmailIdentitySuperseded;
                }
                if let Some(NotificationOperationFingerprint::Suppress { reason, .. }) =
                    &mut record.last_operation
                {
                    *reason = NotificationSuppressionReason::EmailIdentitySuperseded;
                }
            }),
            invalid
        );
        // Tombstone thao tác cuối không phải purge / purge chưa hết
        // retention.
        assert_eq!(
            rejected(&suppressed, OCC, |record| {
                record.state = NotificationDeliveryState::Deleted {
                    attempts: 0,
                    terminal_at: ts(OCC),
                    terminal: NotificationTerminalSummary::Suppressed {
                        reason: NotificationSuppressionReason::AccountClosed,
                    },
                };
            }),
            invalid
        );
        let mut purged = suppressed;
        applied_effects(
            purged
                .purge_terminal(operation_id(201), ts(OCC + 500))
                .unwrap(),
        );
        assert_eq!(
            rejected(&purged, OCC + 500, |record| {
                if let Some(NotificationOperationFingerprint::PurgeTerminal { now, .. }) =
                    &mut record.last_operation
                {
                    *now = ts(OCC + 499);
                }
            }),
            invalid,
            "purge trước retention bất khả thi"
        );
        // Expired attempts_done bằng trần qua observe bất khả thi.
        let mut expired = default_delivery();
        applied_effects(
            expired
                .observe_time(operation_id(200), ts(OCC + 1_001))
                .unwrap(),
        );
        assert_eq!(
            rejected(&expired, OCC + 1_001, |record| {
                if let NotificationDeliveryState::Expired { attempts_done, .. } = &mut record.state
                {
                    *attempts_done = 3;
                }
                if let Some(NotificationOperationFingerprint::ObserveTime {
                    attempts_done, ..
                }) = &mut record.last_operation
                {
                    *attempts_done = 3;
                }
            }),
            invalid
        );
    }

    #[test]
    fn security_poc_superseded_suppression_cannot_kill_former_recipient_notice() {
        // Email cũ là danh tính đã bị thay theo cấu trúc: ức chế
        // `EmailIdentitySuperseded` lên thông báo cựu người nhận sẽ
        // giết đúng thông báo bảo mật cố ý gửi email cũ/chủ cũ.
        let former_email_cases = [
            create_ok(
                NotificationSource::EmailChange(
                    EmailChangeOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                ),
                NotificationKind::EmailChange(
                    EmailChangeNotificationDeliveryKind::OldEmailAddress {
                        kind: EmailKind::ChangeCompleted,
                    },
                ),
                email_recipient(),
                NotificationContext::Account(account(1)),
            ),
            create_ok(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwner,
                    kind: LifecycleEventKind::SourceDeletionConfirmed,
                },
                email_recipient(),
                NotificationContext::Space(space(3)),
            ),
            create_ok(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwner,
                    kind: LifecycleEventKind::TransferCommitted,
                },
                email_recipient(),
                NotificationContext::Space(space(3)),
            ),
        ];
        for mut delivery in former_email_cases {
            assert_eq!(
                delivery
                    .suppress(
                        operation_id(200),
                        NotificationSuppressionReason::EmailIdentitySuperseded,
                        ts(OCC),
                    )
                    .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
            assert_eq!(delivery.generation(), 1);
            // Vẫn claim được ở lớp cựu người nhận sau lần ức chế bị
            // chối: thông báo bảo mật không bị giết.
            let effects = applied_effects(
                claim_as(
                    &mut delivery,
                    201,
                    300,
                    NotificationEligibilityClass::FormerRecipientNotice,
                    OCC,
                )
                .unwrap(),
            );
            assert!(matches!(
                effects[0],
                NotificationDeliveryEffect::Dispatch { attempt: 1, .. }
            ));
        }
        // Đối chứng: lớp còn đủ điều kiện vẫn ức chế được vì danh
        // tính bị thay.
        let mut current = create_ok(
            lifecycle_source(),
            lifecycle_kind(),
            email_recipient(),
            NotificationContext::Space(space(3)),
        );
        applied_effects(
            current
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::EmailIdentitySuperseded,
                    ts(OCC),
                )
                .unwrap(),
        );
    }

    #[test]
    fn security_poc_counterpart_recipient_cannot_be_changers_new_identity() {
        // `to` là danh tính email mới của tài khoản đã đổi (ngữ
        // cảnh); người nhận phía còn lại mang đúng danh tính đó là
        // bộ ba bất khả thi và sẽ gửi thông báo về chính người đổi
        // thay vì phía còn lại.
        let kind = NotificationKind::EmailChange(
            EmailChangeNotificationDeliveryKind::SpaceCounterpartsEmailDisplayChanged {
                to: email_identity(9),
            },
        );
        let source = NotificationSource::EmailChange(
            EmailChangeOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
        );
        assert_eq!(
            NotificationDelivery::create(
                assertion(
                    source,
                    kind.clone(),
                    NotificationRecipient::EmailIdentity {
                        account_id: account(2),
                        email_identity_id: email_identity(9),
                    },
                    NotificationContext::Account(account(1)),
                ),
                ts(OCC),
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        // Đối chứng: danh tính khác của phía còn lại hợp lệ.
        create_ok(
            source,
            kind,
            NotificationRecipient::EmailIdentity {
                account_id: account(2),
                email_identity_id: email_identity(10),
            },
            NotificationContext::Account(account(1)),
        );
    }

    #[test]
    fn security_poc_rehydrate_rejects_time_infeasible_attempt_history() {
        // Chính sách test: backoff đầu 10s, TTL claim 60s. Tới lần
        // thử 3 cần ít nhất hai khoảng cách lần thử, mỗi khoảng
        // >= min(TTL+1, backoff đầu) = 10s, nên claim/kết cục lần 3
        // tại đúng mốc tạo là lịch sử bất khả thi dù generation và
        // fingerprint tự nhất quán.
        let mut claimed = default_delivery();
        applied_effects(claim_still(&mut claimed, 200, 300, OCC).unwrap());
        let binding = binding_of(&claimed);
        let mut record = claimed.to_record();
        record.generation = 5;
        record.state = NotificationDeliveryState::Claimed {
            attempt: 3,
            claim_id: claim_id(300),
            claimed_at: ts(OCC),
            claim_expires_at: ts(OCC + 100),
        };
        record.last_operation = Some(NotificationOperationFingerprint::Claim {
            operation_id: operation_id(200),
            claim_id: claim_id(300),
            eligibility_class: NotificationEligibilityClass::RecipientStillEligible,
            observed_at: ts(OCC),
            now: ts(OCC),
            attempt: 3,
            claim_expires_at: Some(ts(OCC + 100)),
            reclaimed_attempt: None,
            resulting_generation: 5,
        });
        assert_eq!(
            NotificationDelivery::rehydrate(record, binding, ts(OCC)).unwrap_err(),
            NotificationDeliveryError::InvalidRecord
        );

        // Delivered lần thử 3 tại mốc tạo cũng bất khả thi.
        let binding = binding_of(&claimed);
        let mut record = claimed.to_record();
        record.generation = 5;
        record.state = NotificationDeliveryState::Delivered {
            attempts: 3,
            delivered_at: ts(OCC),
        };
        record.last_operation = Some(NotificationOperationFingerprint::RecordOutcome {
            operation_id: operation_id(200),
            claim_id: claim_id(300),
            outcome: NotificationAttemptOutcome::Delivered,
            jitter_seconds: 0,
            now: ts(OCC),
            attempt: 3,
            applied_backoff_seconds: None,
            next_attempt_at: None,
            resulting_generation: 5,
        });
        assert_eq!(
            NotificationDelivery::rehydrate(record, binding, ts(OCC)).unwrap_err(),
            NotificationDeliveryError::InvalidRecord
        );

        // Đối chứng: claim lần 3 sau retry tại OCC+30 (backoff lần
        // 1 là 10s + lần 2 là 20s) dựng lại được; OCC+20 vẫn sớm
        // hơn lịch retry exact nên bất khả thi.
        let binding = binding_of(&claimed);
        let mut record = claimed.to_record();
        record.generation = 5;
        record.state = NotificationDeliveryState::Claimed {
            attempt: 3,
            claim_id: claim_id(300),
            claimed_at: ts(OCC + 20),
            claim_expires_at: ts(OCC + 120),
        };
        record.last_operation = Some(NotificationOperationFingerprint::Claim {
            operation_id: operation_id(200),
            claim_id: claim_id(300),
            eligibility_class: NotificationEligibilityClass::RecipientStillEligible,
            observed_at: ts(OCC + 20),
            now: ts(OCC + 20),
            attempt: 3,
            claim_expires_at: Some(ts(OCC + 80)),
            reclaimed_attempt: None,
            resulting_generation: 5,
        });
        assert_eq!(
            NotificationDelivery::rehydrate(record, binding, ts(OCC + 20)).unwrap_err(),
            NotificationDeliveryError::InvalidRecord
        );
        let binding = binding_of(&claimed);
        let mut record = claimed.to_record();
        record.generation = 5;
        record.state = NotificationDeliveryState::Claimed {
            attempt: 3,
            claim_id: claim_id(300),
            claimed_at: ts(OCC + 30),
            claim_expires_at: ts(OCC + 90),
        };
        record.last_operation = Some(NotificationOperationFingerprint::Claim {
            operation_id: operation_id(200),
            claim_id: claim_id(300),
            eligibility_class: NotificationEligibilityClass::RecipientStillEligible,
            observed_at: ts(OCC + 30),
            now: ts(OCC + 30),
            attempt: 3,
            claim_expires_at: Some(ts(OCC + 90)),
            reclaimed_attempt: None,
            resulting_generation: 5,
        });
        NotificationDelivery::rehydrate(record, binding, ts(OCC + 30)).unwrap();
    }

    #[test]
    fn security_poc_closure_undeleted_distinct_check_scales() {
        // Danh sách chưa xóa lớn (nhiều space) phải kiểm trùng
        // tuyến tính/log, không bậc hai: 60k phần tử phân biệt tạo
        // được, trùng ở cuối vẫn bị chối.
        let source = NotificationSource::AccountClosure(
            AccountClosureOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
        );
        let recipient = NotificationRecipient::RetainedClosureContact {
            account_id: account(1),
            closure_id: AccountClosureId::from_uuid(Uuid::from_u128(7)).unwrap(),
        };
        let undeleted: Vec<ObligationRef> = (1..=60_000u128)
            .map(|n| ObligationRef::OwnedSpace(space(n + 1_000_000)))
            .collect();
        create_ok(
            source,
            NotificationKind::ClosureResultEmail {
                outcome: DeletionTaskOutcome::SomeObjectsUndeleted,
                undeleted: undeleted.clone(),
            },
            recipient,
            NotificationContext::Account(account(1)),
        );
        let mut duplicated = undeleted;
        duplicated.push(ObligationRef::OwnedSpace(space(1_000_001)));
        assert_eq!(
            NotificationDelivery::create(
                assertion(
                    source,
                    NotificationKind::ClosureResultEmail {
                        outcome: DeletionTaskOutcome::SomeObjectsUndeleted,
                        undeleted: duplicated,
                    },
                    recipient,
                    NotificationContext::Account(account(1)),
                ),
                ts(OCC),
            )
            .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
    }

    // ---- QA biên độc lập (Tester/QA): ma trận trạng thái x thao
    // tác, biên từng giây, chuỗi dài, cực trị tràn, tombstone mọi
    // tóm tắt, rehydrate chế theo đường fingerprint, đối xứng
    // retry/conflict, ưu tiên/kênh/lớp ức chế. ----

    #[test]
    fn qa_state_operation_matrix_live_terminal_tombstone() {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum Expect {
            Applied,
            NoChange,
            Invalid,
        }
        use Expect::{Applied, Invalid, NoChange};
        fn pending() -> (NotificationDelivery, i64) {
            (default_delivery(), OCC)
        }
        fn claimed() -> (NotificationDelivery, i64) {
            let mut delivery = default_delivery();
            applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
            (delivery, OCC)
        }
        fn retry_not_due() -> (NotificationDelivery, i64) {
            let mut delivery = default_delivery();
            applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
            applied_effects(
                fail(
                    &mut delivery,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    0,
                    OCC,
                )
                .unwrap(),
            );
            (delivery, OCC)
        }
        fn delivered() -> (NotificationDelivery, i64) {
            let mut delivery = default_delivery();
            applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
            applied_effects(
                delivery
                    .record_outcome(
                        operation_id(201),
                        claim_id(300),
                        NotificationAttemptOutcome::Delivered,
                        0,
                        ts(OCC),
                    )
                    .unwrap(),
            );
            (delivery, OCC)
        }
        fn dead() -> (NotificationDelivery, i64) {
            let mut delivery = default_delivery();
            applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
            applied_effects(
                fail(
                    &mut delivery,
                    201,
                    300,
                    NotificationFailureClass::PermanentProvider,
                    0,
                    OCC,
                )
                .unwrap(),
            );
            (delivery, OCC)
        }
        fn suppressed() -> (NotificationDelivery, i64) {
            let mut delivery = default_delivery();
            applied_effects(
                delivery
                    .suppress(
                        operation_id(200),
                        NotificationSuppressionReason::AccountClosed,
                        ts(OCC),
                    )
                    .unwrap(),
            );
            (delivery, OCC)
        }
        fn expired() -> (NotificationDelivery, i64) {
            let mut delivery = default_delivery();
            applied_effects(
                delivery
                    .observe_time(operation_id(200), ts(OCC + 1_001))
                    .unwrap(),
            );
            (delivery, OCC + 1_001)
        }
        fn deleted() -> (NotificationDelivery, i64) {
            let (mut delivery, _) = delivered();
            applied_effects(
                delivery
                    .purge_terminal(operation_id(202), ts(OCC + 500))
                    .unwrap(),
            );
            (delivery, OCC + 500)
        }
        // Mỗi hàng: claim mới, ghi kết cục claim 300, ức chế hợp lệ,
        // quan sát tại now, purge tại now, purge tại now+500.
        type MatrixRow = (fn() -> (NotificationDelivery, i64), [Expect; 6]);
        let rows: Vec<MatrixRow> = vec![
            (
                pending,
                [Applied, Invalid, Applied, NoChange, Invalid, Invalid],
            ),
            (
                claimed,
                [Invalid, Applied, Applied, NoChange, Invalid, Invalid],
            ),
            (
                retry_not_due,
                [NoChange, Invalid, Applied, NoChange, Invalid, Invalid],
            ),
            (
                delivered,
                [Invalid, Invalid, Invalid, NoChange, NoChange, Applied],
            ),
            (
                dead,
                [Invalid, Invalid, Invalid, NoChange, NoChange, Applied],
            ),
            (
                suppressed,
                [Invalid, Invalid, Invalid, NoChange, NoChange, Applied],
            ),
            (
                expired,
                [Invalid, Invalid, Invalid, NoChange, NoChange, Applied],
            ),
            (
                deleted,
                [Invalid, Invalid, Invalid, NoChange, Invalid, Invalid],
            ),
        ];
        for (build, expects) in rows {
            for (cell, expect) in expects.into_iter().enumerate() {
                let (mut delivery, now) = build();
                let generation = delivery.generation();
                let state = delivery.state();
                let result = match cell {
                    0 => claim_still(&mut delivery, 900, 901, now),
                    1 => delivery.record_outcome(
                        operation_id(900),
                        claim_id(300),
                        NotificationAttemptOutcome::Delivered,
                        0,
                        ts(now),
                    ),
                    2 => delivery.suppress(
                        operation_id(900),
                        NotificationSuppressionReason::AccountClosed,
                        ts(now),
                    ),
                    3 => delivery.observe_time(operation_id(900), ts(now)),
                    4 => delivery.purge_terminal(operation_id(900), ts(now)),
                    _ => delivery.purge_terminal(operation_id(900), ts(now + 500)),
                };
                match expect {
                    Applied => {
                        let effects = applied_effects(result.unwrap());
                        assert_eq!(effects.len(), 1, "cell {cell}");
                        assert_eq!(delivery.generation(), generation + 1, "cell {cell}");
                    }
                    NoChange => {
                        assert_eq!(result.unwrap(), NotificationDeliveryOutcome::NoChange);
                        assert_eq!(delivery.generation(), generation, "cell {cell}");
                        assert_eq!(delivery.state(), state, "cell {cell}");
                    }
                    Invalid => {
                        assert_eq!(
                            result.unwrap_err(),
                            NotificationDeliveryError::InvalidState,
                            "cell {cell}"
                        );
                        assert_eq!(delivery.generation(), generation, "cell {cell}");
                        assert_eq!(delivery.state(), state, "cell {cell}");
                    }
                }
            }
        }
        // Retry đến hạn đúng giây claim được (ô còn thiếu của hàng
        // RetryScheduled); claim còn sống trước giây hết hạn;
        // đúng mốc thu hồi.
        let (mut retry, _) = retry_not_due();
        assert_eq!(
            claim_still(&mut retry, 900, 901, OCC + 9).unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(claim_still(&mut retry, 900, 901, OCC + 10).unwrap());
        let (mut claimed_live, _) = claimed();
        assert_eq!(
            claim_still(&mut claimed_live, 900, 901, OCC + 59).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        let effects = applied_effects(claim_still(&mut claimed_live, 900, 901, OCC + 60).unwrap());
        assert!(matches!(
            effects[0],
            NotificationDeliveryEffect::Dispatch { attempt: 2, .. }
        ));
    }

    #[test]
    fn qa_boundary_seconds_ttl_age_backoff_jitter_retry_after() {
        // Tuổi giao 1 giây: enqueue/claim/observe biên từng giây.
        let tiny_age = NotificationDeliveryPolicy {
            max_delivery_age_seconds: 1,
            ..policy()
        };
        let mut at_deadline = delivery_with_policy(tiny_age);
        applied_effects(claim_still(&mut at_deadline, 200, 300, OCC + 1).unwrap());
        let mut past = delivery_with_policy(tiny_age);
        assert_eq!(
            claim_still(&mut past, 200, 300, OCC + 2).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        assert_eq!(
            past.observe_time(operation_id(201), ts(OCC + 1)).unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(past.observe_time(operation_id(201), ts(OCC + 2)).unwrap());
        // TTL 1 giây: cửa sổ sống [OCC, OCC+1).
        let mut ttl_one = delivery_with_policy(NotificationDeliveryPolicy {
            claim_ttl_seconds: 1,
            ..policy()
        });
        let effects = applied_effects(claim_still(&mut ttl_one, 200, 300, OCC).unwrap());
        assert!(matches!(
            effects[0],
            NotificationDeliveryEffect::Dispatch { claim_expires_at, .. }
                if claim_expires_at == ts(OCC + 1)
        ));
        assert_eq!(
            claim_still(&mut ttl_one, 201, 301, OCC).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        for now in [OCC + 1, OCC + 2] {
            assert_eq!(
                ttl_one
                    .record_outcome(
                        operation_id(201),
                        claim_id(300),
                        NotificationAttemptOutcome::Delivered,
                        0,
                        ts(now)
                    )
                    .unwrap_err(),
                NotificationDeliveryError::InvalidState
            );
        }
        applied_effects(claim_still(&mut ttl_one, 201, 301, OCC + 1).unwrap());
        ttl_one = rehydrate_ok(&ttl_one, OCC + 1);
        assert_eq!(ttl_one.attempts_done(), 1);
        // observed_at: chỉ bằng đúng now của claim mới được (dung
        // sai 0 giây); quan sát trước sự kiện cuối, tại sự kiện cuối
        // nhưng trước now, và sau now đều bị chối không mutate;
        // định danh không tiêu hao khi bị chối nên claim tươi cùng
        // định danh vẫn qua.
        let mut observed = default_delivery();
        applied_effects(claim_still(&mut observed, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut observed,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        let generation_before = observed.generation();
        for observed_at in [OCC - 1, OCC, OCC + 9, OCC + 11] {
            let stale = eligibility(
                &observed,
                NotificationEligibilityClass::RecipientStillEligible,
                observed_at,
            );
            assert_eq!(
                observed
                    .claim(operation_id(202), claim_id(301), stale, ts(OCC + 10))
                    .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
            assert_eq!(observed.generation(), generation_before);
        }
        applied_effects(claim_still(&mut observed, 202, 301, OCC + 10).unwrap());
        // Backoff chạm trần đúng giây: 13 -> 25 (trần, không 26) ->
        // 25; retry-after là sàn của max(sàn, backoff + jitter).
        let mut capped = delivery_with_policy(NotificationDeliveryPolicy {
            max_attempts: 5,
            initial_backoff_seconds: 13,
            max_backoff_seconds: 25,
            ..policy()
        });
        let mut now = OCC;
        for (index, delay) in [13_i64, 25, 25].into_iter().enumerate() {
            let op = 200 + index as u128 * 2;
            applied_effects(claim_still(&mut capped, op, 300 + index as u128, now).unwrap());
            let effects = applied_effects(
                fail(
                    &mut capped,
                    op + 1,
                    300 + index as u128,
                    NotificationFailureClass::TransientProvider,
                    0,
                    now,
                )
                .unwrap(),
            );
            assert_eq!(
                effects,
                vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                    attempt: u32::try_from(index).unwrap() + 1,
                    next_attempt_at: ts(now + delay),
                }]
            );
            now += delay;
        }
        // Backoff 10 + jitter biên 2 = 12: sàn dưới/trong khoảng
        // không đổi mốc, sàn trên thắng đúng giá trị sàn (jitter
        // không cộng lên sàn).
        for (retry_after, expected_next) in [
            (9_i64, OCC + 12),
            (11, OCC + 12),
            (12, OCC + 12),
            (13, OCC + 13),
        ] {
            let mut limited = default_delivery();
            applied_effects(claim_still(&mut limited, 200, 300, OCC).unwrap());
            let effects = applied_effects(
                fail(
                    &mut limited,
                    201,
                    300,
                    NotificationFailureClass::RateLimited {
                        retry_after_seconds: Some(retry_after),
                    },
                    2,
                    OCC,
                )
                .unwrap(),
            );
            assert_eq!(
                effects,
                vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                    attempt: 1,
                    next_attempt_at: ts(expected_next),
                }],
                "retry_after {retry_after} là sàn, backoff+jitter 12"
            );
        }
        // Lịch hẹn đúng hạn tuổi giao còn RetryScheduled và claim
        // được tại hạn; vượt một giây thành Expired ngay lúc ghi.
        let age_fifty = NotificationDeliveryPolicy {
            max_delivery_age_seconds: 50,
            ..policy()
        };
        let mut exact = delivery_with_policy(age_fifty);
        applied_effects(claim_still(&mut exact, 200, 300, OCC + 40).unwrap());
        applied_effects(
            fail(
                &mut exact,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC + 40,
            )
            .unwrap(),
        );
        assert!(matches!(
            exact.state(),
            NotificationDeliveryState::RetryScheduled {
                next_attempt_at,
                ..
            } if next_attempt_at == ts(OCC + 50)
        ));
        applied_effects(claim_still(&mut exact, 202, 301, OCC + 50).unwrap());
        let mut over = delivery_with_policy(age_fifty);
        applied_effects(claim_still(&mut over, 200, 300, OCC + 41).unwrap());
        applied_effects(
            fail(
                &mut over,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC + 41,
            )
            .unwrap(),
        );
        assert_eq!(
            over.state(),
            NotificationDeliveryState::Expired {
                attempts_done: 1,
                expired_at: ts(OCC + 41),
            }
        );
        // Jitter đúng biên ±2 được, ngoài biên bị chối không tiêu
        // hao định danh.
        let mut jitter_edge = default_delivery();
        applied_effects(claim_still(&mut jitter_edge, 200, 300, OCC).unwrap());
        for bad_jitter in [-3, 3] {
            assert_eq!(
                fail(
                    &mut jitter_edge,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    bad_jitter,
                    OCC,
                )
                .unwrap_err(),
                NotificationDeliveryError::AssertionMismatch
            );
        }
        applied_effects(
            fail(
                &mut jitter_edge,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                2,
                OCC,
            )
            .unwrap(),
        );
    }

    #[test]
    fn qa_long_chain_alternating_reclaim_retry_rehydrate_exact_symmetry() {
        // 8 lần thử (trần CTO): đường retry (backoff 3/6/11 trần + jitter) xen
        // thu hồi claim hết hạn; mỗi bước thử lại exact là
        // AlreadyApplied, cùng UUID khác trục là xung đột, dựng lại
        // từ bản ghi rồi đi tiếp; generation đếm đúng số lần ghi.
        let mut delivery = delivery_with_policy(NotificationDeliveryPolicy {
            max_attempts: 8,
            initial_backoff_seconds: 3,
            max_backoff_seconds: 11,
            jitter_percent: 20,
            claim_ttl_seconds: 7,
            max_delivery_age_seconds: 100_000,
            terminal_retention_seconds: 1_000,
        });
        let mut now = OCC;
        let mut writes = 0_u64;
        for attempt in 1_u32..=8 {
            let claim_op = 1_000 + u128::from(attempt) * 10;
            let claim = 2_000 + u128::from(attempt);
            let effects =
                applied_effects(claim_still(&mut delivery, claim_op, claim, now).unwrap());
            writes += 1;
            assert!(matches!(
                effects[0],
                NotificationDeliveryEffect::Dispatch {
                    attempt: dispatched,
                    claim_expires_at,
                    ..
                } if dispatched == attempt && claim_expires_at == ts(now + 7)
            ));
            assert_eq!(delivery.generation(), 1 + writes);
            assert_eq!(delivery.attempts_done(), attempt - 1);
            // Đối xứng exact/conflict của claim vừa ghi.
            assert_eq!(
                claim_still(&mut delivery, claim_op, claim, now).unwrap(),
                NotificationDeliveryOutcome::AlreadyApplied
            );
            assert_eq!(
                claim_still(&mut delivery, claim_op, claim + 500, now).unwrap_err(),
                NotificationDeliveryError::OperationConflict
            );
            assert_eq!(delivery.generation(), 1 + writes);
            delivery = rehydrate_ok(&delivery, now);
            if attempt == 8 {
                applied_effects(
                    delivery
                        .record_outcome(
                            operation_id(claim_op + 1),
                            claim_id(claim),
                            NotificationAttemptOutcome::Delivered,
                            0,
                            ts(now),
                        )
                        .unwrap(),
                );
                writes += 1;
                break;
            }
            if attempt % 3 == 0 {
                // Thu hồi: quan sát đúng mốc hết hạn là NoChange
                // không tiêu hao, giây sau claim kế tiếp thu hồi.
                assert_eq!(
                    delivery
                        .observe_time(operation_id(claim_op + 1), ts(now + 7))
                        .unwrap(),
                    NotificationDeliveryOutcome::NoChange
                );
                now += 7;
            } else {
                // Bound theo backoff 3/6/11/11/11 là 0/1/2/2/2.
                let jitter = match attempt {
                    1 => 0,
                    2 => 1,
                    4 => 2,
                    5 => -1,
                    _ => 0,
                };
                let delay = (3_i64 << (attempt - 1)).min(11);
                let next = now + delay + jitter;
                let effects = applied_effects(
                    fail(
                        &mut delivery,
                        claim_op + 1,
                        claim,
                        NotificationFailureClass::TransientProvider,
                        jitter,
                        now,
                    )
                    .unwrap(),
                );
                writes += 1;
                assert_eq!(
                    effects,
                    vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                        attempt,
                        next_attempt_at: ts(next),
                    }]
                );
                assert_eq!(
                    fail(
                        &mut delivery,
                        claim_op + 1,
                        claim,
                        NotificationFailureClass::TransientProvider,
                        jitter,
                        now,
                    )
                    .unwrap(),
                    NotificationDeliveryOutcome::AlreadyApplied
                );
                assert_eq!(
                    fail(
                        &mut delivery,
                        claim_op + 1,
                        claim,
                        NotificationFailureClass::UnknownOutcome,
                        jitter,
                        now,
                    )
                    .unwrap_err(),
                    NotificationDeliveryError::OperationConflict
                );
                delivery = rehydrate_ok(&delivery, now);
                // Claim sớm một giây là NoChange, định danh của lần
                // claim kế tiếp không bị tiêu hao.
                let next_claim_op = 1_000 + u128::from(attempt + 1) * 10;
                assert_eq!(
                    claim_still(&mut delivery, next_claim_op, claim + 1, next - 1).unwrap(),
                    NotificationDeliveryOutcome::NoChange
                );
                now = next;
            }
        }
        assert_eq!(
            delivery.state(),
            NotificationDeliveryState::Delivered {
                attempts: 8,
                delivered_at: ts(now),
            }
        );
        assert_eq!(delivery.generation(), 1 + writes);
        // Purge biên retention rồi tombstone dựng lại vẫn exact.
        assert_eq!(
            delivery
                .purge_terminal(operation_id(9_000), ts(now + 999))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(
            delivery
                .purge_terminal(operation_id(9_000), ts(now + 1_000))
                .unwrap(),
        );
        let mut restored = rehydrate_ok(&delivery, now + 1_000);
        assert_eq!(
            restored
                .purge_terminal(operation_id(9_000), ts(now + 1_000))
                .unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        assert_eq!(
            claim_still(&mut restored, 9_001, 9_002, now + 1_000).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
    }

    #[test]
    fn qa_extreme_policy_overflow_matrix_no_mutation_no_consume() {
        // Chính sách đúng trần CTO + mốc gần cực trị: vẫn giao/thử
        // lại được, retention tràn thì purge mãi NoChange kể cả tại
        // mốc thời gian lớn nhất biểu diễn được.
        let cap_policy = NotificationDeliveryPolicy {
            max_attempts: 8,
            initial_backoff_seconds: 1,
            max_backoff_seconds: 1,
            jitter_percent: 0,
            claim_ttl_seconds: 1,
            max_delivery_age_seconds: 259_200,
            terminal_retention_seconds: 7_776_000,
        };
        let mut huge = delivery_with_policy_at(cap_policy, i64::MAX - 1_000);
        applied_effects(claim_still(&mut huge, 200, 300, i64::MAX - 1_000).unwrap());
        applied_effects(
            fail(
                &mut huge,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                i64::MAX - 1_000,
            )
            .unwrap(),
        );
        applied_effects(claim_still(&mut huge, 202, 301, i64::MAX - 999).unwrap());
        applied_effects(
            huge.record_outcome(
                operation_id(203),
                claim_id(301),
                NotificationAttemptOutcome::Delivered,
                0,
                ts(i64::MAX - 999),
            )
            .unwrap(),
        );
        assert_eq!(
            huge.purge_terminal(operation_id(204), ts(i64::MAX))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        let mut huge = rehydrate_ok(&huge, i64::MAX - 999);
        assert_eq!(
            huge.observe_time(operation_id(204), ts(i64::MAX)).unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        // Backoff + jitter vượt tuổi giao hữu hạn thành Expired
        // (dựng lại được); mốc hẹn tràn + hạn tuổi giao tràn là
        // Overflow không mutate/không tiêu hao định danh.
        let extreme_backoff = NotificationDeliveryPolicy {
            initial_backoff_seconds: 60,
            max_backoff_seconds: 21_600,
            jitter_percent: 20,
            ..policy()
        };
        let mut finite_age = delivery_with_policy(extreme_backoff);
        applied_effects(claim_still(&mut finite_age, 200, 300, OCC + 950).unwrap());
        applied_effects(
            fail(
                &mut finite_age,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                // Backoff 60 + jitter biên 12 vượt tuổi giao 1_000.
                12,
                OCC + 950,
            )
            .unwrap(),
        );
        assert!(matches!(
            finite_age.state(),
            NotificationDeliveryState::Expired {
                attempts_done: 1,
                ..
            }
        ));
        let finite_age = rehydrate_ok(&finite_age, OCC + 950);
        assert!(matches!(
            finite_age.state(),
            NotificationDeliveryState::Expired { .. }
        ));
        let mut infinite_age = delivery_with_policy_at(
            NotificationDeliveryPolicy {
                max_delivery_age_seconds: 259_200,
                ..extreme_backoff
            },
            i64::MAX - 1_000,
        );
        applied_effects(claim_still(&mut infinite_age, 200, 300, i64::MAX - 1_000).unwrap());
        assert_eq!(
            fail(
                &mut infinite_age,
                201,
                300,
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(i64::MAX),
                },
                12,
                i64::MAX - 1_000,
            )
            .unwrap_err(),
            NotificationDeliveryError::Overflow
        );
        assert_eq!(infinite_age.generation(), 2);
        // Cùng định danh ghi kết cục khác sau Overflow được.
        applied_effects(
            fail(
                &mut infinite_age,
                201,
                300,
                NotificationFailureClass::PermanentProvider,
                0,
                i64::MAX - 1_000,
            )
            .unwrap(),
        );
        // TTL claim tràn lúc claim gần mốc cực trị: Overflow, ức
        // chế bằng cùng định danh thao tác sau đó được.
        let mut ttl_huge = delivery_with_policy_at(policy(), i64::MAX - 1_000);
        assert_eq!(
            claim_still(&mut ttl_huge, 200, 300, i64::MAX - 30).unwrap_err(),
            NotificationDeliveryError::Overflow
        );
        applied_effects(
            ttl_huge
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::AccountClosed,
                    ts(i64::MAX - 30),
                )
                .unwrap(),
        );
        // Enqueue gần mốc lớn nhất với hạn tuổi giao tràn: tạo
        // được, claim tràn mốc hết hạn, quan sát NoChange, ức chế
        // được.
        let assertion = VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(101),
            lifecycle_source(),
            lifecycle_kind(),
            push_recipient(),
            NotificationContext::Space(space(3)),
            ts(i64::MAX - 1_000),
            NotificationDeliveryPolicy {
                max_delivery_age_seconds: 259_200,
                ..policy()
            },
        );
        let mut at_max = NotificationDelivery::create(assertion, ts(i64::MAX)).unwrap();
        assert_eq!(
            claim_still(&mut at_max, 200, 300, i64::MAX).unwrap_err(),
            NotificationDeliveryError::Overflow
        );
        assert_eq!(
            at_max
                .observe_time(operation_id(200), ts(i64::MAX))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(
            at_max
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::AccountClosed,
                    ts(i64::MAX),
                )
                .unwrap(),
        );
        // Mốc âm: hạn tuổi giao tại 0, claim tại 0 được, tại 1
        // quan sát hết hạn.
        let negative = VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(101),
            lifecycle_source(),
            lifecycle_kind(),
            push_recipient(),
            NotificationContext::Space(space(3)),
            ts(-1_000),
            policy(),
        );
        let mut negative = NotificationDelivery::create(negative, ts(-1_000)).unwrap();
        applied_effects(claim_still(&mut negative, 200, 300, 0).unwrap());
        let negative = VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(101),
            lifecycle_source(),
            lifecycle_kind(),
            push_recipient(),
            NotificationContext::Space(space(3)),
            ts(-1_000),
            policy(),
        );
        let mut negative = NotificationDelivery::create(negative, ts(-1_000)).unwrap();
        assert_eq!(
            claim_still(&mut negative, 200, 300, 1).unwrap_err(),
            NotificationDeliveryError::InvalidState
        );
        applied_effects(negative.observe_time(operation_id(200), ts(1)).unwrap());
        // Backoff lần 2 gần mốc cực trị: mốc hẹn tràn + hạn tuổi
        // giao tràn là Overflow, claim lần 2 giữ nguyên.
        let mut saturating = delivery_with_policy_at(
            NotificationDeliveryPolicy {
                initial_backoff_seconds: 60,
                max_backoff_seconds: 21_600,
                claim_ttl_seconds: 1,
                max_delivery_age_seconds: 259_200,
                ..policy()
            },
            i64::MAX - 1_000,
        );
        applied_effects(claim_still(&mut saturating, 200, 300, i64::MAX - 100).unwrap());
        applied_effects(
            fail(
                &mut saturating,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                i64::MAX - 100,
            )
            .unwrap(),
        );
        applied_effects(claim_still(&mut saturating, 202, 301, i64::MAX - 40).unwrap());
        assert_eq!(
            fail(
                &mut saturating,
                203,
                301,
                NotificationFailureClass::TransientProvider,
                0,
                i64::MAX - 40,
            )
            .unwrap_err(),
            NotificationDeliveryError::Overflow
        );
        assert!(matches!(
            saturating.state(),
            NotificationDeliveryState::Claimed { attempt: 2, .. }
        ));
    }

    #[test]
    fn qa_purge_tombstone_every_terminal_summary_rehydrate_no_revive() {
        // Mọi đường terminal: purge trước retention một giây là
        // NoChange không tiêu hao, đúng mốc thành tombstone đúng
        // tóm tắt/số lần thử, dựng lại vẫn exact purge và không
        // hồi sinh qua bất kỳ thao tác nào.
        let mut cases: Vec<(NotificationDelivery, i64, u32, NotificationTerminalSummary)> =
            Vec::new();
        let mut delivered = default_delivery();
        applied_effects(claim_still(&mut delivered, 200, 300, OCC).unwrap());
        applied_effects(
            delivered
                .record_outcome(
                    operation_id(201),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 3),
                )
                .unwrap(),
        );
        cases.push((
            delivered,
            OCC + 3,
            1,
            NotificationTerminalSummary::Delivered,
        ));
        let mut permanent = default_delivery();
        applied_effects(claim_still(&mut permanent, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut permanent,
                201,
                300,
                NotificationFailureClass::PermanentProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        cases.push((
            permanent,
            OCC,
            1,
            NotificationTerminalSummary::DeadLetter {
                last_failure: NotificationFailureClass::PermanentProvider,
            },
        ));
        let mut exhausted = default_delivery();
        let mut now = OCC;
        for attempt in 1_u32..=3 {
            let op = 200 + u128::from(attempt) * 2;
            applied_effects(
                claim_still(&mut exhausted, op, 300 + u128::from(attempt), now).unwrap(),
            );
            applied_effects(
                fail(
                    &mut exhausted,
                    op + 1,
                    300 + u128::from(attempt),
                    NotificationFailureClass::TransientProvider,
                    0,
                    now,
                )
                .unwrap(),
            );
            now += [10, 20, 0][usize::try_from(attempt - 1).unwrap()];
        }
        cases.push((
            exhausted,
            OCC + 30,
            3,
            NotificationTerminalSummary::DeadLetter {
                last_failure: NotificationFailureClass::TransientProvider,
            },
        ));
        let mut claim_expired = delivery_with_policy(NotificationDeliveryPolicy {
            max_attempts: 1,
            ..policy()
        });
        applied_effects(claim_still(&mut claim_expired, 200, 300, OCC).unwrap());
        applied_effects(
            claim_expired
                .observe_time(operation_id(201), ts(OCC + 101))
                .unwrap(),
        );
        cases.push((
            claim_expired,
            OCC + 101,
            1,
            NotificationTerminalSummary::DeadLetter {
                last_failure: NotificationFailureClass::ClaimExpiredUnknownOutcome,
            },
        ));
        let mut suppressed_pending = default_delivery();
        applied_effects(
            suppressed_pending
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::AccountClosed,
                    ts(OCC),
                )
                .unwrap(),
        );
        cases.push((
            suppressed_pending,
            OCC,
            0,
            NotificationTerminalSummary::Suppressed {
                reason: NotificationSuppressionReason::AccountClosed,
            },
        ));
        let mut suppressed_claimed = default_delivery();
        applied_effects(claim_still(&mut suppressed_claimed, 200, 300, OCC).unwrap());
        applied_effects(
            suppressed_claimed
                .suppress(
                    operation_id(201),
                    NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                    ts(OCC + 1),
                )
                .unwrap(),
        );
        cases.push((
            suppressed_claimed,
            OCC + 1,
            1,
            NotificationTerminalSummary::Suppressed {
                reason: NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
            },
        ));
        let mut unreachable = default_delivery();
        applied_effects(claim_still(&mut unreachable, 200, 300, OCC).unwrap());
        applied_effects(
            fail(
                &mut unreachable,
                201,
                300,
                NotificationFailureClass::RecipientUnreachable,
                0,
                OCC,
            )
            .unwrap(),
        );
        cases.push((
            unreachable,
            OCC,
            1,
            NotificationTerminalSummary::Suppressed {
                reason: NotificationSuppressionReason::RecipientUnreachable,
            },
        ));
        let mut expired_pending = default_delivery();
        applied_effects(
            expired_pending
                .observe_time(operation_id(200), ts(OCC + 1_001))
                .unwrap(),
        );
        cases.push((
            expired_pending,
            OCC + 1_001,
            0,
            NotificationTerminalSummary::Expired,
        ));
        let mut expired_claimed = default_delivery();
        applied_effects(claim_still(&mut expired_claimed, 200, 300, OCC).unwrap());
        applied_effects(
            expired_claimed
                .observe_time(operation_id(201), ts(OCC + 1_001))
                .unwrap(),
        );
        cases.push((
            expired_claimed,
            OCC + 1_001,
            1,
            NotificationTerminalSummary::Expired,
        ));
        let mut expired_schedule = delivery_with_policy(NotificationDeliveryPolicy {
            max_delivery_age_seconds: 50,
            ..policy()
        });
        applied_effects(claim_still(&mut expired_schedule, 200, 300, OCC + 45).unwrap());
        applied_effects(
            fail(
                &mut expired_schedule,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC + 45,
            )
            .unwrap(),
        );
        cases.push((
            expired_schedule,
            OCC + 45,
            1,
            NotificationTerminalSummary::Expired,
        ));
        for (mut delivery, terminal_at, attempts, summary) in cases {
            let purge_at = terminal_at + 500;
            assert_eq!(
                delivery
                    .purge_terminal(operation_id(900), ts(purge_at - 1))
                    .unwrap(),
                NotificationDeliveryOutcome::NoChange
            );
            let effects = applied_effects(
                delivery
                    .purge_terminal(operation_id(900), ts(purge_at))
                    .unwrap(),
            );
            assert_eq!(
                effects,
                vec![NotificationDeliveryEffect::NotificationRecordPurged]
            );
            assert_eq!(
                delivery.state(),
                NotificationDeliveryState::Deleted {
                    attempts,
                    terminal_at: ts(terminal_at),
                    terminal: summary,
                }
            );
            let mut restored = rehydrate_ok(&delivery, purge_at);
            assert_eq!(
                restored
                    .purge_terminal(operation_id(900), ts(purge_at))
                    .unwrap(),
                NotificationDeliveryOutcome::AlreadyApplied
            );
            assert_eq!(
                restored
                    .purge_terminal(operation_id(901), ts(purge_at))
                    .unwrap_err(),
                NotificationDeliveryError::InvalidState
            );
            assert_eq!(
                claim_still(&mut restored, 902, 903, purge_at).unwrap_err(),
                NotificationDeliveryError::InvalidState
            );
            assert_eq!(
                restored
                    .suppress(
                        operation_id(904),
                        NotificationSuppressionReason::AccountClosed,
                        ts(purge_at),
                    )
                    .unwrap_err(),
                NotificationDeliveryError::InvalidState
            );
            assert_eq!(
                restored
                    .record_outcome(
                        operation_id(905),
                        claim_id(300),
                        NotificationAttemptOutcome::Delivered,
                        0,
                        ts(purge_at),
                    )
                    .unwrap_err(),
                NotificationDeliveryError::InvalidState
            );
            assert_eq!(
                restored
                    .observe_time(operation_id(906), ts(purge_at))
                    .unwrap(),
                NotificationDeliveryOutcome::NoChange
            );
        }
    }

    #[test]
    fn qa_rehydrate_forged_time_path_fingerprint_and_tombstone() {
        // Bản ghi chế tự nhất quán generation/fingerprint nhưng mốc
        // thời gian bất khả thi theo đúng đường đã ghi phải bị chối;
        // đối chứng tại mốc khả thi sớm nhất dựng lại được. Chính
        // sách mặc định: backoff 10/20/25, TTL claim 60, tuổi 1000.
        let invalid = NotificationDeliveryError::InvalidRecord;
        fn forged_claim(
            attempt: u32,
            claimed_at: i64,
            observed_at: i64,
            reclaimed: Option<u32>,
            generation: u64,
        ) -> Result<NotificationDelivery, NotificationDeliveryError> {
            let base = default_delivery();
            let binding = binding_of(&base);
            let mut record = base.to_record();
            record.generation = generation;
            record.state = NotificationDeliveryState::Claimed {
                attempt,
                claim_id: claim_id(300),
                claimed_at: ts(claimed_at),
                claim_expires_at: ts(claimed_at + 60),
            };
            record.last_operation = Some(NotificationOperationFingerprint::Claim {
                operation_id: operation_id(200),
                claim_id: claim_id(300),
                eligibility_class: NotificationEligibilityClass::RecipientStillEligible,
                observed_at: ts(observed_at),
                now: ts(claimed_at),
                attempt,
                claim_expires_at: Some(ts(claimed_at + 60)),
                reclaimed_attempt: reclaimed,
                resulting_generation: generation,
            });
            NotificationDelivery::rehydrate(record, binding, ts(claimed_at))
        }
        // Sau retry lần 2 sớm hơn backoff-bound lần 1 (10-2=8s)
        // bất khả thi; jitter âm tối đa tới đúng mốc đó.
        assert_eq!(
            forged_claim(2, OCC + 7, OCC + 7, None, 4).unwrap_err(),
            invalid
        );
        forged_claim(2, OCC + 8, OCC + 8, None, 4).unwrap();
        // Thu hồi lần 2 trước khi claim lần 1 hết hạn (OCC+60) bất
        // khả thi dù đã qua backoff.
        assert_eq!(
            forged_claim(2, OCC + 59, OCC + 59, Some(1), 3).unwrap_err(),
            invalid
        );
        forged_claim(2, OCC + 60, OCC + 60, Some(1), 3).unwrap();
        // Quan sát đủ điều kiện phải bằng đúng mốc claim đã ghi
        // (dung sai 0 giây): cũ hơn mốc claim dù chỉ 1 giây cũng bất
        // khả thi; bằng đúng mốc claim được.
        assert_eq!(
            forged_claim(3, OCC + 30, OCC + 29, None, 5).unwrap_err(),
            invalid
        );
        forged_claim(3, OCC + 30, OCC + 30, None, 5).unwrap();
        // Dead-letter thu hồi: quan sát phải bằng đúng mốc thu hồi
        // đã ghi; cũ hơn 1 giây bất khả thi.
        fn forged_dead_letter_claim(
            observed_at: i64,
        ) -> Result<NotificationDelivery, NotificationDeliveryError> {
            let base = default_delivery();
            let binding = binding_of(&base);
            let mut record = base.to_record();
            record.generation = 6;
            record.state = NotificationDeliveryState::DeadLetter {
                attempts: 3,
                last_failure: NotificationFailureClass::ClaimExpiredUnknownOutcome,
                dead_at: ts(OCC + 131),
            };
            record.last_operation = Some(NotificationOperationFingerprint::Claim {
                operation_id: operation_id(200),
                claim_id: claim_id(300),
                eligibility_class: NotificationEligibilityClass::RecipientStillEligible,
                observed_at: ts(observed_at),
                now: ts(OCC + 131),
                attempt: 3,
                claim_expires_at: None,
                reclaimed_attempt: Some(3),
                resulting_generation: 6,
            });
            NotificationDelivery::rehydrate(record, binding, ts(OCC + 131))
        }
        assert_eq!(forged_dead_letter_claim(OCC + 130).unwrap_err(), invalid);
        forged_dead_letter_claim(OCC + 131).unwrap();
        // Kết cục/ức chế lần 3 sớm hơn claim lần 3 khả thi sớm nhất
        // OCC+24 bất khả thi; tại OCC+24 được.
        fn forged_outcome(at: i64) -> Result<NotificationDelivery, NotificationDeliveryError> {
            let base = default_delivery();
            let binding = binding_of(&base);
            let mut record = base.to_record();
            record.generation = 5;
            record.state = NotificationDeliveryState::Delivered {
                attempts: 3,
                delivered_at: ts(at),
            };
            record.last_operation = Some(NotificationOperationFingerprint::RecordOutcome {
                operation_id: operation_id(200),
                claim_id: claim_id(300),
                outcome: NotificationAttemptOutcome::Delivered,
                jitter_seconds: 0,
                now: ts(at),
                attempt: 3,
                applied_backoff_seconds: None,
                next_attempt_at: None,
                resulting_generation: 5,
            });
            NotificationDelivery::rehydrate(record, binding, ts(at))
        }
        assert_eq!(forged_outcome(OCC + 23).unwrap_err(), invalid);
        forged_outcome(OCC + 24).unwrap();
        fn forged_suppress(at: i64) -> Result<NotificationDelivery, NotificationDeliveryError> {
            let base = default_delivery();
            let binding = binding_of(&base);
            let mut record = base.to_record();
            record.generation = 5;
            record.state = NotificationDeliveryState::Suppressed {
                reason: NotificationSuppressionReason::AccountClosed,
                attempts_done: 3,
                suppressed_at: ts(at),
            };
            record.last_operation = Some(NotificationOperationFingerprint::Suppress {
                operation_id: operation_id(200),
                reason: NotificationSuppressionReason::AccountClosed,
                now: ts(at),
                attempts_done: 3,
                resulting_generation: 5,
            });
            NotificationDelivery::rehydrate(record, binding, ts(at))
        }
        assert_eq!(forged_suppress(OCC + 23).unwrap_err(), invalid);
        forged_suppress(OCC + 24).unwrap();
        // Hết hạn qua quan sát khi backoff và TTL đều vượt tuổi
        // giao: không đường RetryScheduled (lịch hẹn vượt tuổi) lẫn
        // claim hết hạn tới được tại OCC+31 (tuổi giao 30); sau TTL thì được.
        fn forged_observe_expired(
            initial_backoff: i64,
            claim_ttl: i64,
            expired_at: i64,
            generation: u64,
        ) -> Result<NotificationDelivery, NotificationDeliveryError> {
            let base = delivery_with_policy(NotificationDeliveryPolicy {
                initial_backoff_seconds: initial_backoff,
                max_backoff_seconds: initial_backoff,
                claim_ttl_seconds: claim_ttl,
                max_delivery_age_seconds: 30,
                ..policy()
            });
            let binding = binding_of(&base);
            let mut record = base.to_record();
            record.generation = generation;
            record.state = NotificationDeliveryState::Expired {
                attempts_done: 1,
                expired_at: ts(expired_at),
            };
            record.last_operation = Some(NotificationOperationFingerprint::ObserveTime {
                operation_id: operation_id(200),
                now: ts(expired_at),
                attempts_done: 1,
                resulting_generation: generation,
            });
            NotificationDelivery::rehydrate(record, binding, ts(expired_at))
        }
        assert_eq!(
            forged_observe_expired(60, 60, OCC + 31, 3).unwrap_err(),
            invalid
        );
        forged_observe_expired(10, 60, OCC + 31, 3).unwrap();
        forged_observe_expired(60, 60, OCC + 61, 3).unwrap();
        // Tombstone hết hạn chưa lần thử nào mà mốc terminal chưa
        // quá tuổi giao là bất khả thi; quá một giây thì được.
        fn forged_tombstone_expired(
            terminal_at: i64,
        ) -> Result<NotificationDelivery, NotificationDeliveryError> {
            let base = default_delivery();
            let binding = binding_of(&base);
            let mut record = base.to_record();
            record.generation = 3;
            record.state = NotificationDeliveryState::Deleted {
                attempts: 0,
                terminal_at: ts(terminal_at),
                terminal: NotificationTerminalSummary::Expired,
            };
            record.last_operation = Some(NotificationOperationFingerprint::PurgeTerminal {
                operation_id: operation_id(200),
                now: ts(terminal_at + 500),
                resulting_generation: 3,
            });
            NotificationDelivery::rehydrate(record, binding, ts(terminal_at + 500))
        }
        assert_eq!(forged_tombstone_expired(OCC + 1_000).unwrap_err(), invalid);
        forged_tombstone_expired(OCC + 1_001).unwrap();
        // Tombstone tóm tắt bất khả thi khác: hết hạn ở trần lần
        // thử, dead-letter không tới được, ức chế không tới được
        // chưa lần thử nào.
        for (attempts, terminal) in [
            (3, NotificationTerminalSummary::Expired),
            (
                1,
                NotificationTerminalSummary::DeadLetter {
                    last_failure: NotificationFailureClass::RecipientUnreachable,
                },
            ),
            (
                0,
                NotificationTerminalSummary::Suppressed {
                    reason: NotificationSuppressionReason::RecipientUnreachable,
                },
            ),
            (
                1,
                NotificationTerminalSummary::DeadLetter {
                    last_failure: NotificationFailureClass::TransientProvider,
                },
            ),
        ] {
            let base = default_delivery();
            let binding = binding_of(&base);
            let mut record = base.to_record();
            record.generation = 2 + u64::from(attempts);
            record.state = NotificationDeliveryState::Deleted {
                attempts,
                terminal_at: ts(OCC + 1_001),
                terminal,
            };
            record.last_operation = Some(NotificationOperationFingerprint::PurgeTerminal {
                operation_id: operation_id(200),
                now: ts(OCC + 1_501),
                resulting_generation: record.generation,
            });
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding, ts(OCC + 1_501)).unwrap_err(),
                invalid
            );
        }
    }

    #[test]
    fn qa_priority_channel_exhaustive_kinds() {
        use NotificationPriority::{Security, Standard};
        // Toàn bộ kind vòng đời: chỉ ba kind bảo mật là Security.
        let lifecycle = [
            (LifecycleEventKind::DeleteRequested, Standard),
            (LifecycleEventKind::SpaceRecovered, Standard),
            (LifecycleEventKind::ProviderDeletionStarted, Standard),
            (LifecycleEventKind::ProviderDeletionProgress, Standard),
            (LifecycleEventKind::ProviderDeletionFailed, Standard),
            (LifecycleEventKind::SpaceDeleted, Standard),
            (LifecycleEventKind::TransferRequested, Standard),
            (LifecycleEventKind::TransferCancelled, Standard),
            (LifecycleEventKind::TransferCopyStarted, Standard),
            (LifecycleEventKind::TransferCommitted, Standard),
            (LifecycleEventKind::TransferTimedOut, Standard),
            (LifecycleEventKind::SourceDeletionConfirmed, Standard),
            (LifecycleEventKind::SourceDeletionFailed, Standard),
            (LifecycleEventKind::AccountClosureTransferStarted, Standard),
            (LifecycleEventKind::AccountClosedDeletingSpace, Security),
            (LifecycleEventKind::SpaceExpiredAccessCeased, Standard),
            (LifecycleEventKind::SpaceExtended, Standard),
            (LifecycleEventKind::OverLimitStarted, Standard),
            (LifecycleEventKind::OverLimitResolved, Standard),
            (LifecycleEventKind::OverLimitOverdue, Standard),
            (LifecycleEventKind::SecurityLockSet, Security),
            (LifecycleEventKind::SecurityLockCleared, Security),
            (LifecycleEventKind::CloudLockSet, Standard),
            (LifecycleEventKind::CloudLockCleared, Standard),
            (LifecycleEventKind::MemberJoined, Standard),
            (LifecycleEventKind::MemberDeparted, Standard),
            (LifecycleEventKind::DeleteModeChanged, Standard),
        ];
        for (kind, expected) in lifecycle {
            assert_eq!(
                NotificationKind::Lifecycle {
                    target: NotifyTarget::Owner,
                    kind,
                }
                .priority(),
                expected
            );
        }
        for kind in [
            CloudKind::ReconnectAdvised,
            CloudKind::ConnectionLost,
            CloudKind::DisconnectedByOwner,
            CloudKind::ConnectionRestored,
        ] {
            assert_eq!(
                NotificationKind::CloudConnection(CloudNotificationDeliveryKind::Owner(kind))
                    .priority(),
                Standard
            );
            assert_eq!(
                NotificationKind::CloudConnection(
                    CloudNotificationDeliveryKind::OwnerSecurityEvent(kind),
                )
                .priority(),
                Security
            );
        }
        for kind in [
            BackupKind::BackupCompleted,
            BackupKind::BackupFailed,
            BackupKind::BackupDisabled,
        ] {
            assert_eq!(
                NotificationKind::VaultBackup(VaultBackupNotificationDeliveryKind::Owner(kind))
                    .priority(),
                Standard
            );
            assert_eq!(
                NotificationKind::VaultBackup(
                    VaultBackupNotificationDeliveryKind::OwnerSecurityEvent(kind),
                )
                .priority(),
                Security
            );
        }
        assert_eq!(
            NotificationKind::ItemDeletion {
                target: ItemNotifyTarget::Owner,
                kind: ItemAuditKind::DeletionRequested,
            }
            .priority(),
            Standard
        );
        assert_eq!(
            NotificationKind::Upload {
                target: UploadNotifyTarget::Member,
                kind: UploadAuditKind::ItemAdded,
            }
            .priority(),
            Standard
        );
        assert_eq!(
            NotificationKind::SpaceCloudMigration {
                kind: SpaceCloudMigrationNotificationKind::Begun,
            }
            .priority(),
            Standard
        );
        for kind in [
            NotificationKind::EmailChange(EmailChangeNotificationDeliveryKind::OldEmailAddress {
                kind: EmailKind::ChangeCompleted,
            }),
            NotificationKind::Device(DeviceNotificationKind::Revoked {
                device_id: device(2),
            }),
            NotificationKind::VaultTransfer {
                kind: TransferKind::Initiated,
                source_device_id: device(2),
                destination_device_id: device(12),
            },
            NotificationKind::ClosureResultEmail {
                outcome: DeletionTaskOutcome::AllObligationsCompleted,
                undeleted: Vec::new(),
            },
        ] {
            assert_eq!(kind.priority(), Security);
        }
        // Kênh suy đóng từ dạng người nhận, cả bốn dạng.
        assert_eq!(push_recipient().channel(), NotificationChannel::Push);
        assert_eq!(email_recipient().channel(), NotificationChannel::Email);
        assert_eq!(
            NotificationRecipient::FormerOwnerEmail {
                account_id: account(1),
            }
            .channel(),
            NotificationChannel::Email
        );
        assert_eq!(
            NotificationRecipient::RetainedClosureContact {
                account_id: account(1),
                closure_id: AccountClosureId::from_uuid(Uuid::from_u128(7)).unwrap(),
            }
            .channel(),
            NotificationChannel::Email
        );
        // Hiệu ứng Dispatch mang đúng ưu tiên suy từ kind.
        let mut security = create_ok(
            lifecycle_source(),
            NotificationKind::Lifecycle {
                target: NotifyTarget::Owner,
                kind: LifecycleEventKind::SecurityLockSet,
            },
            push_recipient(),
            NotificationContext::Space(space(3)),
        );
        let effects = applied_effects(claim_still(&mut security, 200, 300, OCC).unwrap());
        assert!(matches!(
            effects[0],
            NotificationDeliveryEffect::Dispatch {
                priority: Security,
                ..
            }
        ));
        assert_eq!(security.channel(), NotificationChannel::Push);
    }

    #[test]
    fn qa_exact_retry_conflict_symmetry_and_unconsumed_ids() {
        let conflict = NotificationDeliveryError::OperationConflict;
        // Claim: exact / lệch từng trục / tái dùng UUID cho thao
        // tác khác đều đối xứng.
        let mut delivery = default_delivery();
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        assert_eq!(
            claim_still(&mut delivery, 200, 300, OCC).unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        assert_eq!(
            claim_still(&mut delivery, 200, 301, OCC).unwrap_err(),
            conflict
        );
        assert_eq!(
            claim_as(
                &mut delivery,
                200,
                300,
                NotificationEligibilityClass::FormerRecipientNotice,
                OCC,
            )
            .unwrap_err(),
            conflict
        );
        let observed_later = eligibility(
            &delivery,
            NotificationEligibilityClass::RecipientStillEligible,
            OCC + 1,
        );
        assert_eq!(
            delivery
                .claim(
                    operation_id(200),
                    claim_id(300),
                    observed_later,
                    ts(OCC + 1)
                )
                .unwrap_err(),
            conflict
        );
        assert_eq!(
            delivery
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::AccountClosed,
                    ts(OCC),
                )
                .unwrap_err(),
            conflict
        );
        assert_eq!(
            delivery
                .observe_time(operation_id(200), ts(OCC))
                .unwrap_err(),
            conflict
        );
        assert_eq!(
            delivery
                .purge_terminal(operation_id(200), ts(OCC))
                .unwrap_err(),
            conflict
        );
        // RecordOutcome: exact / lệch claim, kết cục, jitter, now.
        applied_effects(
            fail(
                &mut delivery,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            fail(
                &mut delivery,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
            NotificationDeliveryOutcome::AlreadyApplied
        );
        for result in [
            fail(
                &mut delivery,
                201,
                301,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            ),
            fail(
                &mut delivery,
                201,
                300,
                NotificationFailureClass::UnknownOutcome,
                0,
                OCC,
            ),
            fail(
                &mut delivery,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                1,
                OCC,
            ),
            fail(
                &mut delivery,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC + 1,
            ),
        ] {
            assert_eq!(result.unwrap_err(), conflict);
        }
        assert_eq!(
            claim_still(&mut delivery, 201, 301, OCC + 10).unwrap_err(),
            conflict
        );
        // Suppress/Observe/Purge exact và lệch trục; UUID thao tác
        // cuối tái dùng cho thao tác khác là xung đột, không NoChange.
        let mut suppressed = default_delivery();
        applied_effects(
            suppressed
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::AccountClosed,
                    ts(OCC),
                )
                .unwrap(),
        );
        assert_eq!(
            suppressed
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                    ts(OCC),
                )
                .unwrap_err(),
            conflict
        );
        assert_eq!(
            suppressed
                .observe_time(operation_id(200), ts(OCC))
                .unwrap_err(),
            conflict
        );
        assert_eq!(
            suppressed
                .purge_terminal(operation_id(200), ts(OCC))
                .unwrap_err(),
            conflict
        );
        let mut expired = default_delivery();
        applied_effects(
            expired
                .observe_time(operation_id(200), ts(OCC + 1_001))
                .unwrap(),
        );
        assert_eq!(
            expired
                .purge_terminal(operation_id(200), ts(OCC + 1_501))
                .unwrap_err(),
            conflict
        );
        applied_effects(
            expired
                .purge_terminal(operation_id(201), ts(OCC + 1_501))
                .unwrap(),
        );
        assert_eq!(
            expired
                .observe_time(operation_id(201), ts(OCC + 1_501))
                .unwrap_err(),
            conflict
        );
        assert_eq!(
            claim_still(&mut expired, 201, 300, OCC + 1_501).unwrap_err(),
            conflict
        );
        // NoChange và lỗi không tiêu hao định danh, kể cả đổi thao
        // tác: observe NoChange -> claim; claim NoChange -> suppress;
        // purge NoChange -> observe NoChange -> purge; lỗi claim
        // sai/kết cục sai claim/ức chế sai lý do dùng lại được.
        let mut reused = default_delivery();
        assert_eq!(
            reused.observe_time(operation_id(200), ts(OCC)).unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(claim_still(&mut reused, 200, 300, OCC).unwrap());
        assert_eq!(
            reused
                .record_outcome(
                    operation_id(201),
                    claim_id(301),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC),
                )
                .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        applied_effects(
            fail(
                &mut reused,
                201,
                300,
                NotificationFailureClass::TransientProvider,
                0,
                OCC,
            )
            .unwrap(),
        );
        assert_eq!(
            claim_still(&mut reused, 202, 301, OCC + 9).unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(
            reused
                .suppress(
                    operation_id(202),
                    NotificationSuppressionReason::AccountClosed,
                    ts(OCC + 9),
                )
                .unwrap(),
        );
        assert_eq!(
            reused
                .purge_terminal(operation_id(203), ts(OCC + 508))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        assert_eq!(
            reused
                .observe_time(operation_id(203), ts(OCC + 508))
                .unwrap(),
            NotificationDeliveryOutcome::NoChange
        );
        applied_effects(
            reused
                .purge_terminal(operation_id(203), ts(OCC + 509))
                .unwrap(),
        );
        let mut error_reuse = default_delivery();
        assert_eq!(
            error_reuse
                .suppress(
                    operation_id(200),
                    NotificationSuppressionReason::EmailIdentitySuperseded,
                    ts(OCC),
                )
                .unwrap_err(),
            NotificationDeliveryError::AssertionMismatch
        );
        applied_effects(claim_still(&mut error_reuse, 200, 300, OCC).unwrap());
    }

    #[test]
    fn qa_suppression_reason_matrix_recipient_form_and_class() {
        // Hàng: dạng người nhận/lớp; cột: sáu lý do ức chế theo thứ
        // tự AccountClosed, DeviceRevokedOrLoggedOut,
        // PushTokenMissing, EmailIdentitySuperseded,
        // NoLongerSpaceMember, RecipientUnreachable.
        let reasons = [
            NotificationSuppressionReason::AccountClosed,
            NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
            NotificationSuppressionReason::PushTokenMissing,
            NotificationSuppressionReason::EmailIdentitySuperseded,
            NotificationSuppressionReason::NoLongerSpaceMember,
            NotificationSuppressionReason::RecipientUnreachable,
        ];
        fn former_owner(recipient: NotificationRecipient) -> NotificationDelivery {
            create_ok(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwner,
                    kind: LifecycleEventKind::TransferCommitted,
                },
                recipient,
                NotificationContext::Space(space(3)),
            )
        }
        type SuppressionRow = (fn() -> NotificationDelivery, [bool; 6]);
        let rows: Vec<SuppressionRow> = vec![
            (default_delivery, [true, true, true, false, true, false]),
            (
                || {
                    create_ok(
                        lifecycle_source(),
                        lifecycle_kind(),
                        email_recipient(),
                        NotificationContext::Space(space(3)),
                    )
                },
                [true, false, false, true, true, false],
            ),
            (
                || former_owner(push_recipient()),
                [false, true, true, false, false, false],
            ),
            (
                || former_owner(email_recipient()),
                [false, false, false, false, false, false],
            ),
            (
                || {
                    create_ok(
                        lifecycle_source(),
                        NotificationKind::Lifecycle {
                            target: NotifyTarget::FormerOwnerEmail(account(1)),
                            kind: LifecycleEventKind::SpaceDeleted,
                        },
                        NotificationRecipient::FormerOwnerEmail {
                            account_id: account(1),
                        },
                        NotificationContext::Space(space(3)),
                    )
                },
                [false, false, false, false, false, false],
            ),
            (
                || {
                    create_ok(
                        NotificationSource::EmailChange(
                            EmailChangeOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                        ),
                        NotificationKind::EmailChange(
                            EmailChangeNotificationDeliveryKind::OldEmailAddress {
                                kind: EmailKind::ChangeCompleted,
                            },
                        ),
                        email_recipient(),
                        NotificationContext::Account(account(1)),
                    )
                },
                [false, false, false, false, false, false],
            ),
            (
                || {
                    create_ok(
                        NotificationSource::EmailChange(
                            EmailChangeOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                        ),
                        NotificationKind::EmailChange(
                            EmailChangeNotificationDeliveryKind::SpaceCounterpartsEmailDisplayChanged {
                                to: email_identity(9),
                            },
                        ),
                        NotificationRecipient::EmailIdentity {
                            account_id: account(2),
                            email_identity_id: email_identity(10),
                        },
                        NotificationContext::Account(account(1)),
                    )
                },
                [true, false, false, true, false, false],
            ),
            (
                || {
                    create_ok(
                        NotificationSource::AccountClosure(
                            AccountClosureOperationId::from_uuid(Uuid::from_u128(100)).unwrap(),
                        ),
                        NotificationKind::ClosureResultEmail {
                            outcome: DeletionTaskOutcome::AllObligationsCompleted,
                            undeleted: Vec::new(),
                        },
                        NotificationRecipient::RetainedClosureContact {
                            account_id: account(1),
                            closure_id: AccountClosureId::from_uuid(Uuid::from_u128(7)).unwrap(),
                        },
                        NotificationContext::Account(account(1)),
                    )
                },
                [false, false, false, false, false, false],
            ),
        ];
        for (build, valid) in rows {
            for (reason, expected) in reasons.into_iter().zip(valid) {
                let mut delivery = build();
                let result = delivery.suppress(operation_id(200), reason, ts(OCC));
                if expected {
                    applied_effects(result.unwrap());
                    assert!(matches!(
                        delivery.state(),
                        NotificationDeliveryState::Suppressed {
                            attempts_done: 0,
                            ..
                        }
                    ));
                } else {
                    assert_eq!(
                        result.unwrap_err(),
                        NotificationDeliveryError::AssertionMismatch
                    );
                    assert_eq!(delivery.generation(), 1);
                }
            }
        }
    }

    #[test]
    fn debug_redacts_everything_and_public_code_is_generic() {
        let mut delivery = default_delivery();
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        let claim_uuid = Uuid::from_u128(300).to_string();
        let delivery_uuid = Uuid::from_u128(101).to_string();
        let rendered = [
            format!("{delivery:?}"),
            format!("{:?}", delivery.to_record()),
            format!("{:?}", delivery.state()),
            format!("{:?}", delivery.kind()),
            format!("{:?}", delivery.recipient()),
            format!("{:?}", delivery.source()),
            format!("{:?}", delivery.policy()),
            format!("{:?}", delivery.context()),
            format!("{:?}", delivery.last_operation()),
            format!(
                "{:?}",
                NotificationDeliveryEffect::Dispatch {
                    attempt: 1,
                    claim_id: claim_id(300),
                    claim_expires_at: ts(OCC),
                    priority: NotificationPriority::Security,
                }
            ),
            format!(
                "{:?}",
                eligibility(
                    &delivery,
                    NotificationEligibilityClass::RecipientStillEligible,
                    OCC,
                )
            ),
            format!(
                "{:?}",
                assertion(
                    lifecycle_source(),
                    lifecycle_kind(),
                    push_recipient(),
                    NotificationContext::Space(space(3)),
                )
            ),
            format!("{:?}", binding_of(&delivery)),
            format!("{:?}", delivery.channel()),
            format!("{:?}", delivery.priority()),
            format!(
                "{:?}",
                NotificationFailureClass::RateLimited {
                    retry_after_seconds: Some(1),
                }
            ),
            format!("{:?}", NotificationSuppressionReason::AccountClosed),
            format!(
                "{:?}",
                NotificationAttemptOutcome::Failed(NotificationFailureClass::UnknownOutcome)
            ),
            format!("{:?}", NotificationTerminalSummary::Expired),
            format!("{:?}", NotificationEligibilityClass::FormerRecipientNotice),
            format!(
                "{:?}",
                NotificationDeliveryOutcome::Applied { effects: vec![] }
            ),
        ];
        for text in rendered {
            assert!(
                !text.contains(&claim_uuid),
                "claim_id lộ trong Debug: {text}"
            );
            assert!(
                !text.contains(&delivery_uuid),
                "delivery_id lộ trong Debug: {text}"
            );
        }
        let errors = [
            NotificationDeliveryError::InvalidPolicy,
            NotificationDeliveryError::ClockRollback,
            NotificationDeliveryError::SnapshotMismatch,
            NotificationDeliveryError::AssertionMismatch,
            NotificationDeliveryError::OperationConflict,
            NotificationDeliveryError::InvalidState,
            NotificationDeliveryError::GenerationExhausted,
            NotificationDeliveryError::Overflow,
            NotificationDeliveryError::InvalidRecord,
        ];
        for error in errors {
            assert_eq!(error.public_code(), "notification.delivery_not_available");
            assert_eq!(error.to_string(), "notification delivery not available");
            assert!(!format!("{error:?}").contains(&claim_uuid));
        }
    }

    fn pending_id(n: u128) -> PendingDeviceEnrollmentId {
        PendingDeviceEnrollmentId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn pending_begun_kind() -> NotificationKind {
        NotificationKind::Device(DeviceNotificationKind::PendingBegun {
            pending_id: pending_id(50),
            candidate_device_id: device(9),
        })
    }

    fn pending_cancelled_kind(cancelled_by: PendingDeviceCanceller) -> NotificationKind {
        NotificationKind::Device(DeviceNotificationKind::PendingCancelled {
            pending_id: pending_id(50),
            candidate_device_id: device(9),
            cancelled_by,
        })
    }

    fn enrolled_kind() -> NotificationKind {
        NotificationKind::Device(DeviceNotificationKind::Enrolled {
            device_id: device(9),
        })
    }

    /// Bốn biến thể kind đăng ký thiết bị AC-28 kèm nguồn đúng của
    /// chúng (begun, cancelled hai lớp actor, enrolled).
    fn device_enrollment_kinds() -> [(NotificationSource, NotificationKind); 4] {
        [
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_cancelled_kind(PendingDeviceCanceller::Primary),
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_cancelled_kind(PendingDeviceCanceller::Candidate),
            ),
            (device_registry_source(), enrolled_kind()),
        ]
    }

    fn device_registry_source() -> NotificationSource {
        NotificationSource::DeviceRegistry(
            DeviceOperationId::from_uuid(Uuid::from_u128(60)).unwrap(),
        )
    }

    #[test]
    fn pending_device_kinds_enqueue_rehydrate_claim_ac28() {
        // Begun/cancelled (cả hai lớp hủy) tới push máy chính, push
        // máy phụ và email cùng tài khoản: enqueue + rehydrate qua,
        // ưu tiên Security tự suy nhánh Device, lớp còn đủ điều
        // kiện; claim lớp cựu người nhận bị từ chối.
        let recipients = [
            push_recipient(),
            NotificationRecipient::PushDevice {
                account_id: account(1),
                device_id: device(3),
            },
            email_recipient(),
        ];
        for kind in [
            pending_begun_kind(),
            pending_cancelled_kind(PendingDeviceCanceller::Primary),
            pending_cancelled_kind(PendingDeviceCanceller::Candidate),
        ] {
            for recipient in recipients {
                let mut delivery = create_ok(
                    NotificationSource::PendingDevice(pending_id(50)),
                    kind.clone(),
                    recipient,
                    NotificationContext::Account(account(1)),
                );
                assert_eq!(delivery.priority(), NotificationPriority::Security);
                let mut restored = rehydrate_ok(&delivery, OCC);
                assert_eq!(
                    claim_as(
                        &mut restored,
                        200,
                        300,
                        NotificationEligibilityClass::FormerRecipientNotice,
                        OCC,
                    ),
                    Err(NotificationDeliveryError::AssertionMismatch)
                );
                let effects = applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
                assert_eq!(
                    effects,
                    vec![NotificationDeliveryEffect::Dispatch {
                        attempt: 1,
                        claim_id: claim_id(300),
                        claim_expires_at: ts(OCC + 60),
                        priority: NotificationPriority::Security,
                    }]
                );
            }
        }
        // Enrolled: email và push máy khác qua, Security.
        for recipient in recipients {
            let delivery = create_ok(
                device_registry_source(),
                enrolled_kind(),
                recipient,
                NotificationContext::Account(account(1)),
            );
            assert_eq!(delivery.priority(), NotificationPriority::Security);
            rehydrate_ok(&delivery, OCC);
        }
    }

    #[test]
    fn pending_device_matrix_negative_enqueue_and_rehydrate_ac28() {
        let account_context = NotificationContext::Account(account(1));
        let candidate_push = NotificationRecipient::PushDevice {
            account_id: account(1),
            device_id: device(9),
        };
        let invalid: Vec<(
            NotificationSource,
            NotificationKind,
            NotificationRecipient,
            NotificationContext,
        )> = vec![
            // Push ứng viên: cả begun lẫn cancelled.
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                candidate_push,
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_cancelled_kind(PendingDeviceCanceller::Primary),
                candidate_push,
                account_context,
            ),
            // Người nhận khác tài khoản / ngữ cảnh khác tài khoản.
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                NotificationRecipient::PushDevice {
                    account_id: account(11),
                    device_id: device(2),
                },
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                NotificationRecipient::EmailIdentity {
                    account_id: account(11),
                    email_identity_id: email_identity(4),
                },
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                push_recipient(),
                NotificationContext::Account(account(11)),
            ),
            // Ngữ cảnh Space.
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                push_recipient(),
                NotificationContext::Space(space(3)),
            ),
            // Người nhận cựu/đóng tài khoản.
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                NotificationRecipient::FormerOwnerEmail {
                    account_id: account(1),
                },
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                NotificationRecipient::RetainedClosureContact {
                    account_id: account(1),
                    closure_id: AccountClosureId::from_uuid(Uuid::from_u128(70)).unwrap(),
                },
                account_context,
            ),
            // Nguồn lệch định danh pending trong kind.
            (
                NotificationSource::PendingDevice(pending_id(51)),
                pending_begun_kind(),
                push_recipient(),
                account_context,
            ),
            // Nguồn thao tác sổ thiết bị + kind pending.
            (
                device_registry_source(),
                pending_begun_kind(),
                push_recipient(),
                account_context,
            ),
            (
                device_registry_source(),
                pending_cancelled_kind(PendingDeviceCanceller::Candidate),
                email_recipient(),
                account_context,
            ),
            // Nguồn pending + kind thiết bị khác.
            (
                NotificationSource::PendingDevice(pending_id(50)),
                enrolled_kind(),
                push_recipient(),
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                NotificationKind::Device(DeviceNotificationKind::Revoked {
                    device_id: device(9),
                }),
                push_recipient(),
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                NotificationKind::Device(DeviceNotificationKind::PrimaryTransferred {
                    from_device_id: device(2),
                    to_device_id: device(3),
                }),
                push_recipient(),
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                NotificationKind::Device(DeviceNotificationKind::EnrollmentRateLimitWarning {
                    device_id: device(9),
                    primary_device_id: device(2),
                }),
                email_recipient(),
                account_context,
            ),
            // Enrolled push tới chính thiết bị chủ thể.
            (
                device_registry_source(),
                enrolled_kind(),
                candidate_push,
                account_context,
            ),
        ];
        for (source, kind, recipient, context) in invalid {
            assert_eq!(
                NotificationDelivery::create(
                    assertion(source, kind.clone(), recipient, context),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch),
                "enqueue {kind:?}"
            );
            // Rehydrate cùng ma trận, không grandfather: bản ghi
            // giả mang đúng bộ bốn trục lệch, binding khớp để
            // SnapshotMismatch không che validate_matrix.
            let delivery = create_ok(
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                push_recipient(),
                account_context,
            );
            let mut record = delivery.to_record();
            record.source = source;
            record.kind = kind;
            record.recipient = recipient;
            record.context = context;
            let mut binding = binding_of(&delivery);
            binding.source = source;
            binding.kind = record.kind.clone();
            binding.recipient = recipient;
            binding.context = context;
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding, ts(OCC)).map(|_| ()),
                Err(NotificationDeliveryError::InvalidRecord)
            );
        }
    }

    fn revoked_kind() -> NotificationKind {
        NotificationKind::Device(DeviceNotificationKind::Revoked {
            device_id: device(9),
        })
    }

    fn primary_transferred_kind() -> NotificationKind {
        NotificationKind::Device(DeviceNotificationKind::PrimaryTransferred {
            from_device_id: device(8),
            to_device_id: device(9),
        })
    }

    #[test]
    fn revoked_primary_transferred_recipients_enqueue_rehydrate_claim() {
        // Nhân chứng nhận qua cả enqueue lẫn rehydrate: push máy
        // Active còn lại (device 2/3) và email hiện tại, ưu tiên
        // Security, lớp còn đủ điều kiện; claim lớp cựu bị từ
        // chối, claim đúng lớp phát Dispatch Security.
        let account_context = NotificationContext::Account(account(1));
        for kind in [revoked_kind(), primary_transferred_kind()] {
            for recipient in [
                push_recipient(),
                NotificationRecipient::PushDevice {
                    account_id: account(1),
                    device_id: device(3),
                },
                email_recipient(),
            ] {
                let delivery = create_ok(
                    device_registry_source(),
                    kind.clone(),
                    recipient,
                    account_context,
                );
                assert_eq!(delivery.kind().priority(), NotificationPriority::Security);
                let record = delivery.to_record();
                let binding = binding_of(&delivery);
                NotificationDelivery::rehydrate(record, binding, ts(OCC)).unwrap();
            }
            let mut delivery = create_ok(
                device_registry_source(),
                kind,
                email_recipient(),
                account_context,
            );
            assert_eq!(
                claim_as(
                    &mut delivery,
                    210,
                    310,
                    NotificationEligibilityClass::FormerRecipientNotice,
                    OCC,
                ),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
            let effects = applied_effects(claim_still(&mut delivery, 211, 311, OCC).unwrap());
            assert!(matches!(
                effects.as_slice(),
                [NotificationDeliveryEffect::Dispatch {
                    priority: NotificationPriority::Security,
                    ..
                }]
            ));
        }
        // Ức chế theo cơ chế sẵn có: nhân chứng push bị thu hồi
        // trước claim, danh tính email bị thay trước claim.
        let mut push_delivery = create_ok(
            device_registry_source(),
            revoked_kind(),
            push_recipient(),
            account_context,
        );
        assert!(matches!(
            applied_effects(
                push_delivery
                    .suppress(
                        operation_id(212),
                        NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                        ts(OCC),
                    )
                    .unwrap()
            )
            .as_slice(),
            [NotificationDeliveryEffect::NotificationSuppressed { .. }]
        ));
        let mut email_delivery = create_ok(
            device_registry_source(),
            primary_transferred_kind(),
            email_recipient(),
            account_context,
        );
        assert!(matches!(
            applied_effects(
                email_delivery
                    .suppress(
                        operation_id(213),
                        NotificationSuppressionReason::EmailIdentitySuperseded,
                        ts(OCC),
                    )
                    .unwrap()
            )
            .as_slice(),
            [NotificationDeliveryEffect::NotificationSuppressed { .. }]
        ));
    }

    #[test]
    fn revoked_primary_transferred_matrix_negative_enqueue_and_rehydrate() {
        // Ma trận âm, không grandfather: push chủ thể bị thu hồi,
        // push cả máy cũ lẫn máy mới, người nhận/ngữ cảnh khác
        // tài khoản, ngữ cảnh Space, người nhận cựu/đóng tài
        // khoản, nguồn pending cho hai kind, cặp máy trùng nhau.
        let account_context = NotificationContext::Account(account(1));
        let push_to = |device_id: DeviceId| NotificationRecipient::PushDevice {
            account_id: account(1),
            device_id,
        };
        let invalid: Vec<(
            NotificationSource,
            NotificationKind,
            NotificationRecipient,
            NotificationContext,
        )> = vec![
            // Push chính máy bị thu hồi.
            (
                device_registry_source(),
                revoked_kind(),
                push_to(device(9)),
                account_context,
            ),
            // Push máy chính cũ và máy chính mới.
            (
                device_registry_source(),
                primary_transferred_kind(),
                push_to(device(8)),
                account_context,
            ),
            (
                device_registry_source(),
                primary_transferred_kind(),
                push_to(device(9)),
                account_context,
            ),
            // Cặp máy chủ thể trùng nhau, kể cả người nhận nhân
            // chứng/email.
            (
                device_registry_source(),
                NotificationKind::Device(DeviceNotificationKind::PrimaryTransferred {
                    from_device_id: device(8),
                    to_device_id: device(8),
                }),
                push_recipient(),
                account_context,
            ),
            (
                device_registry_source(),
                NotificationKind::Device(DeviceNotificationKind::PrimaryTransferred {
                    from_device_id: device(8),
                    to_device_id: device(8),
                }),
                email_recipient(),
                account_context,
            ),
            // Người nhận khác tài khoản / ngữ cảnh khác tài khoản.
            (
                device_registry_source(),
                revoked_kind(),
                NotificationRecipient::PushDevice {
                    account_id: account(11),
                    device_id: device(2),
                },
                account_context,
            ),
            (
                device_registry_source(),
                primary_transferred_kind(),
                NotificationRecipient::EmailIdentity {
                    account_id: account(11),
                    email_identity_id: email_identity(4),
                },
                account_context,
            ),
            (
                device_registry_source(),
                revoked_kind(),
                push_recipient(),
                NotificationContext::Account(account(11)),
            ),
            (
                device_registry_source(),
                primary_transferred_kind(),
                email_recipient(),
                NotificationContext::Account(account(11)),
            ),
            // Ngữ cảnh Space.
            (
                device_registry_source(),
                revoked_kind(),
                push_recipient(),
                NotificationContext::Space(space(3)),
            ),
            (
                device_registry_source(),
                primary_transferred_kind(),
                email_recipient(),
                NotificationContext::Space(space(3)),
            ),
            // Người nhận cựu/đóng tài khoản (H4 không mở đường
            // former cho hai kind này).
            (
                device_registry_source(),
                revoked_kind(),
                NotificationRecipient::FormerOwnerEmail {
                    account_id: account(1),
                },
                account_context,
            ),
            (
                device_registry_source(),
                primary_transferred_kind(),
                NotificationRecipient::RetainedClosureContact {
                    account_id: account(1),
                    closure_id: AccountClosureId::from_uuid(Uuid::from_u128(70)).unwrap(),
                },
                account_context,
            ),
            // Nguồn pending cho hai kind sổ thiết bị.
            (
                NotificationSource::PendingDevice(pending_id(50)),
                revoked_kind(),
                push_recipient(),
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                primary_transferred_kind(),
                email_recipient(),
                account_context,
            ),
        ];
        for (source, kind, recipient, context) in invalid {
            assert_eq!(
                NotificationDelivery::create(
                    assertion(source, kind.clone(), recipient, context),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch),
                "enqueue {kind:?}"
            );
            // Rehydrate cùng ma trận, không grandfather bản ghi
            // cũ vi phạm: binding khớp để SnapshotMismatch không
            // che validate_matrix.
            let delivery = create_ok(
                device_registry_source(),
                revoked_kind(),
                push_recipient(),
                account_context,
            );
            let mut record = delivery.to_record();
            record.source = source;
            record.kind = kind;
            record.recipient = recipient;
            record.context = context;
            let mut binding = binding_of(&delivery);
            binding.source = source;
            binding.kind = record.kind.clone();
            binding.recipient = recipient;
            binding.context = context;
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding, ts(OCC)).map(|_| ()),
                Err(NotificationDeliveryError::InvalidRecord)
            );
        }
    }

    #[test]
    fn qa_revoked_transferred_no_grandfather_terminal_and_cross_account_subject() {
        // QA biên: bản ghi đã terminal (suppressed) bị sửa thành
        // push chủ thể vẫn không rehydrate được — ma trận xét
        // trước trạng thái, không grandfather theo tuổi/trạng
        // thái bản ghi. Push chủ thể mang account_id khác nhưng
        // ngữ cảnh khớp account_id đó cũng bị từ chối: cấm push
        // chủ thể không phụ thuộc tài khoản trình bày.
        let account_context = NotificationContext::Account(account(1));
        for (kind, subject) in [
            (revoked_kind(), device(9)),
            (primary_transferred_kind(), device(8)),
            (primary_transferred_kind(), device(9)),
        ] {
            let mut delivery = create_ok(
                device_registry_source(),
                kind.clone(),
                push_recipient(),
                account_context,
            );
            delivery
                .suppress(
                    operation_id(220),
                    NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                    ts(OCC),
                )
                .unwrap();
            let subject_push = NotificationRecipient::PushDevice {
                account_id: account(1),
                device_id: subject,
            };
            let mut record = delivery.to_record();
            record.recipient = subject_push;
            let mut binding = binding_of(&delivery);
            binding.recipient = subject_push;
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding, ts(OCC)).map(|_| ()),
                Err(NotificationDeliveryError::InvalidRecord)
            );
            // Chủ thể trình dưới tài khoản khác, ngữ cảnh khớp
            // tài khoản đó: vẫn lệch ma trận ở enqueue.
            assert_eq!(
                NotificationDelivery::create(
                    assertion(
                        device_registry_source(),
                        kind,
                        NotificationRecipient::PushDevice {
                            account_id: account(11),
                            device_id: subject,
                        },
                        NotificationContext::Account(account(11)),
                    ),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
        }
    }

    #[test]
    fn pending_device_h4_regression_suppress_and_late_claim_ac28() {
        // H4 giữ nguyên: FormerOwner đúng 3, FormerOwnerEmail
        // đúng 9, FormerMember 0 trên chính các kind đó.
        let space_context = NotificationContext::Space(space(3));
        for kind in [
            LifecycleEventKind::TransferCommitted,
            LifecycleEventKind::SourceDeletionConfirmed,
            LifecycleEventKind::SourceDeletionFailed,
        ] {
            create_ok(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwner,
                    kind,
                },
                push_recipient(),
                space_context,
            );
            assert_eq!(
                NotificationDelivery::create(
                    assertion(
                        lifecycle_source(),
                        NotificationKind::Lifecycle {
                            target: NotifyTarget::FormerMember,
                            kind,
                        },
                        push_recipient(),
                        space_context,
                    ),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
        }
        for kind in [
            LifecycleEventKind::AccountClosedDeletingSpace,
            LifecycleEventKind::AccountClosureTransferStarted,
            LifecycleEventKind::TransferCopyStarted,
            LifecycleEventKind::TransferCommitted,
            LifecycleEventKind::TransferTimedOut,
            LifecycleEventKind::SourceDeletionConfirmed,
            LifecycleEventKind::SourceDeletionFailed,
            LifecycleEventKind::ProviderDeletionFailed,
            LifecycleEventKind::SpaceDeleted,
        ] {
            create_ok(
                lifecycle_source(),
                NotificationKind::Lifecycle {
                    target: NotifyTarget::FormerOwnerEmail(account(1)),
                    kind,
                },
                NotificationRecipient::FormerOwnerEmail {
                    account_id: account(1),
                },
                space_context,
            );
            assert_eq!(
                NotificationDelivery::create(
                    assertion(
                        lifecycle_source(),
                        NotificationKind::Lifecycle {
                            target: NotifyTarget::FormerMember,
                            kind,
                        },
                        email_recipient(),
                        space_context,
                    ),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
        }
        // Suppress theo cơ chế sẵn có: thiết bị người nhận bị thu
        // hồi trước claim (push), danh tính email bị thay trước
        // claim (email); lý do lệch dạng người nhận bị từ chối.
        let mut push_delivery = create_ok(
            NotificationSource::PendingDevice(pending_id(50)),
            pending_begun_kind(),
            push_recipient(),
            NotificationContext::Account(account(1)),
        );
        assert_eq!(
            push_delivery.suppress(
                operation_id(200),
                NotificationSuppressionReason::EmailIdentitySuperseded,
                ts(OCC),
            ),
            Err(NotificationDeliveryError::AssertionMismatch)
        );
        assert_eq!(
            applied_effects(
                push_delivery
                    .suppress(
                        operation_id(201),
                        NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                        ts(OCC),
                    )
                    .unwrap()
            ),
            vec![NotificationDeliveryEffect::NotificationSuppressed {
                reason: NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
            }]
        );
        let mut email_delivery = create_ok(
            NotificationSource::PendingDevice(pending_id(50)),
            pending_cancelled_kind(PendingDeviceCanceller::Primary),
            email_recipient(),
            NotificationContext::Account(account(1)),
        );
        assert_eq!(
            applied_effects(
                email_delivery
                    .suppress(
                        operation_id(202),
                        NotificationSuppressionReason::EmailIdentitySuperseded,
                        ts(OCC),
                    )
                    .unwrap()
            ),
            vec![NotificationDeliveryEffect::NotificationSuppressed {
                reason: NotificationSuppressionReason::EmailIdentitySuperseded,
            }]
        );
        // Begun claim được sau mốc hết hạn pending (TTL 900 giây):
        // không ức chế vì pending hết hạn, giao muộn vẫn nhân chứng.
        let mut late = create_ok(
            NotificationSource::PendingDevice(pending_id(50)),
            pending_begun_kind(),
            push_recipient(),
            NotificationContext::Account(account(1)),
        );
        let effects = applied_effects(claim_still(&mut late, 203, 303, OCC + 901).unwrap());
        assert!(matches!(
            effects.as_slice(),
            [NotificationDeliveryEffect::Dispatch {
                priority: NotificationPriority::Security,
                ..
            }]
        ));
    }

    #[test]
    fn qa_pending_kinds_negative_matrix_completion_ac28() {
        // QA độc lập AC-28: bổ sung ma trận âm còn thiếu — cả bốn
        // biến thể kind đăng ký thiết bị (begun, cancelled hai lớp
        // actor, enrolled) × người nhận cựu/đóng tài khoản, ngữ
        // cảnh Space, người nhận/ngữ cảnh khác tài khoản, push
        // chủ thể; lệch nguồn từng kind và nguồn chéo họ; delivery
        // trùng UUID nguồn. Mọi ca bị từ chối ở cả enqueue lẫn
        // rehydrate, không grandfather.
        let account_context = NotificationContext::Account(account(1));
        let kinds = device_enrollment_kinds();
        let invalid_recipients: Vec<(NotificationRecipient, NotificationContext)> = vec![
            (
                NotificationRecipient::FormerOwnerEmail {
                    account_id: account(1),
                },
                account_context,
            ),
            (
                NotificationRecipient::RetainedClosureContact {
                    account_id: account(1),
                    closure_id: AccountClosureId::from_uuid(Uuid::from_u128(70)).unwrap(),
                },
                account_context,
            ),
            (push_recipient(), NotificationContext::Space(space(3))),
            (email_recipient(), NotificationContext::Space(space(3))),
            (
                NotificationRecipient::PushDevice {
                    account_id: account(11),
                    device_id: device(2),
                },
                account_context,
            ),
            (
                NotificationRecipient::EmailIdentity {
                    account_id: account(11),
                    email_identity_id: email_identity(4),
                },
                account_context,
            ),
            (push_recipient(), NotificationContext::Account(account(11))),
            (
                NotificationRecipient::PushDevice {
                    account_id: account(1),
                    device_id: device(9),
                },
                account_context,
            ),
        ];
        let mut invalid: Vec<(
            NotificationSource,
            NotificationKind,
            NotificationRecipient,
            NotificationContext,
        )> = Vec::new();
        for (source, kind) in &kinds {
            for (recipient, context) in &invalid_recipients {
                invalid.push((*source, kind.clone(), *recipient, *context));
            }
        }
        invalid.extend([
            // Nguồn pending lệch định danh trong kind, cả begun
            // lẫn cancelled.
            (
                NotificationSource::PendingDevice(pending_id(51)),
                pending_begun_kind(),
                push_recipient(),
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(51)),
                pending_cancelled_kind(PendingDeviceCanceller::Candidate),
                email_recipient(),
                account_context,
            ),
            // Nguồn pending + enrolled, nguồn sổ thiết bị + kind
            // pending, nguồn chéo họ với kind đăng ký thiết bị và
            // kind vòng đời.
            (
                NotificationSource::PendingDevice(pending_id(50)),
                enrolled_kind(),
                push_recipient(),
                account_context,
            ),
            (
                device_registry_source(),
                pending_begun_kind(),
                email_recipient(),
                account_context,
            ),
            (
                device_registry_source(),
                pending_cancelled_kind(PendingDeviceCanceller::Primary),
                push_recipient(),
                account_context,
            ),
            (
                lifecycle_source(),
                pending_begun_kind(),
                push_recipient(),
                account_context,
            ),
            (
                NotificationSource::PendingDevice(pending_id(50)),
                lifecycle_kind(),
                push_recipient(),
                NotificationContext::Space(space(3)),
            ),
            (
                device_registry_source(),
                lifecycle_kind(),
                push_recipient(),
                NotificationContext::Space(space(3)),
            ),
        ]);
        assert!(invalid.len() >= 40, "{}", invalid.len());
        for (source, kind, recipient, context) in invalid {
            assert_eq!(
                NotificationDelivery::create(
                    assertion(source, kind.clone(), recipient, context),
                    ts(OCC),
                )
                .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch),
                "enqueue {kind:?}"
            );
            let delivery = create_ok(
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                push_recipient(),
                account_context,
            );
            let mut record = delivery.to_record();
            record.source = source;
            record.kind = kind;
            record.recipient = recipient;
            record.context = context;
            let mut binding = binding_of(&delivery);
            binding.source = source;
            binding.kind = record.kind.clone();
            binding.recipient = recipient;
            binding.context = context;
            assert_eq!(
                NotificationDelivery::rehydrate(record, binding, ts(OCC)).map(|_| ()),
                Err(NotificationDeliveryError::InvalidRecord)
            );
        }
        // Delivery trùng UUID nguồn pending/sổ thiết bị bị từ
        // chối ngay enqueue dù ma trận còn lại hợp lệ.
        for (delivery, source, kind) in [
            (
                delivery_id(50),
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
            ),
            (delivery_id(60), device_registry_source(), enrolled_kind()),
        ] {
            let assertion = VerifiedNotificationEnqueueAssertion::from_server_verification(
                delivery,
                source,
                kind,
                push_recipient(),
                account_context,
                ts(OCC),
                policy(),
            );
            assert_eq!(
                NotificationDelivery::create(assertion, ts(OCC)).map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
        }
    }

    #[test]
    fn qa_pending_kinds_suppression_reason_matrix_ac28() {
        // QA độc lập AC-28: ma trận ức chế đầy đủ bốn biến thể
        // kind × push/email × sáu lý do. Push chỉ nhận đóng tài
        // khoản/thu hồi thiết bị/mất push token; email chỉ nhận
        // đóng tài khoản/email đã thay; lý do không gian và
        // không tới được trình trực tiếp luôn bị từ chối. Lý do
        // sai không mutate: claim sau đó vẫn qua.
        let kinds = device_enrollment_kinds();
        let reasons = [
            (NotificationSuppressionReason::AccountClosed, true, true),
            (
                NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                true,
                false,
            ),
            (NotificationSuppressionReason::PushTokenMissing, true, false),
            (
                NotificationSuppressionReason::EmailIdentitySuperseded,
                false,
                true,
            ),
            (
                NotificationSuppressionReason::NoLongerSpaceMember,
                false,
                false,
            ),
            (
                NotificationSuppressionReason::RecipientUnreachable,
                false,
                false,
            ),
        ];
        for (source, kind) in kinds {
            for (recipient, is_push) in [(push_recipient(), true), (email_recipient(), false)] {
                for (reason, push_ok, email_ok) in reasons {
                    let mut delivery = create_ok(
                        source,
                        kind.clone(),
                        recipient,
                        NotificationContext::Account(account(1)),
                    );
                    let result = delivery.suppress(operation_id(200), reason, ts(OCC));
                    if if is_push { push_ok } else { email_ok } {
                        assert_eq!(
                            applied_effects(result.unwrap()),
                            vec![NotificationDeliveryEffect::NotificationSuppressed { reason }]
                        );
                        assert_eq!(delivery.generation(), 2);
                        assert!(matches!(
                            delivery.state,
                            NotificationDeliveryState::Suppressed {
                                attempts_done: 0,
                                ..
                            }
                        ));
                    } else {
                        assert_eq!(
                            result.map(|_| ()),
                            Err(NotificationDeliveryError::AssertionMismatch)
                        );
                        assert_eq!(delivery.generation(), 1);
                        assert!(matches!(
                            applied_effects(claim_still(&mut delivery, 201, 300, OCC).unwrap())
                                .as_slice(),
                            [NotificationDeliveryEffect::Dispatch { attempt: 1, .. }]
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn qa_pending_delivery_claim_retry_suppress_time_boundaries_ac28() {
        // QA độc lập AC-28: biên thời gian enqueue/claim/ức chế/
        // thử lại của kind pending — tuổi giao đúng mốc qua, quá
        // một giây bị chặn; claim hết hạn đúng mốc thu hồi
        // thành lần thử hai; ức chế
        // claim đang bay tính lần thử đã tiêu hao; thử lại đúng
        // mốc hẹn qua và NoChange không tiêu hao định danh; kết
        // cục tại/sau hết hạn claim bị từ chối.
        let account_context = NotificationContext::Account(account(1));
        let begun = || {
            create_ok(
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                push_recipient(),
                account_context,
            )
        };
        // Enqueue đúng mốc tuổi giao (OCC + 1000) qua, quá một
        // giây và sự kiện ở tương lai bị từ chối.
        let at_deadline = NotificationDelivery::create(
            assertion(
                NotificationSource::PendingDevice(pending_id(50)),
                pending_begun_kind(),
                push_recipient(),
                account_context,
            ),
            ts(OCC + 1000),
        )
        .unwrap();
        assert_eq!(at_deadline.generation(), 1);
        assert_eq!(
            NotificationDelivery::create(
                assertion(
                    NotificationSource::PendingDevice(pending_id(50)),
                    pending_begun_kind(),
                    push_recipient(),
                    account_context,
                ),
                ts(OCC + 1001),
            )
            .map(|_| ()),
            Err(NotificationDeliveryError::AssertionMismatch)
        );
        let future = VerifiedNotificationEnqueueAssertion::from_server_verification(
            delivery_id(101),
            NotificationSource::PendingDevice(pending_id(50)),
            pending_begun_kind(),
            push_recipient(),
            account_context,
            ts(OCC + 1),
            policy(),
        );
        assert_eq!(
            NotificationDelivery::create(future, ts(OCC)).map(|_| ()),
            Err(NotificationDeliveryError::AssertionMismatch)
        );
        // Claim đúng mốc tuổi giao qua; quá mốc bị InvalidState,
        // observe đúng mốc NoChange không tiêu hao định danh, quá
        // mốc hết hạn và thử lại exact AlreadyApplied.
        let mut delivery = begun();
        assert!(matches!(
            applied_effects(claim_still(&mut delivery, 200, 300, OCC + 1000).unwrap()).as_slice(),
            [NotificationDeliveryEffect::Dispatch {
                attempt: 1,
                claim_expires_at,
                ..
            }] if *claim_expires_at == ts(OCC + 1060)
        ));
        let mut delivery = begun();
        assert_eq!(
            claim_still(&mut delivery, 200, 300, OCC + 1001).map(|_| ()),
            Err(NotificationDeliveryError::InvalidState)
        );
        assert_eq!(delivery.generation(), 1);
        assert_eq!(
            delivery.observe_time(operation_id(201), ts(OCC + 1000)),
            Ok(NotificationDeliveryOutcome::NoChange)
        );
        assert_eq!(
            applied_effects(
                delivery
                    .observe_time(operation_id(201), ts(OCC + 1001))
                    .unwrap()
            ),
            vec![NotificationDeliveryEffect::NotificationExpired { attempts_done: 0 }]
        );
        assert_eq!(
            delivery.observe_time(operation_id(201), ts(OCC + 1001)),
            Ok(NotificationDeliveryOutcome::AlreadyApplied)
        );
        assert_eq!(
            claim_still(&mut delivery, 202, 301, OCC + 1001).map(|_| ()),
            Err(NotificationDeliveryError::InvalidState)
        );
        // Ức chế sau mốc tuổi giao vẫn terminal hóa bản ghi chưa
        // terminal theo lý do hợp lệ (không có trần tuổi cho
        // suppress trong doc module).
        let mut delivery = create_ok(
            NotificationSource::PendingDevice(pending_id(50)),
            pending_cancelled_kind(PendingDeviceCanceller::Primary),
            email_recipient(),
            account_context,
        );
        assert_eq!(
            applied_effects(
                delivery
                    .suppress(
                        operation_id(200),
                        NotificationSuppressionReason::EmailIdentitySuperseded,
                        ts(OCC + 1001),
                    )
                    .unwrap()
            ),
            vec![NotificationDeliveryEffect::NotificationSuppressed {
                reason: NotificationSuppressionReason::EmailIdentitySuperseded,
            }]
        );
        // Claim hết hạn: trước mốc hết hạn chưa thu hồi được, đúng
        // mốc thu hồi thành lần thử hai; kết cục của claim cũ
        // bị từ chối; ức chế claim đang bay tính hai lần thử và
        // khóa mọi đường sau đó trừ thử lại exact.
        let mut delivery = begun();
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        assert_eq!(
            claim_still(&mut delivery, 201, 301, OCC + 59).map(|_| ()),
            Err(NotificationDeliveryError::InvalidState)
        );
        assert!(matches!(
            applied_effects(claim_still(&mut delivery, 201, 301, OCC + 60).unwrap()).as_slice(),
            [NotificationDeliveryEffect::Dispatch { attempt: 2, .. }]
        ));
        assert_eq!(
            delivery
                .record_outcome(
                    operation_id(202),
                    claim_id(300),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 61),
                )
                .map(|_| ()),
            Err(NotificationDeliveryError::AssertionMismatch)
        );
        assert_eq!(
            applied_effects(
                delivery
                    .suppress(
                        operation_id(203),
                        NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                        ts(OCC + 62),
                    )
                    .unwrap()
            ),
            vec![NotificationDeliveryEffect::NotificationSuppressed {
                reason: NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
            }]
        );
        assert!(matches!(
            delivery.state,
            NotificationDeliveryState::Suppressed {
                attempts_done: 2,
                ..
            }
        ));
        assert_eq!(
            delivery
                .record_outcome(
                    operation_id(204),
                    claim_id(301),
                    NotificationAttemptOutcome::Delivered,
                    0,
                    ts(OCC + 62),
                )
                .map(|_| ()),
            Err(NotificationDeliveryError::InvalidState)
        );
        assert_eq!(
            delivery.suppress(
                operation_id(203),
                NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                ts(OCC + 62),
            ),
            Ok(NotificationDeliveryOutcome::AlreadyApplied)
        );
        assert_eq!(
            delivery
                .suppress(
                    operation_id(203),
                    NotificationSuppressionReason::AccountClosed,
                    ts(OCC + 62),
                )
                .map(|_| ()),
            Err(NotificationDeliveryError::OperationConflict)
        );
        assert_eq!(
            delivery
                .suppress(
                    operation_id(205),
                    NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                    ts(OCC + 63),
                )
                .map(|_| ()),
            Err(NotificationDeliveryError::InvalidState)
        );
        // Thử lại: backoff lần một 10 giây jitter tối đa +2 hẹn
        // OCC+12; claim sớm một giây NoChange không tiêu hao định
        // danh thao tác/claim, đúng mốc qua lần thử hai; ức chế
        // trong lúc chờ thử lại tính số lần đã thử.
        let mut delivery = begun();
        applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
        assert_eq!(
            applied_effects(
                fail(
                    &mut delivery,
                    201,
                    300,
                    NotificationFailureClass::TransientProvider,
                    2,
                    OCC,
                )
                .unwrap()
            ),
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 1,
                next_attempt_at: ts(OCC + 12),
            }]
        );
        let generation = delivery.generation();
        assert_eq!(
            claim_still(&mut delivery, 202, 301, OCC + 11),
            Ok(NotificationDeliveryOutcome::NoChange)
        );
        assert_eq!(delivery.generation(), generation);
        assert!(matches!(
            applied_effects(claim_still(&mut delivery, 202, 301, OCC + 12).unwrap()).as_slice(),
            [NotificationDeliveryEffect::Dispatch { attempt: 2, .. }]
        ));
        assert_eq!(
            applied_effects(
                fail(
                    &mut delivery,
                    203,
                    301,
                    NotificationFailureClass::TransientProvider,
                    -4,
                    OCC + 12,
                )
                .unwrap()
            ),
            vec![NotificationDeliveryEffect::NotificationRetryScheduled {
                attempt: 2,
                next_attempt_at: ts(OCC + 28),
            }]
        );
        applied_effects(
            delivery
                .suppress(
                    operation_id(204),
                    NotificationSuppressionReason::DeviceRevokedOrLoggedOut,
                    ts(OCC + 13),
                )
                .unwrap(),
        );
        assert!(matches!(
            delivery.state,
            NotificationDeliveryState::Suppressed {
                attempts_done: 2,
                ..
            }
        ));
        // Kết cục tại hoặc sau mốc hết hạn bị từ chối, không tiêu hao op.
        for recorded_at in [OCC + 60, OCC + 500] {
            let mut delivery = begun();
            applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap());
            let before = delivery.to_record();
            assert_eq!(
                delivery
                    .record_outcome(
                        operation_id(201),
                        claim_id(300),
                        NotificationAttemptOutcome::Delivered,
                        0,
                        ts(recorded_at)
                    )
                    .unwrap_err(),
                NotificationDeliveryError::InvalidState
            );
            assert_eq!(delivery.state(), before.state());
            assert_eq!(delivery.generation(), before.generation());
            assert_eq!(
                delivery.to_record().last_operation(),
                before.last_operation()
            );
        }
        // Khẳng định đủ điều kiện quan sát trước mốc sự kiện cuối
        // hoặc sau now bị từ chối không mutate, claim hợp lệ sau
        // đó vẫn qua.
        let mut delivery = begun();
        for observed_at in [OCC - 1, OCC + 1] {
            let assertion = eligibility(
                &delivery,
                NotificationEligibilityClass::RecipientStillEligible,
                observed_at,
            );
            assert_eq!(
                delivery
                    .claim(operation_id(200), claim_id(300), assertion, ts(OCC))
                    .map(|_| ()),
                Err(NotificationDeliveryError::AssertionMismatch)
            );
            assert_eq!(delivery.generation(), 1);
        }
        assert!(matches!(
            applied_effects(claim_still(&mut delivery, 200, 300, OCC).unwrap()).as_slice(),
            [NotificationDeliveryEffect::Dispatch { attempt: 1, .. }]
        ));
    }
}
