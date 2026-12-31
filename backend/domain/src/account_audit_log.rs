//! Sổ nhật ký bảo mật cấp tài khoản (§11, FR-01/FR-02/FR-02a/FR-02b/
//! FR-11/FR-13/FR-15/R9): aggregate [`AccountAuditLog`] là đích tiêu
//! thụ phía server của mọi hiệu ứng audit cấp tài khoản mà các
//! aggregate nguồn đã phát — genesis tạo tài khoản (entry
//! `AccountCreated` do module này sở hữu, append tại chỗ trong
//! [`crate::account_creation::plan_account_creation`]), sổ thiết bị
//! ([`crate::device_registry::DeviceRegistryEffect::RecordAudit`]),
//! đổi email ([`crate::email_change::EmailChangeEffect::RecordAudit`]),
//! kết nối cloud
//! ([`crate::cloud_connection::CloudConnectionEffect::Audit`]), sao
//! lưu két ([`crate::vault_backup::VaultBackupEffect::Audit`]),
//! chuyển két
//! ([`crate::vault_transfer::VaultTransferEffect::RecordAudit`]),
//! đóng tài khoản
//! ([`crate::account_closure::AccountClosureEffect::Audit`]) và
//! giới hạn lần thử khóa khôi phục
//! ([`crate::recovery_key_attempts::RecoveryKeyAttemptEffect::RecordAudit`],
//! CTO-AUTH-01 bổ sung 22/12/2026) và phòng thủ OTP
//! ([`crate::otp_passkey_defence::OtpDefenceEffect::RecordAudit`],
//! CTO-AUTH-01/CTO-NOTIFY-01 bổ sung 22/12/2026: chỉ đốt
//! challenge nhân chứng cửa sổ 24 giờ và mã đúng sau sai;
//! phát hành/sai 1–4/hết hạn/thay thế/cooldown/trần/đúng
//! không sai và passkey cố ý không kind).
//! Khóa tài khoản phòng thủ
//! ([`crate::account_lock::AccountLockEffect::RecordAudit`],
//! CTO-AUTH-01 bổ sung 22/12/2026: bốn kind
//! `Locked`/`UnlockInitiated`/`UnlockCancelled`/
//! `UnlockEffectuated`, tổng 46 kind; lý do chỉ ở `Locked` cộng
//! lớp thẩm quyền, chủ thể `None`, actor thiết bị tin cậy mang
//! thiết bị, cặp phòng thủ/khóa khôi phục không thiết bị,
//! effectuate `System`, khởi tạo từ cặp phòng thủ không khả
//! thi).
//! Phạm vi thu hẹp có chủ đích: chỉ nhật ký phía server của đúng một
//! tài khoản. Module này **không** tuyên bố AC nào đạt; thông báo/
//! push/email đi kèm sự kiện, xuất nhật ký, múi giờ/i18n, tìm kiếm/
//! lọc phía server, nhật ký vận hành, nhật ký token broker (§4.4),
//! chống sửa/hash-chain/chữ ký (G2, không mật mã sản phẩm trước G2),
//! job purge thật, DB/HTTP đều ngoài phạm vi. Xem nhật ký không thêm
//! `SensitiveAction` §4.4, không đòi grant xác thực lại và không
//! tiêu hao `SensitiveOperationId` trong phần này.
//!
//! Domain **cấm** nhận email, tên thiết bị, token, khóa, tên tệp,
//! đường dẫn provider, hash, kích thước byte, địa chỉ IP hay PII vào
//! aggregate, bản ghi, khẳng định, hiệu ứng, lỗi hay log. Entry chỉ
//! giữ payload tối thiểu đóng: sequence, nguồn (định danh thao tác
//! nguồn), kind (union đóng bọc nguyên chín enum kind hiện có cộng
//! `AccountCreated` genesis, tổng 46 kind), actor đóng, chủ thể đóng
//! và `occurred_at`. Không kind đăng nhập/passkey/phiên (passkey cố
//! ý không kind riêng), không entry lượt xem space/tệp (§11:
//! không ghi từng lượt xem, xem nhật ký không ghi entry), không kind
//! cấu hình space/di chuyển cloud (thuộc sổ space), không kind tự
//! do/chuỗi, không chủ thể danh tính email/space/tệp.
//!
//! # Pha đóng, genesis, đóng tài khoản
//!
//! Aggregate gắn bất biến một [`AccountId`], pha đóng `Open -> Closed
//! -> Finished -> Deleted`, với `Closed -> Deleted` trực tiếp khi
//! purge làm rỗng sổ (tài khoản đóng không nghĩa vụ xóa nền
//! `DeletionTaskState::NotRequired` không bao giờ phát
//! `DeletionTaskFinished`: sổ ở `Closed` tới khi purge rỗng; còn
//! nghĩa vụ chờ thì purge làm rỗng bị chặn, xem mục Purge).
//! Genesis nguyên tử trong bundle tạo tài khoản: sổ rỗng
//! `generation = 1` qua `AccountAuditLog::create` (không tự cấp
//! quyền tạo tài khoản), kế hoạch genesis append `AccountCreated`
//! sequence 1 tại chỗ (khẳng định mint nội bộ sau khi mọi điều kiện
//! genesis đã qua, actor thiết bị đầu tiên, chủ thể đúng thiết bị
//! đó, `occurred_at = now`), sổ trả ra `generation = 2`,
//! `last_sequence = 1`. Genesis rỗng tự thân không phải sổ hợp lệ
//! của tài khoản đã tạo. Append đầu tiên khác `AccountCreated`, hoặc
//! `AccountCreated` ở sequence khác 1 (kể cả sau khi genesis đã
//! purge), đều bị từ chối fail-closed. `Open` append mọi kind trừ
//! `DeletionTaskFinished`; append `AccountClosed` chuyển `Closed`
//! trong cùng lần ghi. `Closed` chỉ append `DeletionTaskFinished`
//! (chuyển `Finished`); `Finished`/`Deleted` không append mới.
//! `Deleted` là tombstone terminal: entry đã xóa hết, chỉ giữ
//! sequence/purged/mốc sự kiện cuối/fingerprint thao tác cuối để thử
//! lại exact không hồi sinh; tầng gọi giữ hàng tombstone vĩnh viễn
//! phía CSDL, domain không có đường xóa tombstone. Trong giao dịch
//! đóng tài khoản, tầng gọi append mọi audit nguồn khác của giao
//! dịch đó (ví dụ vô hiệu chuyển két, ngắt kết nối) **trước**
//! `AccountClosed` append cuối cùng; lỗi append bất kỳ bước nào
//! rollback toàn giao dịch nguồn, không ghi nửa vời.
//!
//! Ba đường đóng tài khoản không mang định danh thao tác trong chữ
//! ký hiện có đóng fail-closed bằng nghĩa vụ tầng gọi (không đổi
//! aggregate nguồn ở phần này):
//! `observe_obligation_outcome`/`observe_authorization_revoked` dùng
//! đúng `operation_id` trong bằng chứng nghĩa vụ đã trình;
//! `observe_time` khi kết cục `Applied` phát `DeletionTaskFinished`
//! thì tầng gọi mint đúng một
//! [`crate::ids::AccountClosureOperationId`] cho giao dịch đó, tiêu
//! hao/khử trùng lặp vĩnh viễn như dưới. Kết cục `NoChange`/
//! `AlreadyApplied` của nguồn không mint/không append (thử lại nguồn
//! exact trả kết cục đã ghi từ sổ khử trùng lặp tầng gọi, không
//! append lại). Không định danh nguồn thì không mint được khẳng
//! định append — không đường append không assertion.
//!
//! # Append: chỉ từ kết cục `Applied` của aggregate nguồn
//!
//! [`AccountAuditLog::append`] chỉ nhận
//! [`VerifiedAccountAuditAppendAssertion`] (trường riêng tư, không
//! `Clone`, tiêu hao theo giá trị kể cả khi bị từ chối). Bất biến
//! tầng gọi: chỉ mint khẳng định từ kết cục `Applied` của aggregate
//! nguồn trong **cùng giao dịch** mà hiệu ứng audit của kết cục đó
//! chứa đúng kind này, với actor/chủ thể/`occurred_at` là của chính
//! thao tác nguồn đó; constructor `from_server_verification` là
//! khẳng định của tầng gọi sau khi đã kiểm điều đó, tự thân không
//! chứng minh được (rủi ro tồn dư như mọi khẳng định
//! `from_server_verification` khác; thiết bị trong actor là thiết bị
//! thực hiện thao tác nguồn theo snapshot/grant của nguồn, domain
//! không tự chứng minh được thiết bị đó). Domain đối chiếu chéo mọi
//! trục trình bày theo ma trận đóng nguồn/kind/actor/chủ thể: nguồn
//! khớp họ kind, chủ thể đúng họ của kind, actor `Account` bắt buộc
//! mang thiết bị trừ các ngoại lệ không phiên thiết bị tin cậy: hủy
//! đổi email bằng OTP email cũ (`PendingChangeCancelled
//! { OldEmailOtp }`), trình khóa khôi phục chưa gắn phiên tin cậy
//! (lần sai không hết TTL/thành công sau sai, nguồn
//! `RecoveryKeyAttempt`) và trình mã OTP (đốt không hết TTL/mã
//! đúng sau sai, nguồn `OtpAttempt`, actor `Account { device_id:
//! None }` duy nhất — có thiết bị cũng lệch); kind hệ thống quan
//! sát được là actor `System` — với khóa khôi phục chỉ lần sai hết
//! TTL (`AttemptFailed { attempt_expired: true }`) là `System`,
//! với OTP chỉ đốt do admission hết TTL
//! (`ChallengeBurned { attempt_expired: true }`) là `System` duy
//! nhất, còn xoay khóa (`KeyRotated`, nguồn `RecoveryKeyRotation`
//! tách rời nguồn lần thử) bắt buộc actor tài khoản mang thiết bị
//! thực hiện xoay, chủ thể khóa khôi phục và OTP luôn `None`;
//! payload dưới sàn/trần khả thi (khóa khôi phục: `AttemptFailed`
//! số sai 0, `AttemptSucceededAfterFailures` số sai trước 0,
//! `KeyRotated` phiên bản dưới 2; OTP:
//! `VerifiedAfterFailures` số sai trước ngoài 1..=4) cũng lệch ma
//! trận — còn lại actor tài khoản. Actor không mang `AccountId`
//! riêng: sổ gắn bất biến một tài khoản, actor tài khoản luôn là chủ
//! sổ. Lệch ma trận là `AssertionMismatch` kể cả khi mốc sự kiện
//! cũng sai.
//!
//! Thứ tự kiểm append cố định, lỗi ở bước nào dừng ở đó, sổ không
//! đổi khi lỗi, khẳng định đã trình bị cháy: (1) chính sách lưu cùng
//! bản ghi còn dương cả hai trục + đồng hồ (`now` không trước mốc
//! tạo sổ và không trước `occurred_at` entry cuối, rollback bị từ
//! chối kể cả thử lại); (2) gắn kết tài khoản + ma trận đóng; (3)
//! nhận diện thử lại/xung đột theo khóa `(source UUID, kind)` bằng
//! nhau toàn bộ gồm payload kind — exact mọi trục còn lại với entry
//! còn theo dõi hoặc fingerprint append cuối là `AlreadyApplied`
//! không hiệu ứng/không tăng `generation` kể cả sổ đầy/`generation`
//! cực đại/pha `Closed`/`Finished` — nhưng **không** ở pha
//! `Deleted`: tombstone không còn entry theo dõi và thao tác cuối
//! là fingerprint purge, nên thử lại append exact ở `Deleted`
//! fail-closed `InvalidPhase` ở bước pha, không hồi sinh và không
//! `AlreadyApplied` từ domain (kết cục thử lại exact khi đó do sổ
//! khử trùng lặp vĩnh viễn của tầng gọi trả, xem mục Idempotency;
//! đây là errata phân xử vòng vai, thay câu brief gốc cho thử lại
//! exact cả ở `Deleted`). Cùng khóa khác trục hoặc cùng UUID khác
//! kind (mỗi thao tác nguồn phát đúng một audit cấp tài khoản,
//! không cặp đa-audit) hoặc UUID trùng fingerprint purge cuối là
//! xung đột; (4) pha/vị trí kind; (5) mốc sự kiện không
//! trước genesis, không sau `now`, không lùi so với entry cuối,
//! không dung sai đồng hồ; (6) trần entry theo dõi — đầy là
//! `LogFull` fail-closed không bỏ/ghi đè/tự purge, **trừ**
//! `AccountClosed`/`DeletionTaskFinished` được vượt trần (mỗi kind
//! tối đa một lần trong đời sổ nên vượt tối đa 2 entry; trần không
//! được kẹt giao dịch đóng tài khoản/tác vụ xóa nền), sổ đầy là lỗi
//! giao dịch nguồn phía tầng gọi, hành vi sản phẩm khi đầy chờ
//! Smith; (7) sequence/`generation` checked, sequence đơn điệu từ 1
//! không tái dùng kể cả sau purge/tombstone, `generation` tăng đúng
//! 1 mỗi lần ghi `Applied`, tràn là lỗi không mutate.
//!
//! Chính sách [`AccountAuditLogPolicy`] (trần entry theo dõi +
//! retention giây) do tầng gọi truyền tường minh, lưu cùng bản ghi,
//! cả hai dương mới hợp lệ (trần ít nhất 1 để genesis vừa); trần và
//! retention đã chốt ở
//! [`crate::cto_policy::SECURITY_AUDIT_MAX_ENTRIES`] /
//! [`crate::cto_policy::SECURITY_AUDIT_RETENTION_SECS`]
//! (CTO-LEDGER-01/CTO-LOG-01, constructor
//! [`AccountAuditLogPolicy::cto`]), không `Default`. `validate`
//! thực thi cả hai trần CTO ở genesis/dựng lại/mọi mutation.
//! Đổi chính sách là ghi lại bản ghi + binding kỳ vọng mới cùng giao
//! dịch ở tầng gọi; domain không tự nới trần/kéo dài retention và
//! không tự xóa trong append/xem. **Hợp đồng cấu hình:** tầng gọi
//! không được kéo dài `retention_seconds` trên sổ mà thao tác cuối
//! đang là fingerprint purge — rehydrate kiểm fingerprint đó khả
//! thi tại mốc purge của nó theo retention lưu trữ (mốc biên +
//! retention không vượt mốc purge), nên retention dài hơn làm bản
//! ghi bất khả thi và sổ brick `InvalidRecord` vĩnh viễn, kể cả
//! tombstone `Deleted` không còn append nào thay fingerprint.
//! Muốn kéo dài retention phải di trú chính sách theo giai đoạn:
//! giá trị mới chỉ áp cho sổ chưa mang fingerprint purge (tài
//! khoản mới, hoặc sau append kế tiếp đã thay fingerprint cuối),
//! sổ còn fingerprint purge giữ nguyên retention đã lưu trong bản
//! ghi + binding kỳ vọng của chính sổ đó (tombstone giữ vĩnh
//! viễn), không ghi đè hàng loạt theo cấu hình toàn cục. Rút ngắn
//! retention cũng chỉ áp theo cùng giai đoạn đó mới có hiệu lực
//! từ lần purge kế tiếp.
//!
//! # Purge theo retention, xem nhật ký
//!
//! [`AccountAuditLog::purge_expired`] xóa tiền tố entry có
//! `occurred_at + retention_seconds <= now` (cộng checked; tràn thì
//! entry chưa hết hạn, giữ lại), nhận aggregate đóng tài khoản hiện
//! tại của cùng tài khoản đọc trong cùng giao dịch (như
//! [`crate::space_audit_log::SpaceAuditLog::purge_expired`] nhận
//! vòng đời space): purge được ở `Open`/`Closed`/`Finished`
//! (retention áp cả sau khi đóng tài khoản), nhưng purge làm rỗng
//! sổ `Closed` chỉ được khi chính aggregate đó xác nhận
//! `DeletionTaskState::NotRequired` — tác vụ còn `Pending`, đã
//! `Finished` mà entry `DeletionTaskFinished` chưa append, hay
//! snapshot chưa đóng lệch pha đều chặn lần purge làm rỗng đó
//! (`InvalidPhase`, không tiêu hao định danh, sổ không đổi) để
//! worker chạy muộn luôn append được sự kiện cuối; purge một phần
//! còn entry chưa hết hạn không bị chặn bởi tác vụ, và sau khi sự
//! kiện cuối đã append (`Finished`) purge rỗng thành tombstone như
//! thường. Lệch tài khoản ở aggregate đóng là `SnapshotMismatch`.
//! Riêng pha `Closed`: `closure_id` của aggregate đóng phải khớp
//! chủ thể `AccountClosure(closure_id)` của entry `AccountClosed`
//! còn theo dõi — aggregate cấy ghép cùng tài khoản nhưng
//! `closure_id` khác (kể cả `NotRequired`) là `SnapshotMismatch`,
//! kiểm trước thử lại exact như lệch tài khoản, không mutate/không
//! tiêu hao định danh purge; purge làm rỗng `Closed` mà entry
//! `AccountClosed` không còn theo dõi để đối chiếu cũng fail-closed
//! `SnapshotMismatch` (không chứng minh được aggregate trình vào là
//! lần đóng của chính sổ này), vỏ audit giữ nguyên cho sự kiện cuối.
//! Thứ tự kiểm: chính sách → đồng hồ → gắn kết tài khoản +
//! `closure_id` (khi còn entry đối chiếu) → thử lại purge exact (cùng
//! [`AccountAuditOperationId`] + cùng `now` với fingerprint purge
//! cuối là `AlreadyApplied`, kể cả sổ đã `Deleted` bởi chính lần
//! purge đó) → UUID trùng entry còn theo dõi/fingerprint append
//! cuối là xung đột → pha `Deleted` là `InvalidPhase` → hết hạn →
//! chặn làm rỗng `Closed` khi còn chờ sự kiện cuối như trên.
//! Không entry hết hạn là `NoChange` không ghi/không tăng
//! `generation`/không tiêu hao định danh (trình lại đúng định danh
//! cho lần purge sau vẫn được). Purge làm rỗng sổ `Open` vẫn `Open`
//! (sequence/purged giữ dấu vết, append tiếp sequence kế); purge
//! làm rỗng sổ `Closed`/`Finished` chuyển `Deleted` tombstone trong
//! cùng lần ghi, phát đúng cặp hiệu ứng `AuditEntriesPurged` rồi
//! `AuditLogDeleted` với `entry_count` bằng `count` của chính lần
//! purge đó. Purge một phần không đổi pha. Lịch/job purge thật thuộc
//! tầng gọi: gọi định kỳ với định danh mới mỗi lần thử ghi, nhịp
//! chạy và giá trị retention/trần chốt ở tầng cấu hình khi Smith
//! duyệt số, ghi vào data map công bố trước G6 (metadata nhật ký tài
//! khoản là dữ liệu cá nhân, §4.2).
//!
//! [`AccountAuditLog::entries_visible`] chỉ trả entry khi đồng thời:
//! pha `Open`; aggregate đóng tài khoản và sổ thiết bị truyền vào
//! cùng `account_id` với sổ (lệch là `SnapshotMismatch`); tài khoản
//! còn `Active` theo chính aggregate đóng tài khoản
//! (`account_state()`), không boolean tự khai; thiết bị trình diện
//! là `TrustedPrimary` hoặc `TrustedSecondary` theo
//! `AccountDeviceRegistry::trust_state` của chính sổ thiết bị đó.
//! Thiết bị chưa tin cậy/đã thu hồi/không rõ (phiên chỉ-OTP không
//! trình được thiết bị tin cậy), tài khoản khác, tài khoản đã đóng,
//! pha khác `Open` đều `NotAuthorized` generic. Chờ đổi email mất
//! email cũ không chặn xem (không thuộc danh sách hẹp FR-02b; hàm
//! không nhận hạn chế đổi email). Thứ tự kiểm: `limit = 0` là
//! `InvalidLimit` → pha → gắn kết tài khoản → đồng hồ → thẩm quyền.
//! Trả entry còn theo dõi `sequence > after_sequence` tăng dần, tối
//! đa `limit` do tầng gọi cấp tường minh (không mặc định trang).
//! Xem không ghi entry, không đổi `generation`.
//!
//! # Hiệu ứng đóng, phi-hiệu-ứng
//!
//! Hiệu ứng enum đóng, thứ tự cố định, đúng một hiệu ứng mỗi lần ghi
//! `Applied` (cặp purge-tombstone là ngoại lệ duy nhất):
//! `AuditEntryRecorded { sequence }`, `AuditEntriesPurged { count,
//! through_sequence }`, `AuditLogDeleted { entry_count }`.
//! Phi-hiệu-ứng tường minh: không thông báo/push/email, không thu
//! hồi phiên/thiết bị/lease, không xoay epoch, không hủy lời mời,
//! không giải phóng quota, không xóa nội dung/đối tượng provider/
//! token — các nghĩa vụ đó thuộc aggregate nguồn phát hiệu ứng của
//! chúng, sổ này chỉ ghi/xóa nhật ký của chính nó. Tích hợp genesis
//! giữ nguyên phi-hiệu-ứng của kế hoạch tạo tài khoản (không phiên/
//! passkey/gói/space/cloud/thông báo).
//!
//! # Idempotency, bản ghi, hợp đồng tầng gọi
//!
//! Khóa khử trùng lặp append `(source UUID, kind)`; purge
//! [`AccountAuditOperationId`] không nới theo kind, một UUID không
//! tái dùng giữa các biến thể nguồn, định danh purge và mọi không
//! gian định danh thao tác của cùng tài khoản. Domain chỉ nhận diện
//! entry còn theo dõi + thao tác cuối; tầng gọi khử trùng lặp **vĩnh
//! viễn** theo `(account_id, source UUID, kind)` cho append và
//! `(account_id, operation UUID)` cho purge, bao cả A-B-A sau khi
//! entry đã purge/sổ đã tombstone. Bị từ chối không tiêu hao định
//! danh nhưng khẳng định đã trình bị cháy. Kết cục thử lại exact
//! là của sổ khử trùng lặp vĩnh viễn đó: tầng gọi tra sổ **trước**
//! khi mint khẳng định/append và trả kết cục đã ghi cho thử lại
//! exact, không trông chờ domain nhận diện ngoài entry còn theo
//! dõi + thao tác cuối — cụ thể thử lại append exact khi sổ đã
//! `Deleted` bị domain từ chối `InvalidPhase` fail-closed (không
//! phải `AlreadyApplied`, không hồi sinh), và chính sổ khử trùng
//! lặp tầng gọi là nơi trả kết cục exact đó; thử lại purge exact
//! còn là thao tác cuối thì domain vẫn trả `AlreadyApplied` kể cả
//! `Deleted`. Một giao dịch duy nhất
//! cho mỗi thao tác nguồn: ghi bản ghi aggregate nguồn CAS
//! `generation` + append sổ CAS `generation` + outbox hiệu ứng của
//! cả hai + sổ khử trùng lặp vĩnh viễn; lỗi bất kỳ bước nào (kể cả
//! `LogFull`) rollback toàn bộ, không để hiệu ứng nguồn đã commit mà
//! audit thiếu, và ngược lại. Genesis: một giao dịch ghi năm bản
//! ghi bundle (gồm sổ nhật ký `generation = 2` entry sequence 1) +
//! đặt chỗ danh tính email + fingerprint tạo tài khoản như hợp đồng
//! hiện hành. Mọi giá trị thẩm quyền (kết cục nguồn, actor/chủ thể/
//! `occurred_at`, `now`, chính sách) suy từ CSDL/server trong cùng
//! giao dịch, không từ request/đồng hồ máy khách; chỉ mint khẳng
//! định sau khi kiểm kết cục `Applied` + hiệu ứng audit đúng kind
//! của chính giao dịch đó. Rate-limit endpoint xem nhật ký/nộp
//! khẳng định; lỗi generic tránh oracle tồn tại tài khoản/entry.
//!
//! [`AccountAuditLog::to_record`]/`AccountAuditLog::rehydrate`:
//! binding kỳ vọng độc lập (tài khoản + chính sách) suy từ hàng tài
//! khoản/CSDL, không chép từ bản ghi; lệch là `SnapshotMismatch`,
//! chính sách không dương là `InvalidPolicy`. Dựng lại fail-closed
//! mọi bản ghi bất khả thi: sequence không liên tục từ
//! `first_sequence`; `occurred_at` giảm/trước genesis/sau `now`;
//! trục entry lệch ma trận; trùng `(UUID, kind)` hoặc một UUID mang
//! hai entry; `AccountCreated` ngoài sequence 1; `AccountClosed`/
//! `DeletionTaskFinished` trùng hoặc sai thứ tự (sau `AccountClosed`
//! chỉ được một `DeletionTaskFinished` và là entry cuối); pha lệch
//! entry còn theo dõi (`Open` mang entry đóng/kết thúc, `Finished`
//! mà entry cuối không phải `DeletionTaskFinished`, `Deleted` còn
//! entry hoặc thao tác cuối không phải purge làm rỗng);
//! `purged_count`/`first_sequence` lệch sequence; fingerprint thao
//! tác cuối lệch entry cuối/`generation`; fingerprint purge không
//! khả thi tại mốc purge của nó theo retention lưu trữ (mốc biên +
//! retention checked vượt mốc purge, mốc biên là `last_occurred_at`
//! khi entry rỗng và `created_at` khi còn entry); `generation`
//! ngoài khoảng khả thi exact suy từ genesis + số entry đã ghi
//! (`last_sequence` append, genesis tính trong đó) + số lần purge —
//! mỗi lần purge xóa ít nhất một entry nên số lần purge suy từ
//! `generation` không quá `purged_count` (trần, không chỉ sàn),
//! fingerprint purge cuối không xóa quá số entry còn lại sau các
//! lần purge trước, và nếu chỉ có đúng một lần purge thì lần đó xóa
//! toàn bộ `purged_count`. Pha `Closed` mà entry `AccountClosed` đã
//! purge là hợp lệ theo pha lưu trữ; rehydrate chỉ chứng minh tính
//! khả thi của bản ghi, không chứng minh toàn bộ lịch sử — hàng rào
//! binding + CSDL tầng gọi là chịu lực (rủi ro tồn dư như các
//! aggregate khác).
//!
//! Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục/fingerprint không
//! `Clone`/`Copy`/`Default`/`Serialize`; entry/policy/source/kind/
//! actor/chủ thể/pha không `Default`/`Serialize` (policy/source/
//! kind/actor/chủ thể/pha `Clone`/`Copy` là trục giá trị cố ý, entry
//! không `Clone`), không cache qua request; `Debug` che toàn bộ,
//! lỗi ra ngoài chỉ `public_code` generic duy nhất
//! `account.audit_log_not_available`.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của tài
//! khoản, họ `AccountAudit` chỉ `Purge` kết cục `Applied` (append
//! không mục riêng, UUID nguồn đã ghi ở họ của nó; purge `NoChange`
//! không ghi sổ) — tra trước purge, ghi sau kết cục trong cùng
//! giao dịch. Module này không đổi hành vi/API vì đích đó.
//!
//! # Điểm chờ Smith, đóng fail-closed / tham số hóa
//!
//! Giá trị + chặn trên trần/retention, hành vi sản phẩm khi sổ đầy
//! (hiện fail-closed chặn giao dịch nguồn trừ hai kind đóng vượt
//! trần), nhịp job purge và ghi retention vào data map công bố;
//! người xem hiện mọi thiết bị tin cậy (chính + phụ) của tài khoản
//! còn `Active` (thu hẹp chỉ máy chính hoặc đòi xác thực lại §4.4
//! chờ Smith trước khi nối endpoint); ma trận actor `System`/
//! `Account` cho kind sao lưu/chuyển két báo lỗi và dọn dẹp hiện
//! đóng theo ma trận trên, hiển thị phân biệt sự kiện hệ thống quan
//! sát được và múi giờ chờ G2/Smith; sổ sau đóng tài khoản hiện giữ
//! tới hết retention rồi tombstone, không xem được sau đóng, không
//! xóa ngay khi tác vụ xóa nền kết thúc (giữ lâu hơn vì pháp lý/
//! bằng chứng hay xóa sớm hơn vì riêng tư chờ Smith/tư vấn pháp lý
//! trước G6, cùng số phận hàng tombstone); payload tối thiểu đã
//! loại email cũ/mới, tên thiết bị, kích thước sao lưu/chuyển két
//! (xác nhận không cần hiển thị các trục đó); chống sửa/hash-chain/
//! chữ ký chờ G2, xuất nhật ký cho người dùng chưa có đường chờ
//! Smith/pháp lý.
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLog;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountAuditLog>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLogRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountAuditLogRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::VerifiedAccountAuditAppendAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedAccountAuditAppendAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountAuditEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountAuditOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditOperationFingerprint;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountAuditOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLog;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<AccountAuditLog>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditEntry;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountAuditEntry>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLog;
//! let _log = AccountAuditLog::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLogRecord;
//! let _record = AccountAuditLogRecord::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::VerifiedAccountAuditAppendAssertion;
//! let _assertion = VerifiedAccountAuditAppendAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLogPolicy;
//! let _policy = AccountAuditLogPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLog;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditLog>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLogRecord;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditLogRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::VerifiedAccountAuditAppendAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedAccountAuditAppendAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditEffect;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditEffect;
//! let _value = AccountAuditEffect::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditOutcome;
//! let _value = AccountAuditOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditOperationFingerprint;
//! let _value = AccountAuditOperationFingerprint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditEntry;
//! let _value = AccountAuditEntry::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditActor;
//! let _value = AccountAuditActor::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditSource;
//! let _value = AccountAuditSource::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditKind;
//! let _value = AccountAuditKind::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditSubject;
//! let _value = AccountAuditSubject::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLogPhase;
//! let _value = AccountAuditLogPhase::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditOutcome;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditOperationFingerprint;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditEntry;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditEntry>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLogPolicy;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditLogPolicy>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditActor;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditActor>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditSource;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditSource>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditKind;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditKind>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditSubject;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditSubject>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLogPhase;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountAuditLogPhase>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountAuditLogRecord::from_storage` (arity 11),
//! `AccountAuditLog::rehydrate` (arity 3)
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
//! use duovault_domain::account_audit_log::AccountAuditLogRecord;
//! let _ = AccountAuditLogRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_audit_log::AccountAuditLog;
//! let _ = AccountAuditLog::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier A)
//!
//! `VerifiedAccountAuditAppendAssertion::from_server_verification`,
//! `AccountAuditLog::create` đã thu xuống `pub(crate)`: caller hợp lệ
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
//! let _ = duovault_domain::account_audit_log::VerifiedAccountAuditAppendAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::account_audit_log::AccountAuditLog::create;
//! ```

use std::collections::HashSet;
use std::fmt;

use thiserror::Error;
use uuid::Uuid;

use crate::account_closure::{
    AccountClosure, AccountClosureAuditKind, AccountClosureState, DeletionTaskState,
};
use crate::account_lock::{AccountLockAuditKind, AccountLockAuthorityKind};
use crate::cloud_connection::CloudConnectionAuditKind;
use crate::device_registry::{AccountDeviceRegistry, DeviceRegistryAuditKind};
use crate::email_change::{EmailChangeAuditKind, EmailChangeCancellationChannel};
use crate::ids::{
    AccountAuditOperationId, AccountClosureId, AccountClosureOperationId,
    AccountCreationOperationId, AccountId, AccountLockOperationId, CloudConnectionId,
    CloudConnectionOperationId, DeviceId, DeviceOperationId, EmailChangeOperationId,
    OtpVerificationAttemptId, RecoveryKeyAttemptId, RecoveryKeyRotationOperationId,
    VaultBackupOperationId, VaultSnapshotId, VaultTransferId, VaultTransferOperationId,
};
use crate::invite::UnixSeconds;
use crate::lease::AccountState;
use crate::otp_passkey_defence::OtpAuditKind;
use crate::recovery_key_attempts::RecoveryKeyAttemptAuditKind;
use crate::sensitive_action::DeviceTrustState;
use crate::vault_backup::VaultBackupAuditKind;
use crate::vault_transfer::VaultTransferAuditKind;

const PUBLIC_CODE: &str = "account.audit_log_not_available";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Getter `Copy` cùng tên trường cho aggregate và bản ghi của nó:
/// một định nghĩa duy nhất thay vì chép từng getter giống hệt ở
/// hai kiểu (getter có doc riêng vẫn viết tường minh).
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

/// Chính sách sổ nhật ký tài khoản do tầng gọi truyền tường minh và
/// lưu cùng bản ghi: trần số entry theo dõi + retention (giây) trước
/// khi entry purge được. Trần và retention đã chốt ở
/// [`crate::cto_policy::SECURITY_AUDIT_MAX_ENTRIES`] /
/// [`crate::cto_policy::SECURITY_AUDIT_RETENTION_SECS`]
/// (CTO-LEDGER-01/CTO-LOG-01, constructor
/// [`AccountAuditLogPolicy::cto`]); không `Default`; cả hai dương
/// mới hợp lệ (trần ít nhất 1 để genesis vừa), genesis/dựng lại/mọi
/// mutation kiểm tính dương và không vượt hằng CTO. Không kéo dài
/// `retention_seconds` trên sổ đang mang fingerprint purge làm
/// thao tác cuối (brick rehydrate) — di trú chính sách theo giai
/// đoạn như hợp đồng cấu hình ở doc module.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountAuditLogPolicy {
    pub max_tracked_entries: u64,
    pub retention_seconds: i64,
}

impl AccountAuditLogPolicy {
    /// Tính dương hai trục, dùng chung cho genesis sổ, mọi mutation
    /// và kiểm cấu trúc chính sách audit trong kế hoạch tạo tài
    /// khoản (một định nghĩa duy nhất, không chép trục kiểm).
    pub(crate) fn validate(self) -> Result<(), AccountAuditLogError> {
        if self.max_tracked_entries == 0
            || self.max_tracked_entries > crate::cto_policy::SECURITY_AUDIT_MAX_ENTRIES
            || self.retention_seconds <= 0
            || self.retention_seconds > crate::cto_policy::SECURITY_AUDIT_RETENTION_SECS
        {
            return Err(AccountAuditLogError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Pha đóng của sổ: `Open` ghi/xem/purge theo luật từng đường;
/// `Closed` sau `AccountClosed` chỉ nhận `DeletionTaskFinished`/
/// purge; `Finished` sau `DeletionTaskFinished` chỉ purge; `Deleted`
/// terminal tombstone, không hồi sinh.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountAuditLogPhase {
    Open,
    Closed,
    Finished,
    Deleted,
}

/// Nguồn của một entry: đúng định danh thao tác của aggregate nguồn
/// đã phát hiệu ứng audit. Một UUID không tái dùng giữa các biến thể
/// này và [`AccountAuditOperationId`] của purge, cũng không tái dùng
/// trong mọi không gian định danh thao tác của cùng tài khoản (xem
/// doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountAuditSource {
    Genesis(AccountCreationOperationId),
    Device(DeviceOperationId),
    EmailChange(EmailChangeOperationId),
    CloudConnection(CloudConnectionOperationId),
    VaultBackup(VaultBackupOperationId),
    VaultTransfer(VaultTransferOperationId),
    AccountClosure(AccountClosureOperationId),
    RecoveryKeyAttempt(RecoveryKeyAttemptId),
    /// Thao tác xoay khóa khôi phục, tách rời nguồn lần thử để
    /// audit `KeyRotated` không dùng chung UUID với audit lần
    /// thử hết TTL quan sát trong cùng giao dịch xoay.
    RecoveryKeyRotation(RecoveryKeyRotationOperationId),
    /// Đúng lần thử kiểm mã OTP gây sự kiện đốt/đúng sau sai;
    /// chỉ trục nguồn khử trùng lặp, payload kind không mang
    /// challenge/email/passkey ID.
    OtpAttempt(OtpVerificationAttemptId),
    /// Đúng thao tác khóa/mở tài khoản gây sự kiện; payload kind
    /// chỉ lý do ở `Locked` + lớp thẩm quyền, không
    /// email/IP/passkey/văn bản tự do.
    AccountLock(AccountLockOperationId),
}

impl AccountAuditSource {
    const fn operation_uuid(self) -> Uuid {
        match self {
            Self::Genesis(id) => id.as_uuid(),
            Self::Device(id) => id.as_uuid(),
            Self::EmailChange(id) => id.as_uuid(),
            Self::CloudConnection(id) => id.as_uuid(),
            Self::VaultBackup(id) => id.as_uuid(),
            Self::VaultTransfer(id) => id.as_uuid(),
            Self::AccountClosure(id) => id.as_uuid(),
            Self::RecoveryKeyAttempt(id) => id.as_uuid(),
            Self::RecoveryKeyRotation(id) => id.as_uuid(),
            Self::OtpAttempt(id) => id.as_uuid(),
            Self::AccountLock(id) => id.as_uuid(),
        }
    }
}

/// Loại sự kiện của entry: `AccountCreated` genesis do module này sở
/// hữu cộng union đóng bọc nguyên chín enum kind hiện có của aggregate
/// nguồn (tổng 46 kind), không sao chép biến thể, không kind tự
/// do/chuỗi, không biến thể lượt xem/đăng nhập/passkey/phiên.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountAuditKind {
    AccountCreated,
    Device(DeviceRegistryAuditKind),
    EmailChange(EmailChangeAuditKind),
    CloudConnection(CloudConnectionAuditKind),
    VaultBackup(VaultBackupAuditKind),
    VaultTransfer(VaultTransferAuditKind),
    AccountClosure(AccountClosureAuditKind),
    RecoveryKeyAttempt(RecoveryKeyAttemptAuditKind),
    Otp(OtpAuditKind),
    AccountLock(AccountLockAuditKind),
}

impl AccountAuditKind {
    const fn is_account_created(self) -> bool {
        matches!(self, Self::AccountCreated)
    }

    const fn is_account_closed(self) -> bool {
        matches!(
            self,
            Self::AccountClosure(AccountClosureAuditKind::AccountClosed)
        )
    }

    const fn is_deletion_task_finished(self) -> bool {
        matches!(
            self,
            Self::AccountClosure(AccountClosureAuditKind::DeletionTaskFinished)
        )
    }

    /// Hai kind đóng được vượt trần entry theo dõi (mỗi kind tối đa
    /// một lần trong đời sổ): trần không được kẹt giao dịch đóng tài
    /// khoản/tác vụ xóa nền.
    const fn may_exceed_cap(self) -> bool {
        self.is_account_closed() || self.is_deletion_task_finished()
    }

    /// Pha sau khi append kind này nếu nó là kind đóng
    /// (`AccountClosed` → `Closed`, `DeletionTaskFinished` →
    /// `Finished`); `None` cho kind thường (pha giữ nguyên khi
    /// append, `Open` khi suy từ fingerprint append cuối lúc dựng
    /// lại). Một định nghĩa duy nhất cho append + rehydrate.
    const fn phase_after_append(self) -> Option<AccountAuditLogPhase> {
        if self.is_account_closed() {
            Some(AccountAuditLogPhase::Closed)
        } else if self.is_deletion_task_finished() {
            Some(AccountAuditLogPhase::Finished)
        } else {
            None
        }
    }
}

/// Ai gây ra sự kiện: chủ sổ thực hiện thao tác nguồn trên một thiết
/// bị, hoặc hệ thống quan sát được (kết nối cloud suy giảm/phục hồi,
/// dọn dẹp/hết hạn, hoàn tất đổi email đang chờ, tác vụ xóa nền kết
/// thúc, lần thử khóa khôi phục/OTP hết TTL). `device_id = None`
/// chỉ cho hủy đổi email bằng OTP email cũ, trình khóa khôi phục
/// chưa gắn phiên thiết bị tin cậy và trình mã OTP (đốt không hết
/// TTL/mã đúng sau sai, duy nhất `None`); mọi actor tài khoản khác
/// bắt buộc `Some`, riêng xoay khóa khôi phục bắt buộc thiết bị
/// thực hiện xoay (ma trận đóng ở doc module). Đóng, không biến
/// thể tự do.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountAuditActor {
    Account { device_id: Option<DeviceId> },
    System,
}

/// Chủ thể của sự kiện, đóng theo họ kind: thiết bị đích, kết nối
/// cloud, ảnh chụp két, lần chuyển két hoặc lần đóng tài khoản;
/// `None` cho kind không chủ thể riêng (đổi email, cấu hình/tắt sao
/// lưu). Không chủ thể danh tính email, space hay tệp (space/tệp
/// thuộc sổ space).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountAuditSubject {
    None,
    Device(DeviceId),
    CloudConnection(CloudConnectionId),
    VaultSnapshot(VaultSnapshotId),
    VaultTransfer(VaultTransferId),
    AccountClosure(AccountClosureId),
}

/// Một entry nhật ký đã ghi, payload tối thiểu đóng. Không email/tên
/// thiết bị/token/khóa/tên tệp/đường dẫn provider/hash/kích thước/
/// IP/PII. Không `Clone`: tầng gọi đọc qua
/// [`AccountAuditLog::entries_visible`]/bản ghi và tự ánh xạ sang lưu
/// trữ trong cùng giao dịch.
#[derive(PartialEq, Eq)]
pub struct AccountAuditEntry {
    pub sequence: u64,
    pub source: AccountAuditSource,
    pub kind: AccountAuditKind,
    pub actor: AccountAuditActor,
    pub subject: AccountAuditSubject,
    pub occurred_at: UnixSeconds,
}

impl AccountAuditEntry {
    const fn axes(&self) -> EntryAxes {
        EntryAxes {
            source: self.source,
            kind: self.kind,
            actor: self.actor,
            subject: self.subject,
            occurred_at: self.occurred_at,
        }
    }
}

/// Khẳng định append trường riêng tư, không `Clone`, tiêu hao theo
/// giá trị kể cả khi bị từ chối. Chỉ mint từ kết cục `Applied` của
/// aggregate nguồn trong cùng giao dịch mà hiệu ứng audit của kết
/// cục đó chứa đúng kind này, với actor/chủ thể/`occurred_at` của
/// chính thao tác nguồn đó (bất biến tầng gọi ở doc module); genesis
/// `AccountCreated` mint nội bộ trong kế hoạch tạo tài khoản.
pub struct VerifiedAccountAuditAppendAssertion {
    account_id: AccountId,
    source: AccountAuditSource,
    kind: AccountAuditKind,
    actor: AccountAuditActor,
    subject: AccountAuditSubject,
    occurred_at: UnixSeconds,
}

impl VerifiedAccountAuditAppendAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied` của
    /// aggregate nguồn + hiệu ứng audit đúng kind trong cùng giao
    /// dịch. Hàm này không tự kiểm được kết cục đó; nghĩa vụ mint
    /// đúng và khử trùng lặp định danh nguồn thuộc tầng gọi (doc
    /// module).
    #[must_use]
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        source: AccountAuditSource,
        kind: AccountAuditKind,
        actor: AccountAuditActor,
        subject: AccountAuditSubject,
        occurred_at: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            source,
            kind,
            actor,
            subject,
            occurred_at,
        }
    }

    const fn axes(&self) -> EntryAxes {
        EntryAxes {
            source: self.source,
            kind: self.kind,
            actor: self.actor,
            subject: self.subject,
            occurred_at: self.occurred_at,
        }
    }
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần sau lần ghi
/// `Applied`, enum đóng thứ tự cố định (cặp purge-tombstone
/// `AuditEntriesPurged` rồi `AuditLogDeleted` là ngoại lệ duy nhất
/// hai hiệu ứng). Phi-hiệu-ứng ở doc module: không biến thể thông
/// báo/thu hồi/xoay epoch/hủy lời mời/giải phóng quota/xóa nội dung.
#[derive(PartialEq, Eq)]
pub enum AccountAuditEffect {
    AuditEntryRecorded {
        sequence: u64,
    },
    AuditEntriesPurged {
        count: u64,
        through_sequence: u64,
    },
    /// Sổ `Closed`/`Finished` purge làm rỗng thành tombstone
    /// `Deleted`; `entry_count` bằng `count` của chính lần purge đó.
    AuditLogDeleted {
        entry_count: u64,
    },
}

/// Kết cục một lần ghi sổ.
#[derive(PartialEq, Eq)]
pub enum AccountAuditOutcome {
    Applied {
        effects: Vec<AccountAuditEffect>,
    },
    /// Thử lại exact theo khóa khử trùng lặp (append: `(source UUID,
    /// kind)` exact mọi trục với entry còn theo dõi/fingerprint
    /// append cuối — không có ở pha `Deleted`, nơi thử lại append
    /// exact là `InvalidPhase` và kết cục exact do sổ khử trùng lặp
    /// vĩnh viễn tầng gọi trả; purge: exact thao tác cuối, kể cả
    /// `Deleted`): không hiệu ứng mới, không ghi.
    AlreadyApplied,
    /// Purge không entry hết hạn: không ghi, không tiêu hao định
    /// danh.
    NoChange,
}

/// Fingerprint thao tác cuối đã ghi, mọi trục trình bày, cho
/// idempotency thử lại ngay sau nó. Tầng gọi vẫn khử trùng lặp vĩnh
/// viễn theo `(account_id, source UUID, kind)` cho append và
/// `(account_id, operation UUID)` cho purge (A-B-A).
#[derive(PartialEq, Eq)]
pub enum AccountAuditOperationFingerprint {
    Append {
        source: AccountAuditSource,
        kind: AccountAuditKind,
        actor: AccountAuditActor,
        subject: AccountAuditSubject,
        occurred_at: UnixSeconds,
        sequence: u64,
        resulting_generation: u64,
    },
    Purge {
        operation_id: AccountAuditOperationId,
        now: UnixSeconds,
        count: u64,
        through_sequence: u64,
        resulting_generation: u64,
    },
}

impl AccountAuditOperationFingerprint {
    const fn operation_uuid(&self) -> Uuid {
        match self {
            Self::Append { source, .. } => source.operation_uuid(),
            Self::Purge { operation_id, .. } => operation_id.as_uuid(),
        }
    }

    /// Năm trục của fingerprint append; `None` cho purge (purge không
    /// nới theo kind khi đối chiếu thử lại).
    const fn append_axes(&self) -> Option<EntryAxes> {
        match *self {
            Self::Append {
                source,
                kind,
                actor,
                subject,
                occurred_at,
                ..
            } => Some(EntryAxes {
                source,
                kind,
                actor,
                subject,
                occurred_at,
            }),
            Self::Purge { .. } => None,
        }
    }

    const fn from_axes(axes: EntryAxes, sequence: u64, resulting_generation: u64) -> Self {
        Self::Append {
            source: axes.source,
            kind: axes.kind,
            actor: axes.actor,
            subject: axes.subject,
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
                subject,
                occurred_at,
                sequence,
                resulting_generation,
            } => Self::Append {
                source,
                kind,
                actor,
                subject,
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
        }
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: tài khoản +
/// chính sách suy từ hàng tài khoản/CSDL, không lấy từ chính bản ghi
/// hay request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedAccountAuditLogBinding {
    pub account_id: AccountId,
    pub policy: AccountAuditLogPolicy,
}

/// Lỗi sổ nhật ký. Mọi biến thể cùng một `public_code` generic và
/// cùng thông điệp hiển thị: không oracle phân biệt tài khoản/entry/
/// actor tồn tại hay lý do từ chối ra ngoài.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum AccountAuditLogError {
    #[error("account audit log not available")]
    InvalidPolicy,
    #[error("account audit log not available")]
    ClockRollback,
    #[error("account audit log not available")]
    SnapshotMismatch,
    #[error("account audit log not available")]
    AssertionMismatch,
    #[error("account audit log not available")]
    OperationConflict,
    #[error("account audit log not available")]
    InvalidPhase,
    #[error("account audit log not available")]
    LogFull,
    #[error("account audit log not available")]
    NotAuthorized,
    #[error("account audit log not available")]
    InvalidLimit,
    #[error("account audit log not available")]
    SequenceExhausted,
    #[error("account audit log not available")]
    GenerationExhausted,
    #[error("account audit log not available")]
    InvalidRecord,
}

impl AccountAuditLogError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    AccountAuditLogPolicy,
    AccountAuditLogPhase,
    AccountAuditSource,
    AccountAuditKind,
    AccountAuditActor,
    AccountAuditSubject,
    AccountAuditEntry,
    VerifiedAccountAuditAppendAssertion,
    AccountAuditEffect,
    AccountAuditOutcome,
    AccountAuditOperationFingerprint,
    ExpectedAccountAuditLogBinding,
    AccountAuditLogError,
);

/// Năm trục trình bày của một entry (nguồn, kind, actor, chủ thể,
/// mốc sự kiện) gộp một chỗ dùng chung cho khẳng định, entry lưu
/// trữ/công khai và fingerprint append: đối chiếu exact khi thử lại/
/// dựng lại là so một giá trị này thay vì liệt kê từng trường ở mỗi
/// nơi.
#[derive(Clone, Copy, PartialEq, Eq)]
struct EntryAxes {
    source: AccountAuditSource,
    kind: AccountAuditKind,
    actor: AccountAuditActor,
    subject: AccountAuditSubject,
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
    const fn to_entry(self) -> AccountAuditEntry {
        AccountAuditEntry {
            sequence: self.sequence,
            source: self.axes.source,
            kind: self.axes.kind,
            actor: self.axes.actor,
            subject: self.axes.subject,
            occurred_at: self.axes.occurred_at,
        }
    }

    const fn from_entry(entry: &AccountAuditEntry) -> Self {
        Self {
            sequence: entry.sequence,
            axes: entry.axes(),
        }
    }
}

/// Kết cục thử lại một thao tác đã ghi: exact mọi trục là
/// `AlreadyApplied` không hiệu ứng, lệch bất kỳ trục nào là xung đột.
fn retry_outcome(exact: bool) -> Result<AccountAuditOutcome, AccountAuditLogError> {
    if exact {
        Ok(AccountAuditOutcome::AlreadyApplied)
    } else {
        Err(AccountAuditLogError::OperationConflict)
    }
}

/// Mốc sự kiện/mốc biên đã hết retention chính sách tại `now` chưa,
/// cộng checked: tràn thì chưa hết hạn, giữ lại. Dùng chung cho
/// purge và kiểm khả thi fingerprint purge khi dựng lại.
fn retention_expired(occurred_at: UnixSeconds, retention_seconds: i64, now: UnixSeconds) -> bool {
    occurred_at
        .get()
        .checked_add(retention_seconds)
        .is_some_and(|deadline| deadline <= now.get())
}

impl EntryAxes {
    /// Ma trận đóng nguồn/kind/actor/chủ thể, dùng chung cho khẳng
    /// định append và entry dựng lại từ bản ghi (bảng ở doc module):
    /// nguồn khớp họ kind, chủ thể đúng họ của kind, actor đúng phía
    /// tài khoản/hệ thống của kind, `device_id = None` chỉ hủy đổi
    /// email bằng OTP email cũ và trình khóa khôi phục chưa gắn phiên
    /// tin cậy, genesis actor và chủ thể cùng thiết bị đầu tiên.
    /// Payload khóa khôi phục cũng có sàn khả thi: `AttemptFailed`
    /// số sai ít nhất 1, `AttemptSucceededAfterFailures` số sai
    /// trước ít nhất 1, `KeyRotated` phiên bản mới ít nhất 2;
    /// OTP: đốt không hết TTL/mã đúng sau sai actor tài khoản
    /// không thiết bị duy nhất, đốt hết TTL `System` duy nhất,
    /// `VerifiedAfterFailures` số sai trước đúng 1..=4.
    fn validate(self) -> Result<(), AccountAuditLogError> {
        // Trục actor/chủ thể gộp một chỗ: mỗi họ kind dưới đây chỉ
        // ghép đúng một phía actor với đúng một họ chủ thể.
        let account_with_device = matches!(
            self.actor,
            AccountAuditActor::Account { device_id: Some(_) }
        );
        let account_without_device =
            matches!(self.actor, AccountAuditActor::Account { device_id: None });
        let system = matches!(self.actor, AccountAuditActor::System);
        let subject_none = matches!(self.subject, AccountAuditSubject::None);
        let subject_device = matches!(self.subject, AccountAuditSubject::Device(_));
        let subject_cloud = matches!(self.subject, AccountAuditSubject::CloudConnection(_));
        let subject_snapshot = matches!(self.subject, AccountAuditSubject::VaultSnapshot(_));
        let subject_transfer = matches!(self.subject, AccountAuditSubject::VaultTransfer(_));
        let subject_closure = matches!(self.subject, AccountAuditSubject::AccountClosure(_));
        let valid = match (self.source, self.kind) {
            (AccountAuditSource::Genesis(_), AccountAuditKind::AccountCreated) => matches!(
                (self.actor, self.subject),
                (
                    AccountAuditActor::Account {
                        device_id: Some(actor_device)
                    },
                    AccountAuditSubject::Device(subject_device),
                ) if actor_device == subject_device
            ),
            (AccountAuditSource::Device(_), AccountAuditKind::Device(_)) => {
                account_with_device && subject_device
            }
            (AccountAuditSource::EmailChange(_), AccountAuditKind::EmailChange(kind)) => {
                subject_none
                    && match kind {
                        EmailChangeAuditKind::ChangedWithOldEmailAccess
                        | EmailChangeAuditKind::PendingChangeInitiatedWithoutOldEmailAccess
                        | EmailChangeAuditKind::PendingChangeCancelled {
                            channel: EmailChangeCancellationChannel::TrustedDevice,
                        } => account_with_device,
                        EmailChangeAuditKind::PendingChangeCancelled {
                            channel: EmailChangeCancellationChannel::OldEmailOtp,
                        } => account_without_device,
                        EmailChangeAuditKind::PendingChangeCompleted => system,
                    }
            }
            (AccountAuditSource::CloudConnection(_), AccountAuditKind::CloudConnection(kind)) => {
                subject_cloud
                    && match kind {
                        CloudConnectionAuditKind::RefreshFailing
                        | CloudConnectionAuditKind::Recovered
                        | CloudConnectionAuditKind::AuthorizationLost => system,
                        CloudConnectionAuditKind::DisconnectedByOwner
                        | CloudConnectionAuditKind::Reconnected => account_with_device,
                    }
            }
            (AccountAuditSource::VaultBackup(_), AccountAuditKind::VaultBackup(kind)) => match kind
            {
                VaultBackupAuditKind::Configured | VaultBackupAuditKind::Disabled => {
                    account_with_device && subject_none
                }
                VaultBackupAuditKind::SnapshotStarted
                | VaultBackupAuditKind::SnapshotCompleted
                | VaultBackupAuditKind::SnapshotFailed
                | VaultBackupAuditKind::RestoreStarted
                | VaultBackupAuditKind::RestoreCompleted
                | VaultBackupAuditKind::RestoreFailed
                | VaultBackupAuditKind::RestoreAborted => account_with_device && subject_snapshot,
                VaultBackupAuditKind::CleanupConfirmed
                | VaultBackupAuditKind::RestorePinExpired => system && subject_snapshot,
            },
            (AccountAuditSource::VaultTransfer(_), AccountAuditKind::VaultTransfer(kind)) => {
                subject_transfer
                    && match kind {
                        VaultTransferAuditKind::Initiated { .. }
                        | VaultTransferAuditKind::StoredOnRelay
                        | VaultTransferAuditKind::ReceiptVerified
                        | VaultTransferAuditKind::PromoteInitiated
                        | VaultTransferAuditKind::Completed
                        | VaultTransferAuditKind::Cancelled => account_with_device,
                        // Effectuate là quan sát cửa sổ hủy đã kết
                        // thúc phía hệ thống (residual #17), kể cả
                        // khi máy đích là bên kích hoạt giao dịch.
                        VaultTransferAuditKind::PromoteEffectuated
                        | VaultTransferAuditKind::Expired
                        | VaultTransferAuditKind::InvalidatedDestinationRevoked
                        | VaultTransferAuditKind::Failed { .. }
                        | VaultTransferAuditKind::RelayCleanupConfirmed => system,
                    }
            }
            (AccountAuditSource::AccountClosure(_), AccountAuditKind::AccountClosure(kind)) => {
                subject_closure
                    && match kind {
                        AccountClosureAuditKind::AccountClosed => account_with_device,
                        AccountClosureAuditKind::DeletionTaskFinished => system,
                    }
            }
            // Khóa khôi phục không gắn chủ thể riêng, actor chốt
            // exact theo kind: trình khóa (sai không hết TTL/
            // thành công sau sai) là actor tài khoản, có thiết
            // bị khi trình trên phiên thiết bị và không thiết
            // bị khi chưa gắn phiên tin cậy, không bao giờ hệ
            // thống; sai hết TTL chỉ hệ thống quan sát; xoay
            // khóa chỉ actor tài khoản mang thiết bị thực hiện
            // xoay và chỉ qua nguồn xoay tách rời.
            (
                AccountAuditSource::RecoveryKeyAttempt(_),
                AccountAuditKind::RecoveryKeyAttempt(kind),
            ) => {
                subject_none
                    && match kind {
                        // Sàn payload: lần sai đã đếm ít nhất 1,
                        // thành công sau sai có ít nhất 1 sai
                        // trước đó — 0 là entry không thể sinh từ
                        // aggregate lần thử.
                        RecoveryKeyAttemptAuditKind::AttemptFailed {
                            consecutive_failures,
                            attempt_expired: true,
                            ..
                        } => consecutive_failures >= 1 && system,
                        RecoveryKeyAttemptAuditKind::AttemptFailed {
                            consecutive_failures,
                            attempt_expired: false,
                            ..
                        } => {
                            consecutive_failures >= 1
                                && (account_with_device || account_without_device)
                        }
                        RecoveryKeyAttemptAuditKind::AttemptSucceededAfterFailures {
                            previous_consecutive_failures,
                            ..
                        } => {
                            previous_consecutive_failures >= 1
                                && (account_with_device || account_without_device)
                        }
                        RecoveryKeyAttemptAuditKind::KeyRotated { .. } => false,
                    }
            }
            (
                AccountAuditSource::RecoveryKeyRotation(_),
                AccountAuditKind::RecoveryKeyAttempt(kind),
            ) => {
                subject_none
                    // Xoay khóa luôn sang `version + 1` từ phiên
                    // bản ít nhất 1 nên phiên bản mới ít nhất 2.
                    && matches!(
                        kind,
                        RecoveryKeyAttemptAuditKind::KeyRotated {
                            recovery_key_version
                        } if recovery_key_version >= 2
                    )
                    && account_with_device
            }
            // OTP không gắn chủ thể riêng, actor chốt exact
            // theo kind: trình mã (đốt không hết TTL/mã đúng
            // sau sai) là actor tài khoản không thiết bị duy
            // nhất — có thiết bị hay hệ thống đều lệch; đốt do
            // admission hết TTL chỉ hệ thống quan sát. Sàn/trần
            // payload: đúng sau sai có 1..=4 sai trước (0 không
            // audit, từ 5 challenge đã đốt).
            (AccountAuditSource::OtpAttempt(_), AccountAuditKind::Otp(kind)) => {
                subject_none
                    && match kind {
                        OtpAuditKind::ChallengeBurned {
                            attempt_expired: true,
                            ..
                        } => system,
                        OtpAuditKind::ChallengeBurned {
                            attempt_expired: false,
                            ..
                        } => account_without_device,
                        OtpAuditKind::VerifiedAfterFailures {
                            previous_failed_attempts,
                            ..
                        } => {
                            (1..crate::cto_policy::OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE)
                                .contains(&previous_failed_attempts)
                                && account_without_device
                        }
                    }
            }
            // Khóa tài khoản không gắn chủ thể riêng, actor chốt
            // exact theo lớp thẩm quyền trong payload: thiết bị
            // tin cậy mang thiết bị, cặp phòng thủ/khóa khôi phục
            // không thiết bị, effectuate chỉ hệ thống quan sát.
            // Khởi tạo mở từ cặp phòng thủ không khả thi.
            (AccountAuditSource::AccountLock(_), AccountAuditKind::AccountLock(kind)) => {
                subject_none
                    && match kind {
                        AccountLockAuditKind::Locked { authority, .. }
                        | AccountLockAuditKind::UnlockCancelled { authority } => match authority {
                            AccountLockAuthorityKind::TrustedDevice => account_with_device,
                            AccountLockAuthorityKind::DefensivePair
                            | AccountLockAuthorityKind::RecoveryKey => account_without_device,
                        },
                        AccountLockAuditKind::UnlockInitiated { authority } => match authority {
                            AccountLockAuthorityKind::TrustedDevice => account_with_device,
                            AccountLockAuthorityKind::RecoveryKey => account_without_device,
                            AccountLockAuthorityKind::DefensivePair => false,
                        },
                        AccountLockAuditKind::UnlockEffectuated => system,
                    }
            }
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(AccountAuditLogError::AssertionMismatch)
        }
    }
}

/// Aggregate sổ nhật ký bảo mật của một tài khoản. Không `Clone`/
/// `Copy`/`Default`/`Serialize`, không cache qua request: dựng lại
/// từ bản ghi trong giao dịch, ghi CAS `generation` cùng aggregate
/// nguồn + outbox.
pub struct AccountAuditLog {
    account_id: AccountId,
    policy: AccountAuditLogPolicy,
    phase: AccountAuditLogPhase,
    entries: Vec<StoredEntry>,
    first_sequence: u64,
    last_sequence: u64,
    purged_count: u64,
    created_at: UnixSeconds,
    last_occurred_at: Option<UnixSeconds>,
    generation: u64,
    last_operation: Option<AccountAuditOperationFingerprint>,
}

impl fmt::Debug for AccountAuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountAuditLog")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl AccountAuditLog {
    /// Genesis rỗng cho tài khoản mới tạo: `generation` 1, pha
    /// `Open`, chưa entry/thao tác cuối, mốc tạo là `now` phía
    /// server. Kế hoạch
    /// [`crate::account_creation::plan_account_creation`] dựng
    /// genesis này trong bundle tạo tài khoản và append
    /// `AccountCreated` sequence 1 tại chỗ; genesis rỗng tự thân
    /// không cấp quyền tạo tài khoản và không phải sổ hợp lệ của tài
    /// khoản đã tạo.
    ///
    /// # Errors
    ///
    /// [`AccountAuditLogError::InvalidPolicy`] khi trần hoặc
    /// retention không dương.
    pub(crate) fn create(
        account_id: AccountId,
        policy: AccountAuditLogPolicy,
        now: UnixSeconds,
    ) -> Result<Self, AccountAuditLogError> {
        policy.validate()?;
        Ok(Self {
            account_id,
            policy,
            phase: AccountAuditLogPhase::Open,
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

    /// Phiên bản bản ghi cho CAS: genesis 1, tăng checked mỗi lần ghi
    /// `Applied` (append/purge); `AlreadyApplied`/`NoChange`/xem
    /// không tăng.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Sequence entry cuối đã ghi; 0 khi chưa entry nào. Không tái
    /// dùng sau purge/tombstone.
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

    /// Tổng số entry đã purge theo retention chính sách.
    #[must_use]
    pub const fn purged_count(&self) -> u64 {
        self.purged_count
    }

    #[must_use]
    pub fn tracked_count(&self) -> u64 {
        u64::try_from(self.entries.len()).unwrap_or(u64::MAX)
    }
}

copy_getters!(
    AccountAuditLog;
    account_id: AccountId,
    policy: AccountAuditLogPolicy,
    phase: AccountAuditLogPhase
);

impl AccountAuditLog {
    fn check_clock(&self, now: UnixSeconds) -> Result<(), AccountAuditLogError> {
        if now < self.created_at || self.last_occurred_at.is_some_and(|last| now < last) {
            return Err(AccountAuditLogError::ClockRollback);
        }
        Ok(())
    }

    fn check_occurred_at(
        &self,
        occurred_at: UnixSeconds,
        now: UnixSeconds,
    ) -> Result<(), AccountAuditLogError> {
        if occurred_at < self.created_at
            || occurred_at > now
            || self.last_occurred_at.is_some_and(|last| occurred_at < last)
        {
            return Err(AccountAuditLogError::AssertionMismatch);
        }
        Ok(())
    }

    fn has_tracked_source_uuid(&self, uuid: Uuid) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.axes.source.operation_uuid() == uuid)
    }

    /// `closure_id` của entry `AccountClosed` còn theo dõi, lấy từ
    /// chủ thể `AccountClosure(closure_id)` của chính entry đó;
    /// `None` khi entry đóng không còn theo dõi (đã purge hoặc bản
    /// ghi dựng lại không mang nó) nên không còn gì để đối chiếu
    /// aggregate đóng trình vào.
    fn tracked_account_closed_closure_id(&self) -> Option<AccountClosureId> {
        self.entries
            .iter()
            .find_map(|entry| match entry.axes.subject {
                AccountAuditSubject::AccountClosure(closure_id)
                    if entry.axes.kind.is_account_closed() =>
                {
                    Some(closure_id)
                }
                _ => None,
            })
    }

    /// Cổng purge làm rỗng sổ `Closed`: chỉ được khi chính
    /// aggregate đóng tài khoản của lần đóng này xác nhận không
    /// nghĩa vụ xóa nền (`NotRequired`, không bao giờ phát
    /// `DeletionTaskFinished`). Tác vụ còn `Pending`, đã
    /// `Finished` mà entry cuối chưa append, hay snapshot chưa
    /// đóng lệch pha đều chặn (`InvalidPhase`, không tiêu hao
    /// `operation_id` của lần purge): worker chạy muộn vẫn append
    /// được `DeletionTaskFinished`, sau đó purge rỗng ở
    /// `Finished`. `closure_id` lệch entry `AccountClosed` còn
    /// theo dõi đã bị chặn `SnapshotMismatch` trước thử lại exact
    /// trong [`Self::purge_expired`] (đối chiếu lại tại cổng cuối
    /// này); không còn entry đó để đối chiếu thì không chứng minh
    /// được aggregate trình vào thuộc lần đóng của sổ này nên
    /// cũng fail-closed `SnapshotMismatch`, kể cả khi aggregate
    /// trình vào mang đúng `closure_id` kỳ vọng.
    fn check_closed_purge_may_empty(
        &self,
        closure: &AccountClosure,
    ) -> Result<(), AccountAuditLogError> {
        match self.tracked_account_closed_closure_id() {
            None => Err(AccountAuditLogError::SnapshotMismatch),
            Some(tracked_closure_id) => match closure.state() {
                AccountClosureState::Closed {
                    closure_id,
                    task: DeletionTaskState::NotRequired,
                    ..
                } if closure_id == tracked_closure_id => Ok(()),
                AccountClosureState::Closed { closure_id, .. }
                    if closure_id != tracked_closure_id =>
                {
                    Err(AccountAuditLogError::SnapshotMismatch)
                }
                _ => Err(AccountAuditLogError::InvalidPhase),
            },
        }
    }

    fn next_generation(&self) -> Result<u64, AccountAuditLogError> {
        self.generation
            .checked_add(1)
            .ok_or(AccountAuditLogError::GenerationExhausted)
    }

    fn next_sequence(&self) -> Result<u64, AccountAuditLogError> {
        self.last_sequence
            .checked_add(1)
            .ok_or(AccountAuditLogError::SequenceExhausted)
    }

    /// Ghi một entry từ kết cục `Applied` của aggregate nguồn, theo
    /// đúng thứ tự kiểm cố định ở doc module: chính sách + đồng hồ →
    /// gắn kết tài khoản + ma trận đóng → thử lại/xung đột → pha/vị
    /// trí kind → mốc sự kiện → trần (hai kind đóng vượt trần) →
    /// sequence/`generation` checked. Thử lại append exact ở pha
    /// `Deleted` fail-closed `InvalidPhase` (không `AlreadyApplied`
    /// từ domain; kết cục exact do sổ khử trùng lặp vĩnh viễn tầng
    /// gọi trả — tầng gọi tra sổ đó trước khi mint/append).
    ///
    /// # Errors
    ///
    /// Mọi lý do từ chối đều là biến thể của
    /// [`AccountAuditLogError`] với cùng `public_code` generic; sổ
    /// không đổi khi lỗi, khẳng định đã trình bị cháy.
    pub fn append(
        &mut self,
        assertion: VerifiedAccountAuditAppendAssertion,
        now: UnixSeconds,
    ) -> Result<AccountAuditOutcome, AccountAuditLogError> {
        // 1. Chính sách + đồng hồ.
        self.policy.validate()?;
        self.check_clock(now)?;
        // 2. Gắn kết tài khoản + ma trận nguồn/kind/actor/chủ thể.
        if assertion.account_id != self.account_id {
            return Err(AccountAuditLogError::AssertionMismatch);
        }
        assertion.axes().validate()?;
        // 3. Nhận diện thử lại/xung đột theo `(source UUID, kind)`:
        // exact mọi trục với fingerprint append cuối hoặc entry còn
        // theo dõi là `AlreadyApplied` kể cả sổ đầy/`generation` cực
        // đại/pha đóng; cùng UUID khác kind/axes hoặc trùng
        // fingerprint purge cuối là xung đột (không cặp đa-audit ở
        // cấp tài khoản).
        let source_uuid = assertion.source.operation_uuid();
        if let Some(last) = &self.last_operation
            && last.operation_uuid() == source_uuid
        {
            return retry_outcome(last.append_axes() == Some(assertion.axes()));
        }
        if let Some(tracked) = self
            .entries
            .iter()
            .find(|entry| entry.axes.source.operation_uuid() == source_uuid)
        {
            return retry_outcome(tracked.axes == assertion.axes());
        }
        // 4. Pha/vị trí kind.
        match self.phase {
            AccountAuditLogPhase::Open => {
                if assertion.kind.is_deletion_task_finished() {
                    return Err(AccountAuditLogError::InvalidPhase);
                }
                if (self.last_sequence == 0) != assertion.kind.is_account_created() {
                    return Err(AccountAuditLogError::AssertionMismatch);
                }
            }
            AccountAuditLogPhase::Closed => {
                if !assertion.kind.is_deletion_task_finished() {
                    return Err(AccountAuditLogError::InvalidPhase);
                }
            }
            AccountAuditLogPhase::Finished | AccountAuditLogPhase::Deleted => {
                return Err(AccountAuditLogError::InvalidPhase);
            }
        }
        // 5. Mốc sự kiện.
        self.check_occurred_at(assertion.occurred_at, now)?;
        // 6. Trần entry theo dõi, hai kind đóng vượt trần có biên.
        if self.tracked_count() >= self.policy.max_tracked_entries
            && !assertion.kind.may_exceed_cap()
        {
            return Err(AccountAuditLogError::LogFull);
        }
        // 7. Sequence/generation checked, rồi mới mutate.
        let sequence = self.next_sequence()?;
        let generation = self.next_generation()?;
        if self.entries.is_empty() {
            self.first_sequence = sequence;
        }
        self.entries.push(StoredEntry {
            sequence,
            axes: assertion.axes(),
        });
        self.last_sequence = sequence;
        self.last_occurred_at = Some(assertion.occurred_at);
        self.generation = generation;
        self.phase = assertion.kind.phase_after_append().unwrap_or(self.phase);
        self.last_operation = Some(AccountAuditOperationFingerprint::from_axes(
            assertion.axes(),
            sequence,
            generation,
        ));
        Ok(AccountAuditOutcome::Applied {
            effects: vec![AccountAuditEffect::AuditEntryRecorded { sequence }],
        })
    }

    /// Purge tiền tố entry hết retention chính sách tại `now` phía
    /// server, theo đúng thứ tự kiểm ở doc module. `closure` là
    /// aggregate đóng tài khoản hiện tại của cùng tài khoản đọc trong
    /// cùng giao dịch: purge làm rỗng sổ `Closed` bị chặn tới khi
    /// tác vụ xóa nền không còn chờ sự kiện cuối, và ở pha `Closed`
    /// `closure_id` của aggregate phải khớp entry `AccountClosed`
    /// còn theo dõi (lệch là `SnapshotMismatch`; làm rỗng mà không
    /// còn entry đối chiếu cũng fail-closed, xem doc module).
    /// Không entry hết hạn là `NoChange` không ghi/không tiêu hao
    /// `operation_id`. Purge làm rỗng sổ `Closed` (chỉ khi không
    /// nghĩa vụ xóa nền)/`Finished` chuyển `Deleted` tombstone và
    /// phát cặp hiệu ứng purge + xóa sổ; purge làm rỗng sổ `Open`
    /// vẫn `Open`.
    ///
    /// # Errors
    ///
    /// Mọi lý do từ chối đều là biến thể của
    /// [`AccountAuditLogError`] với cùng `public_code` generic; sổ
    /// không đổi khi lỗi.
    pub fn purge_expired(
        &mut self,
        operation_id: AccountAuditOperationId,
        closure: &AccountClosure,
        now: UnixSeconds,
    ) -> Result<AccountAuditOutcome, AccountAuditLogError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        if closure.account_id() != self.account_id {
            return Err(AccountAuditLogError::SnapshotMismatch);
        }
        // Gắn kết lần đóng: ở pha `Closed`, aggregate đã đóng trình
        // vào phải là chính lần đóng mà entry `AccountClosed` còn
        // theo dõi ghi nhận. Aggregate cấy ghép cùng tài khoản nhưng
        // `closure_id` khác — nhất là bản `NotRequired` — không được
        // mượn trạng thái tác vụ của lần đóng khác để làm rỗng sổ
        // đang chờ sự kiện cuối của lần đóng thật. Kiểm ngay sau
        // gắn kết tài khoản, trước nhận diện thử lại exact, không
        // mutate/không tiêu hao `operation_id`. Aggregate chưa đóng
        // (snapshot cũ) không mang `closure_id` để đối chiếu nên đi
        // tiếp đường chặn `InvalidPhase` ở dưới khi làm rỗng; không
        // còn entry đối chiếu thì chỉ lần purge làm rỗng mới
        // fail-closed ở dưới (purge một phần/thử lại exact không
        // cần chứng minh lần đóng).
        if self.phase == AccountAuditLogPhase::Closed
            && let AccountClosureState::Closed {
                closure_id: aggregate_closure_id,
                ..
            } = closure.state()
            && let Some(tracked_closure_id) = self.tracked_account_closed_closure_id()
            && tracked_closure_id != aggregate_closure_id
        {
            return Err(AccountAuditLogError::SnapshotMismatch);
        }
        if let Some(last) = &self.last_operation
            && last.operation_uuid() == operation_id.as_uuid()
        {
            let exact = matches!(
                last,
                AccountAuditOperationFingerprint::Purge {
                    operation_id: recorded,
                    now: recorded_now,
                    ..
                } if *recorded == operation_id && *recorded_now == now
            );
            return retry_outcome(exact);
        }
        if self.has_tracked_source_uuid(operation_id.as_uuid()) {
            return Err(AccountAuditLogError::OperationConflict);
        }
        if self.phase == AccountAuditLogPhase::Deleted {
            return Err(AccountAuditLogError::InvalidPhase);
        }
        let expired = self
            .entries
            .iter()
            .take_while(|entry| {
                retention_expired(entry.axes.occurred_at, self.policy.retention_seconds, now)
            })
            .count();
        if expired == 0 {
            return Ok(AccountAuditOutcome::NoChange);
        }
        // Vỏ audit khi còn chờ sự kiện cuối: purge làm rỗng sổ
        // `Closed` qua cổng riêng; purge một phần (còn entry chưa
        // hết hạn) không bị chặn bởi tác vụ.
        if self.phase == AccountAuditLogPhase::Closed && expired == self.entries.len() {
            self.check_closed_purge_may_empty(closure)?;
        }
        let generation = self.next_generation()?;
        let through_sequence = self.entries[expired - 1].sequence;
        let count = u64::try_from(expired).map_err(|_| AccountAuditLogError::InvalidRecord)?;
        let purged_count = self
            .purged_count
            .checked_add(count)
            .ok_or(AccountAuditLogError::InvalidRecord)?;
        self.entries.drain(..expired);
        self.purged_count = purged_count;
        self.first_sequence = self
            .entries
            .first()
            .map_or_else(|| self.last_sequence.saturating_add(1), |e| e.sequence);
        self.generation = generation;
        let mut effects = vec![AccountAuditEffect::AuditEntriesPurged {
            count,
            through_sequence,
        }];
        if self.entries.is_empty()
            && matches!(
                self.phase,
                AccountAuditLogPhase::Closed | AccountAuditLogPhase::Finished
            )
        {
            self.phase = AccountAuditLogPhase::Deleted;
            effects.push(AccountAuditEffect::AuditLogDeleted { entry_count: count });
        }
        self.last_operation = Some(AccountAuditOperationFingerprint::Purge {
            operation_id,
            now,
            count,
            through_sequence,
            resulting_generation: generation,
        });
        Ok(AccountAuditOutcome::Applied { effects })
    }

    /// Entry còn theo dõi với sequence lớn hơn `after_sequence`, tăng
    /// dần, tối đa `limit` (tầng gọi cấp, không mặc định trang). Chỉ
    /// trả khi pha `Open`, tài khoản còn `Active` theo chính
    /// aggregate đóng tài khoản và thiết bị trình diện tin cậy theo
    /// chính sổ thiết bị; xem không ghi entry/không đổi `generation`.
    ///
    /// # Errors
    ///
    /// [`AccountAuditLogError::InvalidLimit`] khi `limit = 0`;
    /// [`AccountAuditLogError::NotAuthorized`] khi pha khác `Open`,
    /// tài khoản đã đóng hoặc thiết bị không tin cậy;
    /// [`AccountAuditLogError::SnapshotMismatch`] khi aggregate
    /// truyền vào khác tài khoản; các lý do còn lại cùng
    /// `public_code` generic.
    pub fn entries_visible(
        &self,
        closure: &AccountClosure,
        registry: &AccountDeviceRegistry,
        device_id: DeviceId,
        now: UnixSeconds,
        after_sequence: u64,
        limit: usize,
    ) -> Result<Vec<AccountAuditEntry>, AccountAuditLogError> {
        if limit == 0 {
            return Err(AccountAuditLogError::InvalidLimit);
        }
        if self.phase != AccountAuditLogPhase::Open {
            return Err(AccountAuditLogError::NotAuthorized);
        }
        if closure.account_id() != self.account_id || registry.account_id() != self.account_id {
            return Err(AccountAuditLogError::SnapshotMismatch);
        }
        self.check_clock(now)?;
        if closure.account_state() != AccountState::Active
            || !matches!(
                registry.trust_state(Some(device_id)),
                DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary
            )
        {
            return Err(AccountAuditLogError::NotAuthorized);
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
/// `Clone`/`Copy`/`Default`/`Serialize`: tầng gọi ánh xạ hàng CSDL
/// qua `AccountAuditLogRecord::from_storage` và tính nhất quán
/// kiểm ở `AccountAuditLog::rehydrate`, không ở đây. Entry trong
/// bản ghi là entry còn theo dõi (tombstone `Deleted` rỗng); entry
/// đã purge không còn trong bản ghi, chỉ `purged_count`/
/// `first_sequence`/fingerprint thao tác cuối giữ dấu vết.
pub struct AccountAuditLogRecord {
    account_id: AccountId,
    policy: AccountAuditLogPolicy,
    phase: AccountAuditLogPhase,
    entries: Vec<AccountAuditEntry>,
    first_sequence: u64,
    last_sequence: u64,
    purged_count: u64,
    created_at: UnixSeconds,
    last_occurred_at: Option<UnixSeconds>,
    generation: u64,
    last_operation: Option<AccountAuditOperationFingerprint>,
}

impl fmt::Debug for AccountAuditLogRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountAuditLogRecord")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl AccountAuditLogRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `AccountAuditLog::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_storage(
        account_id: AccountId,
        policy: AccountAuditLogPolicy,
        phase: AccountAuditLogPhase,
        entries: Vec<AccountAuditEntry>,
        first_sequence: u64,
        last_sequence: u64,
        purged_count: u64,
        created_at: UnixSeconds,
        last_occurred_at: Option<UnixSeconds>,
        generation: u64,
        last_operation: Option<AccountAuditOperationFingerprint>,
    ) -> Self {
        Self {
            account_id,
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
    pub fn entries(&self) -> &[AccountAuditEntry] {
        &self.entries
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<&AccountAuditOperationFingerprint> {
        self.last_operation.as_ref()
    }
}

copy_getters!(
    AccountAuditLogRecord;
    account_id: AccountId,
    policy: AccountAuditLogPolicy,
    phase: AccountAuditLogPhase,
    first_sequence: u64,
    last_sequence: u64,
    purged_count: u64,
    created_at: UnixSeconds,
    last_occurred_at: Option<UnixSeconds>,
    generation: u64
);

impl AccountAuditLog {
    /// Bản ghi hiện tại để tầng gọi ghi CAS `generation` trong cùng
    /// giao dịch với aggregate nguồn + outbox hiệu ứng.
    #[must_use]
    pub fn to_record(&self) -> AccountAuditLogRecord {
        AccountAuditLogRecord {
            account_id: self.account_id,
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
                .map(AccountAuditOperationFingerprint::duplicate),
        }
    }

    /// Dựng lại aggregate từ bản ghi đối chiếu binding kỳ vọng độc
    /// lập (tài khoản + chính sách) và giờ server `now`. Mọi bản ghi
    /// bất khả thi fail-closed
    /// [`AccountAuditLogError::InvalidRecord`] (lệch binding là
    /// `SnapshotMismatch`, chính sách không dương là
    /// `InvalidPolicy`): sequence liên tục từ `first_sequence`,
    /// `occurred_at` không giảm và trong `[created_at, now]`, trục
    /// entry khớp ma trận đóng, một UUID tối đa một entry,
    /// `AccountCreated` đúng sequence 1, kind đóng đúng thứ tự, pha
    /// khớp entry còn theo dõi, `purged_count`/`first_sequence` khớp
    /// sequence, fingerprint khớp entry cuối/`generation` và
    /// fingerprint purge khả thi tại mốc purge của nó theo retention
    /// lưu trữ, `generation` trong khoảng khả thi exact từ genesis
    /// cộng entry đã ghi cộng số lần purge (sàn + trần: mỗi lần purge xóa
    /// ít nhất một entry nên số lần purge suy từ `generation` không
    /// quá `purged_count`, fingerprint purge cuối không xóa quá số
    /// entry còn lại sau các lần purge trước, và nếu chỉ có đúng một
    /// lần purge thì lần đó xóa toàn bộ `purged_count`). Pha `Closed`
    /// mà entry `AccountClosed` đã purge là hợp lệ theo pha lưu trữ.
    ///
    /// # Errors
    ///
    /// Biến thể của [`AccountAuditLogError`] với cùng `public_code`
    /// generic; không aggregate nào được dựng khi lỗi.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountAuditLogRecord,
        expected: ExpectedAccountAuditLogBinding,
        now: UnixSeconds,
    ) -> Result<Self, AccountAuditLogError> {
        let invalid = AccountAuditLogError::InvalidRecord;
        record.policy.validate()?;
        if record.account_id != expected.account_id || record.policy != expected.policy {
            return Err(AccountAuditLogError::SnapshotMismatch);
        }
        // Entry còn theo dõi vượt trần chính sách không tự nó bất khả
        // thi: hai kind đóng được vượt trần có biên, và thu hẹp trần
        // qua đổi chính sách (bản ghi + binding mới) để lại sổ trên
        // trần mà append thường sau đó `LogFull` tới khi purge.
        if record.generation == 0
            || record.first_sequence == 0
            || record.created_at > now
            || record
                .last_occurred_at
                .is_some_and(|last| last < record.created_at || last > now)
        {
            return Err(invalid);
        }
        // Genesis rỗng: trạng thái duy nhất không thao tác cuối.
        if record.last_sequence == 0 {
            if record.phase != AccountAuditLogPhase::Open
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
        // khớp ma trận, `AccountCreated` đúng sequence 1, một UUID
        // tối đa một entry (mỗi thao tác nguồn phát đúng một audit),
        // kind đóng đúng thứ tự: tối đa một `AccountClosed` và một
        // `DeletionTaskFinished`, sau `AccountClosed` chỉ được
        // `DeletionTaskFinished` và là entry cuối.
        let mut seen_sources: HashSet<Uuid> = HashSet::new();
        let mut previous_occurred: Option<UnixSeconds> = None;
        let mut closed_index: Option<usize> = None;
        let mut deletion_index: Option<usize> = None;
        for (index, entry) in record.entries.iter().enumerate() {
            let offset = u64::try_from(index).map_err(|_| invalid)?;
            let expected_sequence = record.first_sequence.checked_add(offset).ok_or(invalid)?;
            if entry.sequence != expected_sequence
                || entry.occurred_at < record.created_at
                || entry.occurred_at > now
                || previous_occurred.is_some_and(|prev| entry.occurred_at < prev)
                || entry.kind.is_account_created() != (entry.sequence == 1)
                || !seen_sources.insert(entry.source.operation_uuid())
            {
                return Err(invalid);
            }
            entry.axes().validate().map_err(|_| invalid)?;
            if entry.kind.is_account_closed() {
                if closed_index.is_some() {
                    return Err(invalid);
                }
                closed_index = Some(index);
            }
            if entry.kind.is_deletion_task_finished() {
                if deletion_index.is_some() {
                    return Err(invalid);
                }
                deletion_index = Some(index);
            }
            previous_occurred = Some(entry.occurred_at);
        }
        let last_index = record.entries.len().checked_sub(1);
        if let Some(closed) = closed_index
            && closed != last_index.unwrap_or(usize::MAX)
            && !(deletion_index == last_index && closed + 1 == record.entries.len() - 1)
        {
            // Sau `AccountClosed` chỉ được đúng một
            // `DeletionTaskFinished` ở cuối.
            return Err(invalid);
        }
        if let Some(deletion) = deletion_index {
            // `DeletionTaskFinished` là entry cuối; nếu
            // `AccountClosed` không còn theo dõi thì nó đã purge cùng
            // genesis nên ít nhất hai entry đã purge trước nó.
            if Some(deletion) != last_index || (closed_index.is_none() && record.purged_count < 2) {
                return Err(invalid);
            }
        }
        // Pha khớp entry còn theo dõi. `Closed` mà `AccountClosed`
        // đã purge vẫn hợp lệ theo pha lưu trữ (entry còn lại là
        // entry trước đóng), nhưng `Closed`/`Finished` rỗng là bất
        // khả thi: purge làm rỗng hai pha đó chuyển `Deleted`.
        match record.phase {
            AccountAuditLogPhase::Open => {
                if closed_index.is_some() || deletion_index.is_some() {
                    return Err(invalid);
                }
            }
            AccountAuditLogPhase::Closed => {
                if record.entries.is_empty() || deletion_index.is_some() {
                    return Err(invalid);
                }
            }
            AccountAuditLogPhase::Finished => {
                if deletion_index.is_none() || deletion_index != last_index {
                    return Err(invalid);
                }
            }
            AccountAuditLogPhase::Deleted => {
                if !record.entries.is_empty() || record.last_sequence < 2 {
                    return Err(invalid);
                }
            }
        }
        match record.entries.last() {
            Some(last) => {
                if last.sequence != record.last_sequence
                    || Some(last.occurred_at) != record.last_occurred_at
                    || record.purged_count != record.first_sequence - 1
                {
                    return Err(invalid);
                }
            }
            None => {
                // Entry rỗng chỉ khi mọi sequence đã ghi đều đã purge
                // (`Open` purge rỗng, hoặc tombstone `Deleted`).
                if record.first_sequence != record.last_sequence.saturating_add(1)
                    || record.purged_count != record.last_sequence
                {
                    return Err(invalid);
                }
            }
        }
        // Khoảng generation khả thi exact: generation tăng đúng một
        // mỗi lần ghi Applied nên generation = genesis 1 + mỗi entry
        // đã ghi một lần ghi (genesis tính trong `last_sequence`) +
        // số lần ghi purge. Sàn: ít nhất một lần purge nếu đã purge
        // entry nào. Trần: mỗi lần purge xóa ít nhất một entry nên số
        // lần purge không quá `purged_count`. Suy số lần purge bằng
        // phép trừ sau khi sàn đã qua thay vì cộng trần trực tiếp,
        // tránh tràn ở cực trị u64. Nhánh fingerprint Append: mọi lần
        // purge đều trước thao tác cuối và không count từng lần nào
        // được lưu, nên sàn + trần là toàn bộ ràng buộc của số lần
        // purge suy ra. Không thao tác cuối chỉ là genesis rỗng
        // generation 1 đã exact ở trên.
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
            AccountAuditOperationFingerprint::Append { kind, sequence, .. } => {
                let last = record.entries.last().ok_or(invalid)?;
                // Pha sau lần append cuối suy từ kind của nó (kind
                // thường chỉ append được ở `Open`).
                let phase_after = kind
                    .phase_after_append()
                    .unwrap_or(AccountAuditLogPhase::Open);
                if record.phase != phase_after
                    || *sequence != record.last_sequence
                    || last_operation.append_axes() != Some(last.axes())
                {
                    return Err(invalid);
                }
            }
            AccountAuditOperationFingerprint::Purge {
                operation_id,
                now: purge_now,
                count,
                through_sequence,
                ..
            } => {
                // Purge chỉ xóa tiền tố: `through` là sequence purge
                // cuối (= `purged_count` vì sequence bắt đầu 1 không
                // lỗ), entry còn lại đầu tiên chưa hết hạn tại mốc
                // purge, định danh purge không trùng nguồn entry còn
                // lại. Purge phải khả thi tại mốc của nó: mốc biên
                // cộng retention chính sách checked không vượt
                // `purge_now`, với mốc biên là `last_occurred_at` khi
                // đã purge hết entry còn theo dõi (entry cuối bị xóa
                // ở chính lần purge này) và là `created_at` khi còn
                // entry (entry đầu tiên đã purge không trước genesis);
                // tràn cộng là bất khả thi.
                let first_remaining_not_expired = record.entries.first().is_none_or(|first| {
                    !retention_expired(
                        first.occurred_at,
                        record.policy.retention_seconds,
                        *purge_now,
                    )
                });
                let boundary = if record.entries.is_empty() {
                    record.last_occurred_at.ok_or(invalid)?
                } else {
                    record.created_at
                };
                let purge_feasible =
                    retention_expired(boundary, record.policy.retention_seconds, *purge_now);
                // Count purge cuối exact theo số lần purge suy từ
                // generation: `purged_count - count` là số entry các
                // lần purge trước đã xóa. Nó bằng 0 iff
                // `purge_writes = 1` (lần purge duy nhất phải xóa toàn
                // bộ `purged_count`, count chế xuống là bất khả thi);
                // khi `purge_writes > 1`, các lần purge trước mỗi lần
                // xóa ít nhất một entry nên lần cuối xóa tối đa
                // `purged_count - (purge_writes - 1)`. Fingerprint
                // purge mà `purge_writes = 0` là bất khả thi; trần ở
                // trên bảo đảm phép trừ còn lại không âm.
                let prior_purge_writes = purge_writes.checked_sub(1).ok_or(invalid)?;
                let max_last_purge_count = record.purged_count - prior_purge_writes;
                if *count == 0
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
                    || seen_sources.contains(&operation_id.as_uuid())
                {
                    return Err(invalid);
                }
            }
        }
        Ok(Self::from_record(record))
    }

    fn from_record(record: AccountAuditLogRecord) -> Self {
        Self {
            account_id: record.account_id,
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
    use crate::account_closure::{
        AccountClosurePolicy, AccountClosureSnapshot, ActiveVaultTransferState, BackupDisposition,
        ClosureConfirmationEvidence, PlanItem,
    };
    use crate::cloud_connection::CloudConnectionAuditKind as CloudKind;
    use crate::device_registry::{
        DeviceRegistryAuditKind as DeviceKind, DeviceRegistryPolicy, DeviceRegistrySnapshot,
        EnrollmentEvidence, EnrollmentMethod, PrimaryTransferPath,
        VerifiedPrimaryDeviceApprovalAssertion,
    };
    use crate::email_change::EmailChangeAuditKind as EmailKind;
    use crate::ids::{EmailIdentityId, SensitiveOperationId, SpaceId};
    use crate::otp_passkey_defence::OtpPurpose;
    use crate::recovery_key_attempts::RecoveryKeyAttemptPurpose;
    use crate::sensitive_action::{
        ReauthenticationMethod, SensitiveAction, SensitiveActionContext, SensitiveActionGrant,
        SensitiveActionPolicy, SessionAuthentication, VerifiedReauthentication,
        authorize_sensitive_action,
    };
    use crate::vault_backup::VaultBackupAuditKind as BackupKind;
    use crate::vault_transfer::{
        VaultTransferAuditKind as TransferKind, VaultTransferChannel, VaultTransferFailureCause,
    };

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
    fn stranger_device() -> DeviceId {
        id(12, DeviceId::from_uuid)
    }
    fn cloud_connection() -> CloudConnectionId {
        id(200, CloudConnectionId::from_uuid)
    }
    fn snapshot() -> VaultSnapshotId {
        id(210, VaultSnapshotId::from_uuid)
    }
    fn transfer() -> VaultTransferId {
        id(220, VaultTransferId::from_uuid)
    }
    fn closure_id() -> AccountClosureId {
        id(230, AccountClosureId::from_uuid)
    }

    fn policy(max_tracked_entries: u64, retention_seconds: i64) -> AccountAuditLogPolicy {
        AccountAuditLogPolicy {
            max_tracked_entries,
            retention_seconds,
        }
    }

    fn default_policy() -> AccountAuditLogPolicy {
        policy(100, 3600)
    }

    fn actor_account() -> AccountAuditActor {
        AccountAuditActor::Account {
            device_id: Some(device()),
        }
    }
    fn actor_none() -> AccountAuditActor {
        AccountAuditActor::Account { device_id: None }
    }

    type Axes = (
        AccountAuditSource,
        AccountAuditKind,
        AccountAuditActor,
        AccountAuditSubject,
    );

    fn genesis_axes() -> Axes {
        (
            AccountAuditSource::Genesis(id(1000, AccountCreationOperationId::from_uuid)),
            AccountAuditKind::AccountCreated,
            actor_account(),
            AccountAuditSubject::Device(device()),
        )
    }

    /// Toàn bộ 46 kind đúng ma trận, genesis đầu, hai kind đóng cuối
    /// theo thứ tự append được trong một sổ.
    fn all_kinds() -> Vec<Axes> {
        let dev = |raw| AccountAuditSource::Device(id(raw, DeviceOperationId::from_uuid));
        let email =
            |raw| AccountAuditSource::EmailChange(id(raw, EmailChangeOperationId::from_uuid));
        let cloud = |raw| {
            AccountAuditSource::CloudConnection(id(raw, CloudConnectionOperationId::from_uuid))
        };
        let backup =
            |raw| AccountAuditSource::VaultBackup(id(raw, VaultBackupOperationId::from_uuid));
        let xfer =
            |raw| AccountAuditSource::VaultTransfer(id(raw, VaultTransferOperationId::from_uuid));
        let close =
            |raw| AccountAuditSource::AccountClosure(id(raw, AccountClosureOperationId::from_uuid));
        let recovery_attempt =
            |raw| AccountAuditSource::RecoveryKeyAttempt(id(raw, RecoveryKeyAttemptId::from_uuid));
        let recovery_rotation = |raw| {
            AccountAuditSource::RecoveryKeyRotation(id(
                raw,
                RecoveryKeyRotationOperationId::from_uuid,
            ))
        };
        let otp_attempt =
            |raw| AccountAuditSource::OtpAttempt(id(raw, OtpVerificationAttemptId::from_uuid));
        let account_lock =
            |raw| AccountAuditSource::AccountLock(id(raw, AccountLockOperationId::from_uuid));
        let a = actor_account();
        let sys = AccountAuditActor::System;
        let none = AccountAuditSubject::None;
        let dsub = AccountAuditSubject::Device(other_device());
        let csub = AccountAuditSubject::CloudConnection(cloud_connection());
        let ssub = AccountAuditSubject::VaultSnapshot(snapshot());
        let tsub = AccountAuditSubject::VaultTransfer(transfer());
        let ksub = AccountAuditSubject::AccountClosure(closure_id());
        vec![
            genesis_axes(),
            (
                dev(2001),
                AccountAuditKind::Device(DeviceKind::DeviceEnrolled {
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                }),
                a,
                dsub,
            ),
            (
                dev(2002),
                AccountAuditKind::Device(DeviceKind::DeviceRevoked { was_primary: false }),
                a,
                dsub,
            ),
            (
                dev(2003),
                AccountAuditKind::Device(DeviceKind::PrimaryTransferred {
                    path: PrimaryTransferPath::DirectTransfer,
                }),
                a,
                dsub,
            ),
            (
                email(2004),
                AccountAuditKind::EmailChange(EmailKind::ChangedWithOldEmailAccess),
                a,
                none,
            ),
            (
                email(2005),
                AccountAuditKind::EmailChange(
                    EmailKind::PendingChangeInitiatedWithoutOldEmailAccess,
                ),
                a,
                none,
            ),
            (
                email(2006),
                AccountAuditKind::EmailChange(EmailKind::PendingChangeCancelled {
                    channel: EmailChangeCancellationChannel::TrustedDevice,
                }),
                a,
                none,
            ),
            (
                email(2007),
                AccountAuditKind::EmailChange(EmailKind::PendingChangeCancelled {
                    channel: EmailChangeCancellationChannel::OldEmailOtp,
                }),
                actor_none(),
                none,
            ),
            (
                email(2008),
                AccountAuditKind::EmailChange(EmailKind::PendingChangeCompleted),
                sys,
                none,
            ),
            (
                cloud(2009),
                AccountAuditKind::CloudConnection(CloudKind::RefreshFailing),
                sys,
                csub,
            ),
            (
                cloud(2010),
                AccountAuditKind::CloudConnection(CloudKind::Recovered),
                sys,
                csub,
            ),
            (
                cloud(2011),
                AccountAuditKind::CloudConnection(CloudKind::AuthorizationLost),
                sys,
                csub,
            ),
            (
                cloud(2012),
                AccountAuditKind::CloudConnection(CloudKind::DisconnectedByOwner),
                a,
                csub,
            ),
            (
                cloud(2013),
                AccountAuditKind::CloudConnection(CloudKind::Reconnected),
                a,
                csub,
            ),
            (
                backup(2014),
                AccountAuditKind::VaultBackup(BackupKind::Configured),
                a,
                none,
            ),
            (
                backup(2015),
                AccountAuditKind::VaultBackup(BackupKind::Disabled),
                a,
                none,
            ),
            (
                backup(2016),
                AccountAuditKind::VaultBackup(BackupKind::SnapshotStarted),
                a,
                ssub,
            ),
            (
                backup(2017),
                AccountAuditKind::VaultBackup(BackupKind::SnapshotCompleted),
                a,
                ssub,
            ),
            (
                backup(2018),
                AccountAuditKind::VaultBackup(BackupKind::SnapshotFailed),
                a,
                ssub,
            ),
            (
                backup(2019),
                AccountAuditKind::VaultBackup(BackupKind::CleanupConfirmed),
                sys,
                ssub,
            ),
            (
                backup(2020),
                AccountAuditKind::VaultBackup(BackupKind::RestoreStarted),
                a,
                ssub,
            ),
            (
                backup(2021),
                AccountAuditKind::VaultBackup(BackupKind::RestoreCompleted),
                a,
                ssub,
            ),
            (
                backup(2099),
                AccountAuditKind::VaultBackup(BackupKind::RestoreFailed),
                a,
                ssub,
            ),
            (
                backup(2022),
                AccountAuditKind::VaultBackup(BackupKind::RestoreAborted),
                a,
                ssub,
            ),
            (
                backup(2023),
                AccountAuditKind::VaultBackup(BackupKind::RestorePinExpired),
                sys,
                ssub,
            ),
            (
                xfer(2024),
                AccountAuditKind::VaultTransfer(TransferKind::Initiated {
                    channel: VaultTransferChannel::Local,
                }),
                a,
                tsub,
            ),
            (
                xfer(2025),
                AccountAuditKind::VaultTransfer(TransferKind::StoredOnRelay),
                a,
                tsub,
            ),
            (
                xfer(2026),
                AccountAuditKind::VaultTransfer(TransferKind::ReceiptVerified),
                a,
                tsub,
            ),
            (
                xfer(2097),
                AccountAuditKind::VaultTransfer(TransferKind::PromoteInitiated),
                a,
                tsub,
            ),
            (
                xfer(2098),
                AccountAuditKind::VaultTransfer(TransferKind::PromoteEffectuated),
                sys,
                tsub,
            ),
            (
                xfer(2027),
                AccountAuditKind::VaultTransfer(TransferKind::Completed),
                a,
                tsub,
            ),
            (
                xfer(2028),
                AccountAuditKind::VaultTransfer(TransferKind::Cancelled),
                a,
                tsub,
            ),
            (
                xfer(2029),
                AccountAuditKind::VaultTransfer(TransferKind::Expired),
                sys,
                tsub,
            ),
            (
                xfer(2030),
                AccountAuditKind::VaultTransfer(TransferKind::InvalidatedDestinationRevoked),
                sys,
                tsub,
            ),
            (
                xfer(2031),
                AccountAuditKind::VaultTransfer(TransferKind::Failed {
                    cause: VaultTransferFailureCause::ChannelUnavailable,
                }),
                sys,
                tsub,
            ),
            (
                xfer(2032),
                AccountAuditKind::VaultTransfer(TransferKind::RelayCleanupConfirmed),
                sys,
                tsub,
            ),
            (
                recovery_attempt(2035),
                AccountAuditKind::RecoveryKeyAttempt(RecoveryKeyAttemptAuditKind::AttemptFailed {
                    purpose: RecoveryKeyAttemptPurpose::EnrollDevice,
                    consecutive_failures: 5,
                    attempt_expired: true,
                }),
                sys,
                none,
            ),
            (
                recovery_attempt(2036),
                AccountAuditKind::RecoveryKeyAttempt(
                    RecoveryKeyAttemptAuditKind::AttemptSucceededAfterFailures {
                        purpose: RecoveryKeyAttemptPurpose::VerifyCheck,
                        previous_consecutive_failures: 5,
                    },
                ),
                a,
                none,
            ),
            (
                recovery_rotation(2037),
                AccountAuditKind::RecoveryKeyAttempt(RecoveryKeyAttemptAuditKind::KeyRotated {
                    recovery_key_version: 2,
                }),
                a,
                none,
            ),
            (
                otp_attempt(2038),
                AccountAuditKind::Otp(OtpAuditKind::ChallengeBurned {
                    purpose: OtpPurpose::SignIn,
                    suppressed_burns_since_last_witness: 0,
                    attempt_expired: false,
                }),
                actor_none(),
                none,
            ),
            (
                otp_attempt(2039),
                AccountAuditKind::Otp(OtpAuditKind::VerifiedAfterFailures {
                    purpose: OtpPurpose::SignIn,
                    previous_failed_attempts: 4,
                }),
                actor_none(),
                none,
            ),
            (
                account_lock(2040),
                AccountAuditKind::AccountLock(AccountLockAuditKind::Locked {
                    reason: crate::account_lock::AccountLockReason::SuspectedCompromise,
                    authority: AccountLockAuthorityKind::TrustedDevice,
                }),
                a,
                none,
            ),
            (
                account_lock(2041),
                AccountAuditKind::AccountLock(AccountLockAuditKind::UnlockInitiated {
                    authority: AccountLockAuthorityKind::RecoveryKey,
                }),
                actor_none(),
                none,
            ),
            (
                account_lock(2042),
                AccountAuditKind::AccountLock(AccountLockAuditKind::UnlockCancelled {
                    authority: AccountLockAuthorityKind::DefensivePair,
                }),
                actor_none(),
                none,
            ),
            (
                account_lock(2043),
                AccountAuditKind::AccountLock(AccountLockAuditKind::UnlockEffectuated),
                sys,
                none,
            ),
            (
                close(2033),
                AccountAuditKind::AccountClosure(AccountClosureAuditKind::AccountClosed),
                a,
                ksub,
            ),
            (
                close(2034),
                AccountAuditKind::AccountClosure(AccountClosureAuditKind::DeletionTaskFinished),
                sys,
                ksub,
            ),
        ]
    }

    fn assertion(axes: Axes, occurred_offset: i64) -> VerifiedAccountAuditAppendAssertion {
        assertion_for(account(), axes, occurred_offset)
    }

    fn assertion_for(
        account_id: AccountId,
        axes: Axes,
        occurred_offset: i64,
    ) -> VerifiedAccountAuditAppendAssertion {
        let (source, kind, actor, subject) = axes;
        VerifiedAccountAuditAppendAssertion::from_server_verification(
            account_id,
            source,
            kind,
            actor,
            subject,
            at(occurred_offset),
        )
    }

    fn append(
        log: &mut AccountAuditLog,
        axes: Axes,
        occurred_offset: i64,
    ) -> Result<AccountAuditOutcome, AccountAuditLogError> {
        log.append(assertion(axes, occurred_offset), at(occurred_offset))
    }

    fn append_ok(log: &mut AccountAuditLog, axes: Axes, occurred_offset: i64) -> u64 {
        match append(log, axes, occurred_offset).unwrap() {
            AccountAuditOutcome::Applied { effects } => match effects.as_slice() {
                [AccountAuditEffect::AuditEntryRecorded { sequence }] => *sequence,
                _ => panic!("unexpected effects"),
            },
            _ => panic!("expected Applied"),
        }
    }

    fn empty_log_with(policy: AccountAuditLogPolicy) -> AccountAuditLog {
        AccountAuditLog::create(account(), policy, at(0)).unwrap()
    }

    fn genesis_log_with(policy: AccountAuditLogPolicy) -> AccountAuditLog {
        let mut log = empty_log_with(policy);
        assert_eq!(append_ok(&mut log, genesis_axes(), 0), 1);
        log
    }

    fn genesis_log() -> AccountAuditLog {
        genesis_log_with(default_policy())
    }

    fn normal_axes(raw: u128) -> Axes {
        (
            AccountAuditSource::Device(id(raw, DeviceOperationId::from_uuid)),
            AccountAuditKind::Device(DeviceKind::DeviceEnrolled {
                method: EnrollmentMethod::RecoveryKey,
            }),
            actor_account(),
            AccountAuditSubject::Device(other_device()),
        )
    }

    fn closed_axes(raw: u128) -> Axes {
        (
            AccountAuditSource::AccountClosure(id(raw, AccountClosureOperationId::from_uuid)),
            AccountAuditKind::AccountClosure(AccountClosureAuditKind::AccountClosed),
            actor_account(),
            AccountAuditSubject::AccountClosure(closure_id()),
        )
    }

    fn deletion_axes(raw: u128) -> Axes {
        (
            AccountAuditSource::AccountClosure(id(raw, AccountClosureOperationId::from_uuid)),
            AccountAuditKind::AccountClosure(AccountClosureAuditKind::DeletionTaskFinished),
            AccountAuditActor::System,
            AccountAuditSubject::AccountClosure(closure_id()),
        )
    }

    fn purge_id(raw: u128) -> AccountAuditOperationId {
        id(raw, AccountAuditOperationId::from_uuid)
    }

    fn active_closure() -> AccountClosure {
        AccountClosure::create(account(), at(0))
    }

    /// Aggregate đóng tài khoản thật qua `confirm_closure` tại
    /// `at(10)` với `closure_id` của fixture: kế hoạch chỉ sao lưu
    /// `NoBackup` cho `NotRequired`, thêm space chọn xóa cho
    /// `Pending`.
    fn closed_closure(pending: bool) -> AccountClosure {
        closed_closure_with_id(pending, closure_id())
    }

    /// Như [`closed_closure`] nhưng mang `closure_id` trình vào —
    /// dựng aggregate cấy ghép cùng tài khoản, lần đóng khác.
    fn closed_closure_with_id(
        pending: bool,
        recorded_closure_id: AccountClosureId,
    ) -> AccountClosure {
        let mut closure = active_closure();
        let registry = AccountDeviceRegistry::create(account(), device(), at(0));
        let mut plan = vec![PlanItem::Backup {
            disposition: BackupDisposition::NoBackup,
        }];
        let mut connections = vec![];
        if pending {
            plan.push(PlanItem::OwnedSpaceDelete {
                space: id(240, SpaceId::from_uuid),
                connection: cloud_connection(),
            });
            connections.push(cloud_connection());
        }
        closure
            .confirm_closure(
                &AccountClosureSnapshot::new(
                    account(),
                    closure.account_state(),
                    crate::sensitive_action::AccountRestriction::None,
                    id(300, EmailIdentityId::from_uuid),
                    ActiveVaultTransferState::None,
                    Some(device()),
                    registry.trust_state(Some(device())),
                ),
                id(2100, AccountClosureOperationId::from_uuid),
                recorded_closure_id,
                plan,
                connections,
                ClosureConfirmationEvidence::FreshGrant(mint_grant(
                    SensitiveAction::DeleteAccount,
                    2100,
                    at(10),
                )),
                AccountClosurePolicy {
                    max_grant_window_secs: 300,
                    max_evidence_window_secs: 300,
                    max_plan_items: 100,
                },
                at(10),
            )
            .unwrap();
        closure
    }

    fn not_required_closure() -> AccountClosure {
        let closure = closed_closure(false);
        assert!(matches!(
            closure.state(),
            AccountClosureState::Closed {
                task: DeletionTaskState::NotRequired,
                ..
            }
        ));
        closure
    }

    /// Aggregate cấy ghép: cùng tài khoản, `closure_id` khác lần
    /// đóng của fixture, tác vụ `NotRequired` — bản trình vào để
    /// mượn trạng thái không-nghĩa-vụ của lần đóng khác.
    fn transplant_not_required_closure() -> AccountClosure {
        let closure = closed_closure_with_id(false, id(9999, AccountClosureId::from_uuid));
        assert!(matches!(
            closure.state(),
            AccountClosureState::Closed {
                task: DeletionTaskState::NotRequired,
                ..
            }
        ));
        closure
    }

    fn pending_closure() -> AccountClosure {
        let closure = closed_closure(true);
        assert!(matches!(
            closure.state(),
            AccountClosureState::Closed {
                task: DeletionTaskState::Pending,
                ..
            }
        ));
        closure
    }

    /// Tác vụ chờ kết thúc qua `observe_time` tại hạn xóa 30 ngày
    /// sau mốc đóng `at(10)` của fixture.
    fn finished_closure() -> AccountClosure {
        let mut closure = pending_closure();
        closure.observe_time(at(10 + 30 * 86_400)).unwrap();
        assert!(matches!(
            closure.state(),
            AccountClosureState::Closed {
                task: DeletionTaskState::Finished { .. },
                ..
            }
        ));
        closure
    }

    #[test]
    fn create_rejects_non_positive_policy_each_axis() {
        for bad in [policy(0, 60), policy(1, 0), policy(1, -1), policy(0, 0)] {
            assert_eq!(
                AccountAuditLog::create(account(), bad, at(0)).err(),
                Some(AccountAuditLogError::InvalidPolicy)
            );
        }
        let log = empty_log_with(policy(1, 1));
        assert_eq!(log.phase(), AccountAuditLogPhase::Open);
        assert_eq!(log.generation(), 1);
        assert_eq!(log.last_sequence(), 0);
        assert_eq!(log.first_sequence(), 1);
        assert_eq!(log.tracked_count(), 0);
        assert_eq!(log.purged_count(), 0);
    }

    #[test]
    fn cto_policy_bounds_entries_and_retention_plus_minus_one_extremes() {
        for (cap, retention, ok) in [
            (49_999_u64, 31_536_000_i64, true),
            (50_000, 31_536_000, true),
            (50_001, 31_536_000, false),
            (u64::MAX, 31_536_000, false),
            (50_000, 31_535_999, true),
            (50_000, 31_536_001, false),
            (50_000, i64::MAX, false),
        ] {
            let result = AccountAuditLog::create(account(), policy(cap, retention), at(0));
            assert_eq!(result.is_ok(), ok, "cap={cap} retention={retention}");
            if !ok {
                assert_eq!(result.map(|_| ()), Err(AccountAuditLogError::InvalidPolicy));
            }
        }
    }

    /// QA độc lập: record sửa policy vượt trần CTO (entries hoặc
    /// retention) bị rehydrate từ chối `InvalidPolicy` kể cả khi
    /// binding kỳ vọng cũng bị sửa khớp; đúng cả hai trần qua.
    #[test]
    fn qa_rehydrate_record_policy_above_cto_cap_rejected_even_if_binding_matches() {
        let log = genesis_log_with(default_policy());
        for bad in [
            policy(50_001, 31_536_000),
            policy(u64::MAX, 31_536_000),
            policy(50_000, 31_536_001),
            policy(50_000, i64::MAX),
        ] {
            let mut record = log.to_record();
            record.policy = bad;
            assert_eq!(
                AccountAuditLog::rehydrate(
                    record,
                    ExpectedAccountAuditLogBinding {
                        account_id: account(),
                        policy: bad,
                    },
                    at(0),
                )
                .map(|_| ()),
                Err(AccountAuditLogError::InvalidPolicy),
                "policy={bad:?}"
            );
        }
        let at_caps = policy(50_000, 31_536_000);
        let mut record = log.to_record();
        record.policy = at_caps;
        assert!(
            AccountAuditLog::rehydrate(
                record,
                ExpectedAccountAuditLogBinding {
                    account_id: account(),
                    policy: at_caps,
                },
                at(0),
            )
            .is_ok()
        );
    }

    #[test]
    fn genesis_must_be_first_and_only_at_sequence_one() {
        let mut log = empty_log_with(default_policy());
        // Append đầu tiên khác AccountCreated bị từ chối, không mutate.
        assert_eq!(
            append(&mut log, normal_axes(2001), 0).err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        assert_eq!(log.generation(), 1);
        assert_eq!(append_ok(&mut log, genesis_axes(), 0), 1);
        assert_eq!(log.generation(), 2);
        // Genesis thứ hai (định danh khác) ở sequence khác 1 bị từ chối.
        let second = (
            AccountAuditSource::Genesis(id(1001, AccountCreationOperationId::from_uuid)),
            AccountAuditKind::AccountCreated,
            actor_account(),
            AccountAuditSubject::Device(device()),
        );
        assert_eq!(
            append(&mut log, second, 10).err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        // Thử lại exact genesis là AlreadyApplied, không hiệu ứng.
        assert_eq!(
            append(&mut log, genesis_axes(), 0).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(log.generation(), 2);
    }

    #[test]
    fn matrix_account_lock_actor_authority_exact_and_rejections() {
        // Actor chốt theo lớp thẩm quyền: thiết bị tin cậy mang
        // thiết bị, cặp/khóa khôi phục không thiết bị,
        // effectuate chỉ System, khởi tạo từ cặp không khả thi,
        // chủ thể luôn None, nguồn lệch họ bị từ chối.
        let source = AccountAuditSource::AccountLock(id(2040, AccountLockOperationId::from_uuid));
        let locked_trusted = AccountAuditKind::AccountLock(AccountLockAuditKind::Locked {
            reason: crate::account_lock::AccountLockReason::Precautionary,
            authority: AccountLockAuthorityKind::TrustedDevice,
        });
        let mut log = genesis_log();
        append_ok(
            &mut log,
            (
                source,
                locked_trusted,
                actor_account(),
                AccountAuditSubject::None,
            ),
            10,
        );
        for (kind, actor, subject) in [
            (locked_trusted, actor_none(), AccountAuditSubject::None),
            (
                locked_trusted,
                AccountAuditActor::System,
                AccountAuditSubject::None,
            ),
            (
                locked_trusted,
                actor_account(),
                AccountAuditSubject::Device(other_device()),
            ),
            (
                AccountAuditKind::AccountLock(AccountLockAuditKind::UnlockInitiated {
                    authority: AccountLockAuthorityKind::DefensivePair,
                }),
                actor_none(),
                AccountAuditSubject::None,
            ),
            (
                AccountAuditKind::AccountLock(AccountLockAuditKind::UnlockEffectuated),
                actor_account(),
                AccountAuditSubject::None,
            ),
            (
                AccountAuditKind::AccountLock(AccountLockAuditKind::UnlockCancelled {
                    authority: AccountLockAuthorityKind::RecoveryKey,
                }),
                actor_account(),
                AccountAuditSubject::None,
            ),
        ] {
            let mut log = genesis_log();
            assert_eq!(
                append(
                    &mut log,
                    (
                        AccountAuditSource::AccountLock(id(
                            2041,
                            AccountLockOperationId::from_uuid,
                        )),
                        kind,
                        actor,
                        subject,
                    ),
                    10,
                )
                .err(),
                Some(AccountAuditLogError::AssertionMismatch)
            );
        }
        // Nguồn họ khác mang kind khóa: lệch ma trận.
        let mut log = genesis_log();
        assert_eq!(
            append(
                &mut log,
                (
                    AccountAuditSource::Device(id(2042, DeviceOperationId::from_uuid)),
                    locked_trusted,
                    actor_account(),
                    AccountAuditSubject::None,
                ),
                10,
            )
            .err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
    }

    #[test]
    fn matrix_all_46_kinds_append_success() {
        // 46 kind, 47 hàng: hủy đổi email có hai kênh actor riêng.
        let kinds = all_kinds();
        assert_eq!(kinds.len(), 47);
        let mut log = empty_log_with(default_policy());
        for (index, axes) in kinds.into_iter().enumerate() {
            let offset = i64::try_from(index).unwrap() * 10;
            let sequence = append_ok(&mut log, axes, offset);
            assert_eq!(sequence, u64::try_from(index).unwrap() + 1);
        }
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        assert_eq!(log.generation(), 48);
        assert_eq!(log.last_sequence(), 47);
        assert_eq!(log.tracked_count(), 47);
    }

    fn wrong_source(source: AccountAuditSource) -> AccountAuditSource {
        let uuid = source.operation_uuid();
        match source {
            AccountAuditSource::Genesis(_) => {
                AccountAuditSource::Device(DeviceOperationId::from_uuid(uuid).unwrap())
            }
            _ => AccountAuditSource::Genesis(AccountCreationOperationId::from_uuid(uuid).unwrap()),
        }
    }

    fn wrong_actor(actor: AccountAuditActor) -> AccountAuditActor {
        match actor {
            AccountAuditActor::System => actor_account(),
            AccountAuditActor::Account { device_id: Some(_) } => AccountAuditActor::System,
            AccountAuditActor::Account { device_id: None } => actor_account(),
        }
    }

    fn wrong_subject(subject: AccountAuditSubject) -> AccountAuditSubject {
        match subject {
            AccountAuditSubject::None => AccountAuditSubject::Device(device()),
            _ => AccountAuditSubject::None,
        }
    }

    #[test]
    fn matrix_mismatch_each_axis_rejected_without_mutate() {
        for (index, axes) in all_kinds().into_iter().enumerate() {
            let (source, kind, actor, subject) = axes;
            // Trình khóa khôi phục (sai không hết TTL/thành công
            // sau sai) nhận cả actor tài khoản có/không thiết bị:
            // đột biến actor generic không áp cho hai kind đó,
            // ma trận exact của chúng kiểm ở test riêng.
            let recovery_presentation = matches!(
                kind,
                AccountAuditKind::RecoveryKeyAttempt(
                    RecoveryKeyAttemptAuditKind::AttemptFailed {
                        attempt_expired: false,
                        ..
                    } | RecoveryKeyAttemptAuditKind::AttemptSucceededAfterFailures { .. }
                )
            );
            let mut mutations: Vec<Axes> = vec![
                (wrong_source(source), kind, actor, subject),
                (source, kind, actor, wrong_subject(subject)),
            ];
            if !recovery_presentation {
                mutations.push((source, kind, wrong_actor(actor), subject));
            }
            // device_id None ngoài hủy OTP email cũ/trình khóa
            // khôi phục/trình mã OTP luôn lệch ma trận.
            if actor != actor_none() && !recovery_presentation {
                mutations.push((source, kind, actor_none(), subject));
            }
            // Genesis actor/chủ thể khác thiết bị cũng lệch.
            if kind.is_account_created() {
                mutations.push((
                    source,
                    kind,
                    AccountAuditActor::Account {
                        device_id: Some(other_device()),
                    },
                    subject,
                ));
            }
            for mutated in mutations {
                let mut log = if kind.is_account_created() {
                    empty_log_with(default_policy())
                } else {
                    genesis_log()
                };
                let generation = log.generation();
                assert_eq!(
                    append(&mut log, mutated, 100).err(),
                    Some(AccountAuditLogError::AssertionMismatch),
                    "kind index {index}"
                );
                assert_eq!(log.generation(), generation, "kind index {index}");
            }
        }
    }

    #[test]
    fn matrix_recovery_key_actor_exact_per_kind() {
        let attempt =
            |raw| AccountAuditSource::RecoveryKeyAttempt(id(raw, RecoveryKeyAttemptId::from_uuid));
        let rotation = |raw| {
            AccountAuditSource::RecoveryKeyRotation(id(
                raw,
                RecoveryKeyRotationOperationId::from_uuid,
            ))
        };
        let failed = |attempt_expired| {
            AccountAuditKind::RecoveryKeyAttempt(RecoveryKeyAttemptAuditKind::AttemptFailed {
                purpose: RecoveryKeyAttemptPurpose::EnrollDevice,
                consecutive_failures: 5,
                attempt_expired,
            })
        };
        let succeeded = AccountAuditKind::RecoveryKeyAttempt(
            RecoveryKeyAttemptAuditKind::AttemptSucceededAfterFailures {
                purpose: RecoveryKeyAttemptPurpose::VerifyCheck,
                previous_consecutive_failures: 5,
            },
        );
        let rotated =
            AccountAuditKind::RecoveryKeyAttempt(RecoveryKeyAttemptAuditKind::KeyRotated {
                recovery_key_version: 2,
            });
        let none = AccountAuditSubject::None;
        // Hợp lệ: trình khóa actor tài khoản có/không thiết bị,
        // hết TTL actor hệ thống, xoay actor có thiết bị qua
        // nguồn xoay riêng.
        for (index, axes) in [
            (attempt(2101), failed(false), actor_account(), none),
            (attempt(2102), failed(false), actor_none(), none),
            (attempt(2103), succeeded, actor_account(), none),
            (attempt(2104), succeeded, actor_none(), none),
            (attempt(2105), failed(true), AccountAuditActor::System, none),
            (rotation(2106), rotated, actor_account(), none),
        ]
        .into_iter()
        .enumerate()
        {
            let mut log = genesis_log();
            append_ok(&mut log, axes, 100 + i64::try_from(index).unwrap());
        }
        // Lệch ma trận: hệ thống trình khóa, tài khoản quan sát
        // hết TTL, xoay thiếu thiết bị/hệ thống/sai nguồn, kind
        // lần thử qua nguồn xoay.
        for axes in [
            (
                attempt(2201),
                failed(false),
                AccountAuditActor::System,
                none,
            ),
            (attempt(2202), succeeded, AccountAuditActor::System, none),
            (attempt(2203), failed(true), actor_account(), none),
            (attempt(2204), failed(true), actor_none(), none),
            (rotation(2205), rotated, actor_none(), none),
            (rotation(2206), rotated, AccountAuditActor::System, none),
            (attempt(2207), rotated, actor_account(), none),
            (
                rotation(2208),
                failed(true),
                AccountAuditActor::System,
                none,
            ),
            (rotation(2209), succeeded, actor_account(), none),
        ] {
            let mut log = genesis_log();
            let generation = log.generation();
            assert_eq!(
                append(&mut log, axes, 100).err(),
                Some(AccountAuditLogError::AssertionMismatch)
            );
            assert_eq!(log.generation(), generation);
        }
        // Sàn payload: số sai/số sai trước 0 và phiên bản xoay
        // dưới 2 không thể sinh từ aggregate lần thử, lệch ma
        // trận kể cả khi nguồn/actor/chủ thể đúng; biên 1/1/2
        // hợp lệ.
        let failed_with = |consecutive_failures, attempt_expired| {
            AccountAuditKind::RecoveryKeyAttempt(RecoveryKeyAttemptAuditKind::AttemptFailed {
                purpose: RecoveryKeyAttemptPurpose::EnrollDevice,
                consecutive_failures,
                attempt_expired,
            })
        };
        let succeeded_with = |previous_consecutive_failures| {
            AccountAuditKind::RecoveryKeyAttempt(
                RecoveryKeyAttemptAuditKind::AttemptSucceededAfterFailures {
                    purpose: RecoveryKeyAttemptPurpose::VerifyCheck,
                    previous_consecutive_failures,
                },
            )
        };
        let rotated_with = |recovery_key_version| {
            AccountAuditKind::RecoveryKeyAttempt(RecoveryKeyAttemptAuditKind::KeyRotated {
                recovery_key_version,
            })
        };
        for axes in [
            (attempt(2301), failed_with(0, false), actor_account(), none),
            (
                attempt(2302),
                failed_with(0, true),
                AccountAuditActor::System,
                none,
            ),
            (attempt(2303), succeeded_with(0), actor_account(), none),
            (rotation(2304), rotated_with(0), actor_account(), none),
            (rotation(2305), rotated_with(1), actor_account(), none),
        ] {
            let mut log = genesis_log();
            let generation = log.generation();
            assert_eq!(
                append(&mut log, axes, 100).err(),
                Some(AccountAuditLogError::AssertionMismatch)
            );
            assert_eq!(log.generation(), generation);
        }
        for (index, axes) in [
            (attempt(2401), failed_with(1, false), actor_account(), none),
            (
                attempt(2402),
                failed_with(1, true),
                AccountAuditActor::System,
                none,
            ),
            (attempt(2403), succeeded_with(1), actor_none(), none),
            (rotation(2404), rotated_with(2), actor_account(), none),
        ]
        .into_iter()
        .enumerate()
        {
            let mut log = genesis_log();
            append_ok(&mut log, axes, 100 + i64::try_from(index).unwrap());
        }
    }

    #[test]
    fn matrix_otp_actor_subject_payload_exact_append_and_rehydrate() {
        let attempt =
            |raw| AccountAuditSource::OtpAttempt(id(raw, OtpVerificationAttemptId::from_uuid));
        let burned = |attempt_expired, suppressed_burns_since_last_witness| {
            AccountAuditKind::Otp(OtpAuditKind::ChallengeBurned {
                purpose: OtpPurpose::DefensiveOldEmail,
                suppressed_burns_since_last_witness,
                attempt_expired,
            })
        };
        let verified = |previous_failed_attempts| {
            AccountAuditKind::Otp(OtpAuditKind::VerifiedAfterFailures {
                purpose: OtpPurpose::NewEmailForChange,
                previous_failed_attempts,
            })
        };
        let none = AccountAuditSubject::None;
        // Hợp lệ: đốt trình trực tiếp + đúng sau sai actor tài
        // khoản không thiết bị duy nhất, đốt hết TTL System duy
        // nhất, số nén bất kỳ, sai trước biên 1 và 4.
        for (index, axes) in [
            (attempt(2501), burned(false, 0), actor_none(), none),
            (attempt(2502), burned(false, u32::MAX), actor_none(), none),
            (
                attempt(2503),
                burned(true, 7),
                AccountAuditActor::System,
                none,
            ),
            (attempt(2504), verified(1), actor_none(), none),
            (attempt(2505), verified(4), actor_none(), none),
        ]
        .into_iter()
        .enumerate()
        {
            let mut log = genesis_log();
            append_ok(&mut log, axes, 100 + i64::try_from(index).unwrap());
        }
        // Lệch ma trận append: actor có thiết bị/hệ thống sai
        // phía, chủ thể khác None, nguồn họ khác, sai trước 0
        // hoặc từ 5.
        let wrong_source =
            AccountAuditSource::RecoveryKeyAttempt(id(2601, RecoveryKeyAttemptId::from_uuid));
        for axes in [
            (attempt(2602), burned(false, 0), actor_account(), none),
            (
                attempt(2603),
                burned(false, 0),
                AccountAuditActor::System,
                none,
            ),
            (attempt(2604), burned(true, 0), actor_none(), none),
            (attempt(2605), burned(true, 0), actor_account(), none),
            (attempt(2606), verified(2), actor_account(), none),
            (attempt(2607), verified(2), AccountAuditActor::System, none),
            (
                attempt(2608),
                burned(false, 0),
                actor_none(),
                AccountAuditSubject::Device(device()),
            ),
            (wrong_source, burned(false, 0), actor_none(), none),
            (attempt(2609), verified(0), actor_none(), none),
            (attempt(2610), verified(5), actor_none(), none),
            (attempt(2611), verified(u32::MAX), actor_none(), none),
        ] {
            let mut log = genesis_log();
            let generation = log.generation();
            assert_eq!(
                append(&mut log, axes, 100).err(),
                Some(AccountAuditLogError::AssertionMismatch)
            );
            assert_eq!(log.generation(), generation);
        }
        // Rehydrate: bản ghi chế nhất quán fingerprint nhưng
        // lệch ma trận OTP bị từ chối; bản hợp lệ qua.
        let valid_axes = (
            attempt(2701),
            burned(true, 3),
            AccountAuditActor::System,
            none,
        );
        let record = crafted(
            AccountAuditLogPhase::Open,
            vec![entry(1, genesis_axes(), 0), entry(2, valid_axes, 10)],
            1,
            2,
            0,
            Some(10),
            3,
            Some(fp_append(valid_axes, 10, 2, 3)),
        );
        assert!(rehydrate_crafted(record).is_ok());
        for axes in [
            (attempt(2702), burned(true, 3), actor_none(), none),
            (attempt(2703), burned(false, 0), actor_account(), none),
            (attempt(2704), verified(5), actor_none(), none),
            (
                attempt(2705),
                verified(1),
                actor_none(),
                AccountAuditSubject::Device(device()),
            ),
        ] {
            let record = crafted(
                AccountAuditLogPhase::Open,
                vec![entry(1, genesis_axes(), 0), entry(2, axes, 10)],
                1,
                2,
                0,
                Some(10),
                3,
                Some(fp_append(axes, 10, 2, 3)),
            );
            assert_eq!(
                rehydrate_crafted(record).map(|_| ()),
                Err(AccountAuditLogError::InvalidRecord)
            );
        }
    }

    #[test]
    fn qa_matrix_otp_all_purposes_and_verified_counts_append() {
        // QA độc lập: mọi mục đích OTP đóng đều vào ma trận;
        // đúng sau sai đủ 1..=4, đốt trực tiếp/hết TTL đúng
        // actor duy nhất theo cờ hết TTL.
        let mut raw = 2_800_u128;
        for purpose in OtpPurpose::ALL {
            for previous_failed_attempts in 1..=4_u32 {
                raw += 1;
                let mut log = genesis_log();
                append_ok(
                    &mut log,
                    (
                        AccountAuditSource::OtpAttempt(id(
                            raw,
                            OtpVerificationAttemptId::from_uuid,
                        )),
                        AccountAuditKind::Otp(OtpAuditKind::VerifiedAfterFailures {
                            purpose,
                            previous_failed_attempts,
                        }),
                        actor_none(),
                        AccountAuditSubject::None,
                    ),
                    100,
                );
            }
            for (attempt_expired, actor) in
                [(false, actor_none()), (true, AccountAuditActor::System)]
            {
                raw += 1;
                let mut log = genesis_log();
                append_ok(
                    &mut log,
                    (
                        AccountAuditSource::OtpAttempt(id(
                            raw,
                            OtpVerificationAttemptId::from_uuid,
                        )),
                        AccountAuditKind::Otp(OtpAuditKind::ChallengeBurned {
                            purpose,
                            suppressed_burns_since_last_witness: u32::MAX,
                            attempt_expired,
                        }),
                        actor,
                        AccountAuditSubject::None,
                    ),
                    100,
                );
            }
        }
    }

    #[test]
    fn order_clock_wins_binding_and_binding_wins_retry() {
        let mut log = genesis_log();
        // Đồng hồ rollback thắng gắn kết tài khoản sai.
        assert_eq!(
            log.append(assertion_for(other_account(), normal_axes(2001), 0), at(-1))
                .err(),
            Some(AccountAuditLogError::ClockRollback)
        );
        // Gắn kết thắng thử lại: exact trục genesis nhưng tài khoản khác.
        assert_eq!(
            log.append(assertion_for(other_account(), genesis_axes(), 0), at(0))
                .err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        // Ma trận thắng thử lại: cùng UUID/kind genesis, actor sai ma trận.
        let (source, kind, _, subject) = genesis_axes();
        assert_eq!(
            append(
                &mut log,
                (source, kind, AccountAuditActor::System, subject),
                0
            )
            .err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        // Đồng hồ trước mốc entry cuối cũng rollback kể cả thử lại exact.
        append_ok(&mut log, normal_axes(2001), 100);
        assert_eq!(
            log.append(assertion(normal_axes(2001), 100), at(50)).err(),
            Some(AccountAuditLogError::ClockRollback)
        );
    }

    #[test]
    fn conflict_same_uuid_diff_kind_or_axes_and_purge_uuid() {
        let mut log = genesis_log();
        append_ok(&mut log, normal_axes(2001), 10);
        // Cùng UUID khác kind: xung đột (không cặp đa-audit).
        let (source, _, actor, subject) = normal_axes(2001);
        assert_eq!(
            append(
                &mut log,
                (
                    source,
                    AccountAuditKind::Device(DeviceKind::DeviceRevoked { was_primary: true }),
                    actor,
                    subject,
                ),
                20,
            )
            .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        // Cùng khóa khác chủ thể: xung đột.
        let (source, kind, actor, _) = normal_axes(2001);
        assert_eq!(
            append(
                &mut log,
                (
                    source,
                    kind,
                    actor,
                    AccountAuditSubject::Device(stranger_device())
                ),
                20,
            )
            .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        // Exact: AlreadyApplied không tăng generation.
        let generation = log.generation();
        assert_eq!(
            append(&mut log, normal_axes(2001), 10).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(log.generation(), generation);
        // UUID purge trùng entry còn theo dõi: xung đột.
        assert_eq!(
            log.purge_expired(purge_id(2001), &active_closure(), at(100_000))
                .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        // Append nguồn trùng fingerprint purge cuối: xung đột.
        let mut log = genesis_log_with(policy(100, 60));
        assert!(matches!(
            log.purge_expired(purge_id(3000), &active_closure(), at(60))
                .unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        assert_eq!(
            append(&mut log, normal_axes(3000), 60).err(),
            Some(AccountAuditLogError::OperationConflict)
        );
    }

    #[test]
    fn phase_transitions_closed_finished() {
        let mut log = genesis_log();
        // DeletionTaskFinished trước AccountClosed bị từ chối.
        assert_eq!(
            append(&mut log, deletion_axes(2034), 10).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        append_ok(&mut log, closed_axes(2033), 20);
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        // Append thường sau đóng bị từ chối; pha thắng mốc sự kiện sai.
        assert_eq!(
            log.append(assertion(normal_axes(2001), 10_000), at(30))
                .err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        // AccountClosed lần hai (định danh khác) bị từ chối, exact retry AA.
        assert_eq!(
            append(&mut log, closed_axes(2035), 30).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        assert_eq!(
            append(&mut log, closed_axes(2033), 20).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        append_ok(&mut log, deletion_axes(2034), 40);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        assert_eq!(
            append(&mut log, deletion_axes(2036), 50).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        assert_eq!(
            append(&mut log, deletion_axes(2034), 40).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            append(&mut log, normal_axes(2001), 50).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
    }

    #[test]
    fn occurred_at_boundaries() {
        // occurred_at = created_at và = now đều qua (genesis ở T0).
        let mut log = genesis_log();
        append_ok(&mut log, normal_axes(2001), 100);
        // Lùi so với entry cuối bị từ chối (now vẫn tiến).
        assert_eq!(
            log.append(assertion(normal_axes(2002), 99), at(100)).err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        // Vượt now bị từ chối.
        assert_eq!(
            log.append(assertion(normal_axes(2002), 200), at(150)).err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        // Trước genesis bị từ chối.
        let mut empty = empty_log_with(default_policy());
        assert_eq!(
            empty.append(assertion(genesis_axes(), -1), at(0)).err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        assert_eq!(empty.generation(), 1);
    }

    #[test]
    fn cap_log_full_and_closing_kinds_exceed_by_at_most_two() {
        let mut log = genesis_log_with(policy(2, 3600));
        append_ok(&mut log, normal_axes(2001), 10);
        // Đúng trần: append thường LogFull, không mutate; exact retry AA.
        let generation = log.generation();
        assert_eq!(
            append(&mut log, normal_axes(2002), 20).err(),
            Some(AccountAuditLogError::LogFull)
        );
        assert_eq!(log.generation(), generation);
        assert_eq!(log.tracked_count(), 2);
        assert_eq!(
            append(&mut log, normal_axes(2001), 10).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        // Hai kind đóng vượt trần, tối đa 2 entry trên trần.
        append_ok(&mut log, closed_axes(2033), 30);
        assert_eq!(log.tracked_count(), 3);
        append_ok(&mut log, deletion_axes(2034), 40);
        assert_eq!(log.tracked_count(), 4);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
    }

    #[test]
    fn cap_shrunk_policy_rehydrate_then_append_log_full() {
        // Thu hẹp trần qua đổi chính sách: sổ trên trần dựng lại được,
        // append thường LogFull tới khi purge, kind đóng vẫn vượt.
        let mut log = genesis_log_with(policy(10, 3600));
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, normal_axes(2002), 20);
        let shrunk = policy(2, 3600);
        let log = AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(10, 3600),
            },
            at(30),
        )
        .unwrap();
        // Binding kỳ vọng phải khớp bản ghi: đổi chính sách là ghi lại
        // bản ghi + binding mới cùng giao dịch ở tầng gọi, mô phỏng
        // bằng from_storage với chính sách mới.
        let record = log.to_record();
        let record = AccountAuditLogRecord::from_storage(
            record.account_id(),
            shrunk,
            record.phase(),
            record
                .entries()
                .iter()
                .map(|e| AccountAuditEntry {
                    sequence: e.sequence,
                    source: e.source,
                    kind: e.kind,
                    actor: e.actor,
                    subject: e.subject,
                    occurred_at: e.occurred_at,
                })
                .collect(),
            record.first_sequence(),
            record.last_sequence(),
            record.purged_count(),
            record.created_at(),
            record.last_occurred_at(),
            record.generation(),
            record.last_operation().map(|op| match op {
                AccountAuditOperationFingerprint::Append {
                    source,
                    kind,
                    actor,
                    subject,
                    occurred_at,
                    sequence,
                    resulting_generation,
                } => AccountAuditOperationFingerprint::Append {
                    source: *source,
                    kind: *kind,
                    actor: *actor,
                    subject: *subject,
                    occurred_at: *occurred_at,
                    sequence: *sequence,
                    resulting_generation: *resulting_generation,
                },
                AccountAuditOperationFingerprint::Purge {
                    operation_id,
                    now,
                    count,
                    through_sequence,
                    resulting_generation,
                } => AccountAuditOperationFingerprint::Purge {
                    operation_id: *operation_id,
                    now: *now,
                    count: *count,
                    through_sequence: *through_sequence,
                    resulting_generation: *resulting_generation,
                },
            }),
        );
        let mut log = AccountAuditLog::rehydrate(
            record,
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: shrunk,
            },
            at(30),
        )
        .unwrap();
        assert_eq!(log.tracked_count(), 3);
        assert_eq!(
            append(&mut log, normal_axes(2003), 30).err(),
            Some(AccountAuditLogError::LogFull)
        );
        append_ok(&mut log, closed_axes(2033), 40);
        append_ok(&mut log, deletion_axes(2034), 50);
    }

    #[test]
    fn purge_retention_boundary_prefix_and_no_change_reuse() {
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, normal_axes(2002), 30);
        // Trước mốc hết hạn 1 giây: genesis (T0 + 60) chưa purge được.
        let generation = log.generation();
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(59))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(log.generation(), generation);
        // Đúng mốc: purge tiền tố hai entry hết hạn, dùng lại chính
        // định danh NoChange chưa tiêu hao.
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 2,
                    through_sequence: 2,
                }],
            }
        );
        assert_eq!(log.tracked_count(), 1);
        assert_eq!(log.first_sequence(), 3);
        assert_eq!(log.purged_count(), 2);
        assert_eq!(log.phase(), AccountAuditLogPhase::Open);
        // Thử lại purge exact AA; cùng định danh khác now xung đột.
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(71))
                .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        // Entry còn lại chưa hết hạn tại mốc purge: NoChange.
        assert_eq!(
            log.purge_expired(purge_id(3001), &active_closure(), at(89))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(
            log.purge_expired(purge_id(3001), &active_closure(), at(90))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 1,
                    through_sequence: 3,
                }],
            }
        );
        // Purge rỗng sổ Open vẫn Open, append tiếp sequence kế, genesis
        // không quay lại được.
        assert_eq!(log.phase(), AccountAuditLogPhase::Open);
        assert_eq!(log.tracked_count(), 0);
        assert_eq!(log.first_sequence(), 4);
        assert_eq!(
            append(&mut log, genesis_axes(), 90).err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        assert_eq!(append_ok(&mut log, normal_axes(2003), 90), 4);
    }

    #[test]
    fn purge_closed_empty_tombstone_pair_effects_no_revive() {
        // Đóng không nghĩa vụ xóa nền: ở Closed tới khi purge rỗng.
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, closed_axes(2033), 10);
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(
            log.purge_expired(purge_id(3000), &not_required_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![
                    AccountAuditEffect::AuditEntriesPurged {
                        count: 2,
                        through_sequence: 2,
                    },
                    AccountAuditEffect::AuditLogDeleted { entry_count: 2 },
                ],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        assert_eq!(log.tracked_count(), 0);
        // Thử lại purge exact AA kể cả Deleted; purge mới/append mới
        // bị từ chối, tombstone không hồi sinh.
        assert_eq!(
            log.purge_expired(purge_id(3000), &not_required_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.purge_expired(purge_id(3001), &not_required_closure(), at(80))
                .err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        assert_eq!(
            append(&mut log, deletion_axes(2034), 80).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        // Tombstone dựng lại được và vẫn không hồi sinh.
        let mut log = AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(80),
        )
        .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        assert_eq!(
            log.purge_expired(purge_id(3000), &not_required_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            append(&mut log, normal_axes(2001), 80).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
    }

    #[test]
    fn purge_partial_closed_and_finished_empty_tombstone() {
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, closed_axes(2033), 30);
        // Purge một phần tiền tố trước AccountClosed: vẫn Closed,
        // append DeletionTaskFinished sau đó hợp lệ.
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 2,
                    through_sequence: 2,
                }],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        append_ok(&mut log, deletion_axes(2034), 80);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        // Purge rỗng Finished thành tombstone với cặp hiệu ứng.
        assert_eq!(
            log.purge_expired(purge_id(3001), &finished_closure(), at(140))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![
                    AccountAuditEffect::AuditEntriesPurged {
                        count: 2,
                        through_sequence: 4,
                    },
                    AccountAuditEffect::AuditLogDeleted { entry_count: 2 },
                ],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
    }

    /// Regression (Dot Medium P2): audit không được dọn rỗng trước
    /// worker xóa nền — purge làm rỗng sổ `Closed` khi tác vụ còn
    /// chờ bị chặn, sự kiện cuối append được sau đó, rồi purge rỗng
    /// ở `Finished`. Dữ liệu giả.
    #[test]
    fn purge_empty_closed_blocked_until_deletion_task_finished_appended() {
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, closed_axes(2033), 10);
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        let generation = log.generation();
        // Cả hai entry hết hạn tại 70 nhưng tác vụ còn Pending:
        // chặn, không mutate, không tiêu hao định danh purge.
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        // Snapshot chưa đóng lệch pha và tác vụ đã Finished mà entry
        // cuối chưa append cũng chặn fail-closed như vậy.
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        assert_eq!(
            log.purge_expired(purge_id(3000), &finished_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        // Aggregate đóng của tài khoản khác: SnapshotMismatch.
        let other_closure = AccountClosure::create(other_account(), at(0));
        assert_eq!(
            log.purge_expired(purge_id(3000), &other_closure, at(70))
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(log.tracked_count(), 2);
        assert_eq!(log.generation(), generation);
        // Worker chạy muộn vẫn append được sự kiện cuối.
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 80), 3);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        // Dùng lại chính định danh purge đã bị chặn: purge rỗng
        // thành tombstone với cặp hiệu ứng.
        assert_eq!(
            log.purge_expired(purge_id(3000), &finished_closure(), at(140))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![
                    AccountAuditEffect::AuditEntriesPurged {
                        count: 3,
                        through_sequence: 3,
                    },
                    AccountAuditEffect::AuditLogDeleted { entry_count: 3 },
                ],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        // Thử lại purge exact AA kể cả snapshot tác vụ cũ; lệch tài
        // khoản vẫn SnapshotMismatch trước nhận diện thử lại.
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(140))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.purge_expired(purge_id(3000), &other_closure, at(140))
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        // Tombstone dựng lại được, không hồi sinh.
        let mut log = AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(140),
        )
        .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        assert_eq!(
            append(&mut log, deletion_axes(2035), 150).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        assert_eq!(
            log.purge_expired(purge_id(3000), &finished_closure(), at(140))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );

        // Purge một phần khi còn chờ vẫn được và dựng lại được;
        // lần purge tiếp theo làm rỗng bị chặn tới sự kiện cuối.
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, closed_axes(2033), 30);
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 2,
                    through_sequence: 2,
                }],
            }
        );
        let mut log = AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(70),
        )
        .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        // Thử lại purge một phần exact AA khi còn chờ.
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        // Entry đóng còn lại hết hạn tại 90: purge làm rỗng bị chặn.
        assert_eq!(
            log.purge_expired(purge_id(3001), &pending_closure(), at(90))
                .err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        assert_eq!(log.tracked_count(), 1);
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 95), 4);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
    }

    /// Regression (Security BLOCK): aggregate cấy ghép cùng tài
    /// khoản nhưng `closure_id` khác, tác vụ `NotRequired`, không
    /// được làm rỗng sổ `Closed` của lần đóng thật còn `Pending` —
    /// vỏ audit phải giữ cho sự kiện cuối `DeletionTaskFinished`.
    /// Dữ liệu giả.
    #[test]
    fn purge_empty_closed_transplant_closure_id_not_required_rejected() {
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, closed_axes(2033), 10);
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        let generation = log.generation();
        // Lần đóng thật còn Pending: purge làm rỗng bị chặn.
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        // Cấy ghép NotRequired của lần đóng khác: lệch closure_id
        // so với entry AccountClosed còn theo dõi là
        // SnapshotMismatch, không mutate, không tiêu hao định danh.
        assert_eq!(
            log.purge_expired(purge_id(3000), &transplant_not_required_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(log.tracked_count(), 2);
        assert_eq!(log.generation(), generation);
        // Worker chạy muộn vẫn append được sự kiện cuối, rồi dùng
        // lại chính định danh purge đã bị chặn để dọn rỗng.
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 80), 3);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        assert_eq!(
            log.purge_expired(purge_id(3000), &finished_closure(), at(140))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![
                    AccountAuditEffect::AuditEntriesPurged {
                        count: 3,
                        through_sequence: 3,
                    },
                    AccountAuditEffect::AuditLogDeleted { entry_count: 3 },
                ],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        // Thử lại purge exact vẫn AlreadyApplied kể cả snapshot tác
        // vụ cũ cùng closure_id, và sau khi dựng lại tombstone.
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(140))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        let mut log = AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(140),
        )
        .unwrap();
        assert_eq!(
            log.purge_expired(purge_id(3000), &finished_closure(), at(140))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
    }

    /// Regression (Security BLOCK): lệch `closure_id` bị chặn cả ở
    /// purge một phần, trước nhận diện thử lại exact (như lệch tài
    /// khoản) và sau khi dựng lại sổ; purge một phần/thử lại exact
    /// với aggregate đúng lần đóng vẫn hoạt động. Dữ liệu giả.
    #[test]
    fn purge_transplant_closure_id_rejected_partial_exact_retry_and_after_rehydrate() {
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, closed_axes(2033), 30);
        let generation = log.generation();
        // Purge một phần tại 70 (genesis + entry thường hết hạn,
        // entry đóng hết hạn tại 90) với aggregate cấy ghép: chặn,
        // không mutate, không tiêu hao định danh.
        assert_eq!(
            log.purge_expired(purge_id(3000), &transplant_not_required_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(log.tracked_count(), 3);
        assert_eq!(log.generation(), generation);
        // Cùng định danh với aggregate đúng lần đóng còn Pending:
        // purge một phần vẫn được.
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 2,
                    through_sequence: 2,
                }],
            }
        );
        assert_eq!(log.tracked_count(), 1);
        // Thử lại exact với aggregate đúng là AlreadyApplied; trình
        // aggregate cấy ghép cho chính lần thử lại đó là
        // SnapshotMismatch trước nhận diện thử lại, khi entry đóng
        // còn theo dõi để đối chiếu.
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.purge_expired(purge_id(3000), &transplant_not_required_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        // Dựng lại rồi cấy ghép làm rỗng tại mốc entry đóng hết
        // hạn: vẫn SnapshotMismatch; aggregate đúng còn Pending là
        // InvalidPhase như cũ. Cả hai không tiêu hao định danh.
        let mut log = AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(70),
        )
        .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(
            log.purge_expired(purge_id(3001), &transplant_not_required_closure(), at(90))
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(
            log.purge_expired(purge_id(3001), &pending_closure(), at(90))
                .err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        assert_eq!(log.tracked_count(), 1);
        // Sự kiện cuối append được; định danh đã bị chặn dùng lại
        // để dọn rỗng ở Finished.
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 95), 4);
        assert_eq!(
            log.purge_expired(purge_id(3001), &finished_closure(), at(155))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![
                    AccountAuditEffect::AuditEntriesPurged {
                        count: 2,
                        through_sequence: 4,
                    },
                    AccountAuditEffect::AuditLogDeleted { entry_count: 2 },
                ],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
    }

    /// Regression (Security BLOCK): sổ `Closed` dựng lại mà entry
    /// `AccountClosed` không còn theo dõi thì purge làm rỗng
    /// fail-closed `SnapshotMismatch` — không còn entry đối chiếu
    /// `closure_id`, kể cả khi aggregate trình vào mang đúng
    /// `closure_id` kỳ vọng và `NotRequired`. Vỏ audit giữ nguyên
    /// cho sự kiện cuối. Dữ liệu giả.
    #[test]
    fn purge_empty_closed_without_tracked_account_closed_fail_closed() {
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        // Purge một phần ở Open: chỉ genesis hết hạn tại 60.
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(60))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 1,
                    through_sequence: 1,
                }],
            }
        );
        // Bản ghi chế pha Closed chỉ còn entry trước đóng: dựng lại
        // hợp lệ theo pha lưu trữ nhưng không mang entry đóng.
        let mut record = log.to_record();
        record.phase = AccountAuditLogPhase::Closed;
        let mut log = AccountAuditLog::rehydrate(
            record,
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(60),
        )
        .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(log.tracked_count(), 1);
        let generation = log.generation();
        // Entry còn lại hết hạn tại 70: làm rỗng bị chặn fail-closed
        // với cả aggregate đúng closure_id lẫn aggregate cấy ghép,
        // không mutate, không tiêu hao định danh.
        assert_eq!(
            log.purge_expired(purge_id(3001), &not_required_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(
            log.purge_expired(purge_id(3001), &transplant_not_required_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(log.tracked_count(), 1);
        assert_eq!(log.generation(), generation);
        // Sự kiện cuối vẫn append được, rồi định danh đã bị chặn
        // dọn rỗng ở Finished như thường.
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 80), 3);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        assert_eq!(
            log.purge_expired(purge_id(3001), &finished_closure(), at(140))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![
                    AccountAuditEffect::AuditEntriesPurged {
                        count: 2,
                        through_sequence: 3,
                    },
                    AccountAuditEffect::AuditLogDeleted { entry_count: 2 },
                ],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
    }

    #[test]
    fn purge_retention_overflow_keeps_entry() {
        let created = UnixSeconds::new(i64::MAX - 10);
        let mut log = AccountAuditLog::create(account(), policy(100, 100), created).unwrap();
        let (source, kind, actor, subject) = genesis_axes();
        log.append(
            VerifiedAccountAuditAppendAssertion::from_server_verification(
                account(),
                source,
                kind,
                actor,
                subject,
                created,
            ),
            created,
        )
        .unwrap();
        // occurred_at + retention tràn: chưa hết hạn, giữ lại.
        assert_eq!(
            log.purge_expired(
                purge_id(3000),
                &active_closure(),
                UnixSeconds::new(i64::MAX)
            )
            .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(log.tracked_count(), 1);
    }

    /// Binding phiên presenter fixture cho sổ thiết bị: bằng chứng
    /// trình cho `AccountDeviceRegistry` bind exact binding này và
    /// caller truyền nó làm `expected_session_binding`.
    fn presenter_session_binding() -> crate::sensitive_action::GrantSessionBinding {
        crate::sensitive_action::GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(
            0x5052_4553_454e_5431,
        ))
        .unwrap()
    }

    fn mint_grant(
        action: SensitiveAction,
        operation_uuid: u128,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        mint_grant_in_session(action, operation_uuid, now, None)
    }

    /// Như [`mint_grant`] nhưng bind exact phiên presenter (grant
    /// trình cho sổ thiết bị); `None` chỉ còn cho fixture không
    /// qua aggregate sổ thiết bị.
    fn mint_grant_in_session(
        action: SensitiveAction,
        operation_uuid: u128,
        now: UnixSeconds,
        session_binding: Option<crate::sensitive_action::GrantSessionBinding>,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id: account(),
            account_state: AccountState::Active,
            device_id: Some(device()),
            device_trust: DeviceTrustState::TrustedPrimary,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: crate::sensitive_action::AccountRestriction::None,
        };
        let binding = crate::sensitive_action::SensitiveGrantBinding {
            param_digest: [1; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        };
        let evidence = match session_binding {
            Some(session_binding) => {
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    account(),
                    Some(device()),
                    id(operation_uuid, SensitiveOperationId::from_uuid),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    now,
                    UnixSeconds::new(now.get() + 300),
                    binding,
                    session_binding,
                )
            }
            None => VerifiedReauthentication::from_server_verification_with_binding(
                account(),
                Some(device()),
                id(operation_uuid, SensitiveOperationId::from_uuid),
                action,
                ReauthenticationMethod::VaultPassword,
                now,
                UnixSeconds::new(now.get() + 300),
                binding,
            ),
        };
        authorize_sensitive_action(
            context,
            action,
            Some(evidence),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            now,
        )
        .unwrap()
    }

    fn registry_with_secondary() -> AccountDeviceRegistry {
        let mut registry = AccountDeviceRegistry::create(account(), device(), at(0));
        let operation = id(2000, DeviceOperationId::from_uuid);
        let snapshot = DeviceRegistrySnapshot {
            account_id: account(),
            account_state: AccountState::Active,
            restriction: crate::sensitive_action::AccountRestriction::None,
            primary_device_id: device(),
        };
        let pending_id =
            crate::ids::PendingDeviceEnrollmentId::from_uuid(other_device().as_uuid()).unwrap();
        let pending_binding = crate::device_registry::PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [8; 32],
            digest_version: 1,
        };
        registry
            .begin_pending_device(
                &snapshot,
                crate::device_registry::VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    account(),
                    pending_id,
                    other_device(),
                    pending_binding,
                    at(10),
                    at(310),
                    presenter_session_binding(),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(10),
            )
            .unwrap();
        registry
            .enroll_device(
                operation,
                other_device(),
                &snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                        account(),
                        operation,
                        device(),
                        other_device(),
                        pending_id,
                        pending_binding,
                        at(10),
                        at(310),
                        presenter_session_binding(),
                    ),
                    grant: mint_grant_in_session(
                        SensitiveAction::AddDevice {
                            new_device: other_device(),
                        },
                        operation.as_uuid().as_u128(),
                        at(10),
                        Some(presenter_session_binding()),
                    ),
                },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(10),
            )
            .unwrap();
        registry
    }

    #[test]
    fn entries_visible_trusted_primary_secondary_pagination_across_purge() {
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, normal_axes(2002), 100);
        append_ok(&mut log, normal_axes(2003), 110);
        let closure = AccountClosure::create(account(), at(0));
        let registry = registry_with_secondary();
        let generation = log.generation();
        // Máy chính và máy phụ tin cậy đều xem được, phân trang nối trang.
        for viewer in [device(), other_device()] {
            let page = log
                .entries_visible(&closure, &registry, viewer, at(120), 0, 2)
                .unwrap();
            assert_eq!(
                page.iter().map(|e| e.sequence).collect::<Vec<_>>(),
                vec![1, 2]
            );
            let page = log
                .entries_visible(&closure, &registry, viewer, at(120), 2, 2)
                .unwrap();
            assert_eq!(
                page.iter().map(|e| e.sequence).collect::<Vec<_>>(),
                vec![3, 4]
            );
        }
        // Xem không ghi entry/không đổi generation.
        assert_eq!(log.generation(), generation);
        assert_eq!(log.tracked_count(), 4);
        // Phân trang nối qua purge: after_sequence cũ vẫn đúng vị trí.
        log.purge_expired(purge_id(3000), &active_closure(), at(120))
            .unwrap();
        let page = log
            .entries_visible(&closure, &registry, device(), at(120), 1, 10)
            .unwrap();
        assert_eq!(
            page.iter().map(|e| e.sequence).collect::<Vec<_>>(),
            vec![3, 4]
        );
    }

    #[test]
    fn entries_visible_rejects_untrusted_revoked_other_closed_and_limit() {
        let mut log = genesis_log();
        append_ok(&mut log, normal_axes(2001), 10);
        let closure = AccountClosure::create(account(), at(0));
        let mut registry = registry_with_secondary();
        // limit = 0 thắng mọi kiểm khác.
        assert_eq!(
            log.entries_visible(&closure, &registry, stranger_device(), at(20), 0, 0)
                .err(),
            Some(AccountAuditLogError::InvalidLimit)
        );
        // Thiết bị không rõ/chưa tin cậy.
        assert_eq!(
            log.entries_visible(&closure, &registry, stranger_device(), at(20), 0, 10)
                .err(),
            Some(AccountAuditLogError::NotAuthorized)
        );
        // Tài khoản khác ở registry/closure: SnapshotMismatch.
        let other_registry = AccountDeviceRegistry::create(other_account(), device(), at(0));
        assert_eq!(
            log.entries_visible(&closure, &other_registry, device(), at(20), 0, 10)
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        let other_closure = AccountClosure::create(other_account(), at(0));
        assert_eq!(
            log.entries_visible(&other_closure, &registry, device(), at(20), 0, 10)
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        // Đồng hồ rollback.
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(5), 0, 10)
                .err(),
            Some(AccountAuditLogError::ClockRollback)
        );
        // Thu hồi máy phụ rồi xem bằng máy phụ: NotAuthorized.
        let revoke_operation = id(2005, DeviceOperationId::from_uuid);
        let snapshot = DeviceRegistrySnapshot {
            account_id: account(),
            account_state: AccountState::Active,
            restriction: crate::sensitive_action::AccountRestriction::None,
            primary_device_id: device(),
        };
        registry
            .revoke_device(
                revoke_operation,
                other_device(),
                &snapshot,
                mint_grant_in_session(
                    SensitiveAction::RevokeDevice {
                        target_device: other_device(),
                    },
                    2005,
                    at(20),
                    Some(presenter_session_binding()),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(20),
            )
            .unwrap();
        assert_eq!(
            registry.trust_state(Some(other_device())),
            DeviceTrustState::Revoked
        );
        assert_eq!(
            log.entries_visible(&closure, &registry, other_device(), at(30), 0, 10)
                .err(),
            Some(AccountAuditLogError::NotAuthorized)
        );
        // Pha khác Open: NotAuthorized kể cả máy chính tin cậy;
        // limit = 0 vẫn thắng kiểm pha.
        append_ok(&mut log, closed_axes(2033), 40);
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(50), 0, 10)
                .err(),
            Some(AccountAuditLogError::NotAuthorized)
        );
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(50), 0, 0)
                .err(),
            Some(AccountAuditLogError::InvalidLimit)
        );
    }

    #[test]
    fn entries_visible_rejects_closed_account() {
        let log = genesis_log();
        let registry = AccountDeviceRegistry::create(account(), device(), at(0));
        let mut closure = AccountClosure::create(account(), at(0));
        closure
            .confirm_closure(
                &AccountClosureSnapshot::new(
                    account(),
                    closure.account_state(),
                    crate::sensitive_action::AccountRestriction::None,
                    id(300, EmailIdentityId::from_uuid),
                    ActiveVaultTransferState::None,
                    Some(device()),
                    registry.trust_state(Some(device())),
                ),
                id(2100, AccountClosureOperationId::from_uuid),
                closure_id(),
                vec![PlanItem::Backup {
                    disposition: BackupDisposition::NoBackup,
                }],
                vec![],
                ClosureConfirmationEvidence::FreshGrant(mint_grant(
                    SensitiveAction::DeleteAccount,
                    2100,
                    at(100),
                )),
                AccountClosurePolicy {
                    max_grant_window_secs: 300,
                    max_evidence_window_secs: 300,
                    max_plan_items: 100,
                },
                at(100),
            )
            .unwrap();
        assert_eq!(closure.account_state(), AccountState::Inactive);
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(110), 0, 10)
                .err(),
            Some(AccountAuditLogError::NotAuthorized)
        );
    }

    fn entry(sequence: u64, axes: Axes, occurred_offset: i64) -> AccountAuditEntry {
        let (source, kind, actor, subject) = axes;
        AccountAuditEntry {
            sequence,
            source,
            kind,
            actor,
            subject,
            occurred_at: at(occurred_offset),
        }
    }

    fn fp_append(
        axes: Axes,
        occurred_offset: i64,
        sequence: u64,
        resulting_generation: u64,
    ) -> AccountAuditOperationFingerprint {
        let (source, kind, actor, subject) = axes;
        AccountAuditOperationFingerprint::Append {
            source,
            kind,
            actor,
            subject,
            occurred_at: at(occurred_offset),
            sequence,
            resulting_generation,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn crafted(
        phase: AccountAuditLogPhase,
        entries: Vec<AccountAuditEntry>,
        first_sequence: u64,
        last_sequence: u64,
        purged_count: u64,
        last_occurred_offset: Option<i64>,
        generation: u64,
        last_operation: Option<AccountAuditOperationFingerprint>,
    ) -> AccountAuditLogRecord {
        AccountAuditLogRecord::from_storage(
            account(),
            policy(100, 60),
            phase,
            entries,
            first_sequence,
            last_sequence,
            purged_count,
            at(0),
            last_occurred_offset.map(at),
            generation,
            last_operation,
        )
    }

    fn rehydrate_crafted(
        record: AccountAuditLogRecord,
    ) -> Result<AccountAuditLog, AccountAuditLogError> {
        AccountAuditLog::rehydrate(
            record,
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(1000),
        )
    }

    fn base_entries() -> Vec<AccountAuditEntry> {
        vec![entry(1, genesis_axes(), 0), entry(2, normal_axes(2001), 10)]
    }

    #[test]
    fn rehydrate_roundtrip_continue_all_phases() {
        // Open: append + xem tiếp sau dựng lại.
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        let mut log = AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(20),
        )
        .unwrap();
        assert_eq!(append_ok(&mut log, normal_axes(2002), 20), 3);
        let closure = AccountClosure::create(account(), at(0));
        let registry = AccountDeviceRegistry::create(account(), device(), at(0));
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(30), 0, 10)
                .unwrap()
                .len(),
            3
        );
        // Closed: append DeletionTaskFinished tiếp.
        append_ok(&mut log, closed_axes(2033), 40);
        let mut log = AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(50),
        )
        .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        append_ok(&mut log, deletion_axes(2034), 60);
        // Finished: purge tiếp thành tombstone.
        let mut log = AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(70),
        )
        .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        assert!(matches!(
            log.purge_expired(purge_id(3000), &active_closure(), at(120))
                .unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        // Genesis rỗng dựng lại và append genesis tiếp.
        let empty = empty_log_with(policy(100, 60));
        let mut empty = AccountAuditLog::rehydrate(
            empty.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(0),
        )
        .unwrap();
        assert_eq!(append_ok(&mut empty, genesis_axes(), 0), 1);
    }

    #[test]
    fn rehydrate_binding_and_policy_mismatch() {
        let log = genesis_log_with(policy(100, 60));
        assert_eq!(
            AccountAuditLog::rehydrate(
                log.to_record(),
                ExpectedAccountAuditLogBinding {
                    account_id: other_account(),
                    policy: policy(100, 60),
                },
                at(10),
            )
            .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(
            AccountAuditLog::rehydrate(
                log.to_record(),
                ExpectedAccountAuditLogBinding {
                    account_id: account(),
                    policy: policy(99, 60),
                },
                at(10),
            )
            .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        // Chính sách bản ghi không dương: InvalidPolicy.
        let record = AccountAuditLogRecord::from_storage(
            account(),
            policy(0, 60),
            AccountAuditLogPhase::Open,
            vec![],
            1,
            0,
            0,
            at(0),
            None,
            1,
            None,
        );
        assert_eq!(
            AccountAuditLog::rehydrate(
                record,
                ExpectedAccountAuditLogBinding {
                    account_id: account(),
                    policy: policy(0, 60),
                },
                at(0),
            )
            .err(),
            Some(AccountAuditLogError::InvalidPolicy)
        );
    }

    #[test]
    fn rehydrate_rejects_infeasible_records() {
        let invalid = Some(AccountAuditLogError::InvalidRecord);
        let cases: Vec<AccountAuditLogRecord> = vec![
            // Sequence đứt.
            crafted(
                AccountAuditLogPhase::Open,
                vec![entry(1, genesis_axes(), 0), entry(3, normal_axes(2001), 10)],
                1,
                3,
                0,
                Some(10),
                4,
                Some(fp_append(normal_axes(2001), 10, 3, 4)),
            ),
            // occurred_at giảm.
            crafted(
                AccountAuditLogPhase::Open,
                vec![entry(1, genesis_axes(), 10), entry(2, normal_axes(2001), 5)],
                1,
                2,
                0,
                Some(5),
                3,
                Some(fp_append(normal_axes(2001), 5, 2, 3)),
            ),
            // occurred_at trước genesis.
            crafted(
                AccountAuditLogPhase::Open,
                vec![entry(1, genesis_axes(), -1)],
                1,
                1,
                0,
                Some(-1),
                2,
                Some(fp_append(genesis_axes(), -1, 1, 2)),
            ),
            // Ma trận lệch trong entry.
            crafted(
                AccountAuditLogPhase::Open,
                vec![
                    entry(1, genesis_axes(), 0),
                    entry(
                        2,
                        (
                            normal_axes(2001).0,
                            normal_axes(2001).1,
                            AccountAuditActor::System,
                            normal_axes(2001).3,
                        ),
                        10,
                    ),
                ],
                1,
                2,
                0,
                Some(10),
                3,
                Some(fp_append(normal_axes(2001), 10, 2, 3)),
            ),
            // Một UUID mang hai entry.
            crafted(
                AccountAuditLogPhase::Open,
                vec![
                    entry(1, genesis_axes(), 0),
                    entry(2, normal_axes(2001), 10),
                    entry(3, normal_axes(2001), 20),
                ],
                1,
                3,
                0,
                Some(20),
                4,
                Some(fp_append(normal_axes(2001), 20, 3, 4)),
            ),
            // AccountCreated ngoài sequence 1.
            crafted(
                AccountAuditLogPhase::Open,
                vec![
                    entry(2, normal_axes(2001), 10),
                    entry(3, genesis_axes(), 20),
                ],
                2,
                3,
                1,
                Some(20),
                5,
                Some(fp_append(genesis_axes(), 20, 3, 5)),
            ),
            // DeletionTaskFinished trước AccountClosed.
            crafted(
                AccountAuditLogPhase::Finished,
                vec![
                    entry(1, genesis_axes(), 0),
                    entry(2, deletion_axes(2034), 10),
                    entry(3, closed_axes(2033), 20),
                ],
                1,
                3,
                0,
                Some(20),
                4,
                Some(fp_append(closed_axes(2033), 20, 3, 4)),
            ),
            // Entry thường sau AccountClosed.
            crafted(
                AccountAuditLogPhase::Closed,
                vec![
                    entry(1, genesis_axes(), 0),
                    entry(2, closed_axes(2033), 10),
                    entry(3, normal_axes(2001), 20),
                ],
                1,
                3,
                0,
                Some(20),
                4,
                Some(fp_append(normal_axes(2001), 20, 3, 4)),
            ),
            // AccountClosed trùng.
            crafted(
                AccountAuditLogPhase::Closed,
                vec![
                    entry(1, genesis_axes(), 0),
                    entry(2, closed_axes(2033), 10),
                    entry(3, closed_axes(2035), 20),
                ],
                1,
                3,
                0,
                Some(20),
                4,
                Some(fp_append(closed_axes(2035), 20, 3, 4)),
            ),
            // Open mang entry đóng.
            crafted(
                AccountAuditLogPhase::Open,
                vec![entry(1, genesis_axes(), 0), entry(2, closed_axes(2033), 10)],
                1,
                2,
                0,
                Some(10),
                3,
                Some(fp_append(closed_axes(2033), 10, 2, 3)),
            ),
            // Finished mà entry cuối không phải DeletionTaskFinished.
            crafted(
                AccountAuditLogPhase::Finished,
                vec![entry(1, genesis_axes(), 0), entry(2, closed_axes(2033), 10)],
                1,
                2,
                0,
                Some(10),
                3,
                Some(fp_append(closed_axes(2033), 10, 2, 3)),
            ),
            // Deleted còn entry.
            crafted(
                AccountAuditLogPhase::Deleted,
                vec![entry(1, genesis_axes(), 0), entry(2, closed_axes(2033), 10)],
                1,
                2,
                0,
                Some(10),
                3,
                Some(fp_append(closed_axes(2033), 10, 2, 3)),
            ),
            // Deleted thao tác cuối không phải purge làm rỗng.
            crafted(
                AccountAuditLogPhase::Deleted,
                vec![],
                3,
                2,
                2,
                Some(10),
                3,
                Some(fp_append(closed_axes(2033), 10, 2, 3)),
            ),
            // Closed rỗng (purge rỗng phải là Deleted).
            crafted(
                AccountAuditLogPhase::Closed,
                vec![],
                3,
                2,
                2,
                Some(10),
                4,
                Some(AccountAuditOperationFingerprint::Purge {
                    operation_id: purge_id(3000),
                    now: at(70),
                    count: 2,
                    through_sequence: 2,
                    resulting_generation: 4,
                }),
            ),
            // Finished rỗng.
            crafted(
                AccountAuditLogPhase::Finished,
                vec![],
                4,
                3,
                3,
                Some(20),
                5,
                Some(AccountAuditOperationFingerprint::Purge {
                    operation_id: purge_id(3000),
                    now: at(80),
                    count: 3,
                    through_sequence: 3,
                    resulting_generation: 5,
                }),
            ),
            // purged_count lệch first_sequence.
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                1,
                2,
                1,
                Some(10),
                4,
                Some(fp_append(normal_axes(2001), 10, 2, 4)),
            ),
            // Fingerprint append lệch trục entry cuối.
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                1,
                2,
                0,
                Some(10),
                3,
                Some(fp_append(
                    (
                        normal_axes(2001).0,
                        normal_axes(2001).1,
                        normal_axes(2001).2,
                        AccountAuditSubject::Device(stranger_device()),
                    ),
                    10,
                    2,
                    3,
                )),
            ),
            // Fingerprint append lệch sequence.
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                1,
                2,
                0,
                Some(10),
                3,
                Some(fp_append(normal_axes(2001), 10, 1, 3)),
            ),
            // Fingerprint lệch generation.
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                1,
                2,
                0,
                Some(10),
                3,
                Some(fp_append(normal_axes(2001), 10, 2, 2)),
            ),
            // Generation dưới sàn khả thi.
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                1,
                2,
                0,
                Some(10),
                2,
                Some(fp_append(normal_axes(2001), 10, 2, 2)),
            ),
            // Generation trên trần khả thi (purge suy ra quá purged).
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                1,
                2,
                0,
                Some(10),
                10,
                Some(fp_append(normal_axes(2001), 10, 2, 10)),
            ),
            // Genesis rỗng generation sai.
            crafted(AccountAuditLogPhase::Open, vec![], 1, 0, 0, None, 2, None),
        ];
        for (index, record) in cases.into_iter().enumerate() {
            assert_eq!(rehydrate_crafted(record).err(), invalid, "case {index}");
        }
        // occurred_at sau now.
        let record = crafted(
            AccountAuditLogPhase::Open,
            vec![
                entry(1, genesis_axes(), 0),
                entry(2, normal_axes(2001), 2000),
            ],
            1,
            2,
            0,
            Some(2000),
            3,
            Some(fp_append(normal_axes(2001), 2000, 2, 3)),
        );
        assert_eq!(rehydrate_crafted(record).err(), invalid);
    }

    #[test]
    fn rehydrate_rejects_infeasible_purge_fingerprints() {
        let invalid = Some(AccountAuditLogError::InvalidRecord);
        // Mốc biên + retention vượt mốc purge (retention 60 ở crafted,
        // purge tại at(50) trước genesis hết hạn).
        let record = crafted(
            AccountAuditLogPhase::Open,
            vec![entry(3, normal_axes(2001), 40)],
            3,
            3,
            2,
            Some(40),
            5,
            Some(AccountAuditOperationFingerprint::Purge {
                operation_id: purge_id(3000),
                now: at(50),
                count: 2,
                through_sequence: 2,
                resulting_generation: 5,
            }),
        );
        assert_eq!(rehydrate_crafted(record).err(), invalid);
        // Chỉ một lần purge mà count chế xuống dưới purged_count
        // (bài học Security của sổ space).
        let record = crafted(
            AccountAuditLogPhase::Open,
            vec![entry(3, normal_axes(2001), 100)],
            3,
            3,
            2,
            Some(100),
            5,
            Some(AccountAuditOperationFingerprint::Purge {
                operation_id: purge_id(3000),
                now: at(100),
                count: 1,
                through_sequence: 2,
                resulting_generation: 5,
            }),
        );
        assert_eq!(rehydrate_crafted(record).err(), invalid);
        // Purge cuối xóa quá số entry còn lại sau các lần purge trước.
        let record = crafted(
            AccountAuditLogPhase::Open,
            vec![entry(4, normal_axes(2001), 100)],
            4,
            4,
            3,
            Some(100),
            7,
            Some(AccountAuditOperationFingerprint::Purge {
                operation_id: purge_id(3000),
                now: at(100),
                count: 3,
                through_sequence: 3,
                resulting_generation: 7,
            }),
        );
        assert_eq!(rehydrate_crafted(record).err(), invalid);
        // Định danh purge trùng nguồn entry còn theo dõi.
        let record = crafted(
            AccountAuditLogPhase::Open,
            vec![entry(3, normal_axes(2001), 100)],
            3,
            3,
            2,
            Some(100),
            5,
            Some(AccountAuditOperationFingerprint::Purge {
                operation_id: purge_id(2001),
                now: at(100),
                count: 2,
                through_sequence: 2,
                resulting_generation: 5,
            }),
        );
        assert_eq!(rehydrate_crafted(record).err(), invalid);
        // Tombstone mà chưa từng đóng tài khoản (last_sequence < 2).
        let record = crafted(
            AccountAuditLogPhase::Deleted,
            vec![],
            2,
            1,
            1,
            Some(0),
            3,
            Some(AccountAuditOperationFingerprint::Purge {
                operation_id: purge_id(3000),
                now: at(70),
                count: 1,
                through_sequence: 1,
                resulting_generation: 3,
            }),
        );
        assert_eq!(rehydrate_crafted(record).err(), invalid);
        // Entry còn lại đầu tiên đã hết hạn tại mốc purge: purge lẽ ra
        // phải xóa cả nó.
        let record = crafted(
            AccountAuditLogPhase::Open,
            vec![entry(3, normal_axes(2001), 10)],
            3,
            3,
            2,
            Some(10),
            5,
            Some(AccountAuditOperationFingerprint::Purge {
                operation_id: purge_id(3000),
                now: at(100),
                count: 2,
                through_sequence: 2,
                resulting_generation: 5,
            }),
        );
        assert_eq!(rehydrate_crafted(record).err(), invalid);
    }

    #[test]
    fn rehydrate_closed_with_closed_entry_purged_then_deletion_append() {
        // Pha Closed lưu trữ mà entry AccountClosed đã purge là hợp lệ;
        // append DeletionTaskFinished sau đó vẫn được theo pha.
        let record = crafted(
            AccountAuditLogPhase::Closed,
            vec![entry(3, normal_axes(2001), 20)],
            3,
            3,
            2,
            Some(20),
            5,
            Some(AccountAuditOperationFingerprint::Purge {
                operation_id: purge_id(3000),
                now: at(70),
                count: 2,
                through_sequence: 2,
                resulting_generation: 5,
            }),
        );
        let mut log = rehydrate_crafted(record).unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 80), 4);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
    }

    #[test]
    fn exact_retry_at_generation_max_and_new_append_exhausted() {
        let last = u64::MAX - 2;
        let record = crafted(
            AccountAuditLogPhase::Open,
            vec![entry(last, normal_axes(2001), 10)],
            last,
            last,
            last - 1,
            Some(10),
            u64::MAX,
            Some(fp_append(normal_axes(2001), 10, last, u64::MAX)),
        );
        let mut log = rehydrate_crafted(record).unwrap();
        assert_eq!(log.generation(), u64::MAX);
        // Thử lại exact thắng generation cực đại.
        assert_eq!(
            log.append(assertion(normal_axes(2001), 10), at(100))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        // Append mới tràn generation, không mutate.
        assert_eq!(
            append(&mut log, normal_axes(2002), 100).err(),
            Some(AccountAuditLogError::GenerationExhausted)
        );
        assert_eq!(log.generation(), u64::MAX);
        assert_eq!(log.last_sequence(), last);
    }

    // --- Security Bug Hunter PoC (dữ liệu giả): khóa các đường tấn
    // công transplant/mạo danh retry/rehydrate chế/vượt trần/purge
    // sớm/xem trái quyền/oracle/đồng hồ tràn. ---

    fn rotated_source(source: AccountAuditSource) -> AccountAuditSource {
        // Cùng UUID, họ nguồn kế tiếp: transplant chéo họ nguồn.
        let uuid = source.operation_uuid();
        match source {
            AccountAuditSource::Genesis(_) => {
                AccountAuditSource::Device(DeviceOperationId::from_uuid(uuid).unwrap())
            }
            AccountAuditSource::Device(_) => {
                AccountAuditSource::EmailChange(EmailChangeOperationId::from_uuid(uuid).unwrap())
            }
            AccountAuditSource::EmailChange(_) => AccountAuditSource::CloudConnection(
                CloudConnectionOperationId::from_uuid(uuid).unwrap(),
            ),
            AccountAuditSource::CloudConnection(_) => {
                AccountAuditSource::VaultBackup(VaultBackupOperationId::from_uuid(uuid).unwrap())
            }
            AccountAuditSource::VaultBackup(_) => AccountAuditSource::VaultTransfer(
                VaultTransferOperationId::from_uuid(uuid).unwrap(),
            ),
            AccountAuditSource::VaultTransfer(_) => AccountAuditSource::AccountClosure(
                AccountClosureOperationId::from_uuid(uuid).unwrap(),
            ),
            AccountAuditSource::AccountClosure(_) => AccountAuditSource::RecoveryKeyAttempt(
                RecoveryKeyAttemptId::from_uuid(uuid).unwrap(),
            ),
            AccountAuditSource::RecoveryKeyAttempt(_) => AccountAuditSource::RecoveryKeyRotation(
                RecoveryKeyRotationOperationId::from_uuid(uuid).unwrap(),
            ),
            AccountAuditSource::RecoveryKeyRotation(_) => {
                AccountAuditSource::OtpAttempt(OtpVerificationAttemptId::from_uuid(uuid).unwrap())
            }
            AccountAuditSource::OtpAttempt(_) => {
                AccountAuditSource::AccountLock(AccountLockOperationId::from_uuid(uuid).unwrap())
            }
            AccountAuditSource::AccountLock(_) => {
                AccountAuditSource::Genesis(AccountCreationOperationId::from_uuid(uuid).unwrap())
            }
        }
    }

    fn rotated_subject(subject: AccountAuditSubject) -> AccountAuditSubject {
        // Chủ thể họ khác hẳn (không chỉ thiếu/thừa `None`).
        match subject {
            AccountAuditSubject::None => AccountAuditSubject::Device(device()),
            AccountAuditSubject::Device(_) => {
                AccountAuditSubject::CloudConnection(cloud_connection())
            }
            AccountAuditSubject::CloudConnection(_) => {
                AccountAuditSubject::VaultSnapshot(snapshot())
            }
            AccountAuditSubject::VaultSnapshot(_) => AccountAuditSubject::VaultTransfer(transfer()),
            AccountAuditSubject::VaultTransfer(_) => {
                AccountAuditSubject::AccountClosure(closure_id())
            }
            AccountAuditSubject::AccountClosure(_) => AccountAuditSubject::Device(device()),
        }
    }

    #[test]
    fn security_poc_transplant_cross_account_source_subject_family() {
        for (index, axes) in all_kinds().into_iter().enumerate() {
            let (source, kind, actor, subject) = axes;
            // Chéo tài khoản: khẳng định đúng mọi trục nhưng của tài
            // khoản khác không ghi vào sổ này, kể cả kind đóng.
            let mut log = if kind.is_account_created() {
                empty_log_with(default_policy())
            } else {
                genesis_log()
            };
            let generation = log.generation();
            assert_eq!(
                log.append(assertion_for(other_account(), axes, 100), at(100))
                    .err(),
                Some(AccountAuditLogError::AssertionMismatch),
                "cross-account kind index {index}"
            );
            assert_eq!(log.generation(), generation);
            // Chéo họ nguồn giữ nguyên UUID và chéo họ chủ thể.
            for mutated in [
                (rotated_source(source), kind, actor, subject),
                (source, kind, actor, rotated_subject(subject)),
            ] {
                let mut log = if kind.is_account_created() {
                    empty_log_with(default_policy())
                } else {
                    genesis_log()
                };
                let generation = log.generation();
                let tracked = log.tracked_count();
                assert_eq!(
                    append(&mut log, mutated, 100).err(),
                    Some(AccountAuditLogError::AssertionMismatch),
                    "transplant kind index {index}"
                );
                assert_eq!(log.generation(), generation);
                assert_eq!(log.tracked_count(), tracked);
            }
        }
        // Genesis actor và chủ thể khác thiết bị (cả hai chiều).
        let (source, kind, _, _) = genesis_axes();
        for mutated in [
            (
                source,
                kind,
                AccountAuditActor::Account {
                    device_id: Some(device()),
                },
                AccountAuditSubject::Device(other_device()),
            ),
            (
                source,
                kind,
                AccountAuditActor::Account {
                    device_id: Some(stranger_device()),
                },
                AccountAuditSubject::Device(device()),
            ),
        ] {
            let mut log = empty_log_with(default_policy());
            assert_eq!(
                append(&mut log, mutated, 0).err(),
                Some(AccountAuditLogError::AssertionMismatch)
            );
            assert_eq!(log.tracked_count(), 0);
        }
    }

    #[test]
    fn security_poc_retry_impersonation_every_axis() {
        let mut log = genesis_log();
        append_ok(&mut log, normal_axes(2001), 10);
        let generation = log.generation();
        let (source, kind, actor, subject) = normal_axes(2001);
        // Cùng UUID/kind nhưng lệch từng trục còn lại: xung đột,
        // không hiệu ứng trùng, không mutate.
        let impersonations: Vec<(Axes, i64)> = vec![
            (
                (
                    source,
                    kind,
                    AccountAuditActor::Account {
                        device_id: Some(other_device()),
                    },
                    subject,
                ),
                10,
            ),
            (
                (
                    source,
                    kind,
                    actor,
                    AccountAuditSubject::Device(stranger_device()),
                ),
                10,
            ),
            (normal_axes(2001), 11),
            (
                (
                    source,
                    AccountAuditKind::Device(DeviceKind::DeviceEnrolled {
                        method: EnrollmentMethod::PrimaryDeviceApproval,
                    }),
                    actor,
                    subject,
                ),
                10,
            ),
            (
                (
                    source,
                    AccountAuditKind::Device(DeviceKind::DeviceRevoked { was_primary: false }),
                    actor,
                    subject,
                ),
                10,
            ),
        ];
        for (axes, occurred) in impersonations {
            assert_eq!(
                append(&mut log, axes, occurred).err(),
                Some(AccountAuditLogError::OperationConflict)
            );
            assert_eq!(log.generation(), generation);
            assert_eq!(log.tracked_count(), 2);
        }
        // Cùng UUID đổi họ nguồn: ma trận chặn trước nhận diện retry.
        assert_eq!(
            append(&mut log, (rotated_source(source), kind, actor, subject), 10).err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        // Purge mạo danh UUID của entry còn theo dõi / fingerprint
        // append cuối, kể cả khi chưa entry nào hết retention.
        assert_eq!(
            log.purge_expired(purge_id(2001), &active_closure(), at(20))
                .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(log.generation(), generation);
        // Exact retry vẫn AlreadyApplied, không phát lại hiệu ứng.
        assert_eq!(
            append(&mut log, normal_axes(2001), 10).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(log.generation(), generation);
    }

    #[test]
    fn security_poc_closing_kinds_cannot_repeat_to_exceed_cap() {
        // Trần 1: genesis đã đầy, hai kind đóng vượt đúng 2, lặp lại
        // bằng định danh mới không vượt thêm được.
        let mut log = genesis_log_with(policy(1, 3600));
        assert_eq!(
            append(&mut log, normal_axes(2001), 10).err(),
            Some(AccountAuditLogError::LogFull)
        );
        append_ok(&mut log, closed_axes(2033), 20);
        // Mạo danh retry AccountClosed lệch chủ thể: xung đột.
        let (source, kind, actor, _) = closed_axes(2033);
        assert_eq!(
            append(
                &mut log,
                (
                    source,
                    kind,
                    actor,
                    AccountAuditSubject::AccountClosure(id(231, AccountClosureId::from_uuid))
                ),
                20,
            )
            .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(
            append(&mut log, closed_axes(2035), 30).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        append_ok(&mut log, deletion_axes(2034), 40);
        assert_eq!(log.tracked_count(), 3);
        for axes in [closed_axes(2036), deletion_axes(2037), normal_axes(2002)] {
            assert_eq!(
                append(&mut log, axes, 50).err(),
                Some(AccountAuditLogError::InvalidPhase)
            );
        }
        assert_eq!(log.tracked_count(), 3);
        // Exact retry hai kind đóng ở Finished: AlreadyApplied
        // (`now` phía server vẫn tiến, không rollback).
        assert_eq!(
            log.append(assertion(closed_axes(2033), 20), at(50))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            append(&mut log, deletion_axes(2034), 40).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(log.tracked_count(), 3);
    }

    #[test]
    fn security_poc_purge_cannot_erase_unexpired_or_closed_evidence() {
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 1000);
        append_ok(&mut log, closed_axes(2033), 1010);
        // Đồng hồ rollback khi purge: từ chối, không xóa gì.
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(500))
                .err(),
            Some(AccountAuditLogError::ClockRollback)
        );
        assert_eq!(log.tracked_count(), 3);
        // Purge sớm chỉ xóa tiền tố đã hết retention (genesis), bằng
        // chứng đóng chưa hết hạn ở lại, pha giữ Closed.
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(1059))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 1,
                    through_sequence: 1,
                }],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(log.tracked_count(), 2);
        // Chưa tới mốc của entry kế: NoChange, không xóa lén.
        assert_eq!(
            log.purge_expired(purge_id(3001), &active_closure(), at(1059))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(log.tracked_count(), 2);
        // DeletionTaskFinished vẫn append được sau purge một phần.
        append_ok(&mut log, deletion_axes(2034), 1060);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
    }

    #[test]
    fn security_poc_entries_visible_no_leak_across_phases() {
        let closure = AccountClosure::create(account(), at(0));
        let registry = AccountDeviceRegistry::create(account(), device(), at(0));
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        // Phân trang cực trị của người được phép: không panic/rò thêm.
        assert!(
            log.entries_visible(&closure, &registry, device(), at(20), u64::MAX, usize::MAX)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(20), 0, usize::MAX)
                .unwrap()
                .len(),
            2
        );
        // Cả hai aggregate của tài khoản khác: vẫn chặn.
        let other_closure = AccountClosure::create(other_account(), at(0));
        let other_registry = AccountDeviceRegistry::create(other_account(), device(), at(0));
        assert_eq!(
            log.entries_visible(&other_closure, &other_registry, device(), at(20), 0, 10)
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        // Pha Closed/Finished/Deleted: máy chính tin cậy cũng không xem.
        append_ok(&mut log, closed_axes(2033), 30);
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(40), 0, 10)
                .err(),
            Some(AccountAuditLogError::NotAuthorized)
        );
        append_ok(&mut log, deletion_axes(2034), 50);
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(60), 0, 10)
                .err(),
            Some(AccountAuditLogError::NotAuthorized)
        );
        log.purge_expired(purge_id(3000), &active_closure(), at(120))
            .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(130), 0, 10)
                .err(),
            Some(AccountAuditLogError::NotAuthorized)
        );
        // Hồi sinh sau Deleted bằng mọi kind đều bị chặn.
        for axes in [genesis_axes(), normal_axes(2002), deletion_axes(2035)] {
            assert_eq!(
                append(&mut log, axes, 140).err(),
                Some(AccountAuditLogError::InvalidPhase)
            );
        }
    }

    #[test]
    fn security_poc_rehydrate_crafted_infeasible_more() {
        let invalid = Some(AccountAuditLogError::InvalidRecord);
        let purge_fp = |now: i64, count: u64, through: u64, generation: u64| {
            Some(AccountAuditOperationFingerprint::Purge {
                operation_id: purge_id(3000),
                now: at(now),
                count,
                through_sequence: through,
                resulting_generation: generation,
            })
        };
        let cases: Vec<AccountAuditLogRecord> = vec![
            // Một UUID hai entry khác kind.
            crafted(
                AccountAuditLogPhase::Open,
                vec![
                    entry(1, genesis_axes(), 0),
                    entry(2, normal_axes(2001), 10),
                    entry(
                        3,
                        (
                            normal_axes(2001).0,
                            AccountAuditKind::Device(DeviceKind::DeviceRevoked {
                                was_primary: true,
                            }),
                            normal_axes(2001).2,
                            normal_axes(2001).3,
                        ),
                        20,
                    ),
                ],
                1,
                3,
                0,
                Some(20),
                4,
                Some(fp_append(normal_axes(2001), 20, 3, 4)),
            ),
            // DeletionTaskFinished lần hai / entry thường sau kết thúc.
            crafted(
                AccountAuditLogPhase::Finished,
                vec![
                    entry(1, genesis_axes(), 0),
                    entry(2, closed_axes(2033), 10),
                    entry(3, deletion_axes(2034), 20),
                    entry(4, deletion_axes(2035), 30),
                ],
                1,
                4,
                0,
                Some(30),
                5,
                Some(fp_append(deletion_axes(2035), 30, 4, 5)),
            ),
            crafted(
                AccountAuditLogPhase::Finished,
                vec![
                    entry(1, genesis_axes(), 0),
                    entry(2, closed_axes(2033), 10),
                    entry(3, deletion_axes(2034), 20),
                    entry(4, normal_axes(2001), 30),
                ],
                1,
                4,
                0,
                Some(30),
                5,
                Some(fp_append(normal_axes(2001), 30, 4, 5)),
            ),
            // Open rỗng mà thao tác cuối là append (purge làm rỗng mới
            // để lại fingerprint purge).
            crafted(
                AccountAuditLogPhase::Open,
                vec![],
                3,
                2,
                2,
                Some(10),
                4,
                Some(fp_append(normal_axes(2001), 10, 2, 4)),
            ),
            // Fingerprint purge count 0 / through lệch purged_count /
            // mốc purge sau `now` dựng lại / generation phồng quá trần
            // số lần purge khả thi.
            crafted(
                AccountAuditLogPhase::Open,
                vec![entry(3, normal_axes(2001), 100)],
                3,
                3,
                2,
                Some(100),
                5,
                purge_fp(100, 0, 2, 5),
            ),
            crafted(
                AccountAuditLogPhase::Open,
                vec![entry(3, normal_axes(2001), 100)],
                3,
                3,
                2,
                Some(100),
                5,
                purge_fp(100, 2, 3, 5),
            ),
            crafted(
                AccountAuditLogPhase::Deleted,
                vec![],
                3,
                2,
                2,
                Some(10),
                4,
                purge_fp(2000, 2, 2, 4),
            ),
            crafted(
                AccountAuditLogPhase::Open,
                vec![entry(3, normal_axes(2001), 100)],
                3,
                3,
                2,
                Some(100),
                99,
                purge_fp(100, 2, 2, 99),
            ),
            // Generation thấp hơn sàn / bằng 0 / first_sequence 0 /
            // last_occurred_at lệch entry cuối.
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                1,
                2,
                0,
                Some(10),
                1,
                Some(fp_append(normal_axes(2001), 10, 2, 1)),
            ),
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                1,
                2,
                0,
                Some(10),
                0,
                Some(fp_append(normal_axes(2001), 10, 2, 0)),
            ),
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                0,
                2,
                0,
                Some(10),
                3,
                Some(fp_append(normal_axes(2001), 10, 2, 3)),
            ),
            crafted(
                AccountAuditLogPhase::Open,
                base_entries(),
                1,
                2,
                0,
                Some(20),
                3,
                Some(fp_append(normal_axes(2001), 10, 2, 3)),
            ),
            // Sequence cực đại: sàn generation tràn, không dựng được.
            crafted(
                AccountAuditLogPhase::Open,
                vec![entry(u64::MAX, normal_axes(2001), 10)],
                u64::MAX,
                u64::MAX,
                u64::MAX - 1,
                Some(10),
                u64::MAX,
                Some(fp_append(normal_axes(2001), 10, u64::MAX, u64::MAX)),
            ),
        ];
        for (index, record) in cases.into_iter().enumerate() {
            assert_eq!(rehydrate_crafted(record).err(), invalid, "case {index}");
        }
    }

    #[test]
    fn security_poc_clock_overflow_and_generation_max_purge() {
        // Mốc cực trị i64: append tại i64::MAX không tràn/panic,
        // purge retention tràn giữ entry (không xóa bằng chứng).
        let created = UnixSeconds::new(i64::MAX - 10);
        let mut log = AccountAuditLog::create(account(), policy(100, 100), created).unwrap();
        let (source, kind, actor, subject) = genesis_axes();
        log.append(
            VerifiedAccountAuditAppendAssertion::from_server_verification(
                account(),
                source,
                kind,
                actor,
                subject,
                UnixSeconds::new(i64::MAX),
            ),
            UnixSeconds::new(i64::MAX),
        )
        .unwrap();
        assert_eq!(
            log.purge_expired(
                purge_id(3000),
                &active_closure(),
                UnixSeconds::new(i64::MAX)
            )
            .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(log.tracked_count(), 1);
        // Generation cực đại: purge mới tràn fail-closed, không mutate;
        // thử lại exact entry cuối vẫn AlreadyApplied.
        let last = u64::MAX - 2;
        let record = crafted(
            AccountAuditLogPhase::Open,
            vec![entry(last, normal_axes(2001), 10)],
            last,
            last,
            last - 1,
            Some(10),
            u64::MAX,
            Some(fp_append(normal_axes(2001), 10, last, u64::MAX)),
        );
        let mut log = rehydrate_crafted(record).unwrap();
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(100))
                .err(),
            Some(AccountAuditLogError::GenerationExhausted)
        );
        assert_eq!(log.tracked_count(), 1);
        assert_eq!(log.generation(), u64::MAX);
    }

    // --- QA biên độc lập (dữ liệu giả): ma trận pha × mutation,
    // trần/retention từng giây + cực trị, phân trang, chuỗi dài
    // append-purge-đóng-kết thúc-tombstone, rehydrate mọi pha,
    // retry/conflict đối xứng. ---

    fn qa_snapshot(log: &AccountAuditLog) -> (AccountAuditLogPhase, u64, u64, u64, u64, u64) {
        (
            log.phase(),
            log.generation(),
            log.first_sequence(),
            log.last_sequence(),
            log.tracked_count(),
            log.purged_count(),
        )
    }

    fn qa_assertion_at(
        axes: Axes,
        occurred_at: UnixSeconds,
    ) -> VerifiedAccountAuditAppendAssertion {
        let (source, kind, actor, subject) = axes;
        VerifiedAccountAuditAppendAssertion::from_server_verification(
            account(),
            source,
            kind,
            actor,
            subject,
            occurred_at,
        )
    }

    fn qa_fresh_axes(axes: Axes, raw: u128) -> Axes {
        let (source, kind, actor, subject) = axes;
        let source = match source {
            AccountAuditSource::Genesis(_) => {
                AccountAuditSource::Genesis(id(raw, AccountCreationOperationId::from_uuid))
            }
            AccountAuditSource::Device(_) => {
                AccountAuditSource::Device(id(raw, DeviceOperationId::from_uuid))
            }
            AccountAuditSource::EmailChange(_) => {
                AccountAuditSource::EmailChange(id(raw, EmailChangeOperationId::from_uuid))
            }
            AccountAuditSource::CloudConnection(_) => {
                AccountAuditSource::CloudConnection(id(raw, CloudConnectionOperationId::from_uuid))
            }
            AccountAuditSource::VaultBackup(_) => {
                AccountAuditSource::VaultBackup(id(raw, VaultBackupOperationId::from_uuid))
            }
            AccountAuditSource::VaultTransfer(_) => {
                AccountAuditSource::VaultTransfer(id(raw, VaultTransferOperationId::from_uuid))
            }
            AccountAuditSource::AccountClosure(_) => {
                AccountAuditSource::AccountClosure(id(raw, AccountClosureOperationId::from_uuid))
            }
            AccountAuditSource::RecoveryKeyAttempt(_) => {
                AccountAuditSource::RecoveryKeyAttempt(id(raw, RecoveryKeyAttemptId::from_uuid))
            }
            AccountAuditSource::RecoveryKeyRotation(_) => AccountAuditSource::RecoveryKeyRotation(
                id(raw, RecoveryKeyRotationOperationId::from_uuid),
            ),
            AccountAuditSource::OtpAttempt(_) => {
                AccountAuditSource::OtpAttempt(id(raw, OtpVerificationAttemptId::from_uuid))
            }
            AccountAuditSource::AccountLock(_) => {
                AccountAuditSource::AccountLock(id(raw, AccountLockOperationId::from_uuid))
            }
        };
        (source, kind, actor, subject)
    }

    fn qa_log_in_phase(phase: AccountAuditLogPhase) -> AccountAuditLog {
        let mut log = genesis_log();
        match phase {
            AccountAuditLogPhase::Open => {}
            AccountAuditLogPhase::Closed => {
                append_ok(&mut log, closed_axes(2033), 50);
            }
            AccountAuditLogPhase::Finished => {
                append_ok(&mut log, closed_axes(2033), 50);
                append_ok(&mut log, deletion_axes(2034), 60);
            }
            AccountAuditLogPhase::Deleted => {
                append_ok(&mut log, closed_axes(2033), 50);
                append_ok(&mut log, deletion_axes(2034), 60);
                log.purge_expired(purge_id(3000), &active_closure(), at(3660))
                    .unwrap();
            }
        }
        assert_eq!(log.phase(), phase);
        log
    }

    fn qa_rehydrate(
        log: &AccountAuditLog,
        policy: AccountAuditLogPolicy,
        now_offset: i64,
    ) -> Result<AccountAuditLog, AccountAuditLogError> {
        AccountAuditLog::rehydrate(
            log.to_record(),
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy,
            },
            at(now_offset),
        )
    }

    fn qa_rehydrate_policy_change(
        log: &AccountAuditLog,
        new_policy: AccountAuditLogPolicy,
        now_offset: i64,
    ) -> Result<AccountAuditLog, AccountAuditLogError> {
        // Đổi chính sách là ghi lại bản ghi + binding mới cùng giao
        // dịch ở tầng gọi: mô phỏng bằng from_storage chính sách mới.
        let record = log.to_record();
        let record = AccountAuditLogRecord::from_storage(
            record.account_id(),
            new_policy,
            record.phase(),
            record
                .entries()
                .iter()
                .map(|e| AccountAuditEntry {
                    sequence: e.sequence,
                    source: e.source,
                    kind: e.kind,
                    actor: e.actor,
                    subject: e.subject,
                    occurred_at: e.occurred_at,
                })
                .collect(),
            record.first_sequence(),
            record.last_sequence(),
            record.purged_count(),
            record.created_at(),
            record.last_occurred_at(),
            record.generation(),
            record
                .last_operation()
                .map(AccountAuditOperationFingerprint::duplicate),
        );
        AccountAuditLog::rehydrate(
            record,
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: new_policy,
            },
            at(now_offset),
        )
    }

    fn qa_purge_effects(
        log: &mut AccountAuditLog,
        raw: u128,
        offset: i64,
    ) -> Vec<AccountAuditEffect> {
        qa_purge_effects_with(log, raw, &active_closure(), offset)
    }

    fn qa_purge_effects_with(
        log: &mut AccountAuditLog,
        raw: u128,
        closure: &AccountClosure,
        offset: i64,
    ) -> Vec<AccountAuditEffect> {
        match log
            .purge_expired(purge_id(raw), closure, at(offset))
            .unwrap()
        {
            AccountAuditOutcome::Applied { effects } => effects,
            other => panic!("expected Applied purge, got {other:?}"),
        }
    }

    #[test]
    fn qa_phase_kind_matrix_all_kinds() {
        // Mọi kind × mọi pha (UUID tươi, không lẫn thử lại): chỉ
        // đường hợp lệ theo pha/vị trí mới Applied, còn lại lỗi
        // đúng loại và không mutate.
        for (index, axes) in all_kinds().into_iter().enumerate() {
            let kind = axes.1;
            let fresh = qa_fresh_axes(axes, 9000 + u128::try_from(index).unwrap());
            // Genesis rỗng: chỉ AccountCreated vào được; kết thúc là
            // lỗi pha, kind thường là lỗi vị trí sequence 1.
            let mut log = empty_log_with(default_policy());
            let before = qa_snapshot(&log);
            let result = append(&mut log, fresh, 100);
            if kind.is_account_created() {
                assert!(matches!(result, Ok(AccountAuditOutcome::Applied { .. })));
                assert_eq!(log.last_sequence(), 1);
            } else {
                let expected = if kind.is_deletion_task_finished() {
                    AccountAuditLogError::InvalidPhase
                } else {
                    AccountAuditLogError::AssertionMismatch
                };
                assert_eq!(result.err(), Some(expected), "empty kind {index}");
                assert_eq!(qa_snapshot(&log), before, "empty kind {index}");
            }
            for phase in [
                AccountAuditLogPhase::Open,
                AccountAuditLogPhase::Closed,
                AccountAuditLogPhase::Finished,
                AccountAuditLogPhase::Deleted,
            ] {
                let mut log = qa_log_in_phase(phase);
                let before = qa_snapshot(&log);
                let result = append(&mut log, fresh, 100);
                let applied = match phase {
                    AccountAuditLogPhase::Open => {
                        !kind.is_account_created() && !kind.is_deletion_task_finished()
                    }
                    AccountAuditLogPhase::Closed => kind.is_deletion_task_finished(),
                    AccountAuditLogPhase::Finished | AccountAuditLogPhase::Deleted => false,
                };
                if applied {
                    assert!(
                        matches!(result, Ok(AccountAuditOutcome::Applied { .. })),
                        "phase {phase:?} kind {index}"
                    );
                    assert_eq!(log.last_sequence(), before.3 + 1);
                    let expected_phase = if kind.is_account_closed() {
                        AccountAuditLogPhase::Closed
                    } else if kind.is_deletion_task_finished() {
                        AccountAuditLogPhase::Finished
                    } else {
                        phase
                    };
                    assert_eq!(log.phase(), expected_phase);
                } else {
                    let expected =
                        if phase == AccountAuditLogPhase::Open && kind.is_account_created() {
                            AccountAuditLogError::AssertionMismatch
                        } else {
                            AccountAuditLogError::InvalidPhase
                        };
                    assert_eq!(result.err(), Some(expected), "phase {phase:?} kind {index}");
                    assert_eq!(qa_snapshot(&log), before, "phase {phase:?} kind {index}");
                }
            }
        }
    }

    #[test]
    fn qa_phase_mutation_matrix_purge_and_visible() {
        let closure = AccountClosure::create(account(), at(0));
        let registry = AccountDeviceRegistry::create(account(), device(), at(0));
        // Genesis rỗng: purge NoChange không tiêu hao định danh,
        // xem trả rỗng (không lỗi), genesis append sau đó vẫn được.
        let mut log = empty_log_with(default_policy());
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(0))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert!(
            log.entries_visible(&closure, &registry, device(), at(0), 0, 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(append_ok(&mut log, genesis_axes(), 0), 1);
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(0))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        // Open purge rỗng: vẫn Open, xem rỗng, sequence nối tiếp,
        // genesis lần hai bị chối vị trí.
        let mut log = genesis_log_with(policy(100, 60));
        qa_purge_effects(&mut log, 3000, 60);
        assert_eq!(log.phase(), AccountAuditLogPhase::Open);
        assert_eq!(log.first_sequence(), 2);
        assert!(
            log.entries_visible(&closure, &registry, device(), at(60), 0, 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            log.purge_expired(purge_id(3001), &active_closure(), at(60))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(
            append(&mut log, qa_fresh_axes(genesis_axes(), 9000), 60).err(),
            Some(AccountAuditLogError::AssertionMismatch)
        );
        assert_eq!(append_ok(&mut log, normal_axes(2001), 60), 2);
        // Closed/Finished/Deleted: xem luôn NotAuthorized (limit 0
        // vẫn thắng), purge chưa hết hạn NoChange trừ tombstone
        // InvalidPhase; không đường nào mutate khi bị chối.
        for (phase, now) in [
            (AccountAuditLogPhase::Closed, 51),
            (AccountAuditLogPhase::Finished, 61),
            (AccountAuditLogPhase::Deleted, 3660),
        ] {
            let mut log = qa_log_in_phase(phase);
            let before = qa_snapshot(&log);
            assert_eq!(
                log.entries_visible(&closure, &registry, device(), at(now), 0, 10)
                    .err(),
                Some(AccountAuditLogError::NotAuthorized),
                "phase {phase:?}"
            );
            assert_eq!(
                log.entries_visible(&closure, &registry, device(), at(now), 0, 0)
                    .err(),
                Some(AccountAuditLogError::InvalidLimit),
                "phase {phase:?}"
            );
            let purge = log.purge_expired(purge_id(3001), &active_closure(), at(now));
            if phase == AccountAuditLogPhase::Deleted {
                assert_eq!(purge.err(), Some(AccountAuditLogError::InvalidPhase));
            } else {
                assert_eq!(purge.unwrap(), AccountAuditOutcome::NoChange);
            }
            assert_eq!(qa_snapshot(&log), before, "phase {phase:?}");
        }
    }

    #[test]
    fn qa_cap_matrix_closing_kinds_exceed_exactly_two() {
        for cap in [1_u64, 2, 3] {
            let mut log = genesis_log_with(policy(cap, 3600));
            for i in 1..cap {
                append_ok(
                    &mut log,
                    normal_axes(2000 + u128::from(i)),
                    i64::try_from(i).unwrap() * 10,
                );
            }
            assert_eq!(log.tracked_count(), cap);
            let before = qa_snapshot(&log);
            assert_eq!(
                append(&mut log, normal_axes(2100), 40).err(),
                Some(AccountAuditLogError::LogFull),
                "cap {cap}"
            );
            assert_eq!(qa_snapshot(&log), before);
            // Hai kind đóng vượt trần đúng một entry mỗi kind.
            assert_eq!(append_ok(&mut log, closed_axes(2033), 100), cap + 1);
            assert_eq!(log.tracked_count(), cap + 1);
            // Pha thắng trần: append thường sau đóng là InvalidPhase.
            assert_eq!(
                append(&mut log, normal_axes(2101), 105).err(),
                Some(AccountAuditLogError::InvalidPhase)
            );
            assert_eq!(append_ok(&mut log, deletion_axes(2034), 110), cap + 2);
            assert_eq!(log.tracked_count(), cap + 2);
            // Không kind đóng nào lặp lại để vượt trần thêm.
            assert_eq!(
                append(&mut log, closed_axes(2200), 120).err(),
                Some(AccountAuditLogError::InvalidPhase)
            );
            assert_eq!(
                append(&mut log, deletion_axes(2201), 120).err(),
                Some(AccountAuditLogError::InvalidPhase)
            );
            // Thử lại exact hai kind đóng trên trần vẫn AlreadyApplied.
            assert_eq!(
                log.append(assertion(closed_axes(2033), 100), at(120))
                    .unwrap(),
                AccountAuditOutcome::AlreadyApplied
            );
            assert_eq!(
                log.append(assertion(deletion_axes(2034), 110), at(120))
                    .unwrap(),
                AccountAuditOutcome::AlreadyApplied
            );
            assert_eq!(log.generation(), 1 + cap + 2);
        }
    }

    #[test]
    fn qa_cap_purge_frees_one_slot_and_policy_grow_shrink() {
        // Purge một entry giải phóng đúng một chỗ ở trần.
        let mut log = genesis_log_with(policy(2, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        assert_eq!(
            append(&mut log, normal_axes(2002), 20).err(),
            Some(AccountAuditLogError::LogFull)
        );
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(59))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(
            qa_purge_effects(&mut log, 3000, 60),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 1,
                through_sequence: 1
            }]
        );
        assert_eq!(append_ok(&mut log, normal_axes(2002), 60), 3);
        assert_eq!(
            append(&mut log, normal_axes(2003), 61).err(),
            Some(AccountAuditLogError::LogFull)
        );
        // Nới trần qua rehydrate + binding mới: append tiếp được.
        let mut log = genesis_log_with(policy(1, 3600));
        assert_eq!(
            append(&mut log, normal_axes(2001), 10).err(),
            Some(AccountAuditLogError::LogFull)
        );
        let mut log = qa_rehydrate_policy_change(&log, policy(2, 3600), 10).unwrap();
        assert_eq!(append_ok(&mut log, normal_axes(2001), 10), 2);
        assert_eq!(
            append(&mut log, normal_axes(2002), 20).err(),
            Some(AccountAuditLogError::LogFull)
        );
        // Thu trần xuống dưới số đang theo dõi: thường LogFull,
        // hai kind đóng vẫn vượt để không kẹt đóng tài khoản.
        let mut log = genesis_log_with(policy(10, 3600));
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, normal_axes(2002), 20);
        let mut log = qa_rehydrate_policy_change(&log, policy(2, 3600), 20).unwrap();
        assert_eq!(log.tracked_count(), 3);
        assert_eq!(
            append(&mut log, normal_axes(2003), 30).err(),
            Some(AccountAuditLogError::LogFull)
        );
        assert_eq!(append_ok(&mut log, closed_axes(2033), 40), 4);
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 50), 5);
        assert_eq!(log.tracked_count(), 5);
    }

    #[test]
    fn g4_full_security_log_purge_respects_one_year() {
        for delta in [-1, 0, 1] {
            let mut log = genesis_log_with(policy(2, 31_536_000));
            append_ok(&mut log, normal_axes(2001), 10);
            let now = 31_536_000 + delta;
            let generation = log.generation();
            assert_eq!(
                append(&mut log, normal_axes(2002), now).err(),
                Some(AccountAuditLogError::LogFull)
            );
            assert_eq!(log.generation(), generation);
            assert_eq!(log.first_sequence(), 1);
            assert_eq!(log.tracked_count(), 2);
            if delta < 0 {
                assert_eq!(
                    log.purge_expired(purge_id(3000), &active_closure(), at(now))
                        .unwrap(),
                    AccountAuditOutcome::NoChange
                );
                assert_eq!(log.tracked_count(), 2);
                assert_eq!(log.generation(), generation);
            } else {
                assert_eq!(
                    qa_purge_effects(&mut log, 3000, now),
                    [AccountAuditEffect::AuditEntriesPurged {
                        count: 1,
                        through_sequence: 1
                    }]
                );
                assert_eq!(
                    log.purge_expired(purge_id(3000), &active_closure(), at(now))
                        .unwrap(),
                    AccountAuditOutcome::AlreadyApplied
                );
                assert_eq!(log.generation(), generation + 1);
                assert_eq!(log.first_sequence(), 2);
                assert_eq!(append_ok(&mut log, normal_axes(2002), now), 3);
                assert_eq!(log.tracked_count(), 2);
            }
        }
    }

    #[test]
    fn qa_retention_second_boundaries_prefix() {
        let build = || {
            let mut log = genesis_log_with(policy(100, 60));
            append_ok(&mut log, normal_axes(2001), 59);
            append_ok(&mut log, normal_axes(2002), 60);
            append_ok(&mut log, normal_axes(2003), 61);
            log
        };
        // Trước mốc hết hạn 1 giây của entry thứ ba: chỉ tiền tố
        // hai entry đầu (0 và 59) hết hạn tại 119.
        let mut log = build();
        assert_eq!(
            qa_purge_effects(&mut log, 3000, 119),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 2,
                through_sequence: 2
            }]
        );
        assert_eq!(log.first_sequence(), 3);
        // Đúng mốc 120: entry mốc 60 hết hạn, entry 61 giữ lại.
        let mut log = build();
        assert_eq!(
            qa_purge_effects(&mut log, 3000, 120),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 3,
                through_sequence: 3
            }]
        );
        assert_eq!(log.tracked_count(), 1);
        // 121: toàn bộ hết hạn, Open rỗng không thành tombstone.
        let mut log = build();
        assert_eq!(
            qa_purge_effects(&mut log, 3000, 121),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 4,
                through_sequence: 4
            }]
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Open);
        assert_eq!(log.first_sequence(), 5);
        assert_eq!(append_ok(&mut log, normal_axes(2004), 121), 5);
        // Retention 1 giây: đúng mốc sự kiện chưa hết, +1 giây hết.
        let mut log = genesis_log_with(policy(100, 1));
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(0))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(
            qa_purge_effects(&mut log, 3000, 1),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 1,
                through_sequence: 1
            }]
        );
    }

    #[test]
    fn qa_retention_and_clock_i64_u64_extremes() {
        // Chính sách cực trị: chỉ dương mới hợp lệ.
        for bad in [
            policy(0, i64::MAX),
            policy(u64::MAX, 0),
            policy(1, i64::MIN),
            policy(u64::MAX, -1),
        ] {
            assert_eq!(
                AccountAuditLog::create(account(), bad, at(0)).err(),
                Some(AccountAuditLogError::InvalidPolicy)
            );
        }
        assert!(AccountAuditLog::create(account(), policy(50_000, 31_536_000), at(0)).is_ok());
        // Mốc i64::MIN: genesis + append cùng mốc, purge +1 giây.
        let min = UnixSeconds::new(i64::MIN);
        let mut log = AccountAuditLog::create(account(), policy(100, 1), min).unwrap();
        log.append(qa_assertion_at(genesis_axes(), min), min)
            .unwrap();
        log.append(qa_assertion_at(normal_axes(2001), min), min)
            .unwrap();
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), min)
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert!(matches!(
            log.purge_expired(
                purge_id(3000),
                &active_closure(),
                UnixSeconds::new(i64::MIN + 1)
            )
            .unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        assert_eq!(log.tracked_count(), 0);
        // Mốc i64::MAX + retention 1: cộng tràn, giữ entry; xem ở
        // đúng mốc cực đại vẫn được.
        let max = UnixSeconds::new(i64::MAX);
        let mut log = AccountAuditLog::create(account(), policy(100, 1), max).unwrap();
        log.append(qa_assertion_at(genesis_axes(), max), max)
            .unwrap();
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), max)
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        let closure = AccountClosure::create(account(), max);
        let registry = AccountDeviceRegistry::create(account(), device(), max);
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), max, 0, usize::MAX)
                .unwrap()
                .len(),
            1
        );
        // Retention đúng trần CTO: mốc MAX-retention hết hạn đúng
        // tại i64::MAX; mốc +1 cộng tràn nên giữ lại kể cả tại MAX.
        let zero = UnixSeconds::new(i64::MAX - 31_536_000);
        let mut log = AccountAuditLog::create(account(), policy(100, 31_536_000), zero).unwrap();
        log.append(qa_assertion_at(genesis_axes(), zero), zero)
            .unwrap();
        assert_eq!(
            log.purge_expired(
                purge_id(3000),
                &active_closure(),
                UnixSeconds::new(i64::MAX - 1)
            )
            .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert!(matches!(
            log.purge_expired(purge_id(3000), &active_closure(), max)
                .unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        let one = UnixSeconds::new(i64::MAX - 31_536_000 + 1);
        let mut log = AccountAuditLog::create(account(), policy(100, 31_536_000), one).unwrap();
        log.append(qa_assertion_at(genesis_axes(), one), one)
            .unwrap();
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), max)
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(log.tracked_count(), 1);
    }

    #[test]
    fn qa_pagination_limit_matrix() {
        let mut log = genesis_log_with(policy(100, 60));
        for i in 1..10_i64 {
            append_ok(
                &mut log,
                normal_axes(2000 + u128::try_from(i).unwrap()),
                i * 10,
            );
        }
        let closure = AccountClosure::create(account(), at(0));
        let registry = AccountDeviceRegistry::create(account(), device(), at(0));
        let generation = log.generation();
        let seqs = |after: u64, limit: usize, log: &AccountAuditLog| {
            log.entries_visible(&closure, &registry, device(), at(100), after, limit)
                .unwrap()
                .iter()
                .map(|e| e.sequence)
                .collect::<Vec<_>>()
        };
        // Đi từng trang limit 1 phủ đúng 1..=10 không trùng/thiếu.
        let mut walked = Vec::new();
        let mut after = 0;
        loop {
            let page = seqs(after, 1, &log);
            if page.is_empty() {
                break;
            }
            after = page[0];
            walked.extend(page);
        }
        assert_eq!(walked, (1..=10).collect::<Vec<_>>());
        // limit đúng bằng/còn dư/thừa và cực trị usize.
        assert_eq!(seqs(0, 10, &log).len(), 10);
        assert_eq!(seqs(0, 11, &log).len(), 10);
        assert_eq!(seqs(0, usize::MAX, &log).len(), 10);
        assert_eq!(seqs(9, usize::MAX, &log), vec![10]);
        assert!(seqs(10, 10, &log).is_empty());
        assert!(seqs(u64::MAX, 10, &log).is_empty());
        assert!(seqs(u64::MAX - 1, usize::MAX, &log).is_empty());
        // Trang lặp lại idempotent, xem không đổi generation.
        assert_eq!(seqs(3, 3, &log), vec![4, 5, 6]);
        assert_eq!(seqs(3, 3, &log), vec![4, 5, 6]);
        assert_eq!(log.generation(), generation);
        // Sau purge tiền tố 6 entry: after cũ trong vùng đã purge
        // vẫn nối đúng, không lộ entry đã xóa.
        qa_purge_effects(&mut log, 3000, 110);
        assert_eq!(log.purged_count(), 6);
        assert_eq!(seqs(0, usize::MAX, &log), vec![7, 8, 9, 10]);
        assert_eq!(seqs(3, usize::MAX, &log), vec![7, 8, 9, 10]);
        assert_eq!(seqs(6, usize::MAX, &log), vec![7, 8, 9, 10]);
        assert_eq!(seqs(7, 2, &log), vec![8, 9]);
        assert_eq!(log.generation(), generation + 1);
    }

    #[test]
    fn qa_long_chain_append_purge_rehydrate_close_finish_tombstone() {
        // Nhiều vòng append đầy trần -> purge giải phóng -> append
        // tiếp, rehydrate giữa chuỗi, đóng/kết thúc vượt trần,
        // purge từng phần tới tombstone.
        let pol = policy(3, 100);
        let mut log = genesis_log_with(pol);
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, normal_axes(2002), 20);
        assert_eq!(
            append(&mut log, normal_axes(2003), 30).err(),
            Some(AccountAuditLogError::LogFull)
        );
        assert_eq!(
            qa_purge_effects(&mut log, 3001, 110),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 2,
                through_sequence: 2
            }]
        );
        append_ok(&mut log, normal_axes(2003), 110);
        append_ok(&mut log, normal_axes(2004), 120);
        assert_eq!(
            qa_purge_effects(&mut log, 3002, 210),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 2,
                through_sequence: 4
            }]
        );
        let mut log = qa_rehydrate(&log, pol, 210).unwrap();
        append_ok(&mut log, normal_axes(2005), 210);
        append_ok(&mut log, normal_axes(2006), 220);
        assert_eq!(log.tracked_count(), 3);
        // Đóng + kết thúc vượt trần 3 lên 5.
        append_ok(&mut log, closed_axes(2033), 230);
        append_ok(&mut log, deletion_axes(2034), 240);
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        assert_eq!(log.tracked_count(), 5);
        assert_eq!(
            qa_purge_effects(&mut log, 3003, 320),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 3,
                through_sequence: 7
            }]
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        let mut log = qa_rehydrate(&log, pol, 320).unwrap();
        assert_eq!(
            qa_purge_effects(&mut log, 3004, 330),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 1,
                through_sequence: 8
            }]
        );
        // Purge cuối đúng mốc retention của entry kết thúc:
        // cặp hiệu ứng purge + xóa sổ theo đúng thứ tự.
        assert_eq!(
            qa_purge_effects(&mut log, 3005, 340),
            [
                AccountAuditEffect::AuditEntriesPurged {
                    count: 1,
                    through_sequence: 9
                },
                AccountAuditEffect::AuditLogDeleted { entry_count: 1 }
            ]
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        assert_eq!(log.last_sequence(), 9);
        assert_eq!(log.first_sequence(), 10);
        assert_eq!(log.purged_count(), 9);
        // generation = genesis 1 + 9 append + 5 purge.
        assert_eq!(log.generation(), 15);
        // Tombstone: thử lại exact purge cuối được, mọi ghi mới
        // bị chối, không hồi sinh.
        assert_eq!(
            log.purge_expired(purge_id(3005), &active_closure(), at(340))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.purge_expired(purge_id(3005), &active_closure(), at(341))
                .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(
            append(&mut log, normal_axes(2100), 340).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        assert_eq!(log.generation(), 15);
    }

    #[test]
    fn qa_rehydrate_roundtrip_every_phase_and_continue() {
        let pol = policy(100, 60);
        let mut open = genesis_log_with(pol);
        append_ok(&mut open, normal_axes(2001), 10);
        let mut open_purged = genesis_log_with(pol);
        qa_purge_effects(&mut open_purged, 3000, 60);
        let mut closed = genesis_log_with(pol);
        append_ok(&mut closed, closed_axes(2033), 50);
        let mut finished = genesis_log_with(pol);
        append_ok(&mut finished, closed_axes(2033), 50);
        append_ok(&mut finished, deletion_axes(2034), 60);
        let mut deleted = genesis_log_with(pol);
        append_ok(&mut deleted, closed_axes(2033), 50);
        // Đóng không nghĩa vụ xóa nền mới purge rỗng Closed được.
        qa_purge_effects_with(&mut deleted, 3000, &not_required_closure(), 110);
        assert_eq!(deleted.phase(), AccountAuditLogPhase::Deleted);
        let cases = [
            (empty_log_with(pol), 0_i64),
            (open, 100),
            (open_purged, 100),
            (closed, 100),
            (finished, 100),
            (deleted, 110),
        ];
        for (index, (log, now)) in cases.into_iter().enumerate() {
            let record = log.to_record();
            let expected = (
                record.phase(),
                record.generation(),
                record.first_sequence(),
                record.last_sequence(),
                record.purged_count(),
                record.created_at(),
                record.last_occurred_at(),
                record
                    .entries()
                    .iter()
                    .map(|e| {
                        (
                            e.sequence,
                            e.source,
                            e.kind,
                            e.actor,
                            e.subject,
                            e.occurred_at,
                        )
                    })
                    .collect::<Vec<_>>(),
            );
            // Roundtrip hai lần liên tiếp giữ nguyên mọi trục.
            let mut log = qa_rehydrate(&log, pol, now).unwrap();
            let log2 = qa_rehydrate(&log, pol, now).unwrap();
            let record2 = log2.to_record();
            assert_eq!(record2.phase(), expected.0, "case {index}");
            assert_eq!(record2.generation(), expected.1, "case {index}");
            assert_eq!(record2.first_sequence(), expected.2, "case {index}");
            assert_eq!(record2.last_sequence(), expected.3, "case {index}");
            assert_eq!(record2.purged_count(), expected.4, "case {index}");
            assert_eq!(record2.created_at(), expected.5, "case {index}");
            assert_eq!(record2.last_occurred_at(), expected.6, "case {index}");
            assert_eq!(
                record2
                    .entries()
                    .iter()
                    .map(|e| (
                        e.sequence,
                        e.source,
                        e.kind,
                        e.actor,
                        e.subject,
                        e.occurred_at
                    ))
                    .collect::<Vec<_>>(),
                expected.7,
                "case {index}"
            );
            // Vận hành tiếp đúng pha sau dựng lại.
            match index {
                0 => assert_eq!(append_ok(&mut log, genesis_axes(), 0), 1),
                1 => assert_eq!(append_ok(&mut log, normal_axes(2002), 100), 3),
                2 => assert_eq!(append_ok(&mut log, normal_axes(2001), 100), 2),
                3 => {
                    assert_eq!(append_ok(&mut log, deletion_axes(2034), 100), 3);
                    assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
                }
                4 => {
                    qa_purge_effects(&mut log, 3001, 120);
                    assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
                }
                _ => {
                    assert_eq!(
                        log.purge_expired(purge_id(3000), &active_closure(), at(110))
                            .unwrap(),
                        AccountAuditOutcome::AlreadyApplied
                    );
                    assert_eq!(
                        append(&mut log, normal_axes(2100), 110).err(),
                        Some(AccountAuditLogError::InvalidPhase)
                    );
                }
            }
        }
    }

    #[test]
    fn qa_rehydrate_binding_policy_order_and_now_boundaries() {
        let pol = policy(100, 60);
        let mut log = genesis_log_with(pol);
        append_ok(&mut log, normal_axes(2001), 10);
        // Lệch từng trục binding độc lập đều SnapshotMismatch.
        for expected in [
            ExpectedAccountAuditLogBinding {
                account_id: other_account(),
                policy: pol,
            },
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(99, 60),
            },
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 61),
            },
            // Binding kỳ vọng không dương nhưng bản ghi hợp lệ:
            // lệch binding, không phải InvalidPolicy của bản ghi.
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(0, 60),
            },
        ] {
            assert_eq!(
                AccountAuditLog::rehydrate(log.to_record(), expected, at(10)).err(),
                Some(AccountAuditLogError::SnapshotMismatch)
            );
        }
        // Chính sách bản ghi không dương thắng cả binding khớp lẫn
        // binding lệch: InvalidPolicy kiểm trước.
        for expected_policy in [policy(0, 60), pol] {
            let record = AccountAuditLogRecord::from_storage(
                account(),
                policy(0, 60),
                AccountAuditLogPhase::Open,
                vec![],
                1,
                0,
                0,
                at(0),
                None,
                1,
                None,
            );
            assert_eq!(
                AccountAuditLog::rehydrate(
                    record,
                    ExpectedAccountAuditLogBinding {
                        account_id: account(),
                        policy: expected_policy,
                    },
                    at(0),
                )
                .err(),
                Some(AccountAuditLogError::InvalidPolicy)
            );
        }
        // now đúng mốc sự kiện cuối dựng lại được, trước 1 giây
        // là bản ghi bất khả thi; genesis rỗng biên created_at.
        assert_eq!(
            qa_rehydrate(&log, pol, 9).err(),
            Some(AccountAuditLogError::InvalidRecord)
        );
        assert!(qa_rehydrate(&log, pol, 10).is_ok());
        let empty = empty_log_with(pol);
        assert_eq!(
            qa_rehydrate(&empty, pol, -1).err(),
            Some(AccountAuditLogError::InvalidRecord)
        );
        assert!(qa_rehydrate(&empty, pol, 0).is_ok());
    }

    #[test]
    fn qa_retry_conflict_symmetry_append_purge() {
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        // UUID append đang theo dõi dùng cho purge: xung đột.
        assert_eq!(
            log.purge_expired(purge_id(2001), &active_closure(), at(20))
                .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        append_ok(&mut log, normal_axes(2002), 20);
        // Thử lại exact entry không phải cuối vẫn AlreadyApplied;
        // lệch mốc/chủ thể cùng UUID là xung đột, không mutate.
        let before = qa_snapshot(&log);
        assert_eq!(
            log.append(assertion(normal_axes(2001), 10), at(20))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.append(assertion(normal_axes(2001), 11), at(20)).err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        let (source, kind, actor, _) = normal_axes(2001);
        assert_eq!(
            log.append(
                assertion(
                    (
                        source,
                        kind,
                        actor,
                        AccountAuditSubject::Device(stranger_device()),
                    ),
                    10,
                ),
                at(20),
            )
            .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(qa_snapshot(&log), before);
        // Purge áp dụng rồi: UUID purge dùng cho append xung đột,
        // thử lại purge exact/lệch now đối xứng, UUID entry còn
        // theo dõi dùng cho purge xung đột.
        qa_purge_effects(&mut log, 3000, 70);
        assert_eq!(
            append(&mut log, normal_axes(3000), 70).err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(71))
                .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(
            log.purge_expired(purge_id(2002), &active_closure(), at(70))
                .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        // Genesis/đóng/kết thúc thử lại exact sau khi đã đóng vẫn
        // nhận diện trước kiểm pha; lệch chủ thể đóng là xung đột.
        append_ok(&mut log, closed_axes(2033), 80);
        append_ok(&mut log, deletion_axes(2034), 90);
        assert_eq!(
            log.append(assertion(genesis_axes(), 0), at(90)).err(),
            // Genesis đã purge và không còn là thao tác cuối: domain
            // không còn nhận diện, pha Finished chặn append mới.
            // Khử trùng lặp vĩnh viễn thuộc tầng gọi (brief).
            Some(AccountAuditLogError::InvalidPhase)
        );
        assert_eq!(
            log.append(assertion(closed_axes(2033), 80), at(90))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        let (source, kind, actor, _) = deletion_axes(2034);
        assert_eq!(
            append(
                &mut log,
                (
                    source,
                    kind,
                    actor,
                    AccountAuditSubject::AccountClosure(id(231, AccountClosureId::from_uuid)),
                ),
                90,
            )
            .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
    }

    #[test]
    fn qa_retry_after_purge_domain_boundary_caller_dedup() {
        // Brief: domain chỉ nhận diện entry còn theo dõi + thao tác
        // cuối; A-B-A sau purge là nghĩa vụ khử trùng lặp vĩnh viễn
        // của tầng gọi. Khóa đúng biên này để không ai tưởng domain
        // tự chặn A-B-A.
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 20);
        append_ok(&mut log, normal_axes(2002), 20);
        qa_purge_effects(&mut log, 3000, 80);
        assert_eq!(log.tracked_count(), 0);
        // Append lại exact A sau purge: domain coi là append mới
        // sequence kế (tầng gọi phải chặn bằng sổ khử trùng lặp).
        assert_eq!(append_ok(&mut log, normal_axes(2001), 20), 4);
        // Định danh purge dùng lại sau append xen giữa cũng vậy.
        append_ok(&mut log, normal_axes(2003), 90);
        assert!(matches!(
            log.purge_expired(purge_id(3000), &active_closure(), at(150))
                .unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
    }

    #[test]
    fn qa_clock_order_wins_binding_retry_conflict() {
        let mut log = genesis_log();
        append_ok(&mut log, normal_axes(2001), 50);
        let before = qa_snapshot(&log);
        // Đồng hồ rollback thắng gắn kết tài khoản, ma trận lệch,
        // thử lại exact và xung đột UUID.
        assert_eq!(
            log.append(
                assertion_for(other_account(), normal_axes(2002), 50),
                at(49)
            )
            .err(),
            Some(AccountAuditLogError::ClockRollback)
        );
        let (source, kind, _, subject) = normal_axes(2002);
        assert_eq!(
            log.append(
                assertion((source, kind, AccountAuditActor::System, subject), 50),
                at(49),
            )
            .err(),
            Some(AccountAuditLogError::ClockRollback)
        );
        assert_eq!(
            log.append(assertion(normal_axes(2001), 50), at(49)).err(),
            Some(AccountAuditLogError::ClockRollback)
        );
        assert_eq!(
            log.purge_expired(purge_id(2001), &active_closure(), at(49))
                .err(),
            Some(AccountAuditLogError::ClockRollback)
        );
        assert_eq!(qa_snapshot(&log), before);
        // Xem: limit 0 thắng đồng hồ, gắn kết thắng đồng hồ, đồng
        // hồ thắng thẩm quyền thiết bị.
        let closure = AccountClosure::create(account(), at(0));
        let registry = AccountDeviceRegistry::create(account(), device(), at(0));
        let other_registry = AccountDeviceRegistry::create(other_account(), device(), at(0));
        assert_eq!(
            log.entries_visible(&closure, &registry, stranger_device(), at(49), 0, 0)
                .err(),
            Some(AccountAuditLogError::InvalidLimit)
        );
        assert_eq!(
            log.entries_visible(&closure, &other_registry, device(), at(49), 0, 10)
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(
            log.entries_visible(&closure, &registry, stranger_device(), at(49), 0, 10)
                .err(),
            Some(AccountAuditLogError::ClockRollback)
        );
        // now đúng mốc sự kiện cuối: mọi đường đều qua kiểm đồng hồ.
        assert_eq!(
            log.entries_visible(&closure, &registry, device(), at(50), 0, 10)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn qa_equal_timestamps_long_run_and_purge_all() {
        // Nhiều entry cùng mốc sự kiện: sequence/generation tăng
        // đều, purge tại đúng mốc retention xóa toàn bộ tiền tố.
        let mut log = genesis_log_with(policy(100, 60));
        for i in 1..=20_u128 {
            assert_eq!(
                append_ok(&mut log, normal_axes(2000 + i), 0),
                u64::try_from(i).unwrap() + 1
            );
        }
        assert_eq!(log.generation(), 22);
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(59))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(
            qa_purge_effects(&mut log, 3000, 60),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 21,
                through_sequence: 21
            }]
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Open);
        assert_eq!(log.first_sequence(), 22);
        assert_eq!(append_ok(&mut log, normal_axes(2100), 60), 22);
        assert_eq!(log.generation(), 24);
    }

    #[test]
    fn qa_policy_change_retention_via_rehydrate() {
        // Rút retention qua binding mới: có hiệu lực từ purge kế,
        // không tự xóa khi dựng lại/xem.
        let mut log = genesis_log_with(policy(100, 3600));
        append_ok(&mut log, normal_axes(2001), 10);
        let mut log = qa_rehydrate_policy_change(&log, policy(100, 60), 10).unwrap();
        assert_eq!(log.tracked_count(), 2);
        assert_eq!(
            qa_purge_effects(&mut log, 3000, 69),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 1,
                through_sequence: 1
            }]
        );
        assert_eq!(
            qa_purge_effects(&mut log, 3001, 70),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 1,
                through_sequence: 2
            }]
        );
        // Kéo dài retention: purge tại mốc cũ thành NoChange và
        // không tiêu hao định danh.
        let log = genesis_log_with(policy(100, 60));
        let mut log = qa_rehydrate_policy_change(&log, policy(100, 3600), 0).unwrap();
        assert_eq!(
            log.purge_expired(purge_id(3000), &active_closure(), at(60))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(
            qa_purge_effects(&mut log, 3000, 3600),
            [AccountAuditEffect::AuditEntriesPurged {
                count: 1,
                through_sequence: 1
            }]
        );
    }

    #[test]
    fn qa_deterministic_long_history_invariants() {
        // Lịch sử dài tất định append/purge/rehydrate xen kẽ:
        // bất biến generation/sequence/purged/first giữ ở mọi bước.
        let pol = policy(1000, 50);
        let mut log = genesis_log_with(pol);
        let closure = AccountClosure::create(account(), at(0));
        let registry = AccountDeviceRegistry::create(account(), device(), at(0));
        let mut appends: u64 = 1;
        let mut purge_writes: u64 = 0;
        let mut purged: u64 = 0;
        let mut t: i64 = 0;
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for step in 0..300_u128 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let r = state >> 33;
            if r.is_multiple_of(3) {
                match log
                    .purge_expired(purge_id(5000 + step), &active_closure(), at(t))
                    .unwrap()
                {
                    AccountAuditOutcome::Applied { effects } => {
                        purge_writes += 1;
                        match effects.as_slice() {
                            [AccountAuditEffect::AuditEntriesPurged { count, .. }] => {
                                purged += count;
                            }
                            other => panic!("unexpected purge effects {other:?}"),
                        }
                    }
                    AccountAuditOutcome::NoChange => {}
                    AccountAuditOutcome::AlreadyApplied => panic!("fresh purge id"),
                }
            } else {
                t += i64::try_from(r % 5).unwrap();
                append_ok(&mut log, normal_axes(10_000 + step), t);
                appends += 1;
            }
            if step % 50 == 49 {
                log = qa_rehydrate(&log, pol, t).unwrap();
                assert_eq!(
                    log.entries_visible(&closure, &registry, device(), at(t), 0, usize::MAX)
                        .unwrap()
                        .len(),
                    usize::try_from(log.tracked_count()).unwrap()
                );
            }
            assert_eq!(log.phase(), AccountAuditLogPhase::Open, "step {step}");
            assert_eq!(log.last_sequence(), appends, "step {step}");
            assert_eq!(log.purged_count(), purged, "step {step}");
            assert_eq!(log.tracked_count(), appends - purged, "step {step}");
            assert_eq!(log.first_sequence(), purged + 1, "step {step}");
            assert_eq!(log.generation(), 1 + appends + purge_writes, "step {step}");
        }
        // Kết chuỗi: đóng, kết thúc, purge xa tương lai tombstone.
        append_ok(&mut log, closed_axes(2033), t + 1);
        append_ok(&mut log, deletion_axes(2034), t + 2);
        let effects = qa_purge_effects(&mut log, 9000, t + 1000);
        assert_eq!(effects.len(), 2);
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        assert_eq!(log.purged_count(), appends + 2);
        assert_eq!(log.generation(), 1 + (appends + 2) + (purge_writes + 1));
    }

    #[test]
    fn debug_redacted_and_public_code_generic() {
        let mut log = genesis_log();
        append_ok(&mut log, normal_axes(2001), 10);
        let record = log.to_record();
        let (source, kind, actor, subject) = normal_axes(2001);
        let debugs = [
            format!("{:?}", log),
            format!("{:?}", record),
            format!("{:?}", default_policy()),
            format!("{:?}", AccountAuditLogPhase::Open),
            format!("{:?}", source),
            format!("{:?}", kind),
            format!("{:?}", actor),
            format!("{:?}", subject),
            format!("{:?}", entry(2, normal_axes(2001), 10)),
            format!("{:?}", assertion(normal_axes(2001), 10)),
            format!(
                "{:?}",
                AccountAuditEffect::AuditEntryRecorded { sequence: 2 }
            ),
            format!("{:?}", AccountAuditOutcome::AlreadyApplied),
            format!("{:?}", fp_append(normal_axes(2001), 10, 2, 3)),
            format!(
                "{:?}",
                ExpectedAccountAuditLogBinding {
                    account_id: account(),
                    policy: default_policy(),
                }
            ),
        ];
        for debug in debugs {
            assert!(
                !debug.contains(&Uuid::from_u128(2001).to_string()),
                "{debug}"
            );
            assert!(!debug.contains(&Uuid::from_u128(1).to_string()), "{debug}");
            assert!(!debug.contains(&Uuid::from_u128(10).to_string()), "{debug}");
        }
        for error in [
            AccountAuditLogError::InvalidPolicy,
            AccountAuditLogError::ClockRollback,
            AccountAuditLogError::SnapshotMismatch,
            AccountAuditLogError::AssertionMismatch,
            AccountAuditLogError::OperationConflict,
            AccountAuditLogError::InvalidPhase,
            AccountAuditLogError::LogFull,
            AccountAuditLogError::NotAuthorized,
            AccountAuditLogError::InvalidLimit,
            AccountAuditLogError::SequenceExhausted,
            AccountAuditLogError::GenerationExhausted,
            AccountAuditLogError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "account.audit_log_not_available");
            assert_eq!(error.to_string(), "account audit log not available");
            assert_eq!(format!("{error:?}"), "AccountAuditLogError(..)");
        }
    }

    // --- QA regression: purge Closed × closure đối chiếu
    // (biên retention, lệch pha snapshot, cấy ghép closure_id) ---
    #[test]
    fn qa_purge_closed_boundary_states_transplants_nochange() {
        let transplant_pending =
            closed_closure_with_id(true, id(9999, AccountClosureId::from_uuid));
        let mut transplant_finished =
            closed_closure_with_id(true, id(9999, AccountClosureId::from_uuid));
        transplant_finished
            .observe_time(at(10 + 30 * 86_400))
            .unwrap();
        let other = AccountClosure::create(other_account(), at(0));
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, closed_axes(2033), 10);
        let before = qa_snapshot(&log);
        // 59: chưa entry nào hết hạn. Đúng lần đóng (mọi trạng thái
        // tác vụ/snapshot Active) là NoChange; cấy ghép mọi trạng
        // thái tác vụ và lệch tài khoản là SnapshotMismatch trước
        // cả NoChange. Đồng hồ lùi thắng cả hai loại lệch.
        for closure in [&pending_closure(), &active_closure(), &finished_closure()] {
            assert_eq!(
                log.purge_expired(purge_id(3000), closure, at(59)).unwrap(),
                AccountAuditOutcome::NoChange
            );
        }
        for closure in [
            &transplant_not_required_closure(),
            &transplant_pending,
            &transplant_finished,
            &other,
        ] {
            assert_eq!(
                log.purge_expired(purge_id(3000), closure, at(59)).err(),
                Some(AccountAuditLogError::SnapshotMismatch)
            );
            assert_eq!(
                log.purge_expired(purge_id(3000), closure, at(9)).err(),
                Some(AccountAuditLogError::ClockRollback)
            );
        }
        assert_eq!(qa_snapshot(&log), before);
        // 69: chỉ genesis hết hạn (entry đóng hết hạn đúng 70):
        // purge một phần với aggregate đúng còn Pending.
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(69))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 1,
                    through_sequence: 1,
                }],
            }
        );
        let partial = qa_snapshot(&log);
        // 69 lần nữa: đúng lần đóng NoChange, cấy ghép vẫn
        // SnapshotMismatch trước NoChange.
        assert_eq!(
            log.purge_expired(purge_id(3001), &pending_closure(), at(69))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(
            log.purge_expired(purge_id(3001), &transplant_not_required_closure(), at(69))
                .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        // 70: entry đóng hết hạn đúng biên. Pending/Finished-chưa-
        // append/Active chặn InvalidPhase, mọi cấy ghép/lệch tài
        // khoản SnapshotMismatch, không mutate/không tiêu hao id.
        for closure in [&pending_closure(), &finished_closure(), &active_closure()] {
            assert_eq!(
                log.purge_expired(purge_id(3001), closure, at(70)).err(),
                Some(AccountAuditLogError::InvalidPhase)
            );
        }
        for closure in [
            &transplant_not_required_closure(),
            &transplant_pending,
            &transplant_finished,
            &other,
        ] {
            assert_eq!(
                log.purge_expired(purge_id(3001), closure, at(70)).err(),
                Some(AccountAuditLogError::SnapshotMismatch)
            );
        }
        assert_eq!(qa_snapshot(&log), partial);
        // Dựng lại rồi NotRequired đúng lần đóng: chính id đã qua
        // NoChange + bị chặn vẫn dùng được, tombstone đúng biên.
        let mut log = qa_rehydrate(&log, policy(100, 60), 70).unwrap();
        assert_eq!(
            log.purge_expired(purge_id(3001), &not_required_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![
                    AccountAuditEffect::AuditEntriesPurged {
                        count: 1,
                        through_sequence: 2,
                    },
                    AccountAuditEffect::AuditLogDeleted { entry_count: 1 },
                ],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
    }

    #[test]
    fn qa_purge_open_finished_deleted_closure_lag_and_aba() {
        let other = AccountClosure::create(other_account(), at(0));
        // Open mà snapshot đóng đi trước (Pending/cấy ghép): purge
        // rỗng vẫn Open, không tombstone, đóng + sự kiện cuối append
        // tiếp được. Lệch tài khoản chặn và không tiêu hao id.
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        let before = qa_snapshot(&log);
        assert_eq!(
            log.purge_expired(purge_id(3000), &other, at(70)).err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(qa_snapshot(&log), before);
        assert_eq!(
            log.purge_expired(purge_id(3000), &pending_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 2,
                    through_sequence: 2,
                }],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Open);
        assert_eq!(append_ok(&mut log, closed_axes(2033), 80), 3);
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 90), 4);
        let mut log = genesis_log_with(policy(100, 60));
        log.purge_expired(purge_id(3000), &transplant_not_required_closure(), at(60))
            .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Open);
        // Finished: sự kiện cuối đã append nên purge rỗng tombstone
        // bất kể snapshot Active/Pending/cấy ghép/Finished; chỉ lệch
        // tài khoản chặn.
        for closure in [
            active_closure(),
            pending_closure(),
            transplant_not_required_closure(),
            finished_closure(),
        ] {
            let mut log = genesis_log_with(policy(100, 60));
            append_ok(&mut log, closed_axes(2033), 10);
            append_ok(&mut log, deletion_axes(2034), 20);
            assert_eq!(
                log.purge_expired(purge_id(3000), &other, at(80)).err(),
                Some(AccountAuditLogError::SnapshotMismatch)
            );
            assert_eq!(
                log.purge_expired(purge_id(3000), &closure, at(80)).unwrap(),
                AccountAuditOutcome::Applied {
                    effects: vec![
                        AccountAuditEffect::AuditEntriesPurged {
                            count: 3,
                            through_sequence: 3,
                        },
                        AccountAuditEffect::AuditLogDeleted { entry_count: 3 },
                    ],
                }
            );
            assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        }
        // Finished purge một phần với cấy ghép, rồi Deleted: thử lại
        // exact với cấy ghép AA, lệch tài khoản SnapshotMismatch,
        // cùng id khác now xung đột, id mới InvalidPhase.
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, closed_axes(2033), 10);
        append_ok(&mut log, deletion_axes(2034), 20);
        assert_eq!(
            log.purge_expired(purge_id(3000), &transplant_not_required_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 2,
                    through_sequence: 2,
                }],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        log.purge_expired(purge_id(3001), &active_closure(), at(80))
            .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        assert_eq!(
            log.purge_expired(purge_id(3001), &transplant_not_required_closure(), at(80))
                .unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.purge_expired(purge_id(3001), &other, at(80)).err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(
            log.purge_expired(purge_id(3001), &finished_closure(), at(81))
                .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(
            log.purge_expired(purge_id(3002), &transplant_not_required_closure(), at(90))
                .err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
        // A-B-A: purge một phần A, append sự kiện cuối B (occurred
        // trước mốc purge A), trình lại A exact: không AA giả, không
        // xóa thêm (NoChange, snapshot nguyên); B exact AA khi còn
        // theo dõi, InvalidPhase sau tombstone.
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, closed_axes(2033), 30);
        log.purge_expired(purge_id(3000), &pending_closure(), at(70))
            .unwrap();
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 65), 4);
        let before = qa_snapshot(&log);
        assert_eq!(
            log.purge_expired(purge_id(3000), &finished_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(qa_snapshot(&log), before);
        assert_eq!(
            append(&mut log, deletion_axes(2034), 65).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        log.purge_expired(purge_id(3001), &finished_closure(), at(125))
            .unwrap();
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        assert_eq!(
            append(&mut log, deletion_axes(2034), 65).err(),
            Some(AccountAuditLogError::InvalidPhase)
        );
    }

    #[test]
    fn qa_purge_closed_without_tracked_partial_then_empty_and_overflow() {
        // Closed dựng lại không còn entry đóng, nhiều entry: purge
        // một phần (kể cả cấy ghép) được, purge làm rỗng fail-closed
        // SnapshotMismatch với mọi snapshot, sự kiện cuối vẫn vào.
        let mut log = genesis_log_with(policy(100, 60));
        append_ok(&mut log, normal_axes(2001), 10);
        append_ok(&mut log, normal_axes(2002), 20);
        log.purge_expired(purge_id(3000), &active_closure(), at(60))
            .unwrap();
        let mut record = log.to_record();
        record.phase = AccountAuditLogPhase::Closed;
        let mut log = AccountAuditLog::rehydrate(
            record,
            ExpectedAccountAuditLogBinding {
                account_id: account(),
                policy: policy(100, 60),
            },
            at(60),
        )
        .unwrap();
        assert_eq!(
            log.purge_expired(purge_id(3001), &transplant_not_required_closure(), at(70))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 1,
                    through_sequence: 2,
                }],
            }
        );
        let before = qa_snapshot(&log);
        for closure in [
            &pending_closure(),
            &not_required_closure(),
            &active_closure(),
            &transplant_not_required_closure(),
        ] {
            assert_eq!(
                log.purge_expired(purge_id(3002), closure, at(80)).err(),
                Some(AccountAuditLogError::SnapshotMismatch)
            );
        }
        assert_eq!(qa_snapshot(&log), before);
        assert_eq!(append_ok(&mut log, deletion_axes(2034), 85), 4);
        assert_eq!(
            log.purge_expired(purge_id(3002), &finished_closure(), at(145))
                .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![
                    AccountAuditEffect::AuditEntriesPurged {
                        count: 2,
                        through_sequence: 4,
                    },
                    AccountAuditEffect::AuditLogDeleted { entry_count: 2 },
                ],
            }
        );
        // Tràn retention ở Closed: entry giữ lại, đúng lần đóng
        // NoChange mọi trạng thái, cấy ghép SnapshotMismatch.
        let created = UnixSeconds::new(i64::MAX - 10);
        let mut log = AccountAuditLog::create(account(), policy(100, 100), created).unwrap();
        log.append(qa_assertion_at(genesis_axes(), created), created)
            .unwrap();
        log.append(qa_assertion_at(closed_axes(2033), created), created)
            .unwrap();
        for closure in [&pending_closure(), &active_closure(), &finished_closure()] {
            assert_eq!(
                log.purge_expired(purge_id(3000), closure, UnixSeconds::new(i64::MAX))
                    .unwrap(),
                AccountAuditOutcome::NoChange
            );
        }
        assert_eq!(
            log.purge_expired(
                purge_id(3000),
                &transplant_not_required_closure(),
                UnixSeconds::new(i64::MAX)
            )
            .err(),
            Some(AccountAuditLogError::SnapshotMismatch)
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Closed);
        assert_eq!(log.tracked_count(), 2);
        // Chính sách hỏng thắng đồng hồ + lệch closure.
        log.policy = policy(0, 60);
        assert_eq!(
            log.purge_expired(purge_id(3000), &transplant_not_required_closure(), at(9))
                .err(),
            Some(AccountAuditLogError::InvalidPolicy)
        );
    }
}
