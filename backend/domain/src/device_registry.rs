//! Sổ thiết bị tin cậy và máy chính duy nhất của két (FR-02, FR-02a).
//!
//! Két cá nhân chỉ nằm trên **một** máy chính. Aggregate này là nguồn
//! sự thật phía domain về thiết bị nào của tài khoản đang tin cậy và
//! thiết bị nào là máy chính: đăng ký thiết bị tin cậy mới (FR-02),
//! thu hồi thiết bị, và chuyển vai máy chính sau khi máy đích đã nhận
//! két (FR-02a). Domain không chứa khóa thiết bị, khóa két, nội dung
//! két hay bí mật nào — chỉ định danh, trạng thái và mốc thời gian.
//! Cơ chế thẩm định khẳng định thiết bị/khóa khôi phục/biên nhận nhận
//! két thuộc G2; ở đây chúng là khẳng định server đã xác minh
//! (`from_server_verification`), rủi ro tồn dư ghi ở từng constructor.
//!
//! # Vai suy ra, không lưu vai
//!
//! Sổ giữ `primary_device_id` (con trỏ máy chính) và danh sách mục
//! thiết bị sắp xếp duy nhất theo [`DeviceId`]. Vai suy thuần từ hai
//! thứ đó: `Active` + đúng con trỏ là máy chính, `Active` khác là
//! thiết bị phụ tin cậy, `Revoked` là terminal — không hồi sinh,
//! không tái dùng định danh đã thu hồi (cũng không tái dùng bất kỳ
//! định danh nào từng có trong sổ) cho lần đăng ký khác. Thu hồi máy
//! chính **giữ nguyên con trỏ** trỏ vào thiết bị đã thu hồi: tài
//! khoản khi đó không có máy chính đang hoạt động, và không thiết bị
//! phụ nào tự được nâng lên thay. Chỉ chuyển máy chính tường minh
//! ([`AccountDeviceRegistry::promote_primary`]) mới dời con trỏ.
//! [`AccountDeviceRegistry::trust_state`] là đường duy nhất suy độ
//! tin cậy cho cổng §4.4 và mọi cổng khác: `None` (máy lạ chỉ có
//! phiên OTP) là `Untrusted`, định danh lạ là `Unknown`, đã thu hồi
//! là `Revoked`, còn lại `TrustedPrimary`/`TrustedSecondary`.
//!
//! # Ba thao tác đóng
//!
//! - **Đăng ký** ([`AccountDeviceRegistry::enroll_device`]): ứng viên
//!   chưa từng có trong sổ, thành thiết bị **phụ** (không tự thành
//!   máy chính). Bằng chứng đúng hai loại kiểu riêng: phê duyệt của
//!   **máy chính** đang `Active` khác ứng viên
//!   ([`VerifiedPrimaryDeviceApprovalAssertion`]) kèm grant §4.4
//!   `AddDevice` exact (reauth mật khẩu két/sinh trắc tập hiện tại
//!   trên đúng máy chính đó), hoặc khóa khôi phục
//!   ([`VerifiedRecoveryKeyEnrollmentAssertion`], không grant) —
//!   khóa khôi phục dùng được kể cả khi vẫn còn thiết bị tin cậy,
//!   kể cả khi máy chính đã thu hồi. Thiết bị phụ phê duyệt bị từ
//!   chối `ApproverNotPrimary` kể cả grant khai khống máy chính. Tần suất
//!   đăng ký thành công bị trần CTO-DEVICE-01
//!   [`crate::cto_policy::DEVICE_ENROLLMENT_MAX_PER_WINDOW`] lần
//!   trong cửa sổ trượt nửa mở `(now -
//!   DEVICE_ENROLLMENT_WINDOW_SECS, now]` giờ server (không ngày
//!   lịch): đếm mọi `enrolled_at` trong cửa sổ trừ đúng một mốc
//!   genesis `created_at` nếu nằm trong cửa sổ, cả hai đường bằng
//!   chứng tính chung một bộ đếm, thiết bị đã thu hồi vẫn tính,
//!   lần bị từ chối không tính và không tiêu hao định danh. Đếm
//!   trước khi đăng ký đã đạt trần thì
//!   [`DeviceRegistryError::EnrollmentRateLimitReached`] không
//!   mutate/không hiệu ứng; đăng ký làm số đếm sau bằng đúng
//!   [`crate::cto_policy::DEVICE_ENROLLMENT_WARN_AT`] thì phát
//!   thêm hiệu ứng cảnh báo cuối danh sách. OTP và
//!   passkey cố ý **không có biến thể bằng chứng**: phiên chỉ-OTP/
//!   chỉ-passkey không bao giờ đăng ký được thiết bị tin cậy, và sổ
//!   rỗng không bootstrap bằng OTP (sổ chỉ sinh cùng tài khoản + két
//!   ở [`AccountDeviceRegistry::create`], FR-01). Cả hai đường bắt
//!   buộc một **pending** đang chờ khớp exact (đoạn pending dưới):
//!   không pending/không khớp là từ chối, không bypass kể cả đường
//!   khóa khôi phục. Bảng người nhận của ba kind thông báo đăng
//!   ký thiết bị (pending bắt đầu, pending bị hủy, đã đăng ký) đã
//!   đóng ở
//!   [`AccountDeviceRegistry::device_enrollment_notification_recipients`]
//!   (AC-28); pending hết hạn không thông báo. Bảng người nhận
//!   thu hồi/chuyển máy chính cũng đã đóng ở
//!   [`AccountDeviceRegistry::device_revoked_notification_recipients`]
//!   và
//!   [`AccountDeviceRegistry::primary_transferred_notification_recipients`]:
//!   cùng nguyên tắc nhân chứng — push mọi thiết bị `Active` còn
//!   lại trừ chủ thể + đúng một email hiện tại, chủ thể không bao
//!   giờ nhận push của chính sự kiện đó (chi tiết ở mục hiệu ứng).
//! - **Thu hồi** ([`AccountDeviceRegistry::revoke_device`]): tiêu hao
//!   grant §4.4 [`SensitiveAction::RevokeDevice`] gắn đúng đích, tài
//!   khoản khớp, thiết bị trình grant đang tin cậy trong sổ, không
//!   nghĩa vụ, không cờ thử lại đổi email, UUID grant trùng UUID thao
//!   tác, trong cửa sổ. Phương thức mật khẩu két/sinh trắc học cho mọi
//!   đích; **khóa khôi phục chỉ khi đích đúng con trỏ máy chính hiện
//!   tại** (CTO D1, máy phụ trình grant thu hồi máy chính mất), không
//!   thu hồi máy phụ bằng khóa khôi phục, không enroll bằng grant đó.
//!   Đích phải đang `Active`; tự thu hồi, OTP/passkey và presenter lạ/
//!   chưa tin cậy/đã thu hồi đều cấm fail-closed. Thu hồi máy chính
//!   phát thêm yêu cầu xóa két ở lần kết nối kế tiếp, giữ nguyên con
//!   trỏ vào thiết bị đã thu hồi; thu hồi không tự nâng máy phụ. Không
//!   còn thiết bị tin cậy nào khác thì không đường thu hồi máy chính
//!   bằng mật khẩu trên máy lạ: mất máy duy nhất chỉ-có-mật-khẩu
//!   fail-closed.
//! - **Chuyển máy chính** ([`AccountDeviceRegistry::promote_primary`]
//!   pub nhận đúng hai đường khôi phục sao lưu/exact-retry,
//!   presenter máy đích ở tầng app): đích là thiết bị phụ
//!   `Active` đã nhận két. Đường chuyển trực tiếp không có
//!   biến thể ở enum bằng chứng pub: token hoàn tất
//!   [`VaultTransferCompletion`] mint tại `effectuate_promotion`
//!   nội bộ (`pub(crate)`) của [`crate::vault_transfer`] sau
//!   cửa sổ hủy promote và chỉ sống/tiêu hao nội bộ composite
//!   domain
//!   [`crate::vault_transfer::VaultTransfer::effectuate_promote_complete`]
//!   trong cùng giao dịch effectuate -> promote -> complete,
//!   gắn exact tài khoản/nguồn/đích/ảnh chụp két và exact
//!   phiên presenter máy đích (bundle suy binding từ scope
//!   đích, presenter đích `Active`; aggregate này không
//!   enforce trục phiên, domain không thẩm định binding thuộc
//!   presenter nào — mint đúng là kỷ luật call-site; actor
//!   `None`/presenter nguồn không được composite chấp nhận —
//!   actor `None` đó của singles effectuate/complete chỉ còn
//!   ở private/`pub(crate)` nội bộ domain; kiểu token vẫn pub
//!   nameable, chỉ không construct/obtain/nộp được ngoài
//!   domain), con trỏ hiện tại đúng máy
//!   nguồn (nguồn `Active` hay
//!   `Revoked` đều được, AC-35) —
//!   grant §4.4 `TransferVault` đã tiêu thụ lúc khởi tạo chuyển
//!   két và grant `PromoteVaultTransfer` lúc khởi tạo promote,
//!   promote hiệu lực không trình grant; khôi phục từ bản sao lưu
//!   đòi khẳng định khóa tươi kiểu riêng
//!   ([`VerifiedBackupRestorePromotionAssertion`], không dùng lẫn với
//!   khẳng định đăng ký/khôi phục) + biên nhận đường `BackupRestore`
//!   nguồn là máy chính cũ, gắn exact chuỗi CTO D5
//!   account/source/destination/snapshot/sequence/key-kind/begin-op/
//!   complete-op/manifest-digest-khác-0/restore-completed-at, và
//!   **chỉ** khi máy chính cũ đã `Revoked` — promote khi máy chính cũ
//!   còn hoạt động là `PrimaryStillActive` (chống hai két song song).
//!   Loại khóa promote trùng exact loại khóa đã khôi phục, trình tươi
//!   ≤300 giây: mật khẩu két chỉ trên máy đích đã tin cậy (máy phụ khi
//!   máy chính cũ `Revoked`), khóa khôi phục cũng chỉ máy đích tin
//!   cậy đó; máy chưa tin cậy/lạ fail-closed. Promote chỉ trong 30
//!   ngày nửa mở từ `restore_completed_at` và mốc đó không trước
//!   `revoked_at` máy chính cũ, ngoài hạn là
//!   `BackupRestoreReceiptStale`. Độ tươi chống rollback kiểm lại
//!   cùng giao dịch promote: khẳng định + biên nhận cùng mang ba
//!   trục freshness `latest_complete_sequence`/`writing_present`/
//!   `newer_complete_all_unusable` mint từ
//!   [`crate::vault_backup::AccountVaultBackup::restore_promotion_freshness`]
//!   trên aggregate sao lưu trong cùng giao dịch, không chép từ
//!   request; promote mới đòi không bản `Writing`,
//!   `latest >= sequence > 0` và sequence là bản mới nhất hoặc
//!   fallback qua mọi bản mới hơn đã marker — bản `Writing`
//!   complete sau complete-restore nhưng trước promote làm trục
//!   lệch và promote bị `BackupRestoreReceiptStale`, fallback hợp
//!   lệ vẫn qua. Lệch ba trục giữa khẳng định/biên nhận/fingerprint
//!   thử lại là mismatch/xung đột như mọi trục chuỗi khác. Luồng mất máy chính: enroll máy phụ
//!   bằng khóa khôi phục hoặc máy phụ sẵn có → thu hồi máy chính →
//!   begin/complete khôi phục quarantine ở [`crate::vault_backup`] →
//!   promote ở đây → chỉ sau promote mới kích hoạt két trên máy đích;
//!   grant nhạy cảm `RestoreBackup`/`PromoteBackup` mint ở cổng
//!   §4.4 trên chính máy đích nhưng aggregate không tiêu thụ chúng.
//!   Promote khôi phục sao lưu qua được khóa tài khoản phòng thủ
//!   thuần (không trục chờ đổi email) — khôi phục khi khóa là đường
//!   đóng CTO-AUTH-01; promote chuyển trực tiếp bị khóa chặn, trục
//!   chờ đổi email chặn cả hai đường, đăng ký vẫn bị khóa chặn.
//!   Sau chuyển, máy cũ còn `Active` thành phụ và nhận yêu cầu xóa
//!   két; chuyển máy chính không xoay epoch, không hủy phiên/thuê bao
//!   của máy cũ.
//!
//! # Pending đăng ký thiết bị (một slot, 15 phút, dùng một lần)
//!
//! Sổ giữ đúng **một** slot pending
//! ([`PendingDeviceEnrollment`], `Option`): ứng viên chưa từng có
//! trong sổ + [`PendingDeviceBinding`] mờ (digest fingerprint khóa
//! công khai + digest nền tảng, `digest_version == 1`, digest khác
//! 0; server tính ở G2/G1, domain không chọn thuật toán, không lưu
//! khóa công khai/chuỗi nền tảng). Bắt đầu
//! ([`AccountDeviceRegistry::begin_pending_device`], khẳng định
//! yêu cầu server đã xác minh) từ slot trống/terminal/hết hạn ghi
//! `Pending` với TTL nửa mở `[created_at, created_at +
//! PENDING_DEVICE_TTL_SECS)` 900 giây; slot `Pending` còn hạn
//! không bị ghi đè (khác định danh là `PendingAlreadyExists`, thử
//! lại exact cùng định danh nhận `AlreadyPending` không gia hạn,
//! cùng định danh khác trục là `OperationConflict`). Begin không
//! kiểm trần 10/tần suất 3, không giữ chỗ, không đòi máy chính
//! `Active`, nhưng hạn chế chờ đổi email chặn như đăng ký và
//! begin **thành công** bị trần theo tài khoản CTO-DEVICE-01 bổ
//! sung: tối đa
//! [`crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_HOUR`] lần/
//! [`crate::cto_policy::PENDING_DEVICE_BEGIN_HOUR_WINDOW_SECS`]
//! giây và [`crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_DAY`]
//! lần/[`crate::cto_policy::PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS`]
//! giây, cửa sổ trượt nửa mở `(now - window, now]` giờ server,
//! đếm chung mọi ứng viên/pending/digest (xoay trục không thoát
//! trần), chỉ `PendingCreated` tính — từ chối mọi loại và thử lại
//! exact không tính, không bị trần chặn, không cooldown tối thiểu
//! giữa hai begin. Trần xét sau kiểm slot + ứng viên chưa đăng
//! ký, trước tràn `generation`/hạn; chạm trần là
//! [`DeviceRegistryError::PendingBeginRateLimitReached`] không
//! mutate/không hiệu ứng/không tăng `generation`, giữ nguyên
//! slot terminal/hết hạn hiện tại, ra ngoài chỉ `public_code`
//! generic không `retry-after`/số đếm. Lịch sử mốc begin thành
//! công giữ tối đa 10 mốc gần nhất trong aggregate/bản ghi, chỉ
//! prune mốc `<= now - 86_400` khi một begin thành công nên mọi
//! mốc còn lại đều `> slot.created_at - 86_400`; rehydrate neo
//! độ dài lịch sử vào accounting `generation` (trần/sàn số begin
//! khả thi, xem [`AccountDeviceRegistry::rehydrate`]) để cắt bớt
//! hay phồng lịch sử thành trạng thái bất khả thi bị chối
//! fail-closed; hủy
//! không hạn mức/cooldown, đăng ký/thu hồi/chuyển máy chính
//! không bị trần begin chặn, begin lúc đã đủ 10 máy vẫn tính. Hủy
//! ([`AccountDeviceRegistry::cancel_pending_device`]) chỉ máy
//! chính `Active` hiện tại hoặc chính ứng viên, hạn chế chờ đổi
//! email vẫn cho hủy (phòng thủ như thu hồi); lệch fingerprint/
//! nền tảng lúc đăng ký là từ chối không tiêu hao pending — máy
//! chính hủy tường minh, không tự hủy khi mismatch. Đăng ký khớp
//! exact định danh/ứng viên/digest và còn hạn thì tiêu hao pending
//! (`Consumed`) nguyên tử cùng thiết bị phụ + thao tác đã ghi;
//! trần 10/tần suất từ chối không tiêu hao pending. Hết hạn suy
//! thuần theo đồng hồ (không API expire, không mutate-on-error);
//! slot terminal giữ tới begin định danh mới thay thế. Ứng viên
//! pending chưa tin cậy (`trust_state` là `Unknown`); thu hồi/
//! chuyển máy chính không đụng slot. Begin/hủy thành công tăng
//! `generation` checked + `last_event_at = now`, không ghi thao
//! tác cuối, phát đúng một hiệu ứng thông báo pending
//! (`NotifyPendingDeviceBegun`/`NotifyPendingDeviceCancelled`);
//! thử lại exact `AlreadyPending`/`AlreadyApplied` và mọi từ chối
//! (mismatch/rejected/retry) không hiệu ứng, không enqueue. Hết
//! hạn suy đồng hồ không phải transition nên **không thông báo
//! hết hạn**. Người nhận của cả ba kind đăng ký thiết bị chốt tại
//! sự kiện sau mutation cùng giao dịch theo bảng đóng
//! [`AccountDeviceRegistry::device_enrollment_notification_recipients`]:
//! push mọi thiết bị `Active` của tài khoản trừ ứng viên/chủ thể
//! (máy chính + máy phụ tin cậy, trần 10) + đúng một email hiện
//! tại; ứng viên không bao giờ nhận push/email của cả ba kind kể
//! cả sau đăng ký; actor không bị loại; máy chính `Revoked` thì
//! máy phụ + email, không máy `Active` nào thì chỉ email và
//! không chặn begin/đăng ký; người nhận đóng băng tại sự kiện,
//! ức chế lúc claim theo cơ chế sẵn có của sổ giao thông báo.
//! Trần begin + hủy không hạn mức **không** hứa tối đa 10 sự kiện
//! thông báo/giờ hay 20/ngày: một slot duy nhất bắt đầu trước biên
//! cửa sổ có thể mang qua biên rồi hủy/đăng ký trong cửa sổ, nên
//! sự kiện terminal (hủy hoặc đã đăng ký) trong cửa sổ tối đa bằng
//! số begin trong cửa sổ cộng một slot mang qua biên đó; tổng sự
//! kiện thông báo ba kind thật tối đa **11/giờ và 21/ngày**. Mỗi
//! sự kiện tối đa 11 người nhận (10 push + 1 email) nên lượt gửi
//! tới người nhận tối đa **121/giờ và 231/ngày** (chưa tính retry
//! giao thông báo của tầng gọi). Thiết kế giữ nguyên: chỉ trần
//! begin thành công, hủy không hạn mức/cooldown riêng.
//! Residual: chuẩn hóa/tính digest, cấp khóa, hiển thị đối chiếu
//! trên hai máy (TB/UI) thuộc G2/TB; persistence/outbox/API/CAS,
//! khử trùng lặp [`PendingDeviceEnrollmentId`] vĩnh viễn, push
//! token/provider/deep-link/claim, `AlertOperations`, audit
//! begin/hủy pending thuộc G1; trần begin theo tài khoản đã đóng
//! ở domain (trên), còn rate-limit endpoint theo IP/session và
//! mint khẳng định yêu cầu pending chống spam vòng hủy→begin lại
//! ở tầng gọi **bắt buộc trước G4** (G1/G4).
//!
//! Ảnh chụp thẩm quyền ([`DeviceRegistrySnapshot`]) suy độc lập từ
//! hàng tài khoản/CSDL trong cùng giao dịch: tài khoản và con trỏ máy
//! chính lệch sổ là `SnapshotMismatch`; tài khoản không hoạt động/
//! không rõ chặn mọi thao tác; hạn chế `Unknown` chặn mọi thao tác;
//! hạn chế chờ đổi email mất email cũ chặn đăng ký + chuyển máy
//! chính mọi đường (FR-02b) và begin pending nhưng cho thu hồi từ
//! thiết bị khác phía khởi tạo (kiểm lúc tiêu thụ grant) + hủy
//! pending; khóa phòng thủ không kèm trục chờ đổi email chặn
//! đăng ký + promote chuyển trực tiếp nhưng cho promote khôi phục
//! sao lưu qua (khôi phục khi khóa, máy chính cũ đã thu hồi), khóa
//! kèm trục chờ chặn cả promote khôi phục. Các cổng này áp cả cho
//! thử lại.
//!
//! # Thứ tự kiểm cố định
//!
//! Mọi thao tác kiểm đúng thứ tự sau, test khóa thứ tự này:
//!
//! 1. Đồng hồ không lùi (`now >= last_event_at`, ngược lại
//!    `ClockRollback`).
//! 2. Nhận diện thử lại/xung đột từ fingerprint mọi trục của bằng
//!    chứng trình lại so với thao tác cuối đã ghi: cùng định danh +
//!    fingerprint exact là thử lại, cùng định danh khác bất kỳ trục
//!    nào là `OperationConflict`. Chuyển máy chính nhận diện mọi
//!    trục gồm trục chuỗi khôi phục của biên nhận; thử lại chỉ nhận
//!    bằng chứng `ExactRetry` (token nội bộ/khẳng định promote trình cho thử
//!    lại là lỗi), và `ExactRetry` trình cho thao tác mới là lỗi.
//! 3. Ảnh chụp khớp + tài khoản `Active` + hạn chế (trên).
//! 4. Chính sách hợp lệ (`max_assertion_window_secs` thuộc
//!    `1..=300` trần CTO; không `Default`).
//! 5. Gắn kết exact mọi bằng chứng (tài khoản, thao tác, ứng viên/
//!    đích, thiết bị phê duyệt/trình grant, action, UUID, nghĩa vụ,
//!    cờ thử lại, phương thức, digest pending hợp lệ ở begin/đăng
//!    ký, tài khoản/nguồn/đích/ảnh chụp của token hoàn tất, chuỗi
//!    exact khẳng định khóa tươi = biên nhận promote sao lưu, khóa
//!    khôi phục thu hồi chỉ đích máy chính), **trước** cửa sổ: lệch
//!    gắn kết báo lỗi gắn kết
//!    kể cả khi bằng chứng cũng đã quá hạn.
//! 6. Cửa sổ bằng chứng có cửa sổ (phê duyệt/khóa khôi phục/khẳng
//!    định khóa promote tươi trước, biên nhận sau, grant thu hồi;
//!    token hoàn tất không cửa sổ vì mint +
//!    tiêu hao cùng giao dịch): độ dài checked không vượt trần
//!    chính sách, `observed_at >= last_event_at` và
//!    `observed_at <= now < valid_until` (không dung sai đồng hồ).
//! 7. Thử lại exact nhận `AlreadyApplied`: không hiệu ứng, không
//!    tăng `generation`, chỉ sau ảnh chụp/chính sách/gắn kết/cửa sổ
//!    biên nhận tươi ở trên; không kiểm lại trạng thái đích/máy
//!    chính hay hạn promote.
//! 8. Điều kiện trạng thái của thao tác mới (ứng viên chưa từng có,
//!    thiết bị phê duyệt đang tin cậy, đích thu hồi `Active` và khác
//!    thiết bị trình, đích chuyển tồn tại `Active` không phải máy
//!    chính, máy chính cũ đúng trạng thái đường chuyển đòi, rồi hạn
//!    promote sao lưu D5 + độ tươi freshness chống rollback); riêng
//!    đăng ký, sau ứng
//!    viên mới + phê duyệt máy chính `Active` là kiểm pending khớp
//!    exact + còn hạn, rồi trần 10 `Active`, rồi tần suất cửa sổ
//!    trượt (exact-retry ở bước 7 không bị kiểm lại pending/trần/
//!    tần suất, không cảnh báo lại), rồi tăng `generation` checked
//!    (tràn là `Overflow`, không đổi trạng thái). Begin/hủy pending
//!    theo cùng khung 1/3/4/5/6 (đồng hồ, ảnh chụp + hạn chế,
//!    chính sách, gắn kết khẳng định, cửa sổ) rồi kiểm slot/ứng
//!    viên/actor như đoạn pending; riêng begin, sau slot (thử lại
//!    exact/xung đột/hết hạn/tiêu hao/hủy/`PendingAlreadyExists`)
//!    và ứng viên chưa đăng ký là trần begin 5/giờ + 10/ngày, rồi
//!    mới tràn `generation`/hạn và mutate kèm ghi mốc begin; thử
//!    lại exact begin/hủy nhận `AlreadyPending`/`AlreadyApplied`
//!    sau bằng chứng tươi, không tăng `generation`, không tính
//!    vào trần begin.
//!
//! Bằng chứng tiêu hao theo giá trị kể cả khi bị từ chối: không trình
//! lại cho đích/thao tác khác; thử lại phải xác minh tươi.
//!
//! # Idempotency và tiêu hao định danh
//!
//! Thao tác cuối đã ghi mang fingerprint đóng mọi trục (loại thao
//! tác, ứng viên/đích, phương thức, thiết bị phê duyệt/trình grant,
//! máy nguồn/đích, đường chuyển, ảnh chụp két, trục chuỗi khôi phục
//! sao lưu), kết cục, mốc ghi và
//! con trỏ máy chính kết quả. Thử lại exact ngay sau thao tác cuối
//! nhận `AlreadyApplied` như trên; tầng gọi vẫn khử trùng lặp
//! **vĩnh viễn** theo khóa `(account_id, operation UUID)` (A-B-A:
//! định danh cũ không còn là thao tác cuối bị sổ tầng gọi chặn
//! trước khi mint bằng chứng). Cùng một tài khoản, một UUID không
//! tái dùng giữa [`DeviceOperationId`],
//! [`crate::ids::EmailChangeOperationId`],
//! [`crate::ids::MembershipOperationId`],
//! [`crate::ids::CloudConnectionOperationId`],
//! [`crate::ids::AccountClosureOperationId`],
//! [`crate::ids::VaultBackupOperationId`],
//! [`crate::ids::VaultTransferOperationId`] và
//! [`SensitiveOperationId`] cho thao tác khác: cặp UUID trùng nhau
//! có chủ đích của **cùng một** thao tác (thu hồi ở đây, khởi tạo
//! chuyển két + khởi tạo promote ở [`crate::vault_transfer`],
//! khởi tạo/áp dụng đổi email, thu hồi thành viên, ngắt kết nối
//! cloud, tắt sao lưu) là
//! một mục sổ duy nhất, còn
//! mọi tái dùng xuyên loại khác bị chặn như xung đột trước khi mint
//! bằng chứng. Với thu hồi, tầng gọi tiêu hao
//! [`SensitiveOperationId`] lần đầu nguyên tử cùng giao dịch/CAS với
//! bản ghi + audit + outbox hiệu ứng; promote hiệu lực chuyển
//! trực tiếp không tiêu hao định danh nhạy cảm (grant đã tiêu thụ
//! lúc khởi tạo chuyển két + khởi tạo promote). Ngoại lệ tiêu hao
//! thứ hai
//! (ngoài ngoại lệ đổi email, ngoại lệ thứ ba thu hồi thành viên,
//! ngoại lệ thứ tư ngắt kết nối cloud, ngoại lệ thứ năm tắt sao
//! lưu két FR-13 [`crate::vault_backup`], ngoại lệ thứ sáu khởi
//! tạo chuyển két và ngoại lệ thứ bảy khởi tạo promote FR-02a
//! [`crate::vault_transfer`], bản đầy đủ ở
//! [`crate::sensitive_action`]) là thử lại thu
//! hồi exact còn là
//! thao tác cuối, fingerprint exact, trình grant tươi cùng UUID:
//! nhận `AlreadyApplied`, không tiêu hao lại, không hiệu ứng mới,
//! sổ khử trùng lặp không coi lượt exact này là xung đột. Thử lại
//! promote chuyển máy chính trực tiếp không trình grant (chỉ biên
//! nhận `ExactRetry` tươi) nên không phải ngoại lệ tiêu hao; đăng ký và
//! chuyển máy chính từ bản sao lưu không dùng
//! [`SensitiveOperationId`] chút nào (bằng chứng của chúng gắn
//! [`DeviceOperationId`], nhưng UUID đó vẫn chiếm khóa khử trùng
//! lặp của tài khoản như trên). Bị từ chối không tiêu hao định
//! danh thao tác nhưng bằng chứng đã trình bị cháy; thử lại tươi
//! cùng UUID được.
//!
//! # Hiệu ứng đóng, thứ tự cố định
//!
//! - Begin pending: đúng một hiệu ứng thông báo pending bắt đầu.
//! - Hủy pending: đúng một hiệu ứng thông báo pending bị hủy,
//!   mang lớp actor hủy. Pending hết hạn theo đồng hồ không phát
//!   hiệu ứng/thông báo nào.
//! - Đăng ký: audit `DeviceEnrolled { method }`, cấp khóa thiết bị,
//!   thông báo đã đăng ký, và khi số đếm cửa sổ sau đăng ký bằng
//!   đúng ngưỡng cảnh báo thì thêm cuối cảnh báo tần suất đăng ký
//!   (email + push máy chính phía tầng gọi; máy chính đã thu hồi
//!   chỉ email).
//! - Thu hồi: audit `DeviceRevoked { was_primary }`, vô hiệu phiên
//!   của thiết bị, vô hiệu lease/cache của thiết bị, xoay epoch các
//!   space tài khoản là thành viên, vô hiệu chuyển két đang chờ tới
//!   thiết bị, (chỉ máy chính: yêu cầu xóa két ở lần kết nối kế
//!   tiếp), thông báo đã thu hồi.
//! - Chuyển máy chính: audit `PrimaryTransferred { path }`, (máy cũ
//!   còn `Active`: yêu cầu xóa két ở lần kết nối kế tiếp), thông báo
//!   đã chuyển máy chính. Không xoay epoch/hủy phiên khi chuyển.
//!
//! Rủi ro tồn dư **Low**: danh sách hiệu ứng thu hồi không có hiệu
//! ứng vô hiệu grant nhạy cảm §4.4 đã mint cho thiết bị bị thu hồi,
//! nên domain tự nó không thu hồi được một grant đã mint mà chưa
//! tiêu hao. Giảm nhẹ nằm ở hợp đồng phía tầng gọi: grant chỉ được
//! mint và tiêu hao trong cùng giao dịch với thao tác nó cấp quyền
//! (xem [`crate::sensitive_action`]), không mint trước hay giữ grant
//! qua request/giao dịch khác — khi đó không grant nào sống qua giao
//! dịch thu hồi để trình sau, còn mint mới sau thu hồi bị độ tin cậy
//! `Revoked` chặn ở cổng §4.4. Mint trước/giữ grant qua giao dịch là
//! vi phạm hợp đồng đó và nằm ngoài giảm nhẹ này.
//!
//! Hiệu ứng là yêu cầu thực thi đúng một lần của tầng gọi trong cùng
//! giao dịch/CAS `generation` với bản ghi.
//! [`DeviceRegistryEffect::RequireVaultWipeOnNextConnect`] là ngoại
//! lệ về vòng đời thực thi: nó là cờ bền vững lưu cùng giao dịch đó,
//! phải giao cho thiết bị ở lần kết nối kế tiếp **kể cả khi phiên
//! của thiết bị đã bị vô hiệu** (thu hồi máy chính/máy chính cũ bị
//! hạ vai), và chỉ được xóa sau khi thiết bị xác nhận đã xóa két
//! (ack wipe, cơ chế G2 chưa chốt) — vô hiệu phiên không được nuốt
//! mất cờ này, và chưa có ack thì không báo đã xóa. Trong các hiệu
//! ứng thông báo, `device_id`/`candidate_device_id` (và cặp
//! `from`/`to` khi chuyển máy chính) là **chủ thể của sự kiện,
//! không phải người nhận**: bảng người nhận năm kind thiết bị
//! (pending bắt đầu/hủy, đã đăng ký, đã thu hồi, đã chuyển máy
//! chính) đã đóng ở
//! [`AccountDeviceRegistry::device_enrollment_notification_recipients`],
//! [`AccountDeviceRegistry::device_revoked_notification_recipients`]
//! và
//! [`AccountDeviceRegistry::primary_transferred_notification_recipients`]
//! — push mọi thiết bị `Active` của đúng tài khoản trừ chủ thể
//! (chuyển máy chính trừ cả máy cũ lẫn máy mới) + đúng một email
//! hiện tại, chốt sau mutation cùng giao dịch, đóng băng tại sự
//! kiện, không suy lại lúc gửi, không nhúng danh sách vào hiệu
//! ứng. Chủ thể không bao giờ nhận push của chính sự kiện đó:
//! máy bị thu hồi không được báo trước qua kênh push (phiên/token
//! của nó đang bị vô hiệu; nó biết qua lần kết nối kế tiếp/yêu
//! cầu xóa két), máy chính cũ còn `Active` thành phụ không được
//! báo trước việc hạ vai + xóa két đang chờ qua push (chống máy
//! cũ đã bị chiếm dùng cảnh báo để tẩu tán trước khi xóa), máy
//! chính mới là phía tham gia chuyển/khôi phục nên push cho nó
//! không thêm giá trị nhân chứng; nhân chứng độc lập là các máy
//! `Active` còn lại + email hiện tại. Actor thu hồi không bị
//! loại; không còn máy `Active` nào ngoài chủ thể thì chỉ email,
//! không chặn thu hồi/chuyển máy chính. Cấp khóa thiết bị khi
//! đăng ký ([`DeviceRegistryEffect::ProvisionDeviceKeys`]) chỉ cấp
//! khóa thiết bị cho máy phụ: **không** cấp khóa két/VMK, máy phụ
//! không nhận nội dung két.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của tài
//! khoản, họ `Device` (`Enroll`/`Revoke` cặp `RevokeDevice`/
//! `Promote`) — tra trước thao tác, ghi sau kết cục đã ghi trong
//! cùng giao dịch; ngoại lệ thu hồi exact trình grant tươi nhận
//! `ExactRetry` từ sổ, không ghi lại. Module này không đổi hành
//! vi/API vì đích đó.
//!
//! Đích tiêu thụ chỉ thị thiết bị: hiệu ứng
//! [`DeviceRegistryEffect::RequireVaultWipeOnNextConnect`] ghi vào
//! sổ [`crate::device_directive::DeviceDirectiveLedger`] của tài
//! khoản trong cùng giao dịch phát hiệu ứng (nguyên nhân
//! `PrimaryRevoked` khi thu hồi máy chính, `FormerPrimaryDemoted`
//! khi máy chính cũ bị hạ vai sau chuyển máy chính); sổ đó sở hữu
//! giao lúc kết nối kế tiếp kể cả khi phiên đã vô hiệu và ack đã
//! xóa két, chưa ack không báo đã xóa. Module này không đổi hành
//! vi/API vì đích đó.
//!
//! # Bất biến phía tầng gọi
//!
//! - [`DeviceId`] sinh bằng CSPRNG, duy nhất toàn cục, gắn danh tính
//!   khóa thiết bị trong CSDL; không nhận định danh/khóa thiết bị từ
//!   request, không tái dùng định danh đã thu hồi/đã dùng. Ứng viên
//!   đăng ký là định danh server đã cấp cho lần đăng ký đó sau khi
//!   xác minh khóa thiết bị (G2), không phải chuỗi máy khách tự khai.
//! - [`AccountDeviceRegistry::create`] chỉ gọi trong giao dịch
//!   nguyên tử tạo tài khoản + két (FR-01) với thiết bị đầu tiên;
//!   không tạo sổ rỗng, không bootstrap sổ bằng OTP/passkey.
//! - Ảnh chụp, `now` và mọi khẳng định suy từ CSDL/server trong cùng
//!   giao dịch/CAS `generation` với hiệu ứng; aggregate/bản ghi
//!   không `Clone`/cache qua request, dựng lại bằng
//!   [`AccountDeviceRegistry::rehydrate`] đối chiếu hàng rào kỳ vọng
//!   độc lập. `trust_state` là đường duy nhất lấy độ tin cậy thiết
//!   bị cho cổng §4.4/cổng quyền khác; phiên chỉ-OTP không bao giờ
//!   ánh xạ thành thiết bị tin cậy/máy chính.
//! - [`PendingDeviceEnrollmentId`] sinh bằng CSPRNG, khử trùng lặp
//!   vĩnh viễn theo tài khoản ở tầng gọi (G1): định danh đã tiêu
//!   hao/hủy/hết hạn không tái dùng cho pending khác; digest
//!   fingerprint/nền tảng do server tính từ khóa công khai/nền tảng
//!   đã chuẩn hóa (G2), domain chỉ đối chiếu exact. Trần begin
//!   thành công theo tài khoản (5/giờ, 10/ngày) domain tự chặn;
//!   rate-limit endpoint theo IP/session + mint khẳng định yêu
//!   cầu pending bắt buộc trước G4 (G1/G4; mỗi vòng hủy→begin
//!   thành công phát thông báo tới mọi máy `Active` + email, tổng
//!   sự kiện thông báo ba kind tối đa 11/giờ + 21/ngày và lượt gửi
//!   tới người nhận tối đa 121/giờ + 231/ngày như đoạn pending
//!   trên, không phải 10/20 sự kiện),
//!   đăng ký/thu hồi/chuyển máy chính
//!   và nộp bằng chứng; cảnh báo chủ tài khoản khi bị từ chối trên máy lạ
//!   thuộc tầng gọi. Cấm đưa `Display`/`Debug` của lỗi/bằng chứng/
//!   aggregate/bản ghi ra API hay log (đã che); ra ngoài chỉ
//!   [`DeviceRegistryError::public_code`] generic duy nhất, không lộ
//!   thiết bị có tồn tại/đã thu hồi/là máy chính hay không.
//! - Chỉ mint khẳng định `from_server_verification` sau xác minh
//!   thật ở server (khẳng định thiết bị phê duyệt, khóa khôi phục,
//!   khẳng định khóa promote tươi đúng loại đã khôi phục trên máy
//!   đích tin cậy, biên nhận nhận két quarantine đã kiểm toàn vẹn
//!   chuỗi D5 — cơ chế G2); ba trục freshness promote mint từ
//!   [`crate::vault_backup::AccountVaultBackup::restore_promotion_freshness`]
//!   trên aggregate sao lưu **cùng giao dịch promote**, không chép
//!   từ request/biên nhận cũ; `observed_at` là giờ server xác minh;
//!   không bí mật nào chạm domain/log. Quan hệ [`VaultSnapshotId`]
//!   với manifest/phiên bản két chưa chốt (G2): tầng gọi phải gắn
//!   biên nhận với đúng ảnh chụp/sequence/begin/complete/digest/mốc
//!   hoàn tất máy đích đã nhận và kiểm toàn vẹn trước khi mint, chỉ
//!   kích hoạt két sau promote thành công, không promote thì xóa bản
//!   quarantine.
//! - Trần cửa sổ khẳng định do tầng cấu hình truyền bị chặn trên
//!   [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`] 300 giây đã
//!   chốt CTO (xem [`DeviceRegistryPolicy`]). Grant thu hồi §4.4
//!   qua trần [`crate::sensitive_action::SensitiveActionPolicy`]
//!   lúc mint rồi bị aggregate kiểm lại theo trần
//!   [`DeviceRegistryPolicy`] này, nên trần hiệu dụng cho grant
//!   thu hồi là trần nhỏ hơn trong hai trần. Grant `TransferVault`
//!   không trình ở đây: nó tiêu thụ lúc khởi tạo chuyển két và bị
//!   kiểm lại theo trần
//!   [`crate::vault_transfer::VaultTransferPolicy`]. Khẳng định
//!   phê duyệt/khóa khôi phục/biên nhận chỉ theo trần sổ này;
//!   token hoàn tất không cửa sổ.
//!
//! # Điểm chờ Smith, đóng fail-closed
//!
//! Cổng máy phụ/mật khẩu promote/thu hồi khóa khôi phục D1–D7 đã chốt
//! CTO, không còn chờ Smith: promote sao lưu khi máy chính cũ còn
//! hoạt động bị chặn, mật khẩu két chỉ restore+promote trên máy phụ
//! tin cậy khi máy chính cũ `Revoked`, khóa khôi phục chỉ thu hồi
//! máy chính từ máy tin cậy khác đích, mất máy duy nhất chỉ-có-mật-
//! khẩu và máy chưa tin cậy fail-closed. Còn đóng fail-closed chờ
//! chốt khác: thu hồi máy chính để tài khoản không máy chính hoạt
//! động (không tự nâng phụ), tự thu hồi bị chặn, worker giao thông
//! báo, xử lý cấp khóa thiết bị thất bại, đóng tài khoản với sổ
//! thiết bị, quan hệ `VaultSnapshotId`/manifest (G2), cơ chế ack xóa
//! két (G2); hai trần cửa sổ
//! ([`DeviceRegistryPolicy`]/[`crate::sensitive_action::SensitiveActionPolicy`])
//! đã chốt CTO 300 giây, không `Default` — domain không tự nới các
//! đường đóng trên.
//!
//! ```compile_fail
//! use duovault_domain::device_registry::AccountDeviceRegistry;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountDeviceRegistry>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::AccountDeviceRegistry;
//! let _registry = AccountDeviceRegistry::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::DeviceRegistryPolicy;
//! let _policy = DeviceRegistryPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VerifiedPrimaryDeviceApprovalAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedPrimaryDeviceApprovalAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VerifiedRecoveryKeyEnrollmentAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedRecoveryKeyEnrollmentAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VerifiedPendingDeviceRequestAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedPendingDeviceRequestAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VerifiedPendingDeviceCancellationAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedPendingDeviceCancellationAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VerifiedRecoveryKeyEnrollmentAssertion;
//! let _evidence = VerifiedRecoveryKeyEnrollmentAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VerifiedBackupRestorePromotionAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedBackupRestorePromotionAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VerifiedBackupRestorePromotionAssertion;
//! let _assertion = VerifiedBackupRestorePromotionAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VerifiedVaultReceiptAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedVaultReceiptAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::{EnrollmentEvidence, PromotionEvidence};
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<EnrollmentEvidence>();
//! needs_clone::<PromotionEvidence>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VaultTransferCompletion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VaultTransferCompletion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VaultTransferCompletion;
//! let _token = VaultTransferCompletion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::PromotionEvidence;
//! fn direct_variant() {
//!     let _ = PromotionEvidence::CompletedDirectTransfer {
//!         completion: todo!(),
//!     };
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::AccountDeviceRegistry;
//! fn promote_token_internal(registry: &mut AccountDeviceRegistry) {
//!     let _ = registry.promote_primary_internal(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::InternalPromotionEvidence;
//! fn internal_evidence(_evidence: InternalPromotionEvidence) {}
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::AccountDeviceRegistryRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountDeviceRegistryRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::{
//!     VerifiedRecoveryKeyEnrollmentAssertion, VerifiedBackupRestorePromotionAssertion,
//! };
//! fn takes_promotion(_assertion: VerifiedBackupRestorePromotionAssertion) {}
//! fn check(assertion: VerifiedRecoveryKeyEnrollmentAssertion) {
//!     takes_promotion(assertion);
//! }
//! ```
//!
//! # Tripwire visibility mint plain đã thu hẹp (seal plain bind phiên)
//!
//! Sáu bản plain `from_server_verification` (không bind phiên) của
//! `VerifiedPendingDeviceRequestAssertion`,
//! `VerifiedPendingDeviceCancellationAssertion`,
//! `VerifiedPrimaryDeviceApprovalAssertion`,
//! `VerifiedRecoveryKeyEnrollmentAssertion`,
//! `VerifiedBackupRestorePromotionAssertion` và
//! `VerifiedVaultReceiptAssertion` đã thu xuống `pub(crate)`:
//! caller hợp lệ ngoài crate hiện không có (production app chưa
//! wiring cả plain lẫn `_with_session`; app test negative fixture
//! nay bind phiên khác hẳn scope qua `_with_session`), chỉ nội bộ
//! domain (gồm domain test) gọi. Ngoài crate chỉ còn biến thể
//! `from_server_verification_with_session` tương ứng còn `pub`.
//! Không blanket-seal, không feature/re-export mở lại, không đổi
//! chữ ký/body/`Option<GrantSessionBinding>`. Mỗi block
//! `compile_fail` dưới đây là một path-expression đúng tên hàm đó
//! từ crate ngoài (doctest là external crate nên bắt visibility):
//! nếu mutation mở lại `pub`, path resolve được và block biên dịch
//! thành công, doctest `compile_fail` sẽ đỏ. Disclaimer blindness
//! trung thực: doctest không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng không gọi được
//! từ ngoài đều xanh như nhau, không pin mức visibility nội bộ;
//! tripwire không chặn rename/tên khác, `From`/free function/trait
//! method/wrapper/re-export ở nơi khác, và không chứng minh không
//! còn đường forge/mint nào khác. Mức thu hẹp dựa vào visibility +
//! review + grep inventory, không dựa riêng doctest. Re-widen
//! protocol: chỉ mở lại `pub` khi adapter wiring thật có caller
//! hợp lệ ngoài crate, ghi rõ caller/lý do trong residual doc,
//! gỡ/điều chỉnh tripwire tương ứng trong cùng thay đổi và
//! cross-review; không mở vì tiện test/fixture.
//!
//! Residual trung thực: seal plain **không** giảm bề mặt forge —
//! `_with_session` còn `pub` và
//! `GrantSessionBinding::from_server_session` còn `pub` (chỉ chặn
//! nil) nên caller ngoài crate vẫn mint bind phiên tùy ý được;
//! giá trị là forcing-function compile (cho sáu khẳng định này,
//! code ngoài crate không còn đường mint không-bind, phải nêu
//! phiên tường minh) + registry inventory, không claim đóng
//! mint/forge. Aggregate `AccountDeviceRegistry` `pub` không
//! enforce trục phiên — enforce bind ở endpoint/store tầng app,
//! mint đúng phiên là kỷ luật call-site.
//!
//! ```compile_fail
//! let _ = duovault_domain::device_registry::VerifiedPendingDeviceRequestAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::device_registry::VerifiedPendingDeviceCancellationAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::device_registry::VerifiedPrimaryDeviceApprovalAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::device_registry::VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::device_registry::VerifiedBackupRestorePromotionAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::device_registry::VerifiedVaultReceiptAssertion::from_server_verification;
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{
    AccountId, DeviceId, DeviceOperationId, PendingDeviceEnrollmentId, VaultBackupOperationId,
    VaultSnapshotId, VaultTransferId,
};
use crate::invite::UnixSeconds;
use crate::lease::AccountState;
use crate::sensitive_action::{
    AccountRestriction, DeviceTrustState, GrantSessionBinding, ReauthenticationMethod,
    SensitiveAction, SensitiveActionDenial, SensitiveActionGrant, check_restriction_at_consume,
};

const PUBLIC_CODE: &str = "device_registry.not_available";

/// Chính sách cửa sổ khẳng định do tầng gọi truyền tường minh: trần
/// độ dài cửa sổ (giây) của mọi bằng chứng trình cho sổ (phê duyệt,
/// khóa khôi phục, biên nhận nhận két, grant thu hồi §4.4; token
/// hoàn tất chuyển két không cửa sổ) — trường dùng chung lấy trần
/// nhỏ hơn, đã chốt [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`]
/// 300 giây (CTO-AUTH-01, CTO bổ sung; constructor
/// `DeviceRegistryPolicy::cto()`), không `Default`. Mọi thao tác
/// kiểm `1..=300` (`validate`), phủ struct-literal/gán lại trường
/// `pub`/thử lại exact. Trần này phối hợp với trần
/// [`crate::sensitive_action::SensitiveActionPolicy`]: cửa sổ grant
/// thu hồi §4.4 phải qua cả hai (mint theo trần §4.4, aggregate kiểm
/// lại theo trần này) nên trần hiệu dụng cho grant thu hồi là trần
/// nhỏ hơn; grant `TransferVault` kiểm ở [`crate::vault_transfer`]
/// theo trần nhỏ hơn của nó (không quá 300).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceRegistryPolicy {
    pub max_assertion_window_secs: i64,
}

impl DeviceRegistryPolicy {
    fn validate(self) -> Result<(), DeviceRegistryError> {
        if self.max_assertion_window_secs <= 0
            || self.max_assertion_window_secs > crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS
        {
            return Err(DeviceRegistryError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trạng thái một mục thiết bị trong sổ. `Revoked` là terminal: không
/// hồi sinh, định danh không tái dùng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceStatus {
    Active,
    Revoked,
}

/// Một mục thiết bị trong sổ. Vai (máy chính/phụ) không lưu ở đây:
/// suy từ con trỏ máy chính của aggregate. Trường công khai để tầng
/// gọi dựng bản ghi từ CSDL; tính nhất quán kiểm ở
/// [`AccountDeviceRegistry::rehydrate`]. `Debug` đã che để không lộ
/// định danh qua log.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceEntry {
    pub device_id: DeviceId,
    pub status: DeviceStatus,
    pub enrolled_at: UnixSeconds,
    /// Mốc thu hồi; `Some` đúng khi `status` là `Revoked`.
    pub revoked_at: Option<UnixSeconds>,
}

/// Ảnh chụp thẩm quyền tại thời điểm xét, do server suy độc lập từ
/// hàng tài khoản/CSDL trong cùng giao dịch/CAS; không trường nào lấy
/// từ request hay chép từ bản ghi sổ. Tài khoản/con trỏ máy chính
/// lệch sổ là `SnapshotMismatch` fail-closed thay vì lấy phía thấp
/// hơn; hạn chế suy từ aggregate đổi email (FR-02b) + aggregate
/// khóa tài khoản (trục kép), không từ sổ này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceRegistrySnapshot {
    pub account_id: AccountId,
    pub account_state: AccountState,
    pub restriction: AccountRestriction,
    pub primary_device_id: DeviceId,
}

/// Cách một thiết bị được đăng ký tin cậy (FR-02). OTP/passkey cố ý
/// không có biến thể: chúng không bao giờ đăng ký được thiết bị.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnrollmentMethod {
    /// Phê duyệt của máy chính đang hoạt động khác ứng viên, kèm
    /// grant §4.4 `AddDevice` reauth trên đúng máy chính đó.
    PrimaryDeviceApproval,
    /// Khóa khôi phục, kể cả khi vẫn còn thiết bị tin cậy.
    RecoveryKey,
}

/// Đường chuyển vai máy chính (FR-02a).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrimaryTransferPath {
    /// Chuyển két trực tiếp từ máy chính đang hoạt động (cục bộ/relay).
    DirectTransfer,
    /// Khôi phục két từ bản sao lưu; chỉ khi máy chính cũ đã bị thu
    /// hồi (CTO D1, còn hoạt động là `PrimaryStillActive`).
    BackupRestore,
}

/// Gắn kết mờ của một pending đăng ký thiết bị: digest fingerprint
/// khóa công khai thiết bị mới + digest nền tảng (hệ điều hành/
/// model/phiên bản app đã chuẩn hóa), kèm phiên bản digest. Cả hai
/// digest do **server tính** (chuẩn hóa + thuật toán chốt G2/G1);
/// domain **không chọn thuật toán**, không tính lại, không lưu khóa
/// công khai hay chuỗi nền tảng — chỉ kiểm `digest_version == 1`,
/// mọi digest khác 0 và đối chiếu exact giữa begin, bằng chứng
/// đăng ký và fingerprint thao tác đã ghi. Lệch bất kỳ trục nào lúc
/// đăng ký là từ chối không tiêu hao pending. `Debug` đã che digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PendingDeviceBinding {
    pub fingerprint_digest: [u8; 32],
    pub platform_digest: [u8; 32],
    pub digest_version: u16,
}

impl PendingDeviceBinding {
    /// Phiên bản digest duy nhất domain chấp nhận hiện tại.
    pub const SUPPORTED_DIGEST_VERSION: u16 = 1;

    const fn is_valid(self) -> bool {
        self.digest_version == Self::SUPPORTED_DIGEST_VERSION
            && !is_zero_digest(&self.fingerprint_digest)
            && !is_zero_digest(&self.platform_digest)
    }
}

const fn is_zero_digest(digest: &[u8; 32]) -> bool {
    let mut index = 0;
    while index < digest.len() {
        if digest[index] != 0 {
            return false;
        }
        index += 1;
    }
    true
}

/// Trần policy `u32` sang `usize` để so với số đếm: bão hòa
/// `usize::MAX` khi không vừa (nền tảng hẹp hơn 32-bit), giữ
/// nguyên ngữ nghĩa `try_from(..).unwrap_or(usize::MAX)` tại
/// mọi điểm dùng trần begin pending.
fn policy_count(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Trạng thái slot pending đăng ký thiết bị. `Consumed`/`Cancelled`
/// là terminal: slot giữ nguyên tới begin định danh mới thay thế.
/// Hết hạn không phải trạng thái lưu: suy theo đồng hồ, `Pending`
/// với `now >= expires_at` là hết hạn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PendingDeviceStatus {
    Pending,
    Consumed,
    Cancelled,
}

/// Slot pending đăng ký thiết bị duy nhất của tài khoản. Trường công
/// khai để tầng gọi dựng bản ghi từ CSDL; tính nhất quán kiểm ở
/// [`AccountDeviceRegistry::rehydrate`]. `expires_at` luôn bằng
/// `created_at + PENDING_DEVICE_TTL_SECS` (nửa mở); `terminal_at`
/// là mốc tiêu hao/hủy (`Some` đúng khi terminal, thuộc
/// `[created_at, expires_at)`); `cancelled_by_device_id` chỉ `Some`
/// khi `Cancelled` (máy chính `Active` lúc hủy hoặc chính ứng
/// viên). `Debug` đã che để không lộ định danh/digest qua log.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PendingDeviceEnrollment {
    pub pending_id: PendingDeviceEnrollmentId,
    pub candidate_device_id: DeviceId,
    pub binding: PendingDeviceBinding,
    pub status: PendingDeviceStatus,
    pub created_at: UnixSeconds,
    pub expires_at: UnixSeconds,
    pub terminal_at: Option<UnixSeconds>,
    pub cancelled_by_device_id: Option<DeviceId>,
}

/// Lớp actor đã hủy pending, đóng đúng hai lớp được hủy: chính
/// ứng viên tự rút, hoặc máy chính `Active` hiện tại hủy. Không
/// mang định danh thiết bị: thông báo hủy chỉ cần lớp này, định
/// danh actor không vào hiệu ứng/kind thông báo/payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PendingDeviceCanceller {
    Candidate,
    Primary,
}

/// Một người nhận trong bảng người nhận đóng của năm kind thông
/// báo thiết bị (pending bắt đầu, pending bị hủy, đã đăng ký —
/// AC-28 — đã thu hồi, đã chuyển máy chính), ảnh chụp tại sự
/// kiện: push tới đúng thiết bị `Active` này của tài khoản, hoặc
/// đúng một danh tính email **hiện tại** của tài khoản (tầng gọi
/// phân giải danh tính hiện tại trong cùng giao dịch sự kiện;
/// domain không giữ địa chỉ/danh tính email). Chủ thể của sự
/// kiện (ứng viên, thiết bị vừa đăng ký/bị thu hồi, cả máy chính
/// cũ lẫn máy chính mới khi chuyển) không bao giờ là người nhận
/// push của chính sự kiện đó, kể cả khi chủ thể vẫn/còn `Active`
/// sau sự kiện. `Debug` đã che để không lộ định danh.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DeviceNotificationRecipient {
    PushDevice { device_id: DeviceId },
    CurrentEmailIdentity,
}

/// Kết cục begin/hủy pending. `AlreadyPending` là thử lại exact
/// begin còn hạn (không gia hạn, không tăng `generation`, không
/// hiệu ứng); `AlreadyApplied` là thử lại exact hủy cùng actor
/// (không hiệu ứng). Begin/hủy thành công phát đúng một hiệu ứng
/// thông báo pending; người nhận chốt theo
/// [`AccountDeviceRegistry::device_enrollment_notification_recipients`]
/// gọi sau mutation trong cùng giao dịch `Applied`.
#[derive(Clone, PartialEq, Eq)]
pub enum PendingDeviceOutcome {
    PendingCreated { effects: Vec<DeviceRegistryEffect> },
    AlreadyPending,
    PendingCancelled { effects: Vec<DeviceRegistryEffect> },
    AlreadyApplied,
}

/// Khẳng định yêu cầu **bắt đầu pending** đăng ký thiết bị đã được
/// **server xác minh**, gắn chặt tài khoản/pending/ứng viên/gắn kết
/// digest trong cửa sổ `observed_at <= now < valid_until`. Server
/// chỉ mint sau khi cấp định danh ứng viên + pending và tính digest
/// fingerprint/nền tảng từ khóa công khai/nền tảng thiết bị mới đã
/// xác minh (G2/G1); domain kiểm gắn kết, digest hợp lệ, cửa sổ,
/// slot và ứng viên chưa từng có trong sổ — begin không đòi máy
/// chính `Active`, không kiểm trần 10/tần suất 3, không giữ chỗ;
/// begin thành công vẫn bị trần begin theo tài khoản 5/giờ +
/// 10/ngày (hằng đóng CTO-DEVICE-01).
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã
/// che; ngoài crate chỉ dựng qua
/// `from_server_verification_with_session` (bind exact phiên
/// trình diện — endpoint sổ thiết bị bắt buộc đường này), bản
/// plain `from_server_verification` (không bind phiên) là
/// `pub(crate)` nội bộ/domain test.
/// Khẳng định tiêu hao theo giá trị khi trình, kể cả khi bị từ chối.
pub struct VerifiedPendingDeviceRequestAssertion {
    account_id: AccountId,
    pending_id: PendingDeviceEnrollmentId,
    candidate_device_id: DeviceId,
    binding: PendingDeviceBinding,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedPendingDeviceRequestAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** yêu cầu
    /// pending của đúng ứng viên + digest (cơ chế G2/G1; khóa công
    /// khai/chuỗi nền tảng không chạm domain/log). Đây là khẳng định
    /// của tầng gọi, không phải kiểm chứng của domain: chỉ gọi sau
    /// xác minh thật ở server, `observed_at` là giờ server xác minh,
    /// không bao giờ từ cờ/bool máy khách, OTP hay passkey. Rủi ro
    /// tồn dư: domain không tự thẩm định được khóa/nền tảng thiết bị
    /// mới; tầng gọi mint sai là pending giả — aggregate chỉ kiểm
    /// gắn kết, digest hợp lệ, cửa sổ, slot một-active và ứng viên
    /// mới, còn đăng ký vẫn đòi phê duyệt máy chính/khóa khôi phục
    /// khớp exact pending này.
    #[must_use]
    #[allow(dead_code)] // plain không bind phiên đã seal pub(crate), chỉ domain test/nội bộ gọi; ngoài crate dùng _with_session, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        pending_id: PendingDeviceEnrollmentId,
        candidate_device_id: DeviceId,
        binding: PendingDeviceBinding,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self::from_parts(
            account_id,
            pending_id,
            candidate_device_id,
            binding,
            observed_at,
            valid_until,
            None,
        )
    }

    /// Như `Self::from_server_verification` nhưng bind exact phiên
    /// đăng nhập sẽ trình diện bằng chứng: endpoint sổ thiết bị bắt
    /// buộc bind này (không bind/lệch phiên là lỗi generic duy
    /// nhất, fail-closed trước mọi ghi nhận định danh). Chỉ mint
    /// sau verify thật trong chính phiên đó, sau khi phiên đã
    /// register; domain aggregate không enforce trục phiên.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification_with_session(
        account_id: AccountId,
        pending_id: PendingDeviceEnrollmentId,
        candidate_device_id: DeviceId,
        binding: PendingDeviceBinding,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            pending_id,
            candidate_device_id,
            binding,
            observed_at,
            valid_until,
            Some(session_binding),
        )
    }

    /// Bằng chứng có bind exact phiên `expected` hay không:
    /// không bind là `false` với mọi phiên.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(&expected)
    }

    #[allow(clippy::too_many_arguments)]
    const fn from_parts(
        account_id: AccountId,
        pending_id: PendingDeviceEnrollmentId,
        candidate_device_id: DeviceId,
        binding: PendingDeviceBinding,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            pending_id,
            candidate_device_id,
            binding,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn pending_id(&self) -> PendingDeviceEnrollmentId {
        self.pending_id
    }

    #[must_use]
    pub const fn candidate_device_id(&self) -> DeviceId {
        self.candidate_device_id
    }

    #[must_use]
    pub const fn binding(&self) -> PendingDeviceBinding {
        self.binding
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }
}

/// Khẳng định yêu cầu **hủy pending** đăng ký thiết bị đã được
/// **server xác minh**, gắn chặt tài khoản/pending/thiết bị hủy
/// trong cửa sổ quan sát. Chỉ máy chính `Active` hiện tại hoặc
/// chính ứng viên hủy được — aggregate kiểm lại actor trong sổ,
/// không tin khẳng định mù quáng; hạn chế chờ đổi email vẫn cho hủy
/// (phòng thủ). Trường riêng tư, không `Clone`, `Debug` đã che,
/// tiêu hao theo giá trị kể cả khi bị từ chối. Ngoài crate chỉ
/// dựng qua `from_server_verification_with_session` (bind exact
/// phiên trình diện); bản plain `from_server_verification`
/// (không bind phiên) là `pub(crate)` nội bộ/domain test.
pub struct VerifiedPendingDeviceCancellationAssertion {
    account_id: AccountId,
    pending_id: PendingDeviceEnrollmentId,
    actor_device_id: DeviceId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedPendingDeviceCancellationAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** yêu cầu hủy
    /// pending của đúng thiết bị hủy (khẳng định thiết bị, cơ chế
    /// G2). Khẳng định của tầng gọi, không phải kiểm chứng của
    /// domain: cấm dựng từ cờ máy khách/OTP/passkey. Rủi ro tồn dư
    /// như
    /// `VerifiedPendingDeviceRequestAssertion::from_server_verification`:
    /// aggregate chỉ kiểm gắn kết, cửa sổ, slot khớp và actor là
    /// máy chính `Active` hiện tại hoặc chính ứng viên.
    #[must_use]
    #[allow(dead_code)] // plain không bind phiên đã seal pub(crate), chỉ domain test/nội bộ gọi; ngoài crate dùng _with_session, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        pending_id: PendingDeviceEnrollmentId,
        actor_device_id: DeviceId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self::from_parts(
            account_id,
            pending_id,
            actor_device_id,
            observed_at,
            valid_until,
            None,
        )
    }

    /// Như `Self::from_server_verification` nhưng bind exact phiên
    /// đăng nhập sẽ trình diện bằng chứng: endpoint sổ thiết bị bắt
    /// buộc bind này (không bind/lệch phiên là lỗi generic duy
    /// nhất, fail-closed trước mọi ghi nhận định danh). Chỉ mint
    /// sau verify thật trong chính phiên đó, sau khi phiên đã
    /// register; domain aggregate không enforce trục phiên.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification_with_session(
        account_id: AccountId,
        pending_id: PendingDeviceEnrollmentId,
        actor_device_id: DeviceId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            pending_id,
            actor_device_id,
            observed_at,
            valid_until,
            Some(session_binding),
        )
    }

    /// Bằng chứng có bind exact phiên `expected` hay không:
    /// không bind là `false` với mọi phiên.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(&expected)
    }

    #[allow(clippy::too_many_arguments)]
    const fn from_parts(
        account_id: AccountId,
        pending_id: PendingDeviceEnrollmentId,
        actor_device_id: DeviceId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            pending_id,
            actor_device_id,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn pending_id(&self) -> PendingDeviceEnrollmentId {
        self.pending_id
    }

    #[must_use]
    pub const fn actor_device_id(&self) -> DeviceId {
        self.actor_device_id
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }
}

/// Khẳng định phê duyệt đăng ký của **máy chính** đã được **server
/// xác minh**, gắn chặt tài khoản/thao tác/thiết bị phê duyệt/ứng
/// viên/pending + digest fingerprint/nền tảng trong cửa sổ
/// `observed_at <= now < valid_until`: pending phải khớp exact slot
/// đang chờ và còn hạn mới đăng ký được. Thiết bị phê
/// duyệt phải là con trỏ máy chính hiện tại, đang `Active` trong sổ
/// và khác ứng viên — aggregate kiểm lại cả ba, không tin khẳng định
/// mù quáng; thiết bị phụ phê duyệt là `ApproverNotPrimary`, máy
/// chính không `Active` là `ApproverNotTrusted`. Khẳng định đi kèm
/// grant §4.4 `AddDevice` trong
/// [`EnrollmentEvidence::PrimaryDeviceApproval`]: grant chứng minh
/// reauth mật khẩu két/sinh trắc tập hiện tại trên đúng máy chính
/// đó, khẳng định này chứng minh phê duyệt của máy chính.
///
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che;
/// ngoài crate chỉ dựng qua `from_server_verification_with_session`
/// (bind exact phiên trình diện — endpoint sổ thiết bị bắt buộc
/// đường này), bản plain `from_server_verification` (không bind
/// phiên) là `pub(crate)` nội bộ/domain test.
/// Khẳng định tiêu hao theo giá trị khi trình, kể cả khi bị từ chối.
pub struct VerifiedPrimaryDeviceApprovalAssertion {
    account_id: AccountId,
    operation_id: DeviceOperationId,
    approver_device_id: DeviceId,
    candidate_device_id: DeviceId,
    pending_id: PendingDeviceEnrollmentId,
    binding: PendingDeviceBinding,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedPrimaryDeviceApprovalAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** phê duyệt của
    /// máy chính (khẳng định thiết bị, cơ chế G2). Đây là
    /// khẳng định của tầng gọi, không phải kiểm chứng của domain: chỉ
    /// gọi sau xác minh thật ở server, `observed_at` là giờ server
    /// xác minh, không bao giờ từ cờ/bool máy khách, OTP hay passkey.
    /// Rủi ro tồn dư: domain không tự thẩm định được khẳng định thiết
    /// bị; tầng gọi mint sai là phê duyệt giả — aggregate chỉ kiểm
    /// gắn kết, máy chính phê duyệt đang `Active` trong sổ, grant
    /// `AddDevice` exact và cửa sổ.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // plain không bind phiên đã seal pub(crate), chỉ domain test/nội bộ gọi; ngoài crate dùng _with_session, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        approver_device_id: DeviceId,
        candidate_device_id: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        binding: PendingDeviceBinding,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self::from_parts(
            account_id,
            operation_id,
            approver_device_id,
            candidate_device_id,
            pending_id,
            binding,
            observed_at,
            valid_until,
            None,
        )
    }

    /// Như `Self::from_server_verification` nhưng bind exact phiên
    /// đăng nhập sẽ trình diện bằng chứng: endpoint sổ thiết bị bắt
    /// buộc bind này (không bind/lệch phiên là lỗi generic duy
    /// nhất, fail-closed trước mọi ghi nhận định danh). Chỉ mint
    /// sau verify thật trong chính phiên đó, sau khi phiên đã
    /// register; domain aggregate không enforce trục phiên.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification_with_session(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        approver_device_id: DeviceId,
        candidate_device_id: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        binding: PendingDeviceBinding,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            operation_id,
            approver_device_id,
            candidate_device_id,
            pending_id,
            binding,
            observed_at,
            valid_until,
            Some(session_binding),
        )
    }

    /// Bằng chứng có bind exact phiên `expected` hay không:
    /// không bind là `false` với mọi phiên.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(&expected)
    }

    #[allow(clippy::too_many_arguments)]
    const fn from_parts(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        approver_device_id: DeviceId,
        candidate_device_id: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        binding: PendingDeviceBinding,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            approver_device_id,
            candidate_device_id,
            pending_id,
            binding,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> DeviceOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn approver_device_id(&self) -> DeviceId {
        self.approver_device_id
    }

    #[must_use]
    pub const fn candidate_device_id(&self) -> DeviceId {
        self.candidate_device_id
    }

    #[must_use]
    pub const fn pending_id(&self) -> PendingDeviceEnrollmentId {
        self.pending_id
    }

    #[must_use]
    pub const fn binding(&self) -> PendingDeviceBinding {
        self.binding
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }
}

/// Khẳng định khóa khôi phục cho **đăng ký** thiết bị đã được server
/// xác minh, gắn chặt tài khoản/thao tác/ứng viên/pending + digest
/// fingerprint/nền tảng trong cửa sổ quan sát: đường khôi phục cũng
/// bắt buộc pending khớp exact còn hạn, không bypass. Kiểu riêng với khẳng định khóa khôi phục chuyển máy chính
/// ([`VerifiedBackupRestorePromotionAssertion`]): khẳng định đăng ký
/// không trình được cho chuyển máy chính và ngược lại. Dùng được kể
/// cả khi vẫn còn thiết bị tin cậy. Trường riêng tư, không `Clone`,
/// `Debug` đã che, tiêu hao theo giá trị kể cả khi bị từ chối.
/// Ngoài crate chỉ dựng qua `from_server_verification_with_session`
/// (bind exact phiên trình diện); bản plain
/// `from_server_verification` (không bind phiên) là `pub(crate)`
/// nội bộ/domain test.
pub struct VerifiedRecoveryKeyEnrollmentAssertion {
    account_id: AccountId,
    operation_id: DeviceOperationId,
    candidate_device_id: DeviceId,
    pending_id: PendingDeviceEnrollmentId,
    binding: PendingDeviceBinding,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedRecoveryKeyEnrollmentAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** khóa khôi
    /// phục cho đúng ứng viên đăng ký (cơ chế G2; bí mật khóa khôi
    /// phục không chạm domain/log). Khẳng định của tầng gọi, không
    /// phải kiểm chứng của domain: cấm dựng từ cờ máy khách/OTP/
    /// passkey. Rủi ro tồn dư như
    /// `VerifiedPrimaryDeviceApprovalAssertion::from_server_verification`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // plain không bind phiên đã seal pub(crate), chỉ domain test/nội bộ gọi; ngoài crate dùng _with_session, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        candidate_device_id: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        binding: PendingDeviceBinding,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self::from_parts(
            account_id,
            operation_id,
            candidate_device_id,
            pending_id,
            binding,
            observed_at,
            valid_until,
            None,
        )
    }

    /// Như `Self::from_server_verification` nhưng bind exact phiên
    /// đăng nhập sẽ trình diện bằng chứng: endpoint sổ thiết bị bắt
    /// buộc bind này (không bind/lệch phiên là lỗi generic duy
    /// nhất, fail-closed trước mọi ghi nhận định danh). Chỉ mint
    /// sau verify thật trong chính phiên đó, sau khi phiên đã
    /// register; domain aggregate không enforce trục phiên.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification_with_session(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        candidate_device_id: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        binding: PendingDeviceBinding,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            operation_id,
            candidate_device_id,
            pending_id,
            binding,
            observed_at,
            valid_until,
            Some(session_binding),
        )
    }

    /// Bằng chứng có bind exact phiên `expected` hay không:
    /// không bind là `false` với mọi phiên.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(&expected)
    }

    #[allow(clippy::too_many_arguments)]
    const fn from_parts(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        candidate_device_id: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        binding: PendingDeviceBinding,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            candidate_device_id,
            pending_id,
            binding,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> DeviceOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn candidate_device_id(&self) -> DeviceId {
        self.candidate_device_id
    }

    #[must_use]
    pub const fn pending_id(&self) -> PendingDeviceEnrollmentId {
        self.pending_id
    }

    #[must_use]
    pub const fn binding(&self) -> PendingDeviceBinding {
        self.binding
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }
}

/// Khẳng định khóa tươi cho **promote BackupRestore** đã được server
/// xác minh trên máy đích tin cậy: gắn exact tài khoản/thao tác
/// promote/máy đích/ảnh chụp/sequence/loại khóa/thao tác
/// begin-restore/thao tác complete-restore/digest manifest và ba
/// trục freshness chống rollback (sequence `Complete` mới nhất,
/// còn bản `Writing`, mọi bản `Complete` mới hơn đã marker) trong
/// cửa sổ quan sát ≤300 giây (CTO D5). Ba trục freshness mint từ
/// [`crate::vault_backup::AccountVaultBackup::restore_promotion_freshness`]
/// trong cùng giao dịch promote, không chép từ request. Loại khóa chỉ mật khẩu két hoặc
/// khóa khôi phục và phải trùng exact loại khóa đã khôi phục; mật
/// khẩu két chỉ hợp lệ trên máy đích đã tin cậy (máy phụ khi máy
/// chính cũ `Revoked`), máy chưa tin cậy fail-closed. Kiểu riêng với
/// khẳng định đăng ký ([`VerifiedRecoveryKeyEnrollmentAssertion`])
/// và khẳng định khôi phục của [`crate::vault_backup`] để các đường
/// không dùng lẫn bằng chứng. Trường riêng tư, không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` đã che, tiêu hao
/// theo giá trị kể cả khi bị từ chối. Ngoài crate chỉ dựng qua
/// `from_server_verification_with_session` (bind exact phiên
/// trình diện); bản plain `from_server_verification` (không bind
/// phiên) là `pub(crate)` nội bộ/domain test.
pub struct VerifiedBackupRestorePromotionAssertion {
    account_id: AccountId,
    operation_id: DeviceOperationId,
    destination_device_id: DeviceId,
    snapshot_id: VaultSnapshotId,
    sequence: u64,
    key_kind: ReauthenticationMethod,
    begin_operation_id: VaultBackupOperationId,
    complete_operation_id: VaultBackupOperationId,
    manifest_digest: [u8; 32],
    latest_complete_sequence: u64,
    writing_present: bool,
    newer_complete_all_unusable: bool,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedBackupRestorePromotionAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh tươi** đúng
    /// loại khóa đã khôi phục trên đúng máy đích, gắn chuỗi khôi
    /// phục exact (cơ chế G2; bí mật không chạm domain/log). Khẳng
    /// định của tầng gọi, không phải kiểm chứng của domain: cấm
    /// dựng từ cờ máy khách/OTP/passkey/sinh trắc, cấm giả danh loại
    /// khóa còn lại. Rủi ro tồn dư như
    /// `VerifiedPrimaryDeviceApprovalAssertion::from_server_verification`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // plain không bind phiên đã seal pub(crate), chỉ domain test/nội bộ gọi; ngoài crate dùng _with_session, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        destination_device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        key_kind: ReauthenticationMethod,
        begin_operation_id: VaultBackupOperationId,
        complete_operation_id: VaultBackupOperationId,
        manifest_digest: [u8; 32],
        latest_complete_sequence: u64,
        writing_present: bool,
        newer_complete_all_unusable: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self::from_parts(
            account_id,
            operation_id,
            destination_device_id,
            snapshot_id,
            sequence,
            key_kind,
            begin_operation_id,
            complete_operation_id,
            manifest_digest,
            latest_complete_sequence,
            writing_present,
            newer_complete_all_unusable,
            observed_at,
            valid_until,
            None,
        )
    }

    /// Như `Self::from_server_verification` nhưng bind exact phiên
    /// đăng nhập sẽ trình diện bằng chứng: endpoint sổ thiết bị bắt
    /// buộc bind này (không bind/lệch phiên là lỗi generic duy
    /// nhất, fail-closed trước mọi ghi nhận định danh). Chỉ mint
    /// sau verify thật trong chính phiên đó, sau khi phiên đã
    /// register; domain aggregate không enforce trục phiên.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification_with_session(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        destination_device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        key_kind: ReauthenticationMethod,
        begin_operation_id: VaultBackupOperationId,
        complete_operation_id: VaultBackupOperationId,
        manifest_digest: [u8; 32],
        latest_complete_sequence: u64,
        writing_present: bool,
        newer_complete_all_unusable: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            operation_id,
            destination_device_id,
            snapshot_id,
            sequence,
            key_kind,
            begin_operation_id,
            complete_operation_id,
            manifest_digest,
            latest_complete_sequence,
            writing_present,
            newer_complete_all_unusable,
            observed_at,
            valid_until,
            Some(session_binding),
        )
    }

    /// Bằng chứng có bind exact phiên `expected` hay không:
    /// không bind là `false` với mọi phiên.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(&expected)
    }

    #[allow(clippy::too_many_arguments)]
    const fn from_parts(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        destination_device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        key_kind: ReauthenticationMethod,
        begin_operation_id: VaultBackupOperationId,
        complete_operation_id: VaultBackupOperationId,
        manifest_digest: [u8; 32],
        latest_complete_sequence: u64,
        writing_present: bool,
        newer_complete_all_unusable: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            destination_device_id,
            snapshot_id,
            sequence,
            key_kind,
            begin_operation_id,
            complete_operation_id,
            manifest_digest,
            latest_complete_sequence,
            writing_present,
            newer_complete_all_unusable,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> DeviceOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn destination_device_id(&self) -> DeviceId {
        self.destination_device_id
    }

    #[must_use]
    pub const fn snapshot_id(&self) -> VaultSnapshotId {
        self.snapshot_id
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn key_kind(&self) -> ReauthenticationMethod {
        self.key_kind
    }

    #[must_use]
    pub const fn begin_operation_id(&self) -> VaultBackupOperationId {
        self.begin_operation_id
    }

    #[must_use]
    pub const fn complete_operation_id(&self) -> VaultBackupOperationId {
        self.complete_operation_id
    }

    #[must_use]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }

    #[must_use]
    pub const fn latest_complete_sequence(&self) -> u64 {
        self.latest_complete_sequence
    }

    #[must_use]
    pub const fn writing_present(&self) -> bool {
        self.writing_present
    }

    #[must_use]
    pub const fn newer_complete_all_unusable(&self) -> bool {
        self.newer_complete_all_unusable
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }
}

/// Biên nhận máy đích đã nhận két, đã được **server xác minh**, gắn
/// chặt tài khoản/thao tác/đường chuyển/máy nguồn/máy đích/ảnh chụp
/// két trong cửa sổ quan sát. Chỉ dùng cho khôi phục sao lưu và thử
/// lại exact lần chuyển cuối (`ExactRetry`, kể cả đường trực tiếp
/// đã ghi); promote chuyển trực tiếp mới dùng token hoàn tất
/// [`VaultTransferCompletion`], không biên nhận này. Biên nhận của
/// thao tác/đích/ảnh chụp/đường khác không trình lại được (phát
/// lại bị chặn bởi gắn kết + fingerprint thao tác cuối + khử trùng
/// lặp định danh tầng gọi). Trường riêng tư, không `Clone`,
/// `Debug` đã che, tiêu hao theo giá trị kể cả khi bị từ chối.
/// Ngoài crate chỉ dựng qua `from_server_verification_with_session`
/// (bind exact phiên trình diện); bản plain
/// `from_server_verification` (không bind phiên) là `pub(crate)`
/// nội bộ/domain test.
pub struct VerifiedVaultReceiptAssertion {
    account_id: AccountId,
    operation_id: DeviceOperationId,
    path: PrimaryTransferPath,
    source_device_id: DeviceId,
    destination_device_id: DeviceId,
    vault_snapshot_id: VaultSnapshotId,
    /// Trục chuỗi khôi phục sao lưu (CTO D5): đường `BackupRestore`
    /// và exact-retry của nó mọi trục `Some`; exact-retry chuyển
    /// trực tiếp mọi trục `None`.
    snapshot_sequence: Option<u64>,
    key_kind: Option<ReauthenticationMethod>,
    begin_operation_id: Option<VaultBackupOperationId>,
    complete_operation_id: Option<VaultBackupOperationId>,
    manifest_digest: Option<[u8; 32]>,
    restore_completed_at: Option<UnixSeconds>,
    /// Ba trục freshness chống rollback cùng ngữ nghĩa khẳng định
    /// promote: đường `BackupRestore` và exact-retry của nó mọi
    /// trục `Some`; exact-retry chuyển trực tiếp mọi trục `None`.
    latest_complete_sequence: Option<u64>,
    writing_present: Option<bool>,
    newer_complete_all_unusable: Option<bool>,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedVaultReceiptAssertion {
    /// Dựng biên nhận từ kết quả **server đã xác minh** máy đích đã
    /// nhận đúng ảnh chụp két từ máy nguồn theo đúng đường chuyển, đã
    /// kiểm toàn vẹn (cơ chế/manifest G2 chưa chốt). Khẳng định của
    /// tầng gọi, không phải kiểm chứng của domain: cấm dựng từ cờ
    /// máy khách chưa kiểm toàn vẹn. Rủi ro tồn dư: domain không tự
    /// kiểm được két đã chuyển thật hay ảnh chụp khớp manifest; tầng
    /// gọi mint sai là chuyển máy chính không két — aggregate chỉ
    /// kiểm gắn kết exact và cửa sổ.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // plain không bind phiên đã seal pub(crate), chỉ domain test/nội bộ gọi; ngoài crate dùng _with_session, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        path: PrimaryTransferPath,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        vault_snapshot_id: VaultSnapshotId,
        snapshot_sequence: Option<u64>,
        key_kind: Option<ReauthenticationMethod>,
        begin_operation_id: Option<VaultBackupOperationId>,
        complete_operation_id: Option<VaultBackupOperationId>,
        manifest_digest: Option<[u8; 32]>,
        restore_completed_at: Option<UnixSeconds>,
        latest_complete_sequence: Option<u64>,
        writing_present: Option<bool>,
        newer_complete_all_unusable: Option<bool>,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self::from_parts(
            account_id,
            operation_id,
            path,
            source_device_id,
            destination_device_id,
            vault_snapshot_id,
            snapshot_sequence,
            key_kind,
            begin_operation_id,
            complete_operation_id,
            manifest_digest,
            restore_completed_at,
            latest_complete_sequence,
            writing_present,
            newer_complete_all_unusable,
            observed_at,
            valid_until,
            None,
        )
    }

    /// Như `Self::from_server_verification` nhưng bind exact phiên
    /// đăng nhập sẽ trình diện bằng chứng: endpoint sổ thiết bị bắt
    /// buộc bind này (không bind/lệch phiên là lỗi generic duy
    /// nhất, fail-closed trước mọi ghi nhận định danh). Chỉ mint
    /// sau verify thật trong chính phiên đó, sau khi phiên đã
    /// register; domain aggregate không enforce trục phiên.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification_with_session(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        path: PrimaryTransferPath,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        vault_snapshot_id: VaultSnapshotId,
        snapshot_sequence: Option<u64>,
        key_kind: Option<ReauthenticationMethod>,
        begin_operation_id: Option<VaultBackupOperationId>,
        complete_operation_id: Option<VaultBackupOperationId>,
        manifest_digest: Option<[u8; 32]>,
        restore_completed_at: Option<UnixSeconds>,
        latest_complete_sequence: Option<u64>,
        writing_present: Option<bool>,
        newer_complete_all_unusable: Option<bool>,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            operation_id,
            path,
            source_device_id,
            destination_device_id,
            vault_snapshot_id,
            snapshot_sequence,
            key_kind,
            begin_operation_id,
            complete_operation_id,
            manifest_digest,
            restore_completed_at,
            latest_complete_sequence,
            writing_present,
            newer_complete_all_unusable,
            observed_at,
            valid_until,
            Some(session_binding),
        )
    }

    /// Bằng chứng có bind exact phiên `expected` hay không:
    /// không bind là `false` với mọi phiên.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(&expected)
    }

    #[allow(clippy::too_many_arguments)]
    const fn from_parts(
        account_id: AccountId,
        operation_id: DeviceOperationId,
        path: PrimaryTransferPath,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        vault_snapshot_id: VaultSnapshotId,
        snapshot_sequence: Option<u64>,
        key_kind: Option<ReauthenticationMethod>,
        begin_operation_id: Option<VaultBackupOperationId>,
        complete_operation_id: Option<VaultBackupOperationId>,
        manifest_digest: Option<[u8; 32]>,
        restore_completed_at: Option<UnixSeconds>,
        latest_complete_sequence: Option<u64>,
        writing_present: Option<bool>,
        newer_complete_all_unusable: Option<bool>,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            path,
            source_device_id,
            destination_device_id,
            vault_snapshot_id,
            snapshot_sequence,
            key_kind,
            begin_operation_id,
            complete_operation_id,
            manifest_digest,
            restore_completed_at,
            latest_complete_sequence,
            writing_present,
            newer_complete_all_unusable,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> DeviceOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn path(&self) -> PrimaryTransferPath {
        self.path
    }

    #[must_use]
    pub const fn source_device_id(&self) -> DeviceId {
        self.source_device_id
    }

    #[must_use]
    pub const fn destination_device_id(&self) -> DeviceId {
        self.destination_device_id
    }

    #[must_use]
    pub const fn vault_snapshot_id(&self) -> VaultSnapshotId {
        self.vault_snapshot_id
    }

    #[must_use]
    pub const fn snapshot_sequence(&self) -> Option<u64> {
        self.snapshot_sequence
    }

    #[must_use]
    pub const fn key_kind(&self) -> Option<ReauthenticationMethod> {
        self.key_kind
    }

    #[must_use]
    pub const fn begin_operation_id(&self) -> Option<VaultBackupOperationId> {
        self.begin_operation_id
    }

    #[must_use]
    pub const fn complete_operation_id(&self) -> Option<VaultBackupOperationId> {
        self.complete_operation_id
    }

    #[must_use]
    pub const fn manifest_digest(&self) -> Option<[u8; 32]> {
        self.manifest_digest
    }

    #[must_use]
    pub const fn restore_completed_at(&self) -> Option<UnixSeconds> {
        self.restore_completed_at
    }

    #[must_use]
    pub const fn latest_complete_sequence(&self) -> Option<u64> {
        self.latest_complete_sequence
    }

    #[must_use]
    pub const fn writing_present(&self) -> Option<bool> {
        self.writing_present
    }

    #[must_use]
    pub const fn newer_complete_all_unusable(&self) -> Option<bool> {
        self.newer_complete_all_unusable
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }
}

/// Bằng chứng đăng ký thiết bị tin cậy: đúng hai loại kiểu riêng của
/// FR-02. Không có biến thể OTP/passkey nên phiên chỉ-OTP/chỉ-passkey
/// không đăng ký được theo kiểu.
pub enum EnrollmentEvidence {
    /// Phê duyệt máy chính + grant §4.4 `AddDevice` exact cho đúng
    /// ứng viên, trình bởi đúng máy chính phê duyệt, reauth mật khẩu
    /// két/sinh trắc tập hiện tại. Cả hai tiêu hao theo giá trị kể
    /// cả khi bị từ chối.
    PrimaryDeviceApproval {
        assertion: VerifiedPrimaryDeviceApprovalAssertion,
        grant: SensitiveActionGrant,
    },
    RecoveryKey(VerifiedRecoveryKeyEnrollmentAssertion),
}

impl EnrollmentEvidence {
    #[must_use]
    pub const fn method(&self) -> EnrollmentMethod {
        match self {
            Self::PrimaryDeviceApproval { .. } => EnrollmentMethod::PrimaryDeviceApproval,
            Self::RecoveryKey(_) => EnrollmentMethod::RecoveryKey,
        }
    }

    /// Phương thức reauth của grant phê duyệt cho fingerprint:
    /// `Some` mật khẩu két/sinh trắc ở đường phê duyệt máy chính,
    /// `None` ở đường khóa khôi phục.
    const fn reauth_method(&self) -> Option<ReauthenticationMethod> {
        match self {
            Self::PrimaryDeviceApproval { grant, .. } => Some(grant.method()),
            Self::RecoveryKey(_) => None,
        }
    }

    /// Thiết bị phê duyệt gắn trong bằng chứng cho fingerprint: phê
    /// duyệt mang thiết bị đó, khóa khôi phục không gắn thiết bị.
    const fn approver_device_id(&self) -> Option<DeviceId> {
        match self {
            Self::PrimaryDeviceApproval { assertion, .. } => Some(assertion.approver_device_id),
            Self::RecoveryKey(_) => None,
        }
    }

    const fn binding(&self) -> (AccountId, DeviceOperationId, DeviceId) {
        match self {
            Self::PrimaryDeviceApproval { assertion, .. } => (
                assertion.account_id,
                assertion.operation_id,
                assertion.candidate_device_id,
            ),
            Self::RecoveryKey(assertion) => (
                assertion.account_id,
                assertion.operation_id,
                assertion.candidate_device_id,
            ),
        }
    }

    /// Trục pending trình lại cho kiểm slot + fingerprint: cả hai
    /// đường bằng chứng đều mang định danh pending + gắn kết digest
    /// phải khớp exact slot đang chờ.
    const fn pending_axes(&self) -> (PendingDeviceEnrollmentId, PendingDeviceBinding) {
        match self {
            Self::PrimaryDeviceApproval { assertion, .. } => {
                (assertion.pending_id, assertion.binding)
            }
            Self::RecoveryKey(assertion) => (assertion.pending_id, assertion.binding),
        }
    }

    const fn window(&self) -> (UnixSeconds, UnixSeconds) {
        match self {
            Self::PrimaryDeviceApproval { assertion, .. } => {
                (assertion.observed_at, assertion.valid_until)
            }
            Self::RecoveryKey(assertion) => (assertion.observed_at, assertion.valid_until),
        }
    }
}

/// Token hoàn tất chuyển két trực tiếp: bằng chứng duy nhất cho
/// promote đường `CompletedDirectTransfer`. Trường riêng tư, không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` đã che. Chỉ
/// aggregate chuyển két ([`crate::vault_transfer`]) mint được, tại
/// `effectuate_promotion` khi cửa sổ hủy promote đã kết thúc, qua
/// đường `pub(crate)` duy nhất dưới đây — tầng gọi không dựng,
/// clone hay transplant token sang tài khoản/cặp máy/ảnh chụp/
/// phiên khác được. Token bind exact
/// [`GrantSessionBinding`] của presenter sẽ trình promote cùng
/// transaction (không `Option`, không getter trích xuất;
/// [`VaultTransferCompletion::is_bound_to_session`] chỉ đối
/// chiếu exact, hiện không caller ngoài domain — endpoint/store
/// không còn nhận token nên không enforce trục này, aggregate
/// sổ thiết bị cũng không; binding thực chất do composite nhận
/// từ scope đích ở tầng bundle rồi mint + tiêu hao token trong
/// cùng một lần gọi, không có bước đối chiếu độc lập). Grant
/// §4.4 `TransferVault` đã tiêu thụ lúc khởi tạo chuyển két;
/// token mang phương thức xác thực lại của grant đó cho
/// fingerprint promote (binding phiên không vào
/// fingerprint/bản ghi/rehydrate/CSDL). Token tiêu hao theo giá
/// trị khi trình cho promote, kể cả khi bị từ chối, và chỉ dùng
/// trong giao dịch effectuate -> promote -> complete đã mint nó;
/// cấm re-mint token, không có đường scheduler sessionless cho
/// effectuate theo thiết kế — effectuate
/// presenter-transaction-only máy đích ở tầng app, scheduler chỉ
/// observe/expire/fail/invalidate/cleanup (cấm dummy
/// UUID/`Option` bypass).
#[derive(PartialEq, Eq)]
pub struct VaultTransferCompletion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    source_device_id: DeviceId,
    destination_device_id: DeviceId,
    vault_snapshot_id: VaultSnapshotId,
    method: ReauthenticationMethod,
    session_binding: GrantSessionBinding,
}

impl VaultTransferCompletion {
    /// Mint token hoàn tất bind exact phiên presenter.
    /// `pub(crate)` và chỉ [`crate::vault_transfer`] gọi, tại
    /// `effectuate_promotion` sau mọi cổng gắn kết/cửa sổ/pha/độ
    /// tin cậy: đây là điểm mint duy nhất, không đường dựng nào
    /// từ tầng gọi.
    pub(crate) const fn mint_from_completed_transfer(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        vault_snapshot_id: VaultSnapshotId,
        method: ReauthenticationMethod,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            source_device_id,
            destination_device_id,
            vault_snapshot_id,
            method,
            session_binding,
        }
    }

    /// Token có bind exact phiên presenter đã mint nó hay không.
    /// Chỉ đối chiếu, không trích xuất binding (chống transplant
    /// sang token/bằng chứng khác). Hiện không caller ngoài
    /// domain (chỉ test nội bộ domain): endpoint/store không còn
    /// nhận token và aggregate sổ thiết bị không enforce trục
    /// phiên này — xem doc kiểu token về mức enforce thực tế qua
    /// composite mint + tiêu hao cùng một lần gọi.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: GrantSessionBinding) -> bool {
        self.session_binding == expected
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn transfer_id(&self) -> VaultTransferId {
        self.transfer_id
    }

    #[must_use]
    pub const fn source_device_id(&self) -> DeviceId {
        self.source_device_id
    }

    #[must_use]
    pub const fn destination_device_id(&self) -> DeviceId {
        self.destination_device_id
    }

    #[must_use]
    pub const fn vault_snapshot_id(&self) -> VaultSnapshotId {
        self.vault_snapshot_id
    }

    #[must_use]
    pub const fn method(&self) -> ReauthenticationMethod {
        self.method
    }
}

/// Bằng chứng chuyển máy chính trình qua bề mặt `pub` của domain:
/// đúng hai đường đóng, khôi phục sao lưu và exact-retry.
/// `ExactRetry` chỉ cho thử lại exact của lần chuyển cuối đã ghi
/// (biên nhận tươi cùng gắn kết), không bao giờ cho chuyển mới;
/// chuyển mới trình `ExactRetry`, hoặc thử lại trình khẳng định
/// khôi phục, đều là lỗi. Đường chuyển trực tiếp **không** có
/// biến thể ở enum `pub` này: token hoàn tất
/// [`VaultTransferCompletion`] chỉ sống nội bộ trong composite
/// domain [`crate::vault_transfer::VaultTransfer::effectuate_promote_complete`]
/// (mint + tiêu hao trong cùng một lần gọi, không escape ra
/// caller), nên caller ngoài crate domain không construct/obtain
/// token và không nộp token vào promote được. Kiểu token vẫn
/// `pub` nameable (trường riêng tư, không constructor `pub`,
/// mint `pub(crate)`) — thu hẹp này là least-privilege/API
/// discipline, không phải ranh giới chống code độc có sẵn
/// aggregate + ảnh chụp tự khai (residual ở doc composite và
/// doc module). Không còn đường grant trực tiếp ở promote:
/// grant `TransferVault` tiêu thụ lúc khởi tạo chuyển két.
pub enum PromotionEvidence {
    /// Khẳng định khóa tươi đúng loại đã khôi phục (kiểu riêng
    /// promote) + biên nhận đường khôi phục sao lưu nguồn là máy
    /// chính cũ, gắn exact chuỗi D5; chỉ khi máy chính cũ đã
    /// `Revoked` và trong hạn promote.
    BackupRestore {
        assertion: VerifiedBackupRestorePromotionAssertion,
        receipt: VerifiedVaultReceiptAssertion,
    },
    /// Thử lại exact lần chuyển cuối: chỉ biên nhận tươi gắn đúng
    /// thao tác/nguồn/đích/đường/ảnh chụp đã ghi.
    ExactRetry {
        receipt: VerifiedVaultReceiptAssertion,
    },
}

impl PromotionEvidence {
    /// Chuyển sang bằng chứng nội bộ ba đường cho logic promote
    /// dùng chung; không kiểm tra thêm, thứ tự kiểm giữ nguyên.
    fn into_internal(self) -> InternalPromotionEvidence {
        match self {
            Self::BackupRestore { assertion, receipt } => {
                InternalPromotionEvidence::BackupRestore { assertion, receipt }
            }
            Self::ExactRetry { receipt } => InternalPromotionEvidence::ExactRetry { receipt },
        }
    }
}

/// Bằng chứng chuyển máy chính nội bộ domain: đủ ba đường đóng,
/// gồm token hoàn tất chuyển trực tiếp. `pub(crate)`: chỉ
/// composite domain trong crate này dựng đường
/// `CompletedDirectTransfer` từ token mint nội bộ và tiêu hao
/// ngay trong cùng lần gọi; caller ngoài crate domain không
/// name/construct/nộp được biến thể token. Hai đường còn lại
/// gương đúng [`PromotionEvidence`] `pub`.
pub(crate) enum InternalPromotionEvidence {
    /// Token hoàn tất chuyển két trực tiếp mint tại
    /// `effectuate_promotion` nội bộ của
    /// [`crate::vault_transfer`], gắn exact tài khoản/nguồn/đích/
    /// ảnh chụp két và exact phiên presenter sẽ trình promote
    /// (composite/bundle enforce bind phiên qua binding suy từ
    /// scope đích). Không grant, không tiêu hao
    /// `SensitiveOperationId` ở promote.
    CompletedDirectTransfer { completion: VaultTransferCompletion },
    /// Như [`PromotionEvidence::BackupRestore`].
    BackupRestore {
        assertion: VerifiedBackupRestorePromotionAssertion,
        receipt: VerifiedVaultReceiptAssertion,
    },
    /// Như [`PromotionEvidence::ExactRetry`].
    ExactRetry {
        receipt: VerifiedVaultReceiptAssertion,
    },
}

impl InternalPromotionEvidence {
    /// Trục nguồn/đích/đường/ảnh chụp trình lại cho nhận diện thử
    /// lại/xung đột, bất kể loại bằng chứng.
    fn axes(&self) -> (DeviceId, DeviceId, PrimaryTransferPath, VaultSnapshotId) {
        match self {
            Self::CompletedDirectTransfer { completion } => (
                completion.source_device_id,
                completion.destination_device_id,
                PrimaryTransferPath::DirectTransfer,
                completion.vault_snapshot_id,
            ),
            Self::BackupRestore { receipt, .. } | Self::ExactRetry { receipt } => (
                receipt.source_device_id,
                receipt.destination_device_id,
                receipt.path,
                receipt.vault_snapshot_id,
            ),
        }
    }

    fn receipt(&self) -> Option<&VerifiedVaultReceiptAssertion> {
        match self {
            Self::CompletedDirectTransfer { .. } => None,
            Self::BackupRestore { receipt, .. } | Self::ExactRetry { receipt } => Some(receipt),
        }
    }
}

/// Loại sự kiện sổ thiết bị cho nhật ký kiểm toán. Chủ thể/mốc thời
/// gian của bản ghi audit do tầng gọi bổ sung trong cùng giao dịch;
/// không mang khóa/nội dung két.
/// Đích tiêu thụ là sổ nhật ký bảo mật cấp tài khoản
/// [`crate::account_audit_log::AccountAuditLog`]: tầng gọi mint khẳng
/// định append từ kết cục `Applied` phát hiệu ứng audit này trong
/// cùng giao dịch, actor/chủ thể/mốc của chính thao tác nguồn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceRegistryAuditKind {
    DeviceEnrolled { method: EnrollmentMethod },
    DeviceRevoked { was_primary: bool },
    PrimaryTransferred { path: PrimaryTransferPath },
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao dịch/CAS
/// `generation`, theo đúng thứ tự phát ra (thứ tự đóng ở doc module).
/// Enum đóng, không khóa/token/nội dung két. Trong các biến thể
/// thông báo, `device_id`/`from_device_id`/`to_device_id`/
/// `candidate_device_id` là chủ thể của sự kiện, **không phải
/// người nhận**: bảng người nhận của năm kind thiết bị (pending
/// bắt đầu/hủy, đã đăng ký, đã thu hồi, đã chuyển máy chính)
/// đã đóng ở
/// [`AccountDeviceRegistry::device_enrollment_notification_recipients`],
/// [`AccountDeviceRegistry::device_revoked_notification_recipients`]
/// và
/// [`AccountDeviceRegistry::primary_transferred_notification_recipients`],
/// chốt tại thời điểm sự kiện sau mutation cùng giao dịch, không
/// suy lại lúc gửi và không nhúng danh sách vào hiệu ứng; chủ
/// thể không bao giờ nhận push của chính sự kiện đó. Đích tiêu thụ
/// giao push/email là sổ
/// [`crate::notification_delivery::NotificationDelivery`], mỗi
/// người nhận × kênh một bản ghi giao.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DeviceRegistryEffect {
    RecordAudit {
        kind: DeviceRegistryAuditKind,
    },
    /// Cấp khóa thiết bị cho thiết bị phụ vừa đăng ký (cơ chế G2);
    /// chỉ khóa thiết bị, **không** cấp khóa két/VMK và không cho
    /// máy phụ nội dung két. Thất bại cấp khóa xử lý thế nào chưa
    /// chốt, chờ Smith — tầng gọi không tự coi thiết bị dùng được
    /// trước khi hiệu ứng này xong.
    ProvisionDeviceKeys {
        device_id: DeviceId,
    },
    /// Thông báo pending đăng ký thiết bị vừa bắt đầu;
    /// `candidate_device_id` là ứng viên chủ thể, không bao giờ là
    /// người nhận. Người nhận chốt tại sự kiện theo
    /// [`AccountDeviceRegistry::device_enrollment_notification_recipients`]
    /// với chủ thể là ứng viên, gọi sau mutation cùng giao dịch;
    /// danh sách người nhận không nhúng vào hiệu ứng. Đích tiêu
    /// thụ là kind `PendingBegun` nguồn `PendingDevice(pending_id)`
    /// của [`crate::notification_delivery`].
    NotifyPendingDeviceBegun {
        pending_id: PendingDeviceEnrollmentId,
        candidate_device_id: DeviceId,
    },
    /// Thông báo pending đăng ký thiết bị vừa bị hủy;
    /// `candidate_device_id` là ứng viên chủ thể, không bao giờ là
    /// người nhận, `cancelled_by` chỉ là lớp actor hủy (không định
    /// danh actor). Người nhận như
    /// [`DeviceRegistryEffect::NotifyPendingDeviceBegun`]; đích
    /// tiêu thụ là kind `PendingCancelled` nguồn
    /// `PendingDevice(pending_id)` của
    /// [`crate::notification_delivery`]. Pending hết hạn theo đồng
    /// hồ **không** phát hiệu ứng này hay bất kỳ thông báo nào:
    /// hết hạn không phải transition.
    NotifyPendingDeviceCancelled {
        pending_id: PendingDeviceEnrollmentId,
        candidate_device_id: DeviceId,
        cancelled_by: PendingDeviceCanceller,
    },
    /// Thông báo đã đăng ký thiết bị; `device_id` là thiết bị chủ
    /// thể vừa đăng ký, không bao giờ là người nhận của chính
    /// thông báo này. Người nhận chốt tại sự kiện theo
    /// [`AccountDeviceRegistry::device_enrollment_notification_recipients`]
    /// với chủ thể là thiết bị vừa đăng ký, gọi sau mutation cùng
    /// giao dịch.
    NotifyDeviceEnrolled {
        device_id: DeviceId,
    },
    /// Cảnh báo gần trần tần suất đăng ký thiết bị: phát cuối danh
    /// sách hiệu ứng đăng ký khi số đếm cửa sổ trượt sau đăng ký
    /// bằng đúng ngưỡng cảnh báo CTO. `device_id` là thiết bị vừa
    /// đăng ký, `primary_device_id` là con trỏ máy chính lúc đăng
    /// ký (khác nhau). Tầng gọi enqueue email + push đúng máy
    /// chính đó trong cùng giao dịch (kind
    /// `EnrollmentRateLimitWarning` của sổ giao thông báo); máy
    /// chính đã `Revoked` thì chỉ email, không push máy phụ.
    NotifyDeviceEnrollmentRateLimitWarning {
        device_id: DeviceId,
        primary_device_id: DeviceId,
    },
    /// Vô hiệu mọi phiên đăng nhập của thiết bị bị thu hồi.
    InvalidateDeviceSessions {
        device_id: DeviceId,
    },
    /// Vô hiệu lease phiên xem + cache của thiết bị bị thu hồi (độ
    /// trễ vé đã cấp thuộc B-S2 chưa chốt).
    InvalidateDeviceLeasesAndCache {
        device_id: DeviceId,
    },
    /// Xoay epoch mọi space tài khoản là thành viên để thiết bị bị
    /// thu hồi mất hàng rào truy cập nội dung.
    RotateEpochsOfMemberSpaces,
    /// Vô hiệu chuyển két đang chờ (kể cả lưu tạm relay) tới thiết bị
    /// bị thu hồi: tầng gọi gọi
    /// [`crate::vault_transfer::VaultTransfer::invalidate_destination_revoked`]
    /// cùng giao dịch thu hồi khi thiết bị là máy đích của lần
    /// chuyển active.
    InvalidatePendingVaultTransfersToDevice {
        device_id: DeviceId,
    },
    /// Yêu cầu xóa két trên thiết bị ở lần kết nối kế tiếp: thu hồi
    /// máy chính, hoặc máy chính cũ còn hoạt động sau chuyển máy
    /// chính (chống hai két song song). Đây là cờ bền vững tầng gọi
    /// lưu cùng giao dịch phát hiệu ứng: phải giao ở lần kết nối kế
    /// tiếp kể cả khi phiên của thiết bị đã bị vô hiệu, và chỉ xóa
    /// sau ack đã xóa két của thiết bị (cơ chế ack G2 chưa chốt);
    /// chưa ack thì không báo đã xóa.
    RequireVaultWipeOnNextConnect {
        device_id: DeviceId,
    },
    /// Thông báo đã thu hồi thiết bị; `device_id` là thiết bị chủ
    /// thể bị thu hồi, không bao giờ là người nhận push của chính
    /// thông báo này. Người nhận chốt tại sự kiện theo
    /// [`AccountDeviceRegistry::device_revoked_notification_recipients`]
    /// gọi sau mutation cùng giao dịch: push mọi máy `Active` còn
    /// lại (gồm actor thu hồi) + đúng một email hiện tại.
    NotifyDeviceRevoked {
        device_id: DeviceId,
    },
    /// Thông báo đã chuyển máy chính; `from_device_id`/
    /// `to_device_id` là cặp máy chủ thể của sự kiện, cả hai đều
    /// không bao giờ là người nhận push của chính thông báo này
    /// (máy cũ còn `Active` thành phụ hay đã `Revoked` đều vậy).
    /// Người nhận chốt tại sự kiện theo
    /// [`AccountDeviceRegistry::primary_transferred_notification_recipients`]
    /// gọi sau mutation cùng giao dịch: push mọi máy `Active` còn
    /// lại ngoài cặp chủ thể + đúng một email hiện tại.
    NotifyPrimaryTransferred {
        from_device_id: DeviceId,
        to_device_id: DeviceId,
    },
}

/// Kết cục một thao tác sổ thiết bị. `AlreadyApplied` là thử lại
/// exact thao tác cuối: không hiệu ứng mới, không tăng `generation`,
/// chỉ nhận sau kiểm ảnh chụp + bằng chứng tươi.
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceRegistryOutcome {
    Enrolled { effects: Vec<DeviceRegistryEffect> },
    Revoked { effects: Vec<DeviceRegistryEffect> },
    Promoted { effects: Vec<DeviceRegistryEffect> },
    AlreadyApplied,
}

/// Fingerprint đóng của thao tác cuối đã ghi, cho thử lại/xung đột:
/// mã hóa loại thao tác và mọi trục bằng chứng/đích của nó.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DeviceOperationFingerprint {
    Enroll {
        candidate_device_id: DeviceId,
        /// Pending đã tiêu hao cho lần đăng ký này; thử lại exact
        /// phải trình cùng định danh.
        pending_id: PendingDeviceEnrollmentId,
        /// Gắn kết digest fingerprint/nền tảng của pending đã tiêu
        /// hao; đổi digest là xung đột thử lại.
        binding: PendingDeviceBinding,
        method: EnrollmentMethod,
        /// Thiết bị phê duyệt; `None` đúng ở đường khóa khôi phục.
        approver_device_id: Option<DeviceId>,
        /// Phương thức reauth của grant `AddDevice`; `Some` mật khẩu
        /// két/sinh trắc đúng ở đường phê duyệt máy chính, `None`
        /// đúng ở đường khóa khôi phục.
        reauth_method: Option<ReauthenticationMethod>,
    },
    /// Đăng ký legacy trước slice pending (0026): đầu sổ cũ chỉ
    /// mang ứng viên/phương thức/thiết bị phê duyệt của thao tác
    /// cuối, không có trục pending/digest/reauth nên không dựng
    /// được fingerprint [`DeviceOperationFingerprint::Enroll`]
    /// exact. Chỉ hợp lệ dưới
    /// [`LegacyPendingProvenance`] qua
    /// [`AccountDeviceRegistry::rehydrate_with_legacy_provenance`]
    /// và ứng viên phải đăng ký trước begin đầu tiên (hoặc chưa
    /// từng begin); `rehydrate` thường chối tuyệt đối. Hệ quả suy
    /// giảm: thử lại exact lần đăng ký legacy trình bằng chứng
    /// thường (có trục pending) không khớp fingerprint này nên
    /// là `OperationConflict`, không `AlreadyApplied` — tầng gọi
    /// vẫn khử trùng lặp định danh vĩnh viễn. Phê duyệt máy phụ
    /// vẫn bất khả thi như fingerprint thường: phê duyệt máy
    /// chính đòi approver đúng con trỏ máy chính kết quả đang
    /// `Active`, khóa khôi phục đòi approver `None`.
    LegacyEnroll {
        candidate_device_id: DeviceId,
        method: EnrollmentMethod,
        /// Thiết bị phê duyệt; `None` đúng ở đường khóa khôi phục.
        approver_device_id: Option<DeviceId>,
    },
    Revoke {
        target_device_id: DeviceId,
        /// Thiết bị trình grant; bản ghi hợp lệ luôn `Some` đang tin
        /// cậy lúc thu hồi và khác đích.
        actor_device_id: Option<DeviceId>,
        method: ReauthenticationMethod,
        was_primary: bool,
    },
    Promote {
        from_device_id: DeviceId,
        to_device_id: DeviceId,
        path: PrimaryTransferPath,
        vault_snapshot_id: VaultSnapshotId,
        /// Máy nguồn ở chuyển trực tiếp (actor của grant khởi tạo,
        /// qua token hoàn tất); `None` ở đường khôi phục sao lưu.
        actor_device_id: Option<DeviceId>,
        /// Mật khẩu két/sinh trắc học ở chuyển trực tiếp (lấy từ
        /// token hoàn tất); đúng loại khóa đã khôi phục (mật khẩu
        /// két/khóa khôi phục) ở khôi phục sao lưu.
        method: ReauthenticationMethod,
        /// Trục chuỗi khôi phục sao lưu (CTO D5): chuyển trực tiếp
        /// mọi trục `None`, khôi phục sao lưu mọi trục `Some` hợp lệ.
        snapshot_sequence: Option<u64>,
        begin_operation_id: Option<VaultBackupOperationId>,
        complete_operation_id: Option<VaultBackupOperationId>,
        manifest_digest: Option<[u8; 32]>,
        restore_completed_at: Option<UnixSeconds>,
        /// Ba trục freshness chống rollback lúc promote: chuyển
        /// trực tiếp mọi trục `None`, khôi phục sao lưu mọi trục
        /// `Some` nhất quán (không `Writing`, latest không dưới
        /// sequence, sequence mới nhất hoặc fallback qua marker).
        latest_complete_sequence: Option<u64>,
        writing_present: Option<bool>,
        newer_complete_all_unusable: Option<bool>,
    },
}

/// Kết cục đã ghi của thao tác cuối, phải khớp loại fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceRecordedOutcome {
    Enrolled,
    Revoked,
    Promoted,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó. Tầng
/// gọi vẫn khử trùng lặp định danh vĩnh viễn (A-B-A).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceLastOperation {
    pub id: DeviceOperationId,
    pub fingerprint: DeviceOperationFingerprint,
    pub outcome: DeviceRecordedOutcome,
    pub recorded_at: UnixSeconds,
    /// Con trỏ máy chính sau thao tác (đăng ký/thu hồi: không đổi, kể
    /// cả khi trỏ thiết bị đã thu hồi; chuyển: máy đích).
    pub resulting_primary_device_id: DeviceId,
}

/// Nguồn gốc pending của đầu sổ legacy đăng ký thiết bị trước
/// slice pending (0026): các lần đăng ký non-genesis đầu tiên
/// không tiêu hao begin nào và không để lại lịch sử begin, nên
/// accounting `generation`/lịch sử của `rehydrate` thường không
/// áp nguyên vẹn được. Adapter persistence (G1) suy provenance
/// này từ bundle một giao dịch đầu sổ + mục thiết bị + begin
/// refs (điều kiện bundle ở design note slice 0026) và trình
/// qua [`AccountDeviceRegistry::rehydrate_with_legacy_provenance`];
/// domain chỉ kiểm provenance nhất quán với bản ghi trình
/// cùng, khai sai nhất quán nội bộ không bị chối (rủi ro tồn
/// dư ở
/// [`LegacyPendingProvenance::from_persistence_bundle`]). Bản ghi
/// [`AccountDeviceRegistryRecord`] không mang provenance:
/// adapter suy lại từ bundle ở mỗi lần tải. Trường riêng tư,
/// `Debug` đã che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LegacyPendingProvenance {
    /// Mốc begin pending thành công đầu tiên sau slice; `None`
    /// khi đầu sổ legacy chưa từng begin (slot trống, lịch sử
    /// rỗng, mọi thiết bị non-genesis đều là đăng ký legacy).
    first_begin_at: Option<UnixSeconds>,
    /// Số đăng ký legacy non-genesis trước begin đầu tiên
    /// (`E_L >= 1`); đăng ký thường sau begin đầu tiên không
    /// tính vào đây.
    legacy_enroll_count: u64,
}

impl LegacyPendingProvenance {
    /// Dựng provenance từ bundle persistence adapter đã đọc
    /// trong một giao dịch: `first_begin_at` là `begun_at` của
    /// begin ref có `resulting_generation` nhỏ nhất (`None` khi
    /// chưa có ref nào), `legacy_enroll_count` suy exact từ số
    /// mục thiết bị đăng ký trước mốc đó trừ genesis (chưa begin
    /// thì mọi thiết bị non-genesis). Đây là khẳng định của
    /// tầng gọi, không phải kiểm chứng của domain. Rủi ro tồn
    /// dư: domain ở
    /// [`AccountDeviceRegistry::rehydrate_with_legacy_provenance`]
    /// chỉ kiểm provenance nhất quán với bản ghi trình cùng
    /// (`E_L` khớp số mục đăng ký trước `t` trừ genesis,
    /// slot/lịch sử khớp `t`), không thẩm định được `t`/`E_L`
    /// có đúng sự thật lịch sử hay không. Khai sai nhưng nhất
    /// quán nội bộ — dời `t` muộn hơn kèm `E_L` tăng tương ứng
    /// — không bị chối và hạ được sàn accounting (sàn slot/begin
    /// trừ `E_L` lớn hơn, đăng ký thường bị đếm thành legacy);
    /// kèm bản ghi cắt ngắn `pending_begin_history` thì trần
    /// begin/khử trùng lặp dựa trên lịch sử cũng reset được.
    /// Vì vậy adapter PHẢI suy exact `t`/`E_L` từ begin refs
    /// đọc cùng đầu sổ + mục thiết bị trong một giao dịch, với
    /// hàng rào/CAS `generation` của chính bundle đó, như điều
    /// kiện bundle ở design note slice 0026 — không suy từ
    /// request của máy khách, slot `NULL` hay số refs đơn
    /// thuần — và provenance không bao giờ là bằng chứng đầu sổ
    /// thật sự legacy.
    #[must_use]
    pub const fn from_persistence_bundle(
        first_begin_at: Option<UnixSeconds>,
        legacy_enroll_count: u64,
    ) -> Self {
        Self {
            first_begin_at,
            legacy_enroll_count,
        }
    }
}

/// Lỗi sổ thiết bị phía server. Phân biệt lý do cho nội bộ; ra ngoài
/// chỉ [`DeviceRegistryError::public_code`] generic duy nhất và
/// `Display`/`Debug` đã che, cấm đưa ra API hay log — nhất là không
/// lộ thiết bị có tồn tại/đã thu hồi/là máy chính hay không.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum DeviceRegistryError {
    #[error("device registry not available")]
    InvalidPolicy,
    #[error("device registry not available")]
    ClockRollback,
    #[error("device registry not available")]
    OperationConflict,
    #[error("device registry not available")]
    SnapshotMismatch,
    #[error("device registry not available")]
    AccountNotActive,
    #[error("device registry not available")]
    AccountStateUnknown,
    #[error("device registry not available")]
    RestrictionUnknown,
    /// Hạn chế chờ đổi email mất email cũ chặn đăng ký/chuyển máy
    /// chính mọi đường, khóa phòng thủ chặn đăng ký + promote
    /// chuyển trực tiếp (promote khôi phục sao lưu qua được khóa
    /// thuần, thu hồi vẫn được).
    #[error("device registry not available")]
    AccountRestricted,
    /// Ứng viên đã từng có trong sổ (kể cả đã thu hồi): định danh
    /// không tái dùng, thiết bị thu hồi không hồi sinh.
    #[error("device registry not available")]
    CandidateAlreadyRegistered,
    /// Thiết bị phê duyệt là máy chính nhưng không đang `Active`
    /// trong sổ (đã thu hồi).
    #[error("device registry not available")]
    ApproverNotTrusted,
    /// Thiết bị phê duyệt không phải con trỏ máy chính hiện tại
    /// (thiết bị phụ/lạ), kể cả grant khai khống máy chính.
    #[error("device registry not available")]
    ApproverNotPrimary,
    /// Số thiết bị `Active` đã đạt trần CTO
    /// [`crate::cto_policy::MAX_TRUSTED_DEVICES`] (máy chính tính,
    /// `Revoked` không tính): đăng ký mới bị từ chối không mutate;
    /// thu hồi một thiết bị rồi đăng ký lại được (khác trần tần
    /// suất dưới: thu hồi không giải phóng suất tần suất).
    #[error("device registry not available")]
    TrustedDeviceLimitReached,
    /// Tần suất đăng ký thành công trong cửa sổ trượt nửa mở
    /// `(now - DEVICE_ENROLLMENT_WINDOW_SECS, now]` đã đạt trần
    /// CTO [`crate::cto_policy::DEVICE_ENROLLMENT_MAX_PER_WINDOW`]
    /// (genesis không tính, đã thu hồi vẫn tính, cả hai đường bằng
    /// chứng tính chung): đăng ký mới bị từ chối không mutate,
    /// không hiệu ứng, không tiêu hao định danh thao tác;
    /// exact-retry của lần đăng ký cuối vẫn `AlreadyApplied`.
    #[error("device registry not available")]
    EnrollmentRateLimitReached,
    #[error("device registry not available")]
    AssertionMismatch,
    #[error("device registry not available")]
    AssertionWindowTooLong,
    #[error("device registry not available")]
    AssertionOutsideValidityWindow,
    #[error("device registry not available")]
    GrantMismatch,
    #[error("device registry not available")]
    ObligationsMismatch,
    #[error("device registry not available")]
    GrantMethodNotAllowed,
    #[error("device registry not available")]
    GrantWindowTooLong,
    #[error("device registry not available")]
    GrantOutsideValidityWindow,
    /// Biên nhận nhận két gắn sai tài khoản/thao tác/đường/nguồn/
    /// đích/ảnh chụp.
    #[error("device registry not available")]
    ReceiptMismatch,
    /// `ExactRetry` trình cho thao tác không phải thử lại exact lần
    /// chuyển cuối.
    #[error("device registry not available")]
    ExactRetryNotAllowed,
    /// Thử lại lần chuyển cuối trình token/khóa khôi phục thay vì
    /// biên nhận `ExactRetry` tươi.
    #[error("device registry not available")]
    ExactRetryRequired,
    /// Thiết bị trình grant thu hồi không đang tin cậy trong
    /// sổ (lạ/đã thu hồi/không có thiết bị).
    #[error("device registry not available")]
    ActorNotTrusted,
    /// Tự thu hồi chính thiết bị đang trình: cấm fail-closed.
    #[error("device registry not available")]
    SelfRevocationNotAllowed,
    #[error("device registry not available")]
    TargetUnknown,
    #[error("device registry not available")]
    TargetAlreadyRevoked,
    #[error("device registry not available")]
    DestinationUnknown,
    #[error("device registry not available")]
    DestinationRevoked,
    /// Đích chuyển đã là máy chính (không phải thiết bị phụ).
    #[error("device registry not available")]
    DestinationIsPrimary,
    /// Promote khôi phục sao lưu khi máy chính cũ còn hoạt động
    /// (hoặc không có mục máy chính): cấm fail-closed (CTO D1,
    /// chống hai két song song).
    #[error("device registry not available")]
    PrimaryStillActive,
    /// Biên nhận khôi phục sao lưu ngoài hạn promote hoặc độ tươi
    /// chống rollback đã cũ: hoàn tất khôi phục trước mốc thu hồi
    /// máy chính cũ, ở tương lai so với `now`, đã đủ 30 ngày nửa
    /// mở từ mốc hoàn tất (CTO D5), còn bản `Writing`, sequence
    /// vượt bản `Complete` mới nhất, hoặc bản `Complete` mới hơn
    /// chưa marker; thiếu mốc thu hồi cũng fail-closed ở đây.
    #[error("device registry not available")]
    BackupRestoreReceiptStale,
    /// Chuyển trực tiếp nhưng máy chính hiện tại không còn hoạt động.
    #[error("device registry not available")]
    PrimaryNotActive,
    /// Slot pending đang `Pending` còn hạn với định danh khác:
    /// begin mới không ghi đè pending đang chờ.
    #[error("device registry not available")]
    PendingAlreadyExists,
    /// Không có slot pending khớp định danh trình lại (slot trống
    /// hoặc định danh khác) cho hủy/đăng ký.
    #[error("device registry not available")]
    PendingNotFound,
    /// Pending trình lại lệch ứng viên hoặc digest fingerprint/
    /// nền tảng so với slot: từ chối không tiêu hao pending.
    #[error("device registry not available")]
    PendingBindingMismatch,
    /// Pending khớp exact đã bị hủy (terminal).
    #[error("device registry not available")]
    PendingAlreadyCancelled,
    /// Pending khớp exact đã tiêu hao cho lần đăng ký trước
    /// (terminal, dùng một lần).
    #[error("device registry not available")]
    PendingAlreadyConsumed,
    /// Pending khớp exact đã hết TTL 15 phút theo đồng hồ
    /// (`now >= expires_at`, nửa mở).
    #[error("device registry not available")]
    PendingExpired,
    /// Thiết bị hủy pending không phải máy chính `Active` hiện tại
    /// cũng không phải chính ứng viên.
    #[error("device registry not available")]
    PendingCancelNotAllowed,
    /// Begin pending thành công trong cửa sổ trượt nửa mở giờ/
    /// ngày đã đạt trần CTO theo tài khoản
    /// ([`crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_HOUR`]/
    /// [`crate::cto_policy::PENDING_DEVICE_BEGIN_HOUR_WINDOW_SECS`]
    /// giây và
    /// [`crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_DAY`]/
    /// [`crate::cto_policy::PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS`]
    /// giây, đếm chung mọi ứng viên/pending/digest): begin mới bị
    /// từ chối không mutate, không hiệu ứng, không tăng
    /// `generation`, giữ nguyên slot hiện tại; thử lại exact còn
    /// hạn vẫn `AlreadyPending`, hủy/đăng ký/thu hồi/chuyển máy
    /// chính không bị lỗi này chặn. Ra ngoài chỉ `public_code`
    /// generic, không `retry-after`/số đếm.
    #[error("device registry not available")]
    PendingBeginRateLimitReached,
    /// Begin đầu tiên trên aggregate legacy chưa từng begin
    /// ([`LegacyPendingProvenance`] với `first_begin_at` là
    /// `None`) tại `now == last_event_at`: mốc begin đầu tiên
    /// phải strictly sau mốc sự kiện cuối để tách exact các
    /// đăng ký legacy (đăng ký đúng mốc begin đầu tiên sẽ bị
    /// đếm thành đăng ký thường). Không mutate; thử lại ở giây
    /// kế tiếp. Ra ngoài chỉ `public_code` generic như mọi biến
    /// thể, không mã công khai mới.
    #[error("device registry not available")]
    LegacyFirstBeginTooEarly,
    #[error("device registry not available")]
    Overflow,
    #[error("device registry not available")]
    InvalidRecord,
}

impl DeviceRegistryError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi biến thể.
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
    DeviceEntry,
    DeviceRegistrySnapshot,
    PendingDeviceBinding,
    PendingDeviceEnrollment,
    PendingDeviceOutcome,
    DeviceNotificationRecipient,
    VerifiedPendingDeviceRequestAssertion,
    VerifiedPendingDeviceCancellationAssertion,
    VerifiedPrimaryDeviceApprovalAssertion,
    VerifiedRecoveryKeyEnrollmentAssertion,
    VerifiedBackupRestorePromotionAssertion,
    VerifiedVaultReceiptAssertion,
    VaultTransferCompletion,
    EnrollmentEvidence,
    PromotionEvidence,
    InternalPromotionEvidence,
    DeviceRegistryEffect,
    DeviceRegistryOutcome,
    DeviceOperationFingerprint,
    DeviceLastOperation,
    LegacyPendingProvenance,
    DeviceRegistryError,
    AccountDeviceRegistryRecord,
    ExpectedDeviceBinding,
);

/// Thao tác đang xét, cho cổng hạn chế: chờ đổi email mất email cũ
/// chặn đăng ký (gồm begin pending) + chuyển máy chính mọi đường,
/// cho thu hồi + hủy pending. Khóa phòng thủ không kèm trục chờ
/// đổi email vẫn cho promote đường khôi phục sao lưu qua (khôi
/// phục khi khóa là đường phòng thủ/khôi phục đóng CTO-AUTH-01,
/// khớp `RestoreBackup`/`PromoteBackup` mint được khi khóa ở cổng
/// §4.4) nhưng chặn đăng ký + promote chuyển trực tiếp; khóa kèm
/// trục chờ thì promote khôi phục cũng bị chặn toàn tài khoản như
/// chờ đổi email thuần.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OperationKind {
    Enroll,
    Revoke,
    PromoteDirectTransfer,
    PromoteBackupRestore,
    PendingCancel,
}

/// Aggregate sổ thiết bị tin cậy của một tài khoản. Không `Clone`,
/// không `Default`: dựng khi tạo tài khoản + két
/// ([`AccountDeviceRegistry::create`]) hoặc
/// [`AccountDeviceRegistry::rehydrate`] từ bản ghi CSDL trong giao
/// dịch của thao tác. `Debug` chỉ lộ tên kiểu + `generation`, không
/// lộ định danh. Không chứa khóa/nội dung két.
pub struct AccountDeviceRegistry {
    account_id: AccountId,
    primary_device_id: DeviceId,
    /// Mục thiết bị sắp xếp tăng dần duy nhất theo `device_id`.
    devices: Vec<DeviceEntry>,
    /// Slot pending đăng ký thiết bị duy nhất; terminal giữ tới
    /// begin định danh mới thay thế, hết hạn suy theo đồng hồ.
    pending_device: Option<PendingDeviceEnrollment>,
    /// Mốc begin pending thành công gần nhất, không giảm, tối đa
    /// [`crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_DAY`]
    /// mốc; chỉ prune khi begin thành công. Rỗng đúng khi chưa
    /// từng có slot pending.
    pending_begin_history: Vec<UnixSeconds>,
    generation: u64,
    created_at: UnixSeconds,
    last_event_at: UnixSeconds,
    last_operation: Option<DeviceLastOperation>,
    /// Nguồn gốc legacy của đầu sổ đăng ký trước slice pending;
    /// `None` ở sổ thường (kể cả [`AccountDeviceRegistry::create`]).
    /// Begin đầu tiên trên aggregate legacy chưa từng begin
    /// chuyển `first_begin_at` từ `None` sang `Some(now)`, các
    /// thao tác khác giữ nguyên. Không nằm trong bản ghi: tầng
    /// gọi suy lại từ bundle persistence mỗi lần tải.
    legacy_pending_provenance: Option<LegacyPendingProvenance>,
}

impl fmt::Debug for AccountDeviceRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountDeviceRegistry")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: suy từ hàng tài
/// khoản hiện tại trong CSDL, không lấy từ chính bản ghi hay request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedDeviceBinding {
    pub account_id: AccountId,
    pub generation: u64,
    pub primary_device_id: DeviceId,
}

impl AccountDeviceRegistry {
    /// Dựng sổ cho tài khoản mới: thiết bị đầu tiên `Active` và là
    /// máy chính, `generation = 1`, chưa thao tác nào. Chỉ gọi trong
    /// giao dịch nguyên tử tạo tài khoản + két (FR-01) qua kế hoạch
    /// genesis [`crate::account_creation::plan_account_creation`];
    /// không tự cấp quyền tạo tài khoản và không bootstrap sổ rỗng
    /// bằng OTP.
    #[must_use]
    pub fn create(account_id: AccountId, initial_device_id: DeviceId, now: UnixSeconds) -> Self {
        Self {
            account_id,
            primary_device_id: initial_device_id,
            devices: vec![DeviceEntry {
                device_id: initial_device_id,
                status: DeviceStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            }],
            pending_device: None,
            pending_begin_history: Vec::new(),
            generation: 1,
            created_at: now,
            last_event_at: now,
            last_operation: None,
            legacy_pending_provenance: None,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Con trỏ máy chính. Có thể trỏ thiết bị đã thu hồi (khi đó
    /// không có máy chính đang hoạt động); xem
    /// [`AccountDeviceRegistry::active_primary_device_id`].
    #[must_use]
    pub const fn primary_device_id(&self) -> DeviceId {
        self.primary_device_id
    }

    /// Máy chính đang hoạt động nếu có: con trỏ máy chính khi thiết
    /// bị đó còn `Active`, ngược lại `None` (không tự nâng phụ).
    #[must_use]
    pub fn active_primary_device_id(&self) -> Option<DeviceId> {
        match self.device(self.primary_device_id) {
            Some(entry) if entry.status == DeviceStatus::Active => Some(self.primary_device_id),
            _ => None,
        }
    }

    /// Phiên bản bản ghi cho CAS: khởi đầu 1, tăng checked mỗi thao
    /// tác thành công, không tăng khi thử lại/từ chối.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    /// Mọi mục thiết bị, sắp xếp tăng dần duy nhất theo định danh.
    #[must_use]
    pub fn devices(&self) -> &[DeviceEntry] {
        &self.devices
    }

    /// Mục của một thiết bị nếu từng có trong sổ (kể cả đã thu hồi).
    #[must_use]
    pub fn device(&self, device_id: DeviceId) -> Option<DeviceEntry> {
        self.devices
            .binary_search_by_key(&device_id, |entry| entry.device_id)
            .ok()
            .map(|index| self.devices[index])
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<DeviceLastOperation> {
        self.last_operation
    }

    /// Slot pending hiện tại nếu có, kể cả terminal/hết hạn theo
    /// đồng hồ (slot chỉ bị thay bởi begin định danh mới).
    #[must_use]
    pub const fn pending_device(&self) -> Option<PendingDeviceEnrollment> {
        self.pending_device
    }

    /// Nguồn gốc legacy của aggregate nếu dựng qua
    /// [`AccountDeviceRegistry::rehydrate_with_legacy_provenance`];
    /// `None` ở sổ thường. Tầng gọi dùng để đối chiếu/trình lại
    /// cùng provenance khi dựng lại từ bản ghi đã lưu, hoặc suy
    /// lại từ bundle persistence (bản ghi không mang provenance).
    #[must_use]
    pub const fn legacy_pending_provenance(&self) -> Option<LegacyPendingProvenance> {
        self.legacy_pending_provenance
    }

    /// Mốc begin pending thành công gần nhất (không giảm, tối đa
    /// 10 mốc) làm căn cứ trần begin 5/giờ + 10/ngày theo tài
    /// khoản; mốc cuối bằng `created_at` của slot hiện tại khi có
    /// slot, rỗng khi chưa từng begin.
    #[must_use]
    pub fn pending_begin_history(&self) -> &[UnixSeconds] {
        &self.pending_begin_history
    }

    /// Pending đang chờ còn hạn tại `now`: slot `Pending` với
    /// `created_at <= now < expires_at` (nửa mở
    /// `[created_at, expires_at)`); chưa tới mốc tạo, terminal,
    /// hết hạn hay trống đều là `None`. Chỉ đọc, không mutate
    /// theo đồng hồ.
    #[must_use]
    pub fn active_pending_device(&self, now: UnixSeconds) -> Option<PendingDeviceEnrollment> {
        match self.pending_device {
            Some(pending)
                if pending.status == PendingDeviceStatus::Pending
                    && pending.created_at <= now
                    && now < pending.expires_at =>
            {
                Some(pending)
            }
            _ => None,
        }
    }

    /// Độ tin cậy của thiết bị đang trình thao tác — đường duy nhất
    /// suy độ tin cậy cho cổng §4.4/cổng quyền khác. `None` (máy lạ
    /// chỉ có phiên OTP) là `Untrusted`, định danh lạ là `Unknown`
    /// (fail-closed), đã thu hồi là `Revoked`, `Active` đúng con trỏ
    /// máy chính là `TrustedPrimary`, `Active` khác là
    /// `TrustedSecondary`.
    #[must_use]
    pub fn trust_state(&self, device_id: Option<DeviceId>) -> DeviceTrustState {
        let Some(device_id) = device_id else {
            return DeviceTrustState::Untrusted;
        };
        match self.device(device_id) {
            None => DeviceTrustState::Unknown,
            Some(entry) => match entry.status {
                DeviceStatus::Revoked => DeviceTrustState::Revoked,
                DeviceStatus::Active if device_id == self.primary_device_id => {
                    DeviceTrustState::TrustedPrimary
                }
                DeviceStatus::Active => DeviceTrustState::TrustedSecondary,
            },
        }
    }

    /// Bảng người nhận đóng của ba kind thông báo đăng ký thiết bị
    /// (AC-28): pending bắt đầu, pending bị hủy và đã đăng ký, với
    /// `subject_device_id` là ứng viên (hai kind pending) hoặc
    /// thiết bị vừa đăng ký (kind đã đăng ký). Trả push tới **mọi**
    /// thiết bị `Active` của đúng tài khoản này trừ chủ thể — máy
    /// chính và mọi máy phụ tin cậy, theo đúng thứ tự lưu trữ đã
    /// sắp xếp theo [`DeviceId`], tối đa
    /// [`crate::cto_policy::MAX_TRUSTED_DEVICES`] thiết bị — rồi
    /// đúng một [`DeviceNotificationRecipient::CurrentEmailIdentity`]
    /// ở cuối. Loại tuyệt đối: chủ thể (kể cả sau khi ứng viên đã
    /// đăng ký thành `Active`), thiết bị `Revoked`, máy lạ/phiên
    /// OTP, thành viên/cựu thành viên space, ops và tài khoản
    /// khác. Actor **không** bị loại: máy chính phê duyệt/hủy vẫn
    /// nhận push của chính sự kiện đó (ứng viên tự hủy thì ứng
    /// viên là chủ thể nên không nhận). Máy chính đã `Revoked` thì
    /// máy phụ `Active` + email vẫn nhận; không còn thiết bị
    /// `Active` nào ngoài chủ thể thì chỉ email — không chặn
    /// begin/đăng ký. Tầng gọi gọi hàm này **sau mutation, trong
    /// cùng giao dịch `Applied`** của sự kiện, đóng băng danh sách
    /// tại sự kiện (mỗi người nhận × kênh một bản ghi giao ở
    /// [`crate::notification_delivery`], ức chế lúc claim theo cơ
    /// chế sẵn có của sổ đó), phân giải `CurrentEmailIdentity`
    /// thành danh tính email hiện tại của tài khoản trong chính
    /// giao dịch đó. Thu hồi/chuyển máy chính dùng hai hàm bảng
    /// người nhận riêng dưới đây, không dùng hàm này; cảnh báo
    /// tần suất đăng ký giữ nguyên bảng riêng email + push máy
    /// chính của nó.
    #[must_use]
    pub fn device_enrollment_notification_recipients(
        &self,
        subject_device_id: DeviceId,
    ) -> Vec<DeviceNotificationRecipient> {
        self.notification_recipients_excluding_subjects(&[subject_device_id])
    }

    /// Bảng người nhận đóng của thông báo đã thu hồi thiết bị,
    /// với `revoked_device_id` là thiết bị chủ thể vừa bị thu
    /// hồi: push tới **mọi** thiết bị `Active` còn lại của đúng
    /// tài khoản này (máy chính/máy phụ tin cậy, gồm actor thu
    /// hồi — actor không bị loại), theo đúng thứ tự lưu trữ đã
    /// sắp xếp theo [`DeviceId`], rồi đúng một
    /// [`DeviceNotificationRecipient::CurrentEmailIdentity`] ở
    /// cuối. Thiết bị bị thu hồi không bao giờ nhận push của
    /// chính thông báo này: sau mutation nó đã `Revoked` nên tự
    /// bị loại, và chủ thể còn bị loại tường minh để bảng đúng
    /// cả khi tầng gọi hỏi trước mutation — máy bị thu hồi không
    /// được báo trước qua push trong lúc phiên/token của nó đang
    /// bị vô hiệu, nó biết qua lần kết nối kế tiếp/yêu cầu xóa
    /// két. Thu hồi máy chính thì máy phụ `Active` + email nhận;
    /// không còn máy `Active` nào thì chỉ email, không chặn thu
    /// hồi. Loại tuyệt đối thiết bị `Revoked` khác, máy lạ/phiên
    /// OTP, thành viên/cựu thành viên space, ops, tài khoản
    /// khác. Tầng gọi gọi hàm này **sau mutation, trong cùng
    /// giao dịch `Applied`** của lần thu hồi, đóng băng danh
    /// sách tại sự kiện, phân giải `CurrentEmailIdentity` thành
    /// danh tính email hiện tại trong chính giao dịch đó; ức chế
    /// lúc claim theo cơ chế sẵn có của
    /// [`crate::notification_delivery`].
    #[must_use]
    pub fn device_revoked_notification_recipients(
        &self,
        revoked_device_id: DeviceId,
    ) -> Vec<DeviceNotificationRecipient> {
        self.notification_recipients_excluding_subjects(&[revoked_device_id])
    }

    /// Bảng người nhận đóng của thông báo đã chuyển máy chính,
    /// với `from_device_id` là máy chính cũ và `to_device_id` là
    /// máy chính mới: push tới **mọi** thiết bị `Active` còn lại
    /// của đúng tài khoản này ngoài cả cặp chủ thể, theo đúng
    /// thứ tự lưu trữ đã sắp xếp theo [`DeviceId`], rồi đúng một
    /// [`DeviceNotificationRecipient::CurrentEmailIdentity`] ở
    /// cuối. Cả hai chủ thể đều không bao giờ nhận push của
    /// chính thông báo này, bất kể trạng thái sau chuyển: máy cũ
    /// còn `Active` thành phụ (chuyển trực tiếp) hay đã
    /// `Revoked` (mất máy nguồn/chuyển từ bản sao lưu) đều bị
    /// loại — không báo trước qua push việc hạ vai + yêu cầu xóa
    /// két đang chờ cho máy cũ có thể đã bị chiếm, máy cũ biết
    /// qua lần kết nối kế tiếp; máy mới là phía tham gia
    /// chuyển/khôi phục nên push cho nó không thêm giá trị nhân
    /// chứng. Nhân chứng độc lập là các máy phụ `Active` còn lại
    /// cộng email hiện tại; tài khoản chỉ có đúng cặp máy chủ thể
    /// thì chỉ email, không chặn chuyển máy chính. Loại tuyệt
    /// đối thiết bị `Revoked`, máy lạ/phiên OTP, thành viên/cựu
    /// thành viên space, ops, tài khoản khác. Tầng gọi gọi hàm
    /// này **sau mutation, trong cùng giao dịch `Applied`** của
    /// lần chuyển, đóng băng danh sách tại sự kiện, phân giải
    /// `CurrentEmailIdentity` thành danh tính email hiện tại
    /// trong chính giao dịch đó; ức chế lúc claim theo cơ chế
    /// sẵn có của [`crate::notification_delivery`].
    #[must_use]
    pub fn primary_transferred_notification_recipients(
        &self,
        from_device_id: DeviceId,
        to_device_id: DeviceId,
    ) -> Vec<DeviceNotificationRecipient> {
        self.notification_recipients_excluding_subjects(&[from_device_id, to_device_id])
    }

    /// Nhân bảng người nhận năm kind thiết bị: push mọi thiết bị
    /// `Active` trừ các chủ thể của sự kiện + đúng một email
    /// hiện tại ở cuối. Chỉ ba hàm bảng đóng trên gọi hàm này với
    /// đúng tập chủ thể của kind của chúng; không phơi tập chủ
    /// thể tùy ý ra API.
    fn notification_recipients_excluding_subjects(
        &self,
        subject_device_ids: &[DeviceId],
    ) -> Vec<DeviceNotificationRecipient> {
        self.devices
            .iter()
            .filter(|entry| {
                entry.status == DeviceStatus::Active
                    && !subject_device_ids.contains(&entry.device_id)
            })
            .map(|entry| DeviceNotificationRecipient::PushDevice {
                device_id: entry.device_id,
            })
            .chain(std::iter::once(
                DeviceNotificationRecipient::CurrentEmailIdentity,
            ))
            .collect()
    }

    fn is_trusted(&self, device_id: DeviceId) -> bool {
        matches!(
            self.device(device_id),
            Some(entry) if entry.status == DeviceStatus::Active
        )
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), DeviceRegistryError> {
        if now < self.last_event_at {
            return Err(DeviceRegistryError::ClockRollback);
        }
        Ok(())
    }

    /// Bước ảnh chụp + hạn chế: tài khoản/con trỏ máy chính khớp sổ,
    /// tài khoản `Active` (`Unknown` fail-closed), hạn chế `Unknown`
    /// chặn mọi, chờ đổi email mất email cũ chặn đăng ký/chuyển máy
    /// chính mọi đường và cho thu hồi/hủy pending; khóa phòng thủ
    /// không kèm trục chờ cho thêm promote khôi phục sao lưu qua
    /// (đăng ký + promote chuyển trực tiếp vẫn chặn), khóa kèm trục
    /// chờ chặn promote khôi phục như chờ thuần. Áp cả cho thử lại.
    fn check_snapshot(
        &self,
        snapshot: &DeviceRegistrySnapshot,
        kind: OperationKind,
    ) -> Result<(), DeviceRegistryError> {
        if snapshot.account_id != self.account_id
            || snapshot.primary_device_id != self.primary_device_id
        {
            return Err(DeviceRegistryError::SnapshotMismatch);
        }
        match snapshot.account_state {
            AccountState::Active => {}
            AccountState::Inactive => return Err(DeviceRegistryError::AccountNotActive),
            AccountState::Unknown => return Err(DeviceRegistryError::AccountStateUnknown),
        }
        match snapshot.restriction {
            AccountRestriction::None => Ok(()),
            AccountRestriction::Unknown => Err(DeviceRegistryError::RestrictionUnknown),
            // Khóa phòng thủ thuần (không trục chờ đổi email):
            // thu hồi/hủy pending phòng thủ đi được (trục khởi tạo
            // chờ của thu hồi kiểm lại lúc tiêu thụ grant ở
            // `revoke_device`) và promote khôi
            // phục sao lưu đi được — khôi phục khi khóa là đường
            // phòng thủ/khôi phục đóng, máy chính cũ đã thu hồi +
            // khẳng định khóa tươi/biên nhận vẫn kiểm đầy đủ ở
            // `promote_primary`; đăng ký máy mới và promote chuyển
            // trực tiếp vẫn bị chặn khi khóa.
            AccountRestriction::Locked {
                pending_email_change_initiator: None,
            } => match kind {
                OperationKind::Revoke
                | OperationKind::PendingCancel
                | OperationKind::PromoteBackupRestore => Ok(()),
                OperationKind::Enroll | OperationKind::PromoteDirectTransfer => {
                    Err(DeviceRegistryError::AccountRestricted)
                }
            },
            // Chờ đổi email mất email cũ, thuần hoặc kèm khóa:
            // trục chờ chặn đăng ký + chuyển máy chính mọi đường
            // (gồm promote khôi phục, chặn toàn tài khoản), chỉ
            // thu hồi/hủy pending phòng thủ đi tiếp tới kiểm trục
            // khởi tạo lúc tiêu thụ ở `revoke_device`.
            AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
            | AccountRestriction::Locked {
                pending_email_change_initiator: Some(_),
            } => match kind {
                OperationKind::Revoke | OperationKind::PendingCancel => Ok(()),
                OperationKind::Enroll
                | OperationKind::PromoteDirectTransfer
                | OperationKind::PromoteBackupRestore => {
                    Err(DeviceRegistryError::AccountRestricted)
                }
            },
        }
    }

    /// Cửa sổ bằng chứng dùng chung khẳng định/biên nhận/grant §4.4
    /// (grant kiểm lại ở aggregate, defense-in-depth kể cả grant đã
    /// qua cổng thật): độ dài checked không vượt trần chính sách
    /// của sổ (đúng trần được chấp nhận), chứa `now` theo
    /// `observed_at <= now < valid_until`, không quan sát trước mốc
    /// sự kiện cuối. Chỉ biến thể lỗi khác nhau theo loại bằng chứng.
    fn check_window(
        &self,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
        too_long: DeviceRegistryError,
        outside: DeviceRegistryError,
    ) -> Result<(), DeviceRegistryError> {
        match valid_until.get().checked_sub(observed_at.get()) {
            Some(window) if window <= policy.max_assertion_window_secs => {}
            Some(_) | None => return Err(too_long),
        }
        if observed_at < self.last_event_at || !(observed_at <= now && now < valid_until) {
            return Err(outside);
        }
        Ok(())
    }

    fn check_assertion_window(
        &self,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<(), DeviceRegistryError> {
        self.check_window(
            observed_at,
            valid_until,
            policy,
            now,
            DeviceRegistryError::AssertionWindowTooLong,
            DeviceRegistryError::AssertionOutsideValidityWindow,
        )
    }

    fn check_grant_window(
        &self,
        grant: &SensitiveActionGrant,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<(), DeviceRegistryError> {
        self.check_window(
            grant.observed_at(),
            grant.valid_until(),
            policy,
            now,
            DeviceRegistryError::GrantWindowTooLong,
            DeviceRegistryError::GrantOutsideValidityWindow,
        )
    }

    /// Gắn kết grant §4.4: tài khoản, action exact, UUID trùng thao
    /// tác và cờ thử lại đổi email `false` ngay ở bước gắn kết —
    /// lệch bất kỳ trục nào là `GrantMismatch` — rồi nghĩa vụ rỗng
    /// và phương thức: mật khẩu két/sinh trắc học cho mọi action ở
    /// đây; khóa khôi phục chỉ cho `RevokeDevice` đích đúng con trỏ
    /// máy chính hiện tại (CTO D1), không enroll, không thu hồi máy
    /// phụ. Thiết bị trình grant kiểm tại chỗ gọi (đang tin cậy,
    /// khác đích). Cửa sổ kiểm riêng sau mọi gắn kết.
    fn check_grant_binding(
        &self,
        grant: &SensitiveActionGrant,
        operation_id: DeviceOperationId,
        action: SensitiveAction,
    ) -> Result<(), DeviceRegistryError> {
        if grant.account_id() != self.account_id
            || grant.action() != action
            || grant.operation_id().as_uuid() != operation_id.as_uuid()
            || grant.is_pending_email_change_retry()
            || !grant.binding().is_valid()
        {
            return Err(DeviceRegistryError::GrantMismatch);
        }
        if !grant.obligations().is_empty() {
            return Err(DeviceRegistryError::ObligationsMismatch);
        }
        match grant.method() {
            ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet => {
                Ok(())
            }
            ReauthenticationMethod::RecoveryKey
                if matches!(
                    action,
                    SensitiveAction::RevokeDevice { target_device }
                        if target_device == self.primary_device_id
                ) =>
            {
                Ok(())
            }
            ReauthenticationMethod::RecoveryKey | ReauthenticationMethod::Unknown => {
                Err(DeviceRegistryError::GrantMethodNotAllowed)
            }
        }
    }

    /// Nhận diện thử lại cho đăng ký/thu hồi: cùng định danh với thao
    /// tác cuối thì fingerprint trình lại phải exact, khác là xung
    /// đột. Trả `true` khi là thử lại exact.
    fn identify_retry(
        &self,
        operation_id: DeviceOperationId,
        fingerprint: DeviceOperationFingerprint,
    ) -> Result<bool, DeviceRegistryError> {
        match self.last_operation {
            Some(last) if last.id == operation_id => {
                if last.fingerprint == fingerprint {
                    Ok(true)
                } else {
                    Err(DeviceRegistryError::OperationConflict)
                }
            }
            _ => Ok(false),
        }
    }

    fn next_generation(&self) -> Result<u64, DeviceRegistryError> {
        self.generation
            .checked_add(1)
            .ok_or(DeviceRegistryError::Overflow)
    }

    /// Ghi kết cục một thao tác đã qua mọi cổng. Chỉ gọi sau khi mọi
    /// kiểm tra/overflow đã xong để từ chối không đổi trạng thái.
    fn record_operation(
        &mut self,
        generation: u64,
        operation_id: DeviceOperationId,
        fingerprint: DeviceOperationFingerprint,
        outcome: DeviceRecordedOutcome,
        now: UnixSeconds,
    ) {
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = Some(DeviceLastOperation {
            id: operation_id,
            fingerprint,
            outcome,
            recorded_at: now,
            resulting_primary_device_id: self.primary_device_id,
        });
    }

    /// Mở đầu chung begin/hủy pending: đồng hồ, ảnh chụp theo loại
    /// thao tác, chính sách — đúng thứ tự này trước gắn kết khẳng
    /// định và cửa sổ ở từng đường.
    fn check_pending_preamble(
        &self,
        snapshot: &DeviceRegistrySnapshot,
        kind: OperationKind,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<(), DeviceRegistryError> {
        self.check_clock(now)?;
        self.check_snapshot(snapshot, kind)?;
        policy.validate()
    }

    /// Slot pending còn mở cho hủy/đăng ký: terminal và hết hạn
    /// nửa mở (`now >= expires_at`) từ chối với lỗi riêng từng
    /// trạng thái, không tiêu hao slot. Thử lại hủy exact cùng
    /// actor kiểm trước ở đường hủy.
    fn check_pending_slot_open(
        slot: PendingDeviceEnrollment,
        now: UnixSeconds,
    ) -> Result<(), DeviceRegistryError> {
        match slot.status {
            PendingDeviceStatus::Cancelled => Err(DeviceRegistryError::PendingAlreadyCancelled),
            PendingDeviceStatus::Consumed => Err(DeviceRegistryError::PendingAlreadyConsumed),
            PendingDeviceStatus::Pending if now >= slot.expires_at => {
                Err(DeviceRegistryError::PendingExpired)
            }
            PendingDeviceStatus::Pending => Ok(()),
        }
    }

    /// Ghi mutation begin/hủy pending đã qua mọi cổng: tăng
    /// `generation` checked (đã tính trước) và mốc sự kiện cuối,
    /// không ghi thao tác cuối.
    fn record_pending_mutation(&mut self, generation: u64, now: UnixSeconds) {
        self.generation = generation;
        self.last_event_at = now;
    }

    /// Danh sách mốc đã sắp xếp sau khi bỏ đúng một mốc genesis
    /// `created_at` (mục genesis không tính vào tần suất đăng ký
    /// hay hạn chót thay slot hết hạn; thiết bị non-genesis cùng
    /// giây genesis vẫn còn trong danh sách).
    fn sorted_without_one_genesis(mut times: Vec<i128>, created_at: i128) -> Vec<i128> {
        if let Some(index) = times.iter().position(|at| *at == created_at) {
            times.remove(index);
        }
        times.sort_unstable();
        times
    }

    /// Trần begin pending thành công theo tài khoản đã chạm tại
    /// `now` chưa: đếm mốc lịch sử trong cửa sổ trượt nửa mở
    /// `(now - window, now]` (tính `i128`, không tràn ở cực trị)
    /// cho cả cửa sổ giờ lẫn ngày; đạt trần một trong hai là
    /// chặn. Chỉ đọc, không prune ở đây — prune chỉ khi begin
    /// thành công.
    fn pending_begin_rate_limited(&self, now: UnixSeconds) -> bool {
        let now = i128::from(now.get());
        let count_in = |window_secs: i64| {
            self.pending_begin_history
                .iter()
                .filter(|at| {
                    let at = i128::from(at.get());
                    at > now - i128::from(window_secs) && at <= now
                })
                .count()
        };
        count_in(crate::cto_policy::PENDING_DEVICE_BEGIN_HOUR_WINDOW_SECS)
            >= policy_count(crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_HOUR)
            || count_in(crate::cto_policy::PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS)
                >= policy_count(crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_DAY)
    }

    /// Ghi mốc một begin vừa thành công: prune mốc
    /// `<= now - PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS`, thêm
    /// `now`, giữ tối đa
    /// [`crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_DAY`]
    /// mốc gần nhất. Chỉ gọi trên đường `PendingCreated` sau khi
    /// mọi cổng (gồm trần begin và tràn) đã qua.
    fn record_pending_begin(&mut self, now: UnixSeconds) {
        let floor = i128::from(now.get())
            - i128::from(crate::cto_policy::PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS);
        self.pending_begin_history
            .retain(|at| i128::from(at.get()) > floor);
        self.pending_begin_history.push(now);
        let max_history = policy_count(crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_DAY);
        if self.pending_begin_history.len() > max_history {
            let excess = self.pending_begin_history.len() - max_history;
            self.pending_begin_history.drain(..excess);
        }
    }
}

impl AccountDeviceRegistry {
    /// Bắt đầu pending đăng ký thiết bị: ghi slot `Pending` duy
    /// nhất cho ứng viên chưa từng có trong sổ, TTL nửa mở
    /// `[now, now + PENDING_DEVICE_TTL_SECS)` 900 giây, gắn exact
    /// digest fingerprint/nền tảng của khẳng định yêu cầu server đã
    /// xác minh. Thứ tự kiểm: đồng hồ, ảnh chụp (loại đăng ký: hạn
    /// chế chờ đổi email chặn), chính sách, gắn kết khẳng định (tài
    /// khoản + digest hợp lệ), cửa sổ khẳng định, slot hiện tại,
    /// ứng viên mới, tràn `generation`/hạn. Slot `Pending` còn hạn
    /// không bị ghi đè: thử lại exact cùng định danh nhận
    /// `AlreadyPending` không gia hạn/không tăng `generation`, cùng
    /// định danh khác ứng viên/digest là `OperationConflict`, cùng
    /// định danh exact đã hết hạn là `PendingExpired`, khác định
    /// danh là `PendingAlreadyExists`; slot terminal/hết hạn chỉ bị
    /// thay bởi định danh mới (cùng định danh exact đã tiêu hao/hủy
    /// là `PendingAlreadyConsumed`/`PendingAlreadyCancelled`, định
    /// danh không tái dùng). Sau slot + ứng viên chưa đăng ký là
    /// trần begin thành công theo tài khoản 5/giờ + 10/ngày cửa sổ
    /// trượt nửa mở (chỉ `PendingCreated` tính, xoay ứng viên/
    /// pending/digest vẫn tính chung, chạm trần là
    /// `PendingBeginRateLimitReached` không mutate/giữ nguyên
    /// slot), rồi mới tràn `generation`/hạn. Begin không kiểm
    /// trần 10 `Active`/tần suất đăng ký 3, không giữ chỗ và
    /// không đòi máy chính `Active`; begin lúc đã đủ 10 máy vẫn
    /// thành công và vẫn tính vào trần begin.
    /// Thành công tăng `generation` checked, `last_event_at = now`,
    /// không ghi thao tác cuối, phát đúng một hiệu ứng
    /// `NotifyPendingDeviceBegun` (kể cả khi thay slot terminal/
    /// hết hạn, với định danh pending mới); thử lại exact
    /// `AlreadyPending` không hiệu ứng/không gia hạn; từ chối
    /// không mutate/không hiệu ứng, khẳng định đã trình bị cháy.
    /// Người nhận thông báo chốt sau mutation cùng giao dịch theo
    /// [`AccountDeviceRegistry::device_enrollment_notification_recipients`].
    /// Trên aggregate legacy chưa từng begin
    /// ([`LegacyPendingProvenance`]), begin đầu tiên đòi `now`
    /// strictly sau mốc sự kiện cuối
    /// (`LegacyFirstBeginTooEarly` khi bằng, sau kiểm slot/ứng
    /// viên, trước trần begin) và chốt mốc biên provenance tại
    /// `now`.
    ///
    /// # Errors
    ///
    /// [`DeviceRegistryError`] phân biệt lý do cho phía server theo
    /// thứ tự kiểm ở doc module; ra ngoài chỉ trả
    /// [`DeviceRegistryError::public_code`] generic.
    pub fn begin_pending_device(
        &mut self,
        snapshot: &DeviceRegistrySnapshot,
        assertion: VerifiedPendingDeviceRequestAssertion,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<PendingDeviceOutcome, DeviceRegistryError> {
        self.check_pending_preamble(snapshot, OperationKind::Enroll, policy, now)?;
        if assertion.account_id != self.account_id || !assertion.binding.is_valid() {
            return Err(DeviceRegistryError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        if let Some(slot) = self.pending_device {
            if slot.pending_id == assertion.pending_id {
                if slot.candidate_device_id != assertion.candidate_device_id
                    || slot.binding != assertion.binding
                {
                    return Err(DeviceRegistryError::OperationConflict);
                }
                match slot.status {
                    PendingDeviceStatus::Pending if now < slot.expires_at => {
                        return Ok(PendingDeviceOutcome::AlreadyPending);
                    }
                    PendingDeviceStatus::Pending => {
                        return Err(DeviceRegistryError::PendingExpired);
                    }
                    PendingDeviceStatus::Consumed => {
                        return Err(DeviceRegistryError::PendingAlreadyConsumed);
                    }
                    PendingDeviceStatus::Cancelled => {
                        return Err(DeviceRegistryError::PendingAlreadyCancelled);
                    }
                }
            }
            if slot.status == PendingDeviceStatus::Pending && now < slot.expires_at {
                return Err(DeviceRegistryError::PendingAlreadyExists);
            }
        }
        if self.device(assertion.candidate_device_id).is_some() {
            return Err(DeviceRegistryError::CandidateAlreadyRegistered);
        }
        // Begin đầu tiên trên aggregate legacy chưa từng begin
        // phải strictly sau mốc sự kiện cuối: mốc begin đầu tiên
        // là biên tách đăng ký legacy/thường của provenance, một
        // đăng ký legacy đúng giây đó sẽ bị đếm nhầm thành đăng
        // ký thường khi dựng lại. Đồng hồ lùi đã bị
        // `ClockRollback` chặn ở preamble nên ở đây chỉ còn
        // `now == last_event_at`.
        if matches!(
            self.legacy_pending_provenance,
            Some(provenance) if provenance.first_begin_at.is_none()
        ) && now == self.last_event_at
        {
            return Err(DeviceRegistryError::LegacyFirstBeginTooEarly);
        }
        if self.pending_begin_rate_limited(now) {
            return Err(DeviceRegistryError::PendingBeginRateLimitReached);
        }
        let generation = self.next_generation()?;
        let expires_at = now
            .get()
            .checked_add(crate::cto_policy::PENDING_DEVICE_TTL_SECS)
            .map(UnixSeconds::new)
            .ok_or(DeviceRegistryError::Overflow)?;
        self.pending_device = Some(PendingDeviceEnrollment {
            pending_id: assertion.pending_id,
            candidate_device_id: assertion.candidate_device_id,
            binding: assertion.binding,
            status: PendingDeviceStatus::Pending,
            created_at: now,
            expires_at,
            terminal_at: None,
            cancelled_by_device_id: None,
        });
        self.record_pending_begin(now);
        self.record_pending_mutation(generation, now);
        // Begin thành công đầu tiên của đầu sổ legacy chốt mốc
        // biên provenance tại `now` (đã đòi strictly sau mốc sự
        // kiện cuối ở trên); begin sau đó giữ nguyên mốc biên.
        if let Some(provenance) = self.legacy_pending_provenance.as_mut()
            && provenance.first_begin_at.is_none()
        {
            provenance.first_begin_at = Some(now);
        }
        Ok(PendingDeviceOutcome::PendingCreated {
            effects: vec![DeviceRegistryEffect::NotifyPendingDeviceBegun {
                pending_id: assertion.pending_id,
                candidate_device_id: assertion.candidate_device_id,
            }],
        })
    }

    /// Hủy pending đăng ký thiết bị đang chờ: chỉ máy chính
    /// `Active` hiện tại hoặc chính ứng viên hủy được, hạn chế chờ
    /// đổi email vẫn cho hủy (phòng thủ như thu hồi). Hủy không
    /// hạn mức/cooldown và không bị trần begin chặn, kể cả khi
    /// tài khoản đang chạm trần begin. Thứ tự kiểm:
    /// đồng hồ, ảnh chụp (loại hủy pending), chính sách, gắn kết
    /// khẳng định (tài khoản), cửa sổ, slot khớp định danh
    /// (`PendingNotFound` nếu trống/khác định danh), trạng thái
    /// slot, actor, tràn `generation`. Thử lại exact cùng actor sau
    /// hủy nhận `AlreadyApplied` không tăng `generation`; đã tiêu
    /// hao là `PendingAlreadyConsumed`, đã hủy bởi actor khác là
    /// `PendingAlreadyCancelled`, hết hạn là `PendingExpired`,
    /// actor khác (máy phụ/lạ/đã thu hồi/máy chính không `Active`)
    /// là `PendingCancelNotAllowed`. Thành công ghi `Cancelled` +
    /// `terminal_at = now` + actor hủy, tăng `generation` checked,
    /// `last_event_at = now`, không ghi thao tác cuối, phát đúng
    /// một hiệu ứng `NotifyPendingDeviceCancelled` mang lớp actor
    /// hủy; thử lại exact `AlreadyApplied` không hiệu ứng; từ
    /// chối không mutate/không hiệu ứng. Người nhận thông báo
    /// chốt sau mutation cùng giao dịch theo
    /// [`AccountDeviceRegistry::device_enrollment_notification_recipients`]
    /// với chủ thể là ứng viên.
    ///
    /// # Errors
    ///
    /// Như [`AccountDeviceRegistry::begin_pending_device`].
    pub fn cancel_pending_device(
        &mut self,
        snapshot: &DeviceRegistrySnapshot,
        assertion: VerifiedPendingDeviceCancellationAssertion,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<PendingDeviceOutcome, DeviceRegistryError> {
        self.check_pending_preamble(snapshot, OperationKind::PendingCancel, policy, now)?;
        if assertion.account_id != self.account_id {
            return Err(DeviceRegistryError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        let Some(slot) = self
            .pending_device
            .filter(|slot| slot.pending_id == assertion.pending_id)
        else {
            return Err(DeviceRegistryError::PendingNotFound);
        };
        if slot.status == PendingDeviceStatus::Cancelled
            && slot.cancelled_by_device_id == Some(assertion.actor_device_id)
        {
            return Ok(PendingDeviceOutcome::AlreadyApplied);
        }
        Self::check_pending_slot_open(slot, now)?;
        let actor_allowed = assertion.actor_device_id == slot.candidate_device_id
            || (assertion.actor_device_id == self.primary_device_id
                && self.is_trusted(assertion.actor_device_id));
        if !actor_allowed {
            return Err(DeviceRegistryError::PendingCancelNotAllowed);
        }
        let generation = self.next_generation()?;
        let cancelled_by = if assertion.actor_device_id == slot.candidate_device_id {
            PendingDeviceCanceller::Candidate
        } else {
            PendingDeviceCanceller::Primary
        };
        if let Some(pending) = self.pending_device.as_mut() {
            pending.status = PendingDeviceStatus::Cancelled;
            pending.terminal_at = Some(now);
            pending.cancelled_by_device_id = Some(assertion.actor_device_id);
        }
        self.record_pending_mutation(generation, now);
        Ok(PendingDeviceOutcome::PendingCancelled {
            effects: vec![DeviceRegistryEffect::NotifyPendingDeviceCancelled {
                pending_id: slot.pending_id,
                candidate_device_id: slot.candidate_device_id,
                cancelled_by,
            }],
        })
    }

    /// Đăng ký thiết bị tin cậy mới (FR-02): ứng viên chưa từng có
    /// trong sổ thành thiết bị phụ, tối đa
    /// [`crate::cto_policy::MAX_TRUSTED_DEVICES`] thiết bị `Active`
    /// (máy chính tính, `Revoked` không tính; vượt trần là
    /// [`DeviceRegistryError::TrustedDeviceLimitReached`] không
    /// mutate, exact-retry khi đủ trần vẫn `AlreadyApplied`), và
    /// tần suất đăng ký thành công tối đa
    /// [`crate::cto_policy::DEVICE_ENROLLMENT_MAX_PER_WINDOW`] lần
    /// trong cửa sổ trượt nửa mở 24 giờ (genesis không tính, đã
    /// thu hồi vẫn tính, cảnh báo khi số đếm sau đăng ký bằng đúng
    /// ngưỡng cảnh báo; vượt là
    /// [`DeviceRegistryError::EnrollmentRateLimitReached`] không
    /// mutate/không tiêu hao định danh, exact-retry tại trần vẫn
    /// `AlreadyApplied` không cảnh báo lại), bằng phê duyệt của
    /// **máy chính** đang `Active` khác ứng viên kèm grant §4.4
    /// `AddDevice` exact reauth trên đúng máy chính đó, hoặc khóa
    /// khôi phục không grant (kể cả khi vẫn còn thiết bị tin cậy,
    /// kể cả khi máy chính đã thu hồi). Thiết bị phụ phê duyệt là
    /// `ApproverNotPrimary`. Không biến thể OTP/passkey. Cả hai
    /// đường bắt buộc pending đang chờ khớp exact định danh/ứng
    /// viên/digest fingerprint/nền tảng và còn hạn TTL 15 phút
    /// (kiểm sau phê duyệt máy chính `Active`, trước trần/tần
    /// suất; lệch/hết hạn/đã hủy/đã tiêu hao từ chối không tiêu hao
    /// pending, trần/tần suất từ chối cũng không tiêu hao); thành
    /// công tiêu hao pending nguyên tử cùng thiết bị phụ + thao tác
    /// đã ghi. Thử lại exact thao tác cuối nhận `AlreadyApplied`
    /// sau kiểm ảnh chụp + bằng chứng tươi cùng fingerprint (gồm
    /// trục pending), không kiểm lại pending đã tiêu hao.
    ///
    /// # Errors
    ///
    /// [`DeviceRegistryError`] phân biệt lý do cho phía server theo
    /// thứ tự kiểm ở doc module; ra ngoài chỉ trả
    /// [`DeviceRegistryError::public_code`] generic.
    #[allow(clippy::too_many_arguments)]
    pub fn enroll_device(
        &mut self,
        operation_id: DeviceOperationId,
        candidate_device_id: DeviceId,
        snapshot: &DeviceRegistrySnapshot,
        evidence: EnrollmentEvidence,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryError> {
        self.check_clock(now)?;
        let (pending_id, pending_binding) = evidence.pending_axes();
        let fingerprint = DeviceOperationFingerprint::Enroll {
            candidate_device_id,
            pending_id,
            binding: pending_binding,
            method: evidence.method(),
            approver_device_id: evidence.approver_device_id(),
            reauth_method: evidence.reauth_method(),
        };
        let is_retry = self.identify_retry(operation_id, fingerprint)?;
        self.check_snapshot(snapshot, OperationKind::Enroll)?;
        policy.validate()?;
        // Gắn kết exact trước cửa sổ; phê duyệt tự phê duyệt (thiết bị
        // phê duyệt trùng ứng viên) là lệch gắn kết. Digest pending
        // của bằng chứng cũng phải hợp lệ ngay ở bước gắn kết này
        // (digest khác 0, đúng phiên bản), trước cửa sổ và trước
        // kiểm slot pending, như khẳng định begin.
        let (evidence_account, evidence_operation, evidence_candidate) = evidence.binding();
        if evidence_account != self.account_id
            || evidence_operation != operation_id
            || evidence_candidate != candidate_device_id
            || evidence.approver_device_id() == Some(candidate_device_id)
            || !pending_binding.is_valid()
        {
            return Err(DeviceRegistryError::AssertionMismatch);
        }
        // Grant phê duyệt: gắn kết exact (tài khoản, action
        // `AddDevice` đúng ứng viên, UUID trùng thao tác, nghĩa vụ
        // rỗng, phương thức mật khẩu két/sinh trắc) và thiết bị trình
        // grant đúng thiết bị phê duyệt trong khẳng định, trước cửa
        // sổ. Máy phụ trình grant khai khống máy chính vẫn qua được
        // gắn kết này nếu grant.device_id == approver, nhưng bị
        // chặn ở kiểm máy chính dưới đây.
        if let EnrollmentEvidence::PrimaryDeviceApproval { assertion, grant } = &evidence {
            self.check_grant_binding(
                grant,
                operation_id,
                SensitiveAction::AddDevice {
                    new_device: candidate_device_id,
                },
            )?;
            if grant.device_id() != Some(assertion.approver_device_id) {
                return Err(DeviceRegistryError::GrantMismatch);
            }
        }
        let (observed_at, valid_until) = evidence.window();
        self.check_assertion_window(observed_at, valid_until, policy, now)?;
        if let EnrollmentEvidence::PrimaryDeviceApproval { grant, .. } = &evidence {
            self.check_grant_window(grant, policy, now)?;
        }
        if is_retry {
            return Ok(DeviceRegistryOutcome::AlreadyApplied);
        }
        if self.device(candidate_device_id).is_some() {
            return Err(DeviceRegistryError::CandidateAlreadyRegistered);
        }
        if let Some(approver) = evidence.approver_device_id() {
            if approver != self.primary_device_id {
                return Err(DeviceRegistryError::ApproverNotPrimary);
            }
            if !self.is_trusted(approver) {
                return Err(DeviceRegistryError::ApproverNotTrusted);
            }
        }
        // Pending bắt buộc cả hai đường, kiểm sau phê duyệt máy
        // chính `Active`, trước trần 10/tần suất: slot phải tồn
        // tại, định danh/ứng viên/digest khớp exact, đang `Pending`
        // và còn hạn nửa mở. Lệch bất kỳ trục nào từ chối không
        // tiêu hao pending (máy chính hủy tường minh); trần/tần
        // suất từ chối ở dưới cũng không tiêu hao pending.
        let Some(slot) = self.pending_device else {
            return Err(DeviceRegistryError::PendingNotFound);
        };
        if slot.pending_id != pending_id
            || slot.candidate_device_id != candidate_device_id
            || slot.binding != pending_binding
        {
            return Err(DeviceRegistryError::PendingBindingMismatch);
        }
        Self::check_pending_slot_open(slot, now)?;
        let active_count = self
            .devices
            .iter()
            .filter(|entry| entry.status == DeviceStatus::Active)
            .count();
        if active_count
            >= usize::try_from(crate::cto_policy::MAX_TRUSTED_DEVICES).unwrap_or(usize::MAX)
        {
            return Err(DeviceRegistryError::TrustedDeviceLimitReached);
        }
        // Tần suất đăng ký: đếm cửa sổ trượt nửa mở
        // `(now - WINDOW, now]` mọi `enrolled_at` (cả `Revoked`,
        // cả hai đường bằng chứng), trừ đúng một mốc genesis
        // `created_at` nếu nằm trong cửa sổ (thiết bị non-genesis
        // đăng ký cùng giây genesis vẫn tính). Kiểm sau
        // exact-retry/ảnh chụp/chính sách/gắn kết/cửa sổ/ứng viên
        // mới/phê duyệt/trần `Active`, trước `next_generation`:
        // từ chối không mutate, không hiệu ứng, không tiêu hao
        // định danh; lần bị từ chối không vào sổ nên không tính.
        let window_start_exclusive =
            i128::from(now.get()) - i128::from(crate::cto_policy::DEVICE_ENROLLMENT_WINDOW_SECS);
        let in_window =
            |at: UnixSeconds| i128::from(at.get()) > window_start_exclusive && at <= now;
        let mut enrollment_count_before = self
            .devices
            .iter()
            .filter(|entry| in_window(entry.enrolled_at))
            .count();
        if in_window(self.created_at) {
            enrollment_count_before = enrollment_count_before.saturating_sub(1);
        }
        if enrollment_count_before
            >= usize::try_from(crate::cto_policy::DEVICE_ENROLLMENT_MAX_PER_WINDOW)
                .unwrap_or(usize::MAX)
        {
            return Err(DeviceRegistryError::EnrollmentRateLimitReached);
        }
        let generation = self.next_generation()?;
        let method = evidence.method();
        let mut effects = vec![
            DeviceRegistryEffect::RecordAudit {
                kind: DeviceRegistryAuditKind::DeviceEnrolled { method },
            },
            DeviceRegistryEffect::ProvisionDeviceKeys {
                device_id: candidate_device_id,
            },
            DeviceRegistryEffect::NotifyDeviceEnrolled {
                device_id: candidate_device_id,
            },
        ];
        // Cảnh báo đúng khi số đếm sau đăng ký bằng ngưỡng cảnh
        // báo (lần thứ hai trong cửa sổ), không cảnh báo lại ở lần
        // thứ ba hay exact-retry.
        if enrollment_count_before + 1
            == usize::try_from(crate::cto_policy::DEVICE_ENROLLMENT_WARN_AT).unwrap_or(usize::MAX)
        {
            effects.push(
                DeviceRegistryEffect::NotifyDeviceEnrollmentRateLimitWarning {
                    device_id: candidate_device_id,
                    primary_device_id: self.primary_device_id,
                },
            );
        }
        // Ứng viên chưa từng có đã kiểm ở trên nên tìm kiếm nhị phân
        // chắc chắn trượt và cho đúng vị trí chèn giữ thứ tự.
        let index = match self
            .devices
            .binary_search_by_key(&candidate_device_id, |entry| entry.device_id)
        {
            Ok(index) | Err(index) => index,
        };
        self.devices.insert(
            index,
            DeviceEntry {
                device_id: candidate_device_id,
                status: DeviceStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            },
        );
        // Tiêu hao pending nguyên tử cùng thiết bị phụ + thao tác
        // đã ghi: slot terminal giữ tới begin định danh mới.
        if let Some(pending) = self.pending_device.as_mut() {
            pending.status = PendingDeviceStatus::Consumed;
            pending.terminal_at = Some(now);
        }
        self.record_operation(
            generation,
            operation_id,
            fingerprint,
            DeviceRecordedOutcome::Enrolled,
            now,
        );
        Ok(DeviceRegistryOutcome::Enrolled { effects })
    }

    /// Thu hồi một thiết bị tin cậy: tiêu hao grant §4.4
    /// `RevokeDevice` gắn đúng đích từ thiết bị đang tin cậy khác
    /// đích, không nghĩa vụ, trong cửa sổ. Mật khẩu két/sinh trắc
    /// học mọi đích; khóa khôi phục chỉ đích đúng con trỏ máy chính
    /// hiện tại (CTO D1), đích máy phụ là `GrantMethodNotAllowed` ở
    /// gắn kết. Đích phải đang `Active`; tự thu hồi/presenter lạ bị
    /// chặn; thu hồi máy chính giữ con trỏ trỏ thiết bị đã thu hồi
    /// (không máy chính hoạt động, không tự nâng phụ) và phát yêu
    /// cầu xóa két. Hạn chế chờ đổi email/khóa kiểm lại trục khởi
    /// tạo lúc tiêu thụ: phía khởi tạo (kể cả initiator `Unknown`)
    /// bị `AccountRestricted` kể cả grant mint trước hạn chế và thử
    /// lại exact, thiết bị khác thu hồi phòng thủ được. Thử lại
    /// exact nhận `AlreadyApplied` sau kiểm ảnh chụp + trục hạn chế
    /// + grant tươi cùng fingerprint, không tiêu hao lại grant.
    ///
    /// # Errors
    ///
    /// Như [`AccountDeviceRegistry::enroll_device`].
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_device(
        &mut self,
        operation_id: DeviceOperationId,
        target_device_id: DeviceId,
        snapshot: &DeviceRegistrySnapshot,
        grant: SensitiveActionGrant,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryError> {
        self.check_clock(now)?;
        let was_primary = target_device_id == self.primary_device_id;
        let fingerprint = DeviceOperationFingerprint::Revoke {
            target_device_id,
            actor_device_id: grant.device_id(),
            method: grant.method(),
            was_primary,
        };
        let is_retry = self.identify_retry(operation_id, fingerprint)?;
        self.check_snapshot(snapshot, OperationKind::Revoke)?;
        // Kiểm lại trục hạn chế/khởi tạo lúc tiêu thụ (Part A):
        // grant mint trước khi chờ đổi email/khóa xuất hiện không
        // lách được phía khởi tạo, kể cả thử lại exact; presenter
        // là thiết bị trình grant. Trước chính sách/gắn kết/cửa sổ/
        // kết cục thử lại và mọi mutate nên từ chối không đổi trạng
        // thái/generation/mốc sự kiện, không tiêu hao định danh.
        check_restriction_at_consume(
            snapshot.restriction,
            SensitiveAction::RevokeDevice {
                target_device: target_device_id,
            },
            grant.device_id(),
        )
        .map_err(|denial| match denial {
            SensitiveActionDenial::RestrictionUnknown => DeviceRegistryError::RestrictionUnknown,
            _ => DeviceRegistryError::AccountRestricted,
        })?;
        policy.validate()?;
        self.check_grant_binding(
            &grant,
            operation_id,
            SensitiveAction::RevokeDevice {
                target_device: target_device_id,
            },
        )?;
        self.check_grant_window(&grant, policy, now)?;
        if is_retry {
            return Ok(DeviceRegistryOutcome::AlreadyApplied);
        }
        let Some(actor) = grant.device_id().filter(|actor| self.is_trusted(*actor)) else {
            return Err(DeviceRegistryError::ActorNotTrusted);
        };
        if actor == target_device_id {
            return Err(DeviceRegistryError::SelfRevocationNotAllowed);
        }
        let Some(target) = self.device(target_device_id) else {
            return Err(DeviceRegistryError::TargetUnknown);
        };
        if target.status == DeviceStatus::Revoked {
            return Err(DeviceRegistryError::TargetAlreadyRevoked);
        }
        let generation = self.next_generation()?;
        let mut effects = vec![
            DeviceRegistryEffect::RecordAudit {
                kind: DeviceRegistryAuditKind::DeviceRevoked { was_primary },
            },
            DeviceRegistryEffect::InvalidateDeviceSessions {
                device_id: target_device_id,
            },
            DeviceRegistryEffect::InvalidateDeviceLeasesAndCache {
                device_id: target_device_id,
            },
            DeviceRegistryEffect::RotateEpochsOfMemberSpaces,
            DeviceRegistryEffect::InvalidatePendingVaultTransfersToDevice {
                device_id: target_device_id,
            },
        ];
        if was_primary {
            effects.push(DeviceRegistryEffect::RequireVaultWipeOnNextConnect {
                device_id: target_device_id,
            });
        }
        effects.push(DeviceRegistryEffect::NotifyDeviceRevoked {
            device_id: target_device_id,
        });
        // Đích tồn tại đã kiểm ở trên.
        if let Ok(index) = self
            .devices
            .binary_search_by_key(&target_device_id, |entry| entry.device_id)
        {
            self.devices[index].status = DeviceStatus::Revoked;
            self.devices[index].revoked_at = Some(now);
        }
        self.record_operation(
            generation,
            operation_id,
            fingerprint,
            DeviceRecordedOutcome::Revoked,
            now,
        );
        Ok(DeviceRegistryOutcome::Revoked { effects })
    }

    /// Chuyển vai máy chính sang thiết bị phụ `Active` đã nhận
    /// két (FR-02a) qua bề mặt `pub`: chỉ khôi phục sao lưu
    /// (khẳng định khóa tươi đúng loại đã khôi phục + biên nhận
    /// `BackupRestore` gắn exact chuỗi D5 và ba trục freshness
    /// mint từ aggregate sao lưu cùng giao dịch, nguồn là máy
    /// chính cũ và chỉ khi máy chính cũ đã `Revoked`, trong 30
    /// ngày nửa mở từ mốc hoàn tất khôi phục không trước mốc
    /// thu hồi, không bản `Writing` và không bản `Complete` mới
    /// hơn chưa marker trừ fallback qua marker; mật khẩu két
    /// chỉ trên máy đích tin cậy, máy chưa tin cậy fail-closed)
    /// và exact-retry lần chuyển cuối (chỉ biên nhận tươi, không
    /// kiểm lại trạng thái/hạn). Đường chuyển trực tiếp không
    /// trình qua hàm này được: token hoàn tất chỉ sống nội bộ
    /// trong composite domain
    /// [`crate::vault_transfer::VaultTransfer::effectuate_promote_complete`],
    /// caller ngoài crate domain không construct/obtain/nộp
    /// token được (kiểu token `pub` nameable, trường riêng tư,
    /// mint `pub(crate)`). Aggregate không tiêu thụ grant
    /// `RestoreBackup`/`PromoteBackup`. Hạn chế khóa phòng thủ
    /// thuần cho đường khôi phục qua nhưng chặn chuyển trực
    /// tiếp; trục chờ đổi email (thuần hoặc kèm khóa) chặn cả
    /// hai đường. Sau chuyển máy cũ còn `Active` thành phụ +
    /// yêu cầu xóa két; không xoay epoch/hủy phiên.
    ///
    /// # Errors
    ///
    /// Như [`AccountDeviceRegistry::enroll_device`].
    #[allow(clippy::too_many_arguments)]
    pub fn promote_primary(
        &mut self,
        operation_id: DeviceOperationId,
        destination_device_id: DeviceId,
        snapshot: &DeviceRegistrySnapshot,
        evidence: PromotionEvidence,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryError> {
        self.promote_primary_internal(
            operation_id,
            destination_device_id,
            snapshot,
            evidence.into_internal(),
            policy,
            now,
        )
    }

    /// Logic promote ba đường dùng chung nội bộ domain
    /// (`pub(crate)`): đường chuyển trực tiếp chỉ qua token
    /// hoàn tất [`VaultTransferCompletion`] mint tại
    /// `effectuate_promotion` nội bộ của
    /// [`crate::vault_transfer`] sau cửa sổ hủy promote, trong
    /// cùng giao dịch effectuate -> promote -> complete — grant
    /// §4.4 `TransferVault` đã tiêu thụ lúc khởi tạo chuyển két
    /// và grant `PromoteVaultTransfer` lúc khởi tạo promote,
    /// promote hiệu lực không trình grant, không tiêu hao
    /// `SensitiveOperationId`, fingerprint lấy phương thức từ
    /// token và mọi trục sao lưu `None`; token phải khớp tài
    /// khoản/nguồn/đích/ảnh chụp và bind exact phiên presenter
    /// sẽ trình promote (composite/bundle enforce trục phiên
    /// qua binding suy từ scope đích, aggregate này không
    /// enforce), con trỏ hiện tại đúng máy nguồn (nguồn
    /// `Active` hay `Revoked` đều được: mất máy nguồn sau khi
    /// lưu tạm, AC-35), đích phụ `Active`. Khôi phục sao lưu
    /// và exact-retry như [`Self::promote_primary`]. Thứ tự
    /// kiểm/fingerprint/effects giữ nguyên cho cả ba đường:
    /// đồng hồ → nhận diện thử lại mọi trục → ảnh chụp/hạn chế
    /// → chính sách → gắn kết exact → cửa sổ khẳng định rồi
    /// biên nhận → thử lại exact → trạng thái đích/máy chính cũ
    /// → hạn promote → ghi. Caller ngoài crate domain không
    /// gọi được hàm này và không nộp token vào được.
    ///
    /// # Errors
    ///
    /// Như [`AccountDeviceRegistry::enroll_device`].
    pub(crate) fn promote_primary_internal(
        &mut self,
        operation_id: DeviceOperationId,
        destination_device_id: DeviceId,
        snapshot: &DeviceRegistrySnapshot,
        evidence: InternalPromotionEvidence,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryError> {
        self.check_clock(now)?;
        // Nhận diện thử lại/xung đột mọi trục bằng chứng trình lại
        // so với lần chuyển cuối đã ghi, trước mọi kiểm khác (CTO
        // D5): gồm trục chuỗi khôi phục của biên nhận.
        let (evidence_source, evidence_destination, evidence_path, evidence_snapshot) =
            evidence.axes();
        let is_retry = match self.last_operation {
            Some(last) if last.id == operation_id => match last.fingerprint {
                DeviceOperationFingerprint::Promote {
                    from_device_id,
                    to_device_id,
                    path,
                    vault_snapshot_id,
                    method,
                    snapshot_sequence,
                    begin_operation_id,
                    complete_operation_id,
                    manifest_digest,
                    restore_completed_at,
                    latest_complete_sequence,
                    writing_present,
                    newer_complete_all_unusable,
                    ..
                } => {
                    let receipt_axes_match = match evidence.receipt() {
                        Some(receipt) => {
                            let expected_key_kind = match path {
                                PrimaryTransferPath::DirectTransfer => None,
                                PrimaryTransferPath::BackupRestore => Some(method),
                            };
                            receipt.snapshot_sequence == snapshot_sequence
                                && receipt.key_kind == expected_key_kind
                                && receipt.begin_operation_id == begin_operation_id
                                && receipt.complete_operation_id == complete_operation_id
                                && receipt.manifest_digest == manifest_digest
                                && receipt.restore_completed_at == restore_completed_at
                                && receipt.latest_complete_sequence == latest_complete_sequence
                                && receipt.writing_present == writing_present
                                && receipt.newer_complete_all_unusable
                                    == newer_complete_all_unusable
                        }
                        // Token/khẳng định promote trình cho thử lại:
                        // trục nguồn/đích/đường/ảnh chụp dưới đây quyết
                        // định xung đột hay ExactRetryRequired.
                        None => true,
                    };
                    if destination_device_id != to_device_id
                        || evidence_source != from_device_id
                        || evidence_destination != to_device_id
                        || evidence_path != path
                        || evidence_snapshot != vault_snapshot_id
                        || !receipt_axes_match
                    {
                        return Err(DeviceRegistryError::OperationConflict);
                    }
                    match evidence {
                        InternalPromotionEvidence::ExactRetry { .. } => true,
                        InternalPromotionEvidence::CompletedDirectTransfer { .. }
                        | InternalPromotionEvidence::BackupRestore { .. } => {
                            return Err(DeviceRegistryError::ExactRetryRequired);
                        }
                    }
                }
                DeviceOperationFingerprint::Enroll { .. }
                | DeviceOperationFingerprint::LegacyEnroll { .. }
                | DeviceOperationFingerprint::Revoke { .. } => {
                    return Err(DeviceRegistryError::OperationConflict);
                }
            },
            _ => {
                if matches!(evidence, InternalPromotionEvidence::ExactRetry { .. }) {
                    return Err(DeviceRegistryError::ExactRetryNotAllowed);
                }
                false
            }
        };
        // Cổng hạn chế phân biệt đường chuyển: promote khôi phục
        // sao lưu qua được khóa phòng thủ thuần, chuyển trực tiếp
        // thì không (trục chờ đổi email chặn cả hai). Đường suy từ
        // bằng chứng đã qua nhận diện thử lại ở trên; bằng chứng
        // khôi phục giả vẫn phải qua gắn kết/cửa sổ/trạng thái đầy
        // đủ phía dưới mới promote được.
        self.check_snapshot(
            snapshot,
            match evidence_path {
                PrimaryTransferPath::DirectTransfer => OperationKind::PromoteDirectTransfer,
                PrimaryTransferPath::BackupRestore => OperationKind::PromoteBackupRestore,
            },
        )?;
        policy.validate()?;
        // Gắn kết exact mọi bằng chứng trước mọi cửa sổ. Nguồn kỳ
        // vọng: chuyển mới là con trỏ máy chính hiện tại; thử lại
        // là máy nguồn đã ghi (đã đối chiếu ở bước nhận diện).
        let expected_source = if is_retry {
            evidence_source
        } else {
            self.primary_device_id
        };
        type BackupAxes = (
            Option<u64>,
            Option<VaultBackupOperationId>,
            Option<VaultBackupOperationId>,
            Option<[u8; 32]>,
            Option<UnixSeconds>,
            Option<u64>,
            Option<bool>,
            Option<bool>,
        );
        let (path, actor_device_id, method, backup_axes): (
            PrimaryTransferPath,
            Option<DeviceId>,
            ReauthenticationMethod,
            BackupAxes,
        ) = match &evidence {
            InternalPromotionEvidence::CompletedDirectTransfer { completion } => {
                if completion.account_id != self.account_id
                    || completion.source_device_id != self.primary_device_id
                    || completion.destination_device_id != destination_device_id
                {
                    return Err(DeviceRegistryError::ReceiptMismatch);
                }
                if !matches!(
                    completion.method,
                    ReauthenticationMethod::VaultPassword
                        | ReauthenticationMethod::BiometricCurrentSet
                ) {
                    return Err(DeviceRegistryError::GrantMethodNotAllowed);
                }
                (
                    PrimaryTransferPath::DirectTransfer,
                    Some(completion.source_device_id),
                    completion.method,
                    (None, None, None, None, None, None, None, None),
                )
            }
            InternalPromotionEvidence::BackupRestore { assertion, receipt } => {
                if assertion.account_id != self.account_id
                    || assertion.operation_id != operation_id
                    || assertion.destination_device_id != destination_device_id
                {
                    return Err(DeviceRegistryError::AssertionMismatch);
                }
                if !matches!(
                    assertion.key_kind,
                    ReauthenticationMethod::VaultPassword | ReauthenticationMethod::RecoveryKey
                ) {
                    return Err(DeviceRegistryError::GrantMethodNotAllowed);
                }
                if assertion.sequence == 0
                    || assertion.manifest_digest == [0; 32]
                    || assertion.begin_operation_id == assertion.complete_operation_id
                    || assertion.begin_operation_id.as_uuid() == operation_id.as_uuid()
                    || assertion.complete_operation_id.as_uuid() == operation_id.as_uuid()
                {
                    return Err(DeviceRegistryError::AssertionMismatch);
                }
                if receipt.path != PrimaryTransferPath::BackupRestore
                    || receipt.vault_snapshot_id != assertion.snapshot_id
                    || receipt.snapshot_sequence != Some(assertion.sequence)
                    || receipt.key_kind != Some(assertion.key_kind)
                    || receipt.begin_operation_id != Some(assertion.begin_operation_id)
                    || receipt.complete_operation_id != Some(assertion.complete_operation_id)
                    || receipt.manifest_digest != Some(assertion.manifest_digest)
                    || receipt.restore_completed_at.is_none()
                    || receipt.latest_complete_sequence != Some(assertion.latest_complete_sequence)
                    || receipt.writing_present != Some(assertion.writing_present)
                    || receipt.newer_complete_all_unusable
                        != Some(assertion.newer_complete_all_unusable)
                {
                    return Err(DeviceRegistryError::ReceiptMismatch);
                }
                (
                    PrimaryTransferPath::BackupRestore,
                    None,
                    assertion.key_kind,
                    (
                        receipt.snapshot_sequence,
                        receipt.begin_operation_id,
                        receipt.complete_operation_id,
                        receipt.manifest_digest,
                        receipt.restore_completed_at,
                        receipt.latest_complete_sequence,
                        receipt.writing_present,
                        receipt.newer_complete_all_unusable,
                    ),
                )
            }
            InternalPromotionEvidence::ExactRetry { receipt } => {
                let axes_valid = match receipt.path {
                    PrimaryTransferPath::DirectTransfer => {
                        receipt.snapshot_sequence.is_none()
                            && receipt.key_kind.is_none()
                            && receipt.begin_operation_id.is_none()
                            && receipt.complete_operation_id.is_none()
                            && receipt.manifest_digest.is_none()
                            && receipt.restore_completed_at.is_none()
                            && receipt.latest_complete_sequence.is_none()
                            && receipt.writing_present.is_none()
                            && receipt.newer_complete_all_unusable.is_none()
                    }
                    PrimaryTransferPath::BackupRestore => {
                        matches!(
                            receipt.key_kind,
                            Some(
                                ReauthenticationMethod::VaultPassword
                                    | ReauthenticationMethod::RecoveryKey
                            )
                        ) && matches!(receipt.snapshot_sequence, Some(sequence) if sequence > 0)
                            && matches!(receipt.manifest_digest, Some(digest) if digest != [0; 32])
                            && receipt.begin_operation_id.is_some()
                            && receipt.complete_operation_id.is_some()
                            && receipt.begin_operation_id != receipt.complete_operation_id
                            && receipt
                                .begin_operation_id
                                .is_some_and(|id| id.as_uuid() != operation_id.as_uuid())
                            && receipt
                                .complete_operation_id
                                .is_some_and(|id| id.as_uuid() != operation_id.as_uuid())
                            && receipt.restore_completed_at.is_some()
                            && receipt.writing_present == Some(false)
                            && matches!(
                                (
                                    receipt.snapshot_sequence,
                                    receipt.latest_complete_sequence,
                                    receipt.newer_complete_all_unusable,
                                ),
                                (Some(sequence), Some(latest), Some(newer_unusable))
                                    if latest >= sequence
                                        && (sequence == latest || newer_unusable)
                            )
                    }
                };
                if !axes_valid {
                    return Err(DeviceRegistryError::ReceiptMismatch);
                }
                (
                    receipt.path,
                    None,
                    ReauthenticationMethod::RecoveryKey,
                    (None, None, None, None, None, None, None, None),
                )
            }
        };
        if let Some(receipt) = evidence.receipt()
            && (receipt.account_id != self.account_id
                || receipt.operation_id != operation_id
                || receipt.source_device_id != expected_source
                || receipt.destination_device_id != destination_device_id)
        {
            return Err(DeviceRegistryError::ReceiptMismatch);
        }
        // Cửa sổ bằng chứng sau gắn kết: khẳng định khóa tươi trước,
        // biên nhận sau. Token hoàn tất không cửa sổ: mint và tiêu
        // hao trong cùng giao dịch effectuate -> promote -> complete.
        if let InternalPromotionEvidence::BackupRestore { assertion, .. } = &evidence {
            self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        }
        if let Some(receipt) = evidence.receipt() {
            self.check_assertion_window(receipt.observed_at, receipt.valid_until, policy, now)?;
        }
        if is_retry {
            return Ok(DeviceRegistryOutcome::AlreadyApplied);
        }
        // Điều kiện trạng thái chuyển mới.
        let Some(destination) = self.device(destination_device_id) else {
            return Err(DeviceRegistryError::DestinationUnknown);
        };
        if destination.status == DeviceStatus::Revoked {
            return Err(DeviceRegistryError::DestinationRevoked);
        }
        if destination_device_id == self.primary_device_id {
            return Err(DeviceRegistryError::DestinationIsPrimary);
        }
        let primary_entry = self.device(self.primary_device_id);
        match path {
            PrimaryTransferPath::DirectTransfer => {
                // Nguồn Active hay Revoked đều promote được (mất
                // máy nguồn sau khi lưu tạm, AC-35); con trỏ trỏ
                // thiết bị không có trong sổ là bản ghi hỏng.
                if primary_entry.is_none() {
                    return Err(DeviceRegistryError::PrimaryNotActive);
                }
            }
            PrimaryTransferPath::BackupRestore => {
                // CTO D1: chỉ promote khi máy chính cũ Revoked;
                // còn Active hoặc thiếu mục đều fail-closed.
                if !matches!(
                    primary_entry,
                    Some(entry) if entry.status == DeviceStatus::Revoked
                ) {
                    return Err(DeviceRegistryError::PrimaryStillActive);
                }
                // Hạn promote D5, sau trạng thái: hoàn tất khôi phục
                // không trước thu hồi máy chính cũ và promote trong
                // 30 ngày nửa mở từ mốc hoàn tất. Độ tươi chống
                // rollback cùng giao dịch: không bản Writing,
                // latest >= sequence > 0, sequence mới nhất hoặc
                // fallback qua mọi bản mới hơn đã marker — bản
                // Writing complete sau complete-restore làm promote
                // bản cũ stale ở đây.
                let revoked_at = primary_entry.and_then(|entry| entry.revoked_at);
                let restore_completed_at = backup_axes.4;
                let deadline_ok = match (revoked_at, restore_completed_at) {
                    (Some(revoked_at), Some(completed_at)) => {
                        let elapsed = i128::from(now.get()) - i128::from(completed_at.get());
                        completed_at >= revoked_at
                            && elapsed >= 0
                            && elapsed < i128::from(crate::cto_policy::BACKUP_PIN_MAX_SECS)
                    }
                    _ => false,
                };
                let freshness_ok = backup_axes.6 == Some(false)
                    && matches!(
                        (backup_axes.0, backup_axes.5, backup_axes.7),
                        (Some(sequence), Some(latest), Some(newer_unusable))
                            if sequence > 0
                                && latest >= sequence
                                && (sequence == latest || newer_unusable)
                    );
                if !deadline_ok || !freshness_ok {
                    return Err(DeviceRegistryError::BackupRestoreReceiptStale);
                }
            }
        }
        let generation = self.next_generation()?;
        let from_device_id = self.primary_device_id;
        let mut effects = vec![DeviceRegistryEffect::RecordAudit {
            kind: DeviceRegistryAuditKind::PrimaryTransferred { path },
        }];
        if matches!(
            primary_entry,
            Some(entry) if entry.status == DeviceStatus::Active
        ) {
            effects.push(DeviceRegistryEffect::RequireVaultWipeOnNextConnect {
                device_id: from_device_id,
            });
        }
        effects.push(DeviceRegistryEffect::NotifyPrimaryTransferred {
            from_device_id,
            to_device_id: destination_device_id,
        });
        let fingerprint = DeviceOperationFingerprint::Promote {
            from_device_id,
            to_device_id: destination_device_id,
            path,
            vault_snapshot_id: evidence_snapshot,
            actor_device_id,
            method,
            snapshot_sequence: backup_axes.0,
            begin_operation_id: backup_axes.1,
            complete_operation_id: backup_axes.2,
            manifest_digest: backup_axes.3,
            restore_completed_at: backup_axes.4,
            latest_complete_sequence: backup_axes.5,
            writing_present: backup_axes.6,
            newer_complete_all_unusable: backup_axes.7,
        };
        self.primary_device_id = destination_device_id;
        self.record_operation(
            generation,
            operation_id,
            fingerprint,
            DeviceRecordedOutcome::Promoted,
            now,
        );
        Ok(DeviceRegistryOutcome::Promoted { effects })
    }
}

/// Bản ghi lưu trữ của sổ thiết bị. Không `Clone`: một bản sao trong
/// bộ nhớ là một sổ song song sau khi bản gốc đã đổi. Chỉ đến từ
/// CSDL, không bao giờ nhận từ request, không chứa khóa/nội dung két.
pub struct AccountDeviceRegistryRecord {
    account_id: AccountId,
    primary_device_id: DeviceId,
    devices: Vec<DeviceEntry>,
    pending_device: Option<PendingDeviceEnrollment>,
    pending_begin_history: Vec<UnixSeconds>,
    generation: u64,
    created_at: UnixSeconds,
    last_event_at: UnixSeconds,
    last_operation: Option<DeviceLastOperation>,
}

impl AccountDeviceRegistryRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// [`AccountDeviceRegistry::rehydrate`], không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_storage(
        account_id: AccountId,
        primary_device_id: DeviceId,
        devices: Vec<DeviceEntry>,
        generation: u64,
        created_at: UnixSeconds,
        last_event_at: UnixSeconds,
        last_operation: Option<DeviceLastOperation>,
        pending_device: Option<PendingDeviceEnrollment>,
        pending_begin_history: Vec<UnixSeconds>,
    ) -> Self {
        Self {
            account_id,
            primary_device_id,
            devices,
            pending_device,
            pending_begin_history,
            generation,
            created_at,
            last_event_at,
            last_operation,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn primary_device_id(&self) -> DeviceId {
        self.primary_device_id
    }

    #[must_use]
    pub fn devices(&self) -> &[DeviceEntry] {
        &self.devices
    }

    #[must_use]
    pub const fn pending_device(&self) -> Option<PendingDeviceEnrollment> {
        self.pending_device
    }

    /// Mốc begin pending thành công gần nhất đã lưu (tối đa 10);
    /// tính nhất quán kiểm ở
    /// [`AccountDeviceRegistry::rehydrate`].
    #[must_use]
    pub fn pending_begin_history(&self) -> &[UnixSeconds] {
        &self.pending_begin_history
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<DeviceLastOperation> {
        self.last_operation
    }
}

impl AccountDeviceRegistry {
    /// Bản ghi để tầng gọi lưu trong cùng giao dịch/CAS `generation`
    /// với hiệu ứng đã phát.
    #[must_use]
    pub fn to_record(&self) -> AccountDeviceRegistryRecord {
        AccountDeviceRegistryRecord {
            account_id: self.account_id,
            primary_device_id: self.primary_device_id,
            devices: self.devices.clone(),
            pending_device: self.pending_device,
            pending_begin_history: self.pending_begin_history.clone(),
            generation: self.generation,
            created_at: self.created_at,
            last_event_at: self.last_event_at,
            last_operation: self.last_operation,
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, đối chiếu hàng rào kỳ vọng
    /// độc lập (tài khoản/`generation`/con trỏ máy chính phải bằng)
    /// và kiểm toàn bộ bất biến: lịch sử mốc begin pending thành
    /// công fail-closed (tối đa 10 mốc không giảm, mọi mốc trong
    /// `[created_at, last_event_at]` và
    /// `> slot.created_at - 86_400` vì prune tại begin của slot
    /// hiện tại, mọi bộ 6 mốc liên tiếp cách nhau ít nhất một cửa
    /// sổ giờ `t[i + 5] - t[i] >= 3_600`, có slot thì lịch sử
    /// không rỗng và mốc cuối bằng `slot.created_at`, không slot
    /// thì lịch sử rỗng, và độ dài lịch sử nằm trong trần/sàn số
    /// begin khả thi suy từ accounting `generation` ở dưới: trần
    /// là sàn begin theo slot cộng surplus, sàn là số begin
    /// trong cửa sổ ngày bị buộc bởi các lần đăng ký gần đây cộng
    /// slot hiện tại và — khi chuyển máy chính không thể hấp thụ
    /// surplus (sổ một thiết bị, chưa thao tác đóng nào, hoặc sổ
    /// đúng hai thiết bị mà thao tác cuối là đăng ký: ứng viên
    /// khác máy chính và không phải genesis nên máy chính là
    /// genesis, trước đăng ký cuối chỉ có genesis và chuyển máy
    /// chính sau đó sẽ ghi đè thao tác cuối, tức chưa từng chuyển
    /// máy chính) — tổng số begin tối thiểu trừ trần số begin cũ
    /// ngoài cửa sổ theo chính trần giờ/ngày; sổ hơn hai thiết bị
    /// thao tác cuối đăng ký vẫn có thể đã chuyển máy chính trước
    /// đăng ký cuối nên không áp sàn surplus này);
    /// `generation >= 1`; sổ không rỗng,
    /// sắp xếp tăng dần duy nhất, số mục không vượt `generation`;
    /// ít nhất một mục có `enrolled_at == created_at` (thiết bị
    /// genesis sinh cùng tài khoản/két); tần suất đăng ký khả thi
    /// (bỏ đúng một mốc genesis, 4 mốc non-genesis liên tiếp cách
    /// nhau ít nhất một cửa sổ 24 giờ, đúng bằng cửa sổ là khả
    /// thi); hiệu
    /// `generation - device_count` (tổng begin + hủy pending +
    /// thu hồi + chuyển máy chính) ít nhất
    /// `revoked_count + min_promotes + slot_floor`, trong đó
    /// `revoked_count` là số mục `Revoked` (mỗi mục như vậy đòi
    /// một thao tác thu hồi riêng), `min_promotes` là sàn số lần
    /// chuyển máy chính suy từ dãy con trỏ bắt buộc theo thứ tự
    /// thời gian: actor hủy pending khác ứng viên (máy chính lúc
    /// hủy), con trỏ ngay trước thao tác cuối (máy nguồn nếu
    /// thao tác cuối là chuyển máy chính, ngược lại con trỏ hiện
    /// tại) và con trỏ hiện tại — hai mốc bắt buộc khác nhau
    /// liên tiếp đòi một lần chuyển riêng trong khoảng giữa
    /// chúng (không lấy max, vì chuyển trước hủy không thỏa
    /// được chuyển sau hủy hay lần chuyển cuối), mốc bắt buộc
    /// đầu tiên đòi thêm một lần chuyển khi thiết bị đó chắc
    /// chắn không phải genesis (đăng ký sau mốc tạo, là ứng viên
    /// slot `Consumed` — kể cả ứng viên `Consumed` là máy chính
    /// đăng ký cùng giây genesis), hủy cùng giây thao tác cuối
    /// chuyển/thu hồi lấy thứ tự trước/sau ít chuyển nhất khả
    /// thi, và `slot_floor` là sàn begin/hủy
    /// theo slot hiện tại (mỗi thiết bị ngoài genesis tiêu hao
    /// một begin riêng; `Pending` cộng begin hiện tại chưa
    /// phục vụ đăng ký, `Cancelled` cộng thêm hủy của nó,
    /// `Consumed` là begin của chính lần đăng ký ứng viên đó),
    /// và surplus trên sàn đó lẻ chỉ khi một cơ chế lẻ khả thi
    /// (thay slot hết hạn trong một khoảng slot rảnh dài ít
    /// nhất TTL trước begin kế tiếp đã đếm, vòng chuyển qua
    /// thiết bị thứ ba/chu trình ba thiết bị trong đoạn con
    /// trỏ bắt buộc trước thao tác cuối, hoặc mốc bắt buộc đầu
    /// tiên có thể không phải genesis dù đăng ký cùng giây
    /// genesis; surplus chẵn luôn khả thi bằng vòng begin/hủy);
    /// sổ hơn một thiết bị bắt buộc còn slot (slot không bao
    /// giờ bị xóa); con trỏ máy chính có trong sổ; `Revoked`
    /// đúng khi có `revoked_at`; mốc đăng ký không trước mốc
    /// tạo, mốc thu hồi không trước mốc đăng ký, mọi mốc không
    /// sau mốc sự kiện cuối, mốc sự kiện cuối không ở tương lai
    /// so với `now`; `generation == 1` là genesis (một thiết bị
    /// máy chính `Active`, mọi mốc bằng mốc tạo, chưa thao tác,
    /// không pending); slot pending nhất quán (digest hợp lệ,
    /// hạn đúng `created_at + TTL`, trạng thái khớp
    /// terminal/cancelled_by trong nửa mở, ứng viên
    /// `Pending`/`Cancelled` chưa có trong sổ, ứng viên
    /// `Consumed` đăng ký đúng mốc tiêu hao và không phải máy
    /// genesis duy nhất, không thiết bị nào đăng ký sau mốc
    /// tạo slot hiện tại trừ ứng viên `Consumed` của chính slot
    /// đó, actor hủy khác ứng viên đã đăng ký
    /// không sau mốc hủy và chưa thu hồi trước mốc hủy, actor
    /// hủy khác con trỏ ngay trước thao tác cuối khi con trỏ đó
    /// đã thu hồi trước mốc hủy là bất khả thi (trừ hủy sau
    /// thao tác cuối hoặc hủy cùng giây thao tác cuối bởi máy
    /// chính hiện tại), hủy sau
    /// mốc ghi thao tác cuối — riêng thao tác cuối đăng ký tính
    /// cả hủy cùng mốc ghi, vì slot bị hủy phải begin sau khi
    /// slot đăng ký bị tiêu hao — chỉ do máy chính hiện tại
    /// đang `Active` hoặc chính ứng viên);
    /// `generation >= 2` chưa thao tác cuối chỉ khi slot
    /// `Pending`/`Cancelled` và sổ genesis-only (chỉ begin/hủy
    /// đã xảy ra, parity `generation` chẵn cho `Pending`/lẻ
    /// cho `Cancelled` trừ khi slot tạo cách mốc tạo sổ ít
    /// nhất TTL, tức đã thay slot hết hạn); có thao tác cuối
    /// thì mốc sự kiện cuối bằng max(mốc ghi thao tác cuối, mốc
    /// terminal/begin của pending), mọi mốc đăng ký/thu hồi
    /// không sau mốc ghi thao tác cuối, con trỏ kết quả là con
    /// trỏ hiện tại, và fingerprint khớp kết cục + trạng thái
    /// sổ (đăng ký: ứng viên `Active` phụ đăng ký đúng mốc ghi,
    /// phê duyệt khớp phương thức, thiết bị phê duyệt đúng con
    /// trỏ máy chính kết quả đang `Active` khác ứng viên kèm
    /// reauth mật khẩu két/sinh trắc (khóa khôi phục:
    /// approver/reauth `None`), digest pending hợp lệ và slot
    /// hiện tại hoặc là slot đã tiêu hao exact của lần đăng ký
    /// đó hoặc slot `Pending`/`Cancelled` định danh khác bắt
    /// đầu không trước mốc ghi; thu hồi: đích `Revoked` đúng mốc ghi, thiết bị
    /// trình `Active` khác đích, phương thức mật khẩu két/sinh trắc
    /// học, `was_primary` khớp con trỏ; chuyển: đích là con trỏ hiện
    /// tại `Active`, nguồn khác đích, chuyển trực tiếp nguồn `Active`
    /// hay `Revoked` (AC-35) kèm thiết bị trình là nguồn và mật khẩu
    /// két/sinh trắc học, khôi phục sao lưu nguồn `Revoked`, không
    /// thiết bị trình, khóa khôi phục).
    ///
    /// # Errors
    ///
    /// [`DeviceRegistryError::SnapshotMismatch`] khi hàng rào kỳ vọng
    /// lệch, [`DeviceRegistryError::InvalidRecord`] khi bất kỳ bất
    /// biến nào khác vỡ; cùng `public_code` generic.
    pub fn rehydrate(
        record: AccountDeviceRegistryRecord,
        expected: &ExpectedDeviceBinding,
        now: UnixSeconds,
    ) -> Result<Self, DeviceRegistryError> {
        Self::rehydrate_inner(record, expected, now, None)
    }

    /// Dựng lại aggregate của đầu sổ legacy đăng ký thiết bị
    /// trước slice pending (0026) từ bản ghi + [`LegacyPendingProvenance`]
    /// adapter suy từ bundle persistence một giao dịch (đầu sổ +
    /// mục thiết bị + begin refs, CAS `generation`; điều kiện
    /// bundle ở design note slice 0026). Mọi bất biến của
    /// [`AccountDeviceRegistry::rehydrate`] giữ nguyên, trừ
    /// đúng các điểm accounting phụ thuộc số đăng ký legacy
    /// `E_L` và mốc begin đầu tiên `t`:
    ///
    /// - Kiểm chéo provenance: `E_L >= 1`; chưa từng begin
    ///   (`t` là `None`) thì slot trống, lịch sử rỗng, hơn một
    ///   thiết bị và `E_L` bằng số thiết bị trừ genesis; đã
    ///   begin thì slot còn, `E_L` bằng exact số mục đăng ký
    ///   trước `t` trừ genesis và `created_at < t <=
    ///   slot.created_at`, mọi mốc lịch sử không trước `t` (và
    ///   `t` nằm trong lịch sử khi còn trong cửa sổ ngày của
    ///   slot). Genesis/`generation == 1` vẫn chối kể cả có
    ///   provenance.
    /// - Fingerprint [`DeviceOperationFingerprint::LegacyEnroll`]
    ///   chỉ hợp lệ ở đây, ứng viên đăng ký trước `t` (hoặc chưa
    ///   từng begin), approver theo đúng stance thường (máy phụ
    ///   duyệt chối); fingerprint đăng ký thường dưới provenance
    ///   đòi ứng viên đăng ký không trước `t`.
    /// - Accounting chỉnh đúng năm điểm: sàn slot trừ `E_L`
    ///   (đăng ký legacy không tiêu hao begin); sàn begin dùng
    ///   số đăng ký thường `(device_count - 1) - E_L` thay tổng
    ///   đăng ký (kể cả sàn tổng begin khi chuyển máy chính
    ///   không hấp thụ được surplus); sàn begin đăng ký gần chỉ
    ///   đếm đăng ký không trước `t`; trần begin cũ ngoài cửa sổ
    ///   neo tại `t` thay mốc tạo sổ; cơ chế lẻ thay slot hết
    ///   hạn chỉ tính khoảng từ `max(created_at, t)` và hạn
    ///   chót của đăng ký thường. Parity surplus, sàn chuyển
    ///   máy chính và actor hủy giữ nguyên, trừ hệ quả của
    ///   provenance chưa-từng-begin: chưa begin nào xảy ra nên
    ///   không vòng begin/hủy nào hấp thụ được surplus chẵn —
    ///   surplus chỉ còn do chuyển máy chính vượt sàn, và hình
    ///   dạng chuyển máy chính bất khả thi (đúng hai thiết bị,
    ///   thao tác cuối `LegacyEnroll`: trước đăng ký đó chỉ có
    ///   genesis nên không đích chuyển, chuyển/thu hồi sau đó
    ///   ghi đè thao tác cuối, begin sau đó tạo slot + chốt
    ///   `t`) đòi surplus bằng 0. Cổng hơn một thiết
    ///   bị mà slot trống chỉ mở khi provenance chưa-từng-begin
    ///   hợp lệ.
    ///
    /// Aggregate giữ provenance (xem
    /// [`AccountDeviceRegistry::legacy_pending_provenance`]);
    /// begin đầu tiên chuyển `t` từ `None` sang `Some(now)` và
    /// đòi `now` strictly sau mốc sự kiện cuối
    /// (`LegacyFirstBeginTooEarly`), đăng ký khi slot trống vẫn
    /// `PendingNotFound`. Bản ghi không mang provenance nên
    /// adapter suy lại từ bundle ở mỗi lần tải; provenance lệch
    /// bản ghi là `InvalidRecord` theo kiểm chéo trên, nhưng
    /// kiểm chéo chỉ là nhất quán với bản ghi — đầu sổ thường
    /// khai `t`/`E_L` sai sự thật mà nhất quán nội bộ vẫn được
    /// nhận và hạ được sàn accounting (rủi ro tồn dư ở
    /// [`LegacyPendingProvenance::from_persistence_bundle`]).
    /// Đầu sổ legacy mà `E_L` suy ra bằng 0 thì dùng
    /// [`AccountDeviceRegistry::rehydrate`] thường.
    ///
    /// # Errors
    ///
    /// Như [`AccountDeviceRegistry::rehydrate`]:
    /// [`DeviceRegistryError::SnapshotMismatch`] khi hàng rào kỳ
    /// vọng lệch, [`DeviceRegistryError::InvalidRecord`] khi bất
    /// kỳ bất biến/provenance nào khác vỡ; cùng `public_code`
    /// generic.
    pub fn rehydrate_with_legacy_provenance(
        record: AccountDeviceRegistryRecord,
        expected: &ExpectedDeviceBinding,
        now: UnixSeconds,
        provenance: LegacyPendingProvenance,
    ) -> Result<Self, DeviceRegistryError> {
        Self::rehydrate_inner(record, expected, now, Some(provenance))
    }

    fn rehydrate_inner(
        record: AccountDeviceRegistryRecord,
        expected: &ExpectedDeviceBinding,
        now: UnixSeconds,
        provenance: Option<LegacyPendingProvenance>,
    ) -> Result<Self, DeviceRegistryError> {
        if record.account_id != expected.account_id
            || record.generation != expected.generation
            || record.primary_device_id != expected.primary_device_id
        {
            return Err(DeviceRegistryError::SnapshotMismatch);
        }
        let invalid = DeviceRegistryError::InvalidRecord;
        // Trục provenance legacy (thường: `E_L = 0`, chưa có mốc
        // biên) cho năm điểm accounting chỉnh ở dưới; kiểm chéo
        // provenance với bản ghi ngay sau kiểm con trỏ máy chính.
        let legacy_enroll_count = provenance.map_or(0, |provenance| provenance.legacy_enroll_count);
        let first_begin_at = provenance.and_then(|provenance| provenance.first_begin_at);
        let device_count = u64::try_from(record.devices.len()).unwrap_or(u64::MAX);
        if record.generation == 0
            || record.devices.is_empty()
            || device_count > record.generation
            || record.created_at > record.last_event_at
            || record.last_event_at > now
        {
            return Err(invalid);
        }
        // Sắp xếp tăng dần duy nhất + nhất quán từng mục.
        let mut previous: Option<DeviceId> = None;
        for entry in &record.devices {
            if previous.is_some_and(|previous| previous >= entry.device_id)
                || entry.enrolled_at < record.created_at
                || entry.enrolled_at > record.last_event_at
            {
                return Err(invalid);
            }
            match (entry.status, entry.revoked_at) {
                (DeviceStatus::Active, None) => {}
                (DeviceStatus::Revoked, Some(revoked_at))
                    if revoked_at >= entry.enrolled_at && revoked_at <= record.last_event_at => {}
                (DeviceStatus::Active, Some(_)) | (DeviceStatus::Revoked, None) => {
                    return Err(invalid);
                }
                (DeviceStatus::Revoked, Some(_)) => return Err(invalid),
            }
            previous = Some(entry.device_id);
        }
        let lookup = |device_id: DeviceId| {
            record
                .devices
                .iter()
                .find(|entry| entry.device_id == device_id)
                .copied()
        };
        // Hai predicate dùng khắp kiểm bản ghi/surplus dưới đây:
        // thiết bị đang `Active` trong sổ, và ứng viên của slot
        // hiện tại đã tiêu hao (đăng ký qua chính slot đó).
        let is_active = |device_id: DeviceId| {
            matches!(
                lookup(device_id),
                Some(entry) if entry.status == DeviceStatus::Active
            )
        };
        let is_consumed_candidate = |device_id: DeviceId| {
            matches!(
                record.pending_device,
                Some(slot) if slot.status == PendingDeviceStatus::Consumed
                    && slot.candidate_device_id == device_id
            )
        };
        if lookup(record.primary_device_id).is_none() {
            return Err(invalid);
        }
        // Kiểm chéo provenance legacy với bản ghi, fail-closed:
        // `E_L >= 1` (đầu sổ không legacy dùng `rehydrate`
        // thường); chưa từng begin thì slot trống + lịch sử rỗng
        // + hơn một thiết bị + mọi thiết bị non-genesis đều
        // legacy (`E_L = device_count - 1`); đã begin thì slot
        // còn (slot không bao giờ bị xóa sau begin đầu tiên),
        // `created_at < t <= slot.created_at`, `E_L` bằng exact
        // số mục đăng ký trước `t` trừ genesis, mọi mốc lịch sử
        // không trước `t` và chính `t` nằm trong lịch sử khi còn
        // trong cửa sổ ngày của slot hiện tại (begin đầu tiên
        // chỉ bị prune khi ngoài cửa sổ đó). Genesis
        // `generation == 1` không qua được: một thiết bị thì
        // `E_L` exact bằng 0, hơn một thiết bị thì
        // `device_count > generation` đã chối ở trên.
        if let Some(provenance) = provenance {
            let provenance_ok = provenance.legacy_enroll_count >= 1
                && match provenance.first_begin_at {
                    None => {
                        record.pending_device.is_none()
                            && record.pending_begin_history.is_empty()
                            && record.devices.len() > 1
                            && provenance.legacy_enroll_count == device_count - 1
                    }
                    Some(first_begin_at) => {
                        let enrolled_before_first_begin = u64::try_from(
                            record
                                .devices
                                .iter()
                                .filter(|entry| entry.enrolled_at < first_begin_at)
                                .count(),
                        )
                        .unwrap_or(u64::MAX);
                        record.created_at < first_begin_at
                            && enrolled_before_first_begin >= 1
                            && provenance.legacy_enroll_count
                                == enrolled_before_first_begin - 1
                            && record.pending_device.is_some_and(|slot| {
                                first_begin_at <= slot.created_at
                                    && record
                                        .pending_begin_history
                                        .iter()
                                        .all(|at| *at >= first_begin_at)
                                    && (i128::from(first_begin_at.get())
                                        <= i128::from(slot.created_at.get())
                                            - i128::from(
                                                crate::cto_policy::PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS,
                                            )
                                        || record
                                            .pending_begin_history
                                            .contains(&first_begin_at))
                            })
                    }
                };
            if !provenance_ok {
                return Err(invalid);
            }
        }
        // Slot pending nhất quán: digest hợp lệ, hạn đúng
        // `created_at + TTL` checked, mốc tạo trong
        // `[created_at, last_event_at]` của sổ, trạng thái khớp
        // terminal/cancelled_by (terminal thuộc nửa mở
        // `[created_at, expires_at)`), ứng viên `Pending`/
        // `Cancelled` chưa từng có trong sổ và khác máy chính,
        // ứng viên `Consumed` có trong sổ đăng ký đúng mốc tiêu
        // hao và không phải thiết bị genesis duy nhất đăng ký đúng
        // mốc tạo sổ (begin đòi ứng viên chưa từng có trong sổ,
        // máy genesis đã có từ đầu; thiết bị đăng ký cùng giây
        // genesis thì còn một mục nữa cùng mốc tạo), `Cancelled`
        // ghi actor là ứng viên hoặc thiết bị trong sổ đã đăng ký
        // không sau mốc hủy và chưa thu hồi trước mốc hủy (actor
        // khác ứng viên phải là máy chính `Active` lúc hủy).
        // Genesis `generation == 1` không có pending.
        if let Some(pending) = record.pending_device {
            let expires_ok = pending
                .created_at
                .get()
                .checked_add(crate::cto_policy::PENDING_DEVICE_TTL_SECS)
                .is_some_and(|expires| expires == pending.expires_at.get());
            if record.generation == 1
                || !pending.binding.is_valid()
                || !expires_ok
                || pending.created_at < record.created_at
                || pending.created_at > record.last_event_at
            {
                return Err(invalid);
            }
            let terminal_in_window = pending.terminal_at.is_some_and(|terminal_at| {
                terminal_at >= pending.created_at && terminal_at < pending.expires_at
            });
            let candidate_entry = lookup(pending.candidate_device_id);
            let candidate_new = candidate_entry.is_none()
                && pending.candidate_device_id != record.primary_device_id;
            let consistent =
                match pending.status {
                    PendingDeviceStatus::Pending => {
                        pending.terminal_at.is_none()
                            && pending.cancelled_by_device_id.is_none()
                            && candidate_new
                    }
                    PendingDeviceStatus::Cancelled => terminal_in_window
                        && pending.cancelled_by_device_id.is_some_and(|cancelled_by| {
                            cancelled_by == pending.candidate_device_id
                                || matches!(
                                    (lookup(cancelled_by), pending.terminal_at),
                                    (Some(entry), Some(terminal_at))
                                        if entry.enrolled_at <= terminal_at
                                            && entry
                                                .revoked_at
                                                .is_none_or(|revoked_at| revoked_at >= terminal_at)
                                )
                        })
                        && candidate_new,
                    PendingDeviceStatus::Consumed => {
                        terminal_in_window
                            && pending.cancelled_by_device_id.is_none()
                            && matches!(
                                (candidate_entry, pending.terminal_at),
                                (Some(entry), Some(terminal_at))
                                    if entry.enrolled_at == terminal_at
                            )
                            && !(matches!(
                                candidate_entry,
                                Some(entry) if entry.enrolled_at == record.created_at
                            ) && record
                                .devices
                                .iter()
                                .filter(|entry| entry.enrolled_at == record.created_at)
                                .count()
                                == 1)
                    }
                };
            if !consistent {
                return Err(invalid);
            }
            // Slot hiện tại chiếm chỗ từ `created_at`: mọi lần
            // đăng ký sau mốc đó phải tiêu hao một slot, nhưng
            // slot đang chờ/hết hạn chặn begin mới, còn begin thay
            // slot terminal/hết hạn sẽ thay chính slot hiện tại.
            // Vì vậy không thiết bị nào đăng ký sau mốc tạo slot
            // hiện tại, trừ ứng viên `Consumed` của chính slot đó
            // (đăng ký đúng mốc tiêu hao). Đăng ký đúng mốc tạo
            // slot là thứ tự cùng giây trước begin, hợp lệ.
            if record.devices.iter().any(|entry| {
                entry.enrolled_at > pending.created_at && !is_consumed_candidate(entry.device_id)
            }) {
                return Err(invalid);
            }
        }
        // Lịch sử mốc begin pending thành công fail-closed: tối
        // đa trần ngày mốc, không giảm, mọi mốc trong
        // `[created_at, last_event_at]`, mọi bộ
        // `MAX_PER_HOUR + 1` mốc liên tiếp cách nhau ít nhất một
        // cửa sổ giờ (đúng bằng cửa sổ là khả thi vì nửa mở), có
        // slot thì lịch sử không rỗng, mốc cuối đúng mốc tạo slot
        // hiện tại (slot chỉ sinh bởi begin thành công ghi mốc
        // đó) và mọi mốc `> slot.created_at - cửa sổ ngày` (begin
        // của slot hiện tại đã prune mọi mốc
        // `<= slot.created_at - 86_400`, các mutation sau đó
        // không thêm mốc nên mốc stale đúng bằng biên cũng bất
        // khả thi, `slot.created_at - 86_399` là mốc cũ nhất còn
        // giữ được), không slot thì chưa từng begin nên lịch sử
        // rỗng. Trần/sàn độ dài theo accounting `generation` kiểm
        // sau khi tính surplus ở dưới. Không nới bất biến cũ nào
        // dưới đây.
        {
            let history = &record.pending_begin_history;
            let max_history = policy_count(crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_DAY);
            let hour_span = policy_count(crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_HOUR);
            let history_ok = history.len() <= max_history
                && history.windows(2).all(|pair| pair[0] <= pair[1])
                && history
                    .iter()
                    .all(|at| *at >= record.created_at && *at <= record.last_event_at)
                && history.windows(hour_span + 1).all(|span| {
                    i128::from(span[hour_span].get()) - i128::from(span[0].get())
                        >= i128::from(crate::cto_policy::PENDING_DEVICE_BEGIN_HOUR_WINDOW_SECS)
                })
                && match record.pending_device {
                    Some(slot) => {
                        history.last() == Some(&slot.created_at)
                            && history.iter().all(|at| {
                                i128::from(at.get())
                                    > i128::from(slot.created_at.get())
                                        - i128::from(
                                            crate::cto_policy::PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS,
                                        )
                            })
                    }
                    None => history.is_empty(),
                };
            if !history_ok {
                return Err(invalid);
            }
        }
        // Actor hủy khác ứng viên là máy chính `Active` lúc hủy.
        // Sau thao tác cuối đã ghi chỉ begin/hủy còn xảy ra mà
        // không ghi đè thao tác cuối và con trỏ không đổi, nên
        // hủy sau mốc ghi chỉ do máy chính hiện tại đang `Active`
        // hoặc chính ứng viên. Thao tác cuối đăng ký tính cả hủy
        // cùng mốc ghi: slot bị hủy là slot khác slot đã tiêu
        // hao cho lần đăng ký đó nên phải begin — và hủy — sau
        // lần đăng ký trong thứ tự thao tác, dù cùng một giây.
        // Hủy cùng mốc ghi thao tác cuối chuyển/thu hồi thì thứ
        // tự trước/sau đều khả thi (máy chính cũ hủy trước, máy
        // chính hiện tại hủy sau), không áp điều kiện này.
        let (cancel_actor, cancel_terminal_at) = match record.pending_device {
            Some(slot) if slot.status == PendingDeviceStatus::Cancelled => (
                slot.cancelled_by_device_id
                    .filter(|cancelled_by| *cancelled_by != slot.candidate_device_id),
                slot.terminal_at,
            ),
            _ => (None, None),
        };
        // Thao tác cuối là đăng ký (thường hay legacy): một
        // predicate dùng chung cho thứ tự hủy cùng giây ở đây
        // và sàn begin khi chuyển máy chính bất khả thi ở dưới.
        let last_is_enrollment = matches!(
            record.last_operation,
            Some(last)
                if matches!(
                    last.fingerprint,
                    DeviceOperationFingerprint::Enroll { .. }
                        | DeviceOperationFingerprint::LegacyEnroll { .. }
                )
        );
        let cancel_after_last = match (cancel_terminal_at, record.last_operation) {
            (Some(terminal_at), Some(last)) => {
                terminal_at > last.recorded_at
                    || (terminal_at == last.recorded_at && last_is_enrollment)
            }
            _ => false,
        };
        let cancel_same_second_ambiguous = match (cancel_terminal_at, record.last_operation) {
            (Some(terminal_at), Some(last)) => {
                terminal_at == last.recorded_at && !last_is_enrollment
            }
            _ => false,
        };
        if cancel_after_last
            && let Some(cancelled_by) = cancel_actor
            && (cancelled_by != record.primary_device_id || !is_active(cancelled_by))
        {
            return Err(invalid);
        }
        // Con trỏ ngay trước thao tác cuối: máy nguồn của lần
        // chuyển cuối, ngược lại con trỏ hiện tại (đăng ký/thu
        // hồi không đổi con trỏ); chưa thao tác cuối thì con trỏ
        // hiện tại.
        let primary = record.primary_device_id;
        let pre_last_primary = match record.last_operation {
            Some(last) => match last.fingerprint {
                DeviceOperationFingerprint::Promote { from_device_id, .. } => from_device_id,
                DeviceOperationFingerprint::Enroll { .. }
                | DeviceOperationFingerprint::LegacyEnroll { .. }
                | DeviceOperationFingerprint::Revoke { .. } => primary,
            },
            None => primary,
        };
        // Actor hủy khác ứng viên là máy chính `Active` lúc hủy.
        // Nếu actor đó khác con trỏ ngay trước thao tác cuối và
        // con trỏ đó đã thu hồi trước mốc hủy, con trỏ không thể
        // quay về nó sau hủy (đích chuyển phải `Active`), nên
        // bản ghi bất khả thi bất kể `generation` thừa. Ngoại lệ:
        // hủy sau thao tác cuối (actor đã bị ép là máy chính
        // hiện tại ở trên) và hủy cùng giây thao tác cuối bởi
        // chính máy chính hiện tại (hủy nằm sau thao tác cuối
        // trong thứ tự cùng giây). Thu hồi đúng mốc hủy còn thứ
        // tự cùng giây khả thi (hủy, chuyển lên, thu hồi) nên
        // chỉ chặn thu hồi strictly trước mốc hủy.
        if let (Some(cancelled_by), Some(terminal_at)) = (cancel_actor, cancel_terminal_at)
            && !cancel_after_last
            && !(cancel_same_second_ambiguous && cancelled_by == primary)
            && cancelled_by != pre_last_primary
            && matches!(
                lookup(pre_last_primary),
                Some(entry) if entry
                    .revoked_at
                    .is_some_and(|revoked_at| revoked_at < terminal_at)
            )
        {
            return Err(invalid);
        }
        // Mốc sự kiện pending đóng góp vào `last_event_at`: mốc
        // terminal nếu đã tiêu hao/hủy, ngược lại mốc begin.
        let pending_event_at = record
            .pending_device
            .map(|pending| pending.terminal_at.unwrap_or(pending.created_at));
        // Thiết bị genesis sinh cùng tài khoản/két tại `created_at`:
        // sổ hợp lệ luôn còn ít nhất một mục đăng ký đúng mốc tạo
        // (mục genesis không bao giờ bị xóa khỏi sổ, kể cả khi đã
        // thu hồi).
        if !record
            .devices
            .iter()
            .any(|entry| entry.enrolled_at == record.created_at)
        {
            return Err(invalid);
        }
        // Tần suất đăng ký khả thi: bỏ đúng một mốc genesis
        // `created_at`, mọi bộ 4 mốc non-genesis liên tiếp sau sắp
        // xếp phải cách nhau ít nhất một cửa sổ
        // (`t[i + 3] - t[i] >= WINDOW`, tính i128; đúng bằng cửa
        // sổ là khả thi vì cửa sổ nửa mở). 4 lần trong một cửa sổ
        // trượt bất kỳ là bất khả thi, kể cả thiết bị đã thu hồi.
        let non_genesis_enrolled_at = Self::sorted_without_one_genesis(
            record
                .devices
                .iter()
                .map(|entry| i128::from(entry.enrolled_at.get()))
                .collect(),
            i128::from(record.created_at.get()),
        );
        let max_per_window = usize::try_from(crate::cto_policy::DEVICE_ENROLLMENT_MAX_PER_WINDOW)
            .unwrap_or(usize::MAX);
        if non_genesis_enrolled_at.len() > max_per_window
            && non_genesis_enrolled_at
                .windows(max_per_window + 1)
                .any(|span| {
                    span[max_per_window] - span[0]
                        < i128::from(crate::cto_policy::DEVICE_ENROLLMENT_WINDOW_SECS)
                })
        {
            return Err(invalid);
        }
        // `generation - device_count` là số mutation không thêm
        // thiết bị (genesis hiệu 0; đăng ký tăng cả hai, thu hồi/
        // chuyển/begin/hủy pending chỉ tăng `generation`), tức
        // đúng tổng begin + hủy + thu hồi + chuyển máy chính.
        // Sàn của hiệu cộng ba loại rời nhau:
        // `revoked_count + min_promotes + slot_floor`. Mỗi mục
        // `Revoked` đòi một thao tác thu hồi riêng.
        // `min_promotes` đếm chuyển đổi con trỏ theo dãy mốc bắt
        // buộc: actor hủy khác ứng viên (máy chính lúc hủy) khi
        // hủy không sau thao tác cuối, con trỏ ngay trước thao
        // tác cuối (máy nguồn của lần chuyển cuối, ngược lại con
        // trỏ hiện tại vì đăng ký/thu hồi không đổi con trỏ) và
        // con trỏ hiện tại. Hai mốc liên tiếp khác nhau đòi một
        // lần chuyển riêng trong khoảng giữa chúng, nên các
        // chuyển đổi cộng dồn chứ không lấy max: hủy bởi máy
        // chính non-genesis rồi lần chuyển cuối từ máy khác tới
        // chính actor đó đòi chuyển đưa actor lên trước hủy,
        // chuyển rời actor trước lần chuyển cuối, và chính lần
        // chuyển cuối. Mốc đầu tiên cộng một khi thiết bị đó
        // chắc chắn không phải genesis: đăng ký sau mốc tạo, là
        // ứng viên slot `Consumed` (begin đòi ứng viên chưa có
        // trong sổ còn genesis đã có từ đầu, kể cả tiêu hao
        // cùng giây genesis và ứng viên đó là máy chính hiện
        // tại); thiết bị đăng ký đúng mốc tạo còn lại có thể là
        // genesis nên không cộng. Hủy cùng giây thao tác cuối
        // chuyển/thu hồi bởi con trỏ hiện tại có thể nằm sau
        // thao tác cuối nên lấy min với sàn không có mốc hủy;
        // hủy sau thao tác cuối (gồm cùng giây đăng ký cuối) đã
        // bị ép actor là con trỏ hiện tại ở trên nên không thêm
        // mốc. Sàn
        // slot: mỗi lần đăng ký thường ngoài genesis tiêu hao
        // một begin riêng — `E_N = (device_count - 1) - E_L`
        // begin, trong đó `E_L` lần đăng ký legacy trước begin
        // đầu tiên không tiêu hao begin nào (thường `E_L = 0`
        // nên `E_N = device_count - 1`); slot
        // `Pending`/`Cancelled` hiện tại là một begin nữa
        // chưa phục vụ lần đăng ký nào (ứng viên chưa trong sổ),
        // `Cancelled` cộng thêm lần hủy của chính nó; slot
        // `Consumed` là begin của chính lần đăng ký thường của
        // ứng viên đó, đã đếm trong `E_N` (ít nhất một begin kể
        // cả sổ một thiết bị, dù ca đó bị loại ở kiểm ứng viên
        // genesis trên). Slot không bao giờ bị xóa, chỉ bị begin
        // mới thay thế, nên sổ hơn một thiết bị (đã có đăng ký)
        // bắt buộc còn slot, trừ đầu sổ legacy chưa từng begin
        // ở cổng dưới đây. Con trỏ máy chính có trong sổ đã
        // kiểm ở trên.
        let active_count = record
            .devices
            .iter()
            .filter(|entry| entry.status == DeviceStatus::Active)
            .count();
        if active_count
            > usize::try_from(crate::cto_policy::MAX_TRUSTED_DEVICES).unwrap_or(usize::MAX)
        {
            return Err(invalid);
        }
        let non_enroll_operations = record.generation - device_count;
        let revoked_count = u64::try_from(
            record
                .devices
                .iter()
                .filter(|entry| entry.status == DeviceStatus::Revoked)
                .count(),
        )
        .unwrap_or(u64::MAX);
        let known_non_genesis = |device_id: DeviceId| {
            matches!(
                lookup(device_id),
                Some(entry) if entry.enrolled_at > record.created_at
            ) || is_consumed_candidate(device_id)
        };
        let start_cost = |device_id: DeviceId| u64::from(known_non_genesis(device_id));
        let transition_cost = |from: DeviceId, to: DeviceId| u64::from(from != to);
        let base_promote_floor =
            start_cost(pre_last_primary) + transition_cost(pre_last_primary, primary);
        let min_promotes = match cancel_actor {
            Some(cancelled_by) if !cancel_after_last => {
                let cancel_point_floor = start_cost(cancelled_by)
                    + transition_cost(cancelled_by, pre_last_primary)
                    + transition_cost(pre_last_primary, primary);
                if cancel_same_second_ambiguous && cancelled_by == primary {
                    cancel_point_floor.min(base_promote_floor)
                } else {
                    cancel_point_floor
                }
            }
            _ => base_promote_floor,
        };
        // Cổng hơn một thiết bị mà slot trống chỉ mở cho đầu sổ
        // legacy chưa từng begin đã qua kiểm chéo provenance ở
        // trên; mọi ca còn lại slot không bao giờ bị xóa sau
        // lần đăng ký/begin đầu tiên.
        let legacy_pre_first_begin = provenance.is_some() && first_begin_at.is_none();
        if record.devices.len() > 1 && record.pending_device.is_none() && !legacy_pre_first_begin {
            return Err(invalid);
        }
        // Điểm accounting legacy 1/5: đăng ký legacy không tiêu
        // hao begin nên sàn slot trừ `E_L` (thường `E_L = 0`
        // không đổi; slot trống chưa-từng-begin bão hòa về 0).
        let slot_floor = match record.pending_device {
            None => 0,
            Some(slot) => match slot.status {
                PendingDeviceStatus::Pending => device_count,
                PendingDeviceStatus::Cancelled => device_count.saturating_add(1),
                PendingDeviceStatus::Consumed => device_count.saturating_sub(1).max(1),
            },
        }
        .saturating_sub(legacy_enroll_count);
        let required = revoked_count
            .saturating_add(min_promotes)
            .saturating_add(slot_floor);
        if non_enroll_operations < required {
            return Err(invalid);
        }
        // Surplus trên sàn: phần mutation không thêm thiết bị
        // vượt sàn bắt buộc. Surplus chẵn luôn khả thi bằng các
        // vòng begin/hủy pending ngay giây tạo sổ (ứng viên lạ,
        // máy chính genesis hủy, không để lại dấu vết ngoài
        // `generation`) — dưới provenance legacy các vòng đó chỉ
        // nằm từ begin đầu tiên `t` trở đi (trước `t` chưa
        // begin nào xảy ra), và đầu sổ legacy chưa từng begin
        // (`t` là `None`, slot trống) không có vòng begin/hủy
        // hay thay slot hết hạn nào cả: surplus ở đó chỉ còn do
        // chuyển máy chính vượt sàn `min_promotes` (thu hồi đã
        // đếm exact trong sàn), nên hình dạng chuyển máy chính
        // bất khả thi ở kiểm ngay dưới đây đòi surplus bằng 0
        // thay vì giả định vòng begin/hủy. Surplus lẻ đòi đúng
        // một cơ chế lẻ cộng các vòng chẵn đó:
        // - thay slot hết hạn: một begin thừa mà slot của nó hết
        //   hạn trước begin kế tiếp đã đếm trong sàn (begin của
        //   một lần đăng ký thường, hạn chót là mốc đăng ký đó,
        //   hoặc begin của slot hiện tại). Slot thừa chiếm chỗ
        //   từ lúc slot rảnh (mốc tạo sổ — dưới provenance là
        //   `max(created_at, t)` — hoặc mốc tiêu hao của lần
        //   đăng ký thường trước) nên cơ chế này khả thi đúng
        //   khi một khoảng rảnh như vậy dài ít nhất TTL; đăng ký
        //   ứng viên `Consumed` hiện tại không phải hạn chót
        //   riêng vì begin của nó là mốc tạo slot hiện tại.
        // - đường chuyển máy chính lệch parity so với sàn: vòng
        //   qua thiết bị thứ ba trong một đoạn con trỏ bắt buộc
        //   (actor hủy, con trỏ trước thao tác cuối; đoạn chuyển
        //   cuối là chính lần chuyển đó nên không vòng được),
        //   chu trình ba thiết bị quay về cùng con trỏ (chỉ hấp
        //   thụ surplus lẻ từ 3), hoặc mốc bắt buộc đầu tiên
        //   đăng ký cùng giây genesis nhưng không chắc là
        //   genesis (còn một thiết bị nữa cùng mốc tạo có thể là
        //   genesis, đòi một lần chuyển đưa mốc đó lên). Thiết
        //   bị vòng phải đăng ký không sau cuối đoạn và còn
        //   `Active` tại một mốc trong đoạn (đích chuyển phải
        //   `Active`), và lần chuyển quay về cuối đoạn đòi đích
        //   (detour) hay anchor (chu trình) còn `Active` tại
        //   mốc quay về đó: thiết bị vòng đăng ký sau khi đích/
        //   anchor đã thu hồi thì không quay về được, đăng ký
        //   đúng mốc thu hồi thì thứ tự cùng giây còn khả thi.
        //   Ứng viên lần đăng ký cuối chưa tồn tại trước thao
        //   tác cuối nên không làm thiết bị vòng hay genesis
        //   thay thế được. Hủy cùng giây thao tác cuối bởi máy
        //   chính hiện tại chỉ xét thứ tự hủy-trước khi con trỏ
        //   quay về con trỏ trước thao tác cuối khả thi (con
        //   trỏ đó chưa thu hồi trước mốc hủy, hoặc chính actor
        //   hủy là con trỏ đó); chưa thao tác cuối thì chưa lần
        //   chuyển nào xảy ra nên không có đường chuyển.
        // Không cơ chế lẻ nào khả thi thì surplus lẻ bất khả thi
        // bất kể độ lớn: hai thiết bị chuyển qua lại giữ nguyên
        // parity, begin/hủy đi theo cặp.
        let surplus = non_enroll_operations - required;
        // Đầu sổ legacy chưa từng begin mà chuyển máy chính bất
        // khả thi — đúng hai thiết bị, thao tác cuối
        // `LegacyEnroll` — thì surplus phải bằng 0: trước lần
        // đăng ký legacy đó sổ chỉ có genesis (ứng viên khác
        // máy chính, đăng ký không đổi con trỏ) nên không đích
        // chuyển nào; chuyển/thu hồi sau đó ghi đè thao tác
        // cuối thành `Promote`/`Revoke`; begin sau đó tạo slot
        // + ref và chốt `t`, hủy đòi begin trước — cả hai mâu
        // thuẫn trạng thái chưa-begin (slot trống, `t` là
        // `None`). Vòng begin/hủy giả định cho surplus chẵn ở
        // trên vì vậy không khả thi ở hình dạng này, và
        // `generation` phồng chẵn (vd 4/6 thay vì 2) là bất khả
        // thi. Các hình dạng chưa-begin còn lại surplus chẵn
        // đều khả thi bằng vòng chuyển máy chính qua lại: thao
        // tác cuối thu hồi/chuyển thì vòng qua lại trước thao
        // tác cuối rồi quay về con trỏ trước nó, hơn hai thiết
        // bị thao tác cuối `LegacyEnroll` thì trước đăng ký
        // cuối đã có ít nhất hai thiết bị cùng `Active` để
        // vòng qua lại (genesis bị thu hồi cũng chỉ sau khi đã
        // chuyển sang thiết bị thứ hai cùng `Active` với nó).
        if legacy_pre_first_begin
            && device_count == 2
            && matches!(
                record.last_operation,
                Some(last)
                    if matches!(
                        last.fingerprint,
                        DeviceOperationFingerprint::LegacyEnroll { .. }
                    )
            )
            && surplus != 0
        {
            return Err(invalid);
        }
        // Neo độ dài lịch sử begin vào accounting trên. Đặt
        // `B`/`C`/`X`/`P` là tổng begin/hủy/begin hết hạn bị thay
        // thế/chuyển máy chính từ genesis, `E_L` là số đăng ký
        // legacy và `E_N = (device_count - 1) - E_L` là số đăng
        // ký thường non-genesis (thường `E_L = 0`). Phân hoạch
        // begin theo kết cục slot cho
        // `B = E_N + C + X + current_pending` (slot `Cancelled`
        // hiện tại nằm trong `C`, `Consumed` hiện tại nằm trong
        // `E_N`, đăng ký legacy không tiêu hao begin nào), và
        // `non_enroll_operations = B + C + revoked_count + P`:
        // mỗi mục `Revoked` đúng một lần thu hồi (đích phải
        // `Active`, `Revoked` vĩnh viễn, mục không bao giờ bị
        // xóa), `P >= min_promotes`, `C >= current_cancelled`.
        // Lịch sử đúng bằng các begin trong cửa sổ ngày kết thúc
        // tại `slot.created_at`: begin đó prune mốc ngoài cửa
        // sổ, trần ngày giữ số mốc trong cửa sổ không quá 10 nên
        // bước giữ 10 mốc gần nhất không cắt mốc nào trong cửa
        // sổ, và mutation sau đó không sửa lịch sử.
        // Trần: lịch sử là tập con của mọi begin nên
        // `history.len() <= B <= non_enroll_operations -
        // current_cancelled - revoked_count - min_promotes
        // = surplus + slot_floor - current_cancelled
        // <= surplus + begin_floor`, trong đó `begin_floor` là
        // sàn begin theo slot (`E_N` cộng slot `Pending`/
        // `Cancelled` hiện tại, ít nhất 1 khi có slot). Lịch sử
        // dài hơn là phồng mốc bất khả thi (vd `generation = 2`
        // một begin mà lịch sử 10 mốc gây khóa oan).
        // Sàn enroll gần: begin của lần đăng ký thường tại `e`
        // nằm trong `(e - TTL, e]`, nên `e >= slot.created_at -
        // 86_400 + TTL` buộc begin đó trong cửa sổ ngày của
        // slot; các begin đăng ký phân biệt nhau và phân biệt
        // begin slot `Pending`/`Cancelled` hiện tại (ứng viên
        // chưa đăng ký), còn slot `Consumed` đã được đếm qua
        // chính lần đăng ký ứng viên của nó. Đăng ký legacy
        // không có begin nào nên không đóng góp sàn này.
        // Sàn surplus khi chuyển máy chính không hấp thụ được
        // surplus, tức chứng minh được `P = 0`:
        // - sổ một thiết bị không có đích chuyển khác nguồn;
        // - chưa thao tác cuối thì chưa lần chuyển nào xảy ra
        //   (chuyển ghi thao tác cuối);
        // - sổ đúng hai thiết bị và thao tác cuối là đăng ký
        //   (thường hay `LegacyEnroll`): ở bản ghi hợp lệ ứng
        //   viên đăng ký cuối khác máy chính (kiểm fingerprint ở
        //   dưới) và không phải genesis (đăng ký thường qua begin
        //   đòi ứng viên chưa từng có trong sổ, đăng ký legacy
        //   thêm ứng viên vào sổ; genesis đã có từ đầu và mục
        //   không bao giờ bị xóa), nên thiết bị còn lại — máy
        //   chính — là genesis và ứng viên là thiết bị thứ hai
        //   được thêm đúng ở thao tác cuối. Trước thao tác đó sổ
        //   chỉ có genesis nên không đích chuyển nào; sau đó
        //   begin/hủy không chuyển máy chính, còn một lần chuyển
        //   thật sẽ ghi đè thao tác cuối thành `Promote`. Vậy
        //   `P = 0` bất kể phương thức đăng ký (phê duyệt hay
        //   khóa khôi phục) và slot hiện tại; riêng đầu sổ
        //   legacy chưa từng begin còn không có begin/hủy nào
        //   sau đó nên surplus cũng phải bằng 0 (kiểm ở trên).
        // Không mở rộng thêm: sổ hơn hai thiết bị thao tác cuối
        // đăng ký vẫn có thể đã chuyển máy chính qua lại giữa các
        // thiết bị có trước đăng ký cuối (vd genesis → phụ →
        // genesis rồi mới đăng ký thiết bị thứ ba), và sổ hai
        // thiết bị thao tác cuối thu hồi/chuyển cũng có thể đã
        // chuyển trước đó, nên các ca đó surplus có thể do
        // chuyển máy chính hấp thụ và áp sàn này sẽ khóa oan.
        // Khi `P = 0`,
        // `C = B - E_N - current_pending - X <= B - E_N -
        // current_pending` cho
        // `non_enroll_operations <= 2B - E_N - current_pending +
        // revoked_count`, tức sàn tổng begin ở dưới. Begin cũ
        // ngoài cửa sổ nằm trong `[created_at, slot.created_at -
        // 86_400]` — dưới provenance neo đầu khoảng tại begin
        // đầu tiên `t` thay mốc tạo sổ, vì trước `t` chưa begin
        // nào; chia khoảng này thành các block độ dài cửa
        // sổ ngày cộng một block dư ngắn hơn cửa sổ ngày, mỗi
        // block chứa tối đa trần ngày begin và block dư còn bị
        // chặn bởi cách chia block giờ của chính nó, vì begin
        // thứ trần+1 trong một block thấy đủ trần mốc trước
        // trong cửa sổ trượt của chính nó (khoảng neo trẻ hơn
        // biên cửa sổ thì không begin cũ nào).
        // Begin trong cửa sổ = `B` trừ begin cũ nên ít nhất sàn
        // tổng trừ trần cũ: cắt lịch sử dưới sàn này là bất khả
        // thi. Ngoài các trường hợp `P = 0` chứng minh được đó,
        // chuyển qua lại giữa hai thiết bị có thể hấp thụ surplus
        // và surplus sổ già có thể là vòng begin/hủy cũ (dưới
        // provenance: vòng từ `t` trở đi), nên chỉ áp sàn enroll
        // gần để không khóa oan bản ghi hợp lệ đó.
        {
            let history_len = u64::try_from(record.pending_begin_history.len()).unwrap_or(u64::MAX);
            // Điểm accounting legacy 2/5: sàn begin đếm theo số
            // đăng ký thường `E_N = (device_count - 1) - E_L`
            // (mỗi đăng ký thường tiêu hao một begin, đăng ký
            // legacy không); kiểm chéo provenance bảo đảm
            // `E_L <= device_count - 1`, thường `E_L = 0`.
            let enroll_count = device_count - 1 - legacy_enroll_count;
            let (current_pending, current_cancelled) = match record.pending_device {
                Some(slot) => match slot.status {
                    PendingDeviceStatus::Pending => (1, 0),
                    PendingDeviceStatus::Cancelled => (0, 1),
                    PendingDeviceStatus::Consumed => (0, 0),
                },
                None => (0, 0),
            };
            let begin_floor = (enroll_count + current_pending + current_cancelled)
                .max(u64::from(record.pending_device.is_some()));
            if history_len > begin_floor.saturating_add(surplus) {
                return Err(invalid);
            }
            if let Some(slot) = record.pending_device {
                let slot_at = i128::from(slot.created_at.get());
                let day_window =
                    i128::from(crate::cto_policy::PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS);
                let recent_enroll_threshold =
                    slot_at - day_window + i128::from(crate::cto_policy::PENDING_DEVICE_TTL_SECS);
                // Điểm accounting legacy 3/5: sàn begin đăng ký
                // gần chỉ đếm đăng ký thường (không trước mốc
                // begin đầu tiên `t`); đăng ký legacy gần slot
                // không buộc một begin nào trong lịch sử.
                let recent_enroll_begins = u64::try_from(
                    non_genesis_enrolled_at
                        .iter()
                        .filter(|enrolled_at| {
                            **enrolled_at >= recent_enroll_threshold
                                && first_begin_at.is_none_or(|first_begin_at| {
                                    **enrolled_at >= i128::from(first_begin_at.get())
                                })
                        })
                        .count(),
                )
                .unwrap_or(u64::MAX);
                let mut recent_begin_floor =
                    recent_enroll_begins.saturating_add(current_pending + current_cancelled);
                let promotes_impossible = device_count <= 1
                    || match record.last_operation {
                        None => true,
                        Some(_) => device_count == 2 && last_is_enrollment,
                    };
                if promotes_impossible {
                    let twice_begin_floor = non_enroll_operations
                        .saturating_add(enroll_count)
                        .saturating_add(current_pending);
                    let begin_total_floor = begin_floor
                        .max(twice_begin_floor.saturating_sub(revoked_count).div_ceil(2));
                    // Điểm accounting legacy 4/5: begin cũ ngoài
                    // cửa sổ chỉ có thể nằm từ mốc begin đầu tiên
                    // `t` (thường: mốc tạo sổ) tới biên cửa sổ.
                    let created_at = first_begin_at.map_or_else(
                        || i128::from(record.created_at.get()),
                        |first_begin_at| i128::from(first_begin_at.get()),
                    );
                    let old_begin_ceiling = if created_at > slot_at - day_window {
                        0
                    } else {
                        let old_span = slot_at - day_window - created_at;
                        let hour_window =
                            i128::from(crate::cto_policy::PENDING_DEVICE_BEGIN_HOUR_WINDOW_SECS);
                        let max_per_day =
                            i128::from(crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_DAY);
                        let remainder_ceiling = max_per_day.min(
                            (old_span % day_window / hour_window + 1)
                                * i128::from(crate::cto_policy::PENDING_DEVICE_BEGIN_MAX_PER_HOUR),
                        );
                        let ceiling = old_span / day_window * max_per_day + remainder_ceiling;
                        u64::try_from(ceiling).unwrap_or(u64::MAX)
                    };
                    recent_begin_floor =
                        recent_begin_floor.max(begin_total_floor.saturating_sub(old_begin_ceiling));
                }
                if history_len < recent_begin_floor {
                    return Err(invalid);
                }
            }
        }
        if !surplus.is_multiple_of(2) {
            let ttl = i128::from(crate::cto_policy::PENDING_DEVICE_TTL_SECS);
            // Điểm accounting legacy 5/5: khoảng trống thay slot
            // hết hạn chỉ tính từ `max(created_at, t)` và hạn
            // chót của đăng ký thường (không trước `t`); khoảng
            // trống trước begin đầu tiên không chứa begin nào
            // nên không hấp thụ được surplus lẻ.
            let expiry_pathway = record.pending_device.is_some_and(|slot| {
                let deadlines = Self::sorted_without_one_genesis(
                    record
                        .devices
                        .iter()
                        .filter(|entry| {
                            !is_consumed_candidate(entry.device_id)
                                && first_begin_at.is_none_or(|first_begin_at| {
                                    entry.enrolled_at >= first_begin_at
                                })
                        })
                        .map(|entry| i128::from(entry.enrolled_at.get()))
                        .collect(),
                    i128::from(record.created_at.get()),
                );
                let mut free_at = first_begin_at.map_or_else(
                    || i128::from(record.created_at.get()),
                    |first_begin_at| {
                        i128::from(record.created_at.get()).max(i128::from(first_begin_at.get()))
                    },
                );
                let mut fits = false;
                for deadline in deadlines
                    .into_iter()
                    .chain([i128::from(slot.created_at.get())])
                {
                    fits |= deadline - free_at >= ttl;
                    free_at = free_at.max(deadline);
                }
                fits
            });
            let promote_pathway = record.last_operation.is_some_and(|last| {
                let created = i128::from(record.created_at.get());
                let recorded = i128::from(last.recorded_at.get());
                // Ứng viên lần đăng ký cuối chỉ tồn tại từ chính
                // thao tác cuối, nên trước đó nó không làm thiết
                // bị vòng hay genesis thay thế được.
                let last_enroll_candidate = match last.fingerprint {
                    DeviceOperationFingerprint::Enroll {
                        candidate_device_id,
                        ..
                    }
                    | DeviceOperationFingerprint::LegacyEnroll {
                        candidate_device_id,
                        ..
                    } => Some(candidate_device_id),
                    DeviceOperationFingerprint::Revoke { .. }
                    | DeviceOperationFingerprint::Promote { .. } => None,
                };
                // Các đoạn con trỏ bắt buộc trước thao tác cuối:
                // (mốc bắt đầu, mốc kết thúc, đầu đoạn, cuối đoạn)
                // với đầu đoạn `None` là thiết bị genesis chưa
                // biết danh tính. Hủy cùng giây thao tác cuối bởi
                // máy chính hiện tại có hai thứ tự khả thi nên xét
                // cả hai bộ đoạn, nhưng bộ hủy-trước chỉ khi con
                // trỏ quay về con trỏ trước thao tác cuối khả thi:
                // actor là chính con trỏ đó, hoặc con trỏ đó chưa
                // thu hồi trước mốc hủy (đích chuyển quay về phải
                // `Active`; thu hồi đúng mốc hủy còn thứ tự cùng
                // giây khả thi). Ngoài ca cùng giây đó, kiểm actor
                // hủy ở trên đã loại mọi bộ hủy-trước không quay
                // về được.
                type Segment = (Option<DeviceId>, DeviceId, i128, i128);
                let mut segment_sets: Vec<Vec<Segment>> = Vec::new();
                match (cancel_actor, cancel_terminal_at) {
                    (Some(actor), Some(terminal_at)) if !cancel_after_last => {
                        let terminal = i128::from(terminal_at.get());
                        let return_to_pre_last_feasible = actor == pre_last_primary
                            || matches!(
                                lookup(pre_last_primary),
                                Some(entry) if entry
                                    .revoked_at
                                    .is_none_or(|revoked_at| revoked_at >= terminal_at)
                            );
                        if return_to_pre_last_feasible {
                            segment_sets.push(vec![
                                (None, actor, created, terminal),
                                (Some(actor), pre_last_primary, terminal, recorded),
                            ]);
                        }
                        if cancel_same_second_ambiguous && actor == primary {
                            segment_sets.push(vec![(None, pre_last_primary, created, recorded)]);
                        }
                    }
                    _ => segment_sets.push(vec![(None, pre_last_primary, created, recorded)]),
                }
                let genesis_candidates: Vec<DeviceId> = record
                    .devices
                    .iter()
                    .filter(|entry| {
                        entry.enrolled_at == record.created_at
                            && !is_consumed_candidate(entry.device_id)
                    })
                    .map(|entry| entry.device_id)
                    .collect();
                // Ứng viên genesis duy nhất (nếu có): đoạn đầu
                // `None` không được dùng chính nó làm thiết bị vòng,
                // vì khi đó không còn genesis thay thế nào khác.
                let sole_genesis_candidate = match genesis_candidates.as_slice() {
                    [only] => Some(*only),
                    _ => None,
                };
                let available = |entry: &DeviceEntry, start: i128, end: i128| {
                    let at = start.max(i128::from(entry.enrolled_at.get()));
                    at <= end
                        && entry
                            .revoked_at
                            .is_none_or(|revoked_at| i128::from(revoked_at.get()) >= at)
                };
                // Lần chuyển quay về đích/anchor tại mốc `at`
                // đòi đích còn `Active` tại đó: chưa thu hồi,
                // hoặc thu hồi không trước `at` (cùng giây còn
                // thứ tự quay về rồi mới thu hồi). Đích không có
                // trong sổ (`None`) thì không quay về được. Entry
                // đích do tầng quét đoạn tra sẵn đúng một lần cho
                // cả đoạn rồi truyền vào, không tra tuyến tính lại
                // theo từng thiết bị vòng ứng viên.
                let return_active = |destination_entry: Option<DeviceEntry>, at: i128| {
                    matches!(
                        destination_entry,
                        Some(entry) if entry.revoked_at.is_none_or(|revoked_at| {
                            i128::from(revoked_at.get()) >= at
                        })
                    )
                };
                // Thiết bị vòng khả thi trong đoạn: không phải
                // ứng viên lần đăng ký cuối, còn `Active` tại
                // mốc chuyển lên nó, và đích quay về còn
                // `Active` tại cùng mốc đó (mốc quay về sớm
                // nhất là max(mốc đầu đoạn, mốc đăng ký thiết
                // bị vòng), nên đăng ký sau mốc thu hồi của
                // đích/anchor là bất khả thi).
                let via = |entry: &DeviceEntry,
                           destination_entry: Option<DeviceEntry>,
                           start: i128,
                           end: i128| {
                    Some(entry.device_id) != last_enroll_candidate
                        && available(entry, start, end)
                        && return_active(
                            destination_entry,
                            start.max(i128::from(entry.enrolled_at.get())),
                        )
                };
                segment_sets.iter().any(|segments| {
                    let first_point = segments[0].1;
                    // Genesis thay thế phải là ứng viên khác mốc
                    // bắt buộc đầu tiên và không phải ứng viên
                    // lần đăng ký cuối (thiết bị đó chắc chắn
                    // đăng ký qua thao tác cuối, không phải
                    // genesis).
                    let genesis_ambiguity = genesis_candidates.contains(&first_point)
                        && genesis_candidates.iter().any(|candidate| {
                            *candidate != first_point && Some(*candidate) != last_enroll_candidate
                        });
                    // Hai dạng đoạn chỉ khác cổng vào và thiết bị
                    // vòng bị loại thêm ngoài đích: đoạn có đầu
                    // `Some(from)` đòi `from != to` và loại `from`;
                    // đoạn đầu `None` đòi đích đã biết không phải
                    // genesis và loại ứng viên genesis duy nhất.
                    // Quét thiết bị vòng dùng chung một predicate
                    // cho cả hai dạng; đích quay về tra đúng một
                    // lần cho cả lần quét của đoạn, dùng chung
                    // helper `via` với chu trình dưới đây.
                    let detour = segments.iter().any(|&(from, to, start, end)| {
                        let (segment_open, excluded) = match from {
                            Some(from) => (from != to, Some(from)),
                            None => (known_non_genesis(to), sole_genesis_candidate),
                        };
                        if !segment_open {
                            return false;
                        }
                        let destination_entry = lookup(to);
                        record.devices.iter().any(|entry| {
                            entry.device_id != to
                                && Some(entry.device_id) != excluded
                                && via(entry, destination_entry, start, end)
                        })
                    });
                    let cycle = surplus >= 3
                        && segments.iter().any(|&(from, to, start, end)| {
                            let anchor = match from {
                                Some(from) if from == to => Some(to),
                                None if genesis_candidates.contains(&to) => Some(to),
                                _ => None,
                            };
                            anchor.is_some_and(|anchor| {
                                // Anchor tra đúng một lần cho cả
                                // đoạn; chỉ cần biết đủ hai thiết
                                // bị vòng nên đếm dừng sớm ở hai.
                                let destination_entry = lookup(anchor);
                                record
                                    .devices
                                    .iter()
                                    .filter(|entry| {
                                        entry.device_id != anchor
                                            && via(entry, destination_entry, start, end)
                                    })
                                    .take(2)
                                    .count()
                                    >= 2
                            })
                        });
                    genesis_ambiguity || detour || cycle
                })
            });
            if !expiry_pathway && !promote_pathway {
                return Err(invalid);
            }
        }
        match (record.generation, record.last_operation) {
            (1, None) => {
                let genesis = record.devices[0];
                if record.devices.len() != 1
                    || genesis.device_id != record.primary_device_id
                    || genesis.status != DeviceStatus::Active
                    || genesis.enrolled_at != record.created_at
                    || record.last_event_at != record.created_at
                {
                    return Err(invalid);
                }
            }
            (1, Some(_)) => return Err(invalid),
            (_, None) => {
                // Chưa thao tác đóng nào mà `generation >= 2`: chỉ
                // begin/hủy pending đã xảy ra, sổ phải genesis-only
                // (một máy chính `Active` đăng ký đúng mốc tạo) và
                // mốc sự kiện cuối đúng mốc pending. Không pending
                // ở `generation >= 2` là bất khả thi, slot
                // `Consumed` cũng vậy (tiêu hao là đăng ký, phải
                // ghi thao tác cuối). Lịch sử chỉ gồm các vòng
                // begin/hủy (mỗi vòng 2 mutation) cộng các begin
                // thay slot hết hạn (mỗi lần 1 mutation nhưng đòi
                // slot trước hết hạn, tức begin kế tiếp cách begin
                // trước ít nhất TTL): slot `Pending` ở
                // `generation` chẵn và `Cancelled` ở `generation`
                // lẻ là các vòng begin/hủy thuần; lệch parity chỉ
                // khả thi khi đã có ít nhất một lần thay slot hết
                // hạn, tức slot hiện tại tạo cách mốc tạo sổ ít
                // nhất TTL (khoảng hết hạn nằm trọn trước mốc tạo
                // slot hiện tại, begin đầu tiên không trước mốc
                // tạo sổ).
                let genesis = record.devices[0];
                let slot_parity_ok = match record.pending_device {
                    Some(slot) => {
                        let after_expiry_gap = i128::from(slot.created_at.get())
                            - i128::from(record.created_at.get())
                            >= i128::from(crate::cto_policy::PENDING_DEVICE_TTL_SECS);
                        match slot.status {
                            PendingDeviceStatus::Consumed => false,
                            PendingDeviceStatus::Pending => {
                                record.generation.is_multiple_of(2) || after_expiry_gap
                            }
                            PendingDeviceStatus::Cancelled => {
                                !record.generation.is_multiple_of(2) || after_expiry_gap
                            }
                        }
                    }
                    None => false,
                };
                if record.pending_device.is_none()
                    || record.devices.len() != 1
                    || genesis.device_id != record.primary_device_id
                    || genesis.status != DeviceStatus::Active
                    || genesis.enrolled_at != record.created_at
                    || pending_event_at != Some(record.last_event_at)
                    || !slot_parity_ok
                {
                    return Err(invalid);
                }
            }
            (_, Some(last)) => {
                // Sau thao tác cuối đã ghi chỉ begin/hủy pending
                // còn xảy ra được mà không ghi đè thao tác cuối,
                // và hai mutation đó không thêm/thu hồi thiết bị:
                // mọi mốc đăng ký/thu hồi trong sổ không sau mốc
                // ghi thao tác cuối (bằng mốc ghi là thứ tự cùng
                // giây trước thao tác cuối).
                if record.last_event_at
                    != pending_event_at.map_or(last.recorded_at, |pending_at| {
                        pending_at.max(last.recorded_at)
                    })
                    || last.recorded_at < record.created_at
                    || last.resulting_primary_device_id != record.primary_device_id
                    || record.devices.iter().any(|entry| {
                        entry.enrolled_at > last.recorded_at
                            || entry
                                .revoked_at
                                .is_some_and(|revoked_at| revoked_at > last.recorded_at)
                    })
                {
                    return Err(invalid);
                }
                let consistent = match (last.fingerprint, last.outcome) {
                    (
                        DeviceOperationFingerprint::Enroll {
                            candidate_device_id,
                            pending_id,
                            binding,
                            method,
                            approver_device_id,
                            reauth_method,
                        },
                        DeviceRecordedOutcome::Enrolled,
                    ) => {
                        // Dưới provenance legacy, đăng ký thường
                        // chỉ xảy ra từ begin đầu tiên trở đi:
                        // ứng viên đăng ký trước `t` (hoặc chưa
                        // từng begin) phải mang fingerprint
                        // `LegacyEnroll`, không hạ/nâng cấp lẫn
                        // nhau được.
                        let candidate_ok = matches!(
                            lookup(candidate_device_id),
                            Some(entry) if entry.status == DeviceStatus::Active
                                && entry.enrolled_at == last.recorded_at
                                && provenance.is_none_or(|_| {
                                    first_begin_at.is_some_and(|first_begin_at| {
                                        entry.enrolled_at >= first_begin_at
                                    })
                                })
                        ) && candidate_device_id != record.primary_device_id;
                        // Phê duyệt: approver đúng con trỏ máy chính
                        // kết quả + đang Active + reauth mật khẩu
                        // két/sinh trắc; bản ghi cũ máy phụ duyệt
                        // bất khả thi fail-closed (không migration).
                        // Khóa khôi phục: approver/reauth đều None.
                        let approver_ok = match (method, approver_device_id, reauth_method) {
                            (EnrollmentMethod::RecoveryKey, None, None) => true,
                            (
                                EnrollmentMethod::PrimaryDeviceApproval,
                                Some(approver),
                                Some(
                                    ReauthenticationMethod::VaultPassword
                                    | ReauthenticationMethod::BiometricCurrentSet,
                                ),
                            ) => {
                                approver == last.resulting_primary_device_id
                                    && approver != candidate_device_id
                                    && is_active(approver)
                            }
                            _ => false,
                        };
                        // Digest fingerprint hợp lệ. Ngay sau đăng
                        // ký slot là chính slot đã tiêu hao khớp
                        // exact định danh/ứng viên/digest/mốc ghi
                        // và slot không bao giờ bị xóa; sau đó chỉ
                        // begin/hủy còn xảy ra mà không ghi đè thao
                        // tác cuối, nên slot hiện tại hoặc vẫn là
                        // slot đã tiêu hao exact đó, hoặc là slot
                        // `Pending`/`Cancelled` định danh khác bắt
                        // đầu không trước mốc ghi đăng ký (cùng giây
                        // được). Slot trống, slot `Consumed` định
                        // danh khác (đòi một lần đăng ký nữa ghi đè
                        // thao tác cuối) hay slot mới tạo trước mốc
                        // ghi đều bất khả thi.
                        let pending_ok = binding.is_valid()
                            && match record.pending_device {
                                None => false,
                                Some(slot) if slot.pending_id == pending_id => {
                                    slot.status == PendingDeviceStatus::Consumed
                                        && slot.candidate_device_id == candidate_device_id
                                        && slot.binding == binding
                                        && slot.terminal_at == Some(last.recorded_at)
                                }
                                Some(slot) => match slot.status {
                                    PendingDeviceStatus::Consumed => false,
                                    PendingDeviceStatus::Pending
                                    | PendingDeviceStatus::Cancelled => {
                                        slot.created_at >= last.recorded_at
                                    }
                                },
                            };
                        candidate_ok && approver_ok && pending_ok
                    }
                    (
                        DeviceOperationFingerprint::LegacyEnroll {
                            candidate_device_id,
                            method,
                            approver_device_id,
                        },
                        DeviceRecordedOutcome::Enrolled,
                    ) => {
                        // Chỉ hợp lệ dưới provenance legacy
                        // (`rehydrate` thường chối tuyệt đối) và
                        // ứng viên đăng ký trước begin đầu tiên
                        // hoặc chưa từng begin. Approver theo
                        // đúng stance thường: phê duyệt máy chính
                        // đòi approver đúng con trỏ kết quả đang
                        // `Active` khác ứng viên (máy phụ duyệt
                        // bất khả thi), khóa khôi phục đòi
                        // approver `None`. Sau đăng ký legacy chỉ
                        // begin/hủy còn xảy ra mà không ghi đè
                        // thao tác cuối, nên slot hoặc trống
                        // (chưa từng begin) hoặc `Pending`/
                        // `Cancelled` bắt đầu strictly sau mốc
                        // ghi; slot `Consumed` đòi một lần đăng
                        // ký thường nữa ghi đè thao tác cuối.
                        let candidate_ok = provenance.is_some()
                            && matches!(
                                lookup(candidate_device_id),
                                Some(entry) if entry.status == DeviceStatus::Active
                                    && entry.enrolled_at == last.recorded_at
                                    && first_begin_at.is_none_or(|first_begin_at| {
                                        entry.enrolled_at < first_begin_at
                                    })
                            )
                            && candidate_device_id != record.primary_device_id;
                        let approver_ok = match (method, approver_device_id) {
                            (EnrollmentMethod::RecoveryKey, None) => true,
                            (EnrollmentMethod::PrimaryDeviceApproval, Some(approver)) => {
                                approver == last.resulting_primary_device_id
                                    && approver != candidate_device_id
                                    && is_active(approver)
                            }
                            _ => false,
                        };
                        let pending_ok = match record.pending_device {
                            None => first_begin_at.is_none(),
                            Some(slot) => match slot.status {
                                PendingDeviceStatus::Consumed => false,
                                PendingDeviceStatus::Pending | PendingDeviceStatus::Cancelled => {
                                    slot.created_at > last.recorded_at
                                }
                            },
                        };
                        candidate_ok && approver_ok && pending_ok
                    }
                    (
                        DeviceOperationFingerprint::Revoke {
                            target_device_id,
                            actor_device_id,
                            method,
                            was_primary,
                        },
                        DeviceRecordedOutcome::Revoked,
                    ) => {
                        let target_ok = matches!(
                            lookup(target_device_id),
                            Some(entry) if entry.status == DeviceStatus::Revoked
                                && entry.revoked_at == Some(last.recorded_at)
                        );
                        let actor_ok = match actor_device_id {
                            Some(actor) => actor != target_device_id && is_active(actor),
                            None => false,
                        };
                        // Khóa khôi phục chỉ thu hồi máy chính (CTO
                        // D1): was_primary đúng và đích đúng con trỏ
                        // bản ghi; mật khẩu/sinh trắc mọi đích.
                        let method_ok = match method {
                            ReauthenticationMethod::VaultPassword
                            | ReauthenticationMethod::BiometricCurrentSet => true,
                            ReauthenticationMethod::RecoveryKey => {
                                was_primary && target_device_id == record.primary_device_id
                            }
                            ReauthenticationMethod::Unknown => false,
                        };
                        target_ok
                            && actor_ok
                            && method_ok
                            && was_primary == (target_device_id == record.primary_device_id)
                    }
                    (
                        DeviceOperationFingerprint::Promote {
                            from_device_id,
                            to_device_id,
                            path,
                            actor_device_id,
                            method,
                            snapshot_sequence,
                            begin_operation_id,
                            complete_operation_id,
                            manifest_digest,
                            restore_completed_at,
                            latest_complete_sequence,
                            writing_present,
                            newer_complete_all_unusable,
                            ..
                        },
                        DeviceRecordedOutcome::Promoted,
                    ) => {
                        let destination_ok = to_device_id == record.primary_device_id
                            && from_device_id != to_device_id
                            && is_active(to_device_id);
                        let source_ok = match path {
                            PrimaryTransferPath::DirectTransfer => {
                                actor_device_id == Some(from_device_id)
                                    && matches!(
                                        method,
                                        ReauthenticationMethod::VaultPassword
                                            | ReauthenticationMethod::BiometricCurrentSet
                                    )
                                    && lookup(from_device_id).is_some()
                                    && snapshot_sequence.is_none()
                                    && begin_operation_id.is_none()
                                    && complete_operation_id.is_none()
                                    && manifest_digest.is_none()
                                    && restore_completed_at.is_none()
                                    && latest_complete_sequence.is_none()
                                    && writing_present.is_none()
                                    && newer_complete_all_unusable.is_none()
                            }
                            PrimaryTransferPath::BackupRestore => {
                                // Chuỗi D5 đầy đủ: actor None, đúng
                                // loại khóa, nguồn Revoked, mọi trục
                                // Some hợp lệ, ba trục freshness nhất
                                // quán (không Writing, latest không
                                // dưới sequence, sequence mới nhất
                                // hoặc fallback qua marker) và hạn
                                // promote tại mốc ghi thao tác cuối.
                                let source_entry = lookup(from_device_id);
                                let deadline_ok = match (
                                    source_entry.and_then(|entry| entry.revoked_at),
                                    restore_completed_at,
                                ) {
                                    (Some(revoked_at), Some(completed_at)) => {
                                        let elapsed = i128::from(last.recorded_at.get())
                                            - i128::from(completed_at.get());
                                        revoked_at <= completed_at
                                            && completed_at <= last.recorded_at
                                            && elapsed >= 0
                                            && elapsed
                                                < i128::from(crate::cto_policy::BACKUP_PIN_MAX_SECS)
                                    }
                                    _ => false,
                                };
                                actor_device_id.is_none()
                                    && matches!(
                                        method,
                                        ReauthenticationMethod::VaultPassword
                                            | ReauthenticationMethod::RecoveryKey
                                    )
                                    && matches!(
                                        source_entry,
                                        Some(entry) if entry.status == DeviceStatus::Revoked
                                    )
                                    && matches!(snapshot_sequence, Some(sequence) if sequence > 0)
                                    && matches!(manifest_digest, Some(digest) if digest != [0; 32])
                                    && begin_operation_id.is_some()
                                    && complete_operation_id.is_some()
                                    && begin_operation_id != complete_operation_id
                                    && begin_operation_id
                                        .is_some_and(|id| id.as_uuid() != last.id.as_uuid())
                                    && complete_operation_id
                                        .is_some_and(|id| id.as_uuid() != last.id.as_uuid())
                                    && writing_present == Some(false)
                                    && matches!(
                                        (
                                            snapshot_sequence,
                                            latest_complete_sequence,
                                            newer_complete_all_unusable,
                                        ),
                                        (Some(sequence), Some(latest), Some(newer_unusable))
                                            if latest >= sequence
                                                && (sequence == latest || newer_unusable)
                                    )
                                    && deadline_ok
                            }
                        };
                        destination_ok && source_ok
                    }
                    // Fingerprint và kết cục lệch loại.
                    (DeviceOperationFingerprint::Enroll { .. }, _)
                    | (DeviceOperationFingerprint::LegacyEnroll { .. }, _)
                    | (DeviceOperationFingerprint::Revoke { .. }, _)
                    | (DeviceOperationFingerprint::Promote { .. }, _) => false,
                };
                if !consistent {
                    return Err(invalid);
                }
            }
        }
        Ok(Self {
            account_id: record.account_id,
            primary_device_id: record.primary_device_id,
            devices: record.devices,
            pending_device: record.pending_device,
            pending_begin_history: record.pending_begin_history,
            generation: record.generation,
            created_at: record.created_at,
            last_event_at: record.last_event_at,
            last_operation: record.last_operation,
            legacy_pending_provenance: provenance,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{
        BackupDestinationId, SensitiveOperationId, VaultTransferId, VaultTransferOperationId,
    };
    use crate::sensitive_action::{
        RestrictionInitiator, SensitiveActionContext, SensitiveActionPolicy, SessionAuthentication,
        VerifiedReauthentication, authorize_sensitive_action,
    };
    use crate::vault_backup::{
        AccountVaultBackup, BackupDestinationKind, BackupMode, BackupNetworkObservation,
        BackupNetworkPolicy, BackupSettings, RestoreCompletionAssertion, RestoreKeyKind,
        RestoreVerificationConclusion, VaultBackupAuditKind, VaultBackupEffect, VaultBackupOutcome,
        VaultBackupPolicy, VaultBackupSnapshot, VerifiedBackupCompletionAssertion,
        VerifiedRestoreKeyAssertion,
    };
    use crate::vault_transfer::{
        OtherActiveVaultTransfer, VaultTransfer, VaultTransferChannel, VaultTransferOutcome,
        VaultTransferPolicy, VaultTransferSnapshot, VerifiedVaultPairingAssertion,
        VerifiedVaultReceiptIntegrityAssertion,
    };

    const T0: UnixSeconds = UnixSeconds::new(1_700_000_000);
    const CAP: i64 = 300;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0.get() + offset_secs)
    }

    struct Fx {
        account: AccountId,
        other_account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
        third: DeviceId,
        fourth: DeviceId,
        stranger: DeviceId,
    }

    fn fx() -> Fx {
        Fx {
            account: AccountId::new(),
            other_account: AccountId::new(),
            primary: DeviceId::new(),
            secondary: DeviceId::new(),
            third: DeviceId::new(),
            fourth: DeviceId::new(),
            stranger: DeviceId::new(),
        }
    }

    fn policy() -> DeviceRegistryPolicy {
        DeviceRegistryPolicy {
            max_assertion_window_secs: CAP,
        }
    }

    /// Binding phiên presenter fixture cho effectuate trong helper
    /// mint token hoàn tất (aggregate không enforce trục phiên).
    fn presenter_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x5052_4553_454e_5431))
            .unwrap()
    }

    /// Binding phiên nguồn fixture cho grant `TransferVault` lúc
    /// khởi tạo chuyển két trong helper mint token hoàn tất.
    fn source_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x534f_5552_4345_0001))
            .unwrap()
    }

    /// Binding phiên đích fixture cho grant
    /// `PromoteVaultTransfer` lúc khởi tạo promote.
    fn destination_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x4445_5354_0000_0001))
            .unwrap()
    }

    fn agg(f: &Fx) -> AccountDeviceRegistry {
        AccountDeviceRegistry::create(f.account, f.primary, T0)
    }

    fn snapshot(f: &Fx, aggregate: &AccountDeviceRegistry) -> DeviceRegistrySnapshot {
        DeviceRegistrySnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: aggregate.primary_device_id(),
        }
    }

    fn snapshot_with(
        f: &Fx,
        aggregate: &AccountDeviceRegistry,
        account_state: AccountState,
        restriction: AccountRestriction,
    ) -> DeviceRegistrySnapshot {
        DeviceRegistrySnapshot {
            account_state,
            restriction,
            ..snapshot(f, aggregate)
        }
    }

    /// Định danh pending xác định theo ứng viên cho test: helper
    /// bằng chứng đăng ký và helper begin cùng suy một trục nên
    /// exact-retry khớp fingerprint; ca cần định danh khác trình
    /// tường minh qua `begin_axes`/`approval_axes_pending`.
    fn pending_id_for(candidate: DeviceId) -> PendingDeviceEnrollmentId {
        PendingDeviceEnrollmentId::from_uuid(candidate.as_uuid()).unwrap()
    }

    fn pending_binding() -> PendingDeviceBinding {
        PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [8; 32],
            digest_version: PendingDeviceBinding::SUPPORTED_DIGEST_VERSION,
        }
    }

    /// Slot đã tiêu hao exact trục mặc định của `candidate`:
    /// begin và đăng ký cùng mốc `at`.
    fn consumed_slot(candidate: DeviceId, at: UnixSeconds) -> PendingDeviceEnrollment {
        PendingDeviceEnrollment {
            pending_id: pending_id_for(candidate),
            candidate_device_id: candidate,
            binding: pending_binding(),
            status: PendingDeviceStatus::Consumed,
            created_at: at,
            expires_at: UnixSeconds::new(at.get() + 900),
            terminal_at: Some(at),
            cancelled_by_device_id: None,
        }
    }

    fn begin_assertion(
        account: AccountId,
        pending_id: PendingDeviceEnrollmentId,
        candidate: DeviceId,
        binding: PendingDeviceBinding,
        observed: UnixSeconds,
    ) -> VerifiedPendingDeviceRequestAssertion {
        VerifiedPendingDeviceRequestAssertion::from_server_verification(
            account,
            pending_id,
            candidate,
            binding,
            observed,
            UnixSeconds::new(observed.get() + 300),
        )
    }

    /// Begin pending trục mặc định của `candidate` tại `now`,
    /// khẳng định tạo mới hoặc thử lại exact còn hạn.
    fn begin_ok(
        f: &Fx,
        aggregate: &mut AccountDeviceRegistry,
        candidate: DeviceId,
        now: UnixSeconds,
    ) -> PendingDeviceOutcome {
        let snap = snapshot(f, aggregate);
        let outcome = aggregate
            .begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id_for(candidate),
                    candidate,
                    pending_binding(),
                    now,
                ),
                policy(),
                now,
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCreated { .. } | PendingDeviceOutcome::AlreadyPending
        ));
        outcome
    }

    /// Begin pending trục tường minh tại `now`, khẳng định thành
    /// công (tạo mới hoặc thử lại exact còn hạn).
    fn begin_axes(
        f: &Fx,
        aggregate: &mut AccountDeviceRegistry,
        pending_id: PendingDeviceEnrollmentId,
        candidate: DeviceId,
        binding: PendingDeviceBinding,
        now: UnixSeconds,
    ) -> PendingDeviceOutcome {
        let snap = snapshot(f, aggregate);
        aggregate
            .begin_pending_device(
                &snap,
                begin_assertion(f.account, pending_id, candidate, binding, now),
                policy(),
                now,
            )
            .unwrap()
    }

    /// Begin pending trục tường minh tại `now`, trả nguyên kết quả
    /// để test trần begin khẳng định lỗi/không mutate.
    fn begin_result(
        f: &Fx,
        aggregate: &mut AccountDeviceRegistry,
        pending_id: PendingDeviceEnrollmentId,
        candidate: DeviceId,
        binding: PendingDeviceBinding,
        now: UnixSeconds,
    ) -> Result<PendingDeviceOutcome, DeviceRegistryError> {
        let snap = snapshot(f, aggregate);
        aggregate.begin_pending_device(
            &snap,
            begin_assertion(f.account, pending_id, candidate, binding, now),
            policy(),
            now,
        )
    }

    /// Hủy pending tại `now` bởi `actor`, trả nguyên kết quả.
    fn cancel_result(
        f: &Fx,
        aggregate: &mut AccountDeviceRegistry,
        pending_id: PendingDeviceEnrollmentId,
        actor: DeviceId,
        now: UnixSeconds,
    ) -> Result<PendingDeviceOutcome, DeviceRegistryError> {
        let snap = snapshot(f, aggregate);
        aggregate.cancel_pending_device(
            &snap,
            cancel_assertion(f.account, pending_id, actor, now),
            policy(),
            now,
        )
    }

    /// Trục pending cho một lần đăng ký tại `now`: slot đang chờ
    /// còn hạn hoặc đã tiêu hao đúng ứng viên thì dùng trục của
    /// slot (thử lại tần suất/exact-retry), còn lại begin định
    /// danh mới thay slot terminal/hết hạn. Chỉ cho helper test
    /// đăng ký tuần tự một ứng viên tại một thời điểm.
    fn ensure_pending(
        f: &Fx,
        aggregate: &mut AccountDeviceRegistry,
        candidate: DeviceId,
        now: UnixSeconds,
    ) -> (PendingDeviceEnrollmentId, PendingDeviceBinding) {
        if let Some(slot) = aggregate.pending_device()
            && slot.candidate_device_id == candidate
            && (slot.status == PendingDeviceStatus::Consumed
                || (slot.status == PendingDeviceStatus::Pending && now < slot.expires_at))
        {
            return (slot.pending_id, slot.binding);
        }
        let pending_id = PendingDeviceEnrollmentId::new();
        begin_axes(f, aggregate, pending_id, candidate, pending_binding(), now);
        (pending_id, pending_binding())
    }

    fn cancel_assertion(
        account: AccountId,
        pending_id: PendingDeviceEnrollmentId,
        actor: DeviceId,
        observed: UnixSeconds,
    ) -> VerifiedPendingDeviceCancellationAssertion {
        VerifiedPendingDeviceCancellationAssertion::from_server_verification(
            account,
            pending_id,
            actor,
            observed,
            UnixSeconds::new(observed.get() + 300),
        )
    }

    fn approval(
        f: &Fx,
        operation: DeviceOperationId,
        approver: DeviceId,
        candidate: DeviceId,
        observed: UnixSeconds,
    ) -> EnrollmentEvidence {
        approval_axes(
            f,
            f.account,
            operation,
            approver,
            candidate,
            observed,
            UnixSeconds::new(observed.get() + 300),
            ReauthenticationMethod::VaultPassword,
        )
    }

    fn approval_with_method(
        f: &Fx,
        operation: DeviceOperationId,
        approver: DeviceId,
        candidate: DeviceId,
        observed: UnixSeconds,
        method: ReauthenticationMethod,
    ) -> EnrollmentEvidence {
        approval_axes(
            f,
            f.account,
            operation,
            approver,
            candidate,
            observed,
            UnixSeconds::new(observed.get() + 300),
            method,
        )
    }

    /// Bằng chứng phê duyệt với trục tường minh: khẳng định mang
    /// `assertion_account`/cửa sổ trình bày; grant `AddDevice` mint
    /// qua cổng thật với ngữ cảnh khai máy chính (kể cả approver là
    /// máy phụ/lạ — aggregate phải tự chặn), thiết bị trình grant
    /// đúng approver, cửa sổ grant là cửa sổ khẳng định cắt trần
    /// 300 giây. Tự phê duyệt (approver == candidate) không mint
    /// được grant đúng ứng viên ở cổng nên grant gắn ứng viên khác;
    /// aggregate chặn tự phê duyệt ở gắn kết khẳng định trước.
    #[allow(clippy::too_many_arguments)]
    fn approval_axes(
        f: &Fx,
        assertion_account: AccountId,
        operation: DeviceOperationId,
        approver: DeviceId,
        candidate: DeviceId,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        method: ReauthenticationMethod,
    ) -> EnrollmentEvidence {
        approval_axes_pending(
            f,
            assertion_account,
            operation,
            approver,
            candidate,
            pending_id_for(candidate),
            pending_binding(),
            observed,
            valid_until,
            method,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn approval_axes_pending(
        f: &Fx,
        assertion_account: AccountId,
        operation: DeviceOperationId,
        approver: DeviceId,
        candidate: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        binding: PendingDeviceBinding,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        method: ReauthenticationMethod,
    ) -> EnrollmentEvidence {
        let grant_candidate = if candidate == approver {
            if f.stranger == candidate {
                f.fourth
            } else {
                f.stranger
            }
        } else {
            candidate
        };
        let grant_valid_until =
            UnixSeconds::new(valid_until.get().min(observed.get().saturating_add(300)));
        EnrollmentEvidence::PrimaryDeviceApproval {
            assertion: VerifiedPrimaryDeviceApprovalAssertion::from_server_verification(
                assertion_account,
                operation,
                approver,
                candidate,
                pending_id,
                binding,
                observed,
                valid_until,
            ),
            grant: mint_grant(
                f.account,
                AccountRestriction::None,
                SensitiveAction::AddDevice {
                    new_device: grant_candidate,
                },
                operation,
                method,
                DeviceTrustState::TrustedPrimary,
                Some(approver),
                observed,
                grant_valid_until,
                observed,
            ),
        }
    }

    fn recovery_enroll(
        f: &Fx,
        operation: DeviceOperationId,
        candidate: DeviceId,
        observed: UnixSeconds,
    ) -> EnrollmentEvidence {
        recovery_enroll_axes(
            f,
            operation,
            candidate,
            pending_id_for(candidate),
            pending_binding(),
            observed,
        )
    }

    fn recovery_enroll_axes(
        f: &Fx,
        operation: DeviceOperationId,
        candidate: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        binding: PendingDeviceBinding,
        observed: UnixSeconds,
    ) -> EnrollmentEvidence {
        EnrollmentEvidence::RecoveryKey(
            VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                f.account,
                operation,
                candidate,
                pending_id,
                binding,
                observed,
                UnixSeconds::new(observed.get() + 300),
            ),
        )
    }

    fn backup_begin_op() -> VaultBackupOperationId {
        VaultBackupOperationId::from_uuid(uuid::Uuid::from_u128(0xB001)).unwrap()
    }

    fn backup_complete_op() -> VaultBackupOperationId {
        VaultBackupOperationId::from_uuid(uuid::Uuid::from_u128(0xB002)).unwrap()
    }

    fn receipt(
        f: &Fx,
        operation: DeviceOperationId,
        path: PrimaryTransferPath,
        source: DeviceId,
        destination: DeviceId,
        vault_snapshot: VaultSnapshotId,
        observed: UnixSeconds,
    ) -> VerifiedVaultReceiptAssertion {
        let backup = path == PrimaryTransferPath::BackupRestore;
        VerifiedVaultReceiptAssertion::from_server_verification(
            f.account,
            operation,
            path,
            source,
            destination,
            vault_snapshot,
            backup.then_some(1),
            backup.then_some(ReauthenticationMethod::RecoveryKey),
            backup.then_some(backup_begin_op()),
            backup.then_some(backup_complete_op()),
            backup.then_some([7; 32]),
            backup.then_some(observed),
            backup.then_some(1),
            backup.then_some(false),
            backup.then_some(true),
            observed,
            UnixSeconds::new(observed.get() + 300),
        )
    }

    /// Mint grant qua cổng §4.4 thật với ngữ cảnh tường minh. Ngữ
    /// cảnh độ tin cậy do test khai như server suy; aggregate kiểm
    /// lại thiết bị trình grant trong sổ nên ngữ cảnh khai khống
    /// (thiết bị lạ khai tin cậy) vẫn bị aggregate chặn.
    #[allow(clippy::too_many_arguments)]
    fn mint_grant(
        account: AccountId,
        restriction: AccountRestriction,
        action: SensitiveAction,
        operation: DeviceOperationId,
        method: ReauthenticationMethod,
        trust: DeviceTrustState,
        device: Option<DeviceId>,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        mint_now: UnixSeconds,
    ) -> SensitiveActionGrant {
        mint_grant_result(
            account,
            restriction,
            action,
            operation,
            method,
            trust,
            device,
            observed,
            valid_until,
            mint_now,
        )
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_grant_result(
        account: AccountId,
        restriction: AccountRestriction,
        action: SensitiveAction,
        operation: DeviceOperationId,
        method: ReauthenticationMethod,
        trust: DeviceTrustState,
        device: Option<DeviceId>,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        mint_now: UnixSeconds,
    ) -> Result<SensitiveActionGrant, crate::sensitive_action::SensitiveActionDenial> {
        mint_grant_result_in_session(
            account,
            restriction,
            action,
            operation,
            method,
            trust,
            device,
            observed,
            valid_until,
            mint_now,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_grant_in_session(
        account: AccountId,
        restriction: AccountRestriction,
        action: SensitiveAction,
        operation: DeviceOperationId,
        method: ReauthenticationMethod,
        trust: DeviceTrustState,
        device: Option<DeviceId>,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        mint_now: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> SensitiveActionGrant {
        mint_grant_result_in_session(
            account,
            restriction,
            action,
            operation,
            method,
            trust,
            device,
            observed,
            valid_until,
            mint_now,
            Some(session_binding),
        )
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_grant_result_in_session(
        account: AccountId,
        restriction: AccountRestriction,
        action: SensitiveAction,
        operation: DeviceOperationId,
        method: ReauthenticationMethod,
        trust: DeviceTrustState,
        device: Option<DeviceId>,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        mint_now: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Result<SensitiveActionGrant, crate::sensitive_action::SensitiveActionDenial> {
        let context = SensitiveActionContext {
            account_id: account,
            account_state: AccountState::Active,
            device_id: device,
            device_trust: trust,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction,
        };
        // Helper giữ `Option` để domain test còn ca unbound thật:
        // `Some` qua bản pub bắt buộc bind, `None` qua bản plain
        // `pub(crate)` không bind.
        let evidence = match session_binding {
            Some(binding) => {
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    account,
                    device,
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    action,
                    method,
                    observed,
                    valid_until,
                    crate::sensitive_action::SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    binding,
                )
            }
            None => VerifiedReauthentication::from_server_verification_with_binding(
                account,
                device,
                SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                action,
                method,
                observed,
                valid_until,
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
            ),
        };
        authorize_sensitive_action(
            context,
            action,
            Some(evidence),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            mint_now,
        )
    }

    fn revoke_grant(
        f: &Fx,
        operation: DeviceOperationId,
        actor: DeviceId,
        target: DeviceId,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        revoke_grant_with_method(
            f,
            operation,
            actor,
            target,
            ReauthenticationMethod::VaultPassword,
            now,
        )
    }

    fn revoke_grant_with_method(
        f: &Fx,
        operation: DeviceOperationId,
        actor: DeviceId,
        target: DeviceId,
        method: ReauthenticationMethod,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        let trust = if actor == f.primary {
            DeviceTrustState::TrustedPrimary
        } else {
            DeviceTrustState::TrustedSecondary
        };
        mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::RevokeDevice {
                target_device: target,
            },
            operation,
            method,
            trust,
            Some(actor),
            now,
            UnixSeconds::new(now.get() + 300),
            now,
        )
    }

    fn transfer_grant(
        f: &Fx,
        operation: DeviceOperationId,
        actor: DeviceId,
        destination: DeviceId,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::TransferVault {
                destination_device: destination,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(actor),
            now,
            UnixSeconds::new(now.get() + 300),
            now,
        )
    }

    /// Begin pending trục mặc định rồi đăng ký `candidate` bằng phê
    /// duyệt máy chính cùng `now`, khẳng định thành công; trả định
    /// danh thao tác đã dùng.
    fn enroll_ok(
        f: &Fx,
        aggregate: &mut AccountDeviceRegistry,
        candidate: DeviceId,
        now: UnixSeconds,
    ) -> DeviceOperationId {
        begin_ok(f, aggregate, candidate, now);
        let operation = DeviceOperationId::new();
        let snap = snapshot(f, aggregate);
        let outcome = aggregate
            .enroll_device(
                operation,
                candidate,
                &snap,
                approval(f, operation, f.primary, candidate, now),
                policy(),
                now,
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        operation
    }

    /// Sổ có máy chính + một máy phụ đăng ký tại at(10).
    fn with_secondary(f: &Fx) -> AccountDeviceRegistry {
        let mut aggregate = agg(f);
        enroll_ok(f, &mut aggregate, f.secondary, at(10));
        aggregate
    }

    fn revoke_ok(
        f: &Fx,
        aggregate: &mut AccountDeviceRegistry,
        actor: DeviceId,
        target: DeviceId,
        now: UnixSeconds,
    ) -> DeviceOperationId {
        let operation = DeviceOperationId::new();
        let snap = snapshot(f, aggregate);
        let outcome = aggregate
            .revoke_device(
                operation,
                target,
                &snap,
                revoke_grant(f, operation, actor, target, now),
                policy(),
                now,
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));
        operation
    }

    #[test]
    fn create_genesis_primary_active_generation_one() {
        let f = fx();
        let aggregate = agg(&f);
        assert_eq!(aggregate.account_id(), f.account);
        assert_eq!(aggregate.primary_device_id(), f.primary);
        assert_eq!(aggregate.active_primary_device_id(), Some(f.primary));
        assert_eq!(aggregate.generation(), 1);
        assert_eq!(aggregate.created_at(), T0);
        assert_eq!(aggregate.last_event_at(), T0);
        assert_eq!(aggregate.last_operation(), None);
        assert_eq!(aggregate.devices().len(), 1);
        assert_eq!(
            aggregate.device(f.primary).unwrap().status,
            DeviceStatus::Active
        );
        assert_eq!(aggregate.device(f.stranger), None);
    }

    #[test]
    fn trusted_device_limit_tenth_ok_eleventh_rejected_retry_and_revoke_reenroll() {
        let f = fx();
        let mut aggregate = agg(&f);
        // Máy chính + 8 phụ = 9 Active; thiết bị thứ 10 được đăng ký.
        let mut candidates = vec![f.secondary, f.third, f.fourth];
        for _ in 0..6 {
            candidates.push(DeviceId::new());
        }
        let mut last_operation = None;
        let mut tenth = None;
        // Giãn mỗi lần đăng ký đúng một cửa sổ tần suất để trần
        // Active là trục duy nhất đang kiểm.
        for (index, candidate) in candidates.into_iter().enumerate() {
            let operation = enroll_ok(
                &f,
                &mut aggregate,
                candidate,
                at(10 + index as i64 * 86_400),
            );
            last_operation = Some(operation);
            tenth = Some(candidate);
        }
        let tenth_at = 10 + 8 * 86_400;
        assert_eq!(aggregate.devices().len(), 10);
        assert_eq!(
            aggregate
                .devices()
                .iter()
                .filter(|entry| entry.status == DeviceStatus::Active)
                .count(),
            10
        );
        // Exact-retry lần đăng ký thứ 10 khi đã đủ trần: AlreadyApplied.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                last_operation.unwrap(),
                tenth.unwrap(),
                &snap,
                approval(
                    &f,
                    last_operation.unwrap(),
                    f.primary,
                    tenth.unwrap(),
                    at(tenth_at + 10)
                ),
                policy(),
                at(tenth_at + 10),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        // Thứ 11 bị từ chối trần Active (pending khớp exact, không
        // bị tiêu hao), không mutate.
        let eleventh = DeviceId::new();
        begin_ok(&f, &mut aggregate, eleventh, at(tenth_at + 20));
        let generation = aggregate.generation();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                eleventh,
                &snap,
                approval(&f, operation, f.primary, eleventh, at(tenth_at + 20)),
                policy(),
                at(tenth_at + 20),
            ),
            Err(DeviceRegistryError::TrustedDeviceLimitReached)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.devices().len(), 10);
        assert_eq!(aggregate.device(eleventh), None);
        // Thu hồi một phụ (Revoked không tính trần) rồi đăng ký lại được:
        // 11 entry, 10 Active, 1 Revoked và rehydrate hợp lệ.
        revoke_ok(
            &f,
            &mut aggregate,
            f.primary,
            f.secondary,
            at(tenth_at + 30),
        );
        enroll_ok(&f, &mut aggregate, eleventh, at(tenth_at + 40));
        assert_eq!(aggregate.devices().len(), 11);
        let expected = ExpectedDeviceBinding {
            account_id: f.account,
            generation: aggregate.generation(),
            primary_device_id: aggregate.primary_device_id(),
        };
        let restored =
            AccountDeviceRegistry::rehydrate(aggregate.to_record(), &expected, at(tenth_at + 40))
                .unwrap();
        assert_eq!(restored.devices().len(), 11);
        // Record chế 11 Active: InvalidRecord.
        let mut record = aggregate.to_record();
        let extra = DeviceId::new();
        let index = match record
            .devices
            .binary_search_by_key(&extra, |entry| entry.device_id)
        {
            Ok(index) | Err(index) => index,
        };
        record.devices.insert(
            index,
            DeviceEntry {
                device_id: extra,
                status: DeviceStatus::Active,
                enrolled_at: at(tenth_at + 40),
                revoked_at: None,
            },
        );
        // Giữ nguyên mục Revoked, thêm một Active nữa thành 11
        // Active; begin + đăng ký thiết bị thêm là hai mutation
        // và slot tiêu hao exact của nó, để trần Active là trục
        // hỏng duy nhất.
        record.generation += 2;
        record.pending_device = Some(consumed_slot(extra, at(tenth_at + 40)));
        record.last_operation = Some(DeviceLastOperation {
            id: DeviceOperationId::new(),
            fingerprint: DeviceOperationFingerprint::Enroll {
                candidate_device_id: extra,
                pending_id: pending_id_for(extra),
                binding: pending_binding(),
                method: EnrollmentMethod::PrimaryDeviceApproval,
                approver_device_id: Some(f.primary),
                reauth_method: Some(ReauthenticationMethod::VaultPassword),
            },
            outcome: DeviceRecordedOutcome::Enrolled,
            recorded_at: at(tenth_at + 40),
            resulting_primary_device_id: f.primary,
        });
        let expected = ExpectedDeviceBinding {
            account_id: f.account,
            generation: record.generation,
            primary_device_id: f.primary,
        };
        assert_eq!(
            AccountDeviceRegistry::rehydrate(record, &expected, at(tenth_at + 40)).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
    }

    /// QA độc lập: chuỗi revoke/enroll/retry quanh trần 10 —
    /// thao tác bị trần từ chối không tiêu hao operation id (dùng
    /// lại sau khi thu hồi thì đăng ký được), đường khóa khôi phục
    /// cũng bị trần chặn, và mỗi vòng thu hồi/đăng ký lại giữ đúng
    /// 10 `Active` + rehydrate hợp lệ.
    #[test]
    fn qa_trusted_device_limit_revoke_enroll_retry_chain_and_rejected_op_reuse() {
        let f = fx();
        let mut aggregate = agg(&f);
        let mut actives = vec![f.primary];
        // Giãn mỗi lần đăng ký đúng một cửa sổ tần suất.
        for index in 0..9 {
            let candidate = DeviceId::new();
            enroll_ok(&f, &mut aggregate, candidate, at(10 + index * 86_400));
            actives.push(candidate);
        }
        let tenth_at = 10 + 8 * 86_400;
        let active_count = |aggregate: &AccountDeviceRegistry| {
            aggregate
                .devices()
                .iter()
                .filter(|entry| entry.status == DeviceStatus::Active)
                .count()
        };
        assert_eq!(active_count(&aggregate), 10);

        // Thứ 11 qua phê duyệt bị từ chối hai lần cùng operation id
        // (không tiêu hao, không xung đột), qua khóa khôi phục cũng vậy.
        let candidate = DeviceId::new();
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, candidate, at(tenth_at + 20));
        for now in [at(tenth_at + 20), at(tenth_at + 21)] {
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    candidate,
                    &snap,
                    approval(&f, operation, f.primary, candidate, now),
                    policy(),
                    now,
                ),
                Err(DeviceRegistryError::TrustedDeviceLimitReached)
            );
        }
        // Hủy pending ứng viên phê duyệt rồi begin pending ứng
        // viên khóa khôi phục: đường khôi phục cũng bị trần chặn,
        // pending không bị tiêu hao.
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(
                    f.account,
                    pending_id_for(candidate),
                    f.primary,
                    at(tenth_at + 30),
                ),
                policy(),
                at(tenth_at + 30),
            )
            .unwrap();
        let recovery_operation = DeviceOperationId::new();
        let recovery_candidate = DeviceId::new();
        begin_ok(&f, &mut aggregate, recovery_candidate, at(tenth_at + 31));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                recovery_operation,
                recovery_candidate,
                &snap,
                recovery_enroll(
                    &f,
                    recovery_operation,
                    recovery_candidate,
                    at(tenth_at + 32),
                ),
                policy(),
                at(tenth_at + 32),
            ),
            Err(DeviceRegistryError::TrustedDeviceLimitReached)
        );
        assert_eq!(active_count(&aggregate), 10);

        // Thu hồi một phụ rồi dùng lại đúng operation id/candidate
        // từng bị từ chối: đăng ký được, retry exact khi đủ trần là
        // AlreadyApplied.
        let revoked = actives.remove(1);
        revoke_ok(&f, &mut aggregate, f.primary, revoked, at(tenth_at + 40));
        // Đăng ký lại sau đúng một cửa sổ kể từ lần thứ 10 để tần
        // suất không chặn trục trần Active đang kiểm.
        let reenroll_at = tenth_at + 86_400;
        assert_eq!(active_count(&aggregate), 9);
        let reenroll_pending = PendingDeviceEnrollmentId::new();
        begin_axes(
            &f,
            &mut aggregate,
            reenroll_pending,
            candidate,
            pending_binding(),
            at(reenroll_at),
        );
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate.enroll_device(
                operation,
                candidate,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    candidate,
                    reenroll_pending,
                    pending_binding(),
                    at(reenroll_at),
                    at(reenroll_at + 300),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(reenroll_at),
            ),
            Ok(DeviceRegistryOutcome::Enrolled { .. })
        ));
        actives.push(candidate);
        assert_eq!(active_count(&aggregate), 10);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                candidate,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    candidate,
                    reenroll_pending,
                    pending_binding(),
                    at(reenroll_at + 1),
                    at(reenroll_at + 301),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(reenroll_at + 1),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );

        // Ba vòng revoke/enroll/retry tiếp: trần giữ nguyên, entry
        // Revoked tích lũy không tính trần, rehydrate mỗi vòng.
        for round in 0..3_i64 {
            let round_at = reenroll_at + (round + 1) * 86_400;
            let target = actives.remove(1);
            revoke_ok(&f, &mut aggregate, f.primary, target, at(round_at - 1));
            assert_eq!(active_count(&aggregate), 9, "round={round}");
            let fresh = DeviceId::new();
            let enroll_operation = enroll_ok(&f, &mut aggregate, fresh, at(round_at));
            actives.push(fresh);
            assert_eq!(active_count(&aggregate), 10, "round={round}");
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.enroll_device(
                    enroll_operation,
                    fresh,
                    &snap,
                    approval(&f, enroll_operation, f.primary, fresh, at(round_at + 1)),
                    policy(),
                    at(round_at + 1),
                ),
                Ok(DeviceRegistryOutcome::AlreadyApplied),
                "round={round}"
            );
            let expected = ExpectedDeviceBinding {
                account_id: f.account,
                generation: aggregate.generation(),
                primary_device_id: aggregate.primary_device_id(),
            };
            let restored = AccountDeviceRegistry::rehydrate(
                aggregate.to_record(),
                &expected,
                at(round_at + 1),
            )
            .unwrap();
            assert_eq!(active_count(&restored), 10, "round={round}");
            assert_eq!(restored.devices().len(), aggregate.devices().len());
        }
        // 10 Active + 4 Revoked (1 vòng đầu + 3 vòng sau).
        assert_eq!(aggregate.devices().len(), 14);
    }

    #[test]
    fn enrollment_rate_limit_sliding_window_warning_and_rehydrate_span() {
        let f = fx();
        let mut aggregate = agg(&f);
        let enroll = |aggregate: &mut AccountDeviceRegistry,
                      candidate: DeviceId,
                      now: i64|
         -> Result<DeviceRegistryOutcome, DeviceRegistryError> {
            let (pending_id, binding) = ensure_pending(&f, aggregate, candidate, at(now));
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, aggregate);
            aggregate.enroll_device(
                operation,
                candidate,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    candidate,
                    pending_id,
                    binding,
                    at(now),
                    at(now + 300),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(now),
            )
        };
        // Genesis không tính: 3 lần đăng ký trong cửa sổ được,
        // cảnh báo đúng lần 2 (đếm sau == 2) ở cuối danh sách hiệu
        // ứng, lần 3 không cảnh báo lại.
        let first = enroll(&mut aggregate, f.secondary, 10).unwrap();
        assert!(matches!(
            first,
            DeviceRegistryOutcome::Enrolled { ref effects } if effects.len() == 3
        ));
        let second = enroll(&mut aggregate, f.third, 20).unwrap();
        assert_eq!(
            second,
            DeviceRegistryOutcome::Enrolled {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::DeviceEnrolled {
                            method: EnrollmentMethod::PrimaryDeviceApproval,
                        },
                    },
                    DeviceRegistryEffect::ProvisionDeviceKeys { device_id: f.third },
                    DeviceRegistryEffect::NotifyDeviceEnrolled { device_id: f.third },
                    DeviceRegistryEffect::NotifyDeviceEnrollmentRateLimitWarning {
                        device_id: f.third,
                        primary_device_id: f.primary,
                    },
                ],
            }
        );
        let third_operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.fourth, at(30));
        let snap = snapshot(&f, &aggregate);
        let third = aggregate
            .enroll_device(
                third_operation,
                f.fourth,
                &snap,
                approval(&f, third_operation, f.primary, f.fourth, at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        assert!(matches!(
            third,
            DeviceRegistryOutcome::Enrolled { ref effects } if effects.len() == 3
        ));
        // Lần 4 trong cửa sổ bị chối: không mutate, public_code
        // generic, không tiêu hao định danh thao tác hay pending.
        begin_ok(&f, &mut aggregate, f.stranger, at(40));
        let generation = aggregate.generation();
        let devices_len = aggregate.devices().len();
        let last_operation = aggregate.last_operation().map(|last| last.id);
        let rejected_operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let rejected = aggregate
            .enroll_device(
                rejected_operation,
                f.stranger,
                &snap,
                approval(&f, rejected_operation, f.primary, f.stranger, at(40)),
                policy(),
                at(40),
            )
            .unwrap_err();
        assert_eq!(rejected, DeviceRegistryError::EnrollmentRateLimitReached);
        assert_eq!(rejected.public_code(), "device_registry.not_available");
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.devices().len(), devices_len);
        assert_eq!(
            aggregate.last_operation().map(|last| last.id),
            last_operation
        );
        assert_eq!(aggregate.device(f.stranger), None);
        // Exact-retry lần 3 tại trần tần suất: AlreadyApplied,
        // không cảnh báo lại.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                third_operation,
                f.fourth,
                &snap,
                approval(&f, third_operation, f.primary, f.fourth, at(50)),
                policy(),
                at(50),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        // Thu hồi không giải phóng tần suất.
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(60));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                rejected_operation,
                f.stranger,
                &snap,
                approval(&f, rejected_operation, f.primary, f.stranger, at(70)),
                policy(),
                at(70),
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
        // Cửa sổ nửa mở (now-86_400, now]: mốc cũ nhất tại 10 còn
        // tính ở 86_409, ra khỏi cửa sổ đúng tại 86_410; cùng
        // định danh thao tác từng bị chối dùng lại được với pending
        // tươi (pending cũ đã hết hạn TTL).
        let stranger_pending = PendingDeviceEnrollmentId::new();
        begin_axes(
            &f,
            &mut aggregate,
            stranger_pending,
            f.stranger,
            pending_binding(),
            at(86_409),
        );
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                rejected_operation,
                f.stranger,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    rejected_operation,
                    f.primary,
                    f.stranger,
                    stranger_pending,
                    pending_binding(),
                    at(86_409),
                    at(86_709),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(86_409),
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate.enroll_device(
                rejected_operation,
                f.stranger,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    rejected_operation,
                    f.primary,
                    f.stranger,
                    stranger_pending,
                    pending_binding(),
                    at(86_410),
                    at(86_710),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(86_410),
            ),
            Ok(DeviceRegistryOutcome::Enrolled { .. })
        ));

        // Đường khóa khôi phục tính chung một cửa sổ với phê duyệt.
        let mut shared = agg(&f);
        enroll(&mut shared, f.secondary, 10).unwrap();
        let recovery_operation = DeviceOperationId::new();
        begin_ok(&f, &mut shared, f.third, at(20));
        let snap = snapshot(&f, &shared);
        let second = shared
            .enroll_device(
                recovery_operation,
                f.third,
                &snap,
                recovery_enroll(&f, recovery_operation, f.third, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        assert!(matches!(
            second,
            DeviceRegistryOutcome::Enrolled { ref effects }
                if effects.len() == 4
                    && matches!(
                        effects[3],
                        DeviceRegistryEffect::NotifyDeviceEnrollmentRateLimitWarning { .. }
                    )
        ));
        enroll(&mut shared, f.fourth, 30).unwrap();
        let recovery_operation = DeviceOperationId::new();
        begin_ok(&f, &mut shared, f.stranger, at(40));
        let snap = snapshot(&f, &shared);
        assert_eq!(
            shared.enroll_device(
                recovery_operation,
                f.stranger,
                &snap,
                recovery_enroll(&f, recovery_operation, f.stranger, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );

        // Đăng ký cùng giây genesis vẫn tính (chỉ bỏ đúng một mốc
        // genesis): cảnh báo lần 2, lần 4 bị chối.
        let mut same_second = agg(&f);
        let first = enroll(&mut same_second, f.secondary, 0).unwrap();
        assert!(matches!(
            first,
            DeviceRegistryOutcome::Enrolled { ref effects } if effects.len() == 3
        ));
        let second = enroll(&mut same_second, f.third, 0).unwrap();
        assert!(matches!(
            second,
            DeviceRegistryOutcome::Enrolled { ref effects } if effects.len() == 4
        ));
        enroll(&mut same_second, f.fourth, 0).unwrap();
        assert_eq!(
            enroll(&mut same_second, f.stranger, 0),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );

        // Cửa sổ trượt làm số đếm giảm: mốc 10 ra khỏi cửa sổ tại
        // 86_410 nên đăng ký ở đó đếm sau lại bằng 2 và cảnh báo
        // phát lại (không phải cảnh báo một lần duy nhất).
        let mut sliding = agg(&f);
        enroll(&mut sliding, f.secondary, 10).unwrap();
        let warned = enroll(&mut sliding, f.third, 20).unwrap();
        assert!(matches!(
            warned,
            DeviceRegistryOutcome::Enrolled { ref effects } if effects.len() == 4
        ));
        let warned_again = enroll(&mut sliding, f.fourth, 86_410).unwrap();
        assert!(matches!(
            warned_again,
            DeviceRegistryOutcome::Enrolled { ref effects }
                if effects.len() == 4
                    && matches!(
                        effects[3],
                        DeviceRegistryEffect::NotifyDeviceEnrollmentRateLimitWarning {
                            device_id,
                            primary_device_id,
                        } if device_id == f.fourth && primary_device_id == f.primary
                    )
        ));

        // Máy chính đã Revoked: đăng ký qua khóa khôi phục làm đếm
        // sau bằng 2 vẫn phát hiệu ứng cảnh báo với con trỏ máy
        // chính đã thu hồi (tầng gọi chỉ enqueue email, không push
        // máy phụ — residual hợp đồng tầng gọi).
        let mut revoked_primary = agg(&f);
        enroll(&mut revoked_primary, f.secondary, 10).unwrap();
        revoke_ok(&f, &mut revoked_primary, f.secondary, f.primary, at(20));
        assert_eq!(revoked_primary.active_primary_device_id(), None);
        let recovery_operation = DeviceOperationId::new();
        begin_ok(&f, &mut revoked_primary, f.third, at(30));
        let snap = snapshot(&f, &revoked_primary);
        let warned = revoked_primary
            .enroll_device(
                recovery_operation,
                f.third,
                &snap,
                recovery_enroll(&f, recovery_operation, f.third, at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        assert!(matches!(
            warned,
            DeviceRegistryOutcome::Enrolled { ref effects }
                if effects.len() == 4
                    && matches!(
                        effects[3],
                        DeviceRegistryEffect::NotifyDeviceEnrollmentRateLimitWarning {
                            device_id,
                            primary_device_id,
                        } if device_id == f.third && primary_device_id == f.primary
                    )
        ));

        // Rehydrate: 4 mốc non-genesis span < 86_400 là bản ghi
        // hỏng, span đúng 86_400 hợp lệ (bỏ đúng một created_at:
        // ba mốc 0 còn lại vẫn tính). Thiết bị thêm mang đủ
        // begin + đăng ký và slot tiêu hao exact để span là trục
        // quyết định duy nhất.
        for (extra_at, ok) in [(86_399_i64, false), (86_400, true)] {
            let mut record = same_second.to_record();
            let extra = DeviceId::new();
            let index = match record
                .devices
                .binary_search_by_key(&extra, |entry| entry.device_id)
            {
                Ok(index) | Err(index) => index,
            };
            record.devices.insert(
                index,
                DeviceEntry {
                    device_id: extra,
                    status: DeviceStatus::Active,
                    enrolled_at: at(extra_at),
                    revoked_at: None,
                },
            );
            record.generation += 2;
            record
                .pending_begin_history
                .retain(|begun_at| *begun_at > at(extra_at - 86_400));
            record.pending_begin_history.push(at(extra_at));
            record.pending_device = Some(consumed_slot(extra, at(extra_at)));
            record.last_event_at = at(extra_at);
            record.last_operation = Some(DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Enroll {
                    candidate_device_id: extra,
                    pending_id: pending_id_for(extra),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.primary),
                    reauth_method: Some(ReauthenticationMethod::VaultPassword),
                },
                outcome: DeviceRecordedOutcome::Enrolled,
                recorded_at: at(extra_at),
                resulting_primary_device_id: f.primary,
            });
            let expected = ExpectedDeviceBinding {
                account_id: f.account,
                generation: record.generation,
                primary_device_id: f.primary,
            };
            assert_eq!(
                AccountDeviceRegistry::rehydrate(record, &expected, at(extra_at)).is_ok(),
                ok,
                "extra_at={extra_at}"
            );
        }
    }

    /// QA độc lập: exact-retry lần cảnh báo không phát lại, cảnh
    /// báo phát lại mỗi khi cửa sổ trượt đưa số đếm sau về đúng 2,
    /// mốc cũ ra khỏi cửa sổ đúng tại `+86_400`, span rehydrate ở
    /// bộ 4 mốc giữa lịch sử và cửa sổ tại `i64::MAX`.
    #[test]
    fn qa_enrollment_warning_refire_window_edges_and_rehydrate_span() {
        let f = fx();
        let enroll_op = |aggregate: &mut AccountDeviceRegistry,
                         candidate: DeviceId,
                         operation: DeviceOperationId,
                         now: i64|
         -> Result<DeviceRegistryOutcome, DeviceRegistryError> {
            let (pending_id, binding) = ensure_pending(&f, aggregate, candidate, at(now));
            let snap = snapshot(&f, aggregate);
            aggregate.enroll_device(
                operation,
                candidate,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    candidate,
                    pending_id,
                    binding,
                    at(now),
                    at(now + 300),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(now),
            )
        };
        let warned = |outcome: &DeviceRegistryOutcome, candidate: DeviceId| {
            matches!(
                outcome,
                DeviceRegistryOutcome::Enrolled { effects }
                    if effects.len() == 4
                        && matches!(
                            effects.last(),
                            Some(
                                DeviceRegistryEffect::NotifyDeviceEnrollmentRateLimitWarning {
                                    device_id,
                                    primary_device_id,
                                },
                            ) if *device_id == candidate && *primary_device_id == f.primary
                        )
            )
        };
        let unwarned = |outcome: &DeviceRegistryOutcome| {
            matches!(
                outcome,
                DeviceRegistryOutcome::Enrolled { effects } if effects.len() == 3
            )
        };

        // Cảnh báo lần 2: exact-retry cùng định danh là
        // AlreadyApplied không hiệu ứng/không đổi generation.
        // Cửa sổ trượt: tại 86_410 mốc 10 ra khỏi cửa sổ nên đếm
        // sau lại bằng 2 và cảnh báo phát lại; tại 86_420 mốc 20
        // ra khỏi cửa sổ, cảnh báo phát lại lần nữa; đăng ký tiếp
        // cùng giây đếm sau bằng 3 không cảnh báo, lần nữa bị
        // chối tại trần.
        let mut aggregate = agg(&f);
        assert!(unwarned(
            &enroll_op(&mut aggregate, f.secondary, DeviceOperationId::new(), 10).unwrap()
        ));
        let second_op = DeviceOperationId::new();
        assert!(warned(
            &enroll_op(&mut aggregate, f.third, second_op, 20).unwrap(),
            f.third
        ));
        let generation = aggregate.generation();
        assert_eq!(
            enroll_op(&mut aggregate, f.third, second_op, 25),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        assert!(warned(
            &enroll_op(&mut aggregate, f.fourth, DeviceOperationId::new(), 86_410).unwrap(),
            f.fourth
        ));
        assert!(warned(
            &enroll_op(&mut aggregate, f.stranger, DeviceOperationId::new(), 86_420).unwrap(),
            f.stranger
        ));
        let extra = DeviceId::new();
        assert!(unwarned(
            &enroll_op(&mut aggregate, extra, DeviceOperationId::new(), 86_420).unwrap()
        ));
        let rejected_candidate = DeviceId::new();
        let rejected_op = DeviceOperationId::new();
        assert_eq!(
            enroll_op(&mut aggregate, rejected_candidate, rejected_op, 86_420),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
        // Mốc 86_410 còn tính tại 172_809, ra khỏi cửa sổ đúng
        // tại 172_810: cùng định danh/ứng viên từng bị chối đăng
        // ký được, đếm sau bằng 3 nên không cảnh báo.
        assert_eq!(
            enroll_op(&mut aggregate, rejected_candidate, rejected_op, 172_809),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
        assert!(unwarned(
            &enroll_op(&mut aggregate, rejected_candidate, rejected_op, 172_810).unwrap()
        ));

        // Ba đăng ký cùng giây genesis: còn tính tại +86_399,
        // cả ba ra khỏi cửa sổ đúng tại +86_400 nên đăng ký kế
        // đếm sau bằng 1, không cảnh báo.
        let mut same_second = agg(&f);
        assert!(unwarned(
            &enroll_op(&mut same_second, f.secondary, DeviceOperationId::new(), 0).unwrap()
        ));
        assert!(warned(
            &enroll_op(&mut same_second, f.third, DeviceOperationId::new(), 0).unwrap(),
            f.third
        ));
        assert!(unwarned(
            &enroll_op(&mut same_second, f.fourth, DeviceOperationId::new(), 0).unwrap()
        ));
        assert_eq!(
            enroll_op(
                &mut same_second,
                f.stranger,
                DeviceOperationId::new(),
                86_399
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
        assert!(unwarned(
            &enroll_op(
                &mut same_second,
                f.stranger,
                DeviceOperationId::new(),
                86_400
            )
            .unwrap()
        ));

        // Genesis tại đúng mép cửa sổ không trừ nhầm: mốc 10/20/30
        // còn tính tại 86_400 và 86_409, tại 86_410 chỉ còn 20/30
        // nên đăng ký đếm sau bằng 3, không cảnh báo.
        let mut genesis_edge = agg(&f);
        for (candidate, now) in [(f.secondary, 10_i64), (f.third, 20), (f.fourth, 30)] {
            enroll_op(&mut genesis_edge, candidate, DeviceOperationId::new(), now).unwrap();
        }
        for now in [86_400_i64, 86_409] {
            assert_eq!(
                enroll_op(&mut genesis_edge, f.stranger, DeviceOperationId::new(), now),
                Err(DeviceRegistryError::EnrollmentRateLimitReached),
                "now {now}"
            );
        }
        assert!(unwarned(
            &enroll_op(
                &mut genesis_edge,
                f.stranger,
                DeviceOperationId::new(),
                86_410
            )
            .unwrap()
        ));

        // Rehydrate span ở bộ 4 mốc giữa lịch sử: bộ đầu hợp lệ
        // không cứu bộ sau span < 86_400; span đúng 86_400 hợp lệ,
        // 86_399 hỏng.
        for (times, ok) in [
            (vec![10_i64, 40_000, 86_410, 100_000, 126_400], true),
            (vec![10, 40_000, 86_410, 100_000, 126_399], false),
            (vec![10, 50_000, 86_410, 86_420, 86_430], false),
            (vec![10, 40_000, 86_410, 100_000, 126_401], true),
        ] {
            let mut record = agg(&f).to_record();
            let mut last_candidate = f.primary;
            for enrolled_at in &times {
                let candidate = DeviceId::new();
                last_candidate = candidate;
                let index = match record
                    .devices
                    .binary_search_by_key(&candidate, |entry| entry.device_id)
                {
                    Ok(index) | Err(index) => index,
                };
                record.devices.insert(
                    index,
                    DeviceEntry {
                        device_id: candidate,
                        status: DeviceStatus::Active,
                        enrolled_at: at(*enrolled_at),
                        revoked_at: None,
                    },
                );
            }
            let last_at = *times.last().unwrap();
            // Mỗi thiết bị thêm là begin + đăng ký; slot tiêu hao
            // exact của lần đăng ký cuối, để span là trục quyết
            // định duy nhất.
            record.generation = 1 + 2 * u64::try_from(times.len()).unwrap();
            record.pending_begin_history = times
                .iter()
                .map(|enrolled_at| at(*enrolled_at))
                .filter(|begun_at| *begun_at > at(last_at - 86_400))
                .collect();
            record.pending_device = Some(consumed_slot(last_candidate, at(last_at)));
            record.last_event_at = at(last_at);
            record.last_operation = Some(DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Enroll {
                    candidate_device_id: last_candidate,
                    pending_id: pending_id_for(last_candidate),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.primary),
                    reauth_method: Some(ReauthenticationMethod::VaultPassword),
                },
                outcome: DeviceRecordedOutcome::Enrolled,
                recorded_at: at(last_at),
                resulting_primary_device_id: f.primary,
            });
            let expected = ExpectedDeviceBinding {
                account_id: f.account,
                generation: record.generation,
                primary_device_id: f.primary,
            };
            assert_eq!(
                AccountDeviceRegistry::rehydrate(record, &expected, at(last_at)).is_ok(),
                ok,
                "times {times:?}"
            );
        }

        // Cửa sổ sát i64::MAX: cộng cửa sổ không tràn/wrap, lần
        // thứ 4 tại MAX-1 bị chối (tại MAX không trình được
        // khẳng định vì đòi now < valid_until), exact-retry lần 3
        // tại trần vẫn AlreadyApplied và bản ghi dựng lại được
        // tại MAX.
        let genesis_at = UnixSeconds::new(i64::MAX - 2_000);
        let mut extreme = AccountDeviceRegistry::create(f.account, f.primary, genesis_at);
        let mut third_op = DeviceOperationId::new();
        for (index, candidate) in [f.secondary, f.third, f.fourth].into_iter().enumerate() {
            let operation = DeviceOperationId::new();
            if index == 2 {
                third_op = operation;
            }
            let now = i64::MAX - 2_000 + i64::try_from(index).unwrap() * 100;
            begin_ok(&f, &mut extreme, candidate, UnixSeconds::new(now));
            let snap = snapshot(&f, &extreme);
            let outcome = extreme
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    EnrollmentEvidence::RecoveryKey(
                        VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                            f.account,
                            operation,
                            candidate,
                            pending_id_for(candidate),
                            pending_binding(),
                            UnixSeconds::new(now),
                            UnixSeconds::new(now + 300),
                        ),
                    ),
                    policy(),
                    UnixSeconds::new(now),
                )
                .unwrap();
            if index == 1 {
                assert!(warned(&outcome, candidate));
            } else {
                assert!(unwarned(&outcome));
            }
        }
        let operation = DeviceOperationId::new();
        begin_ok(
            &f,
            &mut extreme,
            f.stranger,
            UnixSeconds::new(i64::MAX - 900),
        );
        let snap = snapshot(&f, &extreme);
        assert_eq!(
            extreme.enroll_device(
                operation,
                f.stranger,
                &snap,
                EnrollmentEvidence::RecoveryKey(
                    VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                        f.account,
                        operation,
                        f.stranger,
                        pending_id_for(f.stranger),
                        pending_binding(),
                        UnixSeconds::new(i64::MAX - 300),
                        UnixSeconds::new(i64::MAX),
                    ),
                ),
                policy(),
                UnixSeconds::new(i64::MAX - 1),
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
        let snap = snapshot(&f, &extreme);
        assert_eq!(
            extreme.enroll_device(
                third_op,
                f.fourth,
                &snap,
                EnrollmentEvidence::RecoveryKey(
                    VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                        f.account,
                        third_op,
                        f.fourth,
                        pending_id_for(f.fourth),
                        pending_binding(),
                        UnixSeconds::new(i64::MAX - 300),
                        UnixSeconds::new(i64::MAX),
                    ),
                ),
                policy(),
                UnixSeconds::new(i64::MAX - 1),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        let record = extreme.to_record();
        let expected = ExpectedDeviceBinding {
            account_id: f.account,
            generation: record.generation,
            primary_device_id: f.primary,
        };
        assert!(
            AccountDeviceRegistry::rehydrate(record, &expected, UnixSeconds::new(i64::MAX)).is_ok()
        );
    }

    /// Security PoC (dữ liệu giả): phê duyệt bởi máy phụ bị từ
    /// chối không tính cửa sổ, phê duyệt máy chính lần 2 cảnh báo
    /// trỏ máy chính; exact-retry đổi phương thức/máy phê duyệt là
    /// xung đột; lịch sử giả 4 mốc non-genesis trong cửa sổ kể cả
    /// một mốc đã thu hồi là bản ghi hỏng; dịch mốc genesis không
    /// giải phóng tần suất; cửa sổ tại `i64::MIN` không tràn.
    #[test]
    fn security_poc_enrollment_rate_approver_retry_and_forged_history() {
        let f = fx();
        let mut aggregate = agg(&f);
        let enroll_with = |aggregate: &mut AccountDeviceRegistry,
                           candidate: DeviceId,
                           evidence: EnrollmentEvidence,
                           operation: DeviceOperationId,
                           now: i64|
         -> Result<DeviceRegistryOutcome, DeviceRegistryError> {
            let snap = snapshot(&f, aggregate);
            aggregate.enroll_device(operation, candidate, &snap, evidence, policy(), at(now))
        };
        let op1 = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        enroll_with(
            &mut aggregate,
            f.secondary,
            approval(&f, op1, f.primary, f.secondary, at(10)),
            op1,
            10,
        )
        .unwrap();
        // Máy phụ phê duyệt: từ chối ApproverNotPrimary, không
        // tính tần suất.
        let rejected_op = DeviceOperationId::new();
        assert_eq!(
            enroll_with(
                &mut aggregate,
                f.third,
                approval(&f, rejected_op, f.secondary, f.third, at(15)),
                rejected_op,
                15,
            ),
            Err(DeviceRegistryError::ApproverNotPrimary)
        );
        // Máy chính phê duyệt lần 2: cảnh báo trỏ máy chính, không
        // trỏ máy vừa đăng ký.
        let op2 = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let warned = enroll_with(
            &mut aggregate,
            f.third,
            approval(&f, op2, f.primary, f.third, at(20)),
            op2,
            20,
        )
        .unwrap();
        assert!(matches!(
            warned,
            DeviceRegistryOutcome::Enrolled { ref effects }
                if matches!(
                    effects.last(),
                    Some(DeviceRegistryEffect::NotifyDeviceEnrollmentRateLimitWarning {
                        device_id,
                        primary_device_id,
                    }) if *device_id == f.third && *primary_device_id == f.primary
                )
        ));
        // Exact-retry đổi máy phê duyệt hoặc đổi sang khóa khôi
        // phục cùng định danh là xung đột, không cảnh báo lại.
        assert_eq!(
            enroll_with(
                &mut aggregate,
                f.third,
                approval(&f, op2, f.secondary, f.third, at(25)),
                op2,
                25,
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        assert_eq!(
            enroll_with(
                &mut aggregate,
                f.third,
                recovery_enroll(&f, op2, f.third, at(25)),
                op2,
                25,
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        let op3 = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.fourth, at(30));
        enroll_with(
            &mut aggregate,
            f.fourth,
            approval(&f, op3, f.primary, f.fourth, at(30)),
            op3,
            30,
        )
        .unwrap();
        let op4 = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.stranger, at(40));
        assert_eq!(
            enroll_with(
                &mut aggregate,
                f.stranger,
                recovery_enroll(&f, op4, f.stranger, at(40)),
                op4,
                40,
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
        // Dịch genesis +10 (created_at + mốc genesis nhất quán)
        // không giải phóng tần suất sau rehydrate: vẫn đếm 3.
        let mut shifted = aggregate.to_record();
        shifted.created_at = at(10);
        for entry in &mut shifted.devices {
            if entry.device_id == f.primary {
                entry.enrolled_at = at(10);
            }
        }
        let expected = ExpectedDeviceBinding {
            account_id: f.account,
            generation: shifted.generation,
            primary_device_id: f.primary,
        };
        let mut restored = AccountDeviceRegistry::rehydrate(shifted, &expected, at(40)).unwrap();
        let op5 = DeviceOperationId::new();
        let snap = snapshot(&f, &restored);
        assert_eq!(
            restored.enroll_device(
                op5,
                f.stranger,
                &snap,
                recovery_enroll(&f, op5, f.stranger, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
        // Lịch sử giả: 3 đăng ký cùng giây genesis + 1 đăng ký rồi
        // thu hồi trong cửa sổ (mốc đã thu hồi vẫn tính span;
        // begin + đăng ký + thu hồi thiết bị thêm đủ ba mutation
        // để span là trục hỏng duy nhất).
        let mut same_second = agg(&f);
        for candidate in [f.secondary, f.third, f.fourth] {
            let operation = DeviceOperationId::new();
            begin_ok(&f, &mut same_second, candidate, at(0));
            enroll_with(
                &mut same_second,
                candidate,
                approval(&f, operation, f.primary, candidate, at(0)),
                operation,
                0,
            )
            .unwrap();
        }
        let mut forged = same_second.to_record();
        let extra = DeviceId::new();
        let index = match forged
            .devices
            .binary_search_by_key(&extra, |entry| entry.device_id)
        {
            Ok(index) | Err(index) => index,
        };
        forged.devices.insert(
            index,
            DeviceEntry {
                device_id: extra,
                status: DeviceStatus::Revoked,
                enrolled_at: at(100),
                revoked_at: Some(at(200)),
            },
        );
        forged.generation += 3;
        forged.last_event_at = at(200);
        forged.last_operation = Some(DeviceLastOperation {
            id: DeviceOperationId::new(),
            fingerprint: DeviceOperationFingerprint::Revoke {
                target_device_id: extra,
                actor_device_id: Some(f.primary),
                method: ReauthenticationMethod::VaultPassword,
                was_primary: false,
            },
            outcome: DeviceRecordedOutcome::Revoked,
            recorded_at: at(200),
            resulting_primary_device_id: f.primary,
        });
        let expected = ExpectedDeviceBinding {
            account_id: f.account,
            generation: forged.generation,
            primary_device_id: f.primary,
        };
        assert_eq!(
            AccountDeviceRegistry::rehydrate(forged, &expected, at(200)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Cửa sổ tại i64::MIN: trừ cửa sổ bằng i128, lần 4 vẫn bị
        // chối, không wrap thành cửa sổ rỗng.
        let genesis_at = UnixSeconds::new(i64::MIN);
        let mut extreme = AccountDeviceRegistry::create(f.account, f.primary, genesis_at);
        for candidate in [f.secondary, f.third, f.fourth] {
            let operation = DeviceOperationId::new();
            begin_ok(&f, &mut extreme, candidate, genesis_at);
            let snap = snapshot(&f, &extreme);
            extreme
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    EnrollmentEvidence::RecoveryKey(
                        VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                            f.account,
                            operation,
                            candidate,
                            pending_id_for(candidate),
                            pending_binding(),
                            genesis_at,
                            UnixSeconds::new(i64::MIN + 300),
                        ),
                    ),
                    policy(),
                    genesis_at,
                )
                .unwrap();
        }
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut extreme, f.stranger, genesis_at);
        let snap = snapshot(&f, &extreme);
        assert_eq!(
            extreme.enroll_device(
                operation,
                f.stranger,
                &snap,
                EnrollmentEvidence::RecoveryKey(
                    VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                        f.account,
                        operation,
                        f.stranger,
                        pending_id_for(f.stranger),
                        pending_binding(),
                        genesis_at,
                        UnixSeconds::new(i64::MIN + 300),
                    ),
                ),
                policy(),
                genesis_at,
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
    }

    #[test]
    fn trust_state_five_states() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        // None: máy lạ chỉ-OTP không bao giờ tin cậy.
        assert_eq!(aggregate.trust_state(None), DeviceTrustState::Untrusted);
        assert_eq!(
            aggregate.trust_state(Some(f.stranger)),
            DeviceTrustState::Unknown
        );
        assert_eq!(
            aggregate.trust_state(Some(f.primary)),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(
            aggregate.trust_state(Some(f.secondary)),
            DeviceTrustState::TrustedSecondary
        );
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        assert_eq!(
            aggregate.trust_state(Some(f.secondary)),
            DeviceTrustState::Revoked
        );
    }

    #[test]
    fn enroll_by_primary_approval_effects_order_and_secondary_role() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(10)),
                policy(),
                at(10),
            )
            .unwrap();
        assert_eq!(
            outcome,
            DeviceRegistryOutcome::Enrolled {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::DeviceEnrolled {
                            method: EnrollmentMethod::PrimaryDeviceApproval,
                        },
                    },
                    DeviceRegistryEffect::ProvisionDeviceKeys {
                        device_id: f.secondary,
                    },
                    DeviceRegistryEffect::NotifyDeviceEnrolled {
                        device_id: f.secondary,
                    },
                ],
            }
        );
        // Ứng viên thành phụ, không tự thành máy chính.
        assert_eq!(aggregate.primary_device_id(), f.primary);
        assert_eq!(
            aggregate.trust_state(Some(f.secondary)),
            DeviceTrustState::TrustedSecondary
        );
        // Begin pending + đăng ký: hai lần tăng generation.
        assert_eq!(aggregate.generation(), 3);
        assert_eq!(aggregate.last_event_at(), at(10));
        let last = aggregate.last_operation().unwrap();
        assert_eq!(last.id, operation);
        assert_eq!(last.outcome, DeviceRecordedOutcome::Enrolled);
        assert_eq!(last.resulting_primary_device_id, f.primary);
    }

    #[test]
    fn enroll_by_recovery_key_even_with_trusted_devices_secondary_approver_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        // Khóa khôi phục dùng được kể cả còn thiết bị tin cậy.
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            DeviceRegistryOutcome::Enrolled { effects }
            if effects[0] == DeviceRegistryEffect::RecordAudit {
                kind: DeviceRegistryAuditKind::DeviceEnrolled {
                    method: EnrollmentMethod::RecoveryKey,
                },
            }
        ));
        // Thiết bị phụ tin cậy không phê duyệt được, kể cả grant
        // khai khống máy chính: không mutate, không tính tần suất
        // (lần đăng ký máy chính ngay sau là lần thứ 3 trong cửa sổ,
        // không bị trần tần suất chặn).
        let generation = aggregate.generation();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.fourth,
                &snap,
                approval(&f, operation, f.secondary, f.fourth, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::ApproverNotPrimary)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.device(f.fourth), None);
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.fourth, at(40));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.fourth,
                &snap,
                approval(&f, operation, f.primary, f.fourth, at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        assert_eq!(aggregate.devices().len(), 4);
        // Sổ luôn sắp xếp tăng dần duy nhất.
        let ids: Vec<DeviceId> = aggregate.devices().iter().map(|e| e.device_id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted);
    }

    #[test]
    fn qa_secondary_approval_rejection_same_uuid_primary_retry_and_rate() {
        // QA độc lập AC-28: máy phụ duyệt bị từ chối không ghi thao
        // tác (cùng UUID máy chính duyệt lại thành công) và không
        // ăn tần suất (đăng ký đó là lần thứ 3 trong cửa sổ, lần
        // tiếp theo mới chạm trần).
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        let generation = aggregate.generation();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.fourth,
                &snap,
                approval(&f, operation, f.secondary, f.fourth, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::ApproverNotPrimary)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.device(f.fourth), None);
        begin_ok(&f, &mut aggregate, f.fourth, at(40));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.fourth,
                &snap,
                approval(&f, operation, f.primary, f.fourth, at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        assert_eq!(aggregate.devices().len(), 4);
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.stranger, at(50));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.stranger,
                &snap,
                recovery_enroll(&f, operation, f.stranger, at(50)),
                policy(),
                at(50),
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
    }

    #[test]
    fn enroll_primary_approval_grant_password_and_biometric_effects_exact() {
        let f = fx();
        for method in [
            ReauthenticationMethod::VaultPassword,
            ReauthenticationMethod::BiometricCurrentSet,
        ] {
            let mut aggregate = agg(&f);
            let operation = DeviceOperationId::new();
            begin_ok(&f, &mut aggregate, f.secondary, at(10));
            let snap = snapshot(&f, &aggregate);
            let outcome = aggregate
                .enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    approval_with_method(&f, operation, f.primary, f.secondary, at(10), method),
                    policy(),
                    at(10),
                )
                .unwrap();
            assert_eq!(
                outcome,
                DeviceRegistryOutcome::Enrolled {
                    effects: vec![
                        DeviceRegistryEffect::RecordAudit {
                            kind: DeviceRegistryAuditKind::DeviceEnrolled {
                                method: EnrollmentMethod::PrimaryDeviceApproval,
                            },
                        },
                        DeviceRegistryEffect::ProvisionDeviceKeys {
                            device_id: f.secondary,
                        },
                        DeviceRegistryEffect::NotifyDeviceEnrolled {
                            device_id: f.secondary,
                        },
                    ],
                },
                "{method:?}"
            );
            assert_eq!(
                aggregate.trust_state(Some(f.secondary)),
                DeviceTrustState::TrustedSecondary
            );
            let last = aggregate.last_operation().unwrap();
            assert_eq!(
                last.fingerprint,
                DeviceOperationFingerprint::Enroll {
                    candidate_device_id: f.secondary,
                    pending_id: pending_id_for(f.secondary),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.primary),
                    reauth_method: Some(method),
                }
            );
            rehydrate_record(&f, aggregate.to_record()).unwrap();
        }
    }

    #[test]
    fn enroll_grant_wrong_candidate_action_recovery_method_or_expired_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        let assertion = |operation: DeviceOperationId| {
            VerifiedPrimaryDeviceApprovalAssertion::from_server_verification(
                f.account,
                operation,
                f.primary,
                f.third,
                pending_id_for(f.third),
                pending_binding(),
                at(20),
                at(320),
            )
        };
        // Grant sai ứng viên.
        let operation = DeviceOperationId::new();
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::AddDevice {
                new_device: f.fourth,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(20),
            at(320),
            at(20),
        );
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: assertion(operation),
                    grant,
                },
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::GrantMismatch)
        );
        // Grant sai action (thao tác nhạy cảm khác cùng UUID).
        let operation = DeviceOperationId::new();
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::DisableBackup,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(20),
            at(320),
            at(20),
        );
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: assertion(operation),
                    grant,
                },
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::GrantMismatch)
        );
        // Grant phương thức khóa khôi phục không mint được cho
        // AddDevice ở cổng §4.4; grant khóa khôi phục của thao tác
        // khác trình vào cũng bị gắn kết chặn.
        let operation = DeviceOperationId::new();
        assert!(
            mint_grant_result(
                f.account,
                AccountRestriction::None,
                SensitiveAction::AddDevice {
                    new_device: f.third,
                },
                operation,
                ReauthenticationMethod::RecoveryKey,
                DeviceTrustState::TrustedPrimary,
                Some(f.primary),
                at(20),
                at(320),
                at(20),
            )
            .is_err()
        );
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::ChangeVaultPassword,
            operation,
            ReauthenticationMethod::RecoveryKey,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(20),
            at(320),
            at(20),
        );
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: assertion(operation),
                    grant,
                },
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::GrantMismatch)
        );
        // Grant hết cửa sổ, khẳng định còn tươi: chặn trước retry.
        let operation = DeviceOperationId::new();
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::AddDevice {
                new_device: f.third,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(20),
            at(50),
            at(20),
        );
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: assertion(operation),
                    grant,
                },
                policy(),
                at(60),
            ),
            Err(DeviceRegistryError::GrantOutsideValidityWindow)
        );
        // Grant trình bởi thiết bị khác approver trong khẳng định.
        let operation = DeviceOperationId::new();
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::AddDevice {
                new_device: f.third,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.secondary),
            at(20),
            at(320),
            at(20),
        );
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: assertion(operation),
                    grant,
                },
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::GrantMismatch)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.device(f.third), None);
    }

    #[test]
    fn enroll_primary_revoked_approval_rejected_recovery_key_passes() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        // Máy chính đã thu hồi phê duyệt: ApproverNotTrusted.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::ApproverNotTrusted)
        );
        assert_eq!(aggregate.device(f.third), None);
        // Đường khóa khôi phục vẫn qua, không grant (pending bắt
        // buộc, begin không đòi máy chính Active).
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.third, at(40));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        assert_eq!(
            aggregate.trust_state(Some(f.third)),
            DeviceTrustState::TrustedSecondary
        );
        let last = aggregate.last_operation().unwrap();
        assert_eq!(
            last.fingerprint,
            DeviceOperationFingerprint::Enroll {
                candidate_device_id: f.third,
                pending_id: pending_id_for(f.third),
                binding: pending_binding(),
                method: EnrollmentMethod::RecoveryKey,
                approver_device_id: None,
                reauth_method: None,
            }
        );
        rehydrate_record(&f, aggregate.to_record()).unwrap();
    }

    #[test]
    fn enroll_retry_exact_fresh_already_applied_method_or_approver_change_conflict() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(10)),
                policy(),
                at(10),
            )
            .unwrap();
        let generation = aggregate.generation();
        // Thử lại exact bằng chứng tươi: AlreadyApplied.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        // Đổi phương thức reauth: xung đột fingerprint.
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval_with_method(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    at(20),
                    ReauthenticationMethod::BiometricCurrentSet,
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        // Đổi approver: xung đột fingerprint.
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.secondary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        assert_eq!(aggregate.generation(), generation);
    }

    #[test]
    fn rehydrate_forged_secondary_approver_enroll_rejected() {
        let f = fx();
        // Bản ghi giả máy phụ duyệt đăng ký máy thứ ba: bất khả thi
        // fail-closed, không migration bản ghi cũ.
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        let mut record = aggregate.to_record();
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint = DeviceOperationFingerprint::Enroll {
            candidate_device_id: f.third,
            pending_id: pending_id_for(f.third),
            binding: pending_binding(),
            method: EnrollmentMethod::PrimaryDeviceApproval,
            approver_device_id: Some(f.secondary),
            reauth_method: Some(ReauthenticationMethod::VaultPassword),
        };
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn enroll_candidate_already_registered_active_revoked_or_primary() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        for candidate in [f.primary, f.secondary] {
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    candidate,
                    &snap,
                    recovery_enroll(&f, operation, candidate, at(20)),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::CandidateAlreadyRegistered)
            );
        }
        // Đã thu hồi không hồi sinh/tái dùng định danh.
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                recovery_enroll(&f, operation, f.secondary, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::CandidateAlreadyRegistered)
        );
        assert_eq!(
            aggregate.trust_state(Some(f.secondary)),
            DeviceTrustState::Revoked
        );
    }

    #[test]
    fn enroll_approver_unknown_revoked_or_self_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        // Thiết bị phê duyệt lạ.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.stranger, f.third, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::ApproverNotPrimary)
        );
        // Tự phê duyệt: thiết bị phê duyệt trùng ứng viên.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.third, f.third, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AssertionMismatch)
        );
        // Thiết bị phê duyệt đã thu hồi.
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.secondary, f.third, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::ApproverNotPrimary)
        );
        assert_eq!(aggregate.device(f.third), None);
    }

    #[test]
    fn enroll_evidence_transplant_every_axis_rejected() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        // Tài khoản khác.
        let other_account_evidence = approval_axes(
            &f,
            f.other_account,
            operation,
            f.primary,
            f.secondary,
            at(10),
            at(310),
            ReauthenticationMethod::VaultPassword,
        );
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                other_account_evidence,
                policy(),
                at(10),
            ),
            Err(DeviceRegistryError::AssertionMismatch)
        );
        // Thao tác khác.
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, DeviceOperationId::new(), f.primary, f.secondary, at(10)),
                policy(),
                at(10),
            ),
            Err(DeviceRegistryError::AssertionMismatch)
        );
        // Ứng viên khác.
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.third, at(10)),
                policy(),
                at(10),
            ),
            Err(DeviceRegistryError::AssertionMismatch)
        );
        // Khóa khôi phục gắn ứng viên khác.
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                recovery_enroll(&f, operation, f.third, at(10)),
                policy(),
                at(10),
            ),
            Err(DeviceRegistryError::AssertionMismatch)
        );
        assert_eq!(aggregate.generation(), 1);
        assert_eq!(aggregate.device(f.secondary), None);
    }

    #[test]
    fn cto_window_cap_matrix_entry_and_exact_retry() {
        // Ma trận trần CTO 300 (CAP) qua entry thật enroll_device
        // (cửa sổ phê duyệt dài 100): 299/300 qua, 301/0/-1/
        // i64::MAX InvalidPolicy không mutate; struct-literal và
        // gán lại trường pub đều bị chặn. Biên độ dài/now/observed/
        // tràn MIN..MAX ở enroll_window_boundaries_policy_and_extremes.
        let f = fx();
        let enroll = |aggregate: &mut AccountDeviceRegistry,
                      operation: DeviceOperationId,
                      policy_value: DeviceRegistryPolicy,
                      now: UnixSeconds| {
            // Begin pending cùng chính sách đang kiểm (chính sách
            // hỏng bị begin chặn InvalidPolicy không mutate); thử
            // lại exact slot đã tiêu hao thì bỏ qua begin.
            let slot_ready = matches!(
                aggregate.pending_device(),
                Some(slot) if slot.candidate_device_id == f.secondary
                    && (slot.status == PendingDeviceStatus::Consumed
                        || (slot.status == PendingDeviceStatus::Pending
                            && now < slot.expires_at))
            );
            if !slot_ready {
                let snap = snapshot(&f, aggregate);
                aggregate.begin_pending_device(
                    &snap,
                    VerifiedPendingDeviceRequestAssertion::from_server_verification(
                        f.account,
                        pending_id_for(f.secondary),
                        f.secondary,
                        pending_binding(),
                        now,
                        UnixSeconds::new(now.get() + 100),
                    ),
                    policy_value,
                    now,
                )?;
            }
            let snap = snapshot(&f, aggregate);
            let evidence = approval_axes(
                &f,
                f.account,
                operation,
                f.primary,
                f.secondary,
                now,
                UnixSeconds::new(now.get() + 100),
                ReauthenticationMethod::VaultPassword,
            );
            aggregate.enroll_device(operation, f.secondary, &snap, evidence, policy_value, now)
        };
        for cap in [299, 300] {
            let mut aggregate = agg(&f);
            assert!(
                enroll(
                    &mut aggregate,
                    DeviceOperationId::new(),
                    DeviceRegistryPolicy {
                        max_assertion_window_secs: cap,
                    },
                    at(10),
                )
                .is_ok(),
                "cap={cap}"
            );
        }
        let mut pub_policy = DeviceRegistryPolicy::cto();
        pub_policy.max_assertion_window_secs = 301;
        for policy_value in [
            DeviceRegistryPolicy {
                max_assertion_window_secs: 301,
            },
            DeviceRegistryPolicy {
                max_assertion_window_secs: 0,
            },
            DeviceRegistryPolicy {
                max_assertion_window_secs: -1,
            },
            DeviceRegistryPolicy {
                max_assertion_window_secs: i64::MAX,
            },
            pub_policy,
        ] {
            let mut aggregate = agg(&f);
            let generation = aggregate.generation();
            assert_eq!(
                enroll(
                    &mut aggregate,
                    DeviceOperationId::new(),
                    policy_value,
                    at(10),
                ),
                Err(DeviceRegistryError::InvalidPolicy)
            );
            assert_eq!(aggregate.generation(), generation);
            assert_eq!(aggregate.devices().len(), 1);
        }
        // now = valid-1 qua (độ dài đúng trần CAP).
        let mut aggregate = agg(&f);
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        let evidence = approval_axes(
            &f,
            f.account,
            operation,
            f.primary,
            f.secondary,
            at(10),
            at(10 + CAP),
            ReauthenticationMethod::VaultPassword,
        );
        assert!(
            aggregate
                .enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    evidence,
                    policy(),
                    at(9 + CAP)
                )
                .is_ok()
        );
        // Thử lại exact enroll: chính sách 301 bị InvalidPolicy
        // không đổi trạng thái, đúng trần 300 nhận AlreadyApplied.
        let mut aggregate = agg(&f);
        let operation = DeviceOperationId::new();
        enroll(&mut aggregate, operation, policy(), at(10)).unwrap();
        let generation = aggregate.generation();
        let last_event = aggregate.last_event_at();
        assert_eq!(
            enroll(
                &mut aggregate,
                operation,
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 301,
                },
                at(11),
            ),
            Err(DeviceRegistryError::InvalidPolicy)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.last_event_at(), last_event);
        // Chính sách chặt hơn (99 < cửa sổ 100) ở thử lại exact:
        // lỗi cửa sổ trước AlreadyApplied, không đổi trạng thái.
        assert_eq!(
            enroll(
                &mut aggregate,
                operation,
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 99,
                },
                at(11),
            ),
            Err(DeviceRegistryError::AssertionWindowTooLong)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            enroll(&mut aggregate, operation, policy(), at(11)),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.last_event_at(), last_event);
    }

    /// QA bổ sung: thử lại exact thu hồi/chuyển máy chính với
    /// chính sách 301 cũng `InvalidPolicy` không mutate (không chỉ
    /// enroll); thứ tự lỗi đã đóng: đồng hồ (1) và ảnh chụp (3)
    /// thắng chính sách (4).
    #[test]
    fn qa_revoke_promote_exact_retry_over_cap_and_error_order() {
        let f = fx();
        let over_cap = DeviceRegistryPolicy {
            max_assertion_window_secs: 301,
        };

        // Thu hồi exact: 301 InvalidPolicy, 300 AlreadyApplied.
        let mut aggregate = with_secondary(&f);
        let operation = revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(21)),
                over_cap,
                at(21),
            ),
            Err(DeviceRegistryError::InvalidPolicy)
        );
        assert_eq!(aggregate.generation(), generation);
        // Đồng hồ lùi thắng chính sách vượt trần.
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(21)),
                over_cap,
                at(19),
            ),
            Err(DeviceRegistryError::ClockRollback)
        );
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(21)),
                policy(),
                at(21),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);

        // Chuyển máy chính exact (ExactRetry): 301 InvalidPolicy
        // sau ảnh chụp, 300 AlreadyApplied, không mutate.
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        let retry = |aggregate: &mut AccountDeviceRegistry, policy_value: DeviceRegistryPolicy| {
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        &f,
                        operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.primary,
                        f.secondary,
                        vault_snapshot,
                        at(21),
                    ),
                },
                policy_value,
                at(21),
            )
        };
        assert_eq!(
            retry(&mut aggregate, over_cap),
            Err(DeviceRegistryError::InvalidPolicy)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            retry(&mut aggregate, policy()),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.primary_device_id(), f.secondary);
    }

    #[test]
    fn enroll_window_boundaries_policy_and_extremes() {
        let f = fx();
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate);
        // Chính sách không dương.
        for cap in [0, -1, i64::MIN] {
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    approval(&f, operation, f.primary, f.secondary, at(10)),
                    DeviceRegistryPolicy {
                        max_assertion_window_secs: cap,
                    },
                    at(10),
                ),
                Err(DeviceRegistryError::InvalidPolicy)
            );
        }
        // Cửa sổ dài hơn trần đúng 1 giây.
        let operation = DeviceOperationId::new();
        let long = approval_axes(
            &f,
            f.account,
            operation,
            f.primary,
            f.secondary,
            at(10),
            at(10 + CAP + 1),
            ReauthenticationMethod::VaultPassword,
        );
        assert_eq!(
            aggregate.enroll_device(operation, f.secondary, &snap, long, policy(), at(10)),
            Err(DeviceRegistryError::AssertionWindowTooLong)
        );
        // Độ dài tràn miền i64 (checked) là quá dài, không panic/wrap.
        let operation = DeviceOperationId::new();
        let extreme = EnrollmentEvidence::RecoveryKey(
            VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                f.account,
                operation,
                f.secondary,
                pending_id_for(f.secondary),
                pending_binding(),
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MAX),
            ),
        );
        assert_eq!(
            aggregate.enroll_device(operation, f.secondary, &snap, extreme, policy(), at(10)),
            Err(DeviceRegistryError::AssertionWindowTooLong)
        );
        // Quan sát trong tương lai / đã hết hiệu lực / trước mốc sự
        // kiện cuối (genesis T0).
        for (observed, valid, now) in [
            (at(20), at(320), at(10)),
            (at(10), at(20), at(20)),
            (at(-10), at(290), at(10)),
        ] {
            let operation = DeviceOperationId::new();
            let evidence = approval_axes(
                &f,
                f.account,
                operation,
                f.primary,
                f.secondary,
                observed,
                valid,
                ReauthenticationMethod::VaultPassword,
            );
            assert_eq!(
                aggregate.enroll_device(operation, f.secondary, &snap, evidence, policy(), now),
                Err(DeviceRegistryError::AssertionOutsideValidityWindow)
            );
        }
        // Biên: độ dài đúng trần, observed == now == last_event_at
        // (biên còn lại now == valid_until - 1 ở test cửa sổ đúng
        // trần của grant thu hồi/biên nhận/khóa khôi phục sao lưu).
        let operation = DeviceOperationId::new();
        let evidence = approval_axes(
            &f,
            f.account,
            operation,
            f.primary,
            f.secondary,
            T0,
            at(CAP),
            ReauthenticationMethod::VaultPassword,
        );
        begin_ok(&f, &mut aggregate, f.secondary, T0);
        aggregate
            .enroll_device(operation, f.secondary, &snap, evidence, policy(), T0)
            .unwrap();
        assert_eq!(aggregate.generation(), 3);
    }

    #[test]
    fn revoke_secondary_effects_order_without_wipe() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        assert_eq!(
            outcome,
            DeviceRegistryOutcome::Revoked {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::DeviceRevoked { was_primary: false },
                    },
                    DeviceRegistryEffect::InvalidateDeviceSessions {
                        device_id: f.secondary,
                    },
                    DeviceRegistryEffect::InvalidateDeviceLeasesAndCache {
                        device_id: f.secondary,
                    },
                    DeviceRegistryEffect::RotateEpochsOfMemberSpaces,
                    DeviceRegistryEffect::InvalidatePendingVaultTransfersToDevice {
                        device_id: f.secondary,
                    },
                    DeviceRegistryEffect::NotifyDeviceRevoked {
                        device_id: f.secondary,
                    },
                ],
            }
        );
        let entry = aggregate.device(f.secondary).unwrap();
        assert_eq!(entry.status, DeviceStatus::Revoked);
        assert_eq!(entry.revoked_at, Some(at(20)));
        assert_eq!(aggregate.active_primary_device_id(), Some(f.primary));
        assert_eq!(aggregate.generation(), 4);
    }

    #[test]
    fn revoke_primary_full_effects_order_keeps_pointer_no_active_primary() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        // Máy phụ thu hồi máy chính (bất kỳ thiết bị tin cậy).
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .revoke_device(
                operation,
                f.primary,
                &snap,
                revoke_grant(&f, operation, f.secondary, f.primary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        // Toàn bộ vec hiệu ứng đúng thứ tự đóng: như thu hồi máy phụ
        // cộng yêu cầu xóa két ngay trước thông báo.
        assert_eq!(
            outcome,
            DeviceRegistryOutcome::Revoked {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::DeviceRevoked { was_primary: true },
                    },
                    DeviceRegistryEffect::InvalidateDeviceSessions {
                        device_id: f.primary,
                    },
                    DeviceRegistryEffect::InvalidateDeviceLeasesAndCache {
                        device_id: f.primary,
                    },
                    DeviceRegistryEffect::RotateEpochsOfMemberSpaces,
                    DeviceRegistryEffect::InvalidatePendingVaultTransfersToDevice {
                        device_id: f.primary,
                    },
                    DeviceRegistryEffect::RequireVaultWipeOnNextConnect {
                        device_id: f.primary,
                    },
                    DeviceRegistryEffect::NotifyDeviceRevoked {
                        device_id: f.primary,
                    },
                ],
            }
        );
        // Con trỏ giữ nguyên trỏ thiết bị đã thu hồi; phụ không tự
        // thành máy chính.
        assert_eq!(aggregate.primary_device_id(), f.primary);
        assert_eq!(aggregate.active_primary_device_id(), None);
        assert_eq!(
            aggregate.trust_state(Some(f.primary)),
            DeviceTrustState::Revoked
        );
        assert_eq!(
            aggregate.trust_state(Some(f.secondary)),
            DeviceTrustState::TrustedSecondary
        );
    }

    #[test]
    fn revoke_grant_transplant_every_axis_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        let snap = snapshot(&f, &aggregate);
        let operation = DeviceOperationId::new();
        // Tài khoản khác.
        let grant = mint_grant(
            f.other_account,
            AccountRestriction::None,
            SensitiveAction::RevokeDevice {
                target_device: f.secondary,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(30),
            at(330),
            at(30),
        );
        assert_eq!(
            aggregate.revoke_device(operation, f.secondary, &snap, grant, policy(), at(30)),
            Err(DeviceRegistryError::GrantMismatch)
        );
        // Đích khác trong action.
        let grant = revoke_grant(&f, operation, f.primary, f.third, at(30));
        assert_eq!(
            aggregate.revoke_device(operation, f.secondary, &snap, grant, policy(), at(30)),
            Err(DeviceRegistryError::GrantMismatch)
        );
        // UUID thao tác khác.
        let grant = revoke_grant(&f, DeviceOperationId::new(), f.primary, f.secondary, at(30));
        assert_eq!(
            aggregate.revoke_device(operation, f.secondary, &snap, grant, policy(), at(30)),
            Err(DeviceRegistryError::GrantMismatch)
        );
        // Action khác (chuyển két trình cho thu hồi).
        let grant = transfer_grant(&f, operation, f.primary, f.secondary, at(30));
        assert_eq!(
            aggregate.revoke_device(operation, f.secondary, &snap, grant, policy(), at(30)),
            Err(DeviceRegistryError::GrantMismatch)
        );
        // Thiết bị trình lạ (ngữ cảnh cổng khai khống tin cậy,
        // aggregate kiểm sổ) và thiết bị trình đã thu hồi.
        let grant = revoke_grant(&f, operation, f.stranger, f.secondary, at(30));
        assert_eq!(
            aggregate.revoke_device(operation, f.secondary, &snap, grant, policy(), at(30)),
            Err(DeviceRegistryError::ActorNotTrusted)
        );
        // Cửa sổ grant đã hết / quan sát trước mốc sự kiện cuối / dài
        // hơn trần chính sách sổ.
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::RevokeDevice {
                target_device: f.secondary,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(30),
            at(60),
            at(30),
        );
        assert_eq!(
            aggregate.revoke_device(operation, f.secondary, &snap, grant, policy(), at(60)),
            Err(DeviceRegistryError::GrantOutsideValidityWindow)
        );
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::RevokeDevice {
                target_device: f.secondary,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(10),
            at(310),
            at(30),
        );
        assert_eq!(
            aggregate.revoke_device(operation, f.secondary, &snap, grant, policy(), at(30)),
            Err(DeviceRegistryError::GrantOutsideValidityWindow)
        );
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::RevokeDevice {
                target_device: f.secondary,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(30),
            at(131),
            at(30),
        );
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                grant,
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 100,
                },
                at(30)
            ),
            Err(DeviceRegistryError::GrantWindowTooLong)
        );
        assert_eq!(
            aggregate.device(f.secondary).unwrap().status,
            DeviceStatus::Active
        );
        // Sinh trắc học là phương thức hợp lệ; nghĩa vụ grant thu hồi
        // từ cổng thật luôn rỗng.
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::RevokeDevice {
                target_device: f.secondary,
            },
            operation,
            ReauthenticationMethod::BiometricCurrentSet,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(30),
            at(330),
            at(30),
        );
        assert!(grant.obligations().is_empty());
        assert!(!grant.is_pending_email_change_retry());
        aggregate
            .revoke_device(operation, f.secondary, &snap, grant, policy(), at(30))
            .unwrap();
        // Thiết bị trình đã thu hồi không thu hồi tiếp được.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let grant = revoke_grant(&f, operation, f.secondary, f.third, at(40));
        assert_eq!(
            aggregate.revoke_device(operation, f.third, &snap, grant, policy(), at(40)),
            Err(DeviceRegistryError::ActorNotTrusted)
        );
    }

    #[test]
    fn revoke_self_unknown_and_already_revoked_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let snap = snapshot(&f, &aggregate);
        // Tự thu hồi đóng fail-closed ngay ở cổng §4.4 (không mint
        // được grant); kiểm tra SelfRevocationNotAllowed ở aggregate
        // là defense-in-depth không dựng được grant thật để trình,
        // như nghĩa vụ/cờ thử lại trên grant thu hồi.
        let operation = DeviceOperationId::new();
        assert_eq!(
            mint_grant_result(
                f.account,
                AccountRestriction::None,
                SensitiveAction::RevokeDevice {
                    target_device: f.primary,
                },
                operation,
                ReauthenticationMethod::VaultPassword,
                DeviceTrustState::TrustedPrimary,
                Some(f.primary),
                at(20),
                at(320),
                at(20),
            )
            .err(),
            Some(crate::sensitive_action::SensitiveActionDenial::InvalidActionTarget)
        );
        // Đích lạ.
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.stranger,
                &snap,
                revoke_grant(&f, operation, f.primary, f.stranger, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::TargetUnknown)
        );
        // Đích đã thu hồi.
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::TargetAlreadyRevoked)
        );
    }

    /// Token hoàn tất thật qua aggregate chuyển két: khởi tạo
    /// tiêu hao grant `TransferVault` bind phiên nguồn (UUID
    /// trùng thao tác khởi tạo), truyền cục bộ đủ tổng, confirm,
    /// khởi tạo promote tiêu hao grant `PromoteVaultTransfer`
    /// bind phiên đích trên máy đích, qua
    /// cửa sổ hủy rồi effectuate mint token. Ảnh chụp chuyển két
    /// do test khai như server suy (nguồn máy chính, đích phụ)
    /// để cô lập cổng promote của sổ thiết bị; tích hợp thật với
    /// sổ ở test `vault_transfer`.
    fn completion_evidence_with_method(
        account: AccountId,
        source: DeviceId,
        destination: DeviceId,
        vault_snapshot: VaultSnapshotId,
        method: ReauthenticationMethod,
        now: UnixSeconds,
    ) -> InternalPromotionEvidence {
        let transfer_id = VaultTransferId::new();
        let create_operation = VaultTransferOperationId::new();
        let grant_operation = DeviceOperationId::from_uuid(create_operation.as_uuid()).unwrap();
        let grant = mint_grant_in_session(
            account,
            AccountRestriction::None,
            SensitiveAction::TransferVault {
                destination_device: destination,
            },
            grant_operation,
            method,
            DeviceTrustState::TrustedPrimary,
            Some(source),
            now,
            UnixSeconds::new(now.get() + 300),
            now,
            source_session_binding(),
        );
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            account,
            transfer_id,
            create_operation,
            source,
            destination,
            VaultTransferChannel::Local,
            vault_snapshot,
            100,
            100,
            [9; 32],
            false,
            false,
            now,
            UnixSeconds::new(now.get() + 300),
            source_session_binding(),
        );
        let transfer_snapshot = |actor: DeviceId, other: OtherActiveVaultTransfer| {
            let actor_trust = if actor == source {
                DeviceTrustState::TrustedPrimary
            } else {
                DeviceTrustState::TrustedSecondary
            };
            VaultTransferSnapshot::new(
                account,
                AccountState::Active,
                AccountRestriction::None,
                source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(actor),
                actor_trust,
                other,
            )
        };
        let transfer_policy = VaultTransferPolicy {
            max_evidence_window_secs: CAP,
            pairing_ttl_secs: 900,
            relay_session_ttl_secs: 900,
            store_forward_retention_secs: 3_600,
            received_verified_ttl_secs: 3_600,
            promote_cancellation_window_secs: 60,
        };
        let mut transfer = VaultTransfer::create(
            transfer_id,
            create_operation,
            grant,
            pairing,
            &transfer_snapshot(source, OtherActiveVaultTransfer::None),
            source_session_binding(),
            transfer_policy,
            now,
        )
        .unwrap()
        .transfer;
        let snap = transfer_snapshot(source, OtherActiveVaultTransfer::ThisTransfer);
        transfer
            .begin_transfer(VaultTransferOperationId::new(), &snap, transfer_policy, now)
            .unwrap();
        transfer
            .report_progress(
                VaultTransferOperationId::new(),
                &snap,
                100,
                transfer_policy,
                now,
            )
            .unwrap();
        let confirm_operation = VaultTransferOperationId::new();
        let assertion =
            VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                account,
                transfer_id,
                confirm_operation,
                destination,
                vault_snapshot,
                100,
                now,
                UnixSeconds::new(now.get() + 300),
                destination_session_binding(),
            );
        let snap = transfer_snapshot(destination, OtherActiveVaultTransfer::ThisTransfer);
        transfer
            .confirm_receipt(
                confirm_operation,
                assertion,
                &snap,
                destination_session_binding(),
                transfer_policy,
                now,
            )
            .unwrap();
        // Khởi tạo promote trên máy đích (grant tươi đúng UUID
        // thao tác), qua cửa sổ hủy 60 giây rồi effectuate mint
        // token.
        let initiate_operation = VaultTransferOperationId::new();
        let initiate_grant_operation =
            DeviceOperationId::from_uuid(initiate_operation.as_uuid()).unwrap();
        let promote_grant = mint_grant_in_session(
            account,
            AccountRestriction::None,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: destination,
            },
            initiate_grant_operation,
            method,
            DeviceTrustState::TrustedSecondary,
            Some(destination),
            now,
            UnixSeconds::new(now.get() + 300),
            now,
            destination_session_binding(),
        );
        transfer
            .initiate_promotion(
                initiate_operation,
                promote_grant,
                &snap,
                destination_session_binding(),
                transfer_policy,
                now,
            )
            .unwrap();
        let system_snapshot = VaultTransferSnapshot::new(
            account,
            AccountState::Active,
            AccountRestriction::None,
            source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            None,
            DeviceTrustState::Untrusted,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        match transfer
            .effectuate_promotion(
                VaultTransferOperationId::new(),
                &system_snapshot,
                presenter_session_binding(),
                transfer_policy,
                UnixSeconds::new(now.get() + 60),
            )
            .unwrap()
        {
            VaultTransferOutcome::PromoteReady { completion, .. } => {
                InternalPromotionEvidence::CompletedDirectTransfer { completion }
            }
            _ => panic!("effectuate must mint completion token"),
        }
    }

    fn completion_evidence(
        account: AccountId,
        source: DeviceId,
        destination: DeviceId,
        vault_snapshot: VaultSnapshotId,
        now: UnixSeconds,
    ) -> InternalPromotionEvidence {
        completion_evidence_with_method(
            account,
            source,
            destination,
            vault_snapshot,
            ReauthenticationMethod::VaultPassword,
            now,
        )
    }

    fn direct_promote(
        f: &Fx,
        _operation: DeviceOperationId,
        destination: DeviceId,
        vault_snapshot: VaultSnapshotId,
        now: UnixSeconds,
    ) -> InternalPromotionEvidence {
        completion_evidence(f.account, f.primary, destination, vault_snapshot, now)
    }

    fn backup_promote(
        f: &Fx,
        operation: DeviceOperationId,
        source: DeviceId,
        destination: DeviceId,
        vault_snapshot: VaultSnapshotId,
        now: UnixSeconds,
    ) -> PromotionEvidence {
        PromotionEvidence::BackupRestore {
            assertion: VerifiedBackupRestorePromotionAssertion::from_server_verification(
                f.account,
                operation,
                destination,
                vault_snapshot,
                1,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
                1,
                false,
                true,
                now,
                UnixSeconds::new(now.get() + 300),
            ),
            receipt: receipt(
                f,
                operation,
                PrimaryTransferPath::BackupRestore,
                source,
                destination,
                vault_snapshot,
                now,
            ),
        }
    }

    #[test]
    fn promote_direct_effects_old_primary_becomes_secondary_with_wipe() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        // Đúng ba hiệu ứng: không xoay epoch, không hủy phiên/lease.
        assert_eq!(
            outcome,
            DeviceRegistryOutcome::Promoted {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::PrimaryTransferred {
                            path: PrimaryTransferPath::DirectTransfer,
                        },
                    },
                    DeviceRegistryEffect::RequireVaultWipeOnNextConnect {
                        device_id: f.primary,
                    },
                    DeviceRegistryEffect::NotifyPrimaryTransferred {
                        from_device_id: f.primary,
                        to_device_id: f.secondary,
                    },
                ],
            }
        );
        assert_eq!(aggregate.primary_device_id(), f.secondary);
        assert_eq!(aggregate.active_primary_device_id(), Some(f.secondary));
        assert_eq!(
            aggregate.trust_state(Some(f.primary)),
            DeviceTrustState::TrustedSecondary
        );
        assert_eq!(
            aggregate.trust_state(Some(f.secondary)),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(aggregate.generation(), 4);
        let last = aggregate.last_operation().unwrap();
        assert_eq!(last.outcome, DeviceRecordedOutcome::Promoted);
        assert_eq!(last.resulting_primary_device_id, f.secondary);
    }

    #[test]
    fn promote_backup_restore_after_primary_revoked_no_wipe() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        assert_eq!(aggregate.active_primary_device_id(), None);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(30),
                ),
                policy(),
                at(30),
            )
            .unwrap();
        // Máy cũ đã thu hồi: không hiệu ứng xóa két (đã phát khi thu
        // hồi máy chính), không xoay epoch/hủy phiên.
        assert_eq!(
            outcome,
            DeviceRegistryOutcome::Promoted {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::PrimaryTransferred {
                            path: PrimaryTransferPath::BackupRestore,
                        },
                    },
                    DeviceRegistryEffect::NotifyPrimaryTransferred {
                        from_device_id: f.primary,
                        to_device_id: f.secondary,
                    },
                ],
            }
        );
        assert_eq!(aggregate.active_primary_device_id(), Some(f.secondary));
        assert_eq!(
            aggregate.trust_state(Some(f.primary)),
            DeviceTrustState::Revoked
        );
    }

    #[test]
    fn poc_promote_backup_blocked_while_primary_active() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::PrimaryStillActive)
        );
        assert_eq!(aggregate.primary_device_id(), f.primary);
        assert_eq!(aggregate.generation(), 3);
    }

    #[test]
    fn promote_direct_after_primary_revoked_no_wipe() {
        // AC-35 phía sổ: nguồn đã thu hồi (mất máy nguồn sau khi
        // lưu tạm) vẫn promote bằng token hoàn tất, con trỏ đúng
        // nguồn; không hiệu ứng xóa két lần hai (đã phát khi thu
        // hồi máy chính).
        let f = fx();
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        assert_eq!(
            outcome,
            DeviceRegistryOutcome::Promoted {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::PrimaryTransferred {
                            path: PrimaryTransferPath::DirectTransfer,
                        },
                    },
                    DeviceRegistryEffect::NotifyPrimaryTransferred {
                        from_device_id: f.primary,
                        to_device_id: f.secondary,
                    },
                ],
            }
        );
        assert_eq!(aggregate.active_primary_device_id(), Some(f.secondary));
        assert_eq!(
            aggregate.trust_state(Some(f.primary)),
            DeviceTrustState::Revoked
        );
        // Bản ghi promote trực tiếp nguồn thu hồi dựng lại được.
        rehydrate_record(&f, aggregate.to_record()).unwrap();
    }

    #[test]
    fn poc_promote_destination_unknown_revoked_or_primary_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(30));
        let snap = snapshot(&f, &aggregate);
        // Đích lạ/chưa tin cậy.
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.promote_primary_internal(
                operation,
                f.stranger,
                &snap,
                direct_promote(&f, operation, f.stranger, VaultSnapshotId::new(), at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::DestinationUnknown)
        );
        // Đích đã thu hồi.
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.promote_primary_internal(
                operation,
                f.third,
                &snap,
                direct_promote(&f, operation, f.third, VaultSnapshotId::new(), at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::DestinationRevoked)
        );
        // Đích đã là máy chính: cổng chặn mint grant chuyển tới chính
        // máy nguồn, nên trình đường sao lưu để kiểm aggregate (máy
        // chính còn hoạt động nhưng đích là máy chính báo trước).
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.primary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.primary,
                    VaultSnapshotId::new(),
                    at(40),
                ),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::DestinationIsPrimary)
        );
        assert_eq!(aggregate.primary_device_id(), f.primary);
    }

    #[test]
    fn promote_completion_transplant_every_axis_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        let snap = snapshot(&f, &aggregate);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        // Token tài khoản khác.
        assert_eq!(
            aggregate.promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                completion_evidence(
                    f.other_account,
                    f.primary,
                    f.secondary,
                    vault_snapshot,
                    at(30),
                ),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        // Token đích khác trình cho đích này.
        assert_eq!(
            aggregate.promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                completion_evidence(f.account, f.primary, f.third, vault_snapshot, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        // Token nguồn không phải con trỏ máy chính hiện tại.
        assert_eq!(
            aggregate.promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                completion_evidence(f.account, f.third, f.secondary, vault_snapshot, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        assert_eq!(aggregate.primary_device_id(), f.primary);
        assert_eq!(aggregate.generation(), 5);
        // Con trỏ đã dời: token của lần chuyển cũ (nguồn máy chính
        // cũ) không promote tiếp được cho đích khác.
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.promote_primary_internal(
                DeviceOperationId::new(),
                f.third,
                &snap,
                completion_evidence(f.account, f.primary, f.third, vault_snapshot, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        assert_eq!(aggregate.primary_device_id(), f.secondary);
    }

    #[test]
    fn promote_direct_fingerprint_method_from_token() {
        // Fingerprint promote lấy phương thức từ token (phương thức
        // grant khởi tạo), actor là máy nguồn; không grant trình ở
        // promote nên không cửa sổ grant nào xét ở đây.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                completion_evidence_with_method(
                    f.account,
                    f.primary,
                    f.secondary,
                    vault_snapshot,
                    ReauthenticationMethod::BiometricCurrentSet,
                    at(20),
                ),
                policy(),
                at(20),
            )
            .unwrap();
        let last = aggregate.last_operation().unwrap();
        assert_eq!(
            last.fingerprint,
            DeviceOperationFingerprint::Promote {
                from_device_id: f.primary,
                to_device_id: f.secondary,
                path: PrimaryTransferPath::DirectTransfer,
                vault_snapshot_id: vault_snapshot,
                actor_device_id: Some(f.primary),
                method: ReauthenticationMethod::BiometricCurrentSet,
                snapshot_sequence: None,
                begin_operation_id: None,
                complete_operation_id: None,
                manifest_digest: None,
                restore_completed_at: None,
                latest_complete_sequence: None,
                writing_present: None,
                newer_complete_all_unusable: None,
            }
        );
        rehydrate_record(&f, aggregate.to_record()).unwrap();
    }

    #[test]
    fn promote_backup_recovery_transplant_every_axis_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(30));
        let snap = snapshot(&f, &aggregate);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let good_receipt = |operation| {
            receipt(
                &f,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                at(40),
            )
        };
        // Khóa khôi phục tài khoản/thao tác/đích khác.
        for recovery in [
            VerifiedBackupRestorePromotionAssertion::from_server_verification(
                f.other_account,
                operation,
                f.secondary,
                vault_snapshot,
                1,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
                1,
                false,
                true,
                at(40),
                at(340),
            ),
            VerifiedBackupRestorePromotionAssertion::from_server_verification(
                f.account,
                DeviceOperationId::new(),
                f.secondary,
                vault_snapshot,
                1,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
                1,
                false,
                true,
                at(40),
                at(340),
            ),
            VerifiedBackupRestorePromotionAssertion::from_server_verification(
                f.account,
                operation,
                f.third,
                vault_snapshot,
                1,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
                1,
                false,
                true,
                at(40),
                at(340),
            ),
        ] {
            assert_eq!(
                aggregate.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::BackupRestore {
                        assertion: recovery,
                        receipt: good_receipt(operation),
                    },
                    policy(),
                    at(40),
                ),
                Err(DeviceRegistryError::AssertionMismatch)
            );
        }
        // Biên nhận đường trực tiếp trong bằng chứng sao lưu; nguồn
        // không phải con trỏ máy chính.
        let recovery = || {
            VerifiedBackupRestorePromotionAssertion::from_server_verification(
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                1,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
                1,
                false,
                true,
                at(40),
                at(340),
            )
        };
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::BackupRestore {
                    assertion: recovery(),
                    receipt: receipt(
                        &f,
                        operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.primary,
                        f.secondary,
                        vault_snapshot,
                        at(40),
                    ),
                },
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::BackupRestore {
                    assertion: recovery(),
                    receipt: receipt(
                        &f,
                        operation,
                        PrimaryTransferPath::BackupRestore,
                        f.third,
                        f.secondary,
                        vault_snapshot,
                        at(40),
                    ),
                },
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        assert_eq!(aggregate.active_primary_device_id(), None);
    }

    #[test]
    fn promote_direct_token_has_no_grant_window() {
        // Đường grant trực tiếp cũ đã biến mất: promote không trình
        // grant nên không xét cửa sổ grant/trần sổ cho token; token
        // mint và tiêu hao cùng giao dịch effectuate -> promote ->
        // complete phía tầng gọi. Ở đây token trình tại mốc xa sau
        // khởi tạo vẫn qua cổng sổ (độ tươi giao dịch là hợp đồng
        // tầng gọi, không phải cửa sổ domain).
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let snap = snapshot(&f, &aggregate);
        let operation = DeviceOperationId::new();
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                policy(),
                at(20 + CAP * 10),
            )
            .unwrap();
        assert_eq!(aggregate.primary_device_id(), f.secondary);
    }

    #[test]
    fn window_exact_cap_at_last_valid_second_revoke_grant_receipt_backup_recovery() {
        // Biên kép cho ba loại bằng chứng còn thiếu đối chứng đúng
        // trần (đăng ký đã có): độ dài cửa
        // sổ đúng trần chính sách được chấp nhận (trần + 1 đã bị từ
        // chối ở các test transplant/cửa sổ), và now ==
        // valid_until - 1 là giây cuối còn hiệu lực. Bằng chứng còn
        // lại trong mỗi thao tác dùng cửa sổ 300 giây kết thúc cùng
        // mốc để biên được cô lập đúng loại đang xét.
        // Grant thu hồi đúng trần CTO 300 (trần khẳng định của sổ
        // đặt 300 cho đoạn này; biên nhận/khôi phục dưới giữ CAP).
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::RevokeDevice {
                target_device: f.secondary,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(20),
            at(320),
            at(20),
        );
        let outcome = aggregate
            .revoke_device(
                operation,
                f.secondary,
                &snap,
                grant,
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(319),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));
        assert_eq!(aggregate.last_event_at(), at(319));
        assert_eq!(
            aggregate.device(f.secondary).unwrap().revoked_at,
            Some(at(319))
        );

        // Biên nhận ExactRetry (thử lại chuyển trực tiếp) đúng
        // trần: promote bằng token tại at(20), thử lại exact bằng
        // biên nhận cửa sổ đúng trần ở giây cuối còn hiệu lực.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let snap = snapshot(&f, &aggregate);
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification(
            f.account,
            operation,
            PrimaryTransferPath::DirectTransfer,
            f.primary,
            f.secondary,
            vault_snapshot,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            at(20),
            at(20 + CAP),
        );
        let outcome = aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry { receipt },
                policy(),
                at(20 + CAP - 1),
            )
            .unwrap();
        assert_eq!(outcome, DeviceRegistryOutcome::AlreadyApplied);
        assert_eq!(aggregate.primary_device_id(), f.secondary);
        assert_eq!(aggregate.last_event_at(), at(20));

        // Khẳng định khóa khôi phục sao lưu đúng trần.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        let recovery = VerifiedBackupRestorePromotionAssertion::from_server_verification(
            f.account,
            operation,
            f.secondary,
            vault_snapshot,
            1,
            ReauthenticationMethod::RecoveryKey,
            backup_begin_op(),
            backup_complete_op(),
            [7; 32],
            1,
            false,
            true,
            at(30),
            at(30 + CAP),
        );
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification(
            f.account,
            operation,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            vault_snapshot,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(backup_begin_op()),
            Some(backup_complete_op()),
            Some([7; 32]),
            Some(at(30)),
            Some(1),
            Some(false),
            Some(true),
            at(30 + CAP - 300),
            at(30 + CAP),
        );
        let outcome = aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::BackupRestore {
                    assertion: recovery,
                    receipt,
                },
                policy(),
                at(30 + CAP - 1),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        assert_eq!(aggregate.active_primary_device_id(), Some(f.secondary));
        assert_eq!(aggregate.last_event_at(), at(30 + CAP - 1));
    }

    #[test]
    fn promote_backup_receipt_mismatch_account_operation_destination_window() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(30));
        let snap = snapshot(&f, &aggregate);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let recovery = || {
            VerifiedBackupRestorePromotionAssertion::from_server_verification(
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                1,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
                1,
                false,
                true,
                at(40),
                at(340),
            )
        };
        // Biên nhận sao lưu lệch tài khoản / thao tác / đích.
        for bad in [
            VerifiedVaultReceiptAssertion::from_server_verification(
                f.other_account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(1),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(40)),
                Some(1),
                Some(false),
                Some(true),
                at(40),
                at(340),
            ),
            receipt(
                &f,
                DeviceOperationId::new(),
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                at(40),
            ),
            receipt(
                &f,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.third,
                vault_snapshot,
                at(40),
            ),
        ] {
            assert_eq!(
                aggregate.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::BackupRestore {
                        assertion: recovery(),
                        receipt: bad,
                    },
                    policy(),
                    at(40),
                ),
                Err(DeviceRegistryError::ReceiptMismatch)
            );
        }
        // Cửa sổ biên nhận sao lưu quá dài / quan sát trước mốc sự
        // kiện cuối (thu hồi máy chính at(30)).
        let bad = VerifiedVaultReceiptAssertion::from_server_verification(
            f.account,
            operation,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            vault_snapshot,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(backup_begin_op()),
            Some(backup_complete_op()),
            Some([7; 32]),
            Some(at(40)),
            Some(1),
            Some(false),
            Some(true),
            at(40),
            at(40 + CAP + 1),
        );
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::BackupRestore {
                    assertion: recovery(),
                    receipt: bad,
                },
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::AssertionWindowTooLong)
        );
        let bad = VerifiedVaultReceiptAssertion::from_server_verification(
            f.account,
            operation,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            vault_snapshot,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(backup_begin_op()),
            Some(backup_complete_op()),
            Some([7; 32]),
            Some(at(40)),
            Some(1),
            Some(false),
            Some(true),
            at(25),
            at(325),
        );
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::BackupRestore {
                    assertion: recovery(),
                    receipt: bad,
                },
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::AssertionOutsideValidityWindow)
        );
        assert_eq!(aggregate.active_primary_device_id(), None);
        assert_eq!(aggregate.generation(), 6);
    }

    #[test]
    fn exact_retry_receipt_mismatch_account_or_operation_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let snap = snapshot(&f, &aggregate);
        // Biên nhận ExactRetry đúng mọi trục fingerprint nhưng lệch
        // tài khoản / lệch thao tác gắn trong biên nhận.
        for bad in [
            VerifiedVaultReceiptAssertion::from_server_verification(
                f.other_account,
                operation,
                PrimaryTransferPath::DirectTransfer,
                f.primary,
                f.secondary,
                vault_snapshot,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                at(30),
                at(330),
            ),
            receipt(
                &f,
                DeviceOperationId::new(),
                PrimaryTransferPath::DirectTransfer,
                f.primary,
                f.secondary,
                vault_snapshot,
                at(30),
            ),
        ] {
            assert_eq!(
                aggregate.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::ExactRetry { receipt: bad },
                    policy(),
                    at(30),
                ),
                Err(DeviceRegistryError::ReceiptMismatch)
            );
        }
        assert_eq!(aggregate.generation(), 4);
        assert_eq!(aggregate.last_event_at(), at(20));
    }

    #[test]
    fn exact_retry_approval_enroll_and_vault_password_revoke_secondary_no_effects() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        let generation = aggregate.generation();
        // Thử lại đăng ký exact bằng bằng chứng tươi.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.last_event_at(), at(10));
        // Bằng chứng cũ (quan sát trước mốc ghi) không thử lại được.
        let stale = approval_axes(
            &f,
            f.account,
            operation,
            f.primary,
            f.secondary,
            at(5),
            at(305),
            ReauthenticationMethod::VaultPassword,
        );
        assert_eq!(
            aggregate.enroll_device(operation, f.secondary, &snap, stale, policy(), at(20)),
            Err(DeviceRegistryError::AssertionOutsideValidityWindow)
        );
        // Ảnh chụp lệch chặn cả thử lại.
        let bad_snap = DeviceRegistrySnapshot {
            primary_device_id: f.secondary,
            ..snap
        };
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &bad_snap,
                approval(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::SnapshotMismatch)
        );
        // Thử lại thu hồi exact bằng grant tươi cùng UUID.
        let revoke_operation = revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.revoke_device(
                revoke_operation,
                f.secondary,
                &snap,
                revoke_grant(&f, revoke_operation, f.primary, f.secondary, at(30)),
                policy(),
                at(30),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.last_event_at(), at(20));
    }

    #[test]
    fn exact_retry_recovery_key_enroll_and_biometric_revoke_primary() {
        // Hai tổ hợp fingerprint thử lại chưa có đối chứng exact
        // (đăng ký phê duyệt và thu hồi máy phụ bằng mật khẩu két đã
        // có ở test trên): đăng ký bằng khóa khôi phục (không thiết
        // bị phê duyệt) và thu hồi máy chính bằng sinh trắc học.
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                recovery_enroll(&f, operation, f.secondary, at(10)),
                policy(),
                at(10),
            )
            .unwrap();
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                recovery_enroll(&f, operation, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.last_event_at(), at(10));
        assert_eq!(aggregate.devices().len(), 2);

        // Máy phụ thu hồi máy chính bằng sinh trắc học, rồi thử lại
        // exact bằng grant sinh trắc học tươi cùng UUID: không hiệu
        // ứng xóa két/thông báo lần hai, con trỏ giữ nguyên.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .revoke_device(
                operation,
                f.primary,
                &snap,
                revoke_grant_with_method(
                    &f,
                    operation,
                    f.secondary,
                    f.primary,
                    ReauthenticationMethod::BiometricCurrentSet,
                    at(20),
                ),
                policy(),
                at(20),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.primary,
                &snap,
                revoke_grant_with_method(
                    &f,
                    operation,
                    f.secondary,
                    f.primary,
                    ReauthenticationMethod::BiometricCurrentSet,
                    at(30),
                ),
                policy(),
                at(30),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.last_event_at(), at(20));
        assert_eq!(aggregate.primary_device_id(), f.primary);
        assert_eq!(aggregate.active_primary_device_id(), None);
        assert_eq!(
            aggregate.device(f.primary).unwrap().revoked_at,
            Some(at(20))
        );
    }

    #[test]
    fn exact_retry_promote_direct_and_backup_only_with_fresh_receipt() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        // Thử lại exact: chỉ biên nhận tươi cùng gắn kết.
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        &f,
                        operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.primary,
                        f.secondary,
                        vault_snapshot,
                        at(30),
                    ),
                },
                policy(),
                at(30),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.last_event_at(), at(20));
        // Token trình cho thử lại là lỗi, kể cả token exact trục:
        // thử lại chỉ biên nhận ExactRetry tươi.
        assert_eq!(
            aggregate.promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::ExactRetryRequired)
        );
        // Khóa khôi phục đường sao lưu trình cho thử lại lần chuyển
        // trực tiếp: khác trục đường nên xung đột fingerprint (trình
        // lại đúng đường bằng token/khóa khôi phục là
        // ExactRetryRequired, kiểm ở cả hai đường trong test này).
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    vault_snapshot,
                    at(30)
                ),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        // Biên nhận thử lại cũ (quan sát trước mốc ghi) bị chặn.
        let stale = VerifiedVaultReceiptAssertion::from_server_verification(
            f.account,
            operation,
            PrimaryTransferPath::DirectTransfer,
            f.primary,
            f.secondary,
            vault_snapshot,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            at(15),
            at(315),
        );
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry { receipt: stale },
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::AssertionOutsideValidityWindow)
        );

        // Thử lại khôi phục sao lưu exact.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    vault_snapshot,
                    at(30),
                ),
                policy(),
                at(30),
            )
            .unwrap();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry {
                    receipt: VerifiedVaultReceiptAssertion::from_server_verification(
                        f.account,
                        operation,
                        PrimaryTransferPath::BackupRestore,
                        f.primary,
                        f.secondary,
                        vault_snapshot,
                        Some(1),
                        Some(ReauthenticationMethod::RecoveryKey),
                        Some(backup_begin_op()),
                        Some(backup_complete_op()),
                        Some([7; 32]),
                        Some(at(30)),
                        Some(1),
                        Some(false),
                        Some(true),
                        at(40),
                        at(340),
                    ),
                },
                policy(),
                at(40),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        // Khóa khôi phục đúng đường trình cho thử lại là lỗi: chỉ
        // biên nhận ExactRetry tươi.
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    vault_snapshot,
                    at(30)
                ),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::ExactRetryRequired)
        );
    }

    #[test]
    fn exact_retry_evidence_for_new_promote_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let snap = snapshot(&f, &aggregate);
        // ExactRetry cho thao tác mới (định danh tươi).
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        &f,
                        operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.primary,
                        f.secondary,
                        VaultSnapshotId::new(),
                        at(20),
                    ),
                },
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::ExactRetryNotAllowed)
        );
        assert_eq!(aggregate.primary_device_id(), f.primary);
    }

    #[test]
    fn exact_retry_snapshot_gates_pending_inactive_unknown_restriction() {
        // Cổng ảnh chụp áp cả cho thử lại exact: chờ đổi email mất
        // email cũ (khóa khôi phục máy lạ khởi tạo, presenter máy
        // chính là thiết bị khác) chặn thử lại đăng ký/chuyển máy
        // chính nhưng cho thử lại thu hồi phòng thủ; tài khoản không
        // hoạt động/không rõ và hạn chế Unknown chặn cả ba. Bằng
        // chứng tươi exact mỗi lượt (bằng chứng bị từ chối cháy),
        // trạng thái không đổi.
        let pending = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(None),
        };
        let gates = [
            (
                AccountState::Active,
                pending,
                Some(DeviceRegistryError::AccountRestricted),
                None,
                Some(DeviceRegistryError::AccountRestricted),
            ),
            (
                AccountState::Inactive,
                AccountRestriction::None,
                Some(DeviceRegistryError::AccountNotActive),
                Some(DeviceRegistryError::AccountNotActive),
                Some(DeviceRegistryError::AccountNotActive),
            ),
            (
                AccountState::Unknown,
                AccountRestriction::None,
                Some(DeviceRegistryError::AccountStateUnknown),
                Some(DeviceRegistryError::AccountStateUnknown),
                Some(DeviceRegistryError::AccountStateUnknown),
            ),
            (
                AccountState::Active,
                AccountRestriction::Unknown,
                Some(DeviceRegistryError::RestrictionUnknown),
                Some(DeviceRegistryError::RestrictionUnknown),
                Some(DeviceRegistryError::RestrictionUnknown),
            ),
        ];

        // Thử lại đăng ký exact (thao tác cuối đăng ký máy phụ).
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        for (state, restriction, expected, _, _) in gates {
            let snap = snapshot_with(&f, &aggregate, state, restriction);
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    approval(&f, operation, f.primary, f.secondary, at(20)),
                    policy(),
                    at(20),
                ),
                expected.map_or(Ok(DeviceRegistryOutcome::AlreadyApplied), Err)
            );
        }
        assert_eq!(aggregate.generation(), 3);
        assert_eq!(aggregate.last_event_at(), at(10));

        // Thử lại thu hồi exact (thao tác cuối thu hồi máy phụ).
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        for (state, restriction, _, expected, _) in gates {
            let snap = snapshot_with(&f, &aggregate, state, restriction);
            // Grant chờ đổi email mint với hạn chế thật (cổng §4.4
            // cho thu hồi); các cổng còn lại trình grant mint trước
            // khi trạng thái đổi, aggregate kiểm lại ảnh chụp.
            let grant = if restriction == pending {
                mint_grant(
                    f.account,
                    pending,
                    SensitiveAction::RevokeDevice {
                        target_device: f.secondary,
                    },
                    operation,
                    ReauthenticationMethod::VaultPassword,
                    DeviceTrustState::TrustedPrimary,
                    Some(f.primary),
                    at(30),
                    at(330),
                    at(30),
                )
            } else {
                revoke_grant(&f, operation, f.primary, f.secondary, at(30))
            };
            assert_eq!(
                aggregate.revoke_device(operation, f.secondary, &snap, grant, policy(), at(30)),
                expected.map_or(Ok(DeviceRegistryOutcome::AlreadyApplied), Err)
            );
        }
        assert_eq!(aggregate.generation(), 4);
        assert_eq!(aggregate.last_event_at(), at(20));

        // Thử lại chuyển máy chính exact (thao tác cuối chuyển trực
        // tiếp, biên nhận ExactRetry tươi).
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        for (state, restriction, _, _, expected) in gates {
            let snap = snapshot_with(&f, &aggregate, state, restriction);
            assert_eq!(
                aggregate.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::ExactRetry {
                        receipt: receipt(
                            &f,
                            operation,
                            PrimaryTransferPath::DirectTransfer,
                            f.primary,
                            f.secondary,
                            vault_snapshot,
                            at(30),
                        ),
                    },
                    policy(),
                    at(30),
                ),
                expected.map_or(Ok(DeviceRegistryOutcome::AlreadyApplied), Err)
            );
        }
        assert_eq!(aggregate.generation(), 4);
        assert_eq!(aggregate.last_event_at(), at(20));
        assert_eq!(aggregate.primary_device_id(), f.secondary);
    }

    #[test]
    fn retry_same_operation_different_fingerprint_conflicts_every_axis() {
        let f = fx();
        let mut aggregate = agg(&f);
        let enroll_operation = enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        // Cùng định danh đăng ký, ứng viên khác / phương thức khác /
        // thiết bị phê duyệt khác.
        assert_eq!(
            aggregate.enroll_device(
                enroll_operation,
                f.third,
                &snap,
                approval(&f, enroll_operation, f.primary, f.third, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        assert_eq!(
            aggregate.enroll_device(
                enroll_operation,
                f.secondary,
                &snap,
                recovery_enroll(&f, enroll_operation, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        assert_eq!(
            aggregate.enroll_device(
                enroll_operation,
                f.secondary,
                &snap,
                approval(&f, enroll_operation, f.secondary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        // Cùng định danh, loại thao tác khác.
        assert_eq!(
            aggregate.revoke_device(
                enroll_operation,
                f.secondary,
                &snap,
                revoke_grant(&f, enroll_operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        assert_eq!(
            aggregate.promote_primary_internal(
                enroll_operation,
                f.secondary,
                &snap,
                direct_promote(
                    &f,
                    enroll_operation,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );

        // Thu hồi: đích/thiết bị trình/phương thức khác cùng định danh.
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        let revoke_operation = revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(30));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.revoke_device(
                revoke_operation,
                f.third,
                &snap,
                revoke_grant(&f, revoke_operation, f.primary, f.third, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        assert_eq!(
            aggregate.revoke_device(
                revoke_operation,
                f.secondary,
                &snap,
                revoke_grant(&f, revoke_operation, f.third, f.secondary, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        let biometric = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::RevokeDevice {
                target_device: f.secondary,
            },
            revoke_operation,
            ReauthenticationMethod::BiometricCurrentSet,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(40),
            at(340),
            at(40),
        );
        assert_eq!(
            aggregate.revoke_device(
                revoke_operation,
                f.secondary,
                &snap,
                biometric,
                policy(),
                at(40)
            ),
            Err(DeviceRegistryError::OperationConflict)
        );

        // Chuyển máy chính: đích/nguồn/đường/ảnh chụp khác cùng định
        // danh đều xung đột (phát lại biên nhận trục khác).
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        let snap = snapshot(&f, &aggregate);
        for (destination, source, path, snapshot_id) in [
            (
                f.third,
                f.primary,
                PrimaryTransferPath::DirectTransfer,
                vault_snapshot,
            ),
            (
                f.secondary,
                f.third,
                PrimaryTransferPath::DirectTransfer,
                vault_snapshot,
            ),
            (
                f.secondary,
                f.primary,
                PrimaryTransferPath::BackupRestore,
                vault_snapshot,
            ),
            (
                f.secondary,
                f.primary,
                PrimaryTransferPath::DirectTransfer,
                VaultSnapshotId::new(),
            ),
        ] {
            assert_eq!(
                aggregate.promote_primary(
                    operation,
                    destination,
                    &snap,
                    PromotionEvidence::ExactRetry {
                        receipt: receipt(
                            &f,
                            operation,
                            path,
                            source,
                            destination,
                            snapshot_id,
                            at(40),
                        ),
                    },
                    policy(),
                    at(40),
                ),
                Err(DeviceRegistryError::OperationConflict)
            );
        }
    }

    #[test]
    fn poc_completion_token_replay_for_new_destination_rejected() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        // Phát lại token cũ (nguồn máy chính cũ, đích máy phụ cũ)
        // cho lần chuyển mới về máy cũ: nguồn token không còn là
        // con trỏ hiện tại, đích token cũng lệch.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.promote_primary_internal(
                DeviceOperationId::new(),
                f.primary,
                &snap,
                completion_evidence(f.account, f.primary, f.secondary, vault_snapshot, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        assert_eq!(aggregate.primary_device_id(), f.secondary);
    }

    #[test]
    fn snapshot_mismatch_account_or_primary_blocks_every_operation() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        for bad_snap in [
            DeviceRegistrySnapshot {
                account_id: f.other_account,
                ..snapshot(&f, &aggregate)
            },
            DeviceRegistrySnapshot {
                primary_device_id: f.secondary,
                ..snapshot(&f, &aggregate)
            },
            DeviceRegistrySnapshot {
                primary_device_id: f.stranger,
                ..snapshot(&f, &aggregate)
            },
        ] {
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    f.third,
                    &bad_snap,
                    approval(&f, operation, f.primary, f.third, at(20)),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::SnapshotMismatch)
            );
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.revoke_device(
                    operation,
                    f.secondary,
                    &bad_snap,
                    revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::SnapshotMismatch)
            );
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.promote_primary_internal(
                    operation,
                    f.secondary,
                    &bad_snap,
                    direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::SnapshotMismatch)
            );
        }
        assert_eq!(aggregate.generation(), 3);
    }

    #[test]
    fn account_state_and_restriction_matrix() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        // Tài khoản không hoạt động/không rõ và hạn chế Unknown chặn
        // cả ba thao tác.
        for (state, restriction, expected) in [
            (
                AccountState::Inactive,
                AccountRestriction::None,
                DeviceRegistryError::AccountNotActive,
            ),
            (
                AccountState::Unknown,
                AccountRestriction::None,
                DeviceRegistryError::AccountStateUnknown,
            ),
            (
                AccountState::Active,
                AccountRestriction::Unknown,
                DeviceRegistryError::RestrictionUnknown,
            ),
        ] {
            let snap = snapshot_with(&f, &aggregate, state, restriction);
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    f.third,
                    &snap,
                    approval(&f, operation, f.primary, f.third, at(20)),
                    policy(),
                    at(20),
                ),
                Err(expected)
            );
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.revoke_device(
                    operation,
                    f.secondary,
                    &snap,
                    revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                    policy(),
                    at(20),
                ),
                Err(expected)
            );
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.promote_primary_internal(
                    operation,
                    f.secondary,
                    &snap,
                    direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                    policy(),
                    at(20),
                ),
                Err(expected)
            );
        }
        assert_eq!(aggregate.generation(), 3);
    }

    #[test]
    fn poc_pending_email_change_blocks_enroll_and_promote_allows_revoke() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        // Máy phụ khởi tạo chờ; máy chính presenter là thiết bị khác
        // nên thu hồi phòng thủ chính máy khởi tạo qua được cổng.
        let pending = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(f.secondary)),
        };
        let snap = snapshot_with(&f, &aggregate, AccountState::Active, pending);
        // Đăng ký khi đang chờ đổi email mất email cũ: chặn (FR-02b),
        // cả đường khóa khôi phục.
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        // Chuyển máy chính khi đang chờ: chặn ở aggregate kể cả grant
        // mint trước lần chờ (hạn chế None lúc mint).
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        // Thu hồi vẫn được; grant mint với hạn chế chờ thật qua cổng.
        let operation = DeviceOperationId::new();
        let grant = mint_grant(
            f.account,
            pending,
            SensitiveAction::RevokeDevice {
                target_device: f.secondary,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(20),
            at(320),
            at(20),
        );
        aggregate
            .revoke_device(operation, f.secondary, &snap, grant, policy(), at(20))
            .unwrap();
        assert_eq!(
            aggregate.trust_state(Some(f.secondary)),
            DeviceTrustState::Revoked
        );
    }

    #[test]
    fn promote_backup_restore_while_locked_direct_pending_axis_enroll_blocked() {
        let f = fx();
        let locked = AccountRestriction::Locked {
            pending_email_change_initiator: None,
        };
        // Khôi phục khi khóa: máy chính cũ đã thu hồi, promote
        // BackupRestore qua cổng hạn chế khóa thuần và promote
        // thật (khẳng định/biên nhận/trạng thái vẫn kiểm đầy đủ).
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        let snap = snapshot_with(&f, &aggregate, AccountState::Active, locked);
        let operation = DeviceOperationId::new();
        let outcome = aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(30),
                ),
                policy(),
                at(30),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        assert_eq!(aggregate.active_primary_device_id(), Some(f.secondary));
        // Promote chuyển trực tiếp khi khóa: chặn, kể cả khi máy
        // nguồn đã thu hồi (đường chuyển quyết định, không phải
        // trạng thái máy nguồn); không mutate.
        for revoke_first in [false, true] {
            let mut aggregate = with_secondary(&f);
            if revoke_first {
                revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
            }
            let generation = aggregate.generation();
            let snap = snapshot_with(&f, &aggregate, AccountState::Active, locked);
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.promote_primary_internal(
                    operation,
                    f.secondary,
                    &snap,
                    direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(30)),
                    policy(),
                    at(30),
                ),
                Err(DeviceRegistryError::AccountRestricted)
            );
            assert_eq!(aggregate.primary_device_id(), f.primary);
            assert_eq!(aggregate.generation(), generation);
        }
        // Trục chờ đổi email chặn promote khôi phục toàn tài
        // khoản: chờ thuần và khóa kèm trục chờ đều chặn, dù máy
        // chính cũ đã thu hồi.
        for restriction in [
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.secondary)),
            },
            AccountRestriction::Locked {
                pending_email_change_initiator: Some(RestrictionInitiator::Known(Some(
                    f.secondary,
                ))),
            },
            AccountRestriction::Locked {
                pending_email_change_initiator: Some(RestrictionInitiator::Unknown),
            },
        ] {
            let mut aggregate = with_secondary(&f);
            revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
            let generation = aggregate.generation();
            let snap = snapshot_with(&f, &aggregate, AccountState::Active, restriction);
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    backup_promote(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        VaultSnapshotId::new(),
                        at(30),
                    ),
                    policy(),
                    at(30),
                ),
                Err(DeviceRegistryError::AccountRestricted)
            );
            assert_eq!(aggregate.primary_device_id(), f.primary);
            assert_eq!(aggregate.generation(), generation);
        }
        // Đăng ký máy mới khi khóa vẫn chặn cả hai đường bằng
        // chứng (phê duyệt máy chính + khóa khôi phục).
        let mut aggregate = with_secondary(&f);
        let snap = snapshot_with(&f, &aggregate, AccountState::Active, locked);
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(aggregate.generation(), 3);
    }

    #[test]
    fn clock_rollback_blocks_every_operation() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let snap = snapshot(&f, &aggregate);
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(5)),
                policy(),
                at(5),
            ),
            Err(DeviceRegistryError::ClockRollback)
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(10)),
                policy(),
                at(9),
            ),
            Err(DeviceRegistryError::ClockRollback)
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(10)),
                policy(),
                at(9),
            ),
            Err(DeviceRegistryError::ClockRollback)
        );
        assert_eq!(aggregate.generation(), 3);
    }

    #[test]
    fn check_order_clock_conflict_snapshot_policy_binding_window() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        // Đồng hồ lùi trước xung đột.
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(5)),
                policy(),
                at(5),
            ),
            Err(DeviceRegistryError::ClockRollback)
        );
        // Xung đột trước ảnh chụp lệch.
        let bad_snap = DeviceRegistrySnapshot {
            primary_device_id: f.secondary,
            ..snap
        };
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &bad_snap,
                approval(&f, operation, f.primary, f.third, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        // Ảnh chụp trước chính sách.
        let fresh = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                fresh,
                f.third,
                &bad_snap,
                approval(&f, fresh, f.primary, f.third, at(20)),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 0,
                },
                at(20),
            ),
            Err(DeviceRegistryError::SnapshotMismatch)
        );
        // Chính sách trước gắn kết.
        assert_eq!(
            aggregate.enroll_device(
                fresh,
                f.third,
                &snap,
                approval(&f, DeviceOperationId::new(), f.primary, f.third, at(20)),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 0,
                },
                at(20),
            ),
            Err(DeviceRegistryError::InvalidPolicy)
        );
        // Gắn kết trước cửa sổ: lệch tài khoản + cửa sổ quá hạn vẫn
        // báo lệch gắn kết.
        let stale_wrong_account = approval_axes(
            &f,
            f.other_account,
            fresh,
            f.primary,
            f.third,
            at(0),
            at(10),
            ReauthenticationMethod::VaultPassword,
        );
        assert_eq!(
            aggregate.enroll_device(fresh, f.third, &snap, stale_wrong_account, policy(), at(20)),
            Err(DeviceRegistryError::AssertionMismatch)
        );
    }

    #[test]
    fn rejection_does_not_consume_operation_id_fresh_evidence_succeeds() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let snap = snapshot(&f, &aggregate);
        // Đăng ký bị từ chối vì cửa sổ cũ; cùng định danh + bằng
        // chứng tươi thành công (bằng chứng cũ đã cháy, định danh
        // chưa tiêu hao).
        let operation = DeviceOperationId::new();
        let stale = approval_axes(
            &f,
            f.account,
            operation,
            f.primary,
            f.third,
            at(0),
            at(300),
            ReauthenticationMethod::VaultPassword,
        );
        assert_eq!(
            aggregate.enroll_device(operation, f.third, &snap, stale, policy(), at(20)),
            Err(DeviceRegistryError::AssertionOutsideValidityWindow)
        );
        begin_ok(&f, &mut aggregate, f.third, at(20));
        aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        // Thu hồi bị từ chối vì grant hết cửa sổ; grant tươi cùng
        // định danh thành công.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let stale_grant = mint_grant(
            f.account,
            AccountRestriction::None,
            SensitiveAction::RevokeDevice {
                target_device: f.third,
            },
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.primary),
            at(20),
            at(50),
            at(20),
        );
        assert_eq!(
            aggregate.revoke_device(operation, f.third, &snap, stale_grant, policy(), at(60)),
            Err(DeviceRegistryError::GrantOutsideValidityWindow)
        );
        aggregate
            .revoke_device(
                operation,
                f.third,
                &snap,
                revoke_grant(&f, operation, f.primary, f.third, at(60)),
                policy(),
                at(60),
            )
            .unwrap();
    }

    #[test]
    fn extreme_times_i64_boundaries() {
        let f = fx();
        // Genesis tại i64::MIN, đăng ký tại cùng mốc.
        let mut aggregate =
            AccountDeviceRegistry::create(f.account, f.primary, UnixSeconds::new(i64::MIN));
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.secondary, UnixSeconds::new(i64::MIN));
        let snap = snapshot(&f, &aggregate);
        let evidence = approval_axes(
            &f,
            f.account,
            operation,
            f.primary,
            f.secondary,
            UnixSeconds::new(i64::MIN),
            UnixSeconds::new(i64::MIN + 300),
            ReauthenticationMethod::VaultPassword,
        );
        aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                evidence,
                policy(),
                UnixSeconds::new(i64::MIN),
            )
            .unwrap();
        // Thao tác gần i64::MAX: cửa sổ [MAX-300, MAX) chứa MAX-1;
        // pending begin tại MAX-900 hết hạn đúng MAX.
        let operation = DeviceOperationId::new();
        begin_ok(
            &f,
            &mut aggregate,
            f.third,
            UnixSeconds::new(i64::MAX - 900),
        );
        let snap = snapshot(&f, &aggregate);
        let evidence = EnrollmentEvidence::RecoveryKey(
            VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                f.account,
                operation,
                f.third,
                pending_id_for(f.third),
                pending_binding(),
                UnixSeconds::new(i64::MAX - 300),
                UnixSeconds::new(i64::MAX),
            ),
        );
        aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                evidence,
                policy(),
                UnixSeconds::new(i64::MAX - 1),
            )
            .unwrap();
        assert_eq!(aggregate.last_event_at(), UnixSeconds::new(i64::MAX - 1));
        // now == i64::MAX không cửa sổ nào chứa được (valid_until
        // không vượt MAX) — từ chối, không tràn.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let evidence = EnrollmentEvidence::RecoveryKey(
            VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                f.account,
                operation,
                f.fourth,
                pending_id_for(f.fourth),
                pending_binding(),
                UnixSeconds::new(i64::MAX),
                UnixSeconds::new(i64::MAX),
            ),
        );
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.fourth,
                &snap,
                evidence,
                policy(),
                UnixSeconds::new(i64::MAX),
            ),
            Err(DeviceRegistryError::AssertionOutsideValidityWindow)
        );
    }

    #[test]
    fn generation_overflow_rejected_without_state_change() {
        let f = fx();
        // Bản ghi hợp lệ tại generation u64::MAX (thao tác cuối thu
        // hồi máy thứ ba, slot pending máy thứ tư; sàn parity chẵn
        // để `u64::MAX` tới được bằng các vòng begin/hủy), dựng
        // lại rồi thử thao tác mới.
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(15));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(18));
        begin_ok(&f, &mut aggregate, f.fourth, at(20));
        let mut record = aggregate.to_record();
        record.generation = u64::MAX;
        let expected = ExpectedDeviceBinding {
            account_id: f.account,
            generation: u64::MAX,
            primary_device_id: f.primary,
        };
        let mut aggregate = AccountDeviceRegistry::rehydrate(record, &expected, at(20)).unwrap();
        let snap = snapshot(&f, &aggregate);
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.fourth,
                &snap,
                approval(&f, operation, f.primary, f.fourth, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::Overflow)
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::Overflow)
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::Overflow)
        );
        assert_eq!(aggregate.generation(), u64::MAX);
        assert_eq!(aggregate.devices().len(), 3);
        assert_eq!(aggregate.primary_device_id(), f.primary);
        assert_eq!(
            aggregate.device(f.secondary).unwrap().status,
            DeviceStatus::Active
        );
    }

    #[test]
    fn exact_retry_at_generation_max_already_applied_without_overflow() {
        // Thử lại exact không tăng generation nên tại u64::MAX vẫn
        // nhận AlreadyApplied, không Overflow như thao tác mới ở
        // test trên — cả ba thao tác, bằng chứng tươi mỗi lượt.
        fn at_generation_max(f: &Fx, aggregate: &AccountDeviceRegistry) -> AccountDeviceRegistry {
            let mut record = aggregate.to_record();
            record.generation = u64::MAX;
            let expected = ExpectedDeviceBinding {
                account_id: f.account,
                generation: u64::MAX,
                primary_device_id: aggregate.primary_device_id(),
            };
            AccountDeviceRegistry::rehydrate(record, &expected, at(100)).unwrap()
        }

        // Thử lại đăng ký. Máy thứ ba giữ surplus ở `u64::MAX`
        // tới được qua chuyển máy chính trước đăng ký cuối; sổ
        // hai thiết bị thao tác cuối đăng ký ở generation này bất
        // khả thi qua rehydrate vì chưa từng chuyển máy chính nên
        // surplus chỉ là vòng begin/hủy bị trần begin chặn.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = enroll_ok(&f, &mut aggregate, f.third, at(15));
        let mut aggregate = at_generation_max(&f, &aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(20)),
                policy(),
                at(20),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), u64::MAX);
        assert_eq!(aggregate.last_event_at(), at(15));

        // Thử lại thu hồi. Máy thứ ba + slot pending máy thứ tư
        // giữ sàn parity chẵn để `u64::MAX` tới được.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(15));
        begin_ok(&f, &mut aggregate, f.fourth, at(18));
        let operation = revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let mut aggregate = at_generation_max(&f, &aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(30)),
                policy(),
                at(30),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), u64::MAX);
        assert_eq!(aggregate.last_event_at(), at(20));

        // Thử lại chuyển máy chính bằng biên nhận ExactRetry tươi.
        // Máy thứ ba + slot pending máy thứ tư giữ sàn parity
        // chẵn để `u64::MAX` tới được.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(15));
        begin_ok(&f, &mut aggregate, f.fourth, at(18));
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let mut aggregate = at_generation_max(&f, &aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        &f,
                        operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.primary,
                        f.secondary,
                        vault_snapshot,
                        at(30),
                    ),
                },
                policy(),
                at(30),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), u64::MAX);
        assert_eq!(aggregate.last_event_at(), at(20));
        assert_eq!(aggregate.primary_device_id(), f.secondary);
    }

    fn expected_for(f: &Fx, aggregate: &AccountDeviceRegistry) -> ExpectedDeviceBinding {
        ExpectedDeviceBinding {
            account_id: f.account,
            generation: aggregate.generation(),
            primary_device_id: aggregate.primary_device_id(),
        }
    }

    #[test]
    fn rehydrate_roundtrip_genesis_and_each_last_operation() {
        let f = fx();
        // Genesis.
        let aggregate = agg(&f);
        let restored = AccountDeviceRegistry::rehydrate(
            aggregate.to_record(),
            &expected_for(&f, &aggregate),
            at(100),
        )
        .unwrap();
        assert_eq!(restored.generation(), 1);
        assert_eq!(restored.primary_device_id(), f.primary);
        // Thao tác cuối đăng ký / thu hồi / chuyển trực tiếp / khôi
        // phục sao lưu đều dựng lại được và giữ nguyên sổ.
        let mut aggregate = with_secondary(&f);
        let restored = AccountDeviceRegistry::rehydrate(
            aggregate.to_record(),
            &expected_for(&f, &aggregate),
            at(100),
        )
        .unwrap();
        assert_eq!(restored.devices(), aggregate.devices());
        assert_eq!(restored.last_operation(), aggregate.last_operation());
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        AccountDeviceRegistry::rehydrate(
            aggregate.to_record(),
            &expected_for(&f, &aggregate),
            at(100),
        )
        .unwrap();

        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        AccountDeviceRegistry::rehydrate(
            aggregate.to_record(),
            &expected_for(&f, &aggregate),
            at(100),
        )
        .unwrap();

        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(30),
                ),
                policy(),
                at(30),
            )
            .unwrap();
        let restored = AccountDeviceRegistry::rehydrate(
            aggregate.to_record(),
            &expected_for(&f, &aggregate),
            at(100),
        )
        .unwrap();
        assert_eq!(restored.active_primary_device_id(), Some(f.secondary));
    }

    #[test]
    fn rehydrate_expected_binding_mismatch_each_axis() {
        let f = fx();
        let aggregate = with_secondary(&f);
        for expected in [
            ExpectedDeviceBinding {
                account_id: f.other_account,
                ..expected_for(&f, &aggregate)
            },
            ExpectedDeviceBinding {
                generation: aggregate.generation() + 1,
                ..expected_for(&f, &aggregate)
            },
            ExpectedDeviceBinding {
                primary_device_id: f.secondary,
                ..expected_for(&f, &aggregate)
            },
        ] {
            assert_eq!(
                AccountDeviceRegistry::rehydrate(aggregate.to_record(), &expected, at(100)).err(),
                Some(DeviceRegistryError::SnapshotMismatch)
            );
        }
    }

    /// Sao chép từng trường bản ghi cho test corrupt/rehydrate:
    /// bản ghi cố ý không `Clone` ở API thật (một bản sao là một
    /// sổ song song), helper này chỉ tồn tại trong test.
    fn clone_record(base: &AccountDeviceRegistryRecord) -> AccountDeviceRegistryRecord {
        AccountDeviceRegistryRecord {
            account_id: base.account_id,
            primary_device_id: base.primary_device_id,
            devices: base.devices.clone(),
            pending_device: base.pending_device,
            pending_begin_history: base.pending_begin_history.clone(),
            generation: base.generation,
            created_at: base.created_at,
            last_event_at: base.last_event_at,
            last_operation: base.last_operation,
        }
    }

    /// Bản ghi nền hợp lệ: máy chính + máy phụ đăng ký at(10) bằng
    /// phê duyệt, generation 2. Test corrupt sửa từng trường từ đây.
    fn base_record(f: &Fx) -> AccountDeviceRegistryRecord {
        with_secondary(f).to_record()
    }

    fn rehydrate_record(
        f: &Fx,
        record: AccountDeviceRegistryRecord,
    ) -> Result<AccountDeviceRegistry, DeviceRegistryError> {
        let expected = ExpectedDeviceBinding {
            account_id: record.account_id,
            generation: record.generation,
            primary_device_id: record.primary_device_id,
        };
        let _ = f;
        AccountDeviceRegistry::rehydrate(record, &expected, at(100))
    }

    #[test]
    fn rehydrate_corrupt_structural_invariants() {
        let f = fx();
        // generation 0.
        let mut record = base_record(&f);
        record.generation = 0;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Sổ rỗng.
        let mut record = base_record(&f);
        record.devices.clear();
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Trùng định danh.
        let mut record = base_record(&f);
        record.devices.push(record.devices[0]);
        record.generation = 3;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Không sắp xếp.
        let mut record = base_record(&f);
        record.devices.reverse();
        if record.devices[0].device_id < record.devices[1].device_id {
            // UUID ngẫu nhiên có thể đã tăng dần sau reverse; ép thứ
            // tự giảm bằng cách hoán đổi mốc gắn với định danh lớn
            // hơn đứng trước.
            record.devices.reverse();
            record.devices.swap(0, 1);
        }
        assert!(record.devices[0].device_id > record.devices[1].device_id);
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Con trỏ máy chính không trong sổ.
        let mut record = base_record(&f);
        record.primary_device_id = f.stranger;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Revoked thiếu revoked_at / Active có revoked_at.
        let mut record = base_record(&f);
        record.devices[1].status = DeviceStatus::Revoked;
        record.devices[1].revoked_at = None;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = base_record(&f);
        record.devices[1].revoked_at = Some(at(10));
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Mốc đăng ký trước mốc tạo / sau mốc sự kiện cuối; mốc thu
        // hồi trước mốc đăng ký / sau mốc sự kiện cuối; mốc tạo sau
        // mốc sự kiện cuối; mốc sự kiện cuối ở tương lai.
        let mut record = base_record(&f);
        record.devices[1].enrolled_at = at(-1);
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = base_record(&f);
        record.devices[1].enrolled_at = at(11);
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = base_record(&f);
        record.devices[1].status = DeviceStatus::Revoked;
        record.devices[1].revoked_at = Some(at(5));
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = base_record(&f);
        record.devices[1].status = DeviceStatus::Revoked;
        record.devices[1].revoked_at = Some(at(11));
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = base_record(&f);
        record.created_at = at(11);
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let record = base_record(&f);
        let expected = ExpectedDeviceBinding {
            account_id: record.account_id,
            generation: record.generation,
            primary_device_id: record.primary_device_id,
        };
        assert_eq!(
            AccountDeviceRegistry::rehydrate(record, &expected, at(9)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Số mục vượt generation.
        let mut record = base_record(&f);
        record.generation = 1;
        record.last_operation = None;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_corrupt_generation_and_last_operation_invariants() {
        let f = fx();
        // generation 1 có thao tác cuối.
        let mut record = agg(&f).to_record();
        record.last_operation = base_record(&f).last_operation;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // generation >= 2 không thao tác cuối.
        let mut record = base_record(&f);
        record.last_operation = None;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Genesis hai thiết bị / máy chính đã thu hồi / mốc lệch.
        let mut record = base_record(&f);
        record.generation = 1;
        record.last_operation = None;
        record.last_event_at = T0;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = agg(&f).to_record();
        record.devices[0].status = DeviceStatus::Revoked;
        record.devices[0].revoked_at = Some(T0);
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = agg(&f).to_record();
        record.last_event_at = at(1);
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Mốc ghi thao tác cuối lệch mốc sự kiện cuối.
        let mut record = base_record(&f);
        record.last_operation.as_mut().unwrap().recorded_at = at(9);
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Con trỏ kết quả lệch con trỏ hiện tại.
        let mut record = base_record(&f);
        record
            .last_operation
            .as_mut()
            .unwrap()
            .resulting_primary_device_id = f.secondary;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Fingerprint lệch loại kết cục.
        let mut record = base_record(&f);
        record.last_operation.as_mut().unwrap().outcome = DeviceRecordedOutcome::Revoked;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_corrupt_enroll_fingerprint_consistency() {
        let f = fx();
        let enroll_fp =
            |record: &AccountDeviceRegistryRecord| match record.last_operation.unwrap().fingerprint
            {
                DeviceOperationFingerprint::Enroll {
                    candidate_device_id,
                    method,
                    approver_device_id,
                    reauth_method,
                    ..
                } => (
                    candidate_device_id,
                    method,
                    approver_device_id,
                    reauth_method,
                ),
                _ => panic!("expected enroll fingerprint"),
            };
        // Ứng viên là máy chính.
        let mut record = base_record(&f);
        let (_, method, approver, reauth) = enroll_fp(&record);
        record.last_operation.as_mut().unwrap().fingerprint = DeviceOperationFingerprint::Enroll {
            candidate_device_id: f.primary,
            pending_id: pending_id_for(f.primary),
            binding: pending_binding(),
            method,
            approver_device_id: approver,
            reauth_method: reauth,
        };
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Ứng viên đã thu hồi / đăng ký lệch mốc ghi.
        let mut record = base_record(&f);
        for entry in &mut record.devices {
            if entry.device_id == f.secondary {
                entry.status = DeviceStatus::Revoked;
                entry.revoked_at = Some(at(10));
            }
        }
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = base_record(&f);
        for entry in &mut record.devices {
            if entry.device_id == f.secondary {
                entry.enrolled_at = at(9);
            }
        }
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Phương thức phê duyệt thiếu thiết bị phê duyệt/reauth;
        // khóa khôi phục thừa thiết bị phê duyệt/reauth; thiết bị
        // phê duyệt trùng ứng viên / không phải máy chính / lạ;
        // reauth khóa khôi phục.
        for (method, approver, reauth) in [
            (EnrollmentMethod::PrimaryDeviceApproval, None, None),
            (
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
                None,
            ),
            (
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
                Some(ReauthenticationMethod::RecoveryKey),
            ),
            (EnrollmentMethod::RecoveryKey, Some(f.primary), None),
            (
                EnrollmentMethod::RecoveryKey,
                None,
                Some(ReauthenticationMethod::VaultPassword),
            ),
            (
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.secondary),
                Some(ReauthenticationMethod::VaultPassword),
            ),
            (
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.stranger),
                Some(ReauthenticationMethod::VaultPassword),
            ),
        ] {
            let mut record = base_record(&f);
            record.last_operation.as_mut().unwrap().fingerprint =
                DeviceOperationFingerprint::Enroll {
                    candidate_device_id: f.secondary,
                    pending_id: pending_id_for(f.secondary),
                    binding: pending_binding(),
                    method,
                    approver_device_id: approver,
                    reauth_method: reauth,
                };
            assert_eq!(
                rehydrate_record(&f, record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        }
        let mut record = base_record(&f);
        for entry in &mut record.devices {
            if entry.device_id == f.primary {
                entry.status = DeviceStatus::Revoked;
                entry.revoked_at = Some(at(10));
            }
        }
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_corrupt_revoke_fingerprint_consistency() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let base = aggregate.to_record();
        let revoke_fp =
            |record: &AccountDeviceRegistryRecord| match record.last_operation.unwrap().fingerprint
            {
                DeviceOperationFingerprint::Revoke {
                    target_device_id,
                    actor_device_id,
                    method,
                    was_primary,
                } => (target_device_id, actor_device_id, method, was_primary),
                _ => panic!("expected revoke fingerprint"),
            };
        // Đích còn Active / mốc thu hồi lệch mốc ghi.
        let mut record = AccountDeviceRegistryRecord {
            devices: base.devices.clone(),
            ..base_record(&f)
        };
        record.generation = base.generation;
        record.last_event_at = base.last_event_at;
        record.last_operation = base.last_operation;
        for entry in &mut record.devices {
            if entry.device_id == f.secondary {
                entry.status = DeviceStatus::Active;
                entry.revoked_at = None;
            }
        }
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Thiết bị trình None / trùng đích / đã thu hồi / lạ; phương
        // thức khóa khôi phục; was_primary sai.
        let (target, _, _, was_primary) = revoke_fp(&base);
        for (actor, method, was) in [
            (None, ReauthenticationMethod::VaultPassword, was_primary),
            (
                Some(target),
                ReauthenticationMethod::VaultPassword,
                was_primary,
            ),
            (
                Some(f.stranger),
                ReauthenticationMethod::VaultPassword,
                was_primary,
            ),
            (
                Some(f.primary),
                ReauthenticationMethod::RecoveryKey,
                was_primary,
            ),
            (
                Some(f.primary),
                ReauthenticationMethod::Unknown,
                was_primary,
            ),
            (
                Some(f.primary),
                ReauthenticationMethod::VaultPassword,
                !was_primary,
            ),
        ] {
            let mut record = AccountDeviceRegistryRecord {
                account_id: base.account_id,
                primary_device_id: base.primary_device_id,
                devices: base.devices.clone(),
                pending_device: base.pending_device,
                pending_begin_history: base.pending_begin_history.clone(),
                generation: base.generation,
                created_at: base.created_at,
                last_event_at: base.last_event_at,
                last_operation: base.last_operation,
            };
            record.last_operation.as_mut().unwrap().fingerprint =
                DeviceOperationFingerprint::Revoke {
                    target_device_id: target,
                    actor_device_id: actor,
                    method,
                    was_primary: was,
                };
            assert_eq!(
                rehydrate_record(&f, record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        }
    }

    #[test]
    fn rehydrate_corrupt_promote_fingerprint_consistency() {
        let f = fx();
        // Bản ghi chuyển trực tiếp hợp lệ.
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let base = aggregate.to_record();
        let promote_fp =
            |record: &AccountDeviceRegistryRecord| match record.last_operation.unwrap().fingerprint
            {
                DeviceOperationFingerprint::Promote {
                    from_device_id,
                    to_device_id,
                    path,
                    vault_snapshot_id,
                    actor_device_id,
                    method,
                    ..
                } => (
                    from_device_id,
                    to_device_id,
                    path,
                    vault_snapshot_id,
                    actor_device_id,
                    method,
                ),
                _ => panic!("expected promote fingerprint"),
            };
        let (from, to, _, vault_snapshot, _, _) = promote_fp(&base);
        // Đích không phải con trỏ hiện tại; nguồn trùng đích; chuyển
        // trực tiếp thiết bị trình sai/không có, phương thức khóa
        // khôi phục; đường sao lưu nhưng nguồn còn Active/thiết bị
        // trình có mặt/phương thức mật khẩu.
        for (from_id, to_id, path, actor, method) in [
            (
                from,
                f.primary,
                PrimaryTransferPath::DirectTransfer,
                Some(from),
                ReauthenticationMethod::VaultPassword,
            ),
            (
                to,
                to,
                PrimaryTransferPath::DirectTransfer,
                Some(to),
                ReauthenticationMethod::VaultPassword,
            ),
            (
                from,
                to,
                PrimaryTransferPath::DirectTransfer,
                Some(to),
                ReauthenticationMethod::VaultPassword,
            ),
            (
                from,
                to,
                PrimaryTransferPath::DirectTransfer,
                None,
                ReauthenticationMethod::VaultPassword,
            ),
            (
                from,
                to,
                PrimaryTransferPath::DirectTransfer,
                Some(from),
                ReauthenticationMethod::RecoveryKey,
            ),
            (
                from,
                to,
                PrimaryTransferPath::BackupRestore,
                None,
                ReauthenticationMethod::RecoveryKey,
            ),
            (
                from,
                to,
                PrimaryTransferPath::BackupRestore,
                Some(from),
                ReauthenticationMethod::RecoveryKey,
            ),
            (
                from,
                to,
                PrimaryTransferPath::BackupRestore,
                None,
                ReauthenticationMethod::VaultPassword,
            ),
        ] {
            let mut record = clone_record(&base);
            record.last_operation.as_mut().unwrap().fingerprint =
                DeviceOperationFingerprint::Promote {
                    from_device_id: from_id,
                    to_device_id: to_id,
                    path,
                    vault_snapshot_id: vault_snapshot,
                    actor_device_id: actor,
                    method,
                    snapshot_sequence: (path == PrimaryTransferPath::BackupRestore).then_some(1),
                    begin_operation_id: (path == PrimaryTransferPath::BackupRestore)
                        .then_some(backup_begin_op()),
                    complete_operation_id: (path == PrimaryTransferPath::BackupRestore)
                        .then_some(backup_complete_op()),
                    manifest_digest: (path == PrimaryTransferPath::BackupRestore)
                        .then_some([7; 32]),
                    restore_completed_at: (path == PrimaryTransferPath::BackupRestore)
                        .then_some(at(20)),
                    latest_complete_sequence: (path == PrimaryTransferPath::BackupRestore)
                        .then_some(1),
                    writing_present: (path == PrimaryTransferPath::BackupRestore).then_some(false),
                    newer_complete_all_unusable: (path == PrimaryTransferPath::BackupRestore)
                        .then_some(true),
                };
            assert_eq!(
                rehydrate_record(&f, record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        }
        // Nguồn chuyển trực tiếp đã thu hồi là hợp lệ (AC-35:
        // nguồn mất sau lưu tạm, promote khi nguồn Revoked; ở đây
        // thu hồi ghi thêm một generation so với bản nền). Đích đã
        // thu hồi thì không.
        let mut record = clone_record(&base);
        for entry in &mut record.devices {
            if entry.device_id == from {
                entry.status = DeviceStatus::Revoked;
                entry.revoked_at = Some(at(20));
            }
        }
        record.generation += 1;
        assert!(rehydrate_record(&f, record).is_ok());
        let mut record = clone_record(&base);
        for entry in &mut record.devices {
            if entry.device_id == to {
                entry.status = DeviceStatus::Revoked;
                entry.revoked_at = Some(at(20));
            }
        }
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_corrupt_genesis_and_non_enroll_operation_count() {
        let f = fx();
        // Dựng bản ghi tay đã sắp xếp theo định danh, mọi trục khác
        // nhất quán, để chỉ bất biến đang kiểm làm bản ghi hỏng.
        // Builder gắn slot `Pending` ứng viên lạ tạo tại at(10) và
        // cộng `device_count` vào `generation` truyền vào, đúng
        // sàn begin của slot đó, nên các ca dưới vẫn chỉ thiếu
        // thao tác ở trục đang kiểm.
        let record = |primary_device_id: DeviceId,
                      mut devices: Vec<DeviceEntry>,
                      generation: u64,
                      last_operation: DeviceLastOperation| {
            let device_count = u64::try_from(devices.len()).unwrap();
            devices.sort_by_key(|entry| entry.device_id);
            AccountDeviceRegistryRecord {
                account_id: f.account,
                primary_device_id,
                devices,
                pending_device: Some(PendingDeviceEnrollment {
                    pending_id: pending_id_for(f.stranger),
                    candidate_device_id: f.stranger,
                    binding: pending_binding(),
                    status: PendingDeviceStatus::Pending,
                    created_at: at(10),
                    expires_at: at(910),
                    terminal_at: None,
                    cancelled_by_device_id: None,
                }),
                pending_begin_history: vec![at(10)],
                generation: generation + device_count,
                created_at: T0,
                last_event_at: at(10),
                last_operation: Some(last_operation),
            }
        };
        let entry = |device_id: DeviceId,
                     status: DeviceStatus,
                     enrolled_at: UnixSeconds,
                     revoked_at: Option<UnixSeconds>| DeviceEntry {
            device_id,
            status,
            enrolled_at,
            revoked_at,
        };

        // Ca 1: generation 2, thao tác cuối thu hồi máy phụ
        // (generation - device_count = 0 < 1): không đủ thao tác
        // cho cả đăng ký máy phụ lẫn thu hồi nó.
        let corrupt = record(
            f.primary,
            vec![
                entry(f.primary, DeviceStatus::Active, T0, None),
                entry(f.secondary, DeviceStatus::Revoked, T0, Some(at(10))),
            ],
            2,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Revoke {
                    target_device_id: f.secondary,
                    actor_device_id: Some(f.primary),
                    method: ReauthenticationMethod::VaultPassword,
                    was_primary: false,
                },
                outcome: DeviceRecordedOutcome::Revoked,
                recorded_at: at(10),
                resulting_primary_device_id: f.primary,
            },
        );
        assert_eq!(
            rehydrate_record(&f, corrupt).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Đối chứng hợp lệ: begin + đăng ký rồi thu hồi thật
        // (generation 4, hiệu 2) dựng lại được.
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        assert_eq!(aggregate.generation(), 4);
        rehydrate_record(&f, aggregate.to_record()).unwrap();

        // Ca 2: generation 2 (và cả generation 3, hiệu 1 < 2), thao
        // tác cuối chuyển máy chính từ bản sao lưu: thiếu thu hồi
        // máy chính bắt buộc trước đó.
        for generation in [2, 3] {
            let corrupt = record(
                f.secondary,
                vec![
                    entry(f.primary, DeviceStatus::Revoked, T0, Some(at(10))),
                    entry(f.secondary, DeviceStatus::Active, T0, None),
                ],
                generation,
                DeviceLastOperation {
                    id: DeviceOperationId::new(),
                    fingerprint: DeviceOperationFingerprint::Promote {
                        from_device_id: f.primary,
                        to_device_id: f.secondary,
                        path: PrimaryTransferPath::BackupRestore,
                        vault_snapshot_id: VaultSnapshotId::new(),
                        actor_device_id: None,
                        method: ReauthenticationMethod::RecoveryKey,
                        snapshot_sequence: Some(1),
                        begin_operation_id: Some(backup_begin_op()),
                        complete_operation_id: Some(backup_complete_op()),
                        manifest_digest: Some([7; 32]),
                        restore_completed_at: Some(at(10)),
                        latest_complete_sequence: Some(1),
                        writing_present: Some(false),
                        newer_complete_all_unusable: Some(true),
                    },
                    outcome: DeviceRecordedOutcome::Promoted,
                    recorded_at: at(10),
                    resulting_primary_device_id: f.secondary,
                },
            );
            assert_eq!(
                rehydrate_record(&f, corrupt).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        }
        // Đối chứng hợp lệ: đăng ký, thu hồi máy chính, khôi phục
        // sao lưu thật (generation 5, hiệu 3) dựng lại được.
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(30),
                ),
                policy(),
                at(30),
            )
            .unwrap();
        assert_eq!(aggregate.generation(), 5);
        rehydrate_record(&f, aggregate.to_record()).unwrap();

        // Chuyển trực tiếp cũng đòi hiệu ít nhất 1: generation 2
        // thao tác cuối chuyển trực tiếp là hỏng, chuyển thật sau
        // begin + đăng ký (generation 4, hiệu 2) hợp lệ.
        let corrupt = record(
            f.secondary,
            vec![
                entry(f.primary, DeviceStatus::Active, T0, None),
                entry(f.secondary, DeviceStatus::Active, T0, None),
            ],
            2,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Promote {
                    from_device_id: f.primary,
                    to_device_id: f.secondary,
                    path: PrimaryTransferPath::DirectTransfer,
                    vault_snapshot_id: VaultSnapshotId::new(),
                    actor_device_id: Some(f.primary),
                    method: ReauthenticationMethod::VaultPassword,
                    snapshot_sequence: None,
                    begin_operation_id: None,
                    complete_operation_id: None,
                    manifest_digest: None,
                    restore_completed_at: None,
                    latest_complete_sequence: None,
                    writing_present: None,
                    newer_complete_all_unusable: None,
                },
                outcome: DeviceRecordedOutcome::Promoted,
                recorded_at: at(10),
                resulting_primary_device_id: f.secondary,
            },
        );
        assert_eq!(
            rehydrate_record(&f, corrupt).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        rehydrate_record(&f, aggregate.to_record()).unwrap();

        // Ca 3: generation 2, thao tác cuối đăng ký nhưng không mục
        // nào đăng ký đúng mốc tạo (thiếu thiết bị genesis).
        let corrupt = record(
            f.primary,
            vec![
                entry(f.primary, DeviceStatus::Active, at(5), None),
                entry(f.secondary, DeviceStatus::Active, at(10), None),
            ],
            2,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Enroll {
                    candidate_device_id: f.secondary,
                    pending_id: pending_id_for(f.secondary),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.primary),
                    reauth_method: Some(ReauthenticationMethod::VaultPassword),
                },
                outcome: DeviceRecordedOutcome::Enrolled,
                recorded_at: at(10),
                resulting_primary_device_id: f.primary,
            },
        );
        assert_eq!(
            rehydrate_record(&f, corrupt).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Đối chứng hợp lệ: cùng hình dạng nhưng máy chính đăng ký
        // đúng mốc tạo (genesis), đủ begin + đăng ký
        // (generation 3) và slot tiêu hao exact, dựng lại được.
        let mut valid = record(
            f.primary,
            vec![
                entry(f.primary, DeviceStatus::Active, T0, None),
                entry(f.secondary, DeviceStatus::Active, at(10), None),
            ],
            3,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Enroll {
                    candidate_device_id: f.secondary,
                    pending_id: pending_id_for(f.secondary),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.primary),
                    reauth_method: Some(ReauthenticationMethod::VaultPassword),
                },
                outcome: DeviceRecordedOutcome::Enrolled,
                recorded_at: at(10),
                resulting_primary_device_id: f.primary,
            },
        );
        valid.generation = 3;
        valid.pending_device = Some(consumed_slot(f.secondary, at(10)));
        rehydrate_record(&f, valid).unwrap();
    }

    #[test]
    fn rehydrate_corrupt_generation_floor_revoked_count_plus_min_promotes() {
        let f = fx();
        // Bản ghi tay mọi trục khác nhất quán, để chỉ sàn
        // `generation - device_count >= revoked_count + min_promotes`
        // làm bản ghi hỏng (`min_promotes` = 1 khi thao tác cuối là
        // chuyển máy chính hoặc máy chính non-genesis, không cộng 2
        // khi cả hai cùng đúng). Builder gắn slot `Pending` ứng
        // viên lạ tạo tại at(10) và cộng `device_count` vào
        // `generation` truyền vào, đúng sàn begin của slot đó, để
        // sàn slot không che sàn đang kiểm. Đối chứng hợp lệ dựng
        // lịch sử thật qua API.
        let record = |primary_device_id: DeviceId,
                      mut devices: Vec<DeviceEntry>,
                      generation: u64,
                      last_operation: DeviceLastOperation| {
            let device_count = u64::try_from(devices.len()).unwrap();
            devices.sort_by_key(|entry| entry.device_id);
            AccountDeviceRegistryRecord {
                account_id: f.account,
                primary_device_id,
                devices,
                pending_device: Some(PendingDeviceEnrollment {
                    pending_id: pending_id_for(f.stranger),
                    candidate_device_id: f.stranger,
                    binding: pending_binding(),
                    status: PendingDeviceStatus::Pending,
                    created_at: at(10),
                    expires_at: at(910),
                    terminal_at: None,
                    cancelled_by_device_id: None,
                }),
                pending_begin_history: vec![at(10)],
                generation: generation + device_count,
                created_at: T0,
                last_event_at: at(10),
                last_operation: Some(last_operation),
            }
        };
        let entry = |device_id: DeviceId,
                     status: DeviceStatus,
                     enrolled_at: UnixSeconds,
                     revoked_at: Option<UnixSeconds>| DeviceEntry {
            device_id,
            status,
            enrolled_at,
            revoked_at,
        };
        let enroll_by = |aggregate: &mut AccountDeviceRegistry,
                         approver: DeviceId,
                         candidate: DeviceId,
                         now: UnixSeconds| {
            let operation = DeviceOperationId::new();
            begin_ok(&f, aggregate, candidate, now);
            let snap = snapshot(&f, aggregate);
            aggregate
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    approval(&f, operation, approver, candidate, now),
                    policy(),
                    now,
                )
                .unwrap();
        };
        let promote_direct =
            |aggregate: &mut AccountDeviceRegistry, destination: DeviceId, now: UnixSeconds| {
                let operation = DeviceOperationId::new();
                let snap = snapshot(&f, aggregate);
                aggregate
                    .promote_primary_internal(
                        operation,
                        destination,
                        &snap,
                        direct_promote(&f, operation, destination, VaultSnapshotId::new(), now),
                        policy(),
                        now,
                    )
                    .unwrap();
            };

        // Ca 1: thao tác cuối đăng ký, máy chính genesis đã thu hồi,
        // generation == device_count (hiệu 0 < revoked 1 + min 0).
        let corrupt = record(
            f.primary,
            vec![
                entry(f.primary, DeviceStatus::Revoked, T0, Some(at(5))),
                entry(f.secondary, DeviceStatus::Active, at(5), None),
                entry(f.third, DeviceStatus::Active, at(10), None),
            ],
            3,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Enroll {
                    candidate_device_id: f.third,
                    pending_id: pending_id_for(f.third),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.secondary),
                    reauth_method: Some(ReauthenticationMethod::VaultPassword),
                },
                outcome: DeviceRecordedOutcome::Enrolled,
                recorded_at: at(10),
                resulting_primary_device_id: f.primary,
            },
        );
        assert_eq!(
            rehydrate_record(&f, corrupt).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Đối chứng: đăng ký phụ, thu hồi máy chính, đăng ký tiếp
        // thật (generation 6, 3 mục, hiệu 3) dựng lại được.
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        // Máy chính đã thu hồi: đăng ký tiếp đi đường khóa khôi phục.
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.third, at(30));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        assert_eq!(aggregate.generation(), 6);
        assert_eq!(aggregate.devices().len(), 3);
        rehydrate_record(&f, aggregate.to_record()).unwrap();

        // Ca 2: thao tác cuối đăng ký, máy phụ đã thu hồi,
        // generation == device_count (hiệu 0 < revoked 1 + min 0).
        let corrupt = record(
            f.primary,
            vec![
                entry(f.primary, DeviceStatus::Active, T0, None),
                entry(f.secondary, DeviceStatus::Revoked, at(5), Some(at(9))),
                entry(f.third, DeviceStatus::Active, at(10), None),
            ],
            3,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Enroll {
                    candidate_device_id: f.third,
                    pending_id: pending_id_for(f.third),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.primary),
                    reauth_method: Some(ReauthenticationMethod::VaultPassword),
                },
                outcome: DeviceRecordedOutcome::Enrolled,
                recorded_at: at(10),
                resulting_primary_device_id: f.primary,
            },
        );
        assert_eq!(
            rehydrate_record(&f, corrupt).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Đối chứng: đăng ký phụ, thu hồi phụ, đăng ký tiếp thật
        // (generation 6, 3 mục, hiệu 3) dựng lại được.
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        enroll_by(&mut aggregate, f.primary, f.third, at(30));
        assert_eq!(aggregate.generation(), 6);
        assert_eq!(aggregate.devices().len(), 3);
        rehydrate_record(&f, aggregate.to_record()).unwrap();

        // Ca 3: thao tác cuối đăng ký, máy chính non-genesis
        // (`enrolled_at > created_at`), generation == device_count
        // (hiệu 0 < revoked 0 + min 1).
        let corrupt = record(
            f.secondary,
            vec![
                entry(f.primary, DeviceStatus::Active, T0, None),
                entry(f.secondary, DeviceStatus::Active, at(5), None),
                entry(f.third, DeviceStatus::Active, at(10), None),
            ],
            3,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Enroll {
                    candidate_device_id: f.third,
                    pending_id: pending_id_for(f.third),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.secondary),
                    reauth_method: Some(ReauthenticationMethod::VaultPassword),
                },
                outcome: DeviceRecordedOutcome::Enrolled,
                recorded_at: at(10),
                resulting_primary_device_id: f.secondary,
            },
        );
        assert_eq!(
            rehydrate_record(&f, corrupt).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Đối chứng: đăng ký phụ, chuyển trực tiếp lên máy chính,
        // đăng ký tiếp thật (generation 6, 3 mục, hiệu 3) dựng lại
        // được.
        let mut aggregate = with_secondary(&f);
        promote_direct(&mut aggregate, f.secondary, at(20));
        enroll_by(&mut aggregate, f.secondary, f.third, at(30));
        assert_eq!(aggregate.generation(), 6);
        assert_eq!(aggregate.devices().len(), 3);
        rehydrate_record(&f, aggregate.to_record()).unwrap();

        // Ca 4: thao tác cuối thu hồi máy chính non-genesis, hiệu 1
        // < revoked 1 + min 1 (thiếu một trong hai thao tác: chuyển
        // lên máy chính và thu hồi nó).
        let corrupt = record(
            f.secondary,
            vec![
                entry(f.primary, DeviceStatus::Active, T0, None),
                entry(f.secondary, DeviceStatus::Revoked, at(5), Some(at(10))),
                entry(f.third, DeviceStatus::Active, at(5), None),
            ],
            4,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Revoke {
                    target_device_id: f.secondary,
                    actor_device_id: Some(f.third),
                    method: ReauthenticationMethod::VaultPassword,
                    was_primary: true,
                },
                outcome: DeviceRecordedOutcome::Revoked,
                recorded_at: at(10),
                resulting_primary_device_id: f.secondary,
            },
        );
        assert_eq!(
            rehydrate_record(&f, corrupt).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Đối chứng: đăng ký hai phụ, chuyển trực tiếp, thu hồi máy
        // chính non-genesis thật (generation 7, 3 mục, hiệu 4) dựng
        // lại được.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        promote_direct(&mut aggregate, f.secondary, at(30));
        revoke_ok(&f, &mut aggregate, f.third, f.secondary, at(40));
        assert_eq!(aggregate.generation(), 7);
        assert_eq!(aggregate.devices().len(), 3);
        rehydrate_record(&f, aggregate.to_record()).unwrap();

        // Ca 5: thao tác cuối chuyển trực tiếp cộng một thiết bị
        // khác đã thu hồi, hiệu 1 < revoked 1 + min 1.
        let corrupt = record(
            f.secondary,
            vec![
                entry(f.primary, DeviceStatus::Active, T0, None),
                entry(f.secondary, DeviceStatus::Active, at(5), None),
                entry(f.third, DeviceStatus::Revoked, at(5), Some(at(9))),
            ],
            4,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Promote {
                    from_device_id: f.primary,
                    to_device_id: f.secondary,
                    path: PrimaryTransferPath::DirectTransfer,
                    vault_snapshot_id: VaultSnapshotId::new(),
                    actor_device_id: Some(f.primary),
                    method: ReauthenticationMethod::VaultPassword,
                    snapshot_sequence: None,
                    begin_operation_id: None,
                    complete_operation_id: None,
                    manifest_digest: None,
                    restore_completed_at: None,
                    latest_complete_sequence: None,
                    writing_present: None,
                    newer_complete_all_unusable: None,
                },
                outcome: DeviceRecordedOutcome::Promoted,
                recorded_at: at(10),
                resulting_primary_device_id: f.secondary,
            },
        );
        assert_eq!(
            rehydrate_record(&f, corrupt).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Đối chứng: đăng ký hai phụ, thu hồi một phụ, chuyển trực
        // tiếp thật (generation 7, 3 mục, hiệu 4) dựng lại được —
        // cũng khóa `min_promotes` không cộng 2 dù thao tác cuối là
        // chuyển máy chính và máy chính mới non-genesis.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(30));
        promote_direct(&mut aggregate, f.secondary, at(40));
        assert_eq!(aggregate.generation(), 7);
        assert_eq!(aggregate.devices().len(), 3);
        rehydrate_record(&f, aggregate.to_record()).unwrap();

        // Ca 6: thao tác cuối khôi phục sao lưu, nguồn đã thu hồi
        // cộng một thiết bị khác đã thu hồi, hiệu 2 < revoked 2 +
        // min 1.
        let corrupt = record(
            f.secondary,
            vec![
                entry(f.primary, DeviceStatus::Revoked, T0, Some(at(5))),
                entry(f.secondary, DeviceStatus::Active, at(5), None),
                entry(f.third, DeviceStatus::Revoked, at(5), Some(at(9))),
            ],
            5,
            DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Promote {
                    from_device_id: f.primary,
                    to_device_id: f.secondary,
                    path: PrimaryTransferPath::BackupRestore,
                    vault_snapshot_id: VaultSnapshotId::new(),
                    actor_device_id: None,
                    method: ReauthenticationMethod::RecoveryKey,
                    snapshot_sequence: Some(1),
                    begin_operation_id: Some(backup_begin_op()),
                    complete_operation_id: Some(backup_complete_op()),
                    manifest_digest: Some([7; 32]),
                    restore_completed_at: Some(at(10)),
                    latest_complete_sequence: Some(1),
                    writing_present: Some(false),
                    newer_complete_all_unusable: Some(true),
                },
                outcome: DeviceRecordedOutcome::Promoted,
                recorded_at: at(10),
                resulting_primary_device_id: f.secondary,
            },
        );
        assert_eq!(
            rehydrate_record(&f, corrupt).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Đối chứng chuẩn: đăng ký phụ, thu hồi máy chính, khôi phục
        // sao lưu thật (generation 5, 2 mục, hiệu 3) dựng lại được.
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(30),
                ),
                policy(),
                at(30),
            )
            .unwrap();
        assert_eq!(aggregate.generation(), 5);
        assert_eq!(aggregate.devices().len(), 2);
        rehydrate_record(&f, aggregate.to_record()).unwrap();
        // Đối chứng cùng hình dạng ca 6 với hiệu đủ: thêm một phụ bị
        // thu hồi trước khôi phục sao lưu thật (generation 8, 3 mục,
        // hiệu 5) dựng lại được.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(30));
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(40));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(50),
                ),
                policy(),
                at(50),
            )
            .unwrap();
        assert_eq!(aggregate.generation(), 8);
        assert_eq!(aggregate.devices().len(), 3);
        rehydrate_record(&f, aggregate.to_record()).unwrap();
    }

    #[test]
    fn poc_otp_passkey_have_no_enrollment_evidence_type() {
        // PoC theo kiểu: tập bằng chứng đăng ký đóng đúng hai biến
        // thể; thêm biến thể OTP/passkey sẽ vỡ match exhaustive này
        // và doctest compile-fail ở doc module. Phiên chỉ-OTP là
        // trust_state(None) = Untrusted (kiểm ở trust_state_five_states)
        // và không có đường nào từ đó tới enroll_device.
        fn method_name(evidence: &EnrollmentEvidence) -> &'static str {
            match evidence {
                EnrollmentEvidence::PrimaryDeviceApproval { .. } => "primary_device_approval",
                EnrollmentEvidence::RecoveryKey(_) => "recovery_key",
            }
        }
        fn path_name(evidence: &InternalPromotionEvidence) -> &'static str {
            match evidence {
                InternalPromotionEvidence::CompletedDirectTransfer { .. } => "direct",
                InternalPromotionEvidence::BackupRestore { .. } => "backup",
                InternalPromotionEvidence::ExactRetry { .. } => "exact_retry",
            }
        }
        let f = fx();
        let operation = DeviceOperationId::new();
        assert_eq!(
            method_name(&approval(&f, operation, f.primary, f.secondary, at(10))),
            "primary_device_approval"
        );
        assert_eq!(
            method_name(&recovery_enroll(&f, operation, f.secondary, at(10))),
            "recovery_key"
        );
        assert_eq!(
            path_name(&direct_promote(
                &f,
                operation,
                f.secondary,
                VaultSnapshotId::new(),
                at(10)
            )),
            "direct"
        );
        // Khẳng định khóa khôi phục đăng ký và chuyển máy chính là
        // hai kiểu riêng: không gán lẫn được, khóa bằng doctest
        // compile-fail ở doc module, nên bằng chứng đăng ký không
        // transplant sang chuyển máy chính.
    }

    #[test]
    fn public_code_generic_and_debug_redacted() {
        let f = fx();
        let aggregate = with_secondary(&f);
        for error in [
            DeviceRegistryError::InvalidPolicy,
            DeviceRegistryError::ClockRollback,
            DeviceRegistryError::OperationConflict,
            DeviceRegistryError::SnapshotMismatch,
            DeviceRegistryError::AccountNotActive,
            DeviceRegistryError::AccountStateUnknown,
            DeviceRegistryError::RestrictionUnknown,
            DeviceRegistryError::AccountRestricted,
            DeviceRegistryError::CandidateAlreadyRegistered,
            DeviceRegistryError::ApproverNotTrusted,
            DeviceRegistryError::AssertionMismatch,
            DeviceRegistryError::AssertionWindowTooLong,
            DeviceRegistryError::AssertionOutsideValidityWindow,
            DeviceRegistryError::GrantMismatch,
            DeviceRegistryError::ObligationsMismatch,
            DeviceRegistryError::GrantMethodNotAllowed,
            DeviceRegistryError::GrantWindowTooLong,
            DeviceRegistryError::GrantOutsideValidityWindow,
            DeviceRegistryError::ReceiptMismatch,
            DeviceRegistryError::ExactRetryNotAllowed,
            DeviceRegistryError::ExactRetryRequired,
            DeviceRegistryError::ActorNotTrusted,
            DeviceRegistryError::SelfRevocationNotAllowed,
            DeviceRegistryError::TargetUnknown,
            DeviceRegistryError::TargetAlreadyRevoked,
            DeviceRegistryError::DestinationUnknown,
            DeviceRegistryError::DestinationRevoked,
            DeviceRegistryError::DestinationIsPrimary,
            DeviceRegistryError::PrimaryStillActive,
            DeviceRegistryError::PrimaryNotActive,
            DeviceRegistryError::PendingAlreadyExists,
            DeviceRegistryError::PendingNotFound,
            DeviceRegistryError::PendingBindingMismatch,
            DeviceRegistryError::PendingAlreadyCancelled,
            DeviceRegistryError::PendingAlreadyConsumed,
            DeviceRegistryError::PendingExpired,
            DeviceRegistryError::PendingCancelNotAllowed,
            DeviceRegistryError::Overflow,
            DeviceRegistryError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "device_registry.not_available");
            assert_eq!(error.to_string(), "device registry not available");
            assert_eq!(format!("{error:?}"), "DeviceRegistryError(..)");
        }
        let primary = f.primary.to_string();
        let secondary = f.secondary.to_string();
        for rendered in [
            format!("{aggregate:?}"),
            format!("{:?}", aggregate.to_record()),
            format!("{:?}", snapshot(&f, &aggregate)),
            format!("{:?}", aggregate.devices()[0]),
            format!("{:?}", aggregate.last_operation().unwrap()),
            format!(
                "{:?}",
                approval(&f, DeviceOperationId::new(), f.primary, f.secondary, at(20))
            ),
            format!(
                "{:?}",
                direct_promote(
                    &f,
                    DeviceOperationId::new(),
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(20)
                )
            ),
        ] {
            assert!(
                !rendered.contains(&primary),
                "leaked primary id: {rendered}"
            );
            assert!(
                !rendered.contains(&secondary),
                "leaked secondary id: {rendered}"
            );
        }
    }
    #[test]
    fn pending_device_happy_consume_once_exact_fingerprint_platform_ac28() {
        // AC-28 phía domain: pending 15 phút gắn exact ứng viên +
        // digest fingerprint/nền tảng, đăng ký phê duyệt máy chính
        // tiêu hao đúng một lần; ứng viên pending chưa tin cậy.
        let f = fx();
        let mut aggregate = agg(&f);
        let pending_id = PendingDeviceEnrollmentId::new();
        let binding = pending_binding();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(f.account, pending_id, f.secondary, binding, at(10)),
                policy(),
                at(10),
            ),
            Ok(PendingDeviceOutcome::PendingCreated { .. })
        ));
        assert_eq!(aggregate.generation(), 2);
        assert_eq!(aggregate.last_event_at(), at(10));
        assert_eq!(aggregate.last_operation(), None);
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(slot.pending_id, pending_id);
        assert_eq!(slot.candidate_device_id, f.secondary);
        assert_eq!(slot.binding, binding);
        assert_eq!(slot.status, PendingDeviceStatus::Pending);
        assert_eq!(slot.created_at, at(10));
        assert_eq!(slot.expires_at, at(910));
        assert_eq!(slot.terminal_at, None);
        assert_eq!(slot.cancelled_by_device_id, None);
        // Nửa mở `[created_at, expires_at)`: trước mốc tạo chưa
        // active, đúng mốc tạo và giây cuối còn hạn thì active,
        // đúng hạn hết hạn.
        assert_eq!(aggregate.active_pending_device(at(9)), None);
        assert_eq!(aggregate.active_pending_device(at(10)), Some(slot));
        assert_eq!(aggregate.active_pending_device(at(909)), Some(slot));
        assert_eq!(aggregate.active_pending_device(at(910)), None);
        assert_eq!(
            aggregate.trust_state(Some(f.secondary)),
            DeviceTrustState::Unknown
        );
        // Đăng ký khớp exact định danh/ứng viên/digest: tiêu hao
        // pending nguyên tử cùng thiết bị phụ + thao tác đã ghi.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    f.secondary,
                    pending_id,
                    binding,
                    at(20),
                    at(320),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(20),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(slot.status, PendingDeviceStatus::Consumed);
        assert_eq!(slot.terminal_at, Some(at(20)));
        assert_eq!(slot.cancelled_by_device_id, None);
        assert_eq!(aggregate.active_pending_device(at(20)), None);
        assert_eq!(aggregate.generation(), 3);
        assert_eq!(
            aggregate.trust_state(Some(f.secondary)),
            DeviceTrustState::TrustedSecondary
        );
        // Dùng một lần: begin lại cùng định danh exact đã tiêu hao
        // bị từ chối, hủy sau tiêu hao bị từ chối, đăng ký ứng viên
        // khác bằng trục pending đã tiêu hao lệch gắn kết.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(f.account, pending_id, f.secondary, binding, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::PendingAlreadyConsumed)
        );
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id, f.primary, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::PendingAlreadyConsumed)
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    f.third,
                    pending_id,
                    binding,
                    at(30),
                    at(330),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::PendingBindingMismatch)
        );
        assert_eq!(aggregate.generation(), 3);
        rehydrate_record(&f, aggregate.to_record()).unwrap();
    }

    #[test]
    fn pending_device_ttl_899_ok_900_expired_then_replace() {
        let f = fx();
        // 899 giây sau begin: còn hạn nửa mở, đăng ký được.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(909)),
                policy(),
                at(909),
            )
            .unwrap();
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
        // Đúng 900 giây: hết hạn, đăng ký bị từ chối không tiêu
        // hao/mutate; begin lại cùng định danh exact là
        // PendingExpired, begin định danh mới thay slot hết hạn.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let generation = aggregate.generation();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(910)),
                policy(),
                at(910),
            ),
            Err(DeviceRegistryError::PendingExpired)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        assert_eq!(aggregate.active_pending_device(at(910)), None);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(910),
                ),
                policy(),
                at(910),
            ),
            Err(DeviceRegistryError::PendingExpired)
        );
        let replacement = PendingDeviceEnrollmentId::new();
        assert!(matches!(
            begin_axes(
                &f,
                &mut aggregate,
                replacement,
                f.secondary,
                pending_binding(),
                at(910),
            ),
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(slot.pending_id, replacement);
        assert_eq!(slot.created_at, at(910));
        assert_eq!(slot.expires_at, at(1810));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    f.secondary,
                    replacement,
                    pending_binding(),
                    at(920),
                    at(1220),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(920),
            )
            .unwrap();
    }

    #[test]
    fn pending_device_one_active_no_replace_exact_retry_no_extend_conflict_axes() {
        let f = fx();
        let mut aggregate = agg(&f);
        let pending_id = PendingDeviceEnrollmentId::new();
        begin_axes(
            &f,
            &mut aggregate,
            pending_id,
            f.secondary,
            pending_binding(),
            at(10),
        );
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        // Khác định danh khi slot còn hạn: không ghi đè, kể cả cùng
        // ứng viên hay ứng viên khác.
        for candidate in [f.secondary, f.third] {
            assert_eq!(
                aggregate.begin_pending_device(
                    &snap,
                    begin_assertion(
                        f.account,
                        PendingDeviceEnrollmentId::new(),
                        candidate,
                        pending_binding(),
                        at(20),
                    ),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::PendingAlreadyExists)
            );
        }
        // Thử lại exact: AlreadyPending, không gia hạn/generation.
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id,
                    f.secondary,
                    pending_binding(),
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Ok(PendingDeviceOutcome::AlreadyPending)
        );
        assert_eq!(aggregate.pending_device().unwrap().expires_at, at(910));
        // Cùng định danh khác trục: xung đột (ứng viên, digest
        // fingerprint, digest nền tảng).
        for (candidate, binding) in [
            (f.third, pending_binding()),
            (
                f.secondary,
                PendingDeviceBinding {
                    fingerprint_digest: [9; 32],
                    ..pending_binding()
                },
            ),
            (
                f.secondary,
                PendingDeviceBinding {
                    platform_digest: [10; 32],
                    ..pending_binding()
                },
            ),
        ] {
            assert_eq!(
                aggregate.begin_pending_device(
                    &snap,
                    begin_assertion(f.account, pending_id, candidate, binding, at(20)),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::OperationConflict)
            );
        }
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.last_event_at(), at(10));
        assert_eq!(
            aggregate.pending_device().unwrap().candidate_device_id,
            f.secondary
        );
    }

    #[test]
    fn pending_device_mismatch_each_axis_no_consume_then_primary_cancel() {
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        // Lệch định danh pending / digest fingerprint / digest nền
        // tảng / ứng viên: từ chối không tiêu hao pending.
        let cases = [
            (
                f.secondary,
                PendingDeviceEnrollmentId::new(),
                pending_binding(),
            ),
            (
                f.secondary,
                pending_id_for(f.secondary),
                PendingDeviceBinding {
                    fingerprint_digest: [9; 32],
                    ..pending_binding()
                },
            ),
            (
                f.secondary,
                pending_id_for(f.secondary),
                PendingDeviceBinding {
                    platform_digest: [10; 32],
                    ..pending_binding()
                },
            ),
            (f.third, pending_id_for(f.secondary), pending_binding()),
        ];
        for (candidate, pending_id, binding) in cases {
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    candidate,
                    &snap,
                    approval_axes_pending(
                        &f,
                        f.account,
                        operation,
                        f.primary,
                        candidate,
                        pending_id,
                        binding,
                        at(20),
                        at(320),
                        ReauthenticationMethod::VaultPassword,
                    ),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::PendingBindingMismatch)
            );
        }
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        // Mismatch không tự hủy: máy chính hủy tường minh, đăng ký
        // exact sau hủy bị từ chối PendingAlreadyCancelled.
        assert!(matches!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(30),),
                policy(),
                at(30),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled { .. })
        ));
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(slot.status, PendingDeviceStatus::Cancelled);
        assert_eq!(slot.terminal_at, Some(at(30)));
        assert_eq!(slot.cancelled_by_device_id, Some(f.primary));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::PendingAlreadyCancelled)
        );
        // Begin lại cùng định danh exact đã hủy: định danh không
        // tái dùng; định danh mới thay slot terminal được.
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(40),
                ),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::PendingAlreadyCancelled)
        );
        assert!(matches!(
            begin_axes(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                f.secondary,
                pending_binding(),
                at(40),
            ),
            PendingDeviceOutcome::PendingCreated { .. }
        ));
    }

    #[test]
    fn pending_device_enroll_invalid_binding_assertion_mismatch_before_window_and_slot() {
        let f = fx();
        // Digest 0 (fingerprint/nền tảng) và phiên bản lạ ở bằng
        // chứng đăng ký là lệch gắn kết khẳng định, như begin:
        // báo trước cửa sổ khẳng định và trước kiểm slot pending,
        // không mutate/không tiêu hao pending.
        for binding in [
            PendingDeviceBinding {
                fingerprint_digest: [0; 32],
                ..pending_binding()
            },
            PendingDeviceBinding {
                platform_digest: [0; 32],
                ..pending_binding()
            },
            PendingDeviceBinding {
                digest_version: 2,
                ..pending_binding()
            },
            PendingDeviceBinding {
                digest_version: 0,
                ..pending_binding()
            },
        ] {
            // Chưa có slot pending: vẫn AssertionMismatch, không
            // phải PendingNotFound/PendingBindingMismatch.
            let mut aggregate = agg(&f);
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    approval_axes_pending(
                        &f,
                        f.account,
                        operation,
                        f.primary,
                        f.secondary,
                        pending_id_for(f.secondary),
                        binding,
                        at(10),
                        at(310),
                        ReauthenticationMethod::VaultPassword,
                    ),
                    policy(),
                    at(10),
                ),
                Err(DeviceRegistryError::AssertionMismatch)
            );
            assert_eq!(aggregate.generation(), 1);
            assert_eq!(aggregate.pending_device(), None);
            // Có slot pending khớp định danh/ứng viên và cửa sổ
            // khẳng định cũng quá dài: gắn kết digest vẫn báo
            // trước cửa sổ và trước kiểm slot.
            let mut aggregate = agg(&f);
            begin_ok(&f, &mut aggregate, f.secondary, at(10));
            let generation = aggregate.generation();
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    approval_axes_pending(
                        &f,
                        f.account,
                        operation,
                        f.primary,
                        f.secondary,
                        pending_id_for(f.secondary),
                        binding,
                        at(20),
                        at(20 + CAP + 1),
                        ReauthenticationMethod::VaultPassword,
                    ),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::AssertionMismatch)
            );
            assert_eq!(aggregate.generation(), generation);
            assert_eq!(
                aggregate.pending_device().unwrap().status,
                PendingDeviceStatus::Pending
            );
            // Đường khóa khôi phục cùng gắn kết digest.
            let operation = DeviceOperationId::new();
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    recovery_enroll_axes(
                        &f,
                        operation,
                        f.secondary,
                        pending_id_for(f.secondary),
                        binding,
                        at(20),
                    ),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::AssertionMismatch)
            );
            assert_eq!(aggregate.generation(), generation);
        }
    }

    #[test]
    fn pending_device_cancel_actors_retry_consumed_expired_restriction() {
        let f = fx();
        // Máy phụ/lạ không hủy được; ứng viên tự hủy được; thử lại
        // exact cùng actor AlreadyApplied; actor khác sau hủy là
        // PendingAlreadyCancelled.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        for actor in [f.secondary, f.stranger] {
            assert_eq!(
                aggregate.cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(f.third), actor, at(30)),
                    policy(),
                    at(30),
                ),
                Err(DeviceRegistryError::PendingCancelNotAllowed)
            );
        }
        assert_eq!(aggregate.generation(), generation);
        assert!(matches!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.third, at(30)),
                policy(),
                at(30),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled { .. })
        ));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.third, at(40)),
                policy(),
                at(40),
            ),
            Ok(PendingDeviceOutcome::AlreadyApplied)
        );
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::PendingAlreadyCancelled)
        );
        assert_eq!(aggregate.generation(), generation);
        // Không slot / sai định danh: PendingNotFound. Hết hạn:
        // PendingExpired, slot không mutate.
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.primary,
                    at(10),
                ),
                policy(),
                at(10),
            ),
            Err(DeviceRegistryError::PendingNotFound)
        );
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.primary,
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::PendingNotFound)
        );
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(910),),
                policy(),
                at(910),
            ),
            Err(DeviceRegistryError::PendingExpired)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        // Hạn chế chờ đổi email: hủy pending được phép (phòng thủ),
        // begin bị chặn; tài khoản khác/cửa sổ cũ bị chặn gắn kết.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let restricted = snapshot_with(
            &f,
            &aggregate,
            AccountState::Active,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        assert_eq!(
            aggregate.begin_pending_device(
                &restricted,
                begin_assertion(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.third,
                    pending_binding(),
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(
            aggregate.cancel_pending_device(
                &restricted,
                cancel_assertion(
                    f.other_account,
                    pending_id_for(f.secondary),
                    f.primary,
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AssertionMismatch)
        );
        assert!(matches!(
            aggregate.cancel_pending_device(
                &restricted,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(20),),
                policy(),
                at(20),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled { .. })
        ));
        // Máy chính đã thu hồi không hủy được (không còn Active,
        // không phải ứng viên); ứng viên vẫn tự hủy được.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(20));
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(30));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::PendingCancelNotAllowed)
        );
        assert!(matches!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.third, at(40)),
                policy(),
                at(40),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled { .. })
        ));
    }

    #[test]
    fn pending_device_recovery_requires_and_consumes_primary_revoked() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        // Chưa begin pending cho ứng viên: khóa khôi phục bị chặn
        // (slot còn là pending đã tiêu hao của máy phụ, lệch trục).
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::PendingBindingMismatch)
        );
        // Begin không đòi máy chính Active; khóa khôi phục lệch
        // digest không tiêu hao, khớp exact thì tiêu hao.
        begin_ok(&f, &mut aggregate, f.third, at(30));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll_axes(
                    &f,
                    operation,
                    f.third,
                    pending_id_for(f.third),
                    PendingDeviceBinding {
                        fingerprint_digest: [9; 32],
                        ..pending_binding()
                    },
                    at(40),
                ),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::PendingBindingMismatch)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let operation = DeviceOperationId::new();
        aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
        assert_eq!(
            aggregate.trust_state(Some(f.third)),
            DeviceTrustState::TrustedSecondary
        );
        // Đường phê duyệt không pending cũng PendingNotFound.
        let mut aggregate = agg(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(10)),
                policy(),
                at(10),
            ),
            Err(DeviceRegistryError::PendingNotFound)
        );
    }

    #[test]
    fn pending_device_begin_gates_snapshot_restriction_candidate_window_transplant() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        let begin = |aggregate: &mut AccountDeviceRegistry,
                     snapshot: &DeviceRegistrySnapshot,
                     assertion: VerifiedPendingDeviceRequestAssertion,
                     policy_value: DeviceRegistryPolicy,
                     now: UnixSeconds| {
            aggregate.begin_pending_device(snapshot, assertion, policy_value, now)
        };
        let fresh = |candidate: DeviceId, observed: UnixSeconds| {
            begin_assertion(
                f.account,
                PendingDeviceEnrollmentId::new(),
                candidate,
                pending_binding(),
                observed,
            )
        };
        // Đồng hồ lùi trước mọi cổng.
        assert_eq!(
            begin(
                &mut aggregate,
                &snap,
                fresh(f.third, at(5)),
                policy(),
                at(5)
            ),
            Err(DeviceRegistryError::ClockRollback)
        );
        // Ảnh chụp lệch tài khoản / con trỏ máy chính.
        for bad_snap in [
            DeviceRegistrySnapshot {
                account_id: f.other_account,
                ..snap
            },
            DeviceRegistrySnapshot {
                primary_device_id: f.secondary,
                ..snap
            },
        ] {
            assert_eq!(
                begin(
                    &mut aggregate,
                    &bad_snap,
                    fresh(f.third, at(20)),
                    policy(),
                    at(20)
                ),
                Err(DeviceRegistryError::SnapshotMismatch)
            );
        }
        // Tài khoản không hoạt động/không rõ, hạn chế không rõ/chờ
        // đổi email đều chặn begin như đăng ký.
        for (state, restriction, expected) in [
            (
                AccountState::Inactive,
                AccountRestriction::None,
                DeviceRegistryError::AccountNotActive,
            ),
            (
                AccountState::Unknown,
                AccountRestriction::None,
                DeviceRegistryError::AccountStateUnknown,
            ),
            (
                AccountState::Active,
                AccountRestriction::Unknown,
                DeviceRegistryError::RestrictionUnknown,
            ),
            (
                AccountState::Active,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                DeviceRegistryError::AccountRestricted,
            ),
        ] {
            let gated = snapshot_with(&f, &aggregate, state, restriction);
            assert_eq!(
                begin(
                    &mut aggregate,
                    &gated,
                    fresh(f.third, at(20)),
                    policy(),
                    at(20)
                ),
                Err(expected)
            );
        }
        // Chính sách hỏng trước gắn kết.
        assert_eq!(
            begin(
                &mut aggregate,
                &snap,
                fresh(f.third, at(20)),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 301,
                },
                at(20),
            ),
            Err(DeviceRegistryError::InvalidPolicy)
        );
        // Transplant tài khoản khác; digest 0 / phiên bản lạ.
        assert_eq!(
            begin(
                &mut aggregate,
                &snap,
                begin_assertion(
                    f.other_account,
                    PendingDeviceEnrollmentId::new(),
                    f.third,
                    pending_binding(),
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AssertionMismatch)
        );
        for binding in [
            PendingDeviceBinding {
                fingerprint_digest: [0; 32],
                ..pending_binding()
            },
            PendingDeviceBinding {
                platform_digest: [0; 32],
                ..pending_binding()
            },
            PendingDeviceBinding {
                digest_version: 2,
                ..pending_binding()
            },
        ] {
            assert_eq!(
                begin(
                    &mut aggregate,
                    &snap,
                    begin_assertion(
                        f.account,
                        PendingDeviceEnrollmentId::new(),
                        f.third,
                        binding,
                        at(20),
                    ),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::AssertionMismatch)
            );
        }
        // Cửa sổ quá dài / quan sát trước mốc sự kiện cuối / tương lai.
        assert_eq!(
            begin(
                &mut aggregate,
                &snap,
                VerifiedPendingDeviceRequestAssertion::from_server_verification(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.third,
                    pending_binding(),
                    at(20),
                    at(20 + CAP + 1),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AssertionWindowTooLong)
        );
        for (observed, now) in [(at(5), at(20)), (at(30), at(20))] {
            assert_eq!(
                begin(
                    &mut aggregate,
                    &snap,
                    fresh(f.third, observed),
                    policy(),
                    now
                ),
                Err(DeviceRegistryError::AssertionOutsideValidityWindow)
            );
        }
        // Ứng viên đã từng có trong sổ: máy chính, máy phụ, đã thu hồi.
        for candidate in [f.primary, f.secondary] {
            assert_eq!(
                begin(
                    &mut aggregate,
                    &snap,
                    fresh(candidate, at(20)),
                    policy(),
                    at(20)
                ),
                Err(DeviceRegistryError::CandidateAlreadyRegistered)
            );
        }
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            begin(
                &mut aggregate,
                &snap,
                fresh(f.secondary, at(30)),
                policy(),
                at(30)
            ),
            Err(DeviceRegistryError::CandidateAlreadyRegistered)
        );
    }

    #[test]
    fn pending_device_rate_rejection_leaves_pending_then_succeeds_warning_once() {
        let f = fx();
        let mut aggregate = agg(&f);
        enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        // Lần 2 trong cửa sổ: cảnh báo đúng một lần, exact-retry
        // không phát lại hiệu ứng/cảnh báo.
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let second_operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let second = aggregate
            .enroll_device(
                second_operation,
                f.third,
                &snap,
                approval(&f, second_operation, f.primary, f.third, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        assert!(matches!(
            second,
            DeviceRegistryOutcome::Enrolled { ref effects } if effects.len() == 4
        ));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                second_operation,
                f.third,
                &snap,
                approval(&f, second_operation, f.primary, f.third, at(25)),
                policy(),
                at(25),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        enroll_ok(&f, &mut aggregate, f.fourth, at(30));
        // Begin không kiểm tần suất; đăng ký chạm trần tần suất bị
        // từ chối không tiêu hao pending, cửa sổ trượt qua mốc cũ
        // nhất thì cùng pending đăng ký được, đếm sau bằng 3 nên
        // không cảnh báo lại.
        begin_ok(&f, &mut aggregate, f.stranger, at(86_400));
        let generation = aggregate.generation();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.stranger,
                &snap,
                approval(&f, operation, f.primary, f.stranger, at(86_400)),
                policy(),
                at(86_400),
            ),
            Err(DeviceRegistryError::EnrollmentRateLimitReached)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .enroll_device(
                operation,
                f.stranger,
                &snap,
                approval(&f, operation, f.primary, f.stranger, at(86_410)),
                policy(),
                at(86_410),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            DeviceRegistryOutcome::Enrolled { ref effects } if effects.len() == 3
        ));
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
    }

    #[test]
    fn pending_device_cap_rejection_leaves_pending_then_succeeds() {
        let f = fx();
        let mut aggregate = agg(&f);
        for index in 0..9_i64 {
            enroll_ok(&f, &mut aggregate, DeviceId::new(), at(10 + index * 86_400));
        }
        let tenth_at = 10 + 8 * 86_400;
        let eleventh = DeviceId::new();
        // Begin không kiểm trần 10/không giữ chỗ; đăng ký chạm trần
        // bị từ chối không tiêu hao pending.
        begin_ok(&f, &mut aggregate, eleventh, at(tenth_at + 86_400));
        let generation = aggregate.generation();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                eleventh,
                &snap,
                approval(&f, operation, f.primary, eleventh, at(tenth_at + 86_400)),
                policy(),
                at(tenth_at + 86_400),
            ),
            Err(DeviceRegistryError::TrustedDeviceLimitReached)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        // Thu hồi một phụ giải phóng trần Active; cùng pending đăng
        // ký được và bị tiêu hao.
        let secondary = aggregate
            .devices()
            .iter()
            .find(|entry| entry.device_id != f.primary)
            .unwrap()
            .device_id;
        revoke_ok(
            &f,
            &mut aggregate,
            f.primary,
            secondary,
            at(tenth_at + 86_410),
        );
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                eleventh,
                &snap,
                approval(&f, operation, f.primary, eleventh, at(tenth_at + 86_420)),
                policy(),
                at(tenth_at + 86_420),
            )
            .unwrap();
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
    }

    #[test]
    fn pending_device_survives_revoke_and_promote_candidate_untrusted() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        begin_ok(&f, &mut aggregate, f.fourth, at(30));
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(
            aggregate.trust_state(Some(f.fourth)),
            DeviceTrustState::Unknown
        );
        // Thu hồi + chuyển máy chính không đụng slot pending.
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(40));
        assert_eq!(aggregate.pending_device(), Some(slot));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(50)),
                policy(),
                at(50),
            )
            .unwrap();
        assert_eq!(aggregate.pending_device(), Some(slot));
        // Máy chính mới phê duyệt đăng ký ứng viên pending còn hạn.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.fourth,
                &snap,
                approval(&f, operation, f.secondary, f.fourth, at(60)),
                policy(),
                at(60),
            )
            .unwrap();
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
    }

    #[test]
    fn pending_device_enroll_retry_exact_conflict_digest_and_pending_id() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        // Exact-retry gồm trục pending: AlreadyApplied.
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        // Cùng định danh thao tác đổi digest hoặc định danh pending:
        // xung đột fingerprint trước mọi cổng khác.
        for (pending_id, binding) in [
            (
                pending_id_for(f.secondary),
                PendingDeviceBinding {
                    fingerprint_digest: [9; 32],
                    ..pending_binding()
                },
            ),
            (
                pending_id_for(f.secondary),
                PendingDeviceBinding {
                    platform_digest: [10; 32],
                    ..pending_binding()
                },
            ),
            (PendingDeviceEnrollmentId::new(), pending_binding()),
        ] {
            assert_eq!(
                aggregate.enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    approval_axes_pending(
                        &f,
                        f.account,
                        operation,
                        f.primary,
                        f.secondary,
                        pending_id,
                        binding,
                        at(20),
                        at(320),
                        ReauthenticationMethod::VaultPassword,
                    ),
                    policy(),
                    at(20),
                ),
                Err(DeviceRegistryError::OperationConflict)
            );
        }
        assert_eq!(aggregate.generation(), generation);
    }

    #[test]
    fn pending_device_rehydrate_matrix_and_genesis_valid() {
        let f = fx();
        let rehydrate = |record: AccountDeviceRegistryRecord| {
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            AccountDeviceRegistry::rehydrate(record, &expected, at(1_000))
        };
        // Genesis không pending; genesis-only begin/hủy hợp lệ dù
        // chưa thao tác cuối; consumed + begin mới sau đăng ký hợp lệ.
        rehydrate(agg(&f).to_record()).unwrap();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let restored = rehydrate(aggregate.to_record()).unwrap();
        assert_eq!(restored.pending_device(), aggregate.pending_device());
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        rehydrate(aggregate.to_record()).unwrap();
        begin_ok(&f, &mut aggregate, f.third, at(20));
        rehydrate(aggregate.to_record()).unwrap();

        // Mỗi trục hỏng một ca, mọi trục khác giữ nguyên bản ghi thật.
        let corrupt = |mutate: &dyn Fn(&mut AccountDeviceRegistryRecord)| {
            let mut aggregate = with_secondary(&f);
            begin_ok(&f, &mut aggregate, f.third, at(20));
            let mut record = aggregate.to_record();
            mutate(&mut record);
            assert_eq!(
                rehydrate(record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        };
        // Digest 0 / phiên bản lạ / hạn lệch TTL / mốc tạo ngoài sổ.
        corrupt(&|record| {
            record
                .pending_device
                .as_mut()
                .unwrap()
                .binding
                .fingerprint_digest = [0; 32];
        });
        corrupt(&|record| {
            record
                .pending_device
                .as_mut()
                .unwrap()
                .binding
                .platform_digest = [0; 32];
        });
        corrupt(&|record| {
            record
                .pending_device
                .as_mut()
                .unwrap()
                .binding
                .digest_version = 2;
        });
        corrupt(&|record| {
            record.pending_device.as_mut().unwrap().expires_at = at(919);
        });
        corrupt(&|record| {
            let pending = record.pending_device.as_mut().unwrap();
            pending.created_at = at(-1);
            pending.expires_at = at(899);
        });
        corrupt(&|record| {
            let pending = record.pending_device.as_mut().unwrap();
            pending.created_at = at(21);
            pending.expires_at = at(921);
        });
        // Pending mang terminal/cancelled_by; ứng viên đã trong sổ.
        corrupt(&|record| {
            record.pending_device.as_mut().unwrap().terminal_at = Some(at(20));
        });
        corrupt(&|record| {
            record
                .pending_device
                .as_mut()
                .unwrap()
                .cancelled_by_device_id = Some(f.primary);
        });
        corrupt(&|record| {
            record.pending_device.as_mut().unwrap().candidate_device_id = f.secondary;
        });
        corrupt(&|record| {
            record.pending_device.as_mut().unwrap().candidate_device_id = f.primary;
        });
        // Cancelled thiếu terminal/cancelled_by, actor lạ, terminal
        // tại đúng hạn, ứng viên đã trong sổ.
        let cancelled = |mutate: &dyn Fn(&mut AccountDeviceRegistryRecord)| {
            let mut aggregate = with_secondary(&f);
            begin_ok(&f, &mut aggregate, f.third, at(20));
            let snap = snapshot(&f, &aggregate);
            aggregate
                .cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(30)),
                    policy(),
                    at(30),
                )
                .unwrap();
            let mut record = aggregate.to_record();
            mutate(&mut record);
            assert_eq!(
                rehydrate(record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        };
        cancelled(&|record| {
            record.pending_device.as_mut().unwrap().terminal_at = None;
        });
        cancelled(&|record| {
            record
                .pending_device
                .as_mut()
                .unwrap()
                .cancelled_by_device_id = None;
        });
        cancelled(&|record| {
            record
                .pending_device
                .as_mut()
                .unwrap()
                .cancelled_by_device_id = Some(f.stranger);
        });
        cancelled(&|record| {
            record.pending_device.as_mut().unwrap().terminal_at = Some(at(920));
        });
        cancelled(&|record| {
            record.pending_device.as_mut().unwrap().candidate_device_id = f.secondary;
        });
        // Consumed: cancelled_by, terminal lệch mốc đăng ký, ứng
        // viên vắng khỏi sổ, terminal tại đúng hạn.
        let consumed = |mutate: &dyn Fn(&mut AccountDeviceRegistryRecord)| {
            let mut record = with_secondary(&f).to_record();
            mutate(&mut record);
            assert_eq!(
                rehydrate(record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        };
        consumed(&|record| {
            record
                .pending_device
                .as_mut()
                .unwrap()
                .cancelled_by_device_id = Some(f.primary);
        });
        consumed(&|record| {
            record.pending_device.as_mut().unwrap().terminal_at = Some(at(11));
        });
        consumed(&|record| {
            record.pending_device.as_mut().unwrap().candidate_device_id = f.third;
        });
        consumed(&|record| {
            let pending = record.pending_device.as_mut().unwrap();
            pending.created_at = at(10);
            pending.expires_at = at(910);
            pending.terminal_at = Some(at(910));
        });
        // Generation 1 có pending; chưa thao tác cuối mà không
        // pending ở generation >= 2; có pending nhưng sổ không
        // genesis-only khi chưa thao tác cuối.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let mut record = aggregate.to_record();
        record.generation = 1;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = agg(&f).to_record();
        record.generation = 2;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = with_secondary(&f).to_record();
        record.last_operation = None;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // last_event lệch max(thao tác cuối, pending): begin sau
        // đăng ký nhưng last_event giữ mốc đăng ký; hủy sau begin
        // nhưng last_event giữ mốc begin.
        corrupt(&|record| {
            record.last_event_at = at(10);
        });
        cancelled(&|record| {
            record.last_event_at = at(20);
        });
        // Thao tác cuối đăng ký cùng pending_id mà slot không
        // Consumed/khớp ứng viên/digest/mốc ghi.
        consumed(&|record| {
            record.pending_device.as_mut().unwrap().status = PendingDeviceStatus::Pending;
            record.pending_device.as_mut().unwrap().terminal_at = None;
        });
        consumed(&|record| {
            record
                .pending_device
                .as_mut()
                .unwrap()
                .binding
                .fingerprint_digest = [9; 32];
        });
        consumed(&|record| {
            if let Some(last) = record.last_operation.as_mut()
                && let DeviceOperationFingerprint::Enroll { binding, .. } = &mut last.fingerprint
            {
                binding.platform_digest = [10; 32];
            }
        });
        consumed(&|record| {
            if let Some(last) = record.last_operation.as_mut()
                && let DeviceOperationFingerprint::Enroll { binding, .. } = &mut last.fingerprint
            {
                binding.digest_version = 2;
            }
        });

        // Lịch sử hợp lệ xen kẽ begin/hủy/đăng ký/thu hồi/chuyển
        // máy chính, thay slot sau terminal/hết hạn: dựng lại
        // được sau mỗi bước, để sàn slot/parity không phá bản
        // ghi thật.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        rehydrate(aggregate.to_record()).unwrap();
        begin_ok(&f, &mut aggregate, f.third, at(30));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.third, at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        rehydrate(aggregate.to_record()).unwrap();
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        rehydrate(aggregate.to_record()).unwrap();
        enroll_ok(&f, &mut aggregate, f.fourth, at(60));
        rehydrate(aggregate.to_record()).unwrap();
        // Thay slot hết hạn khi chưa thao tác cuối: Pending ở
        // generation lẻ và Cancelled ở generation chẵn đều hợp
        // lệ khi slot mới tạo sau khoảng hết hạn 900 giây.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        begin_ok(&f, &mut aggregate, f.third, at(910));
        assert_eq!(aggregate.generation(), 3);
        rehydrate(aggregate.to_record()).unwrap();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(920)),
                policy(),
                at(920),
            )
            .unwrap();
        assert_eq!(aggregate.generation(), 4);
        rehydrate(aggregate.to_record()).unwrap();
        begin_ok(&f, &mut aggregate, f.fourth, at(930));
        rehydrate(aggregate.to_record()).unwrap();
        // Đăng ký rồi begin pending mới cùng giây, hủy cùng giây,
        // begin ứng viên khác rồi đăng ký.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(10));
        rehydrate(aggregate.to_record()).unwrap();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(10)),
                policy(),
                at(10),
            )
            .unwrap();
        rehydrate(aggregate.to_record()).unwrap();
        enroll_ok(&f, &mut aggregate, f.fourth, at(20));
        rehydrate(aggregate.to_record()).unwrap();
        // Pending sống qua thu hồi máy chính + chuyển máy chính
        // từ sao lưu, rồi máy chính mới phê duyệt đăng ký.
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        begin_ok(&f, &mut aggregate, f.fourth, at(30));
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(50),
                ),
                policy(),
                at(50),
            )
            .unwrap();
        rehydrate(aggregate.to_record()).unwrap();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.fourth,
                &snap,
                approval(&f, operation, f.secondary, f.fourth, at(60)),
                policy(),
                at(60),
            )
            .unwrap();
        rehydrate(aggregate.to_record()).unwrap();
        // Đăng ký cùng giây genesis: ứng viên Consumed đăng ký
        // đúng mốc tạo sổ nhưng còn máy genesis cùng mốc đó.
        let mut aggregate = agg(&f);
        enroll_ok(&f, &mut aggregate, f.secondary, at(0));
        rehydrate(aggregate.to_record()).unwrap();

        // A: thao tác cuối đăng ký mà slot trống (slot không bao
        // giờ bị xóa sau tiêu hao); thu hồi cuối với sổ hơn một
        // thiết bị mà slot trống cũng bất khả thi.
        let mut record = with_secondary(&f).to_record();
        record.pending_device = None;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let mut record = aggregate.to_record();
        record.pending_device = None;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // B: slot Consumed exact nhưng generation 2 với hai thiết
        // bị (begin + đăng ký đòi generation ít nhất 3); ba thiết
        // bị đòi hai begin riêng cho hai lần đăng ký.
        let mut record = with_secondary(&f).to_record();
        record.generation = 2;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        let mut record = aggregate.to_record();
        record.generation = 4;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // C: thao tác cuối đăng ký, slot Pending định danh khác
        // tạo trước mốc ghi đăng ký (generation đủ sàn slot, chỉ
        // thứ tự thời gian hỏng); slot Cancelled định danh khác
        // tạo trước mốc ghi và slot Consumed định danh khác cũng
        // bất khả thi.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(10));
        let mut record = aggregate.to_record();
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(5);
        pending.expires_at = at(905);
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        let mut record = aggregate.to_record();
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(5);
        pending.expires_at = at(905);
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = with_secondary(&f).to_record();
        record.pending_device.as_mut().unwrap().pending_id = PendingDeviceEnrollmentId::new();
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // D: genesis-only slot Cancelled generation 2 không thao
        // tác cuối (begin + hủy đòi generation ít nhất 3).
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let mut record = aggregate.to_record();
        record.generation = 2;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // E: slot Cancelled bởi thiết bị đăng ký sau mốc hủy
        // (sàn generation/chuyển máy chính đủ, chỉ mốc đăng ký
        // của actor hủy hỏng); actor hủy đã thu hồi trước mốc
        // hủy cũng bất khả thi.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record
            .pending_device
            .as_mut()
            .unwrap()
            .cancelled_by_device_id = Some(f.secondary);
        for entry in &mut record.devices {
            if entry.device_id == f.secondary {
                entry.enrolled_at = at(35);
            }
        }
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(30)),
                policy(),
                at(30),
            )
            .unwrap();
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(40));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(50),
                ),
                policy(),
                at(50),
            )
            .unwrap();
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        for entry in &mut record.devices {
            if entry.device_id == f.primary {
                entry.revoked_at = Some(at(25));
            }
        }
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // F: genesis-only slot Pending generation 3 không thao
        // tác cuối và slot tạo chưa cách mốc tạo sổ một TTL
        // (parity Pending generation chẵn; thay slot hết hạn ở
        // generation 3 đã hợp lệ ở trên). Cancelled generation
        // chẵn chưa qua khoảng hết hạn cũng bất khả thi.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let mut record = aggregate.to_record();
        record.generation = 3;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let mut record = aggregate.to_record();
        record.generation = 4;
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // H: genesis-only slot Consumed ứng viên là máy genesis,
        // không thao tác cuối; slot Consumed ứng viên máy genesis
        // duy nhất cũng bất khả thi khi đã có thao tác cuối khác.
        let mut record = agg(&f).to_record();
        record.generation = 2;
        record.pending_device = Some(consumed_slot(f.primary, T0));
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let mut record = aggregate.to_record();
        record.pending_device = Some(consumed_slot(f.primary, T0));
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Thiết bị đăng ký sau mốc ghi thao tác cuối (begin sau
        // chuyển máy chính không thêm thiết bị).
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        begin_ok(&f, &mut aggregate, f.third, at(30));
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        for entry in &mut record.devices {
            if entry.device_id == f.secondary {
                entry.enrolled_at = at(25);
            }
        }
        assert_eq!(
            rehydrate(record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_cancel_after_last_operation_and_pointer_promote_floor() {
        let f = fx();
        let rehydrate = |record: AccountDeviceRegistryRecord| {
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            AccountDeviceRegistry::rehydrate(record, &expected, at(2_000))
        };
        let reject = |record: AccountDeviceRegistryRecord| {
            assert_eq!(
                rehydrate(record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        };
        let promote_ok =
            |aggregate: &mut AccountDeviceRegistry, destination: DeviceId, now: UnixSeconds| {
                let operation = DeviceOperationId::new();
                let snap = snapshot(&f, aggregate);
                aggregate
                    .promote_primary_internal(
                        operation,
                        destination,
                        &snap,
                        completion_evidence(
                            f.account,
                            aggregate.primary_device_id(),
                            destination,
                            VaultSnapshotId::new(),
                            now,
                        ),
                        policy(),
                        now,
                    )
                    .unwrap();
            };
        let enroll_by = |aggregate: &mut AccountDeviceRegistry,
                         approver: DeviceId,
                         candidate: DeviceId,
                         now: UnixSeconds| {
            let operation = DeviceOperationId::new();
            begin_ok(&f, aggregate, candidate, now);
            let snap = snapshot(&f, aggregate);
            aggregate
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    approval(&f, operation, approver, candidate, now),
                    policy(),
                    now,
                )
                .unwrap();
        };
        let cancel_ok = |aggregate: &mut AccountDeviceRegistry,
                         candidate: DeviceId,
                         actor: DeviceId,
                         now: UnixSeconds| {
            let snap = snapshot(&f, aggregate);
            aggregate
                .cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(candidate), actor, now),
                    policy(),
                    now,
                )
                .unwrap();
        };

        // 1a: chuyển cuối G -> S tại at(40), slot X tạo at(50)
        // hủy at(60) bởi G (máy chính cũ, không còn là máy
        // chính) là bất khả thi dù generation thừa; biến thể
        // slot tạo trước lần chuyển cuối at(30) cũng vậy vì mốc
        // hủy nằm sau thao tác cuối. Đối chứng hủy sau bởi máy
        // chính cuối S hoặc chính ứng viên X hợp lệ.
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(60));
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 10;
        record
            .pending_device
            .as_mut()
            .unwrap()
            .cancelled_by_device_id = Some(f.primary);
        reject(record);
        let mut record = aggregate.to_record();
        record.generation = 10;
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(30);
        pending.expires_at = at(930);
        pending.cancelled_by_device_id = Some(f.primary);
        reject(record);
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        cancel_ok(&mut aggregate, f.fourth, f.fourth, at(60));
        rehydrate(aggregate.to_record()).unwrap();

        // 1b: đăng ký cuối S tại at(10), máy chính G, slot X
        // at(15)-at(20) hủy bởi S là bất khả thi; cả khi slot
        // tạo/hủy đúng giây đăng ký cuối at(10) vì slot đó phải
        // begin sau khi slot của S bị tiêu hao. Đối chứng hủy
        // bởi máy chính G hoặc ứng viên X, kể cả cùng giây đăng
        // ký cuối, hợp lệ.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(15));
        cancel_ok(&mut aggregate, f.fourth, f.primary, at(20));
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 7;
        record
            .pending_device
            .as_mut()
            .unwrap()
            .cancelled_by_device_id = Some(f.secondary);
        reject(record);
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(15));
        cancel_ok(&mut aggregate, f.fourth, f.fourth, at(20));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(10));
        cancel_ok(&mut aggregate, f.fourth, f.primary, at(10));
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 7;
        record
            .pending_device
            .as_mut()
            .unwrap()
            .cancelled_by_device_id = Some(f.secondary);
        reject(record);
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(10));
        cancel_ok(&mut aggregate, f.fourth, f.fourth, at(10));
        rehydrate(aggregate.to_record()).unwrap();
        // Hệ quả cùng giây đăng ký cuối: máy chính G đã thu hồi
        // đúng at(10) trước lần đăng ký khôi phục cũng không hủy
        // được slot begin sau đăng ký đó, dù mốc thu hồi bằng
        // mốc hủy; ứng viên tự hủy vẫn hợp lệ.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.secondary, at(5));
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(10));
        let operation = DeviceOperationId::new();
        begin_ok(&f, &mut aggregate, f.third, at(10));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(10)),
                policy(),
                at(10),
            )
            .unwrap();
        begin_ok(&f, &mut aggregate, f.fourth, at(10));
        cancel_ok(&mut aggregate, f.fourth, f.fourth, at(10));
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record
            .pending_device
            .as_mut()
            .unwrap()
            .cancelled_by_device_id = Some(f.primary);
        reject(record);

        // 1c: thu hồi cuối T tại at(40), máy chính G, slot X
        // at(50)-at(60) hủy bởi S là bất khả thi dù generation
        // thừa. Đối chứng hủy sau bởi G hoặc ứng viên X hợp lệ.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        cancel_ok(&mut aggregate, f.fourth, f.primary, at(60));
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 12;
        record
            .pending_device
            .as_mut()
            .unwrap()
            .cancelled_by_device_id = Some(f.secondary);
        reject(record);
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        cancel_ok(&mut aggregate, f.fourth, f.fourth, at(60));
        rehydrate(aggregate.to_record()).unwrap();

        // Đối chứng cùng giây không over-reject: hủy trước và
        // cùng giây lần chuyển cuối bởi máy chính cũ G; hủy
        // cùng giây sau lần chuyển cuối bởi máy chính mới S (slot
        // begin trước hoặc sau lần chuyển); hủy cùng giây thu
        // hồi cuối bởi S khi S là máy chính lúc hủy rồi con trỏ
        // quay về G trước thu hồi.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(20));
        cancel_ok(&mut aggregate, f.fourth, f.primary, at(30));
        promote_ok(&mut aggregate, f.secondary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(30));
        cancel_ok(&mut aggregate, f.fourth, f.primary, at(40));
        promote_ok(&mut aggregate, f.secondary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(40));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(30));
        promote_ok(&mut aggregate, f.secondary, at(40));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        promote_ok(&mut aggregate, f.secondary, at(30));
        begin_ok(&f, &mut aggregate, f.fourth, at(35));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(40));
        promote_ok(&mut aggregate, f.primary, at(40));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(40));
        rehydrate(aggregate.to_record()).unwrap();

        // 2a: S đăng ký at(10), slot X at(20)-at(30) hủy bởi S,
        // chuyển cuối G -> S tại at(40) đòi ba lần chuyển riêng
        // (G -> S trước hủy, S -> G trước lần chuyển cuối, lần
        // chuyển cuối) nên generation tối thiểu 8; generation 7
        // bất khả thi, lịch sử thật generation 8 hợp lệ.
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(15));
        begin_ok(&f, &mut aggregate, f.fourth, at(20));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(30));
        promote_ok(&mut aggregate, f.primary, at(35));
        promote_ok(&mut aggregate, f.secondary, at(40));
        assert_eq!(aggregate.generation(), 8);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 7;
        reject(record);

        // 2b: S at(10), T at(20), slot X at(25)-at(30) hủy bởi
        // T, chuyển cuối G -> S tại at(40) đòi ba lần chuyển
        // riêng G -> T -> G -> S nên generation tối thiểu 10;
        // generation 9 bất khả thi, lịch sử thật 10 hợp lệ.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        promote_ok(&mut aggregate, f.third, at(22));
        begin_ok(&f, &mut aggregate, f.fourth, at(25));
        cancel_ok(&mut aggregate, f.fourth, f.third, at(30));
        promote_ok(&mut aggregate, f.primary, at(35));
        promote_ok(&mut aggregate, f.secondary, at(40));
        assert_eq!(aggregate.generation(), 10);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 9;
        reject(record);

        // Chuyển xen kẽ hợp lệ không over-reject: actor hủy là
        // máy nguồn của lần chuyển cuối (hai lần chuyển), và
        // chuyển đi rồi quay về không có hủy (máy nguồn
        // non-genesis của lần chuyển cuối đòi lần chuyển đưa nó
        // lên trước đó); thiếu một generation đều bất khả thi.
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(15));
        begin_ok(&f, &mut aggregate, f.fourth, at(20));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(30));
        promote_ok(&mut aggregate, f.primary, at(40));
        assert_eq!(aggregate.generation(), 7);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 6;
        reject(record);
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(20));
        promote_ok(&mut aggregate, f.primary, at(30));
        assert_eq!(aggregate.generation(), 5);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 4;
        reject(record);
        // Hủy bởi genesis G rồi chuyển G -> S -> T, và hủy bởi
        // G rồi chuyển G -> S -> G, đều đòi hai lần chuyển riêng
        // sau hủy; hủy cùng giây lần chuyển cuối bởi máy thứ ba
        // T (không phải máy nguồn G hay máy đích S) đòi ba lần
        // chuyển riêng quanh mốc hủy. Generation đủ hợp lệ,
        // thiếu một bất khả thi.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        begin_ok(&f, &mut aggregate, f.fourth, at(25));
        cancel_ok(&mut aggregate, f.fourth, f.primary, at(30));
        promote_ok(&mut aggregate, f.secondary, at(35));
        promote_ok(&mut aggregate, f.third, at(40));
        assert_eq!(aggregate.generation(), 9);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 8;
        reject(record);
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(20));
        cancel_ok(&mut aggregate, f.fourth, f.primary, at(30));
        promote_ok(&mut aggregate, f.secondary, at(35));
        promote_ok(&mut aggregate, f.primary, at(40));
        assert_eq!(aggregate.generation(), 7);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 6;
        reject(record);
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        promote_ok(&mut aggregate, f.third, at(30));
        begin_ok(&f, &mut aggregate, f.fourth, at(35));
        cancel_ok(&mut aggregate, f.fourth, f.third, at(40));
        promote_ok(&mut aggregate, f.primary, at(40));
        promote_ok(&mut aggregate, f.secondary, at(40));
        assert_eq!(aggregate.generation(), 10);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 9;
        reject(record);
        // Thay slot hết hạn khi chưa thao tác cuối rồi hủy bởi
        // máy chính genesis vẫn hợp lệ.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        begin_ok(&f, &mut aggregate, f.third, at(910));
        rehydrate(aggregate.to_record()).unwrap();
        cancel_ok(&mut aggregate, f.third, f.primary, at(920));
        rehydrate(aggregate.to_record()).unwrap();
        // Đăng ký cùng giây genesis rồi chuyển lên máy mới cùng
        // giây đó hợp lệ; ứng viên Consumed chưa phải máy chính
        // cũng hợp lệ không cần lần chuyển nào.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.secondary, at(0));
        rehydrate(aggregate.to_record()).unwrap();
        promote_ok(&mut aggregate, f.secondary, at(0));
        assert_eq!(aggregate.generation(), 4);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 3;
        reject(record);

        // 3: S và T cùng đăng ký at(0), slot Consumed ứng viên
        // S terminal at(0), máy chính S, thu hồi cuối T bởi S
        // tại at(20): S chắc chắn không phải genesis (ứng viên
        // Consumed) nên đòi lần chuyển T -> S, generation tối
        // thiểu 5; generation 4 bất khả thi. Biến thể thu hồi
        // chính S (was_primary, con trỏ giữ S) cũng vậy. Đối
        // chứng ứng viên Consumed chưa lên máy chính, và ứng
        // viên Consumed là máy nguồn lần chuyển cuối quay về T
        // (hai lần chuyển riêng), hợp lệ ở generation đủ.
        let mut aggregate = AccountDeviceRegistry::create(f.account, f.third, T0);
        enroll_by(&mut aggregate, f.third, f.secondary, at(0));
        rehydrate(aggregate.to_record()).unwrap();
        promote_ok(&mut aggregate, f.secondary, at(10));
        revoke_ok(&f, &mut aggregate, f.secondary, f.third, at(20));
        assert_eq!(aggregate.generation(), 5);
        assert_eq!(aggregate.primary_device_id(), f.secondary);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 4;
        reject(record);
        let mut aggregate = AccountDeviceRegistry::create(f.account, f.third, T0);
        enroll_by(&mut aggregate, f.third, f.secondary, at(0));
        promote_ok(&mut aggregate, f.secondary, at(10));
        revoke_ok(&f, &mut aggregate, f.third, f.secondary, at(20));
        assert_eq!(aggregate.generation(), 5);
        assert_eq!(aggregate.primary_device_id(), f.secondary);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 4;
        reject(record);
        let mut aggregate = AccountDeviceRegistry::create(f.account, f.third, T0);
        enroll_by(&mut aggregate, f.third, f.secondary, at(0));
        promote_ok(&mut aggregate, f.secondary, at(10));
        promote_ok(&mut aggregate, f.third, at(20));
        assert_eq!(aggregate.generation(), 5);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 4;
        reject(record);
    }

    #[test]
    fn rehydrate_slot_created_before_enroll_and_pre_last_revoked_cancel() {
        let f = fx();
        let rehydrate = |record: AccountDeviceRegistryRecord| {
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            AccountDeviceRegistry::rehydrate(record, &expected, at(2_000))
        };
        let reject = |record: AccountDeviceRegistryRecord| {
            assert_eq!(
                rehydrate(record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        };
        let promote_ok =
            |aggregate: &mut AccountDeviceRegistry, destination: DeviceId, now: UnixSeconds| {
                let operation = DeviceOperationId::new();
                let snap = snapshot(&f, aggregate);
                aggregate
                    .promote_primary_internal(
                        operation,
                        destination,
                        &snap,
                        completion_evidence(
                            f.account,
                            aggregate.primary_device_id(),
                            destination,
                            VaultSnapshotId::new(),
                            now,
                        ),
                        policy(),
                        now,
                    )
                    .unwrap();
            };
        let enroll_by = |aggregate: &mut AccountDeviceRegistry,
                         approver: DeviceId,
                         candidate: DeviceId,
                         now: UnixSeconds| {
            let operation = DeviceOperationId::new();
            begin_ok(&f, aggregate, candidate, now);
            let snap = snapshot(&f, aggregate);
            aggregate
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    approval(&f, operation, approver, candidate, now),
                    policy(),
                    now,
                )
                .unwrap();
        };
        let cancel_ok = |aggregate: &mut AccountDeviceRegistry,
                         candidate: DeviceId,
                         actor: DeviceId,
                         now: UnixSeconds| {
            let snap = snapshot(&f, aggregate);
            aggregate
                .cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(candidate), actor, now),
                    policy(),
                    now,
                )
                .unwrap();
        };

        // A1: slot Pending X tạo at(5) nhưng S đăng ký at(10),
        // chuyển cuối G -> S at(20), generation 10. Slot hiện
        // tại chiếm chỗ từ at(5) nên lần đăng ký S phải tiêu
        // hao chính slot đó hoặc một begin thay thế nó — cả hai
        // đều mâu thuẫn slot X còn nguyên. Bất khả thi.
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(20));
        begin_ok(&f, &mut aggregate, f.fourth, at(20));
        let mut record = aggregate.to_record();
        record.generation = 10;
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(5);
        pending.expires_at = at(905);
        reject(record);

        // A2: slot X at(5)-at(6) hủy bởi G, S đăng ký at(10),
        // chuyển cuối G -> S at(20), generation 10. Begin cho S
        // sau hủy sẽ thay slot X đã hủy. Bất khả thi.
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(20));
        begin_ok(&f, &mut aggregate, f.fourth, at(20));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(21));
        let mut record = aggregate.to_record();
        record.generation = 10;
        record.last_event_at = at(20);
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(5);
        pending.expires_at = at(905);
        pending.terminal_at = Some(at(6));
        pending.cancelled_by_device_id = Some(f.primary);
        reject(record);

        // A3: slot Consumed S at(5)-at(10) nhưng T đăng ký
        // at(7) trong lúc slot S đang chiếm chỗ, chuyển cuối
        // G -> S at(20). Bất khả thi.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(7));
        enroll_by(&mut aggregate, f.primary, f.secondary, at(10));
        promote_ok(&mut aggregate, f.secondary, at(20));
        let mut record = aggregate.to_record();
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(5);
        pending.expires_at = at(905);
        pending.terminal_at = Some(at(10));
        reject(record);

        // A4: slot Consumed S at(5)-at(10), T đăng ký at(20)
        // sau tiêu hao, chuyển cuối G -> S at(30). Begin cho T
        // sẽ thay slot Consumed S. Bất khả thi.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.secondary, at(10));
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        promote_ok(&mut aggregate, f.secondary, at(30));
        let mut record = aggregate.to_record();
        let pending = record.pending_device.as_mut().unwrap();
        pending.pending_id = pending_id_for(f.secondary);
        pending.candidate_device_id = f.secondary;
        pending.created_at = at(5);
        pending.expires_at = at(905);
        pending.terminal_at = Some(at(10));
        reject(record);

        // A5: slot X at(20)-at(30) hủy bởi S nhưng S đăng ký
        // at(25), chuyển cuối G -> S at(40), generation 8.
        // Đăng ký S nằm trong lúc slot X chiếm chỗ. Bất khả thi.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.secondary, at(25));
        promote_ok(&mut aggregate, f.secondary, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(40));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(41));
        let mut record = aggregate.to_record();
        record.generation = 8;
        record.last_event_at = at(40);
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(20);
        pending.expires_at = at(920);
        pending.terminal_at = Some(at(30));
        reject(record);

        // A6: slot X at(20)-at(30) hủy bởi G, S đăng ký đúng
        // mốc terminal at(30), chuyển cuối G -> S at(40).
        // Đăng ký bằng mốc terminal vẫn sau mốc tạo slot và
        // begin của nó sẽ thay slot X. Bất khả thi.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.secondary, at(30));
        promote_ok(&mut aggregate, f.secondary, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(40));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(41));
        let mut record = aggregate.to_record();
        record.generation = 8;
        record.last_event_at = at(40);
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(20);
        pending.expires_at = at(920);
        pending.terminal_at = Some(at(30));
        pending.cancelled_by_device_id = Some(f.primary);
        reject(record);

        // Đối chứng cùng giây không over-reject: slot Pending
        // tạo đúng giây S đăng ký (begin sau đăng ký), slot
        // Consumed S at(5)-at(10) với T đăng ký đúng mốc tạo
        // at(5), đăng ký + begin cùng giây genesis, và actor
        // hủy đăng ký đúng mốc tạo = mốc terminal của slot.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(10));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(5));
        begin_ok(&f, &mut aggregate, f.secondary, at(5));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(10)),
                policy(),
                at(10),
            )
            .unwrap();
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.secondary, at(0));
        begin_ok(&f, &mut aggregate, f.fourth, at(0));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(10));
        begin_ok(&f, &mut aggregate, f.fourth, at(10));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(10));
        rehydrate(aggregate.to_record()).unwrap();

        // B1: slot X at(25)-at(30) hủy bởi G, con trỏ trước
        // thao tác cuối T đã thu hồi at(15), chuyển cuối
        // T -> S at(40), generation 10. G là máy chính lúc hủy
        // nên con trỏ phải quay về T sau at(30), nhưng đích
        // chuyển T đã thu hồi. Bất khả thi.
        let build_revoked_pre_last = |f: &Fx| {
            let mut aggregate = with_secondary(f);
            enroll_by(&mut aggregate, f.primary, f.third, at(12));
            promote_ok(&mut aggregate, f.third, at(13));
            revoke_ok(f, &mut aggregate, f.secondary, f.third, at(15));
            promote_ok(&mut aggregate, f.secondary, at(40));
            aggregate
        };
        let mut aggregate = build_revoked_pre_last(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(40));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(41));
        let mut record = aggregate.to_record();
        record.generation = 10;
        record.last_event_at = at(40);
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(25);
        pending.expires_at = at(925);
        pending.terminal_at = Some(at(30));
        pending.cancelled_by_device_id = Some(f.fourth);
        *record.pending_begin_history.last_mut().unwrap() = at(25);
        // Đối chứng ứng viên tự hủy cùng cấu hình hợp lệ.
        rehydrate(record).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 10;
        record.last_event_at = at(40);
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(25);
        pending.expires_at = at(925);
        pending.terminal_at = Some(at(30));
        pending.cancelled_by_device_id = Some(f.primary);
        *record.pending_begin_history.last_mut().unwrap() = at(25);
        reject(record);

        // B2: con trỏ hiện tại = con trỏ trước thao tác cuối
        // T đã thu hồi at(15), thu hồi cuối S at(40), slot X
        // at(25)-at(30) hủy bởi G, generation 10. Cùng lý do:
        // con trỏ không quay về T đã thu hồi được. Bất khả thi.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(12));
        promote_ok(&mut aggregate, f.third, at(13));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(15));
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(40));
        cancel_ok(&mut aggregate, f.fourth, f.fourth, at(41));
        let mut record = aggregate.to_record();
        record.generation = 10;
        record.last_event_at = at(40);
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(25);
        pending.expires_at = at(925);
        pending.terminal_at = Some(at(30));
        pending.cancelled_by_device_id = Some(f.primary);
        *record.pending_begin_history.last_mut().unwrap() = at(25);
        reject(record);

        // B3: hủy bởi G đúng giây chuyển cuối T -> S at(40),
        // T thu hồi at(15). Hủy trước chuyển đòi con trỏ quay
        // về T đã thu hồi, hủy sau chuyển thì máy chính là S
        // chứ không phải G. Bất khả thi.
        let mut aggregate = build_revoked_pre_last(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(40));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(41));
        let mut record = aggregate.to_record();
        record.generation = 10;
        record.last_event_at = at(40);
        let pending = record.pending_device.as_mut().unwrap();
        pending.created_at = at(35);
        pending.expires_at = at(935);
        pending.terminal_at = Some(at(40));
        pending.cancelled_by_device_id = Some(f.primary);
        *record.pending_begin_history.last_mut().unwrap() = at(35);
        reject(record);

        // Đối chứng B không over-reject: T thu hồi đúng mốc
        // hủy (hủy bởi G, chuyển G -> T, thu hồi T cùng giây),
        // T thu hồi giữa hủy và thao tác cuối, actor hủy là
        // chính con trỏ trước thao tác cuối thu hồi đúng mốc
        // hủy, và máy chính hiện tại S hủy cùng giây/sau lần
        // chuyển cuối khi T đã thu hồi trước mốc hủy.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(12));
        begin_ok(&f, &mut aggregate, f.fourth, at(25));
        cancel_ok(&mut aggregate, f.fourth, f.primary, at(30));
        promote_ok(&mut aggregate, f.third, at(30));
        revoke_ok(&f, &mut aggregate, f.secondary, f.third, at(30));
        promote_ok(&mut aggregate, f.secondary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(12));
        begin_ok(&f, &mut aggregate, f.fourth, at(25));
        cancel_ok(&mut aggregate, f.fourth, f.primary, at(30));
        promote_ok(&mut aggregate, f.third, at(32));
        revoke_ok(&f, &mut aggregate, f.secondary, f.third, at(35));
        promote_ok(&mut aggregate, f.secondary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(12));
        promote_ok(&mut aggregate, f.third, at(13));
        begin_ok(&f, &mut aggregate, f.fourth, at(25));
        cancel_ok(&mut aggregate, f.fourth, f.third, at(30));
        revoke_ok(&f, &mut aggregate, f.secondary, f.third, at(30));
        promote_ok(&mut aggregate, f.secondary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(12));
        promote_ok(&mut aggregate, f.third, at(13));
        revoke_ok(&f, &mut aggregate, f.secondary, f.third, at(15));
        begin_ok(&f, &mut aggregate, f.fourth, at(35));
        promote_ok(&mut aggregate, f.secondary, at(40));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(12));
        promote_ok(&mut aggregate, f.third, at(13));
        revoke_ok(&f, &mut aggregate, f.secondary, f.third, at(15));
        promote_ok(&mut aggregate, f.secondary, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(40));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(40));
        rehydrate(aggregate.to_record()).unwrap();
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(12));
        promote_ok(&mut aggregate, f.third, at(13));
        revoke_ok(&f, &mut aggregate, f.secondary, f.third, at(15));
        promote_ok(&mut aggregate, f.secondary, at(40));
        begin_ok(&f, &mut aggregate, f.fourth, at(45));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(50));
        rehydrate(aggregate.to_record()).unwrap();
    }

    #[test]
    fn rehydrate_surplus_parity_pathways() {
        let f = fx();
        let rehydrate = |record: AccountDeviceRegistryRecord| {
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            AccountDeviceRegistry::rehydrate(record, &expected, at(2_000))
        };
        let reject = |record: AccountDeviceRegistryRecord| {
            assert_eq!(
                rehydrate(record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        };
        let promote_ok =
            |aggregate: &mut AccountDeviceRegistry, destination: DeviceId, now: UnixSeconds| {
                let operation = DeviceOperationId::new();
                let snap = snapshot(&f, aggregate);
                aggregate
                    .promote_primary_internal(
                        operation,
                        destination,
                        &snap,
                        completion_evidence(
                            f.account,
                            aggregate.primary_device_id(),
                            destination,
                            VaultSnapshotId::new(),
                            now,
                        ),
                        policy(),
                        now,
                    )
                    .unwrap();
            };
        let enroll_by = |aggregate: &mut AccountDeviceRegistry,
                         approver: DeviceId,
                         candidate: DeviceId,
                         now: UnixSeconds| {
            let operation = DeviceOperationId::new();
            begin_ok(&f, aggregate, candidate, now);
            let snap = snapshot(&f, aggregate);
            aggregate
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    approval(&f, operation, approver, candidate, now),
                    policy(),
                    now,
                )
                .unwrap();
        };
        let cancel_ok = |aggregate: &mut AccountDeviceRegistry,
                         candidate: DeviceId,
                         actor: DeviceId,
                         now: UnixSeconds| {
            let snap = snapshot(&f, aggregate);
            aggregate
                .cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(candidate), actor, now),
                    policy(),
                    now,
                )
                .unwrap();
        };

        // G at(0), S đăng ký at(10) là thao tác cuối, slot
        // Pending X at(10): sàn generation 4, surplus chẵn
        // (vòng begin/hủy) hợp lệ ở 4/6, surplus lẻ ở 5/7 bất
        // khả thi — không khoảng slot rảnh nào dài TTL (0->10,
        // 10->10) và hai thiết bị chuyển qua lại giữ parity.
        // Sổ hai thiết bị thao tác cuối đăng ký chưa từng chuyển
        // máy chính nên vòng surplus ở generation 6 phải để lại
        // mốc begin của nó trong lịch sử cửa sổ ngày: [0, 10, 10]
        // mới khả thi, lịch sử thật [10, 10] ở generation 6 là
        // cắt lịch sử và bị chối.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(10));
        assert_eq!(aggregate.generation(), 4);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 6;
        reject(record);
        let mut record = aggregate.to_record();
        record.generation = 6;
        record.pending_begin_history = vec![at(0), at(10), at(10)];
        rehydrate(record).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 5;
        reject(record);
        let mut record = aggregate.to_record();
        record.generation = 7;
        reject(record);

        // Cùng cấu hình nhưng slot Pending X at(910) thay slot
        // hết hạn begin at(10): surplus lẻ khả thi ở generation
        // 5 (lịch sử thật) và 7 (thêm một vòng begin/hủy, mốc
        // begin của vòng đó nằm trong lịch sử cửa sổ ngày).
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(10));
        begin_ok(&f, &mut aggregate, f.fourth, at(910));
        assert_eq!(aggregate.generation(), 5);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 7;
        record.pending_begin_history = vec![at(0), at(10), at(10), at(910)];
        rehydrate(record).unwrap();

        // Khoảng rảnh bị đăng ký cắt ngắn không đủ TTL: S đăng
        // ký at(800), slot Pending X at(950), generation 5
        // surplus lẻ bất khả thi dù slot tạo cách mốc tạo sổ
        // hơn TTL (khoảng 0->800 và 800->950 đều ngắn hơn TTL,
        // slot thừa chiếm chỗ sẽ chặn đăng ký S hoặc chưa hết
        // hạn khi X begin). Generation 4/6 hợp lệ, vòng surplus
        // ở generation 6 để lại mốc begin trong lịch sử.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.secondary, at(800));
        begin_ok(&f, &mut aggregate, f.fourth, at(950));
        assert_eq!(aggregate.generation(), 4);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 5;
        reject(record);
        let mut record = aggregate.to_record();
        record.generation = 6;
        record.pending_begin_history = vec![at(0), at(800), at(950)];
        rehydrate(record).unwrap();

        // Chưa thao tác cuối, sổ genesis-only: slot Pending
        // at(899) generation 3 surplus lẻ bất khả thi (slot
        // thừa begin sớm nhất at(0) chưa hết hạn tại at(899));
        // at(900)/at(910) thay slot hết hạn được nên hợp lệ.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(899));
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 3;
        reject(record);
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(900));
        let mut record = aggregate.to_record();
        record.generation = 3;
        // Begin hết hạn bị thay thế cũng nằm trong lịch sử cửa
        // sổ ngày: [0, 900] mới là bản ghi khả thi ở generation 3.
        record.pending_begin_history = vec![at(0), at(900)];
        rehydrate(record).unwrap();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(910));
        let mut record = aggregate.to_record();
        record.generation = 3;
        record.pending_begin_history = vec![at(10), at(910)];
        rehydrate(record).unwrap();

        // Vòng qua thiết bị thứ ba trong đoạn con trỏ bắt
        // buộc: S hủy slot X at(30), chuyển cuối G -> T at(40),
        // lịch sử thật chuyển S -> T -> G giữa hủy và chuyển
        // cuối nên surplus lẻ 1 hợp lệ ở generation 11.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        promote_ok(&mut aggregate, f.secondary, at(25));
        begin_ok(&f, &mut aggregate, f.fourth, at(28));
        cancel_ok(&mut aggregate, f.fourth, f.secondary, at(30));
        promote_ok(&mut aggregate, f.third, at(35));
        promote_ok(&mut aggregate, f.primary, at(38));
        promote_ok(&mut aggregate, f.third, at(40));
        assert_eq!(aggregate.generation(), 11);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 10;
        rehydrate(record).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 12;
        rehydrate(record).unwrap();

        // Hai thiết bị không vòng được: chuyển cuối G -> S
        // at(40), slot Pending X at(30), sàn generation 5;
        // generation 6 surplus lẻ bất khả thi, 7 hợp lệ.
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.fourth, at(30));
        promote_ok(&mut aggregate, f.secondary, at(40));
        assert_eq!(aggregate.generation(), 5);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 6;
        reject(record);
        let mut record = aggregate.to_record();
        record.generation = 7;
        rehydrate(record).unwrap();

        // Chu trình ba thiết bị quay về cùng con trỏ hấp thụ
        // surplus 3 nhưng không hấp thụ surplus 1: thu hồi cuối
        // T at(40), máy chính G, slot Pending X at(30), lịch
        // sử thật G -> S -> T -> G trước thu hồi ở generation
        // 10; generation 8 surplus 1 bất khả thi, 9 hợp lệ.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(20));
        begin_ok(&f, &mut aggregate, f.fourth, at(30));
        promote_ok(&mut aggregate, f.secondary, at(32));
        promote_ok(&mut aggregate, f.third, at(34));
        promote_ok(&mut aggregate, f.primary, at(36));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(40));
        assert_eq!(aggregate.generation(), 10);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 8;
        reject(record);
        let mut record = aggregate.to_record();
        record.generation = 9;
        rehydrate(record).unwrap();

        // Mốc bắt buộc đầu tiên đăng ký cùng giây genesis
        // nhưng có thể không phải genesis: G và S cùng at(0),
        // máy chính G, thu hồi cuối S at(20), slot Pending X
        // at(0). Generation 5 là lịch sử G genesis; generation
        // 6 surplus lẻ khả thi bằng lịch sử S genesis rồi
        // chuyển S -> G.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.secondary, at(0));
        begin_ok(&f, &mut aggregate, f.fourth, at(0));
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        assert_eq!(aggregate.generation(), 5);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 6;
        rehydrate(record).unwrap();
    }

    #[test]
    fn rehydrate_surplus_promote_pathway_return_active_and_last_enroll() {
        let f = fx();
        let rehydrate = |record: AccountDeviceRegistryRecord| {
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            AccountDeviceRegistry::rehydrate(record, &expected, at(2_000))
        };
        let reject = |record: AccountDeviceRegistryRecord| {
            assert_eq!(
                rehydrate(record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        };
        let promote_ok =
            |aggregate: &mut AccountDeviceRegistry, destination: DeviceId, now: UnixSeconds| {
                let operation = DeviceOperationId::new();
                let snap = snapshot(&f, aggregate);
                aggregate
                    .promote_primary_internal(
                        operation,
                        destination,
                        &snap,
                        completion_evidence(
                            f.account,
                            aggregate.primary_device_id(),
                            destination,
                            VaultSnapshotId::new(),
                            now,
                        ),
                        policy(),
                        now,
                    )
                    .unwrap();
            };
        let enroll_by = |aggregate: &mut AccountDeviceRegistry,
                         approver: DeviceId,
                         candidate: DeviceId,
                         now: UnixSeconds| {
            let operation = DeviceOperationId::new();
            begin_ok(&f, aggregate, candidate, now);
            let snap = snapshot(&f, aggregate);
            aggregate
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    approval(&f, operation, approver, candidate, now),
                    policy(),
                    now,
                )
                .unwrap();
        };
        let enroll_recovery = |aggregate: &mut AccountDeviceRegistry,
                               candidate: DeviceId,
                               begin_at: UnixSeconds,
                               now: UnixSeconds| {
            begin_ok(&f, aggregate, candidate, begin_at);
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, aggregate);
            aggregate
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    recovery_enroll(&f, operation, candidate, now),
                    policy(),
                    now,
                )
                .unwrap();
        };
        let cancel_ok = |aggregate: &mut AccountDeviceRegistry,
                         candidate: DeviceId,
                         actor: DeviceId,
                         now: UnixSeconds| {
            let snap = snapshot(&f, aggregate);
            aggregate
                .cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(candidate), actor, now),
                    policy(),
                    now,
                )
                .unwrap();
        };
        let set_enrolled = |record: &mut AccountDeviceRegistryRecord,
                            device_id: DeviceId,
                            enrolled_at: UnixSeconds| {
            record
                .devices
                .iter_mut()
                .find(|entry| entry.device_id == device_id)
                .unwrap()
                .enrolled_at = enrolled_at;
        };
        let set_revoked = |record: &mut AccountDeviceRegistryRecord,
                           device_id: DeviceId,
                           revoked_at: UnixSeconds| {
            record
                .devices
                .iter_mut()
                .find(|entry| entry.device_id == device_id)
                .unwrap()
                .revoked_at = Some(revoked_at);
        };

        // Detour phải quay về đích còn `Active`: G at(0), S
        // at(10) thu hồi at(35), máy chính G, slot Pending X
        // at(50), chuyển cuối S -> G at(100), sàn generation 9.
        // T đăng ký đúng at(35) thì vòng G -> T -> S cùng giây
        // trước thu hồi S khả thi ở generation 10; T at(36)
        // hay at(40) thì đích S đã thu hồi trước khi T tồn tại
        // nên generation 10 và 12 đều bất khả thi.
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(20));
        enroll_by(&mut aggregate, f.secondary, f.third, at(35));
        revoke_ok(&f, &mut aggregate, f.third, f.secondary, at(35));
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        promote_ok(&mut aggregate, f.primary, at(100));
        assert_eq!(aggregate.generation(), 9);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 10;
        rehydrate(record).unwrap();
        for enrolled_at in [at(36), at(40)] {
            let mut record = aggregate.to_record();
            set_enrolled(&mut record, f.third, enrolled_at);
            rehydrate(record).unwrap();
            let mut record = aggregate.to_record();
            set_enrolled(&mut record, f.third, enrolled_at);
            record.generation = 10;
            reject(record);
            let mut record = aggregate.to_record();
            set_enrolled(&mut record, f.third, enrolled_at);
            record.generation = 12;
            reject(record);
        }

        // Chu trình phải quay về anchor còn `Active`: G at(0)
        // thu hồi at(35), S at(10), T thu hồi at(100), máy
        // chính G, slot Pending X at(50), thu hồi cuối T
        // at(100), sàn generation 8. T at(35) thì chu trình
        // G -> S -> T -> G cùng giây at(35) khả thi ở
        // generation 11; T at(36)/at(40) thì anchor G đã thu
        // hồi trước khi T tồn tại, generation 9 (surplus 1,
        // chu trình cần 3) và 11 đều bất khả thi.
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(35));
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(35));
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        revoke_ok(&f, &mut aggregate, f.secondary, f.third, at(100));
        assert_eq!(aggregate.generation(), 8);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 11;
        rehydrate(record).unwrap();
        for enrolled_at in [at(36), at(40)] {
            let mut record = aggregate.to_record();
            set_enrolled(&mut record, f.third, enrolled_at);
            rehydrate(record).unwrap();
            let mut record = aggregate.to_record();
            set_enrolled(&mut record, f.third, enrolled_at);
            record.generation = 9;
            reject(record);
            let mut record = aggregate.to_record();
            set_enrolled(&mut record, f.third, enrolled_at);
            record.generation = 11;
            reject(record);
        }

        // Hủy cùng giây thao tác cuối bởi máy chính hiện tại
        // chỉ xét thứ tự hủy-trước khi con trỏ quay về con trỏ
        // trước thao tác cuối khả thi: G at(0), T at(10) thu
        // hồi at(15), S at(20), U at(25), slot X at(35)-at(40)
        // hủy bởi S, chuyển cuối T -> S at(40), sàn generation
        // 12. Hủy trước đòi S -> ... -> T nhưng T đã thu hồi
        // at(15); hủy sau thì đoạn G -> T không vòng được vì
        // S/U đăng ký sau at(15). Generation 13 bất khả thi.
        // Đối chứng T thu hồi đúng at(40): quay về T khả thi,
        // generation 13 hợp lệ.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(10));
        promote_ok(&mut aggregate, f.third, at(12));
        enroll_by(&mut aggregate, f.third, f.secondary, at(20));
        enroll_by(&mut aggregate, f.third, f.fourth, at(25));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(25));
        begin_ok(&f, &mut aggregate, f.stranger, at(35));
        promote_ok(&mut aggregate, f.secondary, at(40));
        cancel_ok(&mut aggregate, f.stranger, f.secondary, at(40));
        assert_eq!(aggregate.generation(), 12);
        let mut record = aggregate.to_record();
        set_revoked(&mut record, f.third, at(15));
        rehydrate(record).unwrap();
        let mut record = aggregate.to_record();
        set_revoked(&mut record, f.third, at(15));
        record.generation = 13;
        reject(record);
        let mut record = aggregate.to_record();
        set_revoked(&mut record, f.third, at(40));
        record.generation = 13;
        rehydrate(record).unwrap();

        // Thiết bị thứ ba của detour không phải ứng viên lần
        // đăng ký cuối: G at(0), S at(10), máy chính S, slot
        // Consumed T at(10)-at(900), đăng ký cuối T at(900),
        // sàn generation 6. Con trỏ đã ở S trước lần đăng ký
        // cuối nên T chưa tồn tại để vòng G -> T -> S;
        // generation 7 bất khả thi. Đối chứng thêm U at(20),
        // slot T at(20)-at(900): vòng G -> U -> S khả thi,
        // generation 9 hợp lệ trên sàn 8.
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(10));
        begin_ok(&f, &mut aggregate, f.third, at(10));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.secondary, f.third, at(900)),
                policy(),
                at(900),
            )
            .unwrap();
        assert_eq!(aggregate.generation(), 6);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 7;
        reject(record);
        let mut aggregate = with_secondary(&f);
        enroll_by(&mut aggregate, f.primary, f.fourth, at(20));
        promote_ok(&mut aggregate, f.secondary, at(20));
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.secondary, f.third, at(900)),
                policy(),
                at(900),
            )
            .unwrap();
        assert_eq!(aggregate.generation(), 8);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 9;
        rehydrate(record).unwrap();

        // Mơ hồ genesis không tính ứng viên lần đăng ký cuối:
        // G và S cùng at(0), máy chính G, đăng ký cuối S
        // at(0), slot X at(10)-at(35) tự hủy, sàn generation
        // 5. S chắc chắn không phải genesis nên không có lịch
        // sử S genesis rồi chuyển S -> G; generation 6 bất
        // khả thi. Đối chứng thêm T at(0): sàn generation 7
        // hợp lệ, và mơ hồ genesis thật (T genesis rồi chuyển
        // T -> G) hợp lệ ở generation 8.
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.secondary, at(0));
        begin_ok(&f, &mut aggregate, f.fourth, at(10));
        cancel_ok(&mut aggregate, f.fourth, f.fourth, at(35));
        assert_eq!(aggregate.generation(), 5);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 6;
        reject(record);
        let mut aggregate = agg(&f);
        enroll_by(&mut aggregate, f.primary, f.third, at(0));
        enroll_by(&mut aggregate, f.primary, f.secondary, at(0));
        begin_ok(&f, &mut aggregate, f.fourth, at(10));
        cancel_ok(&mut aggregate, f.fourth, f.fourth, at(35));
        assert_eq!(aggregate.generation(), 7);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 8;
        rehydrate(record).unwrap();

        // Ca chính đổi thao tác cuối thành thu hồi: G at(0),
        // S at(10) thu hồi at(15) là máy chính, T at(20),
        // slot Pending X at(25), thu hồi cuối T at(40), sàn
        // generation 9. Vòng G -> T -> S đòi S còn `Active`
        // khi T đăng ký at(20) nhưng S đã thu hồi at(15);
        // generation 10 bất khả thi. T đăng ký đúng at(15)
        // thì vòng cùng giây khả thi ở generation 10.
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(12));
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(15));
        enroll_recovery(&mut aggregate, f.third, at(20), at(20));
        begin_ok(&f, &mut aggregate, f.fourth, at(25));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(40));
        assert_eq!(aggregate.generation(), 9);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 10;
        reject(record);
        let mut record = aggregate.to_record();
        set_enrolled(&mut record, f.third, at(15));
        record.generation = 10;
        rehydrate(record).unwrap();

        // Ca chính đổi thao tác cuối thành đăng ký: G at(0),
        // S at(10) thu hồi at(15) là máy chính, slot Consumed
        // T at(35)-at(40), đăng ký cuối T at(40), sàn
        // generation 7. T vừa là ứng viên đăng ký cuối vừa
        // đăng ký sau khi S thu hồi nên không vòng được;
        // generation 8 bất khả thi.
        let mut aggregate = with_secondary(&f);
        promote_ok(&mut aggregate, f.secondary, at(12));
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(15));
        enroll_recovery(&mut aggregate, f.third, at(35), at(40));
        assert_eq!(aggregate.generation(), 7);
        rehydrate(aggregate.to_record()).unwrap();
        let mut record = aggregate.to_record();
        record.generation = 8;
        reject(record);
    }

    #[test]
    fn evidence_session_binding_all_six_assertions() {
        let f = fx();
        let pending = PendingDeviceEnrollmentId::new();
        let operation = DeviceOperationId::new();
        let binding = PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [9; 32],
            digest_version: 1,
        };
        // Constructor cũ không bind với mọi phiên; constructor mới
        // bind exact phiên mình, không bind phiên khác.
        let unbound = VerifiedPendingDeviceRequestAssertion::from_server_verification(
            f.account,
            pending,
            f.secondary,
            binding,
            at(0),
            at(100),
        );
        assert!(!unbound.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));
        let bound = VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
            f.account,
            pending,
            f.secondary,
            binding,
            at(0),
            at(100),
            GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap(),
        );
        assert!(bound.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap()
        ));
        assert!(!bound.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));
        assert_eq!(
            format!("{bound:?}"),
            "VerifiedPendingDeviceRequestAssertion(..)"
        );

        let cancel = VerifiedPendingDeviceCancellationAssertion::from_server_verification(
            f.account,
            pending,
            f.primary,
            at(0),
            at(100),
        );
        assert!(!cancel.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));
        let cancel =
            VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                f.account,
                pending,
                f.primary,
                at(0),
                at(100),
                GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap(),
            );
        assert!(cancel.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap()
        ));
        assert!(!cancel.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));

        let approval = VerifiedPrimaryDeviceApprovalAssertion::from_server_verification(
            f.account,
            operation,
            f.primary,
            f.secondary,
            pending,
            binding,
            at(0),
            at(100),
        );
        assert!(!approval.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));
        let approval =
            VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                f.account,
                operation,
                f.primary,
                f.secondary,
                pending,
                binding,
                at(0),
                at(100),
                GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap(),
            );
        assert!(approval.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap()
        ));
        assert!(!approval.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));

        let recovery = VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
            f.account,
            operation,
            f.secondary,
            pending,
            binding,
            at(0),
            at(100),
        );
        assert!(!recovery.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));
        let recovery =
            VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification_with_session(
                f.account,
                operation,
                f.secondary,
                pending,
                binding,
                at(0),
                at(100),
                GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap(),
            );
        assert!(recovery.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap()
        ));
        assert!(!recovery.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));

        let snapshot = VaultSnapshotId::new();
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        let promote = VerifiedBackupRestorePromotionAssertion::from_server_verification(
            f.account,
            operation,
            f.secondary,
            snapshot,
            1,
            ReauthenticationMethod::RecoveryKey,
            begin_op,
            complete_op,
            [5; 32],
            1,
            false,
            false,
            at(0),
            at(100),
        );
        assert!(!promote.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));
        let promote =
            VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
                f.account,
                operation,
                f.secondary,
                snapshot,
                1,
                ReauthenticationMethod::RecoveryKey,
                begin_op,
                complete_op,
                [5; 32],
                1,
                false,
                false,
                at(0),
                at(100),
                GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap(),
            );
        assert!(promote.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap()
        ));
        assert!(!promote.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));

        let receipt = VerifiedVaultReceiptAssertion::from_server_verification(
            f.account,
            operation,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            snapshot,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(begin_op),
            Some(complete_op),
            Some([5; 32]),
            Some(at(0)),
            Some(1),
            Some(false),
            Some(false),
            at(0),
            at(100),
        );
        assert!(!receipt.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification_with_session(
            f.account,
            operation,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            snapshot,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(begin_op),
            Some(complete_op),
            Some([5; 32]),
            Some(at(0)),
            Some(1),
            Some(false),
            Some(false),
            at(0),
            at(100),
            GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap(),
        );
        assert!(receipt.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(42)).unwrap()
        ));
        assert!(!receipt.is_bound_to_session(
            GrantSessionBinding::from_server_session(uuid::Uuid::new_v4()).unwrap()
        ));
    }

    #[test]
    fn pending_device_debug_redacted_and_public_code_generic() {
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let slot = aggregate.pending_device().unwrap();
        for rendered in [
            format!("{:?}", slot.binding),
            format!("{slot:?}"),
            format!(
                "{:?}",
                PendingDeviceOutcome::PendingCreated { effects: vec![] }
            ),
            format!(
                "{:?}",
                begin_assertion(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(10),
                )
            ),
            format!(
                "{:?}",
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(10),)
            ),
        ] {
            assert!(rendered.ends_with("(..)"), "{rendered}");
            assert!(!rendered.contains(&f.secondary.to_string()), "{rendered}");
            assert!(
                !rendered.contains(&pending_id_for(f.secondary).to_string()),
                "{rendered}"
            );
        }
        for error in [
            DeviceRegistryError::PendingAlreadyExists,
            DeviceRegistryError::PendingNotFound,
            DeviceRegistryError::PendingBindingMismatch,
            DeviceRegistryError::PendingAlreadyCancelled,
            DeviceRegistryError::PendingAlreadyConsumed,
            DeviceRegistryError::PendingExpired,
            DeviceRegistryError::PendingCancelNotAllowed,
        ] {
            assert_eq!(error.public_code(), "device_registry.not_available");
            assert_eq!(error.to_string(), "device registry not available");
            assert_eq!(format!("{error:?}"), "DeviceRegistryError(..)");
        }
    }

    #[test]
    fn qa_pending_generation_max_begin_cancel_overflow_and_exact_retry() {
        // Slot Pending tại generation u64::MAX: thử lại exact
        // không tràn, hủy mới tràn không mutate, begin khác định
        // danh báo slot đang chờ trước kiểm tràn. Gán trực tiếp
        // trường generation để cô lập đường tràn: bản ghi một
        // thiết bị ở generation này bất khả thi qua rehydrate vì
        // trần begin theo ngày chặn số vòng begin/hủy tích lũy
        // trong mọi khoảng thời gian biểu diễn được.
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(900));
        aggregate.generation = u64::MAX;
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(910),
                ),
                policy(),
                at(910),
            ),
            Ok(PendingDeviceOutcome::AlreadyPending)
        );
        assert_eq!(aggregate.pending_device().unwrap().expires_at, at(1800));
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.third,
                    pending_binding(),
                    at(910),
                ),
                policy(),
                at(910),
            ),
            Err(DeviceRegistryError::PendingAlreadyExists)
        );
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(910)),
                policy(),
                at(910),
            ),
            Err(DeviceRegistryError::Overflow)
        );
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(slot.status, PendingDeviceStatus::Pending);
        assert_eq!(slot.terminal_at, None);
        assert_eq!(aggregate.generation(), u64::MAX);
        assert_eq!(aggregate.last_event_at(), at(900));

        // Slot Cancelled tại u64::MAX: thử lại exact cùng actor
        // không tràn, actor khác là đã hủy, begin mới tràn không
        // thay slot terminal.
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        aggregate.generation = u64::MAX;
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(30)),
                policy(),
                at(30),
            ),
            Ok(PendingDeviceOutcome::AlreadyApplied)
        );
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.secondary, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::PendingAlreadyCancelled)
        );
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.third,
                    pending_binding(),
                    at(30),
                ),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::Overflow)
        );
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(slot.status, PendingDeviceStatus::Cancelled);
        assert_eq!(slot.candidate_device_id, f.secondary);
        assert_eq!(aggregate.generation(), u64::MAX);
        assert_eq!(aggregate.last_event_at(), at(20));

        // Slot Consumed tại u64::MAX: begin ứng viên mới tràn,
        // slot đã tiêu hao giữ nguyên. Máy thứ ba giữ surplus ở
        // generation này tới được qua chuyển máy chính trước
        // đăng ký cuối (sổ hai thiết bị thao tác cuối đăng ký ở
        // `u64::MAX` bất khả thi qua rehydrate, surplus chỉ là
        // vòng begin/hủy bị trần begin chặn).
        let f = fx();
        let mut aggregate = with_secondary(&f);
        enroll_ok(&f, &mut aggregate, f.third, at(15));
        let mut record = aggregate.to_record();
        record.generation = u64::MAX;
        let expected = ExpectedDeviceBinding {
            account_id: f.account,
            generation: u64::MAX,
            primary_device_id: f.primary,
        };
        let mut aggregate = AccountDeviceRegistry::rehydrate(record, &expected, at(15)).unwrap();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.fourth,
                    pending_binding(),
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::Overflow)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
        assert_eq!(aggregate.generation(), u64::MAX);
    }

    #[test]
    fn qa_pending_assertion_window_300_301_and_policy_edges_each_path() {
        // Begin: cửa sổ đúng 300 tại giây cuối hợp lệ, now đúng
        // valid_until là ngoài cửa sổ; chính sách 1 với cửa sổ 1
        // hợp lệ; chính sách 0/âm/301 hỏng.
        let f = fx();
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate.begin_pending_device(
                &snap,
                VerifiedPendingDeviceRequestAssertion::from_server_verification(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(10),
                    at(310),
                ),
                policy(),
                at(309),
            ),
            Ok(PendingDeviceOutcome::PendingCreated { .. })
        ));
        assert_eq!(aggregate.pending_device().unwrap().created_at, at(309));
        assert_eq!(aggregate.pending_device().unwrap().expires_at, at(1209));

        let f = fx();
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                VerifiedPendingDeviceRequestAssertion::from_server_verification(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(10),
                    at(310),
                ),
                policy(),
                at(310),
            ),
            Err(DeviceRegistryError::AssertionOutsideValidityWindow)
        );
        assert_eq!(aggregate.pending_device(), None);
        assert!(matches!(
            aggregate.begin_pending_device(
                &snap,
                VerifiedPendingDeviceRequestAssertion::from_server_verification(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(10),
                    at(11),
                ),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 1,
                },
                at(10),
            ),
            Ok(PendingDeviceOutcome::PendingCreated { .. })
        ));
        for bad_policy in [0, -1, 301] {
            let f = fx();
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.begin_pending_device(
                    &snap,
                    begin_assertion(
                        f.account,
                        pending_id_for(f.secondary),
                        f.secondary,
                        pending_binding(),
                        at(10),
                    ),
                    DeviceRegistryPolicy {
                        max_assertion_window_secs: bad_policy,
                    },
                    at(10),
                ),
                Err(DeviceRegistryError::InvalidPolicy)
            );
            assert_eq!(aggregate.pending_device(), None);
            assert_eq!(aggregate.generation(), 1);
        }

        // Hủy: cửa sổ 301 quá dài không mutate; đúng 300 tại giây
        // cuối hủy được.
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                VerifiedPendingDeviceCancellationAssertion::from_server_verification(
                    f.account,
                    pending_id_for(f.secondary),
                    f.primary,
                    at(20),
                    at(321),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AssertionWindowTooLong)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        assert_eq!(aggregate.generation(), 2);
        assert!(matches!(
            aggregate.cancel_pending_device(
                &snap,
                VerifiedPendingDeviceCancellationAssertion::from_server_verification(
                    f.account,
                    pending_id_for(f.secondary),
                    f.primary,
                    at(20),
                    at(320),
                ),
                policy(),
                at(319),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled { .. })
        ));
        assert_eq!(
            aggregate.pending_device().unwrap().terminal_at,
            Some(at(319))
        );

        // Khóa khôi phục: cửa sổ 301 quá dài không tiêu hao; đúng
        // 300 tại giây cuối đăng ký + tiêu hao.
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                EnrollmentEvidence::RecoveryKey(
                    VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                        f.account,
                        operation,
                        f.secondary,
                        pending_id_for(f.secondary),
                        pending_binding(),
                        at(20),
                        at(321),
                    ),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AssertionWindowTooLong)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let operation = DeviceOperationId::new();
        let outcome = aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                EnrollmentEvidence::RecoveryKey(
                    VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                        f.account,
                        operation,
                        f.secondary,
                        pending_id_for(f.secondary),
                        pending_binding(),
                        at(20),
                        at(320),
                    ),
                ),
                policy(),
                at(319),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        assert_eq!(
            aggregate.pending_device().unwrap().terminal_at,
            Some(at(319))
        );

        // Phê duyệt: khẳng định cửa sổ 100 nhưng grant cửa sổ 300
        // với trần chính sách 299 là GrantWindowTooLong không
        // tiêu hao; trần 300 cùng trục đăng ký được.
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        let operation = DeviceOperationId::new();
        let evidence = |operation: DeviceOperationId| EnrollmentEvidence::PrimaryDeviceApproval {
            assertion: VerifiedPrimaryDeviceApprovalAssertion::from_server_verification(
                f.account,
                operation,
                f.primary,
                f.secondary,
                pending_id_for(f.secondary),
                pending_binding(),
                at(20),
                at(120),
            ),
            grant: mint_grant(
                f.account,
                AccountRestriction::None,
                SensitiveAction::AddDevice {
                    new_device: f.secondary,
                },
                operation,
                ReauthenticationMethod::VaultPassword,
                DeviceTrustState::TrustedPrimary,
                Some(f.primary),
                at(20),
                at(320),
                at(20),
            ),
        };
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                evidence(operation),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 299,
                },
                at(20),
            ),
            Err(DeviceRegistryError::GrantWindowTooLong)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let outcome = aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                evidence(operation),
                policy(),
                at(20),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
    }

    #[test]
    fn qa_pending_ttl_i64_max_boundary_and_overflow_no_mutate() {
        // Begin đúng i64::MAX - 900: hạn đúng i64::MAX, còn hạn
        // tại MAX - 1, đăng ký khôi phục giây cuối tiêu hao được
        // và bản ghi dựng lại được.
        let f = fx();
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate);
        let begin_at = UnixSeconds::new(i64::MAX - 900);
        assert!(matches!(
            aggregate.begin_pending_device(
                &snap,
                VerifiedPendingDeviceRequestAssertion::from_server_verification(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    begin_at,
                    UnixSeconds::new(i64::MAX - 600),
                ),
                policy(),
                begin_at,
            ),
            Ok(PendingDeviceOutcome::PendingCreated { .. })
        ));
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(slot.expires_at, UnixSeconds::new(i64::MAX));
        assert_eq!(
            aggregate.active_pending_device(UnixSeconds::new(i64::MAX - 1)),
            Some(slot)
        );
        assert_eq!(
            aggregate.active_pending_device(UnixSeconds::new(i64::MAX)),
            None
        );
        let operation = DeviceOperationId::new();
        let enroll_at = UnixSeconds::new(i64::MAX - 1);
        let outcome = aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                EnrollmentEvidence::RecoveryKey(
                    VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                        f.account,
                        operation,
                        f.secondary,
                        pending_id_for(f.secondary),
                        pending_binding(),
                        enroll_at,
                        UnixSeconds::new(i64::MAX),
                    ),
                ),
                policy(),
                enroll_at,
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        let restored = AccountDeviceRegistry::rehydrate(
            aggregate.to_record(),
            &expected_for(&f, &aggregate),
            enroll_at,
        )
        .unwrap();
        assert_eq!(
            restored.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );

        // Begin muộn hơn một giây: hạn tràn i64 là Overflow,
        // không ghi slot/generation/last_event.
        for begin_at in [i64::MAX - 899, i64::MAX - 100] {
            let f = fx();
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            let begin_at = UnixSeconds::new(begin_at);
            assert_eq!(
                aggregate.begin_pending_device(
                    &snap,
                    VerifiedPendingDeviceRequestAssertion::from_server_verification(
                        f.account,
                        pending_id_for(f.secondary),
                        f.secondary,
                        pending_binding(),
                        begin_at,
                        UnixSeconds::new(begin_at.get() + 100),
                    ),
                    policy(),
                    begin_at,
                ),
                Err(DeviceRegistryError::Overflow)
            );
            assert_eq!(aggregate.pending_device(), None);
            assert_eq!(aggregate.generation(), 1);
            assert_eq!(aggregate.last_event_at(), T0);
        }
    }

    #[test]
    fn qa_pending_interleaved_exact_retry_after_begin_cancel_keeps_new_slot() {
        // Đăng ký là thao tác cuối; begin/hủy/begin xen kẽ không
        // ghi đè thao tác cuối nên thử lại exact đăng ký vẫn
        // AlreadyApplied và không tiêu hao slot pending mới.
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        begin_ok(&f, &mut aggregate, f.third, at(30));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        assert_eq!(aggregate.generation(), 6);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(60)),
                policy(),
                at(60),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(slot.candidate_device_id, f.fourth);
        assert_eq!(slot.status, PendingDeviceStatus::Pending);
        assert_eq!(aggregate.generation(), 6);
        assert_eq!(aggregate.last_event_at(), at(50));
        assert_eq!(aggregate.devices().len(), 2);

        // Slot đã bị thay: hủy định danh cũ là PendingNotFound
        // (không còn AlreadyApplied), begin lại trục cũ là
        // PendingAlreadyExists vì slot mới đang chờ.
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(60)),
                policy(),
                at(60),
            ),
            Err(DeviceRegistryError::PendingNotFound)
        );
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id_for(f.third),
                    f.third,
                    pending_binding(),
                    at(60),
                ),
                policy(),
                at(60),
            ),
            Err(DeviceRegistryError::PendingAlreadyExists)
        );

        // Hủy slot hiện tại rồi thay bằng begin mới: thử lại hủy
        // định danh vừa thay cũng PendingNotFound.
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.fourth), f.fourth, at(60)),
                policy(),
                at(60),
            )
            .unwrap();
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.fourth), f.fourth, at(70)),
                policy(),
                at(70),
            ),
            Ok(PendingDeviceOutcome::AlreadyApplied)
        );
        begin_ok(&f, &mut aggregate, f.stranger, at(70));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.fourth), f.fourth, at(80)),
                policy(),
                at(80),
            ),
            Err(DeviceRegistryError::PendingNotFound)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().candidate_device_id,
            f.stranger
        );
    }

    #[test]
    fn qa_pending_restriction_exact_retry_asymmetry() {
        // Hạn chế chờ đổi email: thử lại exact begin vẫn bị chặn
        // như đăng ký, nhưng hủy + thử lại exact hủy được phép;
        // hạn chế không rõ/tài khoản không hoạt động chặn cả thử
        // lại hủy.
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let restricted = snapshot_with(
            &f,
            &aggregate,
            AccountState::Active,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        assert_eq!(
            aggregate.begin_pending_device(
                &restricted,
                begin_assertion(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(aggregate.generation(), 2);
        assert!(matches!(
            aggregate.cancel_pending_device(
                &restricted,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(20)),
                policy(),
                at(20),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled { .. })
        ));
        assert_eq!(
            aggregate.cancel_pending_device(
                &restricted,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(30)),
                policy(),
                at(30),
            ),
            Ok(PendingDeviceOutcome::AlreadyApplied)
        );
        let unknown_restriction = snapshot_with(
            &f,
            &aggregate,
            AccountState::Active,
            AccountRestriction::Unknown,
        );
        assert_eq!(
            aggregate.cancel_pending_device(
                &unknown_restriction,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::RestrictionUnknown)
        );
        let inactive = snapshot_with(
            &f,
            &aggregate,
            AccountState::Inactive,
            AccountRestriction::None,
        );
        assert_eq!(
            aggregate.cancel_pending_device(
                &inactive,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::AccountNotActive)
        );
        assert_eq!(
            aggregate.begin_pending_device(
                &restricted,
                begin_assertion(
                    f.account,
                    pending_id_for(f.third),
                    f.third,
                    pending_binding(),
                    at(30),
                ),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Cancelled
        );

        // Đăng ký dưới hạn chế bị chặn trước kiểm slot, pending
        // không tiêu hao; gỡ hạn chế cùng pending đăng ký được.
        begin_ok(&f, &mut aggregate, f.third, at(40));
        let restricted = snapshot_with(
            &f,
            &aggregate,
            AccountState::Active,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &restricted,
                approval(&f, operation, f.primary, f.third, at(50)),
                policy(),
                at(50),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(50)),
                policy(),
                at(50),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
    }

    #[test]
    fn qa_pending_former_primary_cannot_cancel_or_approve_after_promote() {
        // Sau chuyển máy chính, máy chính cũ thành phụ: không hủy
        // pending, không phê duyệt đăng ký (pending không tiêu
        // hao); máy chính mới làm được cả hai, ứng viên tự hủy
        // được.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        assert_eq!(aggregate.primary_device_id(), f.secondary);
        begin_ok(&f, &mut aggregate, f.third, at(30));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::PendingCancelNotAllowed)
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(40)),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::ApproverNotPrimary)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let outcome = aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.secondary, f.third, at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));

        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.fourth), f.secondary, at(60)),
                policy(),
                at(60),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled { .. })
        ));
        begin_ok(&f, &mut aggregate, f.stranger, at(70));
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.stranger), f.stranger, at(80)),
                policy(),
                at(80),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled { .. })
        ));
    }

    #[test]
    fn qa_pending_rehydrate_interleaved_continue_and_forged_axes() {
        // Lịch sử xen kẽ đăng ký/begin/hủy/begin: dựng lại được
        // và vận hành tiếp (hủy, begin, đăng ký khôi phục, thử
        // lại exact) trên aggregate đã dựng lại.
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        begin_ok(&f, &mut aggregate, f.third, at(30));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        assert_eq!(aggregate.generation(), 6);

        let mut restored = AccountDeviceRegistry::rehydrate(
            aggregate.to_record(),
            &expected_for(&f, &aggregate),
            at(50),
        )
        .unwrap();
        assert_eq!(restored.pending_device(), aggregate.pending_device());
        let snap = snapshot(&f, &restored);
        assert!(matches!(
            restored.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.fourth), f.primary, at(60)),
                policy(),
                at(60),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled { .. })
        ));
        begin_ok(&f, &mut restored, f.stranger, at(70));
        let snap = snapshot(&f, &restored);
        let operation = DeviceOperationId::new();
        let outcome = restored
            .enroll_device(
                operation,
                f.stranger,
                &snap,
                recovery_enroll(&f, operation, f.stranger, at(80)),
                policy(),
                at(80),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        assert_eq!(
            restored.enroll_device(
                operation,
                f.stranger,
                &snap,
                recovery_enroll(&f, operation, f.stranger, at(90)),
                policy(),
                at(90),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );

        // Giả mạo từng trục trên cùng bản ghi thật đều
        // InvalidRecord: hạn lệch TTL, ứng viên đã trong sổ,
        // Pending mang terminal, digest 0, generation dưới sàn
        // parity, last_event lệch mốc pending, hủy sau đăng ký
        // cuối bởi máy phụ, Consumed ứng viên vắng sổ.
        let forged = |mutate: &dyn Fn(&mut AccountDeviceRegistryRecord)| {
            let mut record = aggregate.to_record();
            mutate(&mut record);
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            assert_eq!(
                AccountDeviceRegistry::rehydrate(record, &expected, at(50)).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        };
        forged(&|record| {
            record.pending_device.as_mut().unwrap().expires_at = at(951);
        });
        forged(&|record| {
            record.pending_device.as_mut().unwrap().candidate_device_id = f.secondary;
        });
        forged(&|record| {
            record.pending_device.as_mut().unwrap().terminal_at = Some(at(50));
        });
        forged(&|record| {
            record
                .pending_device
                .as_mut()
                .unwrap()
                .binding
                .platform_digest = [0; 32];
        });
        forged(&|record| {
            record.generation = 5;
        });
        forged(&|record| {
            record.last_event_at = at(49);
        });
        forged(&|record| {
            record.last_event_at = at(51);
        });
        forged(&|record| {
            let pending = record.pending_device.as_mut().unwrap();
            pending.status = PendingDeviceStatus::Cancelled;
            pending.terminal_at = Some(at(50));
            pending.cancelled_by_device_id = Some(f.secondary);
            record.generation = 7;
        });
        forged(&|record| {
            let pending = record.pending_device.as_mut().unwrap();
            pending.status = PendingDeviceStatus::Consumed;
            pending.terminal_at = Some(at(50));
        });
    }

    #[test]
    fn qa_pending_debug_and_public_code_all_variants_redacted() {
        let f = fx();
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        for outcome in [
            PendingDeviceOutcome::PendingCreated { effects: vec![] },
            PendingDeviceOutcome::AlreadyPending,
            PendingDeviceOutcome::PendingCancelled { effects: vec![] },
            PendingDeviceOutcome::AlreadyApplied,
        ] {
            assert_eq!(format!("{outcome:?}"), "PendingDeviceOutcome(..)");
        }
        let operation = DeviceOperationId::new();
        let rendered = [
            format!("{:?}", aggregate.pending_device().unwrap().binding),
            format!(
                "{:?}",
                approval(&f, operation, f.primary, f.secondary, at(10))
            ),
            format!("{:?}", recovery_enroll(&f, operation, f.secondary, at(10))),
            format!("{:?}", aggregate.to_record()),
            format!("{:?}", snapshot(&f, &aggregate)),
            format!("{:?}", aggregate.last_operation()),
        ];
        for rendered in rendered {
            assert!(!rendered.contains(&f.account.to_string()), "{rendered}");
            assert!(!rendered.contains(&f.primary.to_string()), "{rendered}");
            assert!(!rendered.contains(&f.secondary.to_string()), "{rendered}");
            assert!(
                !rendered.contains(&pending_id_for(f.secondary).to_string()),
                "{rendered}"
            );
        }
        assert_eq!(
            format!("{:?}", aggregate.pending_device().unwrap().binding),
            "PendingDeviceBinding(..)"
        );
        let aggregate_debug = format!("{aggregate:?}");
        assert!(
            aggregate_debug.contains("generation: 2"),
            "{aggregate_debug}"
        );
        assert!(!aggregate_debug.contains(&f.primary.to_string()));
        for error in [
            DeviceRegistryError::PendingAlreadyExists,
            DeviceRegistryError::PendingNotFound,
            DeviceRegistryError::PendingBindingMismatch,
            DeviceRegistryError::PendingAlreadyCancelled,
            DeviceRegistryError::PendingAlreadyConsumed,
            DeviceRegistryError::PendingExpired,
            DeviceRegistryError::PendingCancelNotAllowed,
            DeviceRegistryError::Overflow,
            DeviceRegistryError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "device_registry.not_available");
            assert_eq!(error.to_string(), "device registry not available");
            assert_eq!(format!("{error:?}"), "DeviceRegistryError(..)");
        }
    }

    fn push_recipients(
        aggregate: &AccountDeviceRegistry,
        subject: DeviceId,
    ) -> Vec<DeviceNotificationRecipient> {
        aggregate.device_enrollment_notification_recipients(subject)
    }

    fn expected_recipients(mut push: Vec<DeviceId>) -> Vec<DeviceNotificationRecipient> {
        push.sort();
        let mut recipients: Vec<DeviceNotificationRecipient> = push
            .into_iter()
            .map(|device_id| DeviceNotificationRecipient::PushDevice { device_id })
            .collect();
        recipients.push(DeviceNotificationRecipient::CurrentEmailIdentity);
        recipients
    }

    #[test]
    fn enrollment_notification_recipients_table_ac28() {
        let f = fx();
        let mut aggregate = agg(&f);
        enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        enroll_ok(&f, &mut aggregate, f.fourth, at(30));
        revoke_ok(&f, &mut aggregate, f.primary, f.fourth, at(40));
        // Chính + 2 phụ Active + 1 Revoked + ứng viên lạ: push mọi
        // Active trừ ứng viên đúng thứ tự lưu trữ đã sắp xếp, đúng
        // một email hiện tại ở cuối; máy Revoked không nhận.
        assert_eq!(
            push_recipients(&aggregate, f.stranger),
            expected_recipients(vec![f.primary, f.secondary, f.third])
        );
        // Chủ thể đã Active sau đăng ký bị loại, máy chính phê
        // duyệt (actor) vẫn nhận.
        assert_eq!(
            push_recipients(&aggregate, f.secondary),
            expected_recipients(vec![f.primary, f.third])
        );
        // Máy chính Revoked: máy phụ Active + email vẫn nhận.
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(50));
        assert_eq!(
            push_recipients(&aggregate, f.stranger),
            expected_recipients(vec![f.secondary, f.third])
        );
        // Không còn máy Active nào ngoài chủ thể: chỉ email,
        // không chặn begin/đăng ký (hàm thuần, không lỗi).
        let only_primary = agg(&f);
        assert_eq!(
            push_recipients(&only_primary, f.primary),
            vec![DeviceNotificationRecipient::CurrentEmailIdentity]
        );
        // Không máy Active nào cả: vẫn đúng một email.
        let mut none_active = agg(&f);
        none_active.devices[0].status = DeviceStatus::Revoked;
        none_active.devices[0].revoked_at = Some(at(10));
        assert_eq!(
            push_recipients(&none_active, f.stranger),
            vec![DeviceNotificationRecipient::CurrentEmailIdentity]
        );
    }

    #[test]
    fn revoked_notification_recipients_table() {
        let f = fx();
        let mut aggregate = agg(&f);
        enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        enroll_ok(&f, &mut aggregate, f.fourth, at(30));
        // Hỏi trước mutation cũng loại chủ thể tường minh: máy sắp
        // bị thu hồi không nằm trong bảng của chính sự kiện đó.
        assert_eq!(
            aggregate.device_revoked_notification_recipients(f.fourth),
            expected_recipients(vec![f.primary, f.secondary, f.third])
        );
        // Thu hồi máy phụ: đúng một hiệu ứng thông báo, bảng sau
        // mutation push mọi Active còn lại gồm actor máy chính +
        // đúng một email hiện tại; máy bị thu hồi không nhận.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .revoke_device(
                operation,
                f.fourth,
                &snap,
                revoke_grant(&f, operation, f.primary, f.fourth, at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        let DeviceRegistryOutcome::Revoked { effects } = outcome else {
            panic!("expected Revoked");
        };
        assert_eq!(
            effects
                .iter()
                .filter(|effect| matches!(effect, DeviceRegistryEffect::NotifyDeviceRevoked { .. }))
                .count(),
            1
        );
        assert_eq!(
            aggregate.device_revoked_notification_recipients(f.fourth),
            expected_recipients(vec![f.primary, f.secondary, f.third])
        );
        // Thu hồi máy chính bởi máy phụ: máy phụ còn lại (gồm
        // actor) + email; máy chính bị thu hồi và máy phụ đã thu
        // hồi trước đều không nhận.
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(50));
        assert_eq!(
            aggregate.device_revoked_notification_recipients(f.primary),
            expected_recipients(vec![f.secondary, f.third])
        );
        // Thu hồi tiếp tới khi còn một máy Active: chỉ máy đó +
        // email; hỏi bảng cho chính máy Active cuối thì chỉ
        // email, không lỗi/không chặn.
        revoke_ok(&f, &mut aggregate, f.third, f.secondary, at(60));
        assert_eq!(
            aggregate.device_revoked_notification_recipients(f.secondary),
            expected_recipients(vec![f.third])
        );
        assert_eq!(
            aggregate.device_revoked_notification_recipients(f.third),
            vec![DeviceNotificationRecipient::CurrentEmailIdentity]
        );
    }

    #[test]
    fn primary_transferred_notification_recipients_table() {
        let f = fx();
        // Chỉ đúng cặp máy chủ thể: chuyển trực tiếp xong máy cũ
        // còn Active thành phụ, máy mới là chính — cả hai bị
        // loại, chỉ email hiện tại, không chặn chuyển.
        let mut pair = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &pair);
        pair.promote_primary_internal(
            operation,
            f.secondary,
            &snap,
            direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
            policy(),
            at(20),
        )
        .unwrap();
        assert_eq!(
            pair.trust_state(Some(f.primary)),
            DeviceTrustState::TrustedSecondary
        );
        assert_eq!(
            pair.primary_transferred_notification_recipients(f.primary, f.secondary),
            vec![DeviceNotificationRecipient::CurrentEmailIdentity]
        );
        // Bốn máy: chuyển trực tiếp, nhân chứng là hai máy phụ
        // còn lại + email; cả máy cũ Active lẫn máy mới Active
        // đều không nhận push của chính sự kiện chuyển.
        let mut aggregate = agg(&f);
        enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        enroll_ok(&f, &mut aggregate, f.third, at(20));
        enroll_ok(&f, &mut aggregate, f.fourth, at(30));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(40)),
                policy(),
                at(40),
            )
            .unwrap();
        let DeviceRegistryOutcome::Promoted { effects } = outcome else {
            panic!("expected Promoted");
        };
        assert_eq!(
            effects
                .iter()
                .filter(|effect| matches!(
                    effect,
                    DeviceRegistryEffect::NotifyPrimaryTransferred { .. }
                ))
                .count(),
            1
        );
        assert_eq!(
            aggregate.primary_transferred_notification_recipients(f.primary, f.secondary),
            expected_recipients(vec![f.third, f.fourth])
        );
        // Máy chính mới bị thu hồi rồi khôi phục sao lưu chuyển
        // sang máy phụ khác: máy cũ đã Revoked vẫn bị loại, máy
        // mới bị loại, nhân chứng là máy chính đầu tiên còn
        // Active thành phụ + máy phụ còn lại + email.
        revoke_ok(&f, &mut aggregate, f.third, f.secondary, at(50));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary(
                operation,
                f.third,
                &snap,
                backup_promote(
                    &f,
                    operation,
                    f.secondary,
                    f.third,
                    VaultSnapshotId::new(),
                    at(60),
                ),
                policy(),
                at(60),
            )
            .unwrap();
        assert_eq!(
            aggregate.primary_transferred_notification_recipients(f.secondary, f.third),
            expected_recipients(vec![f.primary, f.fourth])
        );
    }

    #[test]
    fn qa_revoked_transferred_recipients_cap_and_order_boundaries() {
        // QA biên: đủ trần 10 Active, thứ tự DeviceId tăng dần
        // không theo vai/thứ tự đăng ký; thu hồi một máy phụ thì
        // bảng còn 9 push + email; chuyển máy chính tiếp thì
        // bảng còn 7 push nhân chứng + email, cả cặp chủ thể và
        // máy đã thu hồi đều vắng mặt, không trùng push.
        let dev = |n: u128| DeviceId::from_uuid(uuid::Uuid::from_u128(n)).unwrap();
        let f = Fx {
            account: AccountId::new(),
            other_account: AccountId::new(),
            primary: dev(900),
            secondary: dev(800),
            third: dev(700),
            fourth: dev(600),
            stranger: dev(999),
        };
        let mut aggregate = agg(&f);
        for (index, n) in [800_u128, 700, 600, 500, 400, 300, 200, 100, 50]
            .into_iter()
            .enumerate()
        {
            enroll_ok(&f, &mut aggregate, dev(n), at(10 + index as i64 * 86_400));
        }
        let cap_at = 10 + 8 * 86_400 + 10;
        revoke_ok(&f, &mut aggregate, f.primary, dev(50), at(cap_at));
        let after_revoke = aggregate.device_revoked_notification_recipients(dev(50));
        assert_eq!(
            after_revoke,
            expected_recipients(
                [100_u128, 200, 300, 400, 500, 600, 700, 800, 900]
                    .into_iter()
                    .map(dev)
                    .collect()
            )
        );
        assert_eq!(after_revoke.len(), 10);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(
                    &f,
                    operation,
                    f.secondary,
                    VaultSnapshotId::new(),
                    at(cap_at + 10),
                ),
                policy(),
                at(cap_at + 10),
            )
            .unwrap();
        let after_transfer =
            aggregate.primary_transferred_notification_recipients(f.primary, f.secondary);
        assert_eq!(
            after_transfer,
            expected_recipients(
                [100_u128, 200, 300, 400, 500, 600, 700]
                    .into_iter()
                    .map(dev)
                    .collect()
            )
        );
        assert_eq!(after_transfer.len(), 8);
        // Hỏi bảng với cặp chủ thể đảo thứ tự vẫn loại cả hai
        // máy (tập chủ thể, không phụ thuộc thứ tự tham số).
        assert_eq!(
            aggregate.primary_transferred_notification_recipients(f.secondary, f.primary),
            after_transfer
        );
    }

    #[test]
    fn pending_begun_effect_once_retry_and_replacement_ac28() {
        let f = fx();
        let mut aggregate = agg(&f);
        let pending_id = PendingDeviceEnrollmentId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id,
                    f.secondary,
                    pending_binding(),
                    at(10),
                ),
                policy(),
                at(10),
            )
            .unwrap();
        assert_eq!(
            outcome,
            PendingDeviceOutcome::PendingCreated {
                effects: vec![DeviceRegistryEffect::NotifyPendingDeviceBegun {
                    pending_id,
                    candidate_device_id: f.secondary,
                }],
            }
        );
        // Thử lại exact: AlreadyPending, không hiệu ứng, không
        // tăng generation, không gia hạn.
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id,
                    f.secondary,
                    pending_binding(),
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Ok(PendingDeviceOutcome::AlreadyPending)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.pending_device().unwrap().expires_at, at(910));
        // Begin bị từ chối khi slot còn hạn: không hiệu ứng,
        // trạng thái nguyên.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.third,
                    pending_binding(),
                    at(30),
                ),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::PendingAlreadyExists)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.pending_device().unwrap().pending_id, pending_id);
        // Thay slot hết hạn: begun với định danh mới.
        let replacement = PendingDeviceEnrollmentId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(f.account, replacement, f.third, pending_binding(), at(910)),
                policy(),
                at(910),
            ),
            Ok(PendingDeviceOutcome::PendingCreated {
                effects: vec![DeviceRegistryEffect::NotifyPendingDeviceBegun {
                    pending_id: replacement,
                    candidate_device_id: f.third,
                }],
            })
        );
        // Thay slot đã hủy: begun với định danh mới nữa.
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, replacement, f.third, at(920)),
                policy(),
                at(920),
            )
            .unwrap();
        let after_cancel = PendingDeviceEnrollmentId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    after_cancel,
                    f.fourth,
                    pending_binding(),
                    at(930)
                ),
                policy(),
                at(930),
            ),
            Ok(PendingDeviceOutcome::PendingCreated {
                effects: vec![DeviceRegistryEffect::NotifyPendingDeviceBegun {
                    pending_id: after_cancel,
                    candidate_device_id: f.fourth,
                }],
            })
        );
    }

    #[test]
    fn pending_cancelled_effect_canceller_class_and_rejections_ac28() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        // Máy chính hủy: lớp Primary, đúng một hiệu ứng; actor
        // máy chính vẫn trong bảng người nhận, ứng viên không.
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(30)),
                policy(),
                at(30),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled {
                effects: vec![DeviceRegistryEffect::NotifyPendingDeviceCancelled {
                    pending_id: pending_id_for(f.third),
                    candidate_device_id: f.third,
                    cancelled_by: PendingDeviceCanceller::Primary,
                }],
            })
        );
        assert_eq!(
            push_recipients(&aggregate, f.third),
            expected_recipients(vec![f.primary, f.secondary])
        );
        // Thử lại exact cùng actor: AlreadyApplied, không hiệu ứng.
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.primary, at(40)),
                policy(),
                at(40),
            ),
            Ok(PendingDeviceOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        // Ứng viên tự hủy: lớp Candidate.
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.fourth), f.fourth, at(60)),
                policy(),
                at(60),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled {
                effects: vec![DeviceRegistryEffect::NotifyPendingDeviceCancelled {
                    pending_id: pending_id_for(f.fourth),
                    candidate_device_id: f.fourth,
                    cancelled_by: PendingDeviceCanceller::Candidate,
                }],
            })
        );
        // Máy phụ/lạ hủy bị từ chối, trạng thái nguyên.
        begin_ok(&f, &mut aggregate, f.stranger, at(70));
        let generation = aggregate.generation();
        for actor in [f.secondary, DeviceId::new()] {
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(f.stranger), actor, at(80)),
                    policy(),
                    at(80),
                ),
                Err(DeviceRegistryError::PendingCancelNotAllowed)
            );
            assert_eq!(aggregate.generation(), generation);
            assert_eq!(
                aggregate.pending_device().unwrap().status,
                PendingDeviceStatus::Pending
            );
        }
        // Hết hạn: hủy bị từ chối, không transition/thông báo.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.stranger), f.primary, at(970)),
                policy(),
                at(970),
            ),
            Err(DeviceRegistryError::PendingExpired)
        );
        assert_eq!(aggregate.generation(), generation);
        // Đã tiêu hao: hủy bị từ chối, trạng thái nguyên.
        let mut consumed = agg(&f);
        enroll_ok(&f, &mut consumed, f.secondary, at(10));
        let generation = consumed.generation();
        let snap = snapshot(&f, &consumed);
        assert_eq!(
            consumed.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::PendingAlreadyConsumed)
        );
        assert_eq!(consumed.generation(), generation);
    }

    #[test]
    fn enroll_both_paths_recipients_and_exact_retry_no_renotify_ac28() {
        let f = fx();
        // Đường phê duyệt máy chính: thứ tự hiệu ứng cũ, bảng
        // người nhận sau mutation loại chủ thể, giữ máy phê duyệt.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(10)),
                policy(),
                at(10),
            )
            .unwrap();
        assert_eq!(
            outcome,
            DeviceRegistryOutcome::Enrolled {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::DeviceEnrolled {
                            method: EnrollmentMethod::PrimaryDeviceApproval,
                        },
                    },
                    DeviceRegistryEffect::ProvisionDeviceKeys {
                        device_id: f.secondary,
                    },
                    DeviceRegistryEffect::NotifyDeviceEnrolled {
                        device_id: f.secondary,
                    },
                ],
            }
        );
        assert_eq!(
            push_recipients(&aggregate, f.secondary),
            expected_recipients(vec![f.primary])
        );
        // Exact-retry: AlreadyApplied, không thông báo lại.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        // Đường khóa khôi phục: cùng thứ tự hiệu ứng, cùng bảng.
        let mut recovered = agg(&f);
        begin_ok(&f, &mut recovered, f.third, at(10));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &recovered);
        let outcome = recovered
            .enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(10)),
                policy(),
                at(10),
            )
            .unwrap();
        assert_eq!(
            outcome,
            DeviceRegistryOutcome::Enrolled {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::DeviceEnrolled {
                            method: EnrollmentMethod::RecoveryKey,
                        },
                    },
                    DeviceRegistryEffect::ProvisionDeviceKeys { device_id: f.third },
                    DeviceRegistryEffect::NotifyDeviceEnrolled { device_id: f.third },
                ],
            }
        );
        assert_eq!(
            push_recipients(&recovered, f.third),
            expected_recipients(vec![f.primary])
        );
        let snap = snapshot(&f, &recovered);
        assert_eq!(
            recovered.enroll_device(
                operation,
                f.third,
                &snap,
                recovery_enroll(&f, operation, f.third, at(20)),
                policy(),
                at(20),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
    }

    #[test]
    fn qa_recipients_zero_one_ten_active_subject_and_order_ac28() {
        // QA độc lập AC-28: biên 0/1/10 Active, chủ thể là máy
        // chính/phụ/ứng viên lạ/đã thu hồi, thứ tự người nhận là
        // thứ tự DeviceId tăng dần (không theo vai, không theo thứ
        // tự đăng ký), email đúng một ở cuối, không trùng push.
        let dev = |n: u128| DeviceId::from_uuid(uuid::Uuid::from_u128(n)).unwrap();
        let f = Fx {
            account: AccountId::new(),
            other_account: AccountId::new(),
            primary: dev(900),
            secondary: dev(800),
            third: dev(700),
            fourth: dev(600),
            stranger: dev(999),
        };
        let email_only = vec![DeviceNotificationRecipient::CurrentEmailIdentity];
        // 1 Active: chủ thể là chính máy đó thì chỉ email; ứng
        // viên lạ thì máy chính + email.
        let one = agg(&f);
        assert_eq!(push_recipients(&one, f.primary), email_only);
        assert_eq!(
            push_recipients(&one, f.stranger),
            expected_recipients(vec![f.primary])
        );
        // 0 Active (trạng thái dựng trực tiếp: thu hồi không tới
        // được vì tự thu hồi bị cấm và máy Active cuối không có
        // actor khác): begin + đăng ký khóa khôi phục không bị
        // chặn, người nhận chỉ email cả trước lẫn sau đăng ký.
        let mut zero = agg(&f);
        zero.devices[0].status = DeviceStatus::Revoked;
        zero.devices[0].revoked_at = Some(at(10));
        assert_eq!(push_recipients(&zero, f.secondary), email_only);
        begin_ok(&f, &mut zero, f.secondary, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &zero);
        let outcome = zero
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                recovery_enroll(&f, operation, f.secondary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        assert_eq!(push_recipients(&zero, f.secondary), email_only);
        // 10 Active: máy chính mang DeviceId lớn nhất, chín máy
        // phụ đăng ký theo thứ tự DeviceId giảm dần, giãn một cửa
        // sổ tần suất mỗi lần để trần Active là trục duy nhất.
        let mut aggregate = agg(&f);
        let secondaries = [800_u128, 700, 600, 500, 400, 300, 200, 100, 50];
        for (index, n) in secondaries.into_iter().enumerate() {
            enroll_ok(&f, &mut aggregate, dev(n), at(10 + index as i64 * 86_400));
        }
        let sorted_push: Vec<DeviceId> = [50_u128, 100, 200, 300, 400, 500, 600, 700, 800, 900]
            .into_iter()
            .map(dev)
            .collect();
        let mut expected: Vec<DeviceNotificationRecipient> = sorted_push
            .iter()
            .map(|device_id| DeviceNotificationRecipient::PushDevice {
                device_id: *device_id,
            })
            .collect();
        expected.push(DeviceNotificationRecipient::CurrentEmailIdentity);
        let recipients = push_recipients(&aggregate, f.stranger);
        assert_eq!(recipients, expected);
        assert_eq!(recipients.len(), 11);
        // Chủ thể là máy chính: chín máy phụ + email. Chủ thể là
        // máy phụ: máy chính vẫn nhận, đúng máy phụ đó bị loại.
        assert_eq!(
            push_recipients(&aggregate, f.primary),
            expected_recipients(sorted_push[..9].to_vec())
        );
        assert_eq!(
            push_recipients(&aggregate, f.secondary),
            expected_recipients(
                sorted_push
                    .iter()
                    .copied()
                    .filter(|device_id| *device_id != f.secondary)
                    .collect()
            )
        );
        // Đủ trần 10: begin ứng viên thứ mười một vẫn qua và bảng
        // đủ mười push + email; đăng ký bị trần chặn không tiêu
        // hao pending; hủy bởi máy chính xong bảng không đổi.
        let cap_at = 10 + 8 * 86_400 + 10;
        begin_ok(&f, &mut aggregate, f.stranger, at(cap_at));
        assert_eq!(push_recipients(&aggregate, f.stranger), expected);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.stranger,
                &snap,
                approval(&f, operation, f.primary, f.stranger, at(cap_at)),
                policy(),
                at(cap_at),
            ),
            Err(DeviceRegistryError::TrustedDeviceLimitReached)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .cancel_pending_device(
                    &snap,
                    cancel_assertion(
                        f.account,
                        pending_id_for(f.stranger),
                        f.primary,
                        at(cap_at + 10)
                    ),
                    policy(),
                    at(cap_at + 10),
                )
                .unwrap(),
            PendingDeviceOutcome::PendingCancelled { .. }
        ));
        assert_eq!(push_recipients(&aggregate, f.stranger), expected);
        // Máy đã thu hồi không bao giờ nhận, kể cả khi nó là chủ
        // thể được hỏi.
        revoke_ok(&f, &mut aggregate, f.primary, dev(50), at(cap_at + 20));
        let without_revoked = expected_recipients(sorted_push[1..].to_vec());
        assert_eq!(push_recipients(&aggregate, f.stranger), without_revoked);
        assert_eq!(push_recipients(&aggregate, dev(50)), without_revoked);
    }

    #[test]
    fn qa_begin_cancel_enroll_interleaving_effects_once_ac28() {
        // QA độc lập AC-28: xen kẽ begin/hủy/begin lại cùng ứng
        // viên (định danh pending mới)/đăng ký/hủy sau tiêu hao/
        // begin ứng viên đã đăng ký/lệch digest/hủy/đăng ký sau
        // hủy/begin lại/khóa khôi phục — mỗi bước Applied đúng một
        // hiệu ứng thông báo, bước bị từ chối không hiệu ứng và
        // không đổi generation/slot.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(f.third), f.third, at(30)),
                    policy(),
                    at(30),
                )
                .unwrap(),
            PendingDeviceOutcome::PendingCancelled { .. }
        ));
        // Cùng ứng viên begin lại bằng định danh pending mới qua;
        // đăng ký khớp định danh mới thành công, đúng một
        // NotifyDeviceEnrolled, chủ thể bị loại khỏi bảng.
        let second_pending = PendingDeviceEnrollmentId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .begin_pending_device(
                    &snap,
                    begin_assertion(
                        f.account,
                        second_pending,
                        f.third,
                        pending_binding(),
                        at(40)
                    ),
                    policy(),
                    at(40),
                )
                .unwrap(),
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    f.third,
                    second_pending,
                    pending_binding(),
                    at(40),
                    at(340),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(40),
            )
            .unwrap();
        let DeviceRegistryOutcome::Enrolled { effects } = outcome else {
            panic!("expected Enrolled");
        };
        assert_eq!(
            effects
                .iter()
                .filter(|effect| matches!(
                    effect,
                    DeviceRegistryEffect::NotifyDeviceEnrolled { .. }
                ))
                .count(),
            1
        );
        assert_eq!(
            push_recipients(&aggregate, f.third),
            expected_recipients(vec![f.primary, f.secondary])
        );
        // Hủy slot đã tiêu hao và begin lại ứng viên đã đăng ký
        // đều bị từ chối nguyên trạng.
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, second_pending, f.primary, at(50)),
                policy(),
                at(50),
            ),
            Err(DeviceRegistryError::PendingAlreadyConsumed)
        );
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.third,
                    pending_binding(),
                    at(60),
                ),
                policy(),
                at(60),
            ),
            Err(DeviceRegistryError::CandidateAlreadyRegistered)
        );
        assert_eq!(aggregate.generation(), generation);
        // Lệch digest lúc đăng ký không tiêu hao pending; hủy
        // xong đăng ký bị từ chối; begin lại định danh mới rồi
        // khóa khôi phục đăng ký được.
        let fourth_pending = PendingDeviceEnrollmentId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    fourth_pending,
                    f.fourth,
                    pending_binding(),
                    at(70),
                ),
                policy(),
                at(70),
            )
            .unwrap();
        let wrong_binding = PendingDeviceBinding {
            fingerprint_digest: [9; 32],
            platform_digest: [8; 32],
            digest_version: PendingDeviceBinding::SUPPORTED_DIGEST_VERSION,
        };
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.fourth,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    f.fourth,
                    fourth_pending,
                    wrong_binding,
                    at(70),
                    at(370),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(70),
            ),
            Err(DeviceRegistryError::PendingBindingMismatch)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, fourth_pending, f.primary, at(80)),
                policy(),
                at(80),
            )
            .unwrap();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.fourth,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    f.fourth,
                    fourth_pending,
                    pending_binding(),
                    at(90),
                    at(390),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(90),
            ),
            Err(DeviceRegistryError::PendingAlreadyCancelled)
        );
        assert_eq!(aggregate.device(f.fourth), None);
        let retry_pending = PendingDeviceEnrollmentId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    retry_pending,
                    f.fourth,
                    pending_binding(),
                    at(100),
                ),
                policy(),
                at(100),
            )
            .unwrap();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .enroll_device(
                    operation,
                    f.fourth,
                    &snap,
                    recovery_enroll_axes(
                        &f,
                        operation,
                        f.fourth,
                        retry_pending,
                        pending_binding(),
                        at(100),
                    ),
                    policy(),
                    at(100),
                )
                .unwrap(),
            DeviceRegistryOutcome::Enrolled { .. }
        ));
        assert_eq!(
            push_recipients(&aggregate, f.fourth),
            expected_recipients(vec![f.primary, f.secondary, f.third])
        );
    }

    #[test]
    fn qa_pending_time_boundaries_and_retry_after_expiry_ac28() {
        // QA độc lập AC-28: biên TTL nửa mở 900 giây ở cả ba
        // đường begin/hủy/đăng ký (giây cuối qua, đúng mốc hết
        // hạn bị từ chối không tiêu hao), và thử lại hủy exact
        // sau mốc hết hạn vẫn AlreadyApplied còn actor khác thì
        // PendingAlreadyCancelled.
        let f = fx();
        // Giây cuối còn hạn: begin exact-retry AlreadyPending
        // không gia hạn, hủy ứng viên qua.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(909),
                ),
                policy(),
                at(909),
            ),
            Ok(PendingDeviceOutcome::AlreadyPending)
        );
        assert_eq!(aggregate.pending_device().unwrap().expires_at, at(910));
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(f.secondary), f.secondary, at(909)),
                    policy(),
                    at(909),
                )
                .unwrap(),
            PendingDeviceOutcome::PendingCancelled { .. }
        ));
        // Đúng mốc hết hạn: hủy và begin exact cùng định danh bị
        // PendingExpired nguyên trạng; định danh mới thay slot và
        // đăng ký ở giây cuối của slot mới qua.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(910)),
                policy(),
                at(910),
            ),
            Err(DeviceRegistryError::PendingExpired)
        );
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(910),
                ),
                policy(),
                at(910),
            ),
            Err(DeviceRegistryError::PendingExpired)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        begin_ok(&f, &mut aggregate, f.third, at(910));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .enroll_device(
                    operation,
                    f.third,
                    &snap,
                    approval(&f, operation, f.primary, f.third, at(1809)),
                    policy(),
                    at(1809),
                )
                .unwrap(),
            DeviceRegistryOutcome::Enrolled { .. }
        ));
        // Đăng ký đúng mốc hết hạn bị từ chối không tiêu hao; cùng
        // ứng viên begin định danh mới ngay mốc đó rồi đăng ký qua.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(910)),
                policy(),
                at(910),
            ),
            Err(DeviceRegistryError::PendingExpired)
        );
        assert_eq!(aggregate.device(f.secondary), None);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let replacement = PendingDeviceEnrollmentId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    replacement,
                    f.secondary,
                    pending_binding(),
                    at(910),
                ),
                policy(),
                at(910),
            )
            .unwrap();
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    approval_axes_pending(
                        &f,
                        f.account,
                        operation,
                        f.primary,
                        f.secondary,
                        replacement,
                        pending_binding(),
                        at(910),
                        at(1210),
                        ReauthenticationMethod::VaultPassword,
                    ),
                    policy(),
                    at(910),
                )
                .unwrap(),
            DeviceRegistryOutcome::Enrolled { .. }
        ));
        // Thử lại hủy exact rất lâu sau mốc hết hạn: cùng actor
        // AlreadyApplied không hiệu ứng; actor khác và begin lại
        // cùng định danh bị PendingAlreadyCancelled.
        let mut aggregate = agg(&f);
        begin_ok(&f, &mut aggregate, f.secondary, at(10));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.secondary), f.primary, at(5000)),
                policy(),
                at(5000),
            ),
            Ok(PendingDeviceOutcome::AlreadyApplied)
        );
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    at(5000)
                ),
                policy(),
                at(5000),
            ),
            Err(DeviceRegistryError::PendingAlreadyCancelled)
        );
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.account,
                    pending_id_for(f.secondary),
                    f.secondary,
                    pending_binding(),
                    at(5000),
                ),
                policy(),
                at(5000),
            ),
            Err(DeviceRegistryError::PendingAlreadyCancelled)
        );
        assert_eq!(aggregate.generation(), generation);
    }

    #[test]
    fn qa_enroll_retry_interleaved_with_next_pending_ac28() {
        // QA độc lập AC-28: exact-retry đăng ký xen giữa begin
        // pending kế tiếp vẫn AlreadyApplied và không đụng slot
        // mới; sau khi thao tác cuối đã đổi, trình lại đăng ký cũ
        // bị từ chối nguyên trạng; thử lại hủy sau khi slot đã bị
        // thay là PendingNotFound và slot mới nguyên.
        let f = fx();
        let mut aggregate = agg(&f);
        let first_operation = enroll_ok(&f, &mut aggregate, f.secondary, at(10));
        begin_ok(&f, &mut aggregate, f.third, at(20));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                first_operation,
                f.secondary,
                &snap,
                approval(&f, first_operation, f.primary, f.secondary, at(30)),
                policy(),
                at(30),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            aggregate.pending_device().unwrap().candidate_device_id,
            f.third
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        enroll_ok(&f, &mut aggregate, f.third, at(40));
        assert_eq!(
            push_recipients(&aggregate, f.third),
            expected_recipients(vec![f.primary, f.secondary])
        );
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                first_operation,
                f.secondary,
                &snap,
                approval(&f, first_operation, f.primary, f.secondary, at(50)),
                policy(),
                at(50),
            ),
            Err(DeviceRegistryError::CandidateAlreadyRegistered)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.devices().len(), 3);
        // Hủy rồi begin slot mới: thử lại hủy định danh cũ không
        // còn nhận diện được (slot duy nhất đã thay), slot mới
        // nguyên trạng và bảng người nhận của nó đúng.
        begin_ok(&f, &mut aggregate, f.fourth, at(60));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.fourth), f.primary, at(70)),
                policy(),
                at(70),
            )
            .unwrap();
        begin_ok(&f, &mut aggregate, f.stranger, at(80));
        let generation = aggregate.generation();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.fourth), f.primary, at(90)),
                policy(),
                at(90),
            ),
            Err(DeviceRegistryError::PendingNotFound)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            aggregate.pending_device().unwrap().candidate_device_id,
            f.stranger
        );
        assert_eq!(
            push_recipients(&aggregate, f.stranger),
            expected_recipients(vec![f.primary, f.secondary, f.third])
        );
    }

    #[test]
    fn qa_cancel_actor_primary_revoked_and_recipients_ac28() {
        // QA độc lập AC-28: máy chính đã thu hồi không hủy được
        // pending, máy phụ cũng không, chỉ ứng viên tự hủy; sau
        // đó begin/khóa khôi phục vẫn qua với bảng máy phụ +
        // email, còn phê duyệt của máy chính đã thu hồi bị từ
        // chối không tiêu hao pending.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        begin_ok(&f, &mut aggregate, f.third, at(20));
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(30));
        let generation = aggregate.generation();
        for actor in [f.primary, f.secondary] {
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.cancel_pending_device(
                    &snap,
                    cancel_assertion(f.account, pending_id_for(f.third), actor, at(40)),
                    policy(),
                    at(40),
                ),
                Err(DeviceRegistryError::PendingCancelNotAllowed)
            );
        }
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending_device(
                &snap,
                cancel_assertion(f.account, pending_id_for(f.third), f.third, at(40)),
                policy(),
                at(40),
            ),
            Ok(PendingDeviceOutcome::PendingCancelled {
                effects: vec![DeviceRegistryEffect::NotifyPendingDeviceCancelled {
                    pending_id: pending_id_for(f.third),
                    candidate_device_id: f.third,
                    cancelled_by: PendingDeviceCanceller::Candidate,
                }],
            })
        );
        assert_eq!(
            push_recipients(&aggregate, f.third),
            expected_recipients(vec![f.secondary])
        );
        begin_ok(&f, &mut aggregate, f.fourth, at(50));
        assert_eq!(
            push_recipients(&aggregate, f.fourth),
            expected_recipients(vec![f.secondary])
        );
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .enroll_device(
                    operation,
                    f.fourth,
                    &snap,
                    recovery_enroll(&f, operation, f.fourth, at(50)),
                    policy(),
                    at(50),
                )
                .unwrap(),
            DeviceRegistryOutcome::Enrolled { .. }
        ));
        assert_eq!(
            push_recipients(&aggregate, f.fourth),
            expected_recipients(vec![f.secondary])
        );
        begin_ok(&f, &mut aggregate, f.stranger, at(60));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                f.stranger,
                &snap,
                approval(&f, operation, f.primary, f.stranger, at(60)),
                policy(),
                at(60),
            ),
            Err(DeviceRegistryError::ApproverNotTrusted)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        assert_eq!(aggregate.device(f.stranger), None);
    }
    /// PoC AC-28: vòng hủy→begin lại xoay ứng viên/pending/digest
    /// mỗi vòng trong một giờ chỉ 5 begin qua; từ vòng 6 mọi begin
    /// bị trần giờ chặn, không hiệu ứng/`generation`/slot/lịch sử
    /// đổi, slot hủy của vòng 5 giữ nguyên. Hủy tại trần (máy
    /// chính lẫn ứng viên) và thử lại exact tại trần vẫn qua.
    #[test]
    fn pending_begin_rate_limit_poc_21_cancel_begin_cycles_hour_cap_ac28() {
        let f = fx();
        let mut aggregate = agg(&f);
        let mut created = 0;
        let mut fifth_slot = None;
        for attempt in 0..21_i64 {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            let binding = PendingDeviceBinding {
                fingerprint_digest: [u8::try_from(attempt + 1).unwrap(); 32],
                platform_digest: [u8::try_from(attempt + 41).unwrap(); 32],
                digest_version: PendingDeviceBinding::SUPPORTED_DIGEST_VERSION,
            };
            let generation_before = aggregate.generation();
            let slot_before = aggregate.pending_device();
            let history_before = aggregate.pending_begin_history().to_vec();
            let result = begin_result(
                &f,
                &mut aggregate,
                pending_id,
                candidate,
                binding,
                at(attempt),
            );
            if attempt < 5 {
                let outcome = result.unwrap();
                created += 1;
                assert!(
                    matches!(
                        outcome,
                        PendingDeviceOutcome::PendingCreated { ref effects }
                            if effects.len() == 1
                    ),
                    "attempt {attempt}"
                );
                if attempt == 4 {
                    fifth_slot = aggregate.pending_device();
                    // Thử lại exact tại trần giờ: AlreadyPending,
                    // không gia hạn/không tính thêm.
                    assert_eq!(
                        begin_result(
                            &f,
                            &mut aggregate,
                            pending_id,
                            candidate,
                            binding,
                            at(attempt)
                        ),
                        Ok(PendingDeviceOutcome::AlreadyPending)
                    );
                    assert_eq!(aggregate.pending_begin_history().len(), 5);
                }
                // Hủy tại mọi mức đếm, luân phiên ứng viên/máy
                // chính; lần hủy thứ 5 là hủy khi đã chạm trần.
                let actor = if attempt % 2 == 0 {
                    candidate
                } else {
                    f.primary
                };
                assert!(matches!(
                    cancel_result(&f, &mut aggregate, pending_id, actor, at(attempt)).unwrap(),
                    PendingDeviceOutcome::PendingCancelled { .. }
                ));
            } else {
                assert_eq!(
                    result,
                    Err(DeviceRegistryError::PendingBeginRateLimitReached),
                    "attempt {attempt}"
                );
                assert_eq!(aggregate.generation(), generation_before);
                assert_eq!(aggregate.pending_device(), slot_before);
                assert_eq!(aggregate.pending_begin_history(), history_before.as_slice());
                assert_eq!(aggregate.last_event_at(), at(4));
            }
        }
        assert_eq!(created, 5);
        assert_eq!(aggregate.generation(), 11);
        assert_eq!(
            aggregate.pending_begin_history(),
            [at(0), at(1), at(2), at(3), at(4)].as_slice()
        );
        let slot = aggregate.pending_device().unwrap();
        assert_eq!(slot.pending_id, fifth_slot.unwrap().pending_id);
        assert_eq!(slot.status, PendingDeviceStatus::Cancelled);
        // Slot hết hạn tại trần cũng giữ nguyên khi begin bị chặn:
        // 5 begin, slot thứ 5 sống rồi hết TTL tại +904, begin mới
        // vẫn trong cửa sổ giờ nên bị trần chặn, không thay slot.
        let mut aggregate = agg(&f);
        for now in 0..5 {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            begin_result(
                &f,
                &mut aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(now),
            )
            .unwrap();
            if now < 4 {
                cancel_result(&f, &mut aggregate, pending_id, f.primary, at(now)).unwrap();
            }
        }
        let expired_slot = aggregate.pending_device();
        let generation = aggregate.generation();
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(904)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        assert_eq!(aggregate.pending_device(), expired_slot);
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.pending_begin_history().len(), 5);

        // Lỗi nội bộ phân biệt được, ra ngoài chỉ mã generic, Debug
        // và Display đã che, không retry-after/số đếm.
        let error = DeviceRegistryError::PendingBeginRateLimitReached;
        assert_eq!(error.public_code(), "device_registry.not_available");
        assert_eq!(format!("{error:?}"), "DeviceRegistryError(..)");
        assert_eq!(error.to_string(), "device registry not available");
    }

    /// Biên cửa sổ trượt nửa mở giờ/ngày: mốc đầu ra khỏi cửa sổ
    /// đúng tại +3_600/+86_400, còn tính tại +3_599/+86_399; từ
    /// chối không prune, begin thành công prune mốc
    /// `<= now - 86_400` và giữ tối đa 10 mốc gần nhất.
    #[test]
    fn pending_begin_rate_limit_hour_day_boundaries_and_prune_ac28() {
        let f = fx();
        let mut aggregate = agg(&f);
        let cycle = |aggregate: &mut AccountDeviceRegistry, now: i64| {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            assert!(matches!(
                begin_result(
                    &f,
                    aggregate,
                    pending_id,
                    candidate,
                    pending_binding(),
                    at(now)
                )
                .unwrap(),
                PendingDeviceOutcome::PendingCreated { .. }
            ));
            assert!(matches!(
                cancel_result(&f, aggregate, pending_id, f.primary, at(now)).unwrap(),
                PendingDeviceOutcome::PendingCancelled { .. }
            ));
        };
        for now in 0..5 {
            cycle(&mut aggregate, now);
        }
        // +3_599: cả 5 mốc trong (now - 3_600, now] nên chặn;
        // slot/generation/lịch sử nguyên trạng.
        let generation = aggregate.generation();
        let slot = aggregate.pending_device();
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(3_599)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.pending_device(), slot);
        assert_eq!(aggregate.pending_begin_history().len(), 5);
        // +3_600: mốc 0 ra khỏi cửa sổ giờ, begin thứ 6 qua; rồi
        // thêm 4 vòng để chạm trần ngày 10 mốc.
        for now in [3_600, 3_601, 3_602, 3_603, 3_604] {
            cycle(&mut aggregate, now);
        }
        assert_eq!(
            aggregate.pending_begin_history(),
            [
                at(0),
                at(1),
                at(2),
                at(3),
                at(4),
                at(3_600),
                at(3_601),
                at(3_602),
                at(3_603),
                at(3_604)
            ]
            .as_slice()
        );
        // +86_399: trần ngày chặn dù cửa sổ giờ đã trống; từ chối
        // không prune lịch sử.
        let generation = aggregate.generation();
        let slot = aggregate.pending_device();
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(86_399)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.pending_device(), slot);
        assert_eq!(aggregate.pending_begin_history().len(), 10);
        assert_eq!(aggregate.pending_begin_history()[0], at(0));
        // +86_400: mốc 0 ra khỏi cửa sổ ngày, begin qua và prune
        // đúng mốc 0, giữ 10 mốc gần nhất.
        cycle(&mut aggregate, 86_400);
        assert_eq!(
            aggregate.pending_begin_history(),
            [
                at(1),
                at(2),
                at(3),
                at(4),
                at(3_600),
                at(3_601),
                at(3_602),
                at(3_603),
                at(3_604),
                at(86_400)
            ]
            .as_slice()
        );
    }

    /// Begin bị từ chối mọi họ và thử lại exact không đốt quota:
    /// sau một loạt từ chối vẫn đủ 5 begin thành công trong giờ.
    /// Tại trần, thứ tự khóa: slot exact/hủy/tiêu hao và ứng viên
    /// đã đăng ký báo lỗi của chúng trước trần; trần báo trước
    /// tràn `generation`.
    #[test]
    fn pending_begin_rejected_and_exact_retry_do_not_burn_quota_ac28() {
        let f = fx();
        let mut aggregate = agg(&f);
        // Từ chối trước mọi begin thành công: sai tài khoản, digest
        // không hợp lệ, cửa sổ khẳng định đã qua.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                begin_assertion(
                    f.other_account,
                    PendingDeviceEnrollmentId::new(),
                    f.secondary,
                    pending_binding(),
                    at(0)
                ),
                policy(),
                at(0)
            ),
            Err(DeviceRegistryError::AssertionMismatch)
        );
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                f.secondary,
                PendingDeviceBinding {
                    fingerprint_digest: [0; 32],
                    platform_digest: [8; 32],
                    digest_version: PendingDeviceBinding::SUPPORTED_DIGEST_VERSION,
                },
                at(0)
            ),
            Err(DeviceRegistryError::AssertionMismatch)
        );
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.begin_pending_device(
                &snap,
                VerifiedPendingDeviceRequestAssertion::from_server_verification(
                    f.account,
                    PendingDeviceEnrollmentId::new(),
                    f.secondary,
                    pending_binding(),
                    at(0),
                    at(1),
                ),
                policy(),
                at(1)
            ),
            Err(DeviceRegistryError::AssertionOutsideValidityWindow)
        );
        assert!(aggregate.pending_begin_history().is_empty());

        // Begin 1, rồi từ chối AlreadyExists/xung đột/thử lại exact
        // trong lúc slot còn hạn; hủy; ứng viên đã đăng ký bị chối.
        let first_candidate = DeviceId::new();
        let first_pending = PendingDeviceEnrollmentId::new();
        begin_result(
            &f,
            &mut aggregate,
            first_pending,
            first_candidate,
            pending_binding(),
            at(1),
        )
        .unwrap();
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(2)
            ),
            Err(DeviceRegistryError::PendingAlreadyExists)
        );
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                first_pending,
                DeviceId::new(),
                pending_binding(),
                at(2)
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                first_pending,
                first_candidate,
                pending_binding(),
                at(2)
            ),
            Ok(PendingDeviceOutcome::AlreadyPending)
        );
        cancel_result(&f, &mut aggregate, first_pending, f.primary, at(2)).unwrap();
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                f.primary,
                pending_binding(),
                at(3)
            ),
            Err(DeviceRegistryError::CandidateAlreadyRegistered)
        );
        // Cùng định danh exact đã hủy: lỗi slot, không phải begin mới.
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                first_pending,
                first_candidate,
                pending_binding(),
                at(3)
            ),
            Err(DeviceRegistryError::PendingAlreadyCancelled)
        );
        assert_eq!(aggregate.pending_begin_history(), [at(1)].as_slice());

        // Bốn begin thành công nữa trong cùng giờ vẫn qua: tổng 5,
        // loạt từ chối trên không đốt quota nào.
        let mut fifth = (PendingDeviceEnrollmentId::new(), DeviceId::new());
        for now in 3..7 {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            begin_result(
                &f,
                &mut aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(now),
            )
            .unwrap();
            if now < 6 {
                cancel_result(&f, &mut aggregate, pending_id, candidate, at(now)).unwrap();
            } else {
                fifth = (pending_id, candidate);
            }
        }
        assert_eq!(aggregate.pending_begin_history().len(), 5);
        // Tại trần: thử lại exact qua, ứng viên đã đăng ký và slot
        // đang chờ báo lỗi trước trần, begin mới thật bị trần chặn.
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                fifth.0,
                fifth.1,
                pending_binding(),
                at(7)
            ),
            Ok(PendingDeviceOutcome::AlreadyPending)
        );
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(7)
            ),
            Err(DeviceRegistryError::PendingAlreadyExists)
        );
        cancel_result(&f, &mut aggregate, fifth.0, fifth.1, at(7)).unwrap();
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                f.primary,
                pending_binding(),
                at(8)
            ),
            Err(DeviceRegistryError::CandidateAlreadyRegistered)
        );
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                fifth.0,
                fifth.1,
                pending_binding(),
                at(8)
            ),
            Err(DeviceRegistryError::PendingAlreadyCancelled)
        );
        // Trần xét trước tràn generation: generation cực đại tại
        // trần vẫn báo trần, không mutate.
        aggregate.generation = u64::MAX;
        let slot = aggregate.pending_device();
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(8)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        assert_eq!(aggregate.generation(), u64::MAX);
        assert_eq!(aggregate.pending_device(), slot);
        assert_eq!(aggregate.pending_begin_history().len(), 5);
    }

    /// Tại trần begin: hủy bởi ứng viên và máy chính qua, đăng ký
    /// pending đang sống qua, chuyển máy chính và thu hồi qua;
    /// begin lúc đủ 10 máy `Active` vẫn qua và vẫn tính vào trần.
    #[test]
    fn pending_begin_cap_cancel_enroll_promote_revoke_and_full_registry_ac28() {
        let f = fx();
        // Hủy bởi ứng viên tại trần.
        let mut aggregate = agg(&f);
        let mut live = (PendingDeviceEnrollmentId::new(), DeviceId::new());
        for now in 0..5 {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            begin_result(
                &f,
                &mut aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(now),
            )
            .unwrap();
            if now < 4 {
                cancel_result(&f, &mut aggregate, pending_id, f.primary, at(now)).unwrap();
            } else {
                live = (pending_id, candidate);
            }
        }
        assert!(matches!(
            cancel_result(&f, &mut aggregate, live.0, live.1, at(5)).unwrap(),
            PendingDeviceOutcome::PendingCancelled { .. }
        ));

        // Đăng ký pending đang sống tại trần, rồi chuyển máy chính
        // và thu hồi cũng không bị trần begin chặn.
        let mut aggregate = with_secondary(&f);
        let mut candidate = DeviceId::new();
        let mut pending_id = PendingDeviceEnrollmentId::new();
        for now in 11..15 {
            candidate = DeviceId::new();
            pending_id = PendingDeviceEnrollmentId::new();
            begin_result(
                &f,
                &mut aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(now),
            )
            .unwrap();
            if now < 14 {
                cancel_result(&f, &mut aggregate, pending_id, f.primary, at(now)).unwrap();
            }
        }
        assert_eq!(aggregate.pending_begin_history().len(), 5);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    approval_axes_pending(
                        &f,
                        f.account,
                        operation,
                        f.primary,
                        candidate,
                        pending_id,
                        pending_binding(),
                        at(15),
                        at(315),
                        ReauthenticationMethod::VaultPassword,
                    ),
                    policy(),
                    at(15),
                )
                .unwrap(),
            DeviceRegistryOutcome::Enrolled { .. }
        ));
        assert_eq!(aggregate.pending_begin_history().len(), 5);
        // Slot đã tiêu hao giữ nguyên khi begin mới bị trần chặn.
        let consumed = aggregate.pending_device();
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(16)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        assert_eq!(aggregate.pending_device(), consumed);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .promote_primary_internal(
                    operation,
                    candidate,
                    &snap,
                    direct_promote(&f, operation, candidate, VaultSnapshotId::new(), at(17)),
                    policy(),
                    at(17),
                )
                .unwrap(),
            DeviceRegistryOutcome::Promoted { .. }
        ));
        revoke_ok(&f, &mut aggregate, candidate, f.secondary, at(18));

        // Đủ 10 máy Active: begin vẫn qua (không kiểm trần 10) và
        // vẫn tính; begin của lần đăng ký thứ 9 tại `base` đã là
        // mốc 1 nên 4 vòng nữa chạm trần giờ, vòng kế bị chặn.
        let mut aggregate = agg(&f);
        for index in 0..9_i64 {
            enroll_ok(&f, &mut aggregate, DeviceId::new(), at(10 + index * 86_400));
        }
        assert_eq!(
            aggregate
                .devices()
                .iter()
                .filter(|entry| entry.status == DeviceStatus::Active)
                .count(),
            10
        );
        let base = 10 + 8 * 86_400;
        for offset in 1..5 {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            assert!(matches!(
                begin_result(
                    &f,
                    &mut aggregate,
                    pending_id,
                    candidate,
                    pending_binding(),
                    at(base + offset)
                )
                .unwrap(),
                PendingDeviceOutcome::PendingCreated { .. }
            ));
            cancel_result(&f, &mut aggregate, pending_id, candidate, at(base + offset)).unwrap();
        }
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(base + 5)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
    }

    /// Rehydrate lịch sử begin: roundtrip genesis/lịch sử đầy 10
    /// mốc/bản ghi `from_storage` giữ nguyên lịch sử và trần vẫn
    /// áp sau dựng lại; mọi họ bản ghi lịch sử hỏng bị chối
    /// fail-closed, span giờ đúng 3_600 là hợp lệ.
    #[test]
    fn pending_begin_history_rehydrate_roundtrip_and_invalid_records_ac28() {
        let f = fx();
        let rehydrate_at = |record: AccountDeviceRegistryRecord, now: UnixSeconds| {
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            AccountDeviceRegistry::rehydrate(record, &expected, now)
        };
        // Genesis: không slot, lịch sử rỗng.
        let genesis = agg(&f);
        assert!(genesis.pending_begin_history().is_empty());
        let restored = rehydrate_at(genesis.to_record(), T0).unwrap();
        assert!(restored.pending_begin_history().is_empty());
        assert_eq!(restored.pending_device(), None);

        // 11 vòng cách nhau 8_640 giây: lịch sử giữ 10 mốc gần
        // nhất sau prune, slot sống là vòng cuối.
        let mut aggregate = agg(&f);
        for index in 0..11_i64 {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            begin_result(
                &f,
                &mut aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(index * 8_640),
            )
            .unwrap();
            if index < 10 {
                cancel_result(&f, &mut aggregate, pending_id, f.primary, at(index * 8_640))
                    .unwrap();
            }
        }
        assert_eq!(aggregate.pending_begin_history().len(), 10);
        assert_eq!(aggregate.pending_begin_history()[0], at(8_640));
        let record = aggregate.to_record();
        assert_eq!(
            record.pending_begin_history(),
            aggregate.pending_begin_history()
        );
        // Dựng lại qua from_storage với đúng các trường đã lưu.
        let stored = AccountDeviceRegistryRecord::from_storage(
            record.account_id,
            record.primary_device_id,
            record.devices.clone(),
            record.generation,
            record.created_at,
            record.last_event_at,
            record.last_operation,
            record.pending_device,
            record.pending_begin_history.clone(),
        );
        let mut restored = rehydrate_at(stored, at(86_400)).unwrap();
        assert_eq!(
            restored.pending_begin_history(),
            aggregate.pending_begin_history()
        );
        assert_eq!(restored.pending_device(), aggregate.pending_device());
        assert_eq!(restored.generation(), aggregate.generation());
        // Trần ngày vẫn áp sau rehydrate: hủy slot sống rồi begin
        // mới tại cùng mốc bị chặn (10 mốc trong cửa sổ ngày).
        let slot = restored.pending_device().unwrap();
        cancel_result(&f, &mut restored, slot.pending_id, f.primary, at(86_400)).unwrap();
        assert_eq!(
            begin_result(
                &f,
                &mut restored,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(86_400)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );

        let base = aggregate.to_record();
        let reject = |record: AccountDeviceRegistryRecord| {
            assert_eq!(
                rehydrate_at(record, at(86_400)).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        };
        // Hơn 10 mốc: thêm mốc 0 đã bị prune trở lại, mọi trục
        // khác vẫn hợp lệ nên độ dài là trục quyết định.
        let mut record = clone_record(&base);
        record.pending_begin_history.insert(0, at(0));
        reject(record);
        // Giảm dần.
        let mut record = clone_record(&base);
        record.pending_begin_history.swap(0, 1);
        reject(record);
        // Mốc trước created_at của sổ.
        let mut record = clone_record(&base);
        record.pending_begin_history[0] = at(-1);
        reject(record);
        // Mốc sau last_event_at (đồng thời lệch mốc cuối slot).
        let mut record = clone_record(&base);
        *record.pending_begin_history.last_mut().unwrap() = at(86_401);
        reject(record);
        // Sáu mốc trong một giờ: t[5] - t[0] = 5 < 3_600.
        let mut record = clone_record(&base);
        record.pending_begin_history = (86_395..=86_400).map(at).collect();
        reject(record);
        // Có slot nhưng lịch sử rỗng.
        let mut record = clone_record(&base);
        record.pending_begin_history.clear();
        reject(record);
        // Có slot nhưng mốc cuối khác slot.created_at.
        let mut record = clone_record(&base);
        *record.pending_begin_history.last_mut().unwrap() = at(86_399);
        reject(record);
        // Không slot nhưng lịch sử không rỗng.
        let mut record = agg(&f).to_record();
        record.pending_begin_history = vec![T0];
        assert_eq!(
            rehydrate_at(record, T0).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Đối chứng biên: sáu mốc span giờ đúng 3_600 hợp lệ.
        let mut record = clone_record(&base);
        record.pending_begin_history = [82_800, 82_801, 82_802, 82_803, 82_804, 86_400]
            .into_iter()
            .map(at)
            .collect();
        rehydrate_at(record, at(86_400)).unwrap();
    }

    /// Regression F1/F2 rehydrate lịch sử begin: cắt lịch sử dưới
    /// sàn begin trong cửa sổ ngày bị buộc bởi accounting
    /// `generation` (sổ trẻ một thiết bị, sổ vừa qua một ngày,
    /// đăng ký gần đây) và mốc stale đúng biên prune bị chối;
    /// phồng lịch sử trên trần begin khả thi bị chối. Đối chứng
    /// hợp lệ: lịch sử đầy đủ, mốc cũ nhất `slot - 86_399`, span
    /// giờ đúng biên, surplus sổ già do vòng begin/hủy cũ và do
    /// đăng ký/thu hồi/chuyển máy chính không bị khóa oan.
    #[test]
    fn pending_begin_history_rehydrate_truncation_stale_inflated_ac28() {
        let f = fx();
        let rehydrate_at = |record: AccountDeviceRegistryRecord, now: UnixSeconds| {
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            AccountDeviceRegistry::rehydrate(record, &expected, now)
        };
        let cycle = |aggregate: &mut AccountDeviceRegistry, now: i64, cancel: bool| {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            begin_result(
                &f,
                aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(now),
            )
            .unwrap();
            if cancel {
                cancel_result(&f, aggregate, pending_id, f.primary, at(now)).unwrap();
            }
        };

        // F1 PoC: 5 vòng begin/hủy tại 0..=4, generation 11,
        // slot Cancelled tại 4, lịch sử [0..=4]. Lịch sử đầy đủ
        // dựng lại được và begin thứ 6 trong giờ bị trần chặn;
        // cắt còn [4], [3, 4] hay 4 mốc đều dưới sàn 5 begin bị
        // buộc (sổ trẻ một thiết bị: surplus chỉ là vòng
        // begin/hủy) nên bị chối, không mở đường bypass trần.
        let mut aggregate = agg(&f);
        for now in 0..5 {
            cycle(&mut aggregate, now, true);
        }
        assert_eq!(aggregate.generation(), 11);
        assert_eq!(
            aggregate.pending_begin_history(),
            [at(0), at(1), at(2), at(3), at(4)].as_slice()
        );
        let base = aggregate.to_record();
        let mut restored = rehydrate_at(clone_record(&base), at(4)).unwrap();
        assert_eq!(
            begin_result(
                &f,
                &mut restored,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(5)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        for truncated in [
            vec![at(4)],
            vec![at(3), at(4)],
            vec![at(1), at(2), at(3), at(4)],
        ] {
            let mut record = clone_record(&base);
            record.pending_begin_history = truncated;
            assert_eq!(
                rehydrate_at(record, at(4)).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        }
        // Biến thể slot Pending sống ở begin thứ 5: cắt còn [4]
        // cũng bị chối, lịch sử đầy đủ qua.
        let mut aggregate = agg(&f);
        for now in 0..4 {
            cycle(&mut aggregate, now, true);
        }
        cycle(&mut aggregate, 4, false);
        assert_eq!(aggregate.generation(), 10);
        let base = aggregate.to_record();
        rehydrate_at(clone_record(&base), at(4)).unwrap();
        let mut record = clone_record(&base);
        record.pending_begin_history = vec![at(4)];
        assert_eq!(
            rehydrate_at(record, at(4)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );

        // Tổng quát hóa qua biên ngày: 11 vòng cách 8_640 giây,
        // slot tại 86_400, lịch sử thật 10 mốc [8_640..=86_400].
        // Tổng begin tối thiểu 11, begin cũ ngoài cửa sổ tối đa 5
        // (mọi begin cũ nằm tại mốc tạo sổ, trần giờ), nên sàn
        // trong cửa sổ là 6: cắt còn 5 mốc bị chối, đúng 6 mốc
        // cuối là khả thi và qua.
        let mut aggregate = agg(&f);
        for index in 0..11_i64 {
            cycle(&mut aggregate, index * 8_640, index < 10);
        }
        assert_eq!(aggregate.pending_begin_history().len(), 10);
        let base = aggregate.to_record();
        rehydrate_at(clone_record(&base), at(86_400)).unwrap();
        let mut record = clone_record(&base);
        record.pending_begin_history = base.pending_begin_history[5..].to_vec();
        assert_eq!(
            rehydrate_at(record, at(86_400)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        record.pending_begin_history = base.pending_begin_history[4..].to_vec();
        rehydrate_at(record, at(86_400)).unwrap();

        // Mốc stale: begin/hủy tại 0 rồi begin tại 86_400 prune
        // mốc 0. Chèn lại mốc đúng `slot - 86_400` bị chối; mốc
        // `slot - 86_399` là mốc cũ nhất còn giữ được và qua;
        // lịch sử thật [86_400] qua.
        let mut aggregate = agg(&f);
        cycle(&mut aggregate, 0, true);
        cycle(&mut aggregate, 86_400, false);
        assert_eq!(aggregate.pending_begin_history(), [at(86_400)].as_slice());
        let base = aggregate.to_record();
        rehydrate_at(clone_record(&base), at(86_400)).unwrap();
        let mut record = clone_record(&base);
        record.pending_begin_history = vec![at(0), at(86_400)];
        assert_eq!(
            rehydrate_at(record, at(86_400)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        record.pending_begin_history = vec![at(1), at(86_400)];
        rehydrate_at(record, at(86_400)).unwrap();

        // F2 phồng lịch sử: một begin tại 3_600, generation 2,
        // trần begin khả thi là 1. Lịch sử 10 mốc thỏa mọi kiểm
        // cũ (không giảm, span 6 mốc đúng 3_600, mốc cuối đúng
        // slot) vẫn bị chối; 2 mốc cũng bị chối; lịch sử thật
        // [3_600] qua.
        let mut aggregate = agg(&f);
        cycle(&mut aggregate, 3_600, false);
        assert_eq!(aggregate.generation(), 2);
        let base = aggregate.to_record();
        rehydrate_at(clone_record(&base), at(3_600)).unwrap();
        let mut record = clone_record(&base);
        record.pending_begin_history = [
            at(0),
            at(0),
            at(0),
            at(0),
            at(0),
            at(3_600),
            at(3_600),
            at(3_600),
            at(3_600),
            at(3_600),
        ]
        .to_vec();
        assert_eq!(
            rehydrate_at(record, at(3_600)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        record.pending_begin_history = vec![at(0), at(3_600)];
        assert_eq!(
            rehydrate_at(record, at(3_600)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );

        // Đối chứng sổ già surplus vòng begin/hủy cũ: 5 vòng tại
        // 0..=4 rồi vòng tại 200_000, lịch sử thật chỉ
        // [200_000] sau prune, dựng lại qua và begin kế tiếp
        // hợp lệ không bị khóa oan.
        let mut aggregate = agg(&f);
        for now in 0..5 {
            cycle(&mut aggregate, now, true);
        }
        cycle(&mut aggregate, 200_000, true);
        assert_eq!(aggregate.pending_begin_history(), [at(200_000)].as_slice());
        let mut restored = rehydrate_at(aggregate.to_record(), at(200_000)).unwrap();
        cycle(&mut restored, 200_001, true);

        // Đối chứng surplus đăng ký/thu hồi/chuyển máy chính:
        // đăng ký máy phụ, chuyển qua lại bốn lần (surplus
        // promote sổ trẻ), begin/hủy; rồi sổ già đăng ký + thu
        // hồi máy thứ ba và begin/hủy gần đó. Lịch sử thật qua
        // rehydrate; cắt mốc begin của lần đăng ký gần đây
        // (neo enroll gần: đăng ký 100_000 buộc begin trong cửa
        // sổ của slot 100_002, phân biệt begin slot) bị chối.
        let mut aggregate = with_secondary(&f);
        for (source, destination, now) in [
            (f.primary, f.secondary, 20),
            (f.secondary, f.primary, 21),
            (f.primary, f.secondary, 22),
            (f.secondary, f.primary, 23),
        ] {
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, &aggregate);
            aggregate
                .promote_primary_internal(
                    operation,
                    destination,
                    &snap,
                    completion_evidence(
                        f.account,
                        source,
                        destination,
                        VaultSnapshotId::new(),
                        at(now),
                    ),
                    policy(),
                    at(now),
                )
                .unwrap();
        }
        cycle(&mut aggregate, 24, true);
        assert_eq!(
            aggregate.pending_begin_history(),
            [at(10), at(24)].as_slice()
        );
        rehydrate_at(aggregate.to_record(), at(24)).unwrap();
        enroll_ok(&f, &mut aggregate, f.third, at(100_000));
        revoke_ok(&f, &mut aggregate, f.primary, f.third, at(100_001));
        cycle(&mut aggregate, 100_002, true);
        assert_eq!(
            aggregate.pending_begin_history(),
            [at(100_000), at(100_002)].as_slice()
        );
        let base = aggregate.to_record();
        rehydrate_at(clone_record(&base), at(100_002)).unwrap();
        let mut record = clone_record(&base);
        record.pending_begin_history = vec![at(100_002)];
        assert_eq!(
            rehydrate_at(record, at(100_002)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
    }

    /// Regression Security BLOCK rehydrate lịch sử begin: sổ hai
    /// thiết bị thao tác cuối đăng ký thì chưa từng chuyển máy
    /// chính (`P = 0`: ứng viên khác máy chính và không phải
    /// genesis nên máy chính là genesis, trước đăng ký cuối chỉ
    /// có genesis, chuyển sau đó sẽ ghi đè thao tác cuối), nên
    /// sàn surplus áp như sổ một thiết bị. PoC: bốn vòng begin/hủy
    /// tại 10..=13 rồi begin + đăng ký máy phụ tại 14, lịch sử
    /// thật [10, 11, 12, 13, 14]; cắt còn [10, 14] trước đây qua
    /// rehydrate và mở bypass trần giờ, nay bị chối, trong khi
    /// lịch sử đầy đủ qua và begin thứ sáu trong giờ vẫn bị trần
    /// chặn. Đối chứng không khóa oan: sổ hai thiết bị thao tác
    /// cuối chuyển/thu hồi và sổ ba thiết bị thao tác cuối đăng
    /// ký đều có thể đã chuyển máy chính hấp thụ surplus, lịch
    /// sử thật ngắn hơn sàn `P = 0` vẫn dựng lại được.
    #[test]
    fn pending_begin_history_rehydrate_two_device_last_enroll_truncation_ac28() {
        let f = fx();
        let rehydrate_at = |record: AccountDeviceRegistryRecord, now: UnixSeconds| {
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            AccountDeviceRegistry::rehydrate(record, &expected, now)
        };
        let cycle = |aggregate: &mut AccountDeviceRegistry, now: i64| {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            begin_result(
                &f,
                aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(now),
            )
            .unwrap();
            cancel_result(&f, aggregate, pending_id, f.primary, at(now)).unwrap();
        };
        let promote = |aggregate: &mut AccountDeviceRegistry,
                       source: DeviceId,
                       destination: DeviceId,
                       now: i64| {
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, aggregate);
            aggregate
                .promote_primary_internal(
                    operation,
                    destination,
                    &snap,
                    completion_evidence(
                        f.account,
                        source,
                        destination,
                        VaultSnapshotId::new(),
                        at(now),
                    ),
                    policy(),
                    at(now),
                )
                .unwrap();
        };

        // PoC cắt lịch sử sổ hai thiết bị, thao tác cuối đăng ký.
        let mut aggregate = agg(&f);
        for now in 10..=13 {
            cycle(&mut aggregate, now);
        }
        enroll_ok(&f, &mut aggregate, f.secondary, at(14));
        assert_eq!(aggregate.devices().len(), 2);
        assert!(matches!(
            aggregate.last_operation().unwrap().fingerprint,
            DeviceOperationFingerprint::Enroll { .. }
        ));
        assert_eq!(
            aggregate.pending_begin_history(),
            [at(10), at(11), at(12), at(13), at(14)].as_slice()
        );
        let base = aggregate.to_record();
        // Lịch sử đầy đủ qua và trần giờ vẫn chặn begin thứ sáu.
        let mut restored = rehydrate_at(clone_record(&base), at(14)).unwrap();
        assert_eq!(
            begin_result(
                &f,
                &mut restored,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(15)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        // Cắt còn [10, 14] (và mọi cắt dưới sàn 5 begin bị buộc)
        // bị chối fail-closed, không bypass trần qua rehydrate.
        for truncated in [
            vec![at(10), at(14)],
            vec![at(14)],
            vec![at(11), at(12), at(13), at(14)],
        ] {
            let mut record = clone_record(&base);
            record.pending_begin_history = truncated;
            assert_eq!(
                rehydrate_at(record, at(14)).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        }

        // Đối chứng sổ hai thiết bị thao tác cuối chuyển máy
        // chính: đăng ký phụ tại 10, chuyển qua lại hai lần, vòng
        // begin/hủy tại 22; lịch sử thật [10, 22] ngắn hơn sàn
        // `P = 0` (3) vì surplus do chuyển máy chính hấp thụ.
        let mut aggregate = with_secondary(&f);
        promote(&mut aggregate, f.primary, f.secondary, 20);
        promote(&mut aggregate, f.secondary, f.primary, 21);
        cycle(&mut aggregate, 22);
        assert_eq!(aggregate.devices().len(), 2);
        assert!(matches!(
            aggregate.last_operation().unwrap().fingerprint,
            DeviceOperationFingerprint::Promote { .. }
        ));
        assert_eq!(
            aggregate.pending_begin_history(),
            [at(10), at(22)].as_slice()
        );
        rehydrate_at(aggregate.to_record(), at(22)).unwrap();

        // Đối chứng sổ hai thiết bị thao tác cuối thu hồi: cùng
        // hai lần chuyển, thu hồi máy phụ tại 22, vòng begin/hủy
        // tại 23; lịch sử thật [10, 23] vẫn qua.
        let mut aggregate = with_secondary(&f);
        promote(&mut aggregate, f.primary, f.secondary, 20);
        promote(&mut aggregate, f.secondary, f.primary, 21);
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(22));
        cycle(&mut aggregate, 23);
        assert_eq!(aggregate.devices().len(), 2);
        assert!(matches!(
            aggregate.last_operation().unwrap().fingerprint,
            DeviceOperationFingerprint::Revoke { .. }
        ));
        assert_eq!(
            aggregate.pending_begin_history(),
            [at(10), at(23)].as_slice()
        );
        rehydrate_at(aggregate.to_record(), at(23)).unwrap();

        // Đối chứng sổ ba thiết bị thao tác cuối đăng ký: hai lần
        // chuyển xảy ra trước đăng ký cuối nên `P > 0` khả thi,
        // không áp sàn `P = 0`; lịch sử thật [10, 22] qua.
        let mut aggregate = with_secondary(&f);
        promote(&mut aggregate, f.primary, f.secondary, 20);
        promote(&mut aggregate, f.secondary, f.primary, 21);
        enroll_ok(&f, &mut aggregate, f.third, at(22));
        assert_eq!(aggregate.devices().len(), 3);
        assert!(matches!(
            aggregate.last_operation().unwrap().fingerprint,
            DeviceOperationFingerprint::Enroll { .. }
        ));
        assert_eq!(
            aggregate.pending_begin_history(),
            [at(10), at(22)].as_slice()
        );
        rehydrate_at(aggregate.to_record(), at(22)).unwrap();
    }

    /// QA trần sự kiện thông báo ba kind 11/giờ + 21/ngày: dựng
    /// thực tế ca xấu nhất slot mang qua biên cửa sổ — begin trước
    /// biên không tính, terminal (đăng ký) của nó trong cửa sổ
    /// tính, cộng đủ trần begin trong cửa sổ mỗi begin một
    /// terminal. Đạt đúng 11/21, begin kế tiếp bị trần chặn và
    /// không còn slot sống để phát terminal thứ 12/22 trong cửa
    /// sổ. Đếm hiệu ứng thật, không suy từ hằng.
    #[test]
    fn qa_pending_begin_notification_event_ceiling_11_21_carryover_ac28() {
        let f = fx();
        // Một vòng begin + hủy tại `now`, trả (begun, cancelled)
        // đếm từ hiệu ứng thật của hai kết cục.
        let cycle = |aggregate: &mut AccountDeviceRegistry, now: i64| -> (usize, usize) {
            let candidate = DeviceId::new();
            let pending_id = PendingDeviceEnrollmentId::new();
            let begun = match begin_result(
                &f,
                aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(now),
            )
            .unwrap()
            {
                PendingDeviceOutcome::PendingCreated { effects } => effects
                    .iter()
                    .filter(|effect| {
                        matches!(
                            effect,
                            DeviceRegistryEffect::NotifyPendingDeviceBegun { .. }
                        )
                    })
                    .count(),
                other => panic!("begin tại {now}: {other:?}"),
            };
            let cancelled =
                match cancel_result(&f, aggregate, pending_id, f.primary, at(now)).unwrap() {
                    PendingDeviceOutcome::PendingCancelled { effects } => effects
                        .iter()
                        .filter(|effect| {
                            matches!(
                                effect,
                                DeviceRegistryEffect::NotifyPendingDeviceCancelled { .. }
                            )
                        })
                        .count(),
                    other => panic!("hủy tại {now}: {other:?}"),
                };
            (begun, cancelled)
        };
        // Slot mang qua biên: begin tại 0 (ngoài cửa sổ), đăng ký
        // tại 1 (terminal trong cửa sổ), trả số hiệu ứng enrolled.
        let carryover_enroll = |aggregate: &mut AccountDeviceRegistry| -> usize {
            let pending_id = pending_id_for(f.secondary);
            begin_result(
                &f,
                aggregate,
                pending_id,
                f.secondary,
                pending_binding(),
                at(0),
            )
            .unwrap();
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, aggregate);
            match aggregate
                .enroll_device(
                    operation,
                    f.secondary,
                    &snap,
                    approval_axes_pending(
                        &f,
                        f.account,
                        operation,
                        f.primary,
                        f.secondary,
                        pending_id,
                        pending_binding(),
                        at(1),
                        at(301),
                        ReauthenticationMethod::VaultPassword,
                    ),
                    policy(),
                    at(1),
                )
                .unwrap()
            {
                DeviceRegistryOutcome::Enrolled { effects } => effects
                    .iter()
                    .filter(|effect| {
                        matches!(effect, DeviceRegistryEffect::NotifyDeviceEnrolled { .. })
                    })
                    .count(),
                other => panic!("đăng ký mang qua biên: {other:?}"),
            }
        };

        // Cửa sổ giờ (0, 3_600]: 1 enrolled mang qua + 5 begun +
        // 5 cancelled = 11. Begin thứ 5 trong cửa sổ chỉ qua đúng
        // tại 3_600 khi mốc begin mang qua (0) ra khỏi cửa sổ giờ.
        let mut aggregate = agg(&f);
        let enrolled = carryover_enroll(&mut aggregate);
        let (mut begun, mut cancelled) = (0, 0);
        for now in [2, 3, 4, 5, 3_600] {
            let (b, c) = cycle(&mut aggregate, now);
            begun += b;
            cancelled += c;
        }
        assert_eq!((enrolled, begun, cancelled), (1, 5, 5));
        assert_eq!(enrolled + begun + cancelled, 11);
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(3_600)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Cancelled
        );

        // Cửa sổ ngày (0, 86_400]: 1 enrolled mang qua + 10 begun
        // + 10 cancelled = 21. Begin thứ 10 trong cửa sổ bị trần
        // ngày chặn tại 7_204 (mốc mang qua 0 còn trong cửa sổ
        // ngày) và chỉ qua đúng tại 86_400.
        let mut aggregate = agg(&f);
        let enrolled = carryover_enroll(&mut aggregate);
        let (mut begun, mut cancelled) = (0, 0);
        for now in [
            3_600, 3_601, 3_602, 3_603, 3_604, 7_200, 7_201, 7_202, 7_203,
        ] {
            let (b, c) = cycle(&mut aggregate, now);
            begun += b;
            cancelled += c;
        }
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(7_204)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        let (b, c) = cycle(&mut aggregate, 86_400);
        begun += b;
        cancelled += c;
        assert_eq!((enrolled, begun, cancelled), (1, 10, 10));
        assert_eq!(enrolled + begun + cancelled, 21);
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(86_400)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Cancelled
        );
    }

    /// QA không cooldown + tái dùng trục + thử lại exact tại trần
    /// ngày: năm vòng begin/hủy cùng một giây, cùng một ứng viên
    /// tái dùng sau hủy, digest luân phiên — vẫn chạm trần giờ và
    /// lần thứ sáu cùng giây bị chặn; thử lại hủy exact tại trần
    /// là `AlreadyApplied`. Tại trần ngày (đồng thời trần giờ):
    /// thử lại begin exact `AlreadyPending`, đăng ký slot sống
    /// qua, thử lại đăng ký exact `AlreadyApplied`, begin lại
    /// định danh đã tiêu hao báo `PendingAlreadyConsumed` trước
    /// trần, begin mới thật bị trần chặn, không mutate nào thêm.
    #[test]
    fn qa_pending_begin_same_second_reuse_and_exact_retries_at_day_cap_ac28() {
        let f = fx();
        let mut aggregate = agg(&f);
        let candidate = DeviceId::new();
        let other_binding = PendingDeviceBinding {
            fingerprint_digest: [9; 32],
            platform_digest: [10; 32],
            digest_version: PendingDeviceBinding::SUPPORTED_DIGEST_VERSION,
        };
        let mut last = (PendingDeviceEnrollmentId::new(), f.primary);
        for round in 0..5 {
            let pending_id = PendingDeviceEnrollmentId::new();
            let binding = if round % 2 == 0 {
                pending_binding()
            } else {
                other_binding
            };
            assert!(matches!(
                begin_result(&f, &mut aggregate, pending_id, candidate, binding, at(0)).unwrap(),
                PendingDeviceOutcome::PendingCreated { .. }
            ));
            let actor = if round % 2 == 0 { candidate } else { f.primary };
            assert!(matches!(
                cancel_result(&f, &mut aggregate, pending_id, actor, at(0)).unwrap(),
                PendingDeviceOutcome::PendingCancelled { .. }
            ));
            last = (pending_id, actor);
        }
        assert_eq!(aggregate.pending_begin_history(), [at(0); 5].as_slice());
        assert_eq!(
            cancel_result(&f, &mut aggregate, last.0, last.1, at(0)),
            Ok(PendingDeviceOutcome::AlreadyApplied)
        );
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                candidate,
                pending_binding(),
                at(0)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        assert_eq!(aggregate.pending_begin_history().len(), 5);
        assert_eq!(aggregate.generation(), 11);

        // Trần ngày + giờ cùng chạm, slot thứ mười còn sống.
        let mut aggregate = agg(&f);
        for now in [0, 1, 2, 3, 4, 3_600, 3_601, 3_602, 3_603] {
            let pending_id = PendingDeviceEnrollmentId::new();
            begin_result(
                &f,
                &mut aggregate,
                pending_id,
                DeviceId::new(),
                pending_binding(),
                at(now),
            )
            .unwrap();
            cancel_result(&f, &mut aggregate, pending_id, f.primary, at(now)).unwrap();
        }
        let candidate = DeviceId::new();
        let pending_id = PendingDeviceEnrollmentId::new();
        begin_result(
            &f,
            &mut aggregate,
            pending_id,
            candidate,
            pending_binding(),
            at(3_604),
        )
        .unwrap();
        assert_eq!(aggregate.pending_begin_history().len(), 10);
        let generation = aggregate.generation();
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(3_605)
            ),
            Ok(PendingDeviceOutcome::AlreadyPending)
        );
        assert_eq!(aggregate.generation(), generation);

        // Đăng ký tại trần qua; thử lại exact, begin định danh đã
        // tiêu hao và begin mới đều không mutate thêm.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate
                .enroll_device(
                    operation,
                    candidate,
                    &snap,
                    approval_axes_pending(
                        &f,
                        f.account,
                        operation,
                        f.primary,
                        candidate,
                        pending_id,
                        pending_binding(),
                        at(3_605),
                        at(3_905),
                        ReauthenticationMethod::VaultPassword,
                    ),
                    policy(),
                    at(3_605),
                )
                .unwrap(),
            DeviceRegistryOutcome::Enrolled { .. }
        ));
        let generation = aggregate.generation();
        let history = aggregate.pending_begin_history().to_vec();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                operation,
                candidate,
                &snap,
                approval_axes_pending(
                    &f,
                    f.account,
                    operation,
                    f.primary,
                    candidate,
                    pending_id,
                    pending_binding(),
                    at(3_606),
                    at(3_906),
                    ReauthenticationMethod::VaultPassword,
                ),
                policy(),
                at(3_606),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(3_606)
            ),
            Err(DeviceRegistryError::PendingAlreadyConsumed)
        );
        assert_eq!(
            begin_result(
                &f,
                &mut aggregate,
                PendingDeviceEnrollmentId::new(),
                DeviceId::new(),
                pending_binding(),
                at(3_606)
            ),
            Err(DeviceRegistryError::PendingBeginRateLimitReached)
        );
        assert_eq!(aggregate.generation(), generation);
        assert_eq!(aggregate.pending_begin_history(), history.as_slice());
    }

    /// QA biên rehydrate lịch sử begin còn thiếu: trần begin cũ
    /// ngoài cửa sổ khi sổ già hơn một ngày (span cũ đúng một cửa
    /// sổ ngày, sàn cắt lịch sử đúng bằng lịch sử thật), mốc stale
    /// đúng biên prune trong sổ già, ngưỡng đăng ký gần đúng
    /// `slot - 86_400 + TTL` (đăng ký tại ngưỡng buộc begin trong
    /// cửa sổ, trước ngưỡng một giây thì không), sổ hai thiết bị
    /// thao tác cuối đăng ký rồi slot mới `Pending`/`Cancelled`
    /// vẫn áp sàn `P = 0`, và phồng lịch sử đúng trần khả thi qua
    /// còn trần + 1 bị chối.
    #[test]
    fn qa_pending_begin_history_rehydrate_old_span_recent_enroll_and_inflation_ceiling_ac28() {
        let f = fx();
        let rehydrate_at = |record: AccountDeviceRegistryRecord, now: UnixSeconds| {
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            AccountDeviceRegistry::rehydrate(record, &expected, now)
        };
        let cycle = |aggregate: &mut AccountDeviceRegistry, now: i64| {
            let pending_id = PendingDeviceEnrollmentId::new();
            begin_result(
                &f,
                aggregate,
                pending_id,
                DeviceId::new(),
                pending_binding(),
                at(now),
            )
            .unwrap();
            cancel_result(&f, aggregate, pending_id, f.primary, at(now)).unwrap();
        };

        // Sổ già: 21 vòng, slot tại 172_800, lịch sử thật sáu mốc
        // [90_000 x5, 172_800]. Begin cũ ngoài cửa sổ tối đa 15
        // (5 tại 0 + 5 tại 3_600 + 5 tại 86_400) nên sàn trong
        // cửa sổ đúng 6: cắt còn năm bị chối. Mốc stale đúng
        // slot - 86_400 bị chối, slot - 86_399 qua.
        let mut aggregate = agg(&f);
        for (now, rounds) in [(0, 5), (3_600, 5), (86_400, 5), (90_000, 5), (172_800, 1)] {
            for _ in 0..rounds {
                cycle(&mut aggregate, now);
            }
        }
        assert_eq!(aggregate.generation(), 43);
        assert_eq!(
            aggregate.pending_begin_history(),
            [
                at(90_000),
                at(90_000),
                at(90_000),
                at(90_000),
                at(90_000),
                at(172_800)
            ]
            .as_slice()
        );
        let base = aggregate.to_record();
        rehydrate_at(clone_record(&base), at(172_800)).unwrap();
        let mut record = clone_record(&base);
        record.pending_begin_history = base.pending_begin_history[1..].to_vec();
        assert_eq!(
            rehydrate_at(record, at(172_800)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        record.pending_begin_history[0] = at(86_400);
        assert_eq!(
            rehydrate_at(record, at(172_800)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        record.pending_begin_history[0] = at(86_401);
        rehydrate_at(record, at(172_800)).unwrap();

        // Ngưỡng đăng ký gần: slot tại 86_400, ngưỡng
        // 86_400 - 86_400 + 900 = 900. Đăng ký tại 900 buộc begin
        // của nó trong cửa sổ ngày của slot (cắt còn [slot] bị
        // chối); đăng ký tại 899 có thể begin tại 0 đã bị prune
        // nên cắt còn [slot] vẫn khả thi và qua.
        for (enroll_at, truncated_ok) in [(900, false), (899, true)] {
            let mut aggregate = agg(&f);
            enroll_ok(&f, &mut aggregate, f.secondary, at(enroll_at));
            cycle(&mut aggregate, 86_400);
            assert_eq!(
                aggregate.pending_begin_history(),
                [at(enroll_at), at(86_400)].as_slice()
            );
            let base = aggregate.to_record();
            rehydrate_at(clone_record(&base), at(86_400)).unwrap();
            let mut record = clone_record(&base);
            record.pending_begin_history = vec![at(86_400)];
            let result = rehydrate_at(record, at(86_400));
            assert_eq!(result.is_ok(), truncated_ok, "enroll_at {enroll_at}");
            if !truncated_ok {
                assert_eq!(result.err(), Some(DeviceRegistryError::InvalidRecord));
            }
        }

        // Hai thiết bị, thao tác cuối đăng ký, rồi slot mới
        // Pending/Cancelled: sàn P = 0 vẫn áp, cắt lịch sử dưới
        // năm begin bị buộc bị chối ở cả hai trạng thái slot.
        for cancel_last in [false, true] {
            let mut aggregate = agg(&f);
            for now in [10, 11, 12] {
                cycle(&mut aggregate, now);
            }
            enroll_ok(&f, &mut aggregate, f.secondary, at(13));
            let pending_id = PendingDeviceEnrollmentId::new();
            let candidate = DeviceId::new();
            begin_result(
                &f,
                &mut aggregate,
                pending_id,
                candidate,
                pending_binding(),
                at(14),
            )
            .unwrap();
            if cancel_last {
                cancel_result(&f, &mut aggregate, pending_id, f.primary, at(14)).unwrap();
            } else {
                // Thử lại exact tại trần giờ sau rehydrate vẫn qua.
                let restored = rehydrate_at(aggregate.to_record(), at(14)).unwrap();
                assert_eq!(restored.pending_begin_history().len(), 5);
            }
            assert_eq!(aggregate.devices().len(), 2);
            assert_eq!(
                aggregate.pending_begin_history(),
                [at(10), at(11), at(12), at(13), at(14)].as_slice()
            );
            let base = aggregate.to_record();
            rehydrate_at(clone_record(&base), at(14)).unwrap();
            let mut record = clone_record(&base);
            record.pending_begin_history = base.pending_begin_history[1..].to_vec();
            assert_eq!(
                rehydrate_at(record, at(14)).err(),
                Some(DeviceRegistryError::InvalidRecord),
                "cancel_last {cancel_last}"
            );
        }

        // Phồng đúng trần khả thi: hai vòng, generation 5, trần
        // begin khả thi 3 (hai vòng thật hoặc hai slot hết hạn +
        // slot hủy hiện tại). Lịch sử ba mốc qua, bốn mốc bị chối.
        let mut aggregate = agg(&f);
        cycle(&mut aggregate, 0);
        cycle(&mut aggregate, 10_000);
        assert_eq!(aggregate.generation(), 5);
        let base = aggregate.to_record();
        let mut record = clone_record(&base);
        record.pending_begin_history = vec![at(0), at(5_000), at(10_000)];
        rehydrate_at(record, at(10_000)).unwrap();
        let mut record = clone_record(&base);
        record.pending_begin_history = vec![at(0), at(2_500), at(5_000), at(10_000)];
        assert_eq!(
            rehydrate_at(record, at(10_000)).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn backup_evidence_axes(
        account: AccountId,
        operation: DeviceOperationId,
        source: DeviceId,
        destination: DeviceId,
        vault_snapshot: VaultSnapshotId,
        sequence: u64,
        key_kind: ReauthenticationMethod,
        begin_operation: VaultBackupOperationId,
        complete_operation: VaultBackupOperationId,
        manifest_digest: [u8; 32],
        restore_completed_at: UnixSeconds,
        observed: UnixSeconds,
    ) -> PromotionEvidence {
        PromotionEvidence::BackupRestore {
            assertion: VerifiedBackupRestorePromotionAssertion::from_server_verification(
                account,
                operation,
                destination,
                vault_snapshot,
                sequence,
                key_kind,
                begin_operation,
                complete_operation,
                manifest_digest,
                sequence,
                false,
                true,
                observed,
                UnixSeconds::new(observed.get() + 300),
            ),
            receipt: VerifiedVaultReceiptAssertion::from_server_verification(
                account,
                operation,
                PrimaryTransferPath::BackupRestore,
                source,
                destination,
                vault_snapshot,
                Some(sequence),
                Some(key_kind),
                Some(begin_operation),
                Some(complete_operation),
                Some(manifest_digest),
                Some(restore_completed_at),
                Some(sequence),
                Some(false),
                Some(true),
                observed,
                UnixSeconds::new(observed.get() + 300),
            ),
        }
    }

    fn backup_evidence_at(
        f: &Fx,
        operation: DeviceOperationId,
        vault_snapshot: VaultSnapshotId,
        key_kind: ReauthenticationMethod,
        restore_completed_at: UnixSeconds,
        observed: UnixSeconds,
    ) -> PromotionEvidence {
        backup_evidence_axes(
            f.account,
            operation,
            f.primary,
            f.secondary,
            vault_snapshot,
            2,
            key_kind,
            backup_begin_op(),
            backup_complete_op(),
            [7; 32],
            restore_completed_at,
            observed,
        )
    }

    /// Bằng chứng promote sao lưu với trục freshness tường minh
    /// riêng cho khẳng định/biên nhận (cấy ghép từng trục).
    #[allow(clippy::too_many_arguments)]
    fn backup_evidence_freshness_axes(
        f: &Fx,
        operation: DeviceOperationId,
        vault_snapshot: VaultSnapshotId,
        sequence: u64,
        assertion_freshness: (u64, bool, bool),
        receipt_freshness: (Option<u64>, Option<bool>, Option<bool>),
        restore_completed_at: UnixSeconds,
        observed: UnixSeconds,
    ) -> PromotionEvidence {
        PromotionEvidence::BackupRestore {
            assertion: VerifiedBackupRestorePromotionAssertion::from_server_verification(
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                sequence,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
                assertion_freshness.0,
                assertion_freshness.1,
                assertion_freshness.2,
                observed,
                UnixSeconds::new(observed.get() + 300),
            ),
            receipt: VerifiedVaultReceiptAssertion::from_server_verification(
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(sequence),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(restore_completed_at),
                receipt_freshness.0,
                receipt_freshness.1,
                receipt_freshness.2,
                observed,
                UnixSeconds::new(observed.get() + 300),
            ),
        }
    }

    fn backup_evidence_freshness(
        f: &Fx,
        operation: DeviceOperationId,
        vault_snapshot: VaultSnapshotId,
        sequence: u64,
        freshness: (u64, bool, bool),
        restore_completed_at: UnixSeconds,
        observed: UnixSeconds,
    ) -> PromotionEvidence {
        backup_evidence_freshness_axes(
            f,
            operation,
            vault_snapshot,
            sequence,
            freshness,
            (Some(freshness.0), Some(freshness.1), Some(freshness.2)),
            restore_completed_at,
            observed,
        )
    }

    /// Freshness promote: còn Writing/bản mới hơn chưa marker/
    /// latest dưới sequence đều stale; lệch từng trục freshness
    /// khẳng định–biên nhận là ReceiptMismatch; fallback hợp lệ
    /// qua, fingerprint ghi ba trục, exact-retry lệch từng trục
    /// xung đột, rehydrate giả trục freshness bị chối, direct
    /// trục Some bị chối.
    #[test]
    fn promote_backup_freshness_gate_transplant_fallback_and_rehydrate() {
        let f = fx();
        let mut aggregate = with_secondary(&f);
        revoke_ok(&f, &mut aggregate, f.secondary, f.primary, at(20));
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        let generation = aggregate.generation();
        // Stale: bản mới hơn chưa marker, còn Writing, latest
        // dưới sequence, latest 0.
        for freshness in [
            (3, false, false),
            (2, true, true),
            (1, false, true),
            (0, false, true),
        ] {
            assert_eq!(
                aggregate.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    backup_evidence_freshness(
                        &f,
                        operation,
                        vault_snapshot,
                        2,
                        freshness,
                        at(30),
                        at(40),
                    ),
                    policy(),
                    at(40),
                ),
                Err(DeviceRegistryError::BackupRestoreReceiptStale),
                "freshness={freshness:?}"
            );
            assert_eq!(aggregate.primary_device_id(), f.primary);
            assert_eq!(aggregate.generation(), generation);
        }
        // Cấy ghép từng trục freshness biên nhận so với khẳng định.
        for receipt_freshness in [
            (Some(3), Some(false), Some(true)),
            (Some(2), Some(true), Some(true)),
            (Some(2), Some(false), Some(false)),
            (None, Some(false), Some(true)),
            (Some(2), None, Some(true)),
            (Some(2), Some(false), None),
        ] {
            assert_eq!(
                aggregate.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    backup_evidence_freshness_axes(
                        &f,
                        operation,
                        vault_snapshot,
                        2,
                        (2, false, true),
                        receipt_freshness,
                        at(30),
                        at(40),
                    ),
                    policy(),
                    at(40),
                ),
                Err(DeviceRegistryError::ReceiptMismatch),
                "receipt_freshness={receipt_freshness:?}"
            );
            assert_eq!(aggregate.generation(), generation);
        }
        // Fallback hợp lệ: sequence 2, latest 3 đã marker, không
        // Writing.
        let outcome = aggregate
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_evidence_freshness(
                    &f,
                    operation,
                    vault_snapshot,
                    2,
                    (3, false, true),
                    at(30),
                    at(40),
                ),
                policy(),
                at(40),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        assert_eq!(aggregate.primary_device_id(), f.secondary);
        let last = aggregate.last_operation().unwrap();
        assert!(matches!(
            last.fingerprint,
            DeviceOperationFingerprint::Promote {
                snapshot_sequence: Some(2),
                latest_complete_sequence: Some(3),
                writing_present: Some(false),
                newer_complete_all_unusable: Some(true),
                ..
            }
        ));
        rehydrate_record(&f, aggregate.to_record()).unwrap();
        // Exact-retry đúng ba trục AlreadyApplied; lệch từng trục
        // xung đột.
        let snap = snapshot(&f, &aggregate);
        let retry_receipt = |freshness: (Option<u64>, Option<bool>, Option<bool>)| {
            VerifiedVaultReceiptAssertion::from_server_verification(
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
                freshness.0,
                freshness.1,
                freshness.2,
                at(50),
                at(350),
            )
        };
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry {
                    receipt: retry_receipt((Some(3), Some(false), Some(true))),
                },
                policy(),
                at(50),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        for freshness in [
            (Some(2), Some(false), Some(true)),
            (Some(3), Some(true), Some(true)),
            (Some(3), Some(false), Some(false)),
            (None, Some(false), Some(true)),
            (Some(3), None, Some(true)),
            (Some(3), Some(false), None),
        ] {
            assert_eq!(
                aggregate.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::ExactRetry {
                        receipt: retry_receipt(freshness),
                    },
                    policy(),
                    at(50),
                ),
                Err(DeviceRegistryError::OperationConflict),
                "freshness={freshness:?}"
            );
        }
        // Giả fingerprint freshness không nhất quán.
        for (latest, writing, newer) in [
            (Some(1), Some(false), Some(true)),
            (Some(3), Some(true), Some(true)),
            (Some(3), Some(false), Some(false)),
            (None, Some(false), Some(true)),
            (Some(3), None, Some(true)),
            (Some(3), Some(false), None),
        ] {
            let mut record = aggregate.to_record();
            if let Some(last) = &mut record.last_operation
                && let DeviceOperationFingerprint::Promote {
                    latest_complete_sequence,
                    writing_present,
                    newer_complete_all_unusable,
                    ..
                } = &mut last.fingerprint
            {
                *latest_complete_sequence = latest;
                *writing_present = writing;
                *newer_complete_all_unusable = newer;
            }
            assert_eq!(
                rehydrate_record(&f, record).err(),
                Some(DeviceRegistryError::InvalidRecord),
                "latest={latest:?} writing={writing:?} newer={newer:?}"
            );
        }
        // Direct: fingerprint trục freshness Some là giả; biên
        // nhận ExactRetry direct mang trục Some xung đột.
        let f = fx();
        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, vault_snapshot, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let snap = snapshot(&f, &aggregate);
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification(
            f.account,
            operation,
            PrimaryTransferPath::DirectTransfer,
            f.primary,
            f.secondary,
            vault_snapshot,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(1),
            Some(false),
            Some(true),
            at(30),
            at(330),
        );
        assert_eq!(
            aggregate.promote_primary(
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry { receipt },
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        let mut record = aggregate.to_record();
        if let Some(last) = &mut record.last_operation
            && let DeviceOperationFingerprint::Promote {
                writing_present, ..
            } = &mut last.fingerprint
        {
            *writing_present = Some(false);
        }
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
    }

    /// Race Writing sau complete-restore: bản Writing bắt đầu
    /// trước thu hồi, khôi phục bản 2 Verified khi Writing chưa
    /// complete; promote mint freshness cùng giao dịch bị chặn
    /// khi Writing còn tồn tại và khi nó complete thành bản 3
    /// chưa marker; marker bản 3 rồi fallback promote bản 2 qua.
    #[test]
    fn promote_blocked_by_writing_completing_after_restore_then_fallback() {
        let f = fx();
        let mut registry = with_secondary(&f);
        let backup_policy = VaultBackupPolicy {
            max_assertion_window_seconds: 300,
            min_retained_complete: 2,
            max_tracked_snapshots: 6,
            restore_pin_ttl_seconds: crate::cto_policy::BACKUP_PIN_MAX_SECS,
        };
        let primary_backup_snapshot = VaultBackupSnapshot::new(
            f.account,
            AccountState::Active,
            Some(f.primary),
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        let secondary_backup_snapshot = VaultBackupSnapshot::new(
            f.account,
            AccountState::Active,
            Some(f.secondary),
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::Revoked,
            AccountRestriction::None,
        );
        let system_backup_snapshot = VaultBackupSnapshot::new(
            f.account,
            AccountState::Active,
            None,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
            AccountRestriction::None,
        );
        let mut backup = AccountVaultBackup::create(
            VaultBackupOperationId::new(),
            &primary_backup_snapshot,
            backup_policy,
            at(0),
        )
        .unwrap();
        backup
            .configure(
                VaultBackupOperationId::new(),
                &primary_backup_snapshot,
                BackupSettings {
                    mode: BackupMode::Manual,
                    network: BackupNetworkPolicy::WifiOnly,
                    destination: BackupDestinationId::new(),
                    destination_kind: BackupDestinationKind::GoogleDrive,
                },
                backup_policy,
                at(1),
            )
            .unwrap();
        let snap1 = VaultSnapshotId::new();
        let snap2 = VaultSnapshotId::new();
        let snap3 = VaultSnapshotId::new();
        for (sequence, snapshot_id, start_at) in [(1_u64, snap1, 2_i64), (2, snap2, 4)] {
            backup
                .start(
                    VaultBackupOperationId::new(),
                    &primary_backup_snapshot,
                    snapshot_id,
                    BackupNetworkObservation::Wifi,
                    backup_policy,
                    at(start_at),
                )
                .unwrap();
            let complete_operation = VaultBackupOperationId::new();
            backup
                .complete(
                    complete_operation,
                    &system_backup_snapshot,
                    VerifiedBackupCompletionAssertion::from_server_verification(
                        f.account,
                        f.primary,
                        snapshot_id,
                        sequence,
                        4096,
                        1,
                        complete_operation,
                        backup.generation(),
                        at(start_at + 1),
                        at(start_at + 301),
                    ),
                    backup_policy,
                    at(start_at + 1),
                )
                .unwrap();
        }
        // Bản Writing sequence 3 bắt đầu khi máy chính còn sống.
        backup
            .start(
                VaultBackupOperationId::new(),
                &primary_backup_snapshot,
                snap3,
                BackupNetworkObservation::Wifi,
                backup_policy,
                at(6),
            )
            .unwrap();
        revoke_ok(&f, &mut registry, f.secondary, f.primary, at(20));
        let begin_operation = backup_begin_op();
        backup
            .begin_restore(
                begin_operation,
                &secondary_backup_snapshot,
                VerifiedRestoreKeyAssertion::from_server_verification(
                    f.account,
                    f.secondary,
                    snap2,
                    2,
                    RestoreKeyKind::RecoveryKey,
                    begin_operation,
                    backup.generation(),
                    at(30),
                    at(330),
                ),
                1,
                backup_policy,
                at(30),
            )
            .unwrap();
        let complete_operation = backup_complete_op();
        backup
            .complete_restore(
                complete_operation,
                &secondary_backup_snapshot,
                RestoreCompletionAssertion::from_server_verification(
                    f.account,
                    f.secondary,
                    snap2,
                    2,
                    RestoreKeyKind::RecoveryKey,
                    begin_operation,
                    complete_operation,
                    backup.generation(),
                    4096,
                    1,
                    [7; 32],
                    RestoreVerificationConclusion::Verified,
                    at(40),
                    at(340),
                ),
                backup_policy,
                at(40),
            )
            .unwrap();
        let promote_operation = DeviceOperationId::new();
        let snap = snapshot(&f, &registry);
        let mint_promote = |backup: &AccountVaultBackup, observed: UnixSeconds| {
            let freshness = backup.restore_promotion_freshness(2);
            backup_evidence_freshness(
                &f,
                promote_operation,
                snap2,
                2,
                (
                    freshness.latest_complete_sequence(),
                    freshness.writing_present(),
                    freshness.newer_complete_all_unusable(),
                ),
                at(40),
                observed,
            )
        };
        // Writing còn tồn tại: freshness writing_present chặn.
        assert_eq!(
            registry.promote_primary(
                promote_operation,
                f.secondary,
                &snap,
                mint_promote(&backup, at(45)),
                policy(),
                at(45),
            ),
            Err(DeviceRegistryError::BackupRestoreReceiptStale)
        );
        // Writing complete thành bản 3 chưa marker: latest chặn.
        let complete3_operation = VaultBackupOperationId::new();
        backup
            .complete(
                complete3_operation,
                &system_backup_snapshot,
                VerifiedBackupCompletionAssertion::from_server_verification(
                    f.account,
                    f.primary,
                    snap3,
                    3,
                    4096,
                    1,
                    complete3_operation,
                    backup.generation(),
                    at(50),
                    at(350),
                ),
                backup_policy,
                at(50),
            )
            .unwrap();
        assert_eq!(
            registry.promote_primary(
                promote_operation,
                f.secondary,
                &snap,
                mint_promote(&backup, at(55)),
                policy(),
                at(55),
            ),
            Err(DeviceRegistryError::BackupRestoreReceiptStale)
        );
        assert_eq!(registry.primary_device_id(), f.primary);
        // Marker bản 3 qua MissingData: fallback promote bản 2.
        let begin3_operation = VaultBackupOperationId::new();
        backup
            .begin_restore(
                begin3_operation,
                &secondary_backup_snapshot,
                VerifiedRestoreKeyAssertion::from_server_verification(
                    f.account,
                    f.secondary,
                    snap3,
                    3,
                    RestoreKeyKind::RecoveryKey,
                    begin3_operation,
                    backup.generation(),
                    at(60),
                    at(360),
                ),
                1,
                backup_policy,
                at(60),
            )
            .unwrap();
        let complete3_restore_operation = VaultBackupOperationId::new();
        backup
            .complete_restore(
                complete3_restore_operation,
                &secondary_backup_snapshot,
                RestoreCompletionAssertion::from_server_verification(
                    f.account,
                    f.secondary,
                    snap3,
                    3,
                    RestoreKeyKind::RecoveryKey,
                    begin3_operation,
                    complete3_restore_operation,
                    backup.generation(),
                    4096,
                    1,
                    [7; 32],
                    RestoreVerificationConclusion::MissingData,
                    at(70),
                    at(370),
                ),
                backup_policy,
                at(70),
            )
            .unwrap();
        assert_eq!(backup.restore_unusable_sequences(), [3]);
        let outcome = registry
            .promote_primary(
                promote_operation,
                f.secondary,
                &snap,
                mint_promote(&backup, at(80)),
                policy(),
                at(80),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        assert_eq!(registry.primary_device_id(), f.secondary);
        rehydrate_record(&f, registry.to_record()).unwrap();
    }

    /// CTO D1/D2/D5/D6 E2E fake: máy phụ sẵn có (cả hai loại khóa)
    /// và enroll máy phụ bằng khóa khôi phục khi máy chính còn hoạt
    /// động; thu hồi máy chính bằng grant khóa khôi phục từ máy phụ,
    /// begin/complete khôi phục bản mới nhất vào quarantine, promote
    /// khẳng định tươi đúng loại khóa + biên nhận exact chuỗi, chỉ
    /// sau promote máy đích mới thành máy chính. Grant nhạy cảm
    /// Restore/Promote mint ở cổng nhưng aggregate không tiêu thụ.
    /// Exact-retry promote sau hạn 30 ngày vẫn AlreadyApplied.
    #[test]
    fn cto_d1_d2_e2e_lost_primary_both_key_variants_and_recovery_enroll() {
        for (restore_key, method, enroll_by_recovery) in [
            (
                RestoreKeyKind::VaultPassword,
                ReauthenticationMethod::VaultPassword,
                false,
            ),
            (
                RestoreKeyKind::RecoveryKey,
                ReauthenticationMethod::RecoveryKey,
                false,
            ),
            (
                RestoreKeyKind::RecoveryKey,
                ReauthenticationMethod::RecoveryKey,
                true,
            ),
        ] {
            let f = fx();
            let mut registry = agg(&f);
            if !enroll_by_recovery {
                enroll_ok(&f, &mut registry, f.secondary, at(10));
            }
            let backup_policy = VaultBackupPolicy {
                max_assertion_window_seconds: 300,
                min_retained_complete: 2,
                max_tracked_snapshots: 3,
                restore_pin_ttl_seconds: crate::cto_policy::BACKUP_PIN_MAX_SECS,
            };
            let primary_backup_snapshot = VaultBackupSnapshot::new(
                f.account,
                AccountState::Active,
                Some(f.primary),
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedPrimary,
                AccountRestriction::None,
            );
            let system_backup_snapshot = VaultBackupSnapshot::new(
                f.account,
                AccountState::Active,
                None,
                DeviceTrustState::Untrusted,
                DeviceTrustState::Unknown,
                AccountRestriction::None,
            );
            let mut backup = AccountVaultBackup::create(
                VaultBackupOperationId::new(),
                &primary_backup_snapshot,
                backup_policy,
                at(0),
            )
            .unwrap();
            backup
                .configure(
                    VaultBackupOperationId::new(),
                    &primary_backup_snapshot,
                    BackupSettings {
                        mode: BackupMode::Manual,
                        network: BackupNetworkPolicy::WifiOnly,
                        destination: BackupDestinationId::new(),
                        destination_kind: BackupDestinationKind::GoogleDrive,
                    },
                    backup_policy,
                    at(1),
                )
                .unwrap();
            let mut vault_snapshot = VaultSnapshotId::new();
            for (sequence, start_at) in [(1_u64, 2_i64), (2, 4)] {
                vault_snapshot = VaultSnapshotId::new();
                backup
                    .start(
                        VaultBackupOperationId::new(),
                        &primary_backup_snapshot,
                        vault_snapshot,
                        BackupNetworkObservation::Wifi,
                        backup_policy,
                        at(start_at),
                    )
                    .unwrap();
                let complete_operation = VaultBackupOperationId::new();
                backup
                    .complete(
                        complete_operation,
                        &system_backup_snapshot,
                        VerifiedBackupCompletionAssertion::from_server_verification(
                            f.account,
                            f.primary,
                            vault_snapshot,
                            sequence,
                            4096,
                            1,
                            complete_operation,
                            backup.generation(),
                            at(start_at + 1),
                            at(start_at + 301),
                        ),
                        backup_policy,
                        at(start_at + 1),
                    )
                    .unwrap();
            }
            if enroll_by_recovery {
                begin_ok(&f, &mut registry, f.secondary, at(10));
                let operation = DeviceOperationId::new();
                let snap = snapshot(&f, &registry);
                registry
                    .enroll_device(
                        operation,
                        f.secondary,
                        &snap,
                        recovery_enroll(&f, operation, f.secondary, at(10)),
                        policy(),
                        at(10),
                    )
                    .unwrap();
                assert_eq!(
                    registry.trust_state(Some(f.secondary)),
                    DeviceTrustState::TrustedSecondary
                );
            }
            // Thu hồi máy chính bằng khóa khôi phục từ máy phụ.
            let revoke_operation = DeviceOperationId::new();
            let snap = snapshot(&f, &registry);
            let outcome = registry
                .revoke_device(
                    revoke_operation,
                    f.primary,
                    &snap,
                    mint_grant(
                        f.account,
                        AccountRestriction::None,
                        SensitiveAction::RevokeDevice {
                            target_device: f.primary,
                        },
                        revoke_operation,
                        ReauthenticationMethod::RecoveryKey,
                        DeviceTrustState::TrustedSecondary,
                        Some(f.secondary),
                        at(20),
                        at(320),
                        at(20),
                    ),
                    policy(),
                    at(20),
                )
                .unwrap();
            assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));
            assert_eq!(registry.primary_device_id(), f.primary);
            assert_eq!(registry.active_primary_device_id(), None);
            // Grant RestoreBackup ở cổng: đúng máy đích tin cậy + loại
            // khóa; aggregate khôi phục không tiêu thụ grant này.
            let restore_grant_operation = DeviceOperationId::new();
            let restore_grant = mint_grant(
                f.account,
                AccountRestriction::None,
                SensitiveAction::RestoreBackup {
                    snapshot: vault_snapshot,
                    destination_device: f.secondary,
                },
                restore_grant_operation,
                method,
                DeviceTrustState::TrustedSecondary,
                Some(f.secondary),
                at(30),
                at(330),
                at(30),
            );
            assert!(restore_grant.obligations().is_empty());
            let secondary_backup_snapshot = VaultBackupSnapshot::new(
                f.account,
                AccountState::Active,
                Some(f.secondary),
                DeviceTrustState::TrustedSecondary,
                DeviceTrustState::Revoked,
                AccountRestriction::None,
            );
            let begin_operation = backup_begin_op();
            backup
                .begin_restore(
                    begin_operation,
                    &secondary_backup_snapshot,
                    VerifiedRestoreKeyAssertion::from_server_verification(
                        f.account,
                        f.secondary,
                        vault_snapshot,
                        2,
                        restore_key,
                        begin_operation,
                        backup.generation(),
                        at(30),
                        at(330),
                    ),
                    1,
                    backup_policy,
                    at(30),
                )
                .unwrap();
            assert!(backup.restore_pin().is_some());
            let complete_operation = backup_complete_op();
            let outcome = backup
                .complete_restore(
                    complete_operation,
                    &secondary_backup_snapshot,
                    RestoreCompletionAssertion::from_server_verification(
                        f.account,
                        f.secondary,
                        vault_snapshot,
                        2,
                        restore_key,
                        begin_operation,
                        complete_operation,
                        backup.generation(),
                        4096,
                        1,
                        [7; 32],
                        RestoreVerificationConclusion::Verified,
                        at(40),
                        at(340),
                    ),
                    backup_policy,
                    at(40),
                )
                .unwrap();
            assert_eq!(
                outcome,
                VaultBackupOutcome::Applied {
                    effects: vec![
                        VaultBackupEffect::Audit(VaultBackupAuditKind::RestoreCompleted),
                        VaultBackupEffect::VaultRestoreVerified {
                            snapshot_id: vault_snapshot,
                            sequence: 2,
                            device_id: f.secondary,
                            key_kind: restore_key,
                            begin_operation_id: begin_operation,
                            complete_operation_id: complete_operation,
                            manifest_digest: [7; 32],
                        },
                    ],
                }
            );
            // Quarantine: chưa promote thì máy đích chưa thành chính.
            assert_eq!(registry.active_primary_device_id(), None);
            let promote_grant_operation = DeviceOperationId::new();
            let promote_grant = mint_grant(
                f.account,
                AccountRestriction::None,
                SensitiveAction::PromoteBackup {
                    snapshot: vault_snapshot,
                    destination_device: f.secondary,
                },
                promote_grant_operation,
                method,
                DeviceTrustState::TrustedSecondary,
                Some(f.secondary),
                at(50),
                at(350),
                at(50),
            );
            assert!(promote_grant.obligations().is_empty());
            let promote_operation = DeviceOperationId::new();
            let snap = snapshot(&f, &registry);
            let outcome = registry
                .promote_primary(
                    promote_operation,
                    f.secondary,
                    &snap,
                    backup_evidence_at(
                        &f,
                        promote_operation,
                        vault_snapshot,
                        method,
                        at(40),
                        at(50),
                    ),
                    policy(),
                    at(50),
                )
                .unwrap();
            assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
            assert_eq!(registry.primary_device_id(), f.secondary);
            assert_eq!(registry.active_primary_device_id(), Some(f.secondary));
            assert_eq!(
                registry.trust_state(Some(f.primary)),
                DeviceTrustState::Revoked
            );
            let last = registry.last_operation().unwrap();
            assert!(matches!(
                last.fingerprint,
                DeviceOperationFingerprint::Promote {
                    path: PrimaryTransferPath::BackupRestore,
                    actor_device_id: None,
                    method: recorded_method,
                    snapshot_sequence: Some(2),
                    restore_completed_at: Some(completed_at),
                    ..
                } if recorded_method == method && completed_at == at(40)
            ));
            rehydrate_record(&f, registry.to_record()).unwrap();
            // Exact-retry sau hạn promote: không kiểm lại deadline/state.
            let retry_at = at(40 + crate::cto_policy::BACKUP_PIN_MAX_SECS + 1000);
            let snap = snapshot(&f, &registry);
            assert_eq!(
                registry.promote_primary(
                    promote_operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::ExactRetry {
                        receipt: VerifiedVaultReceiptAssertion::from_server_verification(
                            f.account,
                            promote_operation,
                            PrimaryTransferPath::BackupRestore,
                            f.primary,
                            f.secondary,
                            vault_snapshot,
                            Some(2),
                            Some(method),
                            Some(backup_begin_op()),
                            Some(backup_complete_op()),
                            Some([7; 32]),
                            Some(at(40)),
                            Some(2),
                            Some(false),
                            Some(true),
                            retry_at,
                            UnixSeconds::new(retry_at.get() + 300),
                        ),
                    },
                    policy(),
                    retry_at,
                ),
                Ok(DeviceRegistryOutcome::AlreadyApplied)
            );
            // Sai một trục biên nhận thử lại là xung đột.
            assert_eq!(
                registry.promote_primary(
                    promote_operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::ExactRetry {
                        receipt: VerifiedVaultReceiptAssertion::from_server_verification(
                            f.account,
                            promote_operation,
                            PrimaryTransferPath::BackupRestore,
                            f.primary,
                            f.secondary,
                            vault_snapshot,
                            Some(3),
                            Some(method),
                            Some(backup_begin_op()),
                            Some(backup_complete_op()),
                            Some([7; 32]),
                            Some(at(40)),
                            Some(3),
                            Some(false),
                            Some(true),
                            retry_at,
                            UnixSeconds::new(retry_at.get() + 300),
                        ),
                    },
                    policy(),
                    retry_at,
                ),
                Err(DeviceRegistryError::OperationConflict)
            );
        }
    }

    /// CTO D1/D2 fail-closed: mật khẩu két trên máy lạ không enroll/
    /// revoke/restore/promote; máy phụ + máy chính còn hoạt động
    /// promote bị chặn; khóa khôi phục không thu hồi máy phụ/tự thu
    /// hồi/máy lạ trình; exact-retry thu hồi khóa khôi phục và xung
    /// đột khác phương thức.
    #[test]
    fn cto_d1_d2_fail_closed_password_stranger_and_recovery_revoke_matrix() {
        let f = fx();
        let mut registry = with_secondary(&f);
        enroll_ok(&f, &mut registry, f.third, at(20));
        // Mật khẩu trên máy lạ: cổng nhạy cảm không mint grant
        // Restore/Promote/Revoke cho presenter lạ; enroll không có
        // bằng chứng mật khẩu máy lạ (phê duyệt máy phụ bị chối).
        for action in [
            SensitiveAction::RestoreBackup {
                snapshot: VaultSnapshotId::new(),
                destination_device: f.stranger,
            },
            SensitiveAction::PromoteBackup {
                snapshot: VaultSnapshotId::new(),
                destination_device: f.stranger,
            },
            SensitiveAction::RevokeDevice {
                target_device: f.primary,
            },
        ] {
            let operation = DeviceOperationId::new();
            assert!(
                mint_grant_result(
                    f.account,
                    AccountRestriction::None,
                    action,
                    operation,
                    ReauthenticationMethod::VaultPassword,
                    DeviceTrustState::Untrusted,
                    Some(f.stranger),
                    at(30),
                    at(330),
                    at(30),
                )
                .is_err()
            );
        }
        begin_ok(&f, &mut registry, f.fourth, at(30));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &registry);
        assert_eq!(
            registry.enroll_device(
                operation,
                f.fourth,
                &snap,
                approval(&f, operation, f.secondary, f.fourth, at(30)),
                policy(),
                at(30),
            ),
            Err(DeviceRegistryError::ApproverNotPrimary)
        );
        // Promote máy phụ khi máy chính còn hoạt động, cả hai khóa.
        for method in [
            ReauthenticationMethod::VaultPassword,
            ReauthenticationMethod::RecoveryKey,
        ] {
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, &registry);
            assert_eq!(
                registry.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    backup_evidence_at(
                        &f,
                        operation,
                        VaultSnapshotId::new(),
                        method,
                        at(30),
                        at(30),
                    ),
                    policy(),
                    at(30),
                ),
                Err(DeviceRegistryError::PrimaryStillActive)
            );
        }
        assert_eq!(registry.primary_device_id(), f.primary);
        // Khóa khôi phục thu hồi máy phụ: grant mint được ở cổng
        // (mọi đích) nhưng aggregate chặn ở gắn kết.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &registry);
        assert_eq!(
            registry.revoke_device(
                operation,
                f.third,
                &snap,
                mint_grant(
                    f.account,
                    AccountRestriction::None,
                    SensitiveAction::RevokeDevice {
                        target_device: f.third,
                    },
                    operation,
                    ReauthenticationMethod::RecoveryKey,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    at(40),
                    at(340),
                    at(40),
                ),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::GrantMethodNotAllowed)
        );
        // Tự thu hồi bằng khóa khôi phục: cổng không mint.
        let operation = DeviceOperationId::new();
        assert!(
            mint_grant_result(
                f.account,
                AccountRestriction::None,
                SensitiveAction::RevokeDevice {
                    target_device: f.secondary,
                },
                operation,
                ReauthenticationMethod::RecoveryKey,
                DeviceTrustState::TrustedSecondary,
                Some(f.secondary),
                at(40),
                at(340),
                at(40),
            )
            .is_err()
        );
        // Máy lạ trình grant khóa khôi phục thu hồi máy chính
        // (ngữ cảnh cổng khai khống tin cậy): aggregate chặn actor.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &registry);
        assert_eq!(
            registry.revoke_device(
                operation,
                f.primary,
                &snap,
                mint_grant(
                    f.account,
                    AccountRestriction::None,
                    SensitiveAction::RevokeDevice {
                        target_device: f.primary,
                    },
                    operation,
                    ReauthenticationMethod::RecoveryKey,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.stranger),
                    at(40),
                    at(340),
                    at(40),
                ),
                policy(),
                at(40),
            ),
            Err(DeviceRegistryError::ActorNotTrusted)
        );
        // Thu hồi máy chính bằng khóa khôi phục từ máy phụ thành
        // công; exact-retry grant tươi cùng UUID AlreadyApplied;
        // cùng UUID khác phương thức là xung đột.
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &registry);
        registry
            .revoke_device(
                operation,
                f.primary,
                &snap,
                mint_grant(
                    f.account,
                    AccountRestriction::None,
                    SensitiveAction::RevokeDevice {
                        target_device: f.primary,
                    },
                    operation,
                    ReauthenticationMethod::RecoveryKey,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    at(50),
                    at(350),
                    at(50),
                ),
                policy(),
                at(50),
            )
            .unwrap();
        let generation = registry.generation();
        let snap = snapshot(&f, &registry);
        assert_eq!(
            registry.revoke_device(
                operation,
                f.primary,
                &snap,
                mint_grant(
                    f.account,
                    AccountRestriction::None,
                    SensitiveAction::RevokeDevice {
                        target_device: f.primary,
                    },
                    operation,
                    ReauthenticationMethod::RecoveryKey,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    at(60),
                    at(360),
                    at(60),
                ),
                policy(),
                at(60),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        assert_eq!(registry.generation(), generation);
        assert_eq!(
            registry.revoke_device(
                operation,
                f.primary,
                &snap,
                revoke_grant(&f, operation, f.secondary, f.primary, at(60)),
                policy(),
                at(60),
            ),
            Err(DeviceRegistryError::OperationConflict)
        );
        rehydrate_record(&f, registry.to_record()).unwrap();
    }

    /// CTO D5 cấy ghép từng trục khẳng định/biên nhận promote và
    /// biên hạn promote: completed trước revoked, đúng revoked,
    /// now đúng completed, completed+30d-1, completed+30d, completed
    /// tương lai.
    #[test]
    fn cto_d5_promote_transplant_each_axis_and_deadline_boundaries() {
        let f = fx();
        let mut registry = with_secondary(&f);
        enroll_ok(&f, &mut registry, f.third, at(15));
        revoke_ok(&f, &mut registry, f.secondary, f.primary, at(20));
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &registry);
        // Cấy ghép khẳng định: tài khoản/thao tác/đích/ảnh chụp/
        // sequence/loại khóa/begin/complete/digest lệch biên nhận.
        let operation = DeviceOperationId::new();
        let good_receipt = |operation| {
            VerifiedVaultReceiptAssertion::from_server_verification(
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
                Some(2),
                Some(false),
                Some(true),
                at(40),
                at(340),
            )
        };
        type AssertionAxes = (
            AccountId,
            DeviceOperationId,
            DeviceId,
            VaultSnapshotId,
            u64,
            ReauthenticationMethod,
            VaultBackupOperationId,
            VaultBackupOperationId,
            [u8; 32],
        );
        let assertion_axes: Vec<AssertionAxes> = vec![
            (
                f.other_account,
                operation,
                f.secondary,
                vault_snapshot,
                2,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
            ),
            (
                f.account,
                DeviceOperationId::new(),
                f.secondary,
                vault_snapshot,
                2,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
            ),
            (
                f.account,
                operation,
                f.third,
                vault_snapshot,
                2,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
            ),
            (
                f.account,
                operation,
                f.secondary,
                VaultSnapshotId::new(),
                2,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
            ),
            (
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                3,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
            ),
            (
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                2,
                ReauthenticationMethod::VaultPassword,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
            ),
            (
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                2,
                ReauthenticationMethod::RecoveryKey,
                VaultBackupOperationId::new(),
                backup_complete_op(),
                [7; 32],
            ),
            (
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                2,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                VaultBackupOperationId::new(),
                [7; 32],
            ),
            (
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                2,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [8; 32],
            ),
            (
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                0,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
            ),
            (
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                2,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_begin_op(),
                [7; 32],
            ),
            (
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                2,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [0; 32],
            ),
        ];
        for (account, op, destination, snapshot_id, sequence, key, begin, complete, digest) in
            assertion_axes
        {
            let assertion = VerifiedBackupRestorePromotionAssertion::from_server_verification(
                account,
                op,
                destination,
                snapshot_id,
                sequence,
                key,
                begin,
                complete,
                digest,
                sequence,
                false,
                true,
                at(40),
                at(340),
            );
            assert!(
                registry
                    .promote_primary(
                        operation,
                        f.secondary,
                        &snap,
                        PromotionEvidence::BackupRestore {
                            assertion,
                            receipt: good_receipt(operation),
                        },
                        policy(),
                        at(40),
                    )
                    .is_err()
            );
        }
        // Loại khóa sinh trắc/unknown bị chặn phương thức.
        for key in [
            ReauthenticationMethod::BiometricCurrentSet,
            ReauthenticationMethod::Unknown,
        ] {
            assert_eq!(
                registry.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    backup_evidence_at(&f, operation, vault_snapshot, key, at(30), at(40)),
                    policy(),
                    at(40),
                ),
                Err(DeviceRegistryError::GrantMethodNotAllowed)
            );
        }
        // Cấy ghép biên nhận từng trục so với khẳng định tốt.
        let good_assertion = || {
            VerifiedBackupRestorePromotionAssertion::from_server_verification(
                f.account,
                operation,
                f.secondary,
                vault_snapshot,
                2,
                ReauthenticationMethod::RecoveryKey,
                backup_begin_op(),
                backup_complete_op(),
                [7; 32],
                2,
                false,
                true,
                at(40),
                at(340),
            )
        };
        type ReceiptAxes = (
            AccountId,
            DeviceOperationId,
            PrimaryTransferPath,
            DeviceId,
            DeviceId,
            VaultSnapshotId,
            Option<u64>,
            Option<ReauthenticationMethod>,
            Option<VaultBackupOperationId>,
            Option<VaultBackupOperationId>,
            Option<[u8; 32]>,
            Option<UnixSeconds>,
        );
        let receipt_axes: Vec<ReceiptAxes> = vec![
            (
                f.other_account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                DeviceOperationId::new(),
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::DirectTransfer,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.third,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.third,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                VaultSnapshotId::new(),
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                None,
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                None,
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                None,
                Some(backup_complete_op()),
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                None,
                Some([7; 32]),
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                None,
                Some(at(30)),
            ),
            (
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                vault_snapshot,
                Some(2),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(backup_begin_op()),
                Some(backup_complete_op()),
                Some([7; 32]),
                None,
            ),
        ];
        for (
            account,
            op,
            path,
            source,
            destination,
            snapshot_id,
            sequence,
            key,
            begin,
            complete,
            digest,
            completed_at,
        ) in receipt_axes
        {
            let receipt = VerifiedVaultReceiptAssertion::from_server_verification(
                account,
                op,
                path,
                source,
                destination,
                snapshot_id,
                sequence,
                key,
                begin,
                complete,
                digest,
                completed_at,
                sequence,
                Some(false),
                Some(true),
                at(40),
                at(340),
            );
            assert_eq!(
                registry.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::BackupRestore {
                        assertion: good_assertion(),
                        receipt,
                    },
                    policy(),
                    at(40),
                ),
                Err(DeviceRegistryError::ReceiptMismatch)
            );
        }
        assert_eq!(registry.active_primary_device_id(), None);
        // Biên hạn: revoked at(20).
        let max = crate::cto_policy::BACKUP_PIN_MAX_SECS;
        for (completed_at, now, ok) in [
            (at(19), at(40), false),
            (at(20), at(20), true),
            (at(30), at(30), true),
            (at(30), at(30 + max - 1), true),
            (at(30), at(30 + max), false),
            (at(50), at(40), false),
        ] {
            let f = fx();
            let mut registry = with_secondary(&f);
            revoke_ok(&f, &mut registry, f.secondary, f.primary, at(20));
            let operation = DeviceOperationId::new();
            let snap = snapshot(&f, &registry);
            let result = registry.promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_evidence_at(
                    &f,
                    operation,
                    VaultSnapshotId::new(),
                    ReauthenticationMethod::VaultPassword,
                    completed_at,
                    now,
                ),
                policy(),
                now,
            );
            if ok {
                assert!(matches!(result, Ok(DeviceRegistryOutcome::Promoted { .. })));
                let record = registry.to_record();
                let expected = ExpectedDeviceBinding {
                    account_id: record.account_id,
                    generation: record.generation,
                    primary_device_id: record.primary_device_id,
                };
                AccountDeviceRegistry::rehydrate(record, &expected, now).unwrap();
            } else {
                assert_eq!(result, Err(DeviceRegistryError::BackupRestoreReceiptStale));
                assert_eq!(registry.active_primary_device_id(), None);
            }
        }
    }

    /// CTO D1/D5 rehydrate giả: thu hồi khóa khôi phục máy phụ/
    /// was_primary sai; promote sao lưu sai method/actor/nguồn/trục/
    /// hạn; promote trực tiếp mang trục sao lưu.
    #[test]
    fn cto_d1_d5_rehydrate_forged_revoke_and_promote_families() {
        // Thu hồi khóa khôi phục thật dựng lại được; giả đích phụ
        // hoặc was_primary sai bị chối.
        let f = fx();
        let mut registry = with_secondary(&f);
        enroll_ok(&f, &mut registry, f.third, at(15));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &registry);
        registry
            .revoke_device(
                operation,
                f.primary,
                &snap,
                mint_grant(
                    f.account,
                    AccountRestriction::None,
                    SensitiveAction::RevokeDevice {
                        target_device: f.primary,
                    },
                    operation,
                    ReauthenticationMethod::RecoveryKey,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    at(20),
                    at(320),
                    at(20),
                ),
                policy(),
                at(20),
            )
            .unwrap();
        let base = registry.to_record();
        rehydrate_record(&f, clone_record(&base)).unwrap();
        for (target, was_primary) in [(f.third, false), (f.primary, false), (f.third, true)] {
            let mut record = clone_record(&base);
            if let Some(last) = &mut record.last_operation
                && let DeviceOperationFingerprint::Revoke {
                    target_device_id,
                    was_primary: recorded_was_primary,
                    ..
                } = &mut last.fingerprint
            {
                *target_device_id = target;
                *recorded_was_primary = was_primary;
            }
            assert_eq!(
                rehydrate_record(&f, record).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        }
        // Promote sao lưu thật (mật khẩu) dựng lại được; giả từng họ.
        let f = fx();
        let mut registry = with_secondary(&f);
        revoke_ok(&f, &mut registry, f.secondary, f.primary, at(20));
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &registry);
        registry
            .promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_evidence_at(
                    &f,
                    operation,
                    VaultSnapshotId::new(),
                    ReauthenticationMethod::VaultPassword,
                    at(30),
                    at(40),
                ),
                policy(),
                at(40),
            )
            .unwrap();
        let base = registry.to_record();
        rehydrate_record(&f, clone_record(&base)).unwrap();
        for corrupt in 0..12 {
            let mut record = clone_record(&base);
            if let Some(last) = &mut record.last_operation
                && let DeviceOperationFingerprint::Promote {
                    actor_device_id,
                    method,
                    snapshot_sequence,
                    begin_operation_id,
                    complete_operation_id,
                    manifest_digest,
                    restore_completed_at,
                    ..
                } = &mut last.fingerprint
            {
                match corrupt {
                    0 => *method = ReauthenticationMethod::BiometricCurrentSet,
                    1 => *method = ReauthenticationMethod::Unknown,
                    2 => *actor_device_id = Some(f.primary),
                    3 => *snapshot_sequence = None,
                    4 => *snapshot_sequence = Some(0),
                    5 => *begin_operation_id = None,
                    6 => *complete_operation_id = *begin_operation_id,
                    7 => *manifest_digest = Some([0; 32]),
                    8 => *manifest_digest = None,
                    9 => *restore_completed_at = Some(at(19)),
                    10 => {
                        *restore_completed_at =
                            Some(at(40 - crate::cto_policy::BACKUP_PIN_MAX_SECS));
                    }
                    _ => *restore_completed_at = Some(at(41)),
                }
            }
            assert_eq!(
                rehydrate_record(&f, record).err(),
                Some(DeviceRegistryError::InvalidRecord),
                "corrupt {corrupt}"
            );
        }
        // Nguồn promote sao lưu còn Active trong bản ghi giả.
        let mut record = clone_record(&base);
        for entry in &mut record.devices {
            if entry.device_id == f.primary {
                entry.status = DeviceStatus::Active;
                entry.revoked_at = None;
            }
        }
        record.generation -= 1;
        assert_eq!(
            rehydrate_record(&f, record).err(),
            Some(DeviceRegistryError::InvalidRecord)
        );
        // Promote trực tiếp giả mang trục sao lưu.
        let f = fx();
        let mut registry = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &registry);
        registry
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                direct_promote(&f, operation, f.secondary, VaultSnapshotId::new(), at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let base = registry.to_record();
        rehydrate_record(&f, clone_record(&base)).unwrap();
        for corrupt in 0..5 {
            let mut record = clone_record(&base);
            if let Some(last) = &mut record.last_operation
                && let DeviceOperationFingerprint::Promote {
                    snapshot_sequence,
                    begin_operation_id,
                    complete_operation_id,
                    manifest_digest,
                    restore_completed_at,
                    ..
                } = &mut last.fingerprint
            {
                match corrupt {
                    0 => *snapshot_sequence = Some(2),
                    1 => *begin_operation_id = Some(backup_begin_op()),
                    2 => *complete_operation_id = Some(backup_complete_op()),
                    3 => *manifest_digest = Some([7; 32]),
                    _ => *restore_completed_at = Some(at(20)),
                }
            }
            assert_eq!(
                rehydrate_record(&f, record).err(),
                Some(DeviceRegistryError::InvalidRecord),
                "direct corrupt {corrupt}"
            );
        }
    }

    /// QA biên kết hợp fallback + deadline promote: hoàn tất khôi
    /// phục đúng mốc thu hồi máy chính, bản 2 fallback qua bản 3
    /// đã marker — promote tại completed+30d-1 qua, tại
    /// completed+30d stale (fallback không gia hạn deadline);
    /// exact-retry sau deadline vẫn `AlreadyApplied` với đúng ba
    /// trục freshness, lệch trục xung đột; bản ghi thật rehydrate
    /// được rất lâu sau deadline nhưng không trước `last_event_at`.
    #[test]
    fn qa_promote_fallback_deadline_boundary_retry_rehydrate_far_future() {
        let max = crate::cto_policy::BACKUP_PIN_MAX_SECS;
        for (now, ok) in [(at(20 + max - 1), true), (at(20 + max), false)] {
            let f = fx();
            let mut registry = with_secondary(&f);
            revoke_ok(&f, &mut registry, f.secondary, f.primary, at(20));
            let operation = DeviceOperationId::new();
            let vault_snapshot = VaultSnapshotId::new();
            let snap = snapshot(&f, &registry);
            let generation = registry.generation();
            let result = registry.promote_primary(
                operation,
                f.secondary,
                &snap,
                backup_evidence_freshness(
                    &f,
                    operation,
                    vault_snapshot,
                    2,
                    (3, false, true),
                    at(20),
                    now,
                ),
                policy(),
                now,
            );
            if !ok {
                assert_eq!(result, Err(DeviceRegistryError::BackupRestoreReceiptStale));
                assert_eq!(registry.active_primary_device_id(), None);
                assert_eq!(registry.generation(), generation);
                continue;
            }
            assert!(matches!(result, Ok(DeviceRegistryOutcome::Promoted { .. })));
            assert_eq!(registry.active_primary_device_id(), Some(f.secondary));
            // Exact-retry sau deadline: đúng freshness AlreadyApplied,
            // lệch latest xung đột, không ghi thêm.
            let generation = registry.generation();
            let retry_at = at(20 + max + 1000);
            let snap = snapshot(&f, &registry);
            let retry_receipt = |latest: u64| {
                VerifiedVaultReceiptAssertion::from_server_verification(
                    f.account,
                    operation,
                    PrimaryTransferPath::BackupRestore,
                    f.primary,
                    f.secondary,
                    vault_snapshot,
                    Some(2),
                    Some(ReauthenticationMethod::RecoveryKey),
                    Some(backup_begin_op()),
                    Some(backup_complete_op()),
                    Some([7; 32]),
                    Some(at(20)),
                    Some(latest),
                    Some(false),
                    Some(true),
                    retry_at,
                    UnixSeconds::new(retry_at.get() + 300),
                )
            };
            assert_eq!(
                registry.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::ExactRetry {
                        receipt: retry_receipt(3),
                    },
                    policy(),
                    retry_at,
                ),
                Ok(DeviceRegistryOutcome::AlreadyApplied)
            );
            assert_eq!(
                registry.promote_primary(
                    operation,
                    f.secondary,
                    &snap,
                    PromotionEvidence::ExactRetry {
                        receipt: retry_receipt(2),
                    },
                    policy(),
                    retry_at,
                ),
                Err(DeviceRegistryError::OperationConflict)
            );
            assert_eq!(registry.generation(), generation);
            // Rehydrate genuine rất lâu sau deadline qua; trước mốc
            // sự kiện cuối (promote) là bản ghi không nhất quán.
            let record = registry.to_record();
            let expected = ExpectedDeviceBinding {
                account_id: record.account_id,
                generation: record.generation,
                primary_device_id: record.primary_device_id,
            };
            let rehydrated = AccountDeviceRegistry::rehydrate(
                clone_record(&record),
                &expected,
                at(20 + 10 * max),
            )
            .unwrap();
            assert_eq!(rehydrated.active_primary_device_id(), Some(f.secondary));
            assert_eq!(
                AccountDeviceRegistry::rehydrate(record, &expected, at(20 + max - 2)).err(),
                Some(DeviceRegistryError::InvalidRecord)
            );
        }
    }
    #[test]
    fn revoke_restriction_initiator_axis_enforced_at_consume() {
        // Part A: grant mint trước hạn chế (restriction None lúc
        // mint, helper `revoke_grant`) trình tiêu thụ khi đang chờ
        // đổi email/khóa: phía khởi tạo bị chặn kể cả thử lại exact,
        // thiết bị khác qua, từ chối không đổi trạng thái/generation/
        // mốc sự kiện/thao tác cuối và không tiêu hao định danh.
        let f = fx();
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        let state_of = |aggregate: &AccountDeviceRegistry| {
            (
                aggregate.generation(),
                aggregate.last_event_at(),
                aggregate.last_operation(),
                aggregate.trust_state(Some(f.secondary)),
            )
        };

        // Initiator = presenter (máy chính): AccountRestricted,
        // không mutate; cùng định danh thao tác trình lại khi hết
        // hạn chế thì thu hồi được (định danh chưa bị tiêu hao).
        let mut aggregate = with_secondary(&f);
        let before = state_of(&aggregate);
        let operation = DeviceOperationId::new();
        let snap = snapshot_with(
            &f,
            &aggregate,
            AccountState::Active,
            pending(RestrictionInitiator::Known(Some(f.primary))),
        );
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(state_of(&aggregate), before);
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(30)),
                policy(),
                at(30),
            ),
            Ok(DeviceRegistryOutcome::Revoked { .. })
        ));

        // Presenter khác phía khởi tạo (kể cả initiator là chính
        // đích, và initiator khóa khôi phục máy lạ Known(None) với
        // presenter có thiết bị): thu hồi phòng thủ qua.
        for initiator in [
            RestrictionInitiator::Known(Some(f.secondary)),
            RestrictionInitiator::Known(None),
        ] {
            let mut aggregate = with_secondary(&f);
            let operation = DeviceOperationId::new();
            let snap = snapshot_with(&f, &aggregate, AccountState::Active, pending(initiator));
            assert!(
                matches!(
                    aggregate.revoke_device(
                        operation,
                        f.secondary,
                        &snap,
                        revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                        policy(),
                        at(20),
                    ),
                    Ok(DeviceRegistryOutcome::Revoked { .. })
                ),
                "{initiator:?}"
            );
        }

        // Initiator Unknown và restriction Unknown: fail-closed,
        // không mutate.
        for (restriction, expected) in [
            (
                pending(RestrictionInitiator::Unknown),
                DeviceRegistryError::AccountRestricted,
            ),
            (
                AccountRestriction::Unknown,
                DeviceRegistryError::RestrictionUnknown,
            ),
        ] {
            let mut aggregate = with_secondary(&f);
            let before = state_of(&aggregate);
            let operation = DeviceOperationId::new();
            let snap = snapshot_with(&f, &aggregate, AccountState::Active, restriction);
            assert_eq!(
                aggregate.revoke_device(
                    operation,
                    f.secondary,
                    &snap,
                    revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                    policy(),
                    at(20),
                ),
                Err(expected),
                "{restriction:?}"
            );
            assert_eq!(state_of(&aggregate), before);
        }

        // Khóa kèm trục chờ: initiator = presenter chặn, presenter
        // khác qua; khóa thuần vẫn thu hồi phòng thủ được.
        let mut aggregate = with_secondary(&f);
        let before = state_of(&aggregate);
        let operation = DeviceOperationId::new();
        let snap = snapshot_with(
            &f,
            &aggregate,
            AccountState::Active,
            locked(Some(RestrictionInitiator::Known(Some(f.primary)))),
        );
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(state_of(&aggregate), before);
        for restriction in [
            locked(Some(RestrictionInitiator::Known(Some(f.secondary)))),
            locked(None),
        ] {
            let mut aggregate = with_secondary(&f);
            let operation = DeviceOperationId::new();
            let snap = snapshot_with(&f, &aggregate, AccountState::Active, restriction);
            assert!(
                matches!(
                    aggregate.revoke_device(
                        operation,
                        f.secondary,
                        &snap,
                        revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                        policy(),
                        at(20),
                    ),
                    Ok(DeviceRegistryOutcome::Revoked { .. })
                ),
                "{restriction:?}"
            );
        }

        // Thử lại exact còn là thao tác cuối: trục khởi tạo áp cả
        // cho AlreadyApplied — initiator là AccountRestricted,
        // presenter khác/None nhận AlreadyApplied, không mutate.
        let mut aggregate = with_secondary(&f);
        let operation = revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let before = state_of(&aggregate);
        for (restriction, expected) in [
            (
                pending(RestrictionInitiator::Known(Some(f.primary))),
                Err(DeviceRegistryError::AccountRestricted),
            ),
            (
                pending(RestrictionInitiator::Unknown),
                Err(DeviceRegistryError::AccountRestricted),
            ),
            (
                locked(Some(RestrictionInitiator::Known(Some(f.primary)))),
                Err(DeviceRegistryError::AccountRestricted),
            ),
            (
                pending(RestrictionInitiator::Known(Some(f.secondary))),
                Ok(DeviceRegistryOutcome::AlreadyApplied),
            ),
            (
                pending(RestrictionInitiator::Known(None)),
                Ok(DeviceRegistryOutcome::AlreadyApplied),
            ),
            (
                locked(Some(RestrictionInitiator::Known(Some(f.secondary)))),
                Ok(DeviceRegistryOutcome::AlreadyApplied),
            ),
            (
                AccountRestriction::None,
                Ok(DeviceRegistryOutcome::AlreadyApplied),
            ),
        ] {
            let snap = snapshot_with(&f, &aggregate, AccountState::Active, restriction);
            assert_eq!(
                aggregate.revoke_device(
                    operation,
                    f.secondary,
                    &snap,
                    revoke_grant(&f, operation, f.primary, f.secondary, at(30)),
                    policy(),
                    at(30),
                ),
                expected,
                "{restriction:?}"
            );
            assert_eq!(state_of(&aggregate), before);
        }
    }

    #[test]
    fn revoke_locked_pending_axis_unknown_and_known_none_qa() {
        // QA Part A bổ sung: khóa kèm trục chờ initiator Unknown
        // chặn thu hồi mọi presenter (fail-closed), khóa kèm chờ
        // do khóa khôi phục máy lạ Known(None) cho presenter có
        // thiết bị thu hồi phòng thủ; thử lại exact dưới khóa thuần
        // nhận AlreadyApplied, restriction Unknown chặn thử lại,
        // và các từ chối không phá bản ghi thao tác cuối.
        let f = fx();
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        let state_of = |aggregate: &AccountDeviceRegistry| {
            (
                aggregate.generation(),
                aggregate.last_event_at(),
                aggregate.last_operation(),
                aggregate.trust_state(Some(f.secondary)),
            )
        };

        let mut aggregate = with_secondary(&f);
        let before = state_of(&aggregate);
        let operation = DeviceOperationId::new();
        let snap = snapshot_with(
            &f,
            &aggregate,
            AccountState::Active,
            locked(Some(RestrictionInitiator::Unknown)),
        );
        assert_eq!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(state_of(&aggregate), before);
        // Cùng định danh trình lại khi hết hạn chế: chưa bị tiêu hao.
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(30)),
                policy(),
                at(30),
            ),
            Ok(DeviceRegistryOutcome::Revoked { .. })
        ));

        let mut aggregate = with_secondary(&f);
        let operation = DeviceOperationId::new();
        let snap = snapshot_with(
            &f,
            &aggregate,
            AccountState::Active,
            locked(Some(RestrictionInitiator::Known(None))),
        );
        assert!(matches!(
            aggregate.revoke_device(
                operation,
                f.secondary,
                &snap,
                revoke_grant(&f, operation, f.primary, f.secondary, at(20)),
                policy(),
                at(20),
            ),
            Ok(DeviceRegistryOutcome::Revoked { .. })
        ));

        let mut aggregate = with_secondary(&f);
        let operation = revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(20));
        let before = state_of(&aggregate);
        for (restriction, expected) in [
            (
                locked(Some(RestrictionInitiator::Unknown)),
                Err(DeviceRegistryError::AccountRestricted),
            ),
            (
                AccountRestriction::Unknown,
                Err(DeviceRegistryError::RestrictionUnknown),
            ),
            (locked(None), Ok(DeviceRegistryOutcome::AlreadyApplied)),
            (
                AccountRestriction::None,
                Ok(DeviceRegistryOutcome::AlreadyApplied),
            ),
        ] {
            let snap = snapshot_with(&f, &aggregate, AccountState::Active, restriction);
            assert_eq!(
                aggregate.revoke_device(
                    operation,
                    f.secondary,
                    &snap,
                    revoke_grant(&f, operation, f.primary, f.secondary, at(30)),
                    policy(),
                    at(30),
                ),
                expected,
                "{restriction:?}"
            );
            assert_eq!(state_of(&aggregate), before);
        }
    }

    // ---- Legacy pending provenance (slice 0026) ----

    fn legacy_entry(device_id: DeviceId, enrolled_offset: i64) -> DeviceEntry {
        DeviceEntry {
            device_id,
            status: DeviceStatus::Active,
            enrolled_at: at(enrolled_offset),
            revoked_at: None,
        }
    }

    fn legacy_slot(
        candidate: DeviceId,
        created_offset: i64,
        status: PendingDeviceStatus,
        terminal_offset: Option<i64>,
        cancelled_by: Option<DeviceId>,
    ) -> PendingDeviceEnrollment {
        PendingDeviceEnrollment {
            pending_id: pending_id_for(candidate),
            candidate_device_id: candidate,
            binding: pending_binding(),
            status,
            created_at: at(created_offset),
            expires_at: at(created_offset + 900),
            terminal_at: terminal_offset.map(at),
            cancelled_by_device_id: cancelled_by,
        }
    }

    fn legacy_enroll_last_op(
        operation: DeviceOperationId,
        candidate: DeviceId,
        method: EnrollmentMethod,
        approver: Option<DeviceId>,
        recorded_offset: i64,
        resulting_primary: DeviceId,
    ) -> DeviceLastOperation {
        DeviceLastOperation {
            id: operation,
            fingerprint: DeviceOperationFingerprint::LegacyEnroll {
                candidate_device_id: candidate,
                method,
                approver_device_id: approver,
            },
            outcome: DeviceRecordedOutcome::Enrolled,
            recorded_at: at(recorded_offset),
            resulting_primary_device_id: resulting_primary,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn legacy_record(
        f: &Fx,
        primary: DeviceId,
        mut devices: Vec<DeviceEntry>,
        generation: u64,
        last_event_offset: i64,
        last_operation: Option<DeviceLastOperation>,
        pending_device: Option<PendingDeviceEnrollment>,
        history_offsets: &[i64],
    ) -> AccountDeviceRegistryRecord {
        devices.sort_by_key(|entry| entry.device_id);
        AccountDeviceRegistryRecord {
            account_id: f.account,
            primary_device_id: primary,
            devices,
            pending_device,
            pending_begin_history: history_offsets.iter().map(|offset| at(*offset)).collect(),
            generation,
            created_at: T0,
            last_event_at: at(last_event_offset),
            last_operation,
        }
    }

    fn provenance(
        first_begin_offset: Option<i64>,
        legacy_enroll_count: u64,
    ) -> LegacyPendingProvenance {
        LegacyPendingProvenance::from_persistence_bundle(
            first_begin_offset.map(at),
            legacy_enroll_count,
        )
    }

    fn expected_of_record(record: &AccountDeviceRegistryRecord) -> ExpectedDeviceBinding {
        ExpectedDeviceBinding {
            account_id: record.account_id,
            generation: record.generation,
            primary_device_id: record.primary_device_id,
        }
    }

    fn rehydrate_legacy(
        record: AccountDeviceRegistryRecord,
        provenance: LegacyPendingProvenance,
        now_offset: i64,
    ) -> Result<AccountDeviceRegistry, DeviceRegistryError> {
        let expected = expected_of_record(&record);
        AccountDeviceRegistry::rehydrate_with_legacy_provenance(
            record,
            &expected,
            at(now_offset),
            provenance,
        )
    }

    fn rehydrate_plain(
        record: AccountDeviceRegistryRecord,
        now_offset: i64,
    ) -> Result<AccountDeviceRegistry, DeviceRegistryError> {
        let expected = expected_of_record(&record);
        AccountDeviceRegistry::rehydrate(record, &expected, at(now_offset))
    }

    /// Đầu sổ legacy hai máy `generation = 2`: genesis + máy phụ
    /// đăng ký legacy tại at(100), chưa từng begin, slot trống.
    fn legacy_two_record(
        f: &Fx,
        operation: DeviceOperationId,
        method: EnrollmentMethod,
        approver: Option<DeviceId>,
    ) -> AccountDeviceRegistryRecord {
        legacy_record(
            f,
            f.primary,
            vec![legacy_entry(f.primary, 0), legacy_entry(f.secondary, 100)],
            2,
            100,
            Some(legacy_enroll_last_op(
                operation,
                f.secondary,
                method,
                approver,
                100,
                f.primary,
            )),
            None,
            &[],
        )
    }

    fn legacy_two_agg(
        f: &Fx,
        method: EnrollmentMethod,
        approver: Option<DeviceId>,
    ) -> (AccountDeviceRegistry, DeviceOperationId) {
        let operation = DeviceOperationId::new();
        let aggregate = rehydrate_legacy(
            legacy_two_record(f, operation, method, approver),
            provenance(None, 1),
            100,
        )
        .unwrap();
        (aggregate, operation)
    }

    fn assert_legacy_round_trip(aggregate: &AccountDeviceRegistry, now_offset: i64) {
        let provenance = aggregate.legacy_pending_provenance().unwrap();
        let expected = ExpectedDeviceBinding {
            account_id: aggregate.account_id(),
            generation: aggregate.generation(),
            primary_device_id: aggregate.primary_device_id(),
        };
        let restored = AccountDeviceRegistry::rehydrate_with_legacy_provenance(
            aggregate.to_record(),
            &expected,
            at(now_offset),
            provenance,
        )
        .unwrap();
        assert_eq!(restored.generation(), aggregate.generation());
        assert_eq!(restored.devices().len(), aggregate.devices().len());
        assert_eq!(restored.pending_device(), aggregate.pending_device());
        assert_eq!(
            restored.pending_begin_history(),
            aggregate.pending_begin_history()
        );
        assert_eq!(restored.legacy_pending_provenance(), Some(provenance));
    }

    #[test]
    fn legacy_provenance_accept_two_devices_primary_approval_and_recovery_key() {
        let f = fx();
        // Sổ thường không mang provenance; Debug provenance đã che.
        assert_eq!(agg(&f).legacy_pending_provenance(), None);
        assert_eq!(
            format!("{:?}", provenance(None, 1)),
            "LegacyPendingProvenance(..)"
        );
        for (method, approver) in [
            (EnrollmentMethod::PrimaryDeviceApproval, Some(f.primary)),
            (EnrollmentMethod::RecoveryKey, None),
        ] {
            let operation = DeviceOperationId::new();
            let aggregate = rehydrate_legacy(
                legacy_two_record(&f, operation, method, approver),
                provenance(None, 1),
                100,
            )
            .unwrap();
            assert_eq!(aggregate.generation(), 2);
            assert_eq!(aggregate.devices().len(), 2);
            assert_eq!(aggregate.pending_device(), None);
            assert_eq!(
                aggregate.legacy_pending_provenance(),
                Some(provenance(None, 1))
            );
            // Cùng bản ghi qua rehydrate thường bị chối (slot
            // trống cạnh hai thiết bị + fingerprint legacy).
            assert_eq!(
                rehydrate_plain(legacy_two_record(&f, operation, method, approver), 100)
                    .map(|_| ()),
                Err(DeviceRegistryError::InvalidRecord)
            );
        }
        // Generation phồng chẵn 4 thay vì 2: surplus chẵn 2
        // không vòng begin/hủy nào hấp thụ được (begin tạo slot
        // + chốt t, hủy đòi begin trước) và chuyển máy chính
        // bất khả thi ở hình dạng hai thiết bị thao tác cuối
        // LegacyEnroll, nên chối dù parity chẵn.
        let mut record = legacy_two_record(
            &f,
            DeviceOperationId::new(),
            EnrollmentMethod::PrimaryDeviceApproval,
            Some(f.primary),
        );
        record.generation = 4;
        assert_eq!(
            rehydrate_legacy(record, provenance(None, 1), 100).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn legacy_enroll_pending_not_found_and_exact_retry_conflict_no_mutate() {
        let f = fx();
        let (mut aggregate, operation) =
            legacy_two_agg(&f, EnrollmentMethod::PrimaryDeviceApproval, Some(f.primary));
        // Slot trống: đăng ký thường vẫn PendingNotFound, không mutate.
        let new_operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.enroll_device(
                new_operation,
                f.third,
                &snap,
                recovery_enroll(&f, new_operation, f.third, at(100)),
                policy(),
                at(100),
            ),
            Err(DeviceRegistryError::PendingNotFound)
        );
        assert_eq!(aggregate.generation(), 2);
        assert_eq!(aggregate.devices().len(), 2);
        assert_eq!(
            aggregate.legacy_pending_provenance(),
            Some(provenance(None, 1))
        );
        // Exact-retry đăng ký legacy bằng bằng chứng thường cùng
        // định danh: fingerprint có trục pending không khớp
        // LegacyEnroll nên OperationConflict, không AlreadyApplied.
        let snap = snapshot(&f, &aggregate);
        let rejected = aggregate
            .enroll_device(
                operation,
                f.secondary,
                &snap,
                approval(&f, operation, f.primary, f.secondary, at(100)),
                policy(),
                at(100),
            )
            .unwrap_err();
        assert_eq!(rejected, DeviceRegistryError::OperationConflict);
        assert_eq!(rejected.public_code(), "device_registry.not_available");
        assert_eq!(aggregate.generation(), 2);
        assert_eq!(aggregate.devices().len(), 2);
    }

    #[test]
    fn legacy_first_begin_too_early_then_begin_round_trip_plain_rehydrate_rejected() {
        let f = fx();
        let (mut aggregate, _) =
            legacy_two_agg(&f, EnrollmentMethod::PrimaryDeviceApproval, Some(f.primary));
        // Begin đầu tiên đúng giây sự kiện cuối: quá sớm, không mutate.
        let rejected = begin_result(
            &f,
            &mut aggregate,
            pending_id_for(f.third),
            f.third,
            pending_binding(),
            at(100),
        )
        .unwrap_err();
        assert_eq!(rejected, DeviceRegistryError::LegacyFirstBeginTooEarly);
        assert_eq!(rejected.public_code(), "device_registry.not_available");
        assert_eq!(aggregate.generation(), 2);
        assert_eq!(aggregate.pending_device(), None);
        assert!(aggregate.pending_begin_history().is_empty());
        assert_eq!(
            aggregate.legacy_pending_provenance(),
            Some(provenance(None, 1))
        );
        // Giây kế tiếp begin được, provenance chốt t = now.
        begin_ok(&f, &mut aggregate, f.third, at(101));
        assert_eq!(aggregate.generation(), 3);
        assert_eq!(
            aggregate.legacy_pending_provenance(),
            Some(provenance(Some(101), 1))
        );
        assert_legacy_round_trip(&aggregate, 101);
        // Cùng bản ghi qua rehydrate thường bị chối accounting
        // (sàn slot thường đòi hai begin, mới có một).
        assert_eq!(
            rehydrate_plain(aggregate.to_record(), 101).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn legacy_begin_enroll_begin_cancel_round_trip_each_step() {
        let f = fx();
        let (mut aggregate, _) = legacy_two_agg(&f, EnrollmentMethod::RecoveryKey, None);
        begin_ok(&f, &mut aggregate, f.third, at(101));
        assert_legacy_round_trip(&aggregate, 101);
        let operation = DeviceOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .enroll_device(
                operation,
                f.third,
                &snap,
                approval(&f, operation, f.primary, f.third, at(101)),
                policy(),
                at(101),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        assert_legacy_round_trip(&aggregate, 101);
        begin_ok(&f, &mut aggregate, f.fourth, at(102));
        assert_legacy_round_trip(&aggregate, 102);
        let outcome = cancel_result(
            &f,
            &mut aggregate,
            pending_id_for(f.fourth),
            f.primary,
            at(103),
        )
        .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCancelled { .. }
        ));
        assert_eq!(aggregate.generation(), 6);
        assert_eq!(aggregate.pending_begin_history(), [at(101), at(102)]);
        assert_eq!(
            aggregate.legacy_pending_provenance(),
            Some(provenance(Some(101), 1))
        );
        assert_legacy_round_trip(&aggregate, 103);
    }

    #[test]
    fn legacy_revoke_and_promote_operations_round_trip() {
        let f = fx();
        let (mut aggregate, _) =
            legacy_two_agg(&f, EnrollmentMethod::PrimaryDeviceApproval, Some(f.primary));
        revoke_ok(&f, &mut aggregate, f.primary, f.secondary, at(200));
        assert_eq!(
            aggregate.legacy_pending_provenance(),
            Some(provenance(None, 1))
        );
        assert_legacy_round_trip(&aggregate, 200);

        let (mut aggregate, _) = legacy_two_agg(&f, EnrollmentMethod::RecoveryKey, None);
        let operation = DeviceOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .promote_primary_internal(
                operation,
                f.secondary,
                &snap,
                completion_evidence(f.account, f.primary, f.secondary, vault_snapshot, at(200)),
                policy(),
                at(200),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        assert_eq!(aggregate.primary_device_id(), f.secondary);
        assert_legacy_round_trip(&aggregate, 200);
    }

    #[test]
    fn legacy_revoke_and_promote_surplus_records_accepted() {
        let f = fx();
        // Thu hồi legacy: surplus 0 sau sàn revoked_count.
        let record = legacy_record(
            &f,
            f.primary,
            vec![
                legacy_entry(f.primary, 0),
                legacy_entry(f.secondary, 100),
                DeviceEntry {
                    status: DeviceStatus::Revoked,
                    revoked_at: Some(at(300)),
                    ..legacy_entry(f.third, 200)
                },
            ],
            4,
            300,
            Some(DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Revoke {
                    target_device_id: f.third,
                    actor_device_id: Some(f.primary),
                    method: ReauthenticationMethod::VaultPassword,
                    was_primary: false,
                },
                outcome: DeviceRecordedOutcome::Revoked,
                recorded_at: at(300),
                resulting_primary_device_id: f.primary,
            }),
            None,
            &[],
        );
        assert!(rehydrate_legacy(record, provenance(None, 2), 300).is_ok());
        // Vòng chuyển máy chính genesis -> phụ -> phụ -> genesis
        // để lại surplus lẻ 1, cơ chế vòng qua thiết bị thứ ba
        // hấp thụ như bản ghi thường.
        let record = legacy_record(
            &f,
            f.primary,
            vec![
                legacy_entry(f.primary, 0),
                legacy_entry(f.secondary, 100),
                legacy_entry(f.third, 200),
            ],
            6,
            400,
            Some(DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Promote {
                    from_device_id: f.third,
                    to_device_id: f.primary,
                    path: PrimaryTransferPath::DirectTransfer,
                    vault_snapshot_id: VaultSnapshotId::new(),
                    actor_device_id: Some(f.third),
                    method: ReauthenticationMethod::VaultPassword,
                    snapshot_sequence: None,
                    begin_operation_id: None,
                    complete_operation_id: None,
                    manifest_digest: None,
                    restore_completed_at: None,
                    latest_complete_sequence: None,
                    writing_present: None,
                    newer_complete_all_unusable: None,
                },
                outcome: DeviceRecordedOutcome::Promoted,
                recorded_at: at(400),
                resulting_primary_device_id: f.primary,
            }),
            None,
            &[],
        );
        assert!(rehydrate_legacy(record, provenance(None, 2), 400).is_ok());
        // Surplus chẵn 2 ở các hình dạng chưa-begin còn lại đều
        // khả thi bằng vòng chuyển máy chính qua lại, không cần
        // vòng begin/hủy: hơn hai thiết bị thao tác cuối
        // LegacyEnroll (vòng genesis <-> phụ trước đăng ký thứ
        // ba, generation 5 thay vì 3)...
        let record = legacy_record(
            &f,
            f.primary,
            vec![
                legacy_entry(f.primary, 0),
                legacy_entry(f.secondary, 100),
                legacy_entry(f.third, 200),
            ],
            5,
            200,
            Some(legacy_enroll_last_op(
                DeviceOperationId::new(),
                f.third,
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
                200,
                f.primary,
            )),
            None,
            &[],
        );
        assert!(rehydrate_legacy(record, provenance(None, 2), 200).is_ok());
        // ...hai thiết bị thao tác cuối thu hồi (vòng qua lại
        // trước thu hồi, generation 5 thay vì 3)...
        let record = legacy_record(
            &f,
            f.primary,
            vec![
                legacy_entry(f.primary, 0),
                DeviceEntry {
                    status: DeviceStatus::Revoked,
                    revoked_at: Some(at(300)),
                    ..legacy_entry(f.secondary, 100)
                },
            ],
            5,
            300,
            Some(DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Revoke {
                    target_device_id: f.secondary,
                    actor_device_id: Some(f.primary),
                    method: ReauthenticationMethod::VaultPassword,
                    was_primary: false,
                },
                outcome: DeviceRecordedOutcome::Revoked,
                recorded_at: at(300),
                resulting_primary_device_id: f.primary,
            }),
            None,
            &[],
        );
        assert!(rehydrate_legacy(record, provenance(None, 1), 300).is_ok());
        // ...và hai thiết bị thao tác cuối chuyển máy chính
        // (vòng qua lại trước lần chuyển cuối, generation 5
        // thay vì 3).
        let record = legacy_record(
            &f,
            f.secondary,
            vec![legacy_entry(f.primary, 0), legacy_entry(f.secondary, 100)],
            5,
            200,
            Some(DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Promote {
                    from_device_id: f.primary,
                    to_device_id: f.secondary,
                    path: PrimaryTransferPath::DirectTransfer,
                    vault_snapshot_id: VaultSnapshotId::new(),
                    actor_device_id: Some(f.primary),
                    method: ReauthenticationMethod::VaultPassword,
                    snapshot_sequence: None,
                    begin_operation_id: None,
                    complete_operation_id: None,
                    manifest_digest: None,
                    restore_completed_at: None,
                    latest_complete_sequence: None,
                    writing_present: None,
                    newer_complete_all_unusable: None,
                },
                outcome: DeviceRecordedOutcome::Promoted,
                recorded_at: at(200),
                resulting_primary_device_id: f.secondary,
            }),
            None,
            &[],
        );
        assert!(rehydrate_legacy(record, provenance(None, 1), 200).is_ok());
    }

    #[test]
    fn legacy_enroll_one_hour_before_first_begin_history_one_accepted() {
        let f = fx();
        // Ứng viên legacy đăng ký đúng một giờ trước begin đầu
        // tiên; lịch sử chỉ mốc begin đó.
        let record = |f: &Fx| {
            legacy_record(
                f,
                f.primary,
                vec![legacy_entry(f.primary, 0), legacy_entry(f.secondary, 100)],
                3,
                3_700,
                Some(legacy_enroll_last_op(
                    DeviceOperationId::new(),
                    f.secondary,
                    EnrollmentMethod::PrimaryDeviceApproval,
                    Some(f.primary),
                    100,
                    f.primary,
                )),
                Some(legacy_slot(
                    f.third,
                    3_700,
                    PendingDeviceStatus::Pending,
                    None,
                    None,
                )),
                &[3_700],
            )
        };
        let aggregate = rehydrate_legacy(record(&f), provenance(Some(3_700), 1), 3_700).unwrap();
        assert_eq!(aggregate.pending_begin_history(), [at(3_700)]);
        assert_legacy_round_trip(&aggregate, 3_700);
        // E_L exact khi t là Some: lệch xuống 0 hay lên 2 đều
        // chối (số mục đăng ký trước t trừ genesis đúng bằng 1).
        for legacy_enroll_count in [0, 2] {
            assert_eq!(
                rehydrate_legacy(
                    record(&f),
                    provenance(Some(3_700), legacy_enroll_count),
                    3_700
                )
                .map(|_| ()),
                Err(DeviceRegistryError::InvalidRecord),
                "E_L = {legacy_enroll_count}"
            );
        }
    }

    #[test]
    fn legacy_provenance_cross_check_rejects() {
        let f = fx();
        let operation = DeviceOperationId::new();
        let two = |f: &Fx| {
            legacy_two_record(
                f,
                operation,
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
            )
        };
        // E_L lệch và E_L = 0.
        for provenance in [provenance(None, 2), provenance(None, 0)] {
            assert_eq!(
                rehydrate_legacy(two(&f), provenance, 100).map(|_| ()),
                Err(DeviceRegistryError::InvalidRecord)
            );
        }
        // Slot trống mà lịch sử không rỗng.
        let mut record = two(&f);
        record.pending_begin_history = vec![at(100)];
        assert_eq!(
            rehydrate_legacy(record, provenance(None, 1), 100).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        // Slot trống mà first_begin_at là Some.
        assert_eq!(
            rehydrate_legacy(two(&f), provenance(Some(200), 1), 200).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        // Slot có mà first_begin_at là None.
        let record = legacy_record(
            &f,
            f.primary,
            vec![legacy_entry(f.primary, 0), legacy_entry(f.secondary, 100)],
            3,
            200,
            Some(legacy_enroll_last_op(
                operation,
                f.secondary,
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
                100,
                f.primary,
            )),
            Some(legacy_slot(
                f.third,
                200,
                PendingDeviceStatus::Pending,
                None,
                None,
            )),
            &[200],
        );
        assert_eq!(
            rehydrate_legacy(record, provenance(None, 1), 200).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        // Genesis generation 1 kể cả có provenance.
        let record = legacy_record(
            &f,
            f.primary,
            vec![legacy_entry(f.primary, 0)],
            1,
            0,
            None,
            None,
            &[],
        );
        assert_eq!(
            rehydrate_legacy(record, provenance(None, 1), 0).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn legacy_enroll_fingerprint_plain_rehydrate_and_secondary_approver_rejected() {
        let f = fx();
        // Hình dạng accounting thường hợp lệ (begin + đăng ký,
        // slot consumed exact) nhưng fingerprint LegacyEnroll:
        // rehydrate thường chối tuyệt đối.
        let record = legacy_record(
            &f,
            f.primary,
            vec![legacy_entry(f.primary, 0), legacy_entry(f.secondary, 100)],
            3,
            100,
            Some(legacy_enroll_last_op(
                DeviceOperationId::new(),
                f.secondary,
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
                100,
                f.primary,
            )),
            Some(consumed_slot(f.secondary, at(100))),
            &[100],
        );
        assert_eq!(
            rehydrate_plain(record, 100).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        // Approver máy phụ, khóa khôi phục kèm approver, phê
        // duyệt thiếu approver: stance thường, chối cả ba.
        for (method, approver) in [
            (EnrollmentMethod::PrimaryDeviceApproval, Some(f.secondary)),
            (EnrollmentMethod::RecoveryKey, Some(f.primary)),
            (EnrollmentMethod::PrimaryDeviceApproval, None),
        ] {
            let record = legacy_record(
                &f,
                f.primary,
                vec![
                    legacy_entry(f.primary, 0),
                    legacy_entry(f.secondary, 100),
                    legacy_entry(f.third, 200),
                ],
                3,
                200,
                Some(legacy_enroll_last_op(
                    DeviceOperationId::new(),
                    f.third,
                    method,
                    approver,
                    200,
                    f.primary,
                )),
                None,
                &[],
            );
            assert_eq!(
                rehydrate_legacy(record, provenance(None, 2), 200).map(|_| ()),
                Err(DeviceRegistryError::InvalidRecord),
                "{method:?} {approver:?}"
            );
        }
    }

    #[test]
    fn legacy_candidate_at_or_after_first_begin_and_normal_candidate_before_it_rejected() {
        let f = fx();
        // LegacyEnroll ứng viên đăng ký sau t (E_L exact vẫn
        // đúng nhờ một đăng ký legacy khác trước t).
        let record = legacy_record(
            &f,
            f.primary,
            vec![
                legacy_entry(f.primary, 0),
                legacy_entry(f.secondary, 100),
                legacy_entry(f.third, 5_000),
            ],
            5,
            100_000,
            Some(legacy_enroll_last_op(
                DeviceOperationId::new(),
                f.third,
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
                5_000,
                f.primary,
            )),
            Some(legacy_slot(
                f.fourth,
                100_000,
                PendingDeviceStatus::Pending,
                None,
                None,
            )),
            &[100_000],
        );
        assert_eq!(
            rehydrate_legacy(record, provenance(Some(4_000), 1), 100_000).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        // Enroll thường ứng viên đăng ký trước t dưới provenance.
        let record = legacy_record(
            &f,
            f.primary,
            vec![
                legacy_entry(f.primary, 0),
                legacy_entry(f.secondary, 100),
                legacy_entry(f.third, 5_000),
            ],
            5,
            7_000,
            Some(DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Enroll {
                    candidate_device_id: f.third,
                    pending_id: pending_id_for(f.third),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.primary),
                    reauth_method: Some(ReauthenticationMethod::VaultPassword),
                },
                outcome: DeviceRecordedOutcome::Enrolled,
                recorded_at: at(5_000),
                resulting_primary_device_id: f.primary,
            }),
            Some(legacy_slot(
                f.fourth,
                7_000,
                PendingDeviceStatus::Pending,
                None,
                None,
            )),
            &[6_000, 7_000],
        );
        assert_eq!(
            rehydrate_legacy(record, provenance(Some(6_000), 2), 7_000).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
    }

    #[test]
    fn legacy_generation_floor_and_history_inflate_cut_rejected() {
        let f = fx();
        let last_op = |f: &Fx| {
            Some(legacy_enroll_last_op(
                DeviceOperationId::new(),
                f.secondary,
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
                100,
                f.primary,
            ))
        };
        let two_devices = |f: &Fx| vec![legacy_entry(f.primary, 0), legacy_entry(f.secondary, 100)];
        // Generation thiếu theo sàn đã chỉnh: slot Pending đòi
        // begin đầu tiên (generation 3), slot Cancelled đòi thêm
        // hủy (generation 4).
        let record = legacy_record(
            &f,
            f.primary,
            two_devices(&f),
            2,
            200,
            last_op(&f),
            Some(legacy_slot(
                f.third,
                200,
                PendingDeviceStatus::Pending,
                None,
                None,
            )),
            &[200],
        );
        assert_eq!(
            rehydrate_legacy(record, provenance(Some(200), 1), 200).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        let record = legacy_record(
            &f,
            f.primary,
            two_devices(&f),
            3,
            300,
            last_op(&f),
            Some(legacy_slot(
                f.third,
                200,
                PendingDeviceStatus::Cancelled,
                Some(300),
                Some(f.primary),
            )),
            &[200],
        );
        assert_eq!(
            rehydrate_legacy(record, provenance(Some(200), 1), 300).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        // Lịch sử phồng: hai mốc cho một begin khả thi.
        let record = legacy_record(
            &f,
            f.primary,
            two_devices(&f),
            3,
            200,
            last_op(&f),
            Some(legacy_slot(
                f.third,
                200,
                PendingDeviceStatus::Pending,
                None,
                None,
            )),
            &[200, 200],
        );
        assert_eq!(
            rehydrate_legacy(record, provenance(Some(200), 1), 200).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        // Lịch sử cắt mốc begin của đăng ký thường gần slot:
        // sàn recent-enroll đòi hai mốc, cắt còn một bị chối;
        // lịch sử đủ hai mốc thì nhận.
        let enroll_record = |history: &[i64]| {
            legacy_record(
                &f,
                f.primary,
                vec![
                    legacy_entry(f.primary, 0),
                    legacy_entry(f.secondary, 100),
                    legacy_entry(f.third, 99_500),
                ],
                5,
                100_000,
                Some(DeviceLastOperation {
                    id: DeviceOperationId::new(),
                    fingerprint: DeviceOperationFingerprint::Enroll {
                        candidate_device_id: f.third,
                        pending_id: pending_id_for(f.third),
                        binding: pending_binding(),
                        method: EnrollmentMethod::PrimaryDeviceApproval,
                        approver_device_id: Some(f.primary),
                        reauth_method: Some(ReauthenticationMethod::VaultPassword),
                    },
                    outcome: DeviceRecordedOutcome::Enrolled,
                    recorded_at: at(99_500),
                    resulting_primary_device_id: f.primary,
                }),
                Some(legacy_slot(
                    f.fourth,
                    100_000,
                    PendingDeviceStatus::Pending,
                    None,
                    None,
                )),
                history,
            )
        };
        assert_eq!(
            rehydrate_legacy(
                enroll_record(&[100_000]),
                provenance(Some(10_000), 1),
                100_000
            )
            .map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        assert!(
            rehydrate_legacy(
                enroll_record(&[99_500, 100_000]),
                provenance(Some(10_000), 1),
                100_000
            )
            .is_ok()
        );
    }

    #[test]
    fn legacy_accounting_old_begin_ceiling_and_expiry_gap_anchored_at_first_begin() {
        let f = fx();
        // Điểm 4/5: trần begin cũ ngoài cửa sổ neo tại t thay
        // mốc tạo sổ. Hai máy legacy (phụ at(100)), t =
        // at(213_000), slot Pending at(300_000), lịch sử chỉ
        // [at(300_000)] (t đã ngoài cửa sổ ngày của slot nên
        // được prune). Neo tại t trần begin cũ là 5 nên
        // generation 22 (sàn tổng begin 11, sàn lịch sử 6) bị
        // chối; neo tại mốc tạo sổ trần là 30 sẽ nhận sai.
        // Generation 13 (sàn tổng begin 6, sàn lịch sử 1) nhận.
        for (generation, accepted) in [(22, false), (13, true)] {
            let mut record = legacy_two_record(
                &f,
                DeviceOperationId::new(),
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
            );
            record.generation = generation;
            record.last_event_at = at(300_000);
            record.pending_device = Some(legacy_slot(
                f.third,
                300_000,
                PendingDeviceStatus::Pending,
                None,
                None,
            ));
            record.pending_begin_history = vec![at(300_000)];
            let result = rehydrate_legacy(record, provenance(Some(213_000), 1), 300_000);
            assert_eq!(result.is_ok(), accepted, "generation = {generation}");
        }
        // Điểm 5/5 phía nhận: surplus lẻ 1 được khoảng trống
        // thay slot hết hạn từ t hấp thụ khi slot cách t đúng
        // 1_000 giây (>= TTL 900); slot cách t 500 giây thì
        // khoảng trống duy nhất ngắn hơn TTL nên chối (neo tại
        // mốc tạo sổ cả hai đều đủ dài và sẽ nhận sai ca sau).
        for (slot_offset, accepted) in [(2_000, true), (1_500, false)] {
            let mut record = legacy_two_record(
                &f,
                DeviceOperationId::new(),
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
            );
            record.generation = 4;
            record.last_event_at = at(slot_offset);
            record.pending_device = Some(legacy_slot(
                f.third,
                slot_offset,
                PendingDeviceStatus::Pending,
                None,
                None,
            ));
            record.pending_begin_history = vec![at(1_000), at(slot_offset)];
            let result = rehydrate_legacy(record, provenance(Some(1_000), 1), slot_offset);
            assert_eq!(result.is_ok(), accepted, "slot at({slot_offset})");
        }
    }

    #[test]
    fn legacy_history_before_first_begin_and_missing_first_begin_rejected() {
        let f = fx();
        // Lịch sử chứa mốc trước t: t = at(200), slot
        // at(200), lịch sử [at(150), at(200)] — mốc at(150)
        // không begin nào trước begin đầu tiên sinh ra được.
        let mut record = legacy_two_record(
            &f,
            DeviceOperationId::new(),
            EnrollmentMethod::PrimaryDeviceApproval,
            Some(f.primary),
        );
        record.generation = 5;
        record.last_event_at = at(200);
        record.pending_device = Some(legacy_slot(
            f.third,
            200,
            PendingDeviceStatus::Pending,
            None,
            None,
        ));
        record.pending_begin_history = vec![at(150), at(200)];
        assert_eq!(
            rehydrate_legacy(record, provenance(Some(200), 1), 200).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        // Lịch sử thiếu chính t khi t còn trong cửa sổ ngày
        // của slot: ba thiết bị E_L = 2, t = at(1_000), slot
        // Pending at(2_000), generation 5; lịch sử chỉ
        // [at(2_000)] bị chối, đủ [at(1_000), at(2_000)] nhận.
        for (history, accepted) in [(&[2_000][..], false), (&[1_000, 2_000][..], true)] {
            let record = legacy_record(
                &f,
                f.primary,
                vec![
                    legacy_entry(f.primary, 0),
                    legacy_entry(f.secondary, 100),
                    legacy_entry(f.third, 200),
                ],
                5,
                2_000,
                Some(legacy_enroll_last_op(
                    DeviceOperationId::new(),
                    f.third,
                    EnrollmentMethod::PrimaryDeviceApproval,
                    Some(f.primary),
                    200,
                    f.primary,
                )),
                Some(legacy_slot(
                    f.fourth,
                    2_000,
                    PendingDeviceStatus::Pending,
                    None,
                    None,
                )),
                history,
            );
            let result = rehydrate_legacy(record, provenance(Some(1_000), 2), 2_000);
            assert_eq!(result.is_ok(), accepted, "history = {history:?}");
        }
    }

    #[test]
    fn legacy_odd_surplus_pre_begin_expiry_gap_rejected_normal_counterpart_accepted() {
        let f = fx();
        // Surplus lẻ 1 mà khoảng trống hết hạn duy nhất nằm
        // trước begin đầu tiên (t = mốc tạo slot): cơ chế lẻ
        // không tính khoảng tiền-begin nên chối.
        let devices = vec![
            legacy_entry(f.primary, 0),
            legacy_entry(f.secondary, 100),
            legacy_entry(f.third, 200),
        ];
        let slot = legacy_slot(f.fourth, 90_000, PendingDeviceStatus::Pending, None, None);
        let record = legacy_record(
            &f,
            f.primary,
            devices.clone(),
            5,
            90_000,
            Some(legacy_enroll_last_op(
                DeviceOperationId::new(),
                f.third,
                EnrollmentMethod::PrimaryDeviceApproval,
                Some(f.primary),
                200,
                f.primary,
            )),
            Some(slot),
            &[90_000],
        );
        assert_eq!(
            rehydrate_legacy(record, provenance(Some(90_000), 2), 90_000).map(|_| ()),
            Err(DeviceRegistryError::InvalidRecord)
        );
        // Bản ghi thường cùng hình dạng thiết bị/slot/lịch sử
        // (generation cao hơn đúng E_L begin đăng ký legacy
        // không tiêu hao): surplus lẻ được khoảng trống hết hạn
        // sau đăng ký cuối hấp thụ nên nhận.
        let record = legacy_record(
            &f,
            f.primary,
            devices,
            7,
            90_000,
            Some(DeviceLastOperation {
                id: DeviceOperationId::new(),
                fingerprint: DeviceOperationFingerprint::Enroll {
                    candidate_device_id: f.third,
                    pending_id: pending_id_for(f.third),
                    binding: pending_binding(),
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(f.primary),
                    reauth_method: Some(ReauthenticationMethod::VaultPassword),
                },
                outcome: DeviceRecordedOutcome::Enrolled,
                recorded_at: at(200),
                resulting_primary_device_id: f.primary,
            }),
            Some(slot),
            &[90_000],
        );
        assert!(rehydrate_plain(record, 90_000).is_ok());
    }
}
