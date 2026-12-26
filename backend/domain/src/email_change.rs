//! Vòng đời đổi email tài khoản (spec FR-02b, §4.4, AC-46, AC-47,
//! AC-48).
//!
//! Email là danh tính đăng nhập và kênh thông báo bảo mật nên đổi email
//! là thao tác nhạy cảm dễ bị dùng để chiếm tài khoản. Aggregate
//! [`AccountEmailChange`] giữ email hiện tại của **một** tài khoản và
//! tối đa **một** lần đổi đang chờ an toàn:
//!
//! - **Còn truy cập email cũ** (AC-46):
//!   [`AccountEmailChange::apply_with_old_email_access`] — grant §4.4
//!   biến thể `WithOldEmailAccess` (thiết bị tin cậy + mật khẩu két/
//!   sinh trắc học) kèm khẳng định OTP đã xác minh ở **cả** email cũ
//!   và email mới, hiệu lực ngay, đăng nhập bằng email cũ không còn
//!   được (hiệu ứng vô hiệu phiên gắn danh tính cũ).
//! - **Mất email cũ** (AC-47):
//!   [`AccountEmailChange::initiate_without_old_email_access`] — grant
//!   biến thể `WithoutOldEmailAccess` (mật khẩu két trên thiết bị tin
//!   cậy, hoặc khóa khôi phục kể cả máy lạ; sinh trắc học bị từ chối)
//!   kèm OTP email mới, vào trạng thái chờ an toàn: email hiện tại
//!   **chưa đổi**, hạn chế
//!   [`AccountRestriction::PendingEmailChangeWithoutOldEmail`] kèm
//!   trục thiết bị khởi tạo exact suy ra từ trạng thái để cổng §4.4
//!   chặn theo trục (lớp phía khởi tạo/toàn tài khoản/phòng thủ
//!   CTO-EMAIL-01 bổ sung; thêm thiết bị ở tầng gọi vẫn chặn theo
//!   hạn chế suy từ aggregate). Ảnh chụp lệch trục là
//!   `SnapshotMismatch`. Hết chờ mà không bị hủy thì
//!   [`AccountEmailChange::complete_pending`] áp dụng; trong chờ, email
//!   cũ (OTP) hoặc bất kỳ thiết bị tin cậy nào cũng hủy được qua
//!   [`AccountEmailChange::cancel_pending`] — hai kênh hủy là hai kiểu
//!   bằng chứng riêng, OTP email mới/khóa khôi phục/passkey-only không
//!   hủy được.
//! - **Ảnh hưởng space** (AC-48): quan hệ thành viên/danh tính khóa
//!   gắn ID tài khoản nên không xác minh lại khóa, quyền/nội dung
//!   không đổi; hiệu ứng chỉ thông báo phía còn lại email hiển thị đã
//!   đổi. Lời mời đang chờ vẫn dùng được.
//! - **Cooldown + trần khởi tạo** (CTO-EMAIL-01 mục 5, hằng đóng ở
//!   [`crate::cto_policy`], không phải trường chính sách): sau khi
//!   một lần chờ bị hủy, **cả hai đường** còn/mất email cũ bị chặn
//!   khởi tạo lại trong
//!   [`crate::cto_policy::EMAIL_CHANGE_REINITIATION_COOLDOWN_SECS`]
//!   24 giờ kể từ mốc hủy cuối (`now < last_cancelled_at + 86_400`
//!   là `ReinitiationCooldown`, đúng +24 giờ qua được); khởi tạo
//!   **thành công** tối đa
//!   [`crate::cto_policy::EMAIL_CHANGE_MAX_INITIATIONS_PER_WINDOW`]
//!   3 lần trong cửa sổ trượt nửa mở
//!   `(now - EMAIL_CHANGE_INITIATION_WINDOW_SECS, now]` 30 ngày
//!   (mốc đúng 30 ngày tuổi hết tính), tính chung hai đường và cả
//!   lần sau đó bị hủy/hết chờ/hoàn tất — lần thứ 4 trong cửa sổ là
//!   `InitiationRateLimited`. Aggregate giữ `initiation_history`
//!   (tối đa 3 mốc gần nhất, prune mốc hết cửa sổ chỉ khi khởi tạo
//!   thành công) + `last_cancelled_at`; chỉ khởi tạo thành công mới
//!   ghi mốc, thử lại exact/từ chối/hủy/hoàn tất không ghi thêm
//!   (hủy chỉ cập nhật mốc hủy cuối). Lỗi ra ngoài vẫn
//!   [`EmailChangeError::public_code`] generic duy nhất, không lộ
//!   `retry-after`/số đếm/mốc hủy.
//!
//! **Domain không chứa địa chỉ email hay PII nào**: email chỉ xuất
//! hiện dưới dạng [`EmailIdentityId`] (định danh bản ghi phía server
//! gắn địa chỉ đã chuẩn hóa ở tầng gọi). Bí mật OTP, mật khẩu két,
//! khóa khôi phục và sinh trắc học không chạm domain: khẳng định OTP
//! chỉ là biên nhận server đã xác minh
//! ([`VerifiedEmailOtpAssertion`] và hai khẳng định hủy), grant xác
//! thực lại chỉ mint từ cổng [`crate::sensitive_action`] thật.
//!
//! # Chính sách, không hằng số
//!
//! [`EmailChangePolicy`] do tầng gọi truyền tường minh, không
//! `Default`, domain không mã hóa hằng số thời gian chờ nào (giá trị
//! đề xuất trong spec chưa chốt, xem điểm chờ Smith). Cả
//! `safety_wait_secs` lẫn `max_otp_assertion_window_secs` phải dương,
//! 0/âm bị từ chối ở mọi chuyển nhận chính sách. Deadline hiệu lực
//! tính **một lần** lúc khởi tạo chờ (`initiated_at + safety_wait_secs`,
//! checked) và lưu trong bản ghi; hoàn tất không nhận chính sách nên
//! đổi cấu hình sau khởi tạo không rút ngắn/kéo dài lần chờ đang chạy.
//!
//! # Hiệu ứng đóng, thứ tự cố định
//!
//! Mỗi chuyển thành công phát đúng danh sách [`EmailChangeEffect`]
//! theo thứ tự dưới đây (test khóa exact `Vec`), tầng gọi thực thi
//! đúng một lần cùng giao dịch/CAS `generation`:
//!
//! - Áp dụng ngay: audit `ChangedWithOldEmailAccess`, thay danh tính
//!   email hiện tại, vô hiệu phiên gắn danh tính cũ, thông báo email
//!   cũ, thông báo email mới, thông báo phía còn lại trong space.
//! - Khởi tạo chờ: audit `PendingChangeInitiatedWithoutOldEmailAccess`,
//!   đặt chỗ danh tính email mới, thông báo email cũ, thông báo mọi
//!   thiết bị tin cậy. Email hiện tại chưa đổi, chưa vô hiệu phiên.
//! - Hủy chờ: audit `PendingChangeCancelled` kèm kênh hủy, giải phóng
//!   đặt chỗ, thông báo email cũ, mọi thiết bị tin cậy, email mới.
//! - Hoàn tất chờ: audit `PendingChangeCompleted`, thay danh tính,
//!   vô hiệu phiên gắn danh tính cũ, thông báo email cũ, email mới,
//!   mọi thiết bị tin cậy, phía còn lại trong space.
//!
//! **Phi-hiệu-ứng tường minh**: đổi email không hủy lời mời đang chờ,
//! không thu hồi thiết bị/passkey, không đổi khóa/két, gói thuê bao
//! hay kết nối cloud (gắn ID tài khoản/OAuth riêng, FR-02b) — không
//! hiệu ứng nào trong enum làm các việc đó và tầng gọi không tự thêm.
//!
//! # Thứ tự kiểm cố định
//!
//! Mọi chuyển kiểm đúng thứ tự sau, mọi từ chối không đổi trạng thái/
//! `generation`/mốc sự kiện/thao tác cuối:
//!
//! 1. Đồng hồ không lùi: `now < last_event_at` là `ClockRollback` ở
//!    mọi chuyển, kể cả thử lại.
//! 2. Thử lại/xung đột: cùng [`EmailChangeOperationId`] với thao tác
//!    cuối mà fingerprint khác là `OperationConflict` **trước** mọi
//!    kiểm bằng chứng; cùng fingerprint là thử lại, chỉ nhận kết cục
//!    đã ghi sau kiểm ảnh chụp + khả dụng + bằng chứng tươi dưới đây
//!    (hoàn tất chỉ ảnh chụp + khả dụng), không hiệu ứng mới.
//! 3. Ảnh chụp/trạng thái/hạn chế/khả dụng: tài khoản khớp và
//!    `Active` (`Unknown` fail-closed), email hiện tại trên ảnh chụp
//!    khớp aggregate (thử lại: khớp kết cục đã ghi), hạn chế trên ảnh
//!    chụp khớp hạn chế suy từ trạng thái (lệch là `SnapshotMismatch`),
//!    trạng thái cho phép chuyển (đang chờ thì không áp dụng/khởi tạo
//!    lần hai; hủy/hoàn tất sai `change_id` là lỗi stale không chạm
//!    lần chờ mới), danh tính đích khả dụng (`Unavailable`/`Unknown`
//!    đều từ chối và giữ nguyên lần chờ, không tự hủy; cách suy khả
//!    dụng ở [`EmailIdentityAvailability`], hủy không nhận khả dụng).
//! 4. Chính sách dương (chuyển nào nhận chính sách), rồi grant §4.4:
//!    gắn kết tài khoản/biến thể/cặp danh tính hiện tại-đích/UUID thao
//!    tác **và cờ thử lại đang chờ đúng loại trình** (thử lại khởi tạo
//!    `true`; khởi tạo mới, áp dụng mới và thử lại áp dụng `false`;
//!    lệch cờ là `GrantMismatch` ngay ở bước gắn kết này), nghĩa vụ
//!    đúng tập đóng của biến thể, phương thức/thiết bị nhất quán biến
//!    thể, cửa sổ chứa `now` và không quan sát trước mốc sự kiện cuối.
//!    Aggregate kiểm lại toàn bộ, không tin grant mù quáng.
//! 5. Khẳng định OTP/hủy: gắn kết exact tài khoản/thao tác/mục đích/
//!    danh tính (hủy còn gắn `change_id`, kênh thiết bị tin cậy còn
//!    độ tin cậy + phiên), cửa sổ checked không vượt trần chính sách,
//!    chứa `now`, không quan sát trước mốc sự kiện cuối.
//! 6. Điều kiện riêng: đích khác email hiện tại, deadline khởi tạo
//!    tính checked, hoàn tất chỉ khi `now >= effective_at` (biên bằng
//!    qua được), `generation` tăng checked. Riêng hai đường khởi tạo
//!    (áp dụng ngay + khởi tạo chờ): sau nhận diện thử lại, ảnh
//!    chụp/`Locked`/trạng thái, khả dụng, chính sách, grant, khẳng
//!    định OTP và đích khác email hiện tại — tức chỉ trình bày đầy
//!    đủ bằng chứng tươi mới chạm tới — cooldown sau hủy rồi trần
//!    3 lần/30 ngày được xét **trước mọi mutation** (thử lại exact
//!    nhận `AlreadyPending`/`AlreadyApplied` trước bước này nên
//!    không bị cooldown/trần chặn ngược, cũng không ghi mốc mới).
//!
//! # Thử lại và fingerprint
//!
//! Thao tác cuối ghi fingerprint đóng theo loại: áp dụng/khởi tạo gồm
//! thiết bị + phương thức + từ + tới + biến thể (khởi tạo thêm
//! `change_id` + `effective_at`; thử lại khởi tạo suy `effective_at`
//! ứng viên từ mốc ghi gốc + `safety_wait_secs` của chính sách trình
//! lại, nên đổi thời gian chờ khi thử lại là xung đột), hủy gồm
//! `change_id` + kênh + thiết bị tùy chọn + từ + tới, hoàn tất gồm
//! `change_id` + từ + tới. Trường nào API thử lại không mang (tới của
//! hủy, từ của hoàn tất) được neo bởi bất biến trạng thái/bản ghi khi
//! dựng lại thay vì so ứng viên. Thử lại vẫn phải qua ảnh chụp +
//! bằng chứng tươi (hoàn tất chỉ ảnh chụp + khả dụng, không xác thực
//! lại/OTP lại — điểm chờ Smith dưới đây); biết định danh + tham số
//! không đủ nhận kết cục thành công bằng bằng chứng cũ. Định danh cũ
//! không còn là thao tác cuối thì domain không nhận ra: tầng gọi khử
//! trùng lặp vĩnh viễn (A-B-A).
//!
//! **Ngoại lệ tiêu hao phía đổi email** (một trong năm ngoại lệ;
//! bốn ngoại lệ còn lại là thử lại thu hồi thiết bị, thử lại thu hồi
//! thành viên, thử lại ngắt kết nối cloud và thử lại tắt sao lưu
//! két, bản đầy đủ ở
//! [`crate::sensitive_action`]): lần đầu
//! [`crate::ids::SensitiveOperationId`]/[`EmailChangeOperationId`]
//! tiêu hao nguyên tử và vĩnh viễn cùng hiệu ứng. Chỉ thử lại exact
//! cùng UUID + fingerprint mọi trục khi thao tác vẫn là thao tác cuối
//! đã ghi (khởi tạo đang chờ còn đúng `change_id` của lần chờ) trình
//! grant tươi cùng UUID — khởi tạo qua đường riêng
//! [`crate::sensitive_action::authorize_pending_email_change_retry`]
//! (cờ thử lại `true`), áp dụng qua đường thường (aggregate `Idle`/
//! hạn chế `None` sau áp dụng nên không cần đường riêng, cờ `false`;
//! bất đối xứng có chủ đích) — kèm khẳng định OTP tươi mới nhận
//! `AlreadyPending`/`AlreadyApplied`: không tiêu hao lại, sổ khử
//! trùng lặp không coi lượt exact này là xung đột, không hiệu ứng
//! mới, không sửa sổ/bản ghi/`generation`. Khác bất kỳ trục nào là
//! xung đột; A-B-A (không còn thao tác cuối) bị sổ chặn **trước** khi
//! mint grant. Bị từ chối ở cổng/aggregate không tiêu hao định danh,
//! không đổi sổ/bản ghi, nhưng bằng chứng/grant/khẳng định đã trình
//! bị cháy; thử lại bằng bằng chứng tươi cùng UUID được. Binding thử
//! lại khởi tạo suy từ bản ghi `last_operation`/`pending_change`
//! trong cùng giao dịch, không chép request, và chỉ gọi đường thử
//! lại sau khi sổ + bản ghi đã nhận diện exact; đường thường ở cổng
//! §4.4 chặn `ChangeEmail` từ phía khởi tạo/initiator `Unknown` khi
//! đang chờ kể cả thử lại exact, thiết bị khác qua hạn chế nhưng
//! aggregate đang chờ vẫn chặn khởi tạo/áp dụng lần hai.
//! Khi thử lại khởi tạo, chính sách trình lại phải có
//! `safety_wait_secs` bằng đúng `pending_change().safety_wait_secs`
//! gốc (khác là `OperationConflict`, kể cả 0/âm/cực lớn) còn
//! `max_otp_assertion_window_secs` là trần **hiện hành** lúc thử lại
//! (khẳng định OTP xét theo trần hiện hành này, không theo trần lúc
//! khởi tạo).
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của tài
//! khoản, họ `EmailChange` (áp dụng/khởi tạo cặp `ChangeEmail`
//! đúng biến thể + cặp danh tính, hủy/hoàn tất không cặp) — tra
//! trước thao tác, ghi sau kết cục đã ghi trong cùng giao dịch;
//! ngoại lệ đổi email exact trình grant tươi nhận `ExactRetry` từ
//! sổ, không ghi lại. Module này không đổi hành vi/API vì đích đó.
//!
//! # Bất biến phía tầng gọi
//!
//! - **Duy nhất + đặt chỗ nguyên tử**: chỉ mục duy nhất trên email đã
//!   chuẩn hóa (chuẩn hóa/cách ly email cũ thuộc tầng gọi, điểm chờ
//!   Smith) và đặt chỗ danh tính đích phải cùng giao dịch/CAS
//!   `generation` với lần ghi bản ghi + audit + outbox hiệu ứng.
//!   Chuẩn hóa phải là **một** hàm canonical duy nhất dùng chung cho
//!   đăng ký/đổi email/đăng nhập/lời mời, mỗi địa chỉ chuẩn hóa đúng
//!   một [`EmailIdentityId`] toàn cục (cấm mint danh tính thứ hai cho
//!   cùng địa chỉ chuẩn hóa để lách duy nhất/same-email), server tự
//!   phân giải danh tính đích từ địa chỉ chuẩn hóa và tự sinh
//!   `change_id` không tái dùng — cấm nhận `EmailIdentityId`/
//!   `change_id` từ request làm thẩm quyền. Sổ khử trùng lặp khóa
//!   tối thiểu theo (tài khoản, UUID thao tác) và một UUID không dùng
//!   lại cho loại thao tác khác trên cùng tài khoản. Khả dụng
//!   ([`EmailIdentityAvailability`]) suy từ CSDL trong giao
//!   dịch đó, không từ request, theo đúng vai giữ đích: `Available`
//!   khi đích trống hoặc chính tài khoản này giữ đúng vai của chuyển
//!   đang xét (thử lại khởi tạo/hoàn tất: đặt chỗ của đúng lần chờ
//!   này; thử lại áp dụng/thử lại hoàn tất: danh tính hiện tại của
//!   chính tài khoản), `Unavailable` khi tài khoản khác hoặc lần chờ
//!   khác giữ đích, `Unknown` khi không xác định được. **Cấm** ánh xạ
//!   đặt chỗ/danh tính của chính mình thành `Unavailable` (thử lại
//!   exact/hoàn tất sẽ tự chặn chính nó). Hủy không nhận khả dụng.
//!   Xung đột duy nhất phát hiện lúc hoàn tất giữ nguyên lần chờ
//!   (không tự hủy, không đổi email) chờ xử lý ở tầng gọi/Smith.
//! - **Ảnh chụp/bằng chứng suy từ server**: ảnh chụp, hạn chế, khả
//!   dụng, độ tin cậy/phiên và `now` đọc từ CSDL/server trong cùng
//!   giao dịch; phiên chỉ-OTP không bao giờ ánh xạ thành thiết bị tin
//!   cậy. Chỉ mint khẳng định OTP/hủy sau khi server xác minh thật
//!   (OTP đúng hộp thư/mục đích, khẳng định thiết bị tin cậy cơ chế
//!   G2), `observed_at` là giờ server xác minh; cấm dựng từ cờ máy
//!   khách. Mã OTP tiêu hao **một lần** ngay khi xác minh (kể cả khi
//!   aggregate sau đó từ chối), gắn hộp thư/mục đích/tài khoản/thao
//!   tác và giới hạn lần thử — khẳng định tươi ở thử lại phải là lần
//!   xác minh mã mới, không xác minh lại cùng mã. Khẳng định hủy
//!   thiết bị tin cậy chỉ mint khi thiết bị thuộc đúng tài khoản và
//!   chưa thu hồi tại thời điểm xác minh trong CSDL (domain chỉ kiểm
//!   trường độ tin cậy/phiên được trình bày, không có sổ thiết bị).
//!   Grant chỉ từ cổng §4.4 thật (thử lại khởi tạo đang chờ chỉ
//!   từ đường thử lại riêng với binding suy từ bản ghi
//!   `last_operation`/`pending_change` cùng giao dịch, không chép
//!   request, chỉ sau khi sổ + bản ghi nhận diện exact; thử lại áp
//!   dụng mint đường thường vì đã `Idle`/`None`), UUID thao tác của
//!   grant trùng [`EmailChangeOperationId`], tiêu hao lần đầu
//!   [`crate::ids::SensitiveOperationId`] nguyên tử vĩnh viễn cùng
//!   giao dịch đó, với ngoại lệ tiêu hao phía đổi email — một trong
//!   năm ngoại lệ (gồm ngắt kết nối cloud và tắt sao lưu két), bản
//!   đầy đủ ở
//!   [`crate::sensitive_action`] — cho
//!   thử lại exact còn là thao tác cuối (xem mục Thử lại ở trên). Bị
//!   từ chối không tiêu hao định danh thao tác và không đổi sổ/bản ghi nhưng
//!   bằng chứng/grant/khẳng định đã trình bị cháy không dùng cho
//!   đích/thao tác khác; thử lại bằng bằng chứng tươi cùng UUID được.
//! - **Hoàn tất không bằng chứng, thêm thiết bị trong chờ**:
//!   [`AccountEmailChange::complete_pending`] cố ý không nhận grant/
//!   OTP nên endpoint/job gọi nó phải tự xác thực chủ tài khoản hoặc
//!   là job nội bộ chạy sau deadline trong cùng giao dịch/CAS;
//!   `change_id`/`operation_id` không phải capability và cấm
//!   endpoint không xác thực gọi hoàn tất/thử lại hoàn tất (oracle
//!   trạng thái + hoàn tất thay chủ). Trong chờ an toàn, tầng gọi
//!   chặn **thêm thiết bị** theo hạn chế suy từ trạng thái aggregate
//!   (thao tác này không nằm trong enum §4.4 nên cổng không chặn hộ)
//!   và trình đúng hạn chế đó, suy từ CSDL/aggregate trong giao
//!   dịch của thao tác nhạy cảm, không cache hay lấy từ request.
//! - **Outbox chốt người nhận tại sự kiện**: hiệu ứng thông báo chỉ
//!   mang vai trò/danh tính tại thời điểm sự kiện; outbox chốt địa
//!   chỉ/thiết bị/tài khoản phía còn lại cụ thể trong cùng giao dịch
//!   và dispatch đúng người đã chốt, không suy lại lúc gửi (email cũ
//!   có thể không còn gửi được sau đổi — vẫn chốt và thử gửi theo
//!   chính sách tầng gọi, không đổi người nhận).
//! - **Lỗi generic, rate-limit**: ra ngoài chỉ
//!   [`EmailChangeError::public_code`] duy nhất, không lộ email đích
//!   có tồn tại/thuộc tài khoản khác hay trạng thái chờ; cấm đưa
//!   `Display`/`Debug` của lỗi/aggregate/bản ghi/ảnh chụp/khẳng định
//!   ra API hay log (đã che). Endpoint đổi email/OTP/hủy phải
//!   rate-limit và không lộ tồn tại email qua thời gian phản hồi
//!   (§4.4).
//! - **Persistence cooldown/trần (residual G1)**: `initiation_history`
//!   và `last_cancelled_at` là một phần bản ghi aggregate, phải lưu
//!   nguyên tử cùng giao dịch/CAS `generation` với hiệu ứng và khôi
//!   phục exact khi dựng lại — migration 0012 hiện **chưa có cột**
//!   cho hai trường này nên G1 phải bổ sung cột + backfill
//!   fail-closed trước khi nối persistence thật (không chạm
//!   migration 0012 trong phần domain này). Hàng lưu trữ thiếu
//!   trường (cột `NULL`/không đọc được) **không** được mặc định
//!   lịch sử rỗng/mốc hủy `None` để dựng bản ghi: tầng gọi phải coi
//!   là [`EmailChangeError::InvalidRecord`] và đóng băng đường đổi
//!   email của tài khoản đó, vì mặc định rỗng sẽ xóa cooldown/trần
//!   đã tích lũy. Rate-limit endpoint theo IP/session vẫn là tầng
//!   gọi, không thay cooldown/trần theo tài khoản ở domain.
//!   `rehydrate` neo độ dài lịch sử vào `generation` (trần mọi tuổi,
//!   sàn khi tài khoản còn trẻ hơn cửa sổ nên chưa prune được —
//!   công thức ở doc `rehydrate`), nhưng neo này **chỉ chặn sửa đưa
//!   độ dài ra ngoài biên [sàn, trần] áp dụng được**, không chứng
//!   thực độ dài/mốc trong biên là lịch sử thật. **Residual**: mọi
//!   độ dài còn trong [sàn, trần] — kể cả tài khoản trẻ có sàn, và
//!   tài khoản già hơn cửa sổ (`mốc khởi tạo cuối - created_at >=
//!   2_592_000`) vốn không có sàn ngoài các bất biến khác — cùng
//!   các mốc thỏa mọi bất biến (đơn điệu, trong
//!   `[created_at, last_event_at]`, quan hệ cửa sổ/cooldown, mốc
//!   cuối khớp thao tác cuối) đều không phân biệt được với một lịch
//!   sử thật khác có đúng độ dài/mốc đó bằng chính bản ghi. Khi
//!   biên cho phép, cắt lịch sử 3 -> 2 mở đường cho lần khởi tạo
//!   thứ 4 trong 30 ngày (reset trần), phồng 2 -> 3 giả lập đã
//!   chạm trần để DoS khóa đường đổi email, và dịch các mốc khởi
//!   tạo không bị neo exact sớm/muộn hơn trong giới hạn bất biến
//!   làm trần hết hạn sớm/muộn hơn lịch sử thật. Sửa toàn bản ghi
//!   nhất quán nội bộ (kể cả `created_at`/`generation`/
//!   `last_cancelled_at`) cũng vậy — `rehydrate` chỉ kiểm nhất quán
//!   nội bộ + hàng rào kỳ vọng (tài khoản/email/`generation`), **không**
//!   tuyên bố chống sửa lịch sử trong biên hay sửa toàn bản ghi.
//!   Muốn đóng residual này G1 phải neo ngoài bản ghi: đối chiếu
//!   audit log/sổ khử trùng lặp thao tác, hoặc hash/chuỗi hash của
//!   bản ghi đưa vào hàng rào kỳ vọng độc lập, trước khi tin
//!   cooldown/trần khôi phục.
//! - Aggregate/bản ghi/khẳng định không `Clone`/cache qua request;
//!   dựng lại bằng `AccountEmailChange::rehydrate` đối chiếu hàng
//!   rào kỳ vọng độc lập (tài khoản/email hiện tại/`generation` từ
//!   hàng tài khoản, không chép từ bản ghi) trong giao dịch. Tạo mới
//!   ([`AccountEmailChange::create`]) cùng giao dịch tạo tài khoản +
//!   đặt chỗ danh tính email đầu tiên; domain không tự cấp quyền tạo
//!   tài khoản.
//!
//! # Điểm chờ Smith, đóng fail-closed
//!
//! Giá trị thời gian chờ an toàn và chặn trên của nó trên chính sách
//! (domain chỉ đòi dương, trần cực lớn là cấu hình sai tầng cấu hình
//! phải chặn khi Smith chốt số); trần cửa sổ/TTL OTP (B-S3/G2, chính
//! sách truyền trần, domain không mặc định); căng thẳng AC-47 câu
//! chung chặn thao tác nhạy cảm trong chờ vs danh sách hẹp FR-02b
//! (hiện theo FR-02b qua [`AccountRestriction`], xem
//! [`crate::sensitive_action`]); phạm vi thu hồi phiên gắn danh tính
//! cũ (hiện vô hiệu mọi phiên gắn danh tính đó, phiên thiết bị tin
//! cậy không gắn email giữ nguyên); hủy/hoàn tất không xác thực lại/
//! OTP lại (hủy chỉ OTP email cũ hoặc thiết bị tin cậy, hoàn tất chỉ
//! ảnh chụp + khả dụng sau deadline); xung đột duy nhất lúc hoàn tất
//! giữ lần chờ thay vì tự hủy; tài khoản không hoạt động/`Unknown`
//! trong chờ chặn cả hoàn tất lẫn hủy (ảnh chụp phải `Active` ở mọi
//! chuyển); thiết bị khởi tạo bị thu hồi không tự hủy lần chờ; cách
//! ly/chuẩn hóa email cũ và việc email cũ đăng ký lại tài khoản khác;
//! tập nhận thông báo từng sự kiện (hiện đóng theo danh sách hiệu
//! ứng trên); hủy sau `effective_at` được phép miễn chưa hoàn tất
//! (đua hủy/hoàn tất giải quyết bằng CAS `generation` ở tầng gọi).
//!
//! ```compile_fail
//! use duovault_domain::email_change::AccountEmailChange;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountEmailChange>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::VerifiedEmailOtpAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedEmailOtpAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::VerifiedOldEmailCancellationAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedOldEmailCancellationAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::VerifiedTrustedDeviceCancellationAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedTrustedDeviceCancellationAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::EmailChangePolicy;
//! let _policy = EmailChangePolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::AccountEmailChangeRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountEmailChangeRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::EmailChangeCancellationEvidence;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<EmailChangeCancellationEvidence>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::AccountEmailChange;
//! let _aggregate = AccountEmailChange::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::VerifiedEmailOtpAssertion;
//! let _assertion = VerifiedEmailOtpAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::VerifiedOldEmailCancellationAssertion;
//! let _assertion = VerifiedOldEmailCancellationAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::VerifiedTrustedDeviceCancellationAssertion;
//! let _assertion = VerifiedTrustedDeviceCancellationAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::AccountEmailChangeRecord;
//! let _record = AccountEmailChangeRecord::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::EmailChangeCancellationEvidence;
//! let _evidence = EmailChangeCancellationEvidence::default();
//! ```
//!
//! OTP email mới và grant khóa khôi phục không phải bằng chứng hủy
//! theo kiểu:
//!
//! ```compile_fail
//! use duovault_domain::email_change::{
//!     EmailChangeCancellationEvidence, VerifiedEmailOtpAssertion,
//! };
//! fn needs_evidence(_evidence: EmailChangeCancellationEvidence) {}
//! fn cancel_with_new_email_otp(assertion: VerifiedEmailOtpAssertion) {
//!     needs_evidence(assertion);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::EmailChangeCancellationEvidence;
//! use duovault_domain::sensitive_action::SensitiveActionGrant;
//! fn needs_evidence(_evidence: EmailChangeCancellationEvidence) {}
//! fn cancel_with_recovery_grant(grant: SensitiveActionGrant) {
//!     needs_evidence(grant);
//! }
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountEmailChangeRecord::from_storage` (arity 9),
//! `AccountEmailChange::rehydrate` (arity 3)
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
//! use duovault_domain::email_change::AccountEmailChangeRecord;
//! let _ = AccountEmailChangeRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::email_change::AccountEmailChange;
//! let _ = AccountEmailChange::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier B)
//!
//! `VerifiedEmailOtpAssertion::from_server_verification`,
//! `VerifiedOldEmailCancellationAssertion::from_server_verification`,
//! `VerifiedTrustedDeviceCancellationAssertion::from_server_verification`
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
//! let _ = duovault_domain::email_change::VerifiedEmailOtpAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::email_change::VerifiedOldEmailCancellationAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::email_change::VerifiedTrustedDeviceCancellationAssertion::from_server_verification;
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{AccountId, DeviceId, EmailChangeId, EmailChangeOperationId, EmailIdentityId};
use crate::invite::UnixSeconds;
use crate::lease::AccountState;
use crate::sensitive_action::{
    AccountRestriction, DeviceTrustState, EmailChangeVariant, ReauthenticationMethod,
    RestrictionInitiator, SensitiveAction, SensitiveActionGrant, SessionAuthentication,
    email_change_obligations,
};

const PUBLIC_CODE: &str = "email_change.not_available";

/// Chính sách đổi email do tầng gọi truyền tường minh: thời gian chờ
/// an toàn khi mất email cũ và trần cửa sổ khẳng định OTP/hủy. Giá
/// trị đã chốt ở [`crate::cto_policy::EMAIL_CHANGE_SAFETY_WAIT_SECS`]
/// (CTO-EMAIL-01) và [`crate::cto_policy::OTP_ASSERTION_WINDOW_SECS`]
/// (CTO-AUTH-01), constructor [`EmailChangePolicy::cto`]; không
/// `Default`; cả hai phải dương, kiểm ở mọi chuyển nhận chính sách.
/// Thử lại khởi tạo trình lại
/// `safety_wait_secs = pending_change().safety_wait_secs` gốc (khác là
/// xung đột fingerprint) và `max_otp_assertion_window_secs` hiện hành
/// lúc thử lại. `validate` thực thi sàn chờ
/// [`crate::cto_policy::EMAIL_CHANGE_SAFETY_WAIT_SECS`] và trần OTP
/// [`crate::cto_policy::OTP_ASSERTION_WINDOW_SECS`] ở mọi chuyển
/// nhận chính sách (kể cả record sửa policy lúc rehydrate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EmailChangePolicy {
    /// Thời gian chờ an toàn (giây) áp cho lần khởi tạo mất email cũ;
    /// deadline tính một lần lúc khởi tạo và lưu bản ghi.
    pub safety_wait_secs: i64,
    /// Trần độ dài cửa sổ (giây) của khẳng định OTP/hủy trình cho
    /// aggregate.
    pub max_otp_assertion_window_secs: i64,
}

impl EmailChangePolicy {
    fn validate(self) -> Result<(), EmailChangeError> {
        if self.safety_wait_secs < crate::cto_policy::EMAIL_CHANGE_SAFETY_WAIT_SECS
            || self.max_otp_assertion_window_secs <= 0
            || self.max_otp_assertion_window_secs > crate::cto_policy::OTP_ASSERTION_WINDOW_SECS
        {
            return Err(EmailChangeError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Khả dụng của danh tính email đích, do server suy từ chỉ mục duy
/// nhất/đặt chỗ trong cùng giao dịch theo đúng vai giữ đích:
/// `Available` khi đích trống hoặc chính tài khoản này giữ đúng vai
/// của chuyển đang xét (thử lại khởi tạo/hoàn tất: đặt chỗ của đúng
/// lần chờ này; thử lại áp dụng/thử lại hoàn tất: danh tính hiện tại
/// của chính tài khoản); `Unavailable` khi tài khoản khác hoặc lần
/// chờ khác giữ đích; `Unknown` khi không xác định được. Cấm ánh xạ
/// đặt chỗ/danh tính của chính mình thành `Unavailable`. Chỉ
/// `Available` qua được; `Unavailable`/`Unknown` đều từ chối, giữ
/// nguyên lần chờ nếu đang chờ, và lỗi ra ngoài generic không lộ email
/// đích có tồn tại hay không. Hủy lần chờ không nhận khả dụng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailIdentityAvailability {
    Available,
    Unavailable,
    Unknown,
}

/// Ảnh chụp thẩm quyền tại thời điểm xét, do server suy từ CSDL trong
/// cùng giao dịch/CAS; không trường nào lấy từ request. `restriction`
/// phải khớp hạn chế suy từ trạng thái aggregate
/// ([`AccountEmailChange::restriction`]), lệch là `SnapshotMismatch`
/// fail-closed thay vì lấy phía thấp hơn.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EmailChangeSnapshot {
    pub account_id: AccountId,
    pub account_state: AccountState,
    /// Danh tính email hiện tại phía hàng tài khoản; phải khớp
    /// aggregate (thử lại: khớp kết cục đã ghi).
    pub current_email: EmailIdentityId,
    pub restriction: AccountRestriction,
}

/// Mục đích của một khẳng định OTP email đã xác minh. OTP email cũ và
/// email mới là hai mục đích riêng: khẳng định mục đích này không
/// trình được cho mục đích kia kể cả cùng danh tính.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailOtpPurpose {
    /// OTP ở email cũ cho đổi email còn truy cập email cũ (AC-46).
    OldEmailForChange,
    /// OTP ở email mới cho cả hai biến thể (AC-46/AC-47).
    NewEmailForChange,
}

/// Khẳng định OTP email đã được **server xác minh**, gắn chặt tài
/// khoản/thao tác/mục đích/danh tính email trong cửa sổ
/// `observed_at <= now < valid_until`.
///
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che,
/// đường dựng duy nhất
/// `VerifiedEmailOtpAssertion::from_server_verification`: chỉ gọi
/// sau khi server xác minh mã OTP đúng hộp thư của danh tính đó và
/// đúng mục đích, `observed_at` là giờ server xác minh. Bí mật OTP
/// không chạm domain. Khẳng định tiêu hao theo giá trị khi trình,
/// kể cả khi bị từ chối; thử lại phải xác minh OTP tươi.
pub struct VerifiedEmailOtpAssertion {
    account_id: AccountId,
    operation_id: EmailChangeOperationId,
    purpose: EmailOtpPurpose,
    email_identity: EmailIdentityId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedEmailOtpAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** OTP. Đây là
    /// khẳng định của tầng gọi, không phải kiểm chứng của domain:
    /// cấm dựng từ cờ/bool máy khách hay OTP chưa xác minh. Aggregate
    /// vẫn kiểm gắn kết và cửa sổ.
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        operation_id: EmailChangeOperationId,
        purpose: EmailOtpPurpose,
        email_identity: EmailIdentityId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            purpose,
            email_identity,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> EmailChangeOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn purpose(&self) -> EmailOtpPurpose {
        self.purpose
    }

    #[must_use]
    pub const fn email_identity(&self) -> EmailIdentityId {
        self.email_identity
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

/// Kênh hủy lần đổi đang chờ (FR-02b): chỉ email cũ hoặc thiết bị tin
/// cậy. OTP email mới, khóa khôi phục và passkey-only không có kênh
/// hủy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailChangeCancellationChannel {
    /// OTP ở email cũ đã xác minh ở server.
    OldEmailOtp,
    /// Thiết bị tin cậy (chính hoặc phụ) với phiên thiết bị tin cậy;
    /// không đòi mật khẩu két/sinh trắc học.
    TrustedDevice,
}

/// Khẳng định hủy bằng OTP email cũ đã được **server xác minh**, gắn
/// chặt tài khoản/thao tác hủy/`change_id`/danh tính email cũ trong
/// cửa sổ quan sát. Trường riêng tư, không `Clone`, `Debug` đã che,
/// đường dựng duy nhất
/// `VerifiedOldEmailCancellationAssertion::from_server_verification`
/// sau xác minh OTP thật ở hộp thư cũ. OTP email mới gắn danh tính
/// đích nên không trình được qua kiểu này cho lần chờ đó.
pub struct VerifiedOldEmailCancellationAssertion {
    account_id: AccountId,
    operation_id: EmailChangeOperationId,
    change_id: EmailChangeId,
    email_identity: EmailIdentityId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedOldEmailCancellationAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** OTP email cũ
    /// cho đúng lần chờ `change_id`. Cấm dựng từ cờ máy khách.
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        operation_id: EmailChangeOperationId,
        change_id: EmailChangeId,
        email_identity: EmailIdentityId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            change_id,
            email_identity,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> EmailChangeOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn change_id(&self) -> EmailChangeId {
        self.change_id
    }

    #[must_use]
    pub const fn email_identity(&self) -> EmailIdentityId {
        self.email_identity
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

/// Khẳng định hủy từ thiết bị tin cậy đã được **server xác minh**,
/// gắn chặt tài khoản/thao tác hủy/`change_id`/thiết bị, kèm độ tin
/// cậy và cách xác thực phiên do server suy. Chỉ
/// [`DeviceTrustState::TrustedPrimary`]/`TrustedSecondary` với phiên
/// [`SessionAuthentication::TrustedDevice`] qua được;
/// `Untrusted`/`Revoked`/`Unknown` và phiên chỉ-OTP/chỉ-passkey/
/// `Unknown` bị từ chối. Không đòi mật khẩu két/sinh trắc học (FR-02b:
/// bất kỳ thiết bị tin cậy nào cũng hủy được). Trường riêng tư, không
/// `Clone`, `Debug` đã che, đường dựng duy nhất
/// `VerifiedTrustedDeviceCancellationAssertion::from_server_verification`
/// sau khi server xác minh khẳng định thiết bị (cơ chế G2).
pub struct VerifiedTrustedDeviceCancellationAssertion {
    account_id: AccountId,
    operation_id: EmailChangeOperationId,
    change_id: EmailChangeId,
    device_id: DeviceId,
    device_trust: DeviceTrustState,
    session_authentication: SessionAuthentication,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedTrustedDeviceCancellationAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** thiết bị tin
    /// cậy cho đúng lần chờ `change_id`, với độ tin cậy/phiên server
    /// suy. Cấm dựng từ cờ máy khách; phiên chỉ-OTP không bao giờ
    /// trình bày thành thiết bị tin cậy.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        operation_id: EmailChangeOperationId,
        change_id: EmailChangeId,
        device_id: DeviceId,
        device_trust: DeviceTrustState,
        session_authentication: SessionAuthentication,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            change_id,
            device_id,
            device_trust,
            session_authentication,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> EmailChangeOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn change_id(&self) -> EmailChangeId {
        self.change_id
    }

    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    #[must_use]
    pub const fn device_trust(&self) -> DeviceTrustState {
        self.device_trust
    }

    #[must_use]
    pub const fn session_authentication(&self) -> SessionAuthentication {
        self.session_authentication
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

/// Bằng chứng hủy lần chờ: đúng hai kênh kiểu riêng của FR-02b.
/// Không có biến thể OTP email mới/khóa khôi phục/passkey nên các
/// đường đó không hủy được theo kiểu.
pub enum EmailChangeCancellationEvidence {
    OldEmail(VerifiedOldEmailCancellationAssertion),
    TrustedDevice(VerifiedTrustedDeviceCancellationAssertion),
}

impl EmailChangeCancellationEvidence {
    #[must_use]
    pub const fn channel(&self) -> EmailChangeCancellationChannel {
        match self {
            Self::OldEmail(_) => EmailChangeCancellationChannel::OldEmailOtp,
            Self::TrustedDevice(_) => EmailChangeCancellationChannel::TrustedDevice,
        }
    }

    /// Thiết bị gắn trong bằng chứng cho fingerprint hủy: kênh thiết
    /// bị tin cậy mang thiết bị đó, kênh OTP email cũ không gắn thiết
    /// bị.
    const fn device_id(&self) -> Option<DeviceId> {
        match self {
            Self::OldEmail(_) => None,
            Self::TrustedDevice(assertion) => Some(assertion.device_id),
        }
    }
}

/// Một lần đổi email mất email cũ đang chờ an toàn. Email hiện tại
/// của aggregate vẫn là `from` cho tới khi hoàn tất; `to` đã đặt chỗ
/// ở tầng gọi. Không chứa địa chỉ email/PII, chỉ định danh.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PendingEmailChange {
    pub change_id: EmailChangeId,
    pub from: EmailIdentityId,
    pub to: EmailIdentityId,
    pub initiated_at: UnixSeconds,
    /// Deadline hiệu lực tính một lần lúc khởi tạo:
    /// `initiated_at + safety_wait_secs` (checked).
    pub effective_at: UnixSeconds,
    pub safety_wait_secs: i64,
    /// Thiết bị khởi tạo; `None` chỉ ở đường khóa khôi phục trên máy
    /// lạ không thiết bị đăng ký.
    pub initiated_by_device: Option<DeviceId>,
    /// Phương thức khởi tạo: mật khẩu két hoặc khóa khôi phục, không
    /// bao giờ sinh trắc học ở biến thể mất email cũ.
    pub initiation_method: ReauthenticationMethod,
}

/// Trạng thái vòng đời đổi email: tối đa một lần chờ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EmailChangeState {
    Idle,
    PendingSafetyWait(PendingEmailChange),
}

/// Loại sự kiện đổi email cho nhật ký kiểm toán. Không mang địa chỉ
/// email/nội dung; chủ thể và mốc thời gian của bản ghi audit do tầng
/// gọi bổ sung trong cùng giao dịch.
/// Đích tiêu thụ là sổ nhật ký bảo mật cấp tài khoản
/// [`crate::account_audit_log::AccountAuditLog`]: tầng gọi mint khẳng
/// định append từ kết cục `Applied` phát hiệu ứng audit này trong
/// cùng giao dịch, actor/chủ thể/mốc của chính thao tác nguồn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailChangeAuditKind {
    ChangedWithOldEmailAccess,
    PendingChangeInitiatedWithoutOldEmailAccess,
    PendingChangeCancelled {
        channel: EmailChangeCancellationChannel,
    },
    PendingChangeCompleted,
}

/// Loại thông báo đổi email. Người nhận cụ thể (địa chỉ/thiết bị/tài
/// khoản phía còn lại) do outbox tầng gọi chốt tại thời điểm sự kiện.
/// Đích tiêu thụ giao push/email là sổ
/// [`crate::notification_delivery::NotificationDelivery`], mỗi
/// người nhận × kênh một bản ghi giao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailChangeNotificationKind {
    PendingChangeInitiated,
    PendingChangeCancelled,
    ChangeCompleted,
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao dịch/CAS
/// `generation`, theo đúng thứ tự phát ra. Enum đóng, không địa chỉ
/// email/PII/token. Không hiệu ứng nào hủy lời mời, thu hồi thiết
/// bị/passkey, đổi khóa/gói/kết nối cloud (phi-hiệu-ứng tường minh ở
/// doc module).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EmailChangeEffect {
    RecordAudit {
        kind: EmailChangeAuditKind,
    },
    /// Đặt chỗ danh tính đích trong chỉ mục duy nhất email chuẩn hóa
    /// cùng giao dịch khởi tạo chờ.
    ReserveNewEmailIdentity {
        to: EmailIdentityId,
    },
    /// Giải phóng đặt chỗ danh tính đích khi hủy chờ.
    ReleaseNewEmailReservation {
        to: EmailIdentityId,
    },
    /// Thay danh tính email hiện tại của tài khoản từ `from` sang
    /// `to` (đăng nhập/lời mời theo email cũ không còn được).
    ReplaceCurrentEmailIdentity {
        from: EmailIdentityId,
        to: EmailIdentityId,
    },
    /// Vô hiệu mọi phiên gắn danh tính email cũ; thiết bị tin cậy/
    /// passkey/khóa/gói không đổi.
    InvalidateSessionsBoundToOldEmailIdentity {
        from: EmailIdentityId,
    },
    NotifyOldEmailAddress {
        kind: EmailChangeNotificationKind,
    },
    NotifyNewEmailAddress {
        kind: EmailChangeNotificationKind,
    },
    NotifyAllTrustedDevices {
        kind: EmailChangeNotificationKind,
    },
    /// Thông báo phía còn lại trong mọi space email hiển thị đã đổi
    /// (AC-48); quyền/nội dung/khóa space không đổi.
    NotifySpaceCounterpartsEmailDisplayChanged {
        to: EmailIdentityId,
    },
}

/// Kết cục một chuyển vòng đời đổi email. Biến thể `Already*` là thử
/// lại đúng thao tác cuối: không hiệu ứng mới, không tăng
/// `generation`, chỉ nhận sau kiểm ảnh chụp + bằng chứng tươi.
#[derive(Clone, PartialEq, Eq)]
pub enum EmailChangeOutcome {
    Applied { effects: Vec<EmailChangeEffect> },
    PendingInitiated { effects: Vec<EmailChangeEffect> },
    PendingCancelled { effects: Vec<EmailChangeEffect> },
    PendingCompleted { effects: Vec<EmailChangeEffect> },
    AlreadyApplied,
    AlreadyPending,
    AlreadyCancelled,
    AlreadyCompleted,
}

/// Fingerprint đóng của thao tác cuối đã ghi, cho thử lại/xung đột.
/// Biến thể mã hóa cả loại thao tác lẫn biến thể đổi email.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EmailChangeOperationFingerprint {
    ApplyWithOldEmailAccess {
        device_id: Option<DeviceId>,
        method: ReauthenticationMethod,
        from: EmailIdentityId,
        to: EmailIdentityId,
    },
    InitiateWithoutOldEmailAccess {
        device_id: Option<DeviceId>,
        method: ReauthenticationMethod,
        from: EmailIdentityId,
        to: EmailIdentityId,
        change_id: EmailChangeId,
        effective_at: UnixSeconds,
    },
    CancelPending {
        change_id: EmailChangeId,
        channel: EmailChangeCancellationChannel,
        device_id: Option<DeviceId>,
        from: EmailIdentityId,
        to: EmailIdentityId,
    },
    CompletePending {
        change_id: EmailChangeId,
        from: EmailIdentityId,
        to: EmailIdentityId,
    },
}

/// Kết cục đã ghi của thao tác cuối, phải khớp loại fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailChangeRecordedOutcome {
    Applied,
    PendingInitiated,
    PendingCancelled,
    PendingCompleted,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó. Tầng
/// gọi vẫn khử trùng lặp định danh vĩnh viễn (A-B-A).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EmailChangeLastOperation {
    pub id: EmailChangeOperationId,
    pub fingerprint: EmailChangeOperationFingerprint,
    pub outcome: EmailChangeRecordedOutcome,
    pub recorded_at: UnixSeconds,
    /// Danh tính email hiện tại sau thao tác (khởi tạo/hủy: vẫn email
    /// cũ; áp dụng/hoàn tất: email mới).
    pub resulting_current_email: EmailIdentityId,
}

/// Lỗi vòng đời đổi email phía server. Phân biệt lý do cho nội bộ; ra
/// ngoài chỉ [`EmailChangeError::public_code`] generic duy nhất và
/// `Display`/`Debug` đã che, cấm đưa ra API hay log — nhất là không
/// lộ email đích có tồn tại/thuộc tài khoản khác hay trạng thái chờ.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum EmailChangeError {
    #[error("email change not available")]
    InvalidPolicy,
    #[error("email change not available")]
    ClockRollback,
    #[error("email change not available")]
    OperationConflict,
    #[error("email change not available")]
    SnapshotMismatch,
    #[error("email change not available")]
    AccountNotActive,
    #[error("email change not available")]
    AccountStateUnknown,
    /// Tài khoản đang khóa phòng thủ: áp dụng/khởi tạo/hoàn tất
    /// đổi email bị đóng băng, chỉ hủy lần chờ đi được.
    #[error("email change not available")]
    AccountRestricted,
    #[error("email change not available")]
    PendingChangeAlreadyExists,
    #[error("email change not available")]
    NoPendingChange,
    #[error("email change not available")]
    StaleChangeId,
    #[error("email change not available")]
    EmailUnavailable,
    #[error("email change not available")]
    EmailAvailabilityUnknown,
    #[error("email change not available")]
    SameEmailIdentity,
    #[error("email change not available")]
    GrantMismatch,
    #[error("email change not available")]
    ObligationsMismatch,
    #[error("email change not available")]
    GrantMethodNotAllowed,
    #[error("email change not available")]
    GrantOutsideValidityWindow,
    #[error("email change not available")]
    AssertionMismatch,
    #[error("email change not available")]
    AssertionWindowTooLong,
    #[error("email change not available")]
    AssertionOutsideValidityWindow,
    /// Kênh hủy thiết bị tin cậy không đủ tin cậy/phiên (chưa tin
    /// cậy/thu hồi/`Unknown`, phiên chỉ-OTP/chỉ-passkey/`Unknown`).
    #[error("email change not available")]
    CancellationNotAllowed,
    #[error("email change not available")]
    SafetyWaitNotElapsed,
    /// Khởi tạo lại trong cooldown 24 giờ sau hủy lần chờ
    /// (CTO-EMAIL-01 mục 5), cả hai đường còn/mất email cũ. Nội bộ
    /// phân biệt được; ra ngoài generic, không kèm `retry-after`.
    #[error("email change not available")]
    ReinitiationCooldown,
    /// Đã đủ 3 lần khởi tạo thành công trong cửa sổ trượt 30 ngày
    /// (CTO-EMAIL-01 mục 5), tính chung hai đường. Nội bộ phân biệt
    /// được; ra ngoài generic, không kèm số đếm/`retry-after`.
    #[error("email change not available")]
    InitiationRateLimited,
    #[error("email change not available")]
    Overflow,
    #[error("email change not available")]
    InvalidRecord,
}

impl EmailChangeError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi biến thể để không lộ lý do.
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
    EmailChangeSnapshot,
    VerifiedEmailOtpAssertion,
    VerifiedOldEmailCancellationAssertion,
    VerifiedTrustedDeviceCancellationAssertion,
    EmailChangeCancellationEvidence,
    PendingEmailChange,
    EmailChangeState,
    EmailChangeEffect,
    EmailChangeOutcome,
    EmailChangeOperationFingerprint,
    EmailChangeLastOperation,
    EmailChangeError,
    AccountEmailChangeRecord,
    ExpectedEmailChangeBinding,
);

/// Mốc hết cooldown khởi tạo lại sau hủy (CTO-EMAIL-01 mục 5):
/// `now` nhỏ hơn mốc này bị chặn, đúng mốc này qua được. Tính
/// `i128` không tràn ở cực trị. Dùng chung cổng khởi tạo và bất
/// biến rehydrate để hai phía không trôi lệch biên.
fn reinitiation_cooldown_until(cancelled_at: UnixSeconds) -> i128 {
    i128::from(cancelled_at.get())
        + i128::from(crate::cto_policy::EMAIL_CHANGE_REINITIATION_COOLDOWN_SECS)
}

/// Sàn loại trừ của cửa sổ trần khởi tạo nửa mở
/// `(mốc - 30 ngày, mốc]`: mốc khởi tạo đúng bằng sàn (đúng 30
/// ngày tuổi) hết tính, lớn hơn sàn còn tính. Tính `i128` không
/// tràn ở cực trị. Dùng chung cổng trần, prune khi khởi tạo thành
/// công và bất biến rehydrate.
fn initiation_window_floor(at: UnixSeconds) -> i128 {
    i128::from(at.get()) - i128::from(crate::cto_policy::EMAIL_CHANGE_INITIATION_WINDOW_SECS)
}

/// Trần khởi tạo thành công mỗi cửa sổ dạng `usize` để so với độ
/// dài lịch sử/số đếm trong cửa sổ.
fn max_initiations_per_window() -> usize {
    usize::try_from(crate::cto_policy::EMAIL_CHANGE_MAX_INITIATIONS_PER_WINDOW)
        .unwrap_or(usize::MAX)
}

/// Neo độ dài `initiation_history` vào `generation` khi dựng lại,
/// chỉ để từ chối sửa riêng lịch sử đưa độ dài ra ngoài biên
/// [sàn, trần] suy từ `generation` dưới đây. Trong biên đó, cắt
/// lịch sử vẫn có thể reset trần 3 lần/30 ngày và phồng lịch sử
/// vẫn có thể DoS khóa đường đổi email (residual ở cuối doc này
/// và doc module) — helper không chứng thực lịch sử thật. Đặt
/// `T = generation - 1` là tổng số chuyển thành công, `I` là tổng
/// số khởi tạo thành công (áp dụng + khởi tạo chờ), `N = T - I` là
/// số hủy/hoàn tất. Mỗi hủy/hoàn tất khớp đúng một khởi tạo chờ
/// trước đó nên `N <= I`, và lịch sử sau prune không bao giờ dài
/// hơn `I`:
///
/// - **Trần mọi tuổi**: `history_len <= T`, trừ 1 khi thao tác cuối
///   là hủy/hoàn tất (chuyển cuối đó không phải khởi tạo nên
///   `N >= 1`), và cũng trừ 1 khi thao tác cuối là áp dụng/khởi
///   tạo chờ mà `last_cancelled_at` có mặt (đã từng hủy nên vẫn
///   `N >= 1` dù chuyển cuối là khởi tạo).
/// - **Sàn khi chưa prune được** (`young`: mốc khởi tạo cuối trừ
///   `created_at` nhỏ hơn cửa sổ 30 ngày — mọi khởi tạo đều sau
///   `created_at` nên không mốc nào từng bị prune, kéo theo
///   `history_len == I`): thao tác cuối áp dụng/khởi tạo chờ thì
///   `I >= ceil((T + 1) / 2)` (khởi tạo cuối không có hủy/hoàn tất
///   khớp nó nên `N <= I - 1`), hủy/hoàn tất thì
///   `I >= ceil(T / 2)` (`N <= I`).
///
/// Trong biên, kể cả tài khoản trẻ có sàn, một độ dài khác vẫn có
/// thể là lịch sử thật khác nên không phân biệt được bằng chính
/// bản ghi: khi biên cho phép, cắt 3 -> 2 mở đường khởi tạo thứ 4
/// trong 30 ngày, phồng 2 -> 3 giả lập đã chạm trần (DoS). Helper
/// cũng không xét mốc thời gian, nên dịch mốc thỏa các bất biến ở
/// `rehydrate` cũng qua. Tài khoản già hơn cửa sổ còn không có
/// sàn: prune thật có thể đã cắt lịch sử xuống bất kỳ độ dài nào
/// trong trần. Neo này chỉ chặn sửa ngoài biên; đóng residual cần
/// neo ngoài bản ghi ở G1 (doc module). `last_is_initiation` là
/// `None` khi chưa thao tác nào (lịch sử phải rỗng, kiểm riêng ở
/// `rehydrate`).
fn history_anchored_to_generation(
    generation: u64,
    history_len: usize,
    last_is_initiation: Option<bool>,
    last_cancelled_present: bool,
    young: bool,
) -> bool {
    let transitions = generation.saturating_sub(1);
    let history_len = u64::try_from(history_len).unwrap_or(u64::MAX);
    let ceiling_sub = match last_is_initiation {
        Some(false) => 1,
        Some(true) if last_cancelled_present => 1,
        _ => 0,
    };
    if history_len > transitions.saturating_sub(ceiling_sub) {
        return false;
    }
    if young {
        let floor = match last_is_initiation {
            // ceil((T + 1) / 2) == T / 2 + 1 với mọi T >= 0.
            Some(true) => transitions / 2 + 1,
            // ceil(T / 2).
            Some(false) => transitions / 2 + transitions % 2,
            None => 0,
        };
        if history_len < floor {
            return false;
        }
    }
    true
}

/// Phương thức/thiết bị nhất quán với biến thể đổi email, kiểm lại ở
/// aggregate kể cả grant đã qua cổng §4.4 (defense-in-depth: cổng thật
/// không mint grant không nhất quán, nhưng aggregate không tin grant
/// mù quáng nếu bảng yêu cầu hai phía trôi lệch; không có constructor
/// grant test-only để dựng grant sai): còn email cũ đòi thiết bị
/// tin cậy (thiết bị có mặt) + mật khẩu két/sinh trắc học; mất email
/// cũ đòi mật khẩu két trên thiết bị có mặt hoặc khóa khôi phục
/// (thiết bị tùy chọn), sinh trắc học bị từ chối. Độ tin cậy thật của
/// thiết bị do cổng §4.4/server suy, aggregate chỉ kiểm tính nhất
/// quán trình bày được.
const fn method_device_consistent(
    variant: EmailChangeVariant,
    method: ReauthenticationMethod,
    device_id: Option<DeviceId>,
) -> bool {
    match (variant, method, device_id) {
        (
            EmailChangeVariant::WithOldEmailAccess,
            ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet,
            Some(_),
        )
        | (
            EmailChangeVariant::WithoutOldEmailAccess,
            ReauthenticationMethod::VaultPassword,
            Some(_),
        )
        | (EmailChangeVariant::WithoutOldEmailAccess, ReauthenticationMethod::RecoveryKey, _) => {
            true
        }
        (
            EmailChangeVariant::WithOldEmailAccess,
            ReauthenticationMethod::RecoveryKey | ReauthenticationMethod::Unknown,
            _,
        )
        | (
            EmailChangeVariant::WithOldEmailAccess,
            ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet,
            None,
        )
        | (
            EmailChangeVariant::WithoutOldEmailAccess,
            ReauthenticationMethod::VaultPassword,
            None,
        )
        | (
            EmailChangeVariant::WithoutOldEmailAccess,
            ReauthenticationMethod::BiometricCurrentSet | ReauthenticationMethod::Unknown,
            _,
        ) => false,
    }
}

/// Grant trình lại có khớp fingerprint thao tác cuối đã ghi trên các
/// trục grant mang được hay không: thiết bị + phương thức + action
/// `ChangeEmail` đúng biến thể/cặp danh tính. Dùng chung cho nhận
/// diện thử lại áp dụng và khởi tạo (trục còn lại của từng loại —
/// đích trình lại, `change_id`, deadline ứng viên — kiểm tại chỗ gọi,
/// vẫn trong cùng điều kiện nhận diện trước mọi kiểm bằng chứng).
fn grant_matches_recorded(
    grant: &SensitiveActionGrant,
    variant: EmailChangeVariant,
    from: EmailIdentityId,
    to: EmailIdentityId,
    device_id: Option<DeviceId>,
    method: ReauthenticationMethod,
) -> bool {
    grant.device_id() == device_id
        && grant.method() == method
        && grant.action()
            == SensitiveAction::ChangeEmail {
                variant,
                current_email: from,
                new_email: to,
            }
}

/// Chuỗi hiệu ứng khi email mới thành hiện tại, dùng chung cho áp
/// dụng ngay và hoàn tất chờ: audit, thay danh tính, vô hiệu phiên
/// gắn danh tính cũ, thông báo email cũ/mới, phía còn lại trong
/// space. Chỉ hoàn tất chờ thông báo thêm mọi thiết bị tin cậy (đặt
/// trước thông báo phía còn lại, đúng thứ tự đóng ở doc module).
fn change_completed_effects(
    audit_kind: EmailChangeAuditKind,
    from: EmailIdentityId,
    to: EmailIdentityId,
    notify_all_trusted_devices: bool,
) -> Vec<EmailChangeEffect> {
    let mut effects = vec![
        EmailChangeEffect::RecordAudit { kind: audit_kind },
        EmailChangeEffect::ReplaceCurrentEmailIdentity { from, to },
        EmailChangeEffect::InvalidateSessionsBoundToOldEmailIdentity { from },
        EmailChangeEffect::NotifyOldEmailAddress {
            kind: EmailChangeNotificationKind::ChangeCompleted,
        },
        EmailChangeEffect::NotifyNewEmailAddress {
            kind: EmailChangeNotificationKind::ChangeCompleted,
        },
    ];
    if notify_all_trusted_devices {
        effects.push(EmailChangeEffect::NotifyAllTrustedDevices {
            kind: EmailChangeNotificationKind::ChangeCompleted,
        });
    }
    effects.push(EmailChangeEffect::NotifySpaceCounterpartsEmailDisplayChanged { to });
    effects
}

/// Aggregate vòng đời đổi email của một tài khoản. Không `Clone`,
/// không `Default`: dựng khi tạo tài khoản
/// ([`AccountEmailChange::create`]) hoặc
/// `AccountEmailChange::rehydrate` từ bản ghi CSDL trong giao dịch
/// của thao tác. `Debug` chỉ lộ tên kiểu + `generation`, không lộ
/// định danh. Không chứa địa chỉ email/PII.
pub struct AccountEmailChange {
    account_id: AccountId,
    current_email: EmailIdentityId,
    generation: u64,
    created_at: UnixSeconds,
    last_event_at: UnixSeconds,
    state: EmailChangeState,
    last_operation: Option<EmailChangeLastOperation>,
    /// Mốc khởi tạo thành công gần nhất (cả hai đường), đơn điệu
    /// không giảm, tối đa
    /// [`crate::cto_policy::EMAIL_CHANGE_MAX_INITIATIONS_PER_WINDOW`]
    /// mốc; prune mốc hết cửa sổ 30 ngày chỉ khi khởi tạo thành
    /// công. Nguồn đếm trần CTO-EMAIL-01 mục 5.
    initiation_history: Vec<UnixSeconds>,
    /// Mốc hủy lần chờ gần nhất, `None` nếu chưa từng hủy; nguồn
    /// cooldown khởi tạo lại 24 giờ. Không xóa khi khởi tạo lại
    /// thành công sau cooldown (mốc cũ tự hết hiệu lực theo thời
    /// gian), chỉ ghi đè khi hủy lần chờ tiếp theo.
    last_cancelled_at: Option<UnixSeconds>,
}

impl fmt::Debug for AccountEmailChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountEmailChange")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: suy từ hàng tài
/// khoản hiện tại trong CSDL, không lấy từ chính bản ghi hay request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedEmailChangeBinding {
    pub account_id: AccountId,
    pub current_email: EmailIdentityId,
    pub generation: u64,
}

impl AccountEmailChange {
    /// Dựng aggregate cho tài khoản mới: `generation = 1`, `Idle`,
    /// chưa thao tác nào. Không tự cấp quyền tạo tài khoản: tầng gọi
    /// tạo tài khoản qua kế hoạch genesis
    /// [`crate::account_creation::plan_account_creation`] + đặt chỗ
    /// danh tính email đầu tiên trong chỉ mục duy nhất + bản ghi này
    /// trong một giao dịch nguyên tử.
    #[must_use]
    pub const fn create(
        account_id: AccountId,
        current_email: EmailIdentityId,
        now: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            current_email,
            generation: 1,
            created_at: now,
            last_event_at: now,
            state: EmailChangeState::Idle,
            last_operation: None,
            initiation_history: Vec::new(),
            last_cancelled_at: None,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Danh tính email hiện tại (không phải địa chỉ). Trong chờ an
    /// toàn vẫn là email cũ.
    #[must_use]
    pub const fn current_email_identity(&self) -> EmailIdentityId {
        self.current_email
    }

    /// Phiên bản bản ghi cho CAS: khởi đầu 1, tăng checked mỗi chuyển
    /// thành công, không tăng khi thử lại/từ chối.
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

    /// Lần đổi đang chờ an toàn nếu có, không PII.
    #[must_use]
    pub const fn pending_change(&self) -> Option<PendingEmailChange> {
        match self.state {
            EmailChangeState::Idle => None,
            EmailChangeState::PendingSafetyWait(pending) => Some(pending),
        }
    }

    /// Hạn chế tài khoản suy thuần từ trạng thái, kèm trục thiết bị
    /// khởi tạo exact `pending.initiated_by_device`
    /// (`Known(None)` = khóa khôi phục máy lạ): đang chờ đổi email
    /// mất email cũ thì cổng §4.4 chặn theo trục đó, ngược lại không
    /// hạn chế. Tầng gọi trình đúng giá trị này — suy từ aggregate
    /// trong cùng giao dịch, cấm chép từ request — trên ảnh chụp
    /// mọi thao tác nhạy cảm trong chờ; ảnh chụp lệch trục là
    /// `SnapshotMismatch`.
    #[must_use]
    pub const fn restriction(&self) -> AccountRestriction {
        match self.state {
            EmailChangeState::Idle => AccountRestriction::None,
            EmailChangeState::PendingSafetyWait(pending) => {
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Known(pending.initiated_by_device),
                }
            }
        }
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<EmailChangeLastOperation> {
        self.last_operation
    }

    /// Mốc khởi tạo đổi email thành công gần nhất (cả hai đường),
    /// đơn điệu không giảm, tối đa 3 mốc — nguồn đếm trần 3
    /// lần/30 ngày CTO-EMAIL-01 mục 5. Chỉ để tầng gọi lưu/khôi
    /// phục cùng bản ghi; cấm trả ra API (lộ nhịp đổi email).
    #[must_use]
    pub fn initiation_history(&self) -> &[UnixSeconds] {
        &self.initiation_history
    }

    /// Mốc hủy lần chờ gần nhất nếu có — nguồn cooldown khởi tạo
    /// lại 24 giờ. Chỉ để tầng gọi lưu/khôi phục cùng bản ghi; cấm
    /// trả ra API/`retry-after` suy từ mốc này.
    #[must_use]
    pub const fn last_cancelled_at(&self) -> Option<UnixSeconds> {
        self.last_cancelled_at
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), EmailChangeError> {
        if now < self.last_event_at {
            return Err(EmailChangeError::ClockRollback);
        }
        Ok(())
    }

    /// Bước ảnh chụp: tài khoản khớp + `Active` (`Unknown`
    /// fail-closed), email hiện tại khớp aggregate, hạn chế khớp hạn
    /// chế suy từ trạng thái.
    fn check_snapshot(&self, snapshot: &EmailChangeSnapshot) -> Result<(), EmailChangeError> {
        // Trục kép khóa phòng thủ: `Locked { pending: Some(i) }`
        // tương đương trục chờ `Pending { i }` của aggregate này,
        // `Locked { pending: None }` tương đương `None`; lệch
        // trục chờ vẫn là ảnh chụp hỏng. Trục khóa xét riêng ở
        // từng đường (hủy đi được, còn lại đóng băng).
        let restriction_matches = match (snapshot.restriction, self.restriction()) {
            (presented, own) if presented == own => true,
            (
                AccountRestriction::Locked {
                    pending_email_change_initiator: Some(initiator),
                },
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: own_initiator,
                },
            ) => initiator == own_initiator,
            (
                AccountRestriction::Locked {
                    pending_email_change_initiator: None,
                },
                AccountRestriction::None,
            ) => true,
            _ => false,
        };
        if snapshot.account_id != self.account_id
            || snapshot.current_email != self.current_email
            || !restriction_matches
        {
            return Err(EmailChangeError::SnapshotMismatch);
        }
        match snapshot.account_state {
            AccountState::Active => Ok(()),
            AccountState::Inactive => Err(EmailChangeError::AccountNotActive),
            AccountState::Unknown => Err(EmailChangeError::AccountStateUnknown),
        }
    }

    /// Đóng băng khi khóa phòng thủ: đường không phải hủy lần chờ
    /// (áp dụng/khởi tạo/hoàn tất) bị chặn khi ảnh chụp mang trục
    /// khóa; thử lại exact thao tác cuối không gọi hàm này.
    fn check_not_locked(snapshot: &EmailChangeSnapshot) -> Result<(), EmailChangeError> {
        if matches!(snapshot.restriction, AccountRestriction::Locked { .. }) {
            return Err(EmailChangeError::AccountRestricted);
        }
        Ok(())
    }

    fn check_availability(availability: EmailIdentityAvailability) -> Result<(), EmailChangeError> {
        match availability {
            EmailIdentityAvailability::Available => Ok(()),
            EmailIdentityAvailability::Unavailable => Err(EmailChangeError::EmailUnavailable),
            EmailIdentityAvailability::Unknown => Err(EmailChangeError::EmailAvailabilityUnknown),
        }
    }

    /// Bước grant §4.4, kiểm lại toàn bộ ở aggregate
    /// (defense-in-depth, không tin grant mù quáng kể cả grant đã qua
    /// cổng thật): gắn kết tài khoản/biến thể/cặp danh tính/UUID thao
    /// tác và cờ thử lại đang chờ đúng `expect_pending_retry` (thử lại
    /// khởi tạo `true`; khởi tạo mới, áp dụng mới và thử lại áp dụng
    /// `false`) ngay ở bước gắn kết đầu tiên — lệch bất kỳ trục nào,
    /// kể cả lệch cờ, là `GrantMismatch` — rồi nghĩa vụ đúng tập đóng
    /// của bảng duy nhất phía cổng
    /// ([`crate::sensitive_action::email_change_obligations`]),
    /// phương thức/thiết bị nhất quán biến thể, cửa sổ chứa `now` và
    /// không quan sát trước mốc sự kiện cuối. Phương thức/thiết bị
    /// kiểm lại phòng bảng yêu cầu của cổng và aggregate trôi lệch;
    /// không có constructor grant test-only.
    #[allow(clippy::too_many_arguments)]
    fn check_grant(
        &self,
        grant: &SensitiveActionGrant,
        operation_id: EmailChangeOperationId,
        variant: EmailChangeVariant,
        from: EmailIdentityId,
        to: EmailIdentityId,
        expect_pending_retry: bool,
        now: UnixSeconds,
    ) -> Result<(), EmailChangeError> {
        if grant.account_id() != self.account_id
            || grant.action()
                != (SensitiveAction::ChangeEmail {
                    variant,
                    current_email: from,
                    new_email: to,
                })
            || grant.operation_id().as_uuid() != operation_id.as_uuid()
            || grant.is_pending_email_change_retry() != expect_pending_retry
        {
            return Err(EmailChangeError::GrantMismatch);
        }
        if grant.obligations() != email_change_obligations(variant) {
            return Err(EmailChangeError::ObligationsMismatch);
        }
        if !method_device_consistent(variant, grant.method(), grant.device_id()) {
            return Err(EmailChangeError::GrantMethodNotAllowed);
        }
        if grant.observed_at() < self.last_event_at
            || !(grant.observed_at() <= now && now < grant.valid_until())
        {
            return Err(EmailChangeError::GrantOutsideValidityWindow);
        }
        Ok(())
    }

    /// Cửa sổ khẳng định OTP/hủy: độ dài checked không vượt trần
    /// chính sách, chứa `now` (`observed_at <= now < valid_until`,
    /// kéo theo `valid_until > observed_at`), không quan sát trước
    /// mốc sự kiện cuối.
    fn check_assertion_window(
        &self,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        policy: EmailChangePolicy,
        now: UnixSeconds,
    ) -> Result<(), EmailChangeError> {
        match valid_until.get().checked_sub(observed_at.get()) {
            Some(window) if window <= policy.max_otp_assertion_window_secs => {}
            Some(_) | None => return Err(EmailChangeError::AssertionWindowTooLong),
        }
        if observed_at < self.last_event_at || !(observed_at <= now && now < valid_until) {
            return Err(EmailChangeError::AssertionOutsideValidityWindow);
        }
        Ok(())
    }

    /// Bước khẳng định OTP: gắn kết exact tài khoản/thao tác/mục
    /// đích/danh tính, rồi cửa sổ.
    #[allow(clippy::too_many_arguments)]
    fn check_otp_assertion(
        &self,
        assertion: &VerifiedEmailOtpAssertion,
        operation_id: EmailChangeOperationId,
        purpose: EmailOtpPurpose,
        email_identity: EmailIdentityId,
        policy: EmailChangePolicy,
        now: UnixSeconds,
    ) -> Result<(), EmailChangeError> {
        if assertion.account_id != self.account_id
            || assertion.operation_id != operation_id
            || assertion.purpose != purpose
            || assertion.email_identity != email_identity
        {
            return Err(EmailChangeError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)
    }

    /// Ghi kết cục một chuyển đã qua mọi cổng. Chỉ gọi sau khi mọi
    /// kiểm tra/overflow đã xong để từ chối không đổi trạng thái.
    fn record_operation(
        &mut self,
        generation: u64,
        operation_id: EmailChangeOperationId,
        fingerprint: EmailChangeOperationFingerprint,
        outcome: EmailChangeRecordedOutcome,
        resulting_current_email: EmailIdentityId,
        now: UnixSeconds,
    ) {
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = Some(EmailChangeLastOperation {
            id: operation_id,
            fingerprint,
            outcome,
            recorded_at: now,
            resulting_current_email,
        });
    }

    fn next_generation(&self) -> Result<u64, EmailChangeError> {
        self.generation
            .checked_add(1)
            .ok_or(EmailChangeError::Overflow)
    }

    /// Cổng cooldown + trần khởi tạo CTO-EMAIL-01 mục 5, chung hai
    /// đường khởi tạo: cooldown 24 giờ sau hủy xét trước (đúng
    /// `last_cancelled_at + 86_400` qua được), rồi trần 3 mốc
    /// trong cửa sổ trượt nửa mở `(now - 2_592_000, now]` (mốc
    /// đúng 30 ngày tuổi hết tính). Chỉ đọc, không prune ở đây —
    /// prune chỉ khi khởi tạo thành công
    /// ([`AccountEmailChange::record_initiation`]). Tính `i128`
    /// không tràn ở cực trị. Gọi sau nhận diện thử lại, ảnh
    /// chụp/`Locked`/trạng thái, khả dụng, chính sách, grant,
    /// khẳng định OTP và đích khác email hiện tại, trước mọi
    /// mutation: từ chối ở đây không đổi trạng thái/`generation`/
    /// lịch sử và không lộ `retry-after` ra ngoài.
    fn check_reinitiation_limits(&self, now: UnixSeconds) -> Result<(), EmailChangeError> {
        let floor = initiation_window_floor(now);
        let now = i128::from(now.get());
        if let Some(cancelled_at) = self.last_cancelled_at
            && now < reinitiation_cooldown_until(cancelled_at)
        {
            return Err(EmailChangeError::ReinitiationCooldown);
        }
        let in_window = self
            .initiation_history
            .iter()
            .filter(|at| {
                let at = i128::from(at.get());
                at > floor && at <= now
            })
            .count();
        if in_window >= max_initiations_per_window() {
            return Err(EmailChangeError::InitiationRateLimited);
        }
        Ok(())
    }

    /// Ghi mốc một khởi tạo vừa thành công (cả hai đường): prune
    /// mốc `<= now - 2_592_000` rồi thêm `now`. Chỉ gọi sau khi
    /// mọi cổng (gồm cooldown/trần và tràn `generation`) đã qua;
    /// cổng trần bảo đảm sau ghi lịch sử tối đa 3 mốc. Thử lại
    /// exact/từ chối/hủy/hoàn tất không gọi hàm này.
    fn record_initiation(&mut self, now: UnixSeconds) {
        let floor = initiation_window_floor(now);
        self.initiation_history
            .retain(|at| i128::from(at.get()) > floor);
        self.initiation_history.push(now);
    }

    /// Đổi email còn truy cập email cũ, hiệu lực ngay (FR-02b,
    /// AC-46): chỉ từ `Idle`, grant §4.4 `WithOldEmailAccess` gắn cặp
    /// danh tính hiện tại/đích + khẳng định OTP email cũ **và** email
    /// mới + danh tính đích khả dụng. Thành công thay email hiện tại
    /// và phát hiệu ứng đóng theo thứ tự ở doc module; thử lại đúng
    /// thao tác cuối nhận `AlreadyApplied` sau kiểm ảnh chụp + grant/
    /// khẳng định tươi (grant thử lại vẫn gắn cặp từ/tới gốc). Cả áp
    /// dụng mới lẫn thử lại áp dụng đều đòi grant đường thường cờ thử
    /// lại đang chờ `false`: sau áp dụng aggregate `Idle`/hạn chế
    /// `None` nên thử lại mint đường thường, không cần đường thử lại
    /// riêng của khởi tạo đang chờ (bất đối xứng có chủ đích); grant
    /// cờ `true` trình vào đây là `GrantMismatch`. Áp dụng mới là
    /// một lần khởi tạo cho cooldown sau hủy + trần 3 lần/30 ngày
    /// CTO-EMAIL-01 mục 5 (xét sau bằng chứng tươi, trước
    /// mutation; thử lại exact không bị chặn ngược, không ghi mốc
    /// mới).
    ///
    /// # Errors
    ///
    /// [`EmailChangeError`] phân biệt lý do cho phía server theo thứ
    /// tự kiểm ở doc module; ra ngoài chỉ trả
    /// [`EmailChangeError::public_code`] generic.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_with_old_email_access(
        &mut self,
        operation_id: EmailChangeOperationId,
        new_email: EmailIdentityId,
        snapshot: &EmailChangeSnapshot,
        availability: EmailIdentityAvailability,
        grant: SensitiveActionGrant,
        old_email_otp: VerifiedEmailOtpAssertion,
        new_email_otp: VerifiedEmailOtpAssertion,
        policy: EmailChangePolicy,
        now: UnixSeconds,
    ) -> Result<EmailChangeOutcome, EmailChangeError> {
        self.check_clock(now)?;
        // Thử lại/xung đột trước kiểm bằng chứng: fingerprint ứng
        // viên từ grant + đích trình lại.
        let retry_from = match self.last_operation {
            Some(last) if last.id == operation_id => match last.fingerprint {
                EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                    device_id,
                    method,
                    from,
                    to,
                } if grant_matches_recorded(
                    &grant,
                    EmailChangeVariant::WithOldEmailAccess,
                    from,
                    to,
                    device_id,
                    method,
                ) && new_email == to =>
                {
                    Some(from)
                }
                _ => return Err(EmailChangeError::OperationConflict),
            },
            _ => None,
        };
        self.check_snapshot(snapshot)?;
        if retry_from.is_none() {
            Self::check_not_locked(snapshot)?;
        }
        match (retry_from, self.state) {
            (Some(_), EmailChangeState::Idle) | (None, EmailChangeState::Idle) => {}
            (Some(_), EmailChangeState::PendingSafetyWait(_)) => {
                return Err(EmailChangeError::SnapshotMismatch);
            }
            (None, EmailChangeState::PendingSafetyWait(_)) => {
                return Err(EmailChangeError::PendingChangeAlreadyExists);
            }
        }
        Self::check_availability(availability)?;
        policy.validate()?;
        let from = retry_from.unwrap_or(self.current_email);
        // Áp dụng mới và thử lại áp dụng đều grant đường thường.
        self.check_grant(
            &grant,
            operation_id,
            EmailChangeVariant::WithOldEmailAccess,
            from,
            new_email,
            false,
            now,
        )?;
        self.check_otp_assertion(
            &old_email_otp,
            operation_id,
            EmailOtpPurpose::OldEmailForChange,
            from,
            policy,
            now,
        )?;
        self.check_otp_assertion(
            &new_email_otp,
            operation_id,
            EmailOtpPurpose::NewEmailForChange,
            new_email,
            policy,
            now,
        )?;
        if retry_from.is_some() {
            return Ok(EmailChangeOutcome::AlreadyApplied);
        }
        if new_email == self.current_email {
            return Err(EmailChangeError::SameEmailIdentity);
        }
        // Cooldown sau hủy + trần 3 lần/30 ngày: sau thử lại/ảnh
        // chụp/Locked/trạng thái/bằng chứng, trước mutation.
        self.check_reinitiation_limits(now)?;
        let generation = self.next_generation()?;
        let effects = change_completed_effects(
            EmailChangeAuditKind::ChangedWithOldEmailAccess,
            from,
            new_email,
            false,
        );
        self.current_email = new_email;
        self.record_initiation(now);
        self.record_operation(
            generation,
            operation_id,
            EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                device_id: grant.device_id(),
                method: grant.method(),
                from,
                to: new_email,
            },
            EmailChangeRecordedOutcome::Applied,
            new_email,
            now,
        );
        Ok(EmailChangeOutcome::Applied { effects })
    }

    /// Khởi tạo đổi email mất email cũ vào chờ an toàn (FR-02b,
    /// AC-47): chỉ từ `Idle`, grant §4.4 `WithoutOldEmailAccess` (mật
    /// khẩu két trên thiết bị tin cậy hoặc khóa khôi phục; sinh trắc
    /// học bị từ chối) gắn cặp danh tính + khẳng định OTP email mới +
    /// danh tính đích khả dụng + chính sách. Deadline hiệu lực tính
    /// một lần tại đây và lưu bản ghi; email hiện tại chưa đổi, hạn
    /// chế chờ suy từ trạng thái. Đang chờ thì áp dụng/khởi tạo lần
    /// hai đều bị chặn. Khởi tạo mới đòi grant đường thường cờ thử lại
    /// `false`. Thử lại đúng thao tác cuối đang chờ nhận
    /// `AlreadyPending` sau kiểm tươi, chỉ với grant đường thử lại
    /// riêng cờ `true` (binding suy từ bản ghi
    /// `last_operation`/`pending_change` cùng giao dịch, không chép
    /// request, chỉ gọi đường thử lại sau khi sổ + bản ghi nhận diện
    /// exact; grant đường thường trình cho thử lại là
    /// `GrantMismatch`, grant cờ `true` trình cho khởi tạo mới cũng
    /// vậy). Chính sách thử lại trình `safety_wait_secs` bằng đúng
    /// `pending_change().safety_wait_secs` gốc và trần OTP hiện hành
    /// lúc thử lại. Khởi tạo mới chịu cooldown sau hủy + trần 3
    /// lần/30 ngày CTO-EMAIL-01 mục 5 như đường còn email cũ (xét
    /// sau bằng chứng tươi, trước mutation; thử lại exact trong
    /// cooldown vẫn nhận `AlreadyPending`, không ghi mốc mới).
    ///
    /// # Errors
    ///
    /// Như [`AccountEmailChange::apply_with_old_email_access`].
    #[allow(clippy::too_many_arguments)]
    pub fn initiate_without_old_email_access(
        &mut self,
        operation_id: EmailChangeOperationId,
        change_id: EmailChangeId,
        new_email: EmailIdentityId,
        snapshot: &EmailChangeSnapshot,
        availability: EmailIdentityAvailability,
        grant: SensitiveActionGrant,
        new_email_otp: VerifiedEmailOtpAssertion,
        policy: EmailChangePolicy,
        now: UnixSeconds,
    ) -> Result<EmailChangeOutcome, EmailChangeError> {
        self.check_clock(now)?;
        // `effective_at` ứng viên của thử lại suy từ mốc ghi gốc +
        // thời gian chờ trình lại: đổi thời gian chờ là xung đột.
        let is_retry = match self.last_operation {
            Some(last) if last.id == operation_id => match last.fingerprint {
                EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                    device_id,
                    method,
                    from,
                    to,
                    change_id: recorded_change_id,
                    effective_at,
                } if grant_matches_recorded(
                    &grant,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    from,
                    to,
                    device_id,
                    method,
                ) && new_email == to
                    && change_id == recorded_change_id
                    && last.recorded_at.get().checked_add(policy.safety_wait_secs)
                        == Some(effective_at.get()) =>
                {
                    true
                }
                _ => return Err(EmailChangeError::OperationConflict),
            },
            _ => false,
        };
        self.check_snapshot(snapshot)?;
        if !is_retry {
            Self::check_not_locked(snapshot)?;
        }
        match (is_retry, self.state) {
            (
                true,
                EmailChangeState::PendingSafetyWait(PendingEmailChange {
                    change_id: pending_change_id,
                    ..
                }),
            ) if pending_change_id == change_id => {}
            (true, _) => return Err(EmailChangeError::SnapshotMismatch),
            (false, EmailChangeState::Idle) => {}
            (false, EmailChangeState::PendingSafetyWait(_)) => {
                return Err(EmailChangeError::PendingChangeAlreadyExists);
            }
        }
        Self::check_availability(availability)?;
        policy.validate()?;
        let from = self.current_email;
        // Thử lại khởi tạo đang chờ đòi grant cờ thử lại; khởi tạo
        // mới đòi grant đường thường.
        self.check_grant(
            &grant,
            operation_id,
            EmailChangeVariant::WithoutOldEmailAccess,
            from,
            new_email,
            is_retry,
            now,
        )?;
        self.check_otp_assertion(
            &new_email_otp,
            operation_id,
            EmailOtpPurpose::NewEmailForChange,
            new_email,
            policy,
            now,
        )?;
        if is_retry {
            return Ok(EmailChangeOutcome::AlreadyPending);
        }
        if new_email == self.current_email {
            return Err(EmailChangeError::SameEmailIdentity);
        }
        // Cooldown sau hủy + trần 3 lần/30 ngày: sau thử lại/ảnh
        // chụp/Locked/trạng thái/bằng chứng, trước mutation.
        self.check_reinitiation_limits(now)?;
        let effective_at = now
            .get()
            .checked_add(policy.safety_wait_secs)
            .map(UnixSeconds::new)
            .ok_or(EmailChangeError::Overflow)?;
        let generation = self.next_generation()?;
        let effects = vec![
            EmailChangeEffect::RecordAudit {
                kind: EmailChangeAuditKind::PendingChangeInitiatedWithoutOldEmailAccess,
            },
            EmailChangeEffect::ReserveNewEmailIdentity { to: new_email },
            EmailChangeEffect::NotifyOldEmailAddress {
                kind: EmailChangeNotificationKind::PendingChangeInitiated,
            },
            EmailChangeEffect::NotifyAllTrustedDevices {
                kind: EmailChangeNotificationKind::PendingChangeInitiated,
            },
        ];
        self.state = EmailChangeState::PendingSafetyWait(PendingEmailChange {
            change_id,
            from,
            to: new_email,
            initiated_at: now,
            effective_at,
            safety_wait_secs: policy.safety_wait_secs,
            initiated_by_device: grant.device_id(),
            initiation_method: grant.method(),
        });
        self.record_initiation(now);
        self.record_operation(
            generation,
            operation_id,
            EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                device_id: grant.device_id(),
                method: grant.method(),
                from,
                to: new_email,
                change_id,
                effective_at,
            },
            EmailChangeRecordedOutcome::PendingInitiated,
            from,
            now,
        );
        Ok(EmailChangeOutcome::PendingInitiated { effects })
    }

    /// Hoàn tất lần chờ khi hết thời gian an toàn: đúng `change_id`,
    /// `now >= effective_at` (biên bằng qua), ảnh chụp `Active` khớp
    /// (email hiện tại vẫn là `from`, hạn chế khớp lần chờ), danh
    /// tính đích vẫn khả dụng — `Unavailable`/`Unknown` giữ nguyên
    /// lần chờ, không tự hủy. Không nhận chính sách, không xác thực
    /// lại/OTP lại (điểm chờ Smith ở doc module). Thử lại đúng thao
    /// tác cuối nhận `AlreadyCompleted` sau kiểm ảnh chụp + khả dụng.
    ///
    /// # Errors
    ///
    /// Như [`AccountEmailChange::apply_with_old_email_access`].
    pub fn complete_pending(
        &mut self,
        operation_id: EmailChangeOperationId,
        change_id: EmailChangeId,
        snapshot: &EmailChangeSnapshot,
        availability: EmailIdentityAvailability,
        now: UnixSeconds,
    ) -> Result<EmailChangeOutcome, EmailChangeError> {
        self.check_clock(now)?;
        let is_retry = match self.last_operation {
            Some(last) if last.id == operation_id => match last.fingerprint {
                EmailChangeOperationFingerprint::CompletePending {
                    change_id: recorded_change_id,
                    to,
                    ..
                } if change_id == recorded_change_id && to == self.current_email => true,
                _ => return Err(EmailChangeError::OperationConflict),
            },
            _ => false,
        };
        self.check_snapshot(snapshot)?;
        if !is_retry {
            Self::check_not_locked(snapshot)?;
        }
        let pending = match (is_retry, self.state) {
            (true, EmailChangeState::Idle) => None,
            (true, EmailChangeState::PendingSafetyWait(_)) => {
                return Err(EmailChangeError::SnapshotMismatch);
            }
            (false, EmailChangeState::Idle) => {
                return Err(EmailChangeError::NoPendingChange);
            }
            (false, EmailChangeState::PendingSafetyWait(pending)) => {
                if pending.change_id != change_id {
                    return Err(EmailChangeError::StaleChangeId);
                }
                Some(pending)
            }
        };
        Self::check_availability(availability)?;
        let Some(pending) = pending else {
            return Ok(EmailChangeOutcome::AlreadyCompleted);
        };
        if now < pending.effective_at {
            return Err(EmailChangeError::SafetyWaitNotElapsed);
        }
        let generation = self.next_generation()?;
        let effects = change_completed_effects(
            EmailChangeAuditKind::PendingChangeCompleted,
            pending.from,
            pending.to,
            true,
        );
        self.current_email = pending.to;
        self.state = EmailChangeState::Idle;
        self.record_operation(
            generation,
            operation_id,
            EmailChangeOperationFingerprint::CompletePending {
                change_id,
                from: pending.from,
                to: pending.to,
            },
            EmailChangeRecordedOutcome::PendingCompleted,
            pending.to,
            now,
        );
        Ok(EmailChangeOutcome::PendingCompleted { effects })
    }

    /// Hủy lần chờ qua một trong hai kênh kiểu riêng (OTP email cũ
    /// hoặc thiết bị tin cậy, không đòi mật khẩu két/sinh trắc học ở
    /// kênh thiết bị): đúng `change_id`, hủy được cả khi
    /// `now >= effective_at` miễn chưa hoàn tất; hủy không nhận khả
    /// dụng danh tính đích; sau hủy về `Idle`,
    /// email hiện tại giữ nguyên, đặt chỗ được giải phóng qua hiệu
    /// ứng. Sai `change_id` là lỗi stale không chạm lần chờ mới. Trần
    /// cửa sổ khẳng định hủy lấy từ chính sách truyền vào. Thử lại
    /// đúng thao tác cuối nhận `AlreadyCancelled` sau kiểm ảnh chụp +
    /// khẳng định hủy tươi.
    ///
    /// # Errors
    ///
    /// Như [`AccountEmailChange::apply_with_old_email_access`].
    pub fn cancel_pending(
        &mut self,
        operation_id: EmailChangeOperationId,
        change_id: EmailChangeId,
        snapshot: &EmailChangeSnapshot,
        evidence: EmailChangeCancellationEvidence,
        policy: EmailChangePolicy,
        now: UnixSeconds,
    ) -> Result<EmailChangeOutcome, EmailChangeError> {
        self.check_clock(now)?;
        let retry_to = match self.last_operation {
            Some(last) if last.id == operation_id => match last.fingerprint {
                EmailChangeOperationFingerprint::CancelPending {
                    change_id: recorded_change_id,
                    channel,
                    device_id,
                    from,
                    to,
                } if change_id == recorded_change_id
                    && evidence.channel() == channel
                    && evidence.device_id() == device_id
                    && from == self.current_email =>
                {
                    Some(to)
                }
                _ => return Err(EmailChangeError::OperationConflict),
            },
            _ => None,
        };
        self.check_snapshot(snapshot)?;
        let pending = match (retry_to, self.state) {
            (Some(_), EmailChangeState::Idle) => None,
            (Some(_), EmailChangeState::PendingSafetyWait(_)) => {
                return Err(EmailChangeError::SnapshotMismatch);
            }
            (None, EmailChangeState::Idle) => {
                return Err(EmailChangeError::NoPendingChange);
            }
            (None, EmailChangeState::PendingSafetyWait(pending)) => {
                if pending.change_id != change_id {
                    return Err(EmailChangeError::StaleChangeId);
                }
                Some(pending)
            }
        };
        policy.validate()?;
        // Danh tính email cũ kỳ vọng: lần chờ đang chạy, hoặc email
        // hiện tại khi thử lại hủy đã ghi.
        let from = pending.map_or(self.current_email, |pending| pending.from);
        // Gắn kết chung hai kênh trước, rồi điều kiện riêng từng
        // kênh (danh tính email cũ / độ tin cậy + phiên), cửa sổ
        // khẳng định kiểm một lần sau cùng: thứ tự mã lỗi không đổi
        // (lệch gắn kết `AssertionMismatch` trước
        // `CancellationNotAllowed` trước lỗi cửa sổ).
        let (evidence_account, evidence_operation, evidence_change, observed_at, valid_until) =
            match &evidence {
                EmailChangeCancellationEvidence::OldEmail(assertion) => (
                    assertion.account_id,
                    assertion.operation_id,
                    assertion.change_id,
                    assertion.observed_at,
                    assertion.valid_until,
                ),
                EmailChangeCancellationEvidence::TrustedDevice(assertion) => (
                    assertion.account_id,
                    assertion.operation_id,
                    assertion.change_id,
                    assertion.observed_at,
                    assertion.valid_until,
                ),
            };
        if evidence_account != self.account_id
            || evidence_operation != operation_id
            || evidence_change != change_id
        {
            return Err(EmailChangeError::AssertionMismatch);
        }
        match &evidence {
            EmailChangeCancellationEvidence::OldEmail(assertion) => {
                if assertion.email_identity != from {
                    return Err(EmailChangeError::AssertionMismatch);
                }
            }
            EmailChangeCancellationEvidence::TrustedDevice(assertion) => {
                match assertion.device_trust {
                    DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary => {}
                    DeviceTrustState::Untrusted
                    | DeviceTrustState::Revoked
                    | DeviceTrustState::Unknown => {
                        return Err(EmailChangeError::CancellationNotAllowed);
                    }
                }
                match assertion.session_authentication {
                    SessionAuthentication::TrustedDevice => {}
                    SessionAuthentication::OtpOnly
                    | SessionAuthentication::PasskeyOnly
                    | SessionAuthentication::Unknown => {
                        return Err(EmailChangeError::CancellationNotAllowed);
                    }
                }
            }
        }
        self.check_assertion_window(observed_at, valid_until, policy, now)?;
        let Some(pending) = pending else {
            return Ok(EmailChangeOutcome::AlreadyCancelled);
        };
        let generation = self.next_generation()?;
        let channel = evidence.channel();
        let effects = vec![
            EmailChangeEffect::RecordAudit {
                kind: EmailChangeAuditKind::PendingChangeCancelled { channel },
            },
            EmailChangeEffect::ReleaseNewEmailReservation { to: pending.to },
            EmailChangeEffect::NotifyOldEmailAddress {
                kind: EmailChangeNotificationKind::PendingChangeCancelled,
            },
            EmailChangeEffect::NotifyAllTrustedDevices {
                kind: EmailChangeNotificationKind::PendingChangeCancelled,
            },
            EmailChangeEffect::NotifyNewEmailAddress {
                kind: EmailChangeNotificationKind::PendingChangeCancelled,
            },
        ];
        self.state = EmailChangeState::Idle;
        // Mốc hủy cuối cho cooldown khởi tạo lại 24 giờ; hủy không
        // ghi mốc khởi tạo mới (lần khởi tạo bị hủy đã tính lúc
        // khởi tạo) và thử lại hủy không chạm mốc này.
        self.last_cancelled_at = Some(now);
        self.record_operation(
            generation,
            operation_id,
            EmailChangeOperationFingerprint::CancelPending {
                change_id,
                channel,
                device_id: evidence.device_id(),
                from: pending.from,
                to: pending.to,
            },
            EmailChangeRecordedOutcome::PendingCancelled,
            pending.from,
            now,
        );
        Ok(EmailChangeOutcome::PendingCancelled { effects })
    }
}

/// Bản ghi lưu trữ của aggregate đổi email. Không `Clone`: một bản
/// sao trong bộ nhớ là một vòng đời song song sau khi bản gốc đã đổi.
/// Chỉ đến từ CSDL, không bao giờ nhận từ request, không chứa địa chỉ
/// email/PII.
pub struct AccountEmailChangeRecord {
    account_id: AccountId,
    current_email: EmailIdentityId,
    generation: u64,
    created_at: UnixSeconds,
    last_event_at: UnixSeconds,
    state: EmailChangeState,
    last_operation: Option<EmailChangeLastOperation>,
    initiation_history: Vec<UnixSeconds>,
    last_cancelled_at: Option<UnixSeconds>,
}

impl AccountEmailChangeRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `AccountEmailChange::rehydrate`, không ở đây. Hai trường
    /// `initiation_history`/`last_cancelled_at` bắt buộc lấy exact
    /// từ hàng lưu trữ: hàng thiếu trường (cột `NULL`/không đọc
    /// được, residual G1 migration 0012 chưa có cột) không được
    /// mặc định rỗng/`None` tại đây — tầng gọi phải coi là
    /// [`EmailChangeError::InvalidRecord`] thay vì dựng bản ghi,
    /// vì mặc định sẽ xóa cooldown/trần đã tích lũy.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_storage(
        account_id: AccountId,
        current_email: EmailIdentityId,
        generation: u64,
        created_at: UnixSeconds,
        last_event_at: UnixSeconds,
        state: EmailChangeState,
        last_operation: Option<EmailChangeLastOperation>,
        initiation_history: Vec<UnixSeconds>,
        last_cancelled_at: Option<UnixSeconds>,
    ) -> Self {
        Self {
            account_id,
            current_email,
            generation,
            created_at,
            last_event_at,
            state,
            last_operation,
            initiation_history,
            last_cancelled_at,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn current_email(&self) -> EmailIdentityId {
        self.current_email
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
    pub const fn state(&self) -> EmailChangeState {
        self.state
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<EmailChangeLastOperation> {
        self.last_operation
    }

    #[must_use]
    pub fn initiation_history(&self) -> &[UnixSeconds] {
        &self.initiation_history
    }

    #[must_use]
    pub const fn last_cancelled_at(&self) -> Option<UnixSeconds> {
        self.last_cancelled_at
    }
}

impl AccountEmailChange {
    /// Bản ghi để tầng gọi lưu trong cùng giao dịch/CAS `generation`
    /// với hiệu ứng đã phát, gồm `initiation_history` +
    /// `last_cancelled_at` exact (residual G1: migration 0012 chưa
    /// có cột cho hai trường này).
    #[must_use]
    pub fn to_record(&self) -> AccountEmailChangeRecord {
        AccountEmailChangeRecord {
            account_id: self.account_id,
            current_email: self.current_email,
            generation: self.generation,
            created_at: self.created_at,
            last_event_at: self.last_event_at,
            state: self.state,
            last_operation: self.last_operation,
            initiation_history: self.initiation_history.clone(),
            last_cancelled_at: self.last_cancelled_at,
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, đối chiếu hàng rào kỳ vọng
    /// độc lập (tài khoản/email hiện tại/`generation` phải bằng) và
    /// kiểm toàn bộ bất biến: `generation >= 1`, mốc thời gian đơn
    /// điệu không ở tương lai; đang chờ thì `from` là email hiện tại,
    /// đích khác nguồn, thời gian chờ dương, `effective_at` đúng
    /// `initiated_at + safety_wait_secs` checked, mốc sự kiện cuối là
    /// mốc khởi tạo, thao tác cuối là khởi tạo khớp exact mọi trường
    /// của lần chờ, phương thức/thiết bị nhất quán biến thể mất email
    /// cũ, `generation >= 2`; `Idle` có thao tác cuối thì loại không
    /// phải khởi tạo, kết cục khớp loại, email kết cục là email hiện
    /// tại, mốc ghi là mốc sự kiện cuối, áp dụng/hoàn tất đích là
    /// email hiện tại, hủy nguồn là email hiện tại, kênh/thiết bị hủy
    /// nhất quán, `generation >= 2` (hủy/hoàn tất `>= 3` vì cần lần
    /// khởi tạo chờ trước đó, hoàn tất còn ghi sau mốc tạo vì chờ
    /// dương); chưa thao tác nào thì
    /// `generation == 1`, `Idle`, mốc sự kiện cuối là mốc tạo,
    /// lịch sử khởi tạo rỗng và chưa từng hủy. Lịch sử khởi tạo/
    /// mốc hủy (CTO-EMAIL-01 mục 5) kiểm fail-closed: lịch sử đơn
    /// điệu không giảm, tối đa 3 mốc, mọi mốc trong
    /// `[created_at, last_event_at]` và trong cửa sổ 30 ngày tính
    /// ngược từ mốc cuối (`first > last - 2_592_000`, hệ quả prune
    /// lúc khởi tạo mốc cuối); đang chờ thì mốc cuối đúng
    /// `pending.initiated_at`; có thao tác cuối thì lịch sử không
    /// rỗng, áp dụng/khởi tạo mốc cuối đúng `recorded_at`, hủy/
    /// hoàn tất mốc cuối không sau `recorded_at`;
    /// `last_cancelled_at` trong `[created_at, last_event_at]`,
    /// kéo theo lịch sử không rỗng + `generation >= 3`, không mốc
    /// khởi tạo nào trong `(last_cancelled_at, last_cancelled_at
    /// + 86_400)` (cooldown), thao tác cuối là hủy thì mốc hủy
    /// đúng `recorded_at`, thao tác cuối khác thì mốc khởi tạo
    /// cuối sau mốc hủy (tức đã qua cooldown). Độ dài lịch sử còn
    /// neo vào `generation` (`T = generation - 1` tổng số chuyển):
    /// trần mọi tuổi `history.len() <= T`, trừ 1 khi thao tác cuối
    /// hủy/hoàn tất hoặc khi thao tác cuối áp dụng/khởi tạo chờ mà
    /// `last_cancelled_at` có mặt; sàn khi chưa prune được (mốc
    /// khởi tạo cuối trừ `created_at` nhỏ hơn cửa sổ 30 ngày, khi
    /// đó độ dài lịch sử bằng tổng số khởi tạo) là
    /// `ceil((T + 1) / 2)` cho áp dụng/khởi tạo chờ và
    /// `ceil(T / 2)` cho hủy/hoàn tất — cắt/phồng lịch sử đưa độ
    /// dài ra ngoài các biên này là `InvalidRecord`, nhưng neo chỉ
    /// chặn sửa ngoài biên. Độ dài còn trong [sàn, trần] áp dụng
    /// được — kể cả tài khoản trẻ có sàn; tài khoản già hơn cửa sổ
    /// không có sàn ngoài các bất biến khác — cùng các mốc thỏa
    /// mọi bất biến trên không phân biệt được với một lịch sử thật
    /// khác: khi biên cho phép, cắt 3 -> 2 mở đường khởi tạo thứ 4
    /// trong 30 ngày, phồng 2 -> 3 giả lập đã chạm trần để DoS
    /// khóa đường đổi email, dịch mốc khởi tạo không bị neo exact
    /// sớm/muộn hơn trong giới hạn bất biến làm trần hết hạn
    /// sớm/muộn hơn lịch sử thật. Đóng residual này cần neo ngoài
    /// bản ghi ở G1 (audit/sổ thao tác/hash ở hàng rào kỳ vọng,
    /// doc module); hàm này không chống sửa lịch sử trong biên
    /// hay sửa toàn bản ghi nhất quán nội bộ. Bản ghi thiếu hai
    /// trường này ở tầng lưu trữ không dựng được tại đây: tầng gọi
    /// coi là `InvalidRecord`, cấm mặc định rỗng/`None` (xem
    /// `AccountEmailChangeRecord::from_storage`).
    ///
    /// # Errors
    ///
    /// [`EmailChangeError::SnapshotMismatch`] khi hàng rào kỳ vọng
    /// lệch, [`EmailChangeError::InvalidRecord`] khi bất kỳ bất biến
    /// nào khác vỡ; cùng `public_code` generic.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountEmailChangeRecord,
        expected: &ExpectedEmailChangeBinding,
        now: UnixSeconds,
    ) -> Result<Self, EmailChangeError> {
        if record.account_id != expected.account_id
            || record.current_email != expected.current_email
            || record.generation != expected.generation
        {
            return Err(EmailChangeError::SnapshotMismatch);
        }
        let invalid = EmailChangeError::InvalidRecord;
        if record.generation == 0
            || record.created_at > record.last_event_at
            || record.last_event_at > now
        {
            return Err(invalid);
        }
        // Lịch sử khởi tạo + mốc hủy cuối (CTO-EMAIL-01 mục 5),
        // fail-closed: mọi bản ghi aggregate thật tự sinh đều thỏa
        // các bất biến này (xem doc hàm), lệch bất kỳ điều nào là
        // bản ghi hỏng/bị sửa, không nới để "cứu" cooldown/trần.
        let history = &record.initiation_history;
        let max_history = max_initiations_per_window();
        if history.len() > max_history
            || history.windows(2).any(|pair| pair[0] > pair[1])
            || history
                .iter()
                .any(|at| *at < record.created_at || *at > record.last_event_at)
        {
            return Err(invalid);
        }
        // Prune lúc khởi tạo mốc cuối giữ đúng mốc trong cửa sổ
        // `(last - 30 ngày, last]`; mốc đầu cũ hơn là lịch sử
        // không thể do aggregate sinh ra.
        if let (Some(first), Some(last_entry)) = (history.first(), history.last())
            && i128::from(first.get()) <= initiation_window_floor(*last_entry)
        {
            return Err(invalid);
        }
        if let Some(cancelled_at) = record.last_cancelled_at {
            let cooldown_until = reinitiation_cooldown_until(cancelled_at);
            // Hủy cần lần khởi tạo chờ trước đó (lịch sử không
            // rỗng, generation >= 3 như nhánh hủy bên dưới) và
            // không khởi tạo nào lọt vào cooldown sau mốc hủy.
            if cancelled_at < record.created_at
                || cancelled_at > record.last_event_at
                || history.is_empty()
                || record.generation < 3
                || history.iter().any(|at| {
                    let at = i128::from(at.get());
                    at > i128::from(cancelled_at.get()) && at < cooldown_until
                })
            {
                return Err(invalid);
            }
        }
        // Neo lịch sử/mốc hủy vào trạng thái + thao tác cuối.
        match (record.state, record.last_operation) {
            (EmailChangeState::PendingSafetyWait(pending), _) => {
                if history.last() != Some(&pending.initiated_at) {
                    return Err(invalid);
                }
            }
            (EmailChangeState::Idle, None) => {
                if !history.is_empty() || record.last_cancelled_at.is_some() {
                    return Err(invalid);
                }
            }
            (EmailChangeState::Idle, Some(_)) => {}
        }
        if let Some(last) = record.last_operation {
            let Some(last_entry) = history.last() else {
                return Err(invalid);
            };
            let anchored = match last.fingerprint {
                EmailChangeOperationFingerprint::ApplyWithOldEmailAccess { .. }
                | EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess { .. } => {
                    *last_entry == last.recorded_at
                        && record
                            .last_cancelled_at
                            .is_none_or(|cancelled_at| cancelled_at < *last_entry)
                }
                EmailChangeOperationFingerprint::CancelPending { .. } => {
                    *last_entry <= last.recorded_at
                        && record.last_cancelled_at == Some(last.recorded_at)
                }
                EmailChangeOperationFingerprint::CompletePending { .. } => {
                    *last_entry <= last.recorded_at
                        && record
                            .last_cancelled_at
                            .is_none_or(|cancelled_at| cancelled_at < *last_entry)
                }
            };
            if !anchored {
                return Err(invalid);
            }
        }
        // Neo độ dài lịch sử vào generation (trần mọi tuổi + sàn
        // khi chưa prune được, xem `history_anchored_to_generation`):
        // cắt lịch sử reset trần 3 lần/30 ngày hay phồng lịch sử
        // ngoài biên suy từ tổng số chuyển là bản ghi hỏng/bị sửa.
        let last_is_initiation = record.last_operation.map(|last| {
            matches!(
                last.fingerprint,
                EmailChangeOperationFingerprint::ApplyWithOldEmailAccess { .. }
                    | EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess { .. }
            )
        });
        let young = history.last().is_some_and(|last_entry| {
            i128::from(last_entry.get()) - i128::from(record.created_at.get())
                < i128::from(crate::cto_policy::EMAIL_CHANGE_INITIATION_WINDOW_SECS)
        });
        if !history_anchored_to_generation(
            record.generation,
            history.len(),
            last_is_initiation,
            record.last_cancelled_at.is_some(),
            young,
        ) {
            return Err(invalid);
        }
        match (record.state, record.last_operation) {
            (EmailChangeState::PendingSafetyWait(pending), Some(last)) => {
                let fingerprint_matches = matches!(
                    last.fingerprint,
                    EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                        device_id,
                        method,
                        from,
                        to,
                        change_id,
                        effective_at,
                    } if device_id == pending.initiated_by_device
                        && method == pending.initiation_method
                        && from == pending.from
                        && to == pending.to
                        && change_id == pending.change_id
                        && effective_at == pending.effective_at
                );
                if pending.from != record.current_email
                    || pending.to == pending.from
                    || pending.safety_wait_secs < crate::cto_policy::EMAIL_CHANGE_SAFETY_WAIT_SECS
                    || pending
                        .initiated_at
                        .get()
                        .checked_add(pending.safety_wait_secs)
                        != Some(pending.effective_at.get())
                    || record.last_event_at != pending.initiated_at
                    || !method_device_consistent(
                        EmailChangeVariant::WithoutOldEmailAccess,
                        pending.initiation_method,
                        pending.initiated_by_device,
                    )
                    || record.generation < 2
                    || !fingerprint_matches
                    || last.outcome != EmailChangeRecordedOutcome::PendingInitiated
                    || last.recorded_at != pending.initiated_at
                    || last.resulting_current_email != record.current_email
                {
                    return Err(invalid);
                }
            }
            (EmailChangeState::PendingSafetyWait(_), None) => return Err(invalid),
            (EmailChangeState::Idle, None) => {
                if record.generation != 1 || record.last_event_at != record.created_at {
                    return Err(invalid);
                }
            }
            (EmailChangeState::Idle, Some(last)) => {
                if record.generation < 2
                    || last.recorded_at != record.last_event_at
                    || last.recorded_at < record.created_at
                    || last.resulting_current_email != record.current_email
                {
                    return Err(invalid);
                }
                let consistent = match (last.fingerprint, last.outcome) {
                    (
                        EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                            device_id,
                            method,
                            from,
                            to,
                        },
                        EmailChangeRecordedOutcome::Applied,
                    ) => {
                        to == record.current_email
                            && from != to
                            && method_device_consistent(
                                EmailChangeVariant::WithOldEmailAccess,
                                method,
                                device_id,
                            )
                    }
                    (
                        EmailChangeOperationFingerprint::CancelPending {
                            channel,
                            device_id,
                            from,
                            to,
                            ..
                        },
                        EmailChangeRecordedOutcome::PendingCancelled,
                    ) => {
                        // Hủy cần lần khởi tạo chờ trước đó:
                        // create gen 1 → khởi tạo gen ≥ 2 → hủy gen ≥ 3.
                        record.generation >= 3
                            && from == record.current_email
                            && to != from
                            && match channel {
                                EmailChangeCancellationChannel::OldEmailOtp => device_id.is_none(),
                                EmailChangeCancellationChannel::TrustedDevice => {
                                    device_id.is_some()
                                }
                            }
                    }
                    (
                        EmailChangeOperationFingerprint::CompletePending { from, to, .. },
                        EmailChangeRecordedOutcome::PendingCompleted,
                    ) => {
                        // Hoàn tất cần lần khởi tạo chờ trước đó
                        // (gen ≥ 3 như hủy) và ghi sau mốc tạo: khởi
                        // tạo không trước mốc tạo, chờ dương nên
                        // deadline — và hoàn tất — sau mốc tạo.
                        record.generation >= 3
                            && last.recorded_at > record.created_at
                            && to == record.current_email
                            && from != to
                    }
                    (EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess { .. }, _)
                    | (_, EmailChangeRecordedOutcome::PendingInitiated)
                    | (
                        EmailChangeOperationFingerprint::ApplyWithOldEmailAccess { .. },
                        EmailChangeRecordedOutcome::PendingCancelled
                        | EmailChangeRecordedOutcome::PendingCompleted,
                    )
                    | (
                        EmailChangeOperationFingerprint::CancelPending { .. },
                        EmailChangeRecordedOutcome::Applied
                        | EmailChangeRecordedOutcome::PendingCompleted,
                    )
                    | (
                        EmailChangeOperationFingerprint::CompletePending { .. },
                        EmailChangeRecordedOutcome::Applied
                        | EmailChangeRecordedOutcome::PendingCancelled,
                    ) => false,
                };
                if !consistent {
                    return Err(invalid);
                }
            }
        }
        Ok(Self {
            account_id: record.account_id,
            current_email: record.current_email,
            generation: record.generation,
            created_at: record.created_at,
            last_event_at: record.last_event_at,
            state: record.state,
            last_operation: record.last_operation,
            initiation_history: record.initiation_history,
            last_cancelled_at: record.last_cancelled_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{CloudConnectionId, ItemId, SensitiveOperationId, SpaceId};
    use crate::sensitive_action::{
        PendingEmailChangeRetryBinding, SensitiveActionContext, SensitiveActionDenial,
        SensitiveActionObligation, SensitiveActionPolicy, VerifiedReauthentication,
        authorize_pending_email_change_retry, authorize_sensitive_action,
    };

    const T0: UnixSeconds = UnixSeconds::new(1_700_000_000);
    const WAIT: i64 = 259_200;
    const OTP_CAP: i64 = 600;
    /// Cooldown khởi tạo lại sau hủy 24 giờ + cửa sổ trần khởi tạo
    /// 30 ngày (CTO-EMAIL-01 mục 5), giá trị tuyệt đối khóa ở
    /// `cto_policy` test.
    const COOLDOWN: i64 = 86_400;
    const WINDOW: i64 = 2_592_000;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0.get() + offset_secs)
    }

    struct Fx {
        account: AccountId,
        other_account: AccountId,
        device: DeviceId,
        other_device: DeviceId,
        third_device: DeviceId,
        current: EmailIdentityId,
        new_email: EmailIdentityId,
        third_email: EmailIdentityId,
        other_email: EmailIdentityId,
    }

    fn fx() -> Fx {
        Fx {
            account: AccountId::new(),
            other_account: AccountId::new(),
            device: DeviceId::new(),
            other_device: DeviceId::new(),
            third_device: DeviceId::new(),
            current: EmailIdentityId::new(),
            new_email: EmailIdentityId::new(),
            third_email: EmailIdentityId::new(),
            other_email: EmailIdentityId::new(),
        }
    }

    fn policy() -> EmailChangePolicy {
        EmailChangePolicy {
            safety_wait_secs: WAIT,
            max_otp_assertion_window_secs: OTP_CAP,
        }
    }

    fn agg(f: &Fx) -> AccountEmailChange {
        AccountEmailChange::create(f.account, f.current, T0)
    }

    fn snapshot(f: &Fx, aggregate: &AccountEmailChange) -> EmailChangeSnapshot {
        EmailChangeSnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            current_email: aggregate.current_email_identity(),
            restriction: aggregate.restriction(),
        }
    }

    /// Mint grant đường thường qua cổng §4.4 thật, `restriction`
    /// tường minh tại thời điểm mint (không mặc định): khởi tạo/áp
    /// dụng mới và thử lại áp dụng mint khi `Idle`/`None`; thao tác
    /// mới khi đang chờ phải khẳng định cổng từ chối
    /// `AccountRestricted` với hạn chế chờ thật, không mint lén bằng
    /// `None`. Grant `None` trình cho aggregate đang chờ chỉ là grant
    /// cũ mint trước lần chờ, kiểm defense-in-depth của aggregate, và
    /// phải ghi rõ tại call site. Thử lại khởi tạo đang chờ không dùng
    /// helper này: dùng `mint_pending_retry`.
    #[allow(clippy::too_many_arguments)]
    fn mint(
        _f: &Fx,
        account: AccountId,
        restriction: AccountRestriction,
        variant: EmailChangeVariant,
        from: EmailIdentityId,
        to: EmailIdentityId,
        operation: EmailChangeOperationId,
        method: ReauthenticationMethod,
        trust: DeviceTrustState,
        device: Option<DeviceId>,
        session: SessionAuthentication,
        observed: UnixSeconds,
        valid: UnixSeconds,
        mint_now: UnixSeconds,
    ) -> Result<SensitiveActionGrant, SensitiveActionDenial> {
        let action = SensitiveAction::ChangeEmail {
            variant,
            current_email: from,
            new_email: to,
        };
        let context = SensitiveActionContext {
            account_id: account,
            account_state: AccountState::Active,
            device_id: device,
            device_trust: trust,
            session_authentication: session,
            restriction,
        };
        let evidence = VerifiedReauthentication::from_server_verification_with_binding(
            account,
            device,
            SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
            action,
            method,
            observed,
            valid,
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
        );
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

    /// Grant đường thường tươi: máy chính tin cậy + mật khẩu két, cửa
    /// sổ `[now, now + 300)`, `restriction` tại thời điểm mint do
    /// caller nêu tường minh (xem `mint`).
    fn grant(
        f: &Fx,
        restriction: AccountRestriction,
        variant: EmailChangeVariant,
        from: EmailIdentityId,
        to: EmailIdentityId,
        operation: EmailChangeOperationId,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        mint(
            f,
            f.account,
            restriction,
            variant,
            from,
            to,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            now,
            UnixSeconds::new(now.get() + 300),
            now,
        )
        .unwrap()
    }

    /// Binding thử lại suy từ bản ghi `last_operation`/`pending_change`
    /// của aggregate đang chờ, không chép tham số request.
    fn retry_binding(aggregate: &AccountEmailChange) -> PendingEmailChangeRetryBinding {
        let pending = aggregate.pending_change().unwrap();
        let last = aggregate.last_operation().unwrap();
        PendingEmailChangeRetryBinding {
            account_id: aggregate.account_id(),
            operation_id: SensitiveOperationId::from_uuid(last.id.as_uuid()).unwrap(),
            current_email: pending.from,
            new_email: pending.to,
            device_id: pending.initiated_by_device,
            method: pending.initiation_method,
        }
    }

    /// Ngữ cảnh đang chờ thật của aggregate khớp binding: hạn chế suy
    /// từ trạng thái aggregate, thiết bị/phiên nhất quán thiết bị ghi
    /// trong binding (máy lạ `None` là phiên chỉ-OTP chưa tin cậy).
    fn retry_context(
        aggregate: &AccountEmailChange,
        binding: PendingEmailChangeRetryBinding,
    ) -> SensitiveActionContext {
        let (device_trust, session_authentication) = match binding.device_id {
            Some(_) => (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::TrustedDevice,
            ),
            None => (DeviceTrustState::Untrusted, SessionAuthentication::OtpOnly),
        };
        SensitiveActionContext {
            account_id: aggregate.account_id(),
            account_state: AccountState::Active,
            device_id: binding.device_id,
            device_trust,
            session_authentication,
            restriction: aggregate.restriction(),
        }
    }

    /// Bằng chứng xác thực lại exact khớp binding, cửa sổ cho trước.
    fn retry_evidence(
        binding: PendingEmailChangeRetryBinding,
        observed: UnixSeconds,
        valid: UnixSeconds,
    ) -> VerifiedReauthentication {
        VerifiedReauthentication::from_server_verification_with_binding(
            binding.account_id,
            binding.device_id,
            binding.operation_id,
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithoutOldEmailAccess,
                current_email: binding.current_email,
                new_email: binding.new_email,
            },
            binding.method,
            observed,
            valid,
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
        )
    }

    /// Mint grant thử lại qua đường riêng với ngữ cảnh/bằng chứng cho
    /// trước (ca lệch trục sửa từng trường từ bản exact).
    fn mint_pending_retry_with(
        context: SensitiveActionContext,
        binding: PendingEmailChangeRetryBinding,
        evidence: VerifiedReauthentication,
        now: UnixSeconds,
    ) -> Result<SensitiveActionGrant, SensitiveActionDenial> {
        authorize_pending_email_change_retry(
            context,
            binding,
            Some(evidence),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            now,
        )
    }

    /// Mint grant thử lại exact: ngữ cảnh pending thật của aggregate +
    /// bằng chứng tươi `[now, now + 300)` khớp binding từ bản ghi.
    fn mint_pending_retry(
        aggregate: &AccountEmailChange,
        binding: PendingEmailChangeRetryBinding,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        mint_pending_retry_with(
            retry_context(aggregate, binding),
            binding,
            retry_evidence(binding, now, UnixSeconds::new(now.get() + 300)),
            now,
        )
        .unwrap()
    }

    fn otp(
        f: &Fx,
        operation: EmailChangeOperationId,
        purpose: EmailOtpPurpose,
        identity: EmailIdentityId,
        observed: UnixSeconds,
        valid: UnixSeconds,
    ) -> VerifiedEmailOtpAssertion {
        VerifiedEmailOtpAssertion::from_server_verification(
            f.account, operation, purpose, identity, observed, valid,
        )
    }

    fn otp_fresh(
        f: &Fx,
        operation: EmailChangeOperationId,
        purpose: EmailOtpPurpose,
        identity: EmailIdentityId,
        now: UnixSeconds,
    ) -> VerifiedEmailOtpAssertion {
        otp(
            f,
            operation,
            purpose,
            identity,
            now,
            UnixSeconds::new(now.get() + 300),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_with(
        f: &Fx,
        aggregate: &mut AccountEmailChange,
        operation: EmailChangeOperationId,
        to: EmailIdentityId,
        snap: &EmailChangeSnapshot,
        availability: EmailIdentityAvailability,
        grant: SensitiveActionGrant,
        old_otp: VerifiedEmailOtpAssertion,
        new_otp: VerifiedEmailOtpAssertion,
        pol: EmailChangePolicy,
        now: UnixSeconds,
    ) -> Result<EmailChangeOutcome, EmailChangeError> {
        let _ = f;
        aggregate.apply_with_old_email_access(
            operation,
            to,
            snap,
            availability,
            grant,
            old_otp,
            new_otp,
            pol,
            now,
        )
    }

    fn apply_ok(
        f: &Fx,
        aggregate: &mut AccountEmailChange,
        operation: EmailChangeOperationId,
        to: EmailIdentityId,
        now: UnixSeconds,
    ) -> EmailChangeOutcome {
        let from = aggregate.current_email_identity();
        let snap = snapshot(f, aggregate);
        apply_with(
            f,
            aggregate,
            operation,
            to,
            &snap,
            EmailIdentityAvailability::Available,
            grant(
                f,
                AccountRestriction::None,
                EmailChangeVariant::WithOldEmailAccess,
                from,
                to,
                operation,
                now,
            ),
            otp_fresh(f, operation, EmailOtpPurpose::OldEmailForChange, from, now),
            otp_fresh(f, operation, EmailOtpPurpose::NewEmailForChange, to, now),
            policy(),
            now,
        )
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn initiate_with(
        aggregate: &mut AccountEmailChange,
        operation: EmailChangeOperationId,
        change: EmailChangeId,
        to: EmailIdentityId,
        snap: &EmailChangeSnapshot,
        availability: EmailIdentityAvailability,
        grant: SensitiveActionGrant,
        new_otp: VerifiedEmailOtpAssertion,
        pol: EmailChangePolicy,
        now: UnixSeconds,
    ) -> Result<EmailChangeOutcome, EmailChangeError> {
        aggregate.initiate_without_old_email_access(
            operation,
            change,
            to,
            snap,
            availability,
            grant,
            new_otp,
            pol,
            now,
        )
    }

    fn initiate_ok(
        f: &Fx,
        aggregate: &mut AccountEmailChange,
        operation: EmailChangeOperationId,
        change: EmailChangeId,
        to: EmailIdentityId,
        now: UnixSeconds,
    ) -> EmailChangeOutcome {
        let from = aggregate.current_email_identity();
        let snap = snapshot(f, aggregate);
        initiate_with(
            aggregate,
            operation,
            change,
            to,
            &snap,
            EmailIdentityAvailability::Available,
            grant(
                f,
                AccountRestriction::None,
                EmailChangeVariant::WithoutOldEmailAccess,
                from,
                to,
                operation,
                now,
            ),
            otp_fresh(f, operation, EmailOtpPurpose::NewEmailForChange, to, now),
            policy(),
            now,
        )
        .unwrap()
    }

    /// Aggregate đang chờ: khởi tạo tại `at(10)`, hiệu lực `at(3610)`.
    fn pending_agg(f: &Fx) -> (AccountEmailChange, EmailChangeOperationId, EmailChangeId) {
        let mut aggregate = agg(f);
        let operation = EmailChangeOperationId::new();
        let change = EmailChangeId::new();
        initiate_ok(f, &mut aggregate, operation, change, f.new_email, at(10));
        (aggregate, operation, change)
    }

    #[test]
    fn join_authority_pending_email_restriction_is_cleared_by_real_cancel() {
        let f = fx();
        assert_eq!(agg(&f).restriction(), AccountRestriction::None);
        let (mut aggregate, _, change) = pending_agg(&f);
        assert_eq!(
            aggregate.restriction(),
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.device)),
            }
        );
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        assert_eq!(aggregate.restriction(), AccountRestriction::None);
        assert_eq!(aggregate.pending_change(), None);
    }

    /// Áp dụng ngay với bằng chứng tươi hợp lệ, trả nguyên kết quả
    /// (cho ca bị cooldown/trần chặn).
    fn apply_attempt(
        f: &Fx,
        aggregate: &mut AccountEmailChange,
        to: EmailIdentityId,
        now: UnixSeconds,
    ) -> Result<EmailChangeOutcome, EmailChangeError> {
        let operation = EmailChangeOperationId::new();
        let from = aggregate.current_email_identity();
        let snap = snapshot(f, aggregate);
        apply_with(
            f,
            aggregate,
            operation,
            to,
            &snap,
            EmailIdentityAvailability::Available,
            grant(
                f,
                AccountRestriction::None,
                EmailChangeVariant::WithOldEmailAccess,
                from,
                to,
                operation,
                now,
            ),
            otp_fresh(f, operation, EmailOtpPurpose::OldEmailForChange, from, now),
            otp_fresh(f, operation, EmailOtpPurpose::NewEmailForChange, to, now),
            policy(),
            now,
        )
    }

    /// Khởi tạo chờ với bằng chứng tươi hợp lệ, trả nguyên kết quả
    /// (cho ca bị cooldown/trần chặn).
    fn initiate_attempt(
        f: &Fx,
        aggregate: &mut AccountEmailChange,
        to: EmailIdentityId,
        now: UnixSeconds,
    ) -> Result<EmailChangeOutcome, EmailChangeError> {
        initiate_attempt_with_operation(f, aggregate, EmailChangeOperationId::new(), to, now)
    }

    /// Như [`initiate_attempt`] nhưng giữ nguyên `operation` do
    /// caller chọn (bằng chứng tươi mint lại gắn đúng operation
    /// này ở mỗi lần trình), cho ca dùng lại operation-id sau khi
    /// bị từ chối.
    fn initiate_attempt_with_operation(
        f: &Fx,
        aggregate: &mut AccountEmailChange,
        operation: EmailChangeOperationId,
        to: EmailIdentityId,
        now: UnixSeconds,
    ) -> Result<EmailChangeOutcome, EmailChangeError> {
        let from = aggregate.current_email_identity();
        let snap = snapshot(f, aggregate);
        initiate_with(
            aggregate,
            operation,
            EmailChangeId::new(),
            to,
            &snap,
            EmailIdentityAvailability::Available,
            grant(
                f,
                AccountRestriction::None,
                EmailChangeVariant::WithoutOldEmailAccess,
                from,
                to,
                operation,
                now,
            ),
            otp_fresh(f, operation, EmailOtpPurpose::NewEmailForChange, to, now),
            policy(),
            now,
        )
    }

    /// Hủy lần chờ bằng OTP email cũ, trả operation hủy cho thử lại
    /// exact.
    fn cancel_ok(
        f: &Fx,
        aggregate: &mut AccountEmailChange,
        change: EmailChangeId,
        now: UnixSeconds,
    ) -> EmailChangeOperationId {
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(f, aggregate);
        let from = aggregate.current_email_identity();
        aggregate
            .cancel_pending(
                operation,
                change,
                &snap,
                old_email_cancel(f, operation, change, from, now),
                policy(),
                now,
            )
            .unwrap();
        operation
    }

    fn old_email_cancel(
        f: &Fx,
        operation: EmailChangeOperationId,
        change: EmailChangeId,
        identity: EmailIdentityId,
        now: UnixSeconds,
    ) -> EmailChangeCancellationEvidence {
        EmailChangeCancellationEvidence::OldEmail(
            VerifiedOldEmailCancellationAssertion::from_server_verification(
                f.account,
                operation,
                change,
                identity,
                now,
                UnixSeconds::new(now.get() + 300),
            ),
        )
    }

    fn trusted_cancel(
        f: &Fx,
        operation: EmailChangeOperationId,
        change: EmailChangeId,
        device: DeviceId,
        trust: DeviceTrustState,
        session: SessionAuthentication,
        now: UnixSeconds,
    ) -> EmailChangeCancellationEvidence {
        EmailChangeCancellationEvidence::TrustedDevice(
            VerifiedTrustedDeviceCancellationAssertion::from_server_verification(
                f.account,
                operation,
                change,
                device,
                trust,
                session,
                now,
                UnixSeconds::new(now.get() + 300),
            ),
        )
    }

    /// Trạng thái quan sát được để assert từ chối không đổi gì,
    /// gồm lịch sử khởi tạo + mốc hủy cuối.
    type ObservedState = (
        u64,
        EmailIdentityId,
        Option<PendingEmailChange>,
        UnixSeconds,
        Option<EmailChangeLastOperation>,
        Vec<UnixSeconds>,
        Option<UnixSeconds>,
    );

    fn state(aggregate: &AccountEmailChange) -> ObservedState {
        (
            aggregate.generation(),
            aggregate.current_email_identity(),
            aggregate.pending_change(),
            aggregate.last_event_at(),
            aggregate.last_operation(),
            aggregate.initiation_history().to_vec(),
            aggregate.last_cancelled_at(),
        )
    }

    fn effects(outcome: EmailChangeOutcome) -> Vec<EmailChangeEffect> {
        match outcome {
            EmailChangeOutcome::Applied { effects }
            | EmailChangeOutcome::PendingInitiated { effects }
            | EmailChangeOutcome::PendingCancelled { effects }
            | EmailChangeOutcome::PendingCompleted { effects } => effects,
            other => panic!("expected effects, got {other:?}"),
        }
    }

    #[test]
    fn create_starts_idle_generation_one_no_restriction() {
        let f = fx();
        let aggregate = agg(&f);
        assert_eq!(aggregate.account_id(), f.account);
        assert_eq!(aggregate.current_email_identity(), f.current);
        assert_eq!(aggregate.generation(), 1);
        assert_eq!(aggregate.created_at(), T0);
        assert_eq!(aggregate.last_event_at(), T0);
        assert_eq!(aggregate.pending_change(), None);
        assert_eq!(aggregate.restriction(), AccountRestriction::None);
        assert_eq!(aggregate.last_operation(), None);
    }

    #[test]
    fn cto_policy_bounds_wait_floor_and_otp_cap_plus_minus_one_extremes() {
        let f = fx();
        for (wait, otp_cap, ok) in [
            (WAIT - 1, OTP_CAP, false),
            (WAIT, OTP_CAP, true),
            (WAIT + 1, OTP_CAP, true),
            (i64::MAX, OTP_CAP, true),
            (WAIT, OTP_CAP - 1, true),
            (WAIT, OTP_CAP + 1, false),
            (WAIT, i64::MAX, false),
        ] {
            let (mut aggregate, _op, change) = pending_agg(&f);
            let cancel_op = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            let result = aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                EmailChangePolicy {
                    safety_wait_secs: wait,
                    max_otp_assertion_window_secs: otp_cap,
                },
                at(20),
            );
            assert_eq!(result.is_ok(), ok, "wait={wait} otp_cap={otp_cap}");
            if !ok {
                assert_eq!(result, Err(EmailChangeError::InvalidPolicy));
                assert!(aggregate.pending_change().is_some());
            }
        }
    }

    /// QA độc lập: record sửa `safety_wait_secs` xuống dưới sàn
    /// CTO một cách nhất quán (effective_at + fingerprint cùng
    /// sửa theo) vẫn bị rehydrate từ chối; đúng sàn và trên sàn qua.
    #[test]
    fn qa_rehydrate_record_safety_wait_below_cto_floor_consistently_tampered() {
        let f = fx();
        let (pending, _op, _change) = pending_agg(&f);
        for (wait, ok) in [(WAIT - 1, false), (WAIT, true), (WAIT + 1, true)] {
            let mut record = pending.to_record();
            let effective = at(10 + wait);
            if let EmailChangeState::PendingSafetyWait(change) = &mut record.state {
                change.safety_wait_secs = wait;
                change.effective_at = effective;
            }
            if let Some(last) = &mut record.last_operation
                && let EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                    effective_at,
                    ..
                } = &mut last.fingerprint
            {
                *effective_at = effective;
            }
            let expected = ExpectedEmailChangeBinding {
                account_id: f.account,
                current_email: f.current,
                generation: record.generation,
            };
            let result = AccountEmailChange::rehydrate(record, &expected, at(100));
            assert_eq!(result.is_ok(), ok, "wait={wait}");
            if !ok {
                assert_eq!(result.map(|_| ()), Err(EmailChangeError::InvalidRecord));
            }
        }
    }

    #[test]
    fn apply_with_old_email_access_immediate_exact_effects_ac46() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        let outcome = apply_ok(&f, &mut aggregate, operation, f.new_email, at(10));
        assert_eq!(
            effects(outcome),
            vec![
                EmailChangeEffect::RecordAudit {
                    kind: EmailChangeAuditKind::ChangedWithOldEmailAccess,
                },
                EmailChangeEffect::ReplaceCurrentEmailIdentity {
                    from: f.current,
                    to: f.new_email,
                },
                EmailChangeEffect::InvalidateSessionsBoundToOldEmailIdentity { from: f.current },
                EmailChangeEffect::NotifyOldEmailAddress {
                    kind: EmailChangeNotificationKind::ChangeCompleted,
                },
                EmailChangeEffect::NotifyNewEmailAddress {
                    kind: EmailChangeNotificationKind::ChangeCompleted,
                },
                EmailChangeEffect::NotifySpaceCounterpartsEmailDisplayChanged { to: f.new_email },
            ]
        );
        assert_eq!(aggregate.current_email_identity(), f.new_email);
        assert_eq!(aggregate.generation(), 2);
        assert_eq!(aggregate.pending_change(), None);
        assert_eq!(aggregate.restriction(), AccountRestriction::None);
        assert_eq!(aggregate.last_event_at(), at(10));
        let last = aggregate.last_operation().unwrap();
        assert_eq!(last.id, operation);
        assert_eq!(last.outcome, EmailChangeRecordedOutcome::Applied);
        assert_eq!(last.resulting_current_email, f.new_email);
        assert_eq!(last.recorded_at, at(10));
    }

    #[test]
    fn initiate_pending_keeps_current_email_exact_effects_and_restriction_ac47() {
        let f = fx();
        let (aggregate, operation, change) = pending_agg(&f);
        // Dựng lại để lấy hiệu ứng khởi tạo exact.
        let mut fresh = agg(&f);
        let outcome = initiate_ok(
            &f,
            &mut fresh,
            EmailChangeOperationId::new(),
            EmailChangeId::new(),
            f.new_email,
            at(10),
        );
        assert_eq!(
            effects(outcome),
            vec![
                EmailChangeEffect::RecordAudit {
                    kind: EmailChangeAuditKind::PendingChangeInitiatedWithoutOldEmailAccess,
                },
                EmailChangeEffect::ReserveNewEmailIdentity { to: f.new_email },
                EmailChangeEffect::NotifyOldEmailAddress {
                    kind: EmailChangeNotificationKind::PendingChangeInitiated,
                },
                EmailChangeEffect::NotifyAllTrustedDevices {
                    kind: EmailChangeNotificationKind::PendingChangeInitiated,
                },
            ]
        );
        assert_eq!(aggregate.current_email_identity(), f.current);
        assert_eq!(aggregate.generation(), 2);
        assert_eq!(
            aggregate.restriction(),
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.device)),
            }
        );
        let pending = aggregate.pending_change().unwrap();
        assert_eq!(pending.change_id, change);
        assert_eq!(pending.from, f.current);
        assert_eq!(pending.to, f.new_email);
        assert_eq!(pending.initiated_at, at(10));
        assert_eq!(pending.effective_at, at(10 + WAIT));
        assert_eq!(pending.safety_wait_secs, WAIT);
        assert_eq!(pending.initiated_by_device, Some(f.device));
        assert_eq!(
            pending.initiation_method,
            ReauthenticationMethod::VaultPassword
        );
        let last = aggregate.last_operation().unwrap();
        assert_eq!(last.id, operation);
        assert_eq!(last.outcome, EmailChangeRecordedOutcome::PendingInitiated);
        assert_eq!(last.resulting_current_email, f.current);
    }

    #[test]
    fn complete_and_cancel_exact_effects_both_channels() {
        let f = fx();
        // Hoàn tất đúng biên hiệu lực.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        assert_eq!(
            effects(outcome),
            vec![
                EmailChangeEffect::RecordAudit {
                    kind: EmailChangeAuditKind::PendingChangeCompleted,
                },
                EmailChangeEffect::ReplaceCurrentEmailIdentity {
                    from: f.current,
                    to: f.new_email,
                },
                EmailChangeEffect::InvalidateSessionsBoundToOldEmailIdentity { from: f.current },
                EmailChangeEffect::NotifyOldEmailAddress {
                    kind: EmailChangeNotificationKind::ChangeCompleted,
                },
                EmailChangeEffect::NotifyNewEmailAddress {
                    kind: EmailChangeNotificationKind::ChangeCompleted,
                },
                EmailChangeEffect::NotifyAllTrustedDevices {
                    kind: EmailChangeNotificationKind::ChangeCompleted,
                },
                EmailChangeEffect::NotifySpaceCounterpartsEmailDisplayChanged { to: f.new_email },
            ]
        );
        assert_eq!(aggregate.current_email_identity(), f.new_email);
        assert_eq!(aggregate.pending_change(), None);
        assert_eq!(aggregate.restriction(), AccountRestriction::None);
        assert_eq!(aggregate.generation(), 3);

        // Hủy bằng OTP email cũ.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        assert_eq!(
            effects(outcome),
            vec![
                EmailChangeEffect::RecordAudit {
                    kind: EmailChangeAuditKind::PendingChangeCancelled {
                        channel: EmailChangeCancellationChannel::OldEmailOtp,
                    },
                },
                EmailChangeEffect::ReleaseNewEmailReservation { to: f.new_email },
                EmailChangeEffect::NotifyOldEmailAddress {
                    kind: EmailChangeNotificationKind::PendingChangeCancelled,
                },
                EmailChangeEffect::NotifyAllTrustedDevices {
                    kind: EmailChangeNotificationKind::PendingChangeCancelled,
                },
                EmailChangeEffect::NotifyNewEmailAddress {
                    kind: EmailChangeNotificationKind::PendingChangeCancelled,
                },
            ]
        );
        assert_eq!(aggregate.current_email_identity(), f.current);
        assert_eq!(aggregate.pending_change(), None);
        assert_eq!(aggregate.generation(), 3);

        // Hủy bằng thiết bị tin cậy phụ, không mật khẩu két/sinh trắc.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.other_device,
                    DeviceTrustState::TrustedSecondary,
                    SessionAuthentication::TrustedDevice,
                    at(20),
                ),
                policy(),
                at(20),
            )
            .unwrap();
        assert!(matches!(
            effects(outcome).first(),
            Some(EmailChangeEffect::RecordAudit {
                kind: EmailChangeAuditKind::PendingChangeCancelled {
                    channel: EmailChangeCancellationChannel::TrustedDevice,
                },
            })
        ));
        assert_eq!(aggregate.current_email_identity(), f.current);
        assert_eq!(aggregate.pending_change(), None);
    }

    /// Ma trận biến thể × phương thức × độ tin cậy: mint grant qua
    /// cổng §4.4 thật; mint được thì aggregate chấp nhận, mint không
    /// được thì cổng từ chối (sinh trắc mất-cũ, khóa khôi phục
    /// còn-cũ, máy lạ mật khẩu két...).
    #[test]
    fn variant_method_trust_matrix_through_real_gate() {
        let f = fx();
        let trusts = [
            (
                DeviceTrustState::TrustedPrimary,
                Some(f.device),
                SessionAuthentication::TrustedDevice,
            ),
            (
                DeviceTrustState::TrustedSecondary,
                Some(f.device),
                SessionAuthentication::TrustedDevice,
            ),
            (
                DeviceTrustState::Untrusted,
                Some(f.other_device),
                SessionAuthentication::OtpOnly,
            ),
            (
                DeviceTrustState::Untrusted,
                None,
                SessionAuthentication::OtpOnly,
            ),
            (
                DeviceTrustState::Revoked,
                Some(f.device),
                SessionAuthentication::TrustedDevice,
            ),
            (
                DeviceTrustState::Unknown,
                Some(f.device),
                SessionAuthentication::TrustedDevice,
            ),
        ];
        let methods = [
            ReauthenticationMethod::VaultPassword,
            ReauthenticationMethod::BiometricCurrentSet,
            ReauthenticationMethod::RecoveryKey,
            ReauthenticationMethod::Unknown,
        ];
        for variant in [
            EmailChangeVariant::WithOldEmailAccess,
            EmailChangeVariant::WithoutOldEmailAccess,
        ] {
            for (trust, device, session) in trusts {
                for method in methods {
                    let operation = EmailChangeOperationId::new();
                    let minted = mint(
                        &f,
                        f.account,
                        AccountRestriction::None,
                        variant,
                        f.current,
                        f.new_email,
                        operation,
                        method,
                        trust,
                        device,
                        session,
                        at(10),
                        at(310),
                        at(10),
                    );
                    let mut aggregate = agg(&f);
                    let snap = snapshot(&f, &aggregate);
                    let result = match (variant, minted) {
                        (EmailChangeVariant::WithOldEmailAccess, Ok(grant)) => apply_with(
                            &f,
                            &mut aggregate,
                            operation,
                            f.new_email,
                            &snap,
                            EmailIdentityAvailability::Available,
                            grant,
                            otp_fresh(
                                &f,
                                operation,
                                EmailOtpPurpose::OldEmailForChange,
                                f.current,
                                at(10),
                            ),
                            otp_fresh(
                                &f,
                                operation,
                                EmailOtpPurpose::NewEmailForChange,
                                f.new_email,
                                at(10),
                            ),
                            policy(),
                            at(10),
                        )
                        .map(|_| ()),
                        (EmailChangeVariant::WithoutOldEmailAccess, Ok(grant)) => initiate_with(
                            &mut aggregate,
                            operation,
                            EmailChangeId::new(),
                            f.new_email,
                            &snap,
                            EmailIdentityAvailability::Available,
                            grant,
                            otp_fresh(
                                &f,
                                operation,
                                EmailOtpPurpose::NewEmailForChange,
                                f.new_email,
                                at(10),
                            ),
                            policy(),
                            at(10),
                        )
                        .map(|_| ()),
                        (_, Err(denial)) => {
                            // Cổng từ chối: không grant để trình.
                            assert_eq!(state(&aggregate).0, 1);
                            let _ = denial;
                            continue;
                        }
                    };
                    assert_eq!(
                        result,
                        Ok(()),
                        "variant {variant:?} trust {trust:?} method {method:?} device {device:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn restriction_from_pending_initiator_axis_at_gate() {
        let f = fx();
        let (aggregate, _op, _change) = pending_agg(&f);
        let restriction = aggregate.restriction();
        assert_eq!(
            restriction,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.device)),
            }
        );
        let space = SpaceId::new();
        let actions: Vec<(SensitiveAction, bool)> = vec![
            (SensitiveAction::DeleteAccount, true),
            (SensitiveAction::DeleteSpace { space }, true),
            (
                SensitiveAction::DeleteItem {
                    space,
                    item: ItemId::new(),
                },
                true,
            ),
            // Phòng thủ phá hoại từ chính phía khởi tạo bị chặn.
            (
                SensitiveAction::RevokeMember {
                    space,
                    member: f.other_account,
                },
                true,
            ),
            (
                SensitiveAction::RevokeDevice {
                    target_device: f.third_device,
                },
                true,
            ),
            (SensitiveAction::LockAccount, true),
            (SensitiveAction::CancelEmailChange, false),
            (SensitiveAction::ChangeSpaceConfiguration { space }, true),
            (
                SensitiveAction::TransferOwnership {
                    space,
                    recipient: f.other_account,
                },
                true,
            ),
            (
                SensitiveAction::DisconnectCloud {
                    connection: CloudConnectionId::new(),
                },
                true,
            ),
            (
                SensitiveAction::TransferVault {
                    destination_device: f.third_device,
                },
                true,
            ),
            (
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithOldEmailAccess,
                    current_email: f.current,
                    new_email: f.new_email,
                },
                true,
            ),
            (
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithoutOldEmailAccess,
                    current_email: f.current,
                    new_email: f.new_email,
                },
                true,
            ),
            (SensitiveAction::DisableBackup, true),
        ];
        for (action, blocked) in actions {
            let operation = crate::ids::SensitiveOperationId::new();
            let context = SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.device),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction,
            };
            let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                Some(f.device),
                operation,
                action,
                ReauthenticationMethod::VaultPassword,
                at(20),
                at(320),
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
            );
            let result = authorize_sensitive_action(
                context,
                action,
                Some(evidence),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 300,
                },
                at(20),
            );
            if blocked {
                assert_eq!(result.err(), Some(SensitiveActionDenial::AccountRestricted));
            } else {
                assert!(result.is_ok(), "action {action:?} must not be blocked");
            }
        }
        // Thiết bị tin cậy khác trình: InitiatorBlocked + phòng thủ
        // phá hoại qua hạn chế (vẫn qua trust/method/evidence).
        for action in [
            SensitiveAction::DeleteAccount,
            SensitiveAction::LockAccount,
            SensitiveAction::RevokeDevice {
                target_device: f.device,
            },
            SensitiveAction::RevokeMember {
                space,
                member: f.other_account,
            },
        ] {
            let context = SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.other_device),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction,
            };
            let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                Some(f.other_device),
                crate::ids::SensitiveOperationId::new(),
                action,
                ReauthenticationMethod::VaultPassword,
                at(20),
                at(320),
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
            );
            assert!(
                authorize_sensitive_action(
                    context,
                    action,
                    Some(evidence),
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: 300,
                    },
                    at(20),
                )
                .is_ok(),
                "other presenter {action:?} must pass restriction"
            );
        }
        // Idle: không hạn chế.
        assert_eq!(agg(&f).restriction(), AccountRestriction::None);
    }

    /// Ảnh chụp lệch trục khởi tạo (thiết bị khác/`Known(None)`/
    /// `Unknown` so với `Known(Some(device))` của aggregate) là
    /// `SnapshotMismatch`; thử lại exact nhận `AlreadyPending`, thử
    /// lại từ thiết bị khác và grant đường thường trình cho thử lại
    /// bị từ chối, mọi từ chối không đổi state.
    #[test]
    fn restriction_initiator_axis_snapshot_and_retry_gates() {
        let f = fx();
        let (mut aggregate, operation, change) = pending_agg(&f);
        let before = state(&aggregate);
        let base = snapshot(&f, &aggregate);
        assert_eq!(
            base.restriction,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.device)),
            }
        );
        for initiator in [
            RestrictionInitiator::Known(Some(f.other_device)),
            RestrictionInitiator::Known(None),
            RestrictionInitiator::Unknown,
        ] {
            let snap = EmailChangeSnapshot {
                restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator },
                ..base
            };
            let cancel_op = EmailChangeOperationId::new();
            assert_eq!(
                aggregate.cancel_pending(
                    cancel_op,
                    change,
                    &snap,
                    old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                    policy(),
                    at(20),
                ),
                Err(EmailChangeError::SnapshotMismatch),
                "{initiator:?}"
            );
            assert_eq!(state(&aggregate), before);
        }
        // Thử lại exact: AlreadyPending, không đổi state.
        let binding = retry_binding(&aggregate);
        let retry_grant = mint_pending_retry(&aggregate, binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &base,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        assert_eq!(state(&aggregate), before);
        // Grant thử lại tự nhất quán nhưng từ thiết bị khác: cổng
        // mint được, aggregate từ chối xung đột fingerprint.
        let other_binding = PendingEmailChangeRetryBinding {
            device_id: Some(f.other_device),
            ..binding
        };
        let mut other_ctx = retry_context(&aggregate, binding);
        other_ctx.device_id = Some(f.other_device);
        let other_grant = mint_pending_retry_with(
            other_ctx,
            other_binding,
            retry_evidence(other_binding, at(20), at(320)),
            at(20),
        )
        .unwrap();
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &base,
                EmailIdentityAvailability::Available,
                other_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(state(&aggregate), before);
        // Grant đường thường (cờ false, mint khi không hạn chế)
        // trình cho thử lại exact: GrantMismatch.
        let normal_grant = grant(
            &f,
            AccountRestriction::None,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            at(20),
        );
        assert!(!normal_grant.is_pending_email_change_retry());
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &base,
                EmailIdentityAvailability::Available,
                normal_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(state(&aggregate), before);
    }

    #[test]
    fn grant_transplant_every_axis_rejected() {
        let f = fx();
        // Tài khoản khác, biến thể khác, cặp danh tính khác, UUID thao
        // tác khác: đều GrantMismatch, trạng thái không đổi.
        let operation = EmailChangeOperationId::new();
        let cases: Vec<SensitiveActionGrant> = vec![
            mint(
                &f,
                f.other_account,
                AccountRestriction::None,
                EmailChangeVariant::WithOldEmailAccess,
                f.current,
                f.new_email,
                operation,
                ReauthenticationMethod::VaultPassword,
                DeviceTrustState::TrustedPrimary,
                Some(f.device),
                SessionAuthentication::TrustedDevice,
                at(10),
                at(310),
                at(10),
            )
            .unwrap(),
            grant(
                &f,
                AccountRestriction::None,
                EmailChangeVariant::WithoutOldEmailAccess,
                f.current,
                f.new_email,
                operation,
                at(10),
            ),
            grant(
                &f,
                AccountRestriction::None,
                EmailChangeVariant::WithOldEmailAccess,
                f.other_email,
                f.new_email,
                operation,
                at(10),
            ),
            grant(
                &f,
                AccountRestriction::None,
                EmailChangeVariant::WithOldEmailAccess,
                f.current,
                f.other_email,
                operation,
                at(10),
            ),
            grant(
                &f,
                AccountRestriction::None,
                EmailChangeVariant::WithOldEmailAccess,
                f.new_email,
                f.current,
                operation,
                at(10),
            ),
            grant(
                &f,
                AccountRestriction::None,
                EmailChangeVariant::WithOldEmailAccess,
                f.current,
                f.new_email,
                EmailChangeOperationId::new(),
                at(10),
            ),
        ];
        for transplanted in cases {
            let mut aggregate = agg(&f);
            let before = state(&aggregate);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    transplanted,
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    policy(),
                    at(10),
                ),
                Err(EmailChangeError::GrantMismatch)
            );
            assert_eq!(state(&aggregate), before);
        }
        // Grant còn-cũ trình cho khởi tạo mất-cũ và ngược lại (nghĩa
        // vụ khác tập đóng) cũng bị chặn ở gắn kết biến thể.
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(10),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10)
                ),
                policy(),
                at(10),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        // Nghĩa vụ exact của grant mint thật theo biến thể.
        assert_eq!(
            grant(
                &f,
                AccountRestriction::None,
                EmailChangeVariant::WithOldEmailAccess,
                f.current,
                f.new_email,
                operation,
                at(10),
            )
            .obligations(),
            &[SensitiveActionObligation::VerifyOldAndNewEmailOtp]
        );
        assert_eq!(
            grant(
                &f,
                AccountRestriction::None,
                EmailChangeVariant::WithoutOldEmailAccess,
                f.current,
                f.new_email,
                operation,
                at(10),
            )
            .obligations(),
            &[
                SensitiveActionObligation::VerifyNewEmailOtp,
                SensitiveActionObligation::EmailChangeSafetyWait,
            ]
        );
    }

    #[test]
    fn assertion_transplant_every_axis_rejected() {
        let f = fx();
        let operation = EmailChangeOperationId::new();
        let other_operation = EmailChangeOperationId::new();
        // (khẳng định cũ, khẳng định mới) tráo từng trục.
        let cases: Vec<(VerifiedEmailOtpAssertion, VerifiedEmailOtpAssertion)> = vec![
            // Tráo mục đích cũ/mới.
            (
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.current,
                    at(10),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10),
                ),
            ),
            (
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.new_email,
                    at(10),
                ),
            ),
            // Tráo danh tính.
            (
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.new_email,
                    at(10),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10),
                ),
            ),
            (
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.current,
                    at(10),
                ),
            ),
            (
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.other_email,
                    at(10),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10),
                ),
            ),
            // Tráo thao tác.
            (
                otp_fresh(
                    &f,
                    other_operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10),
                ),
            ),
            (
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10),
                ),
                otp_fresh(
                    &f,
                    other_operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10),
                ),
            ),
            // Tráo tài khoản.
            (
                VerifiedEmailOtpAssertion::from_server_verification(
                    f.other_account,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10),
                    at(310),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10),
                ),
            ),
        ];
        for (old_otp, new_otp) in cases {
            let mut aggregate = agg(&f);
            let before = state(&aggregate);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10),
                    ),
                    old_otp,
                    new_otp,
                    policy(),
                    at(10),
                ),
                Err(EmailChangeError::AssertionMismatch)
            );
            assert_eq!(state(&aggregate), before);
        }
    }

    #[test]
    fn grant_and_assertion_window_boundaries() {
        let f = fx();
        let operation = EmailChangeOperationId::new();
        // Grant hết hạn tại biên valid_until, grant tương lai.
        for (observed, valid, mint_now, now) in [
            (at(10), at(20), at(10), at(20)),
            (at(30), at(330), at(30), at(20)),
        ] {
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            let stale_grant = mint(
                &f,
                f.account,
                AccountRestriction::None,
                EmailChangeVariant::WithOldEmailAccess,
                f.current,
                f.new_email,
                operation,
                ReauthenticationMethod::VaultPassword,
                DeviceTrustState::TrustedPrimary,
                Some(f.device),
                SessionAuthentication::TrustedDevice,
                observed,
                valid,
                mint_now,
            )
            .unwrap();
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    stale_grant,
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        now
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        now
                    ),
                    policy(),
                    now,
                ),
                Err(EmailChangeError::GrantOutsideValidityWindow)
            );
            assert_eq!(aggregate.generation(), 1);
        }
        // Grant quan sát trước mốc sự kiện cuối (cửa sổ vẫn chứa now).
        let mut aggregate = agg(&f);
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.new_email,
            at(100),
        );
        let operation2 = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let old_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.new_email,
            f.third_email,
            operation2,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            at(50),
            at(350),
            at(50),
        )
        .unwrap();
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation2,
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                old_grant,
                otp_fresh(
                    &f,
                    operation2,
                    EmailOtpPurpose::OldEmailForChange,
                    f.new_email,
                    at(200)
                ),
                otp_fresh(
                    &f,
                    operation2,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(200)
                ),
                policy(),
                at(200),
            ),
            Err(EmailChangeError::GrantOutsideValidityWindow)
        );

        // Cửa sổ khẳng định: đúng trần qua, trần + 1 từ chối, biên
        // chứa, hết hạn, tương lai, valid <= observed, tràn độ dài.
        let window_cases: Vec<(
            UnixSeconds,
            UnixSeconds,
            UnixSeconds,
            Result<(), EmailChangeError>,
        )> = vec![
            (at(10), at(10 + OTP_CAP), at(10), Ok(())),
            (
                at(10),
                at(11 + OTP_CAP),
                at(10),
                Err(EmailChangeError::AssertionWindowTooLong),
            ),
            (at(10), at(310), at(309), Ok(())),
            (
                at(10),
                at(310),
                at(310),
                Err(EmailChangeError::AssertionOutsideValidityWindow),
            ),
            (
                at(30),
                at(330),
                at(20),
                Err(EmailChangeError::AssertionOutsideValidityWindow),
            ),
            (
                at(10),
                at(10),
                at(10),
                Err(EmailChangeError::AssertionOutsideValidityWindow),
            ),
            (
                at(20),
                at(10),
                at(15),
                Err(EmailChangeError::AssertionOutsideValidityWindow),
            ),
            (
                UnixSeconds::new(i64::MIN + 5),
                UnixSeconds::new(i64::MAX),
                at(10),
                Err(EmailChangeError::AssertionWindowTooLong),
            ),
        ];
        for (observed, valid, now, expected) in window_cases {
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            let result = apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    now,
                ),
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    observed,
                    valid,
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    now,
                ),
                policy(),
                now,
            )
            .map(|_| ());
            assert_eq!(
                result, expected,
                "observed {observed:?} valid {valid:?} now {now:?}"
            );
        }
        // Khẳng định quan sát trước mốc sự kiện cuối.
        let mut aggregate = agg(&f);
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.new_email,
            at(100),
        );
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation2,
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.new_email,
                    f.third_email,
                    operation2,
                    at(200),
                ),
                otp(
                    &f,
                    operation2,
                    EmailOtpPurpose::OldEmailForChange,
                    f.new_email,
                    at(50),
                    at(350)
                ),
                otp_fresh(
                    &f,
                    operation2,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(200)
                ),
                policy(),
                at(200),
            ),
            Err(EmailChangeError::AssertionOutsideValidityWindow)
        );
    }

    #[test]
    fn policy_non_positive_and_deadline_overflow_rejected() {
        let f = fx();
        for bad in [
            EmailChangePolicy {
                safety_wait_secs: 0,
                max_otp_assertion_window_secs: OTP_CAP,
            },
            EmailChangePolicy {
                safety_wait_secs: -1,
                max_otp_assertion_window_secs: OTP_CAP,
            },
            EmailChangePolicy {
                safety_wait_secs: WAIT,
                max_otp_assertion_window_secs: 0,
            },
            EmailChangePolicy {
                safety_wait_secs: WAIT,
                max_otp_assertion_window_secs: -5,
            },
        ] {
            // Khởi tạo.
            let mut aggregate = agg(&f);
            let operation = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    EmailChangeId::new(),
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithoutOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    bad,
                    at(10),
                ),
                Err(EmailChangeError::InvalidPolicy)
            );
            assert_eq!(aggregate.generation(), 1);
            // Áp dụng ngay.
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    bad,
                    at(10),
                ),
                Err(EmailChangeError::InvalidPolicy)
            );
            // Hủy.
            let (mut aggregate, _op, change) = pending_agg(&f);
            let cancel_op = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.cancel_pending(
                    cancel_op,
                    change,
                    &snap,
                    old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                    bad,
                    at(20),
                ),
                Err(EmailChangeError::InvalidPolicy)
            );
            assert!(aggregate.pending_change().is_some());
        }
        // Deadline tràn: now gần i64::MAX cộng thời gian chờ.
        let late = UnixSeconds::new(i64::MAX - 10);
        let mut aggregate =
            AccountEmailChange::create(f.account, f.current, UnixSeconds::new(i64::MAX - 1000));
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let late_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            late,
            UnixSeconds::new(i64::MAX - 5),
            late,
        )
        .unwrap();
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                late_grant,
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    late,
                    UnixSeconds::new(i64::MAX - 5)
                ),
                EmailChangePolicy {
                    safety_wait_secs: WAIT,
                    max_otp_assertion_window_secs: OTP_CAP
                },
                late,
            ),
            Err(EmailChangeError::Overflow)
        );
        assert_eq!(aggregate.generation(), 1);
        assert_eq!(aggregate.pending_change(), None);
    }

    #[test]
    fn same_email_and_availability_rejected_all_transitions() {
        let f = fx();
        // Đích trùng email hiện tại: áp dụng + khởi tạo.
        let operation = EmailChangeOperationId::new();
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.current,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.current,
                    operation,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.current,
                    at(10)
                ),
                policy(),
                at(10),
            ),
            Err(EmailChangeError::SameEmailIdentity)
        );
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.current,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.current,
                    f.current,
                    operation,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.current,
                    at(10)
                ),
                policy(),
                at(10),
            ),
            Err(EmailChangeError::SameEmailIdentity)
        );
        // Khả dụng Unavailable/Unknown ở cả ba chuyển có đích.
        for (availability, error) in [
            (
                EmailIdentityAvailability::Unavailable,
                EmailChangeError::EmailUnavailable,
            ),
            (
                EmailIdentityAvailability::Unknown,
                EmailChangeError::EmailAvailabilityUnknown,
            ),
        ] {
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    availability,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    policy(),
                    at(10),
                ),
                Err(error)
            );
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    EmailChangeId::new(),
                    f.new_email,
                    &snap,
                    availability,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithoutOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    policy(),
                    at(10),
                ),
                Err(error)
            );
            // Hoàn tất: giữ nguyên lần chờ, không tự hủy; khả dụng trở
            // lại thì hoàn tất được.
            let (mut aggregate, _op, change) = pending_agg(&f);
            let before = state(&aggregate);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.complete_pending(
                    EmailChangeOperationId::new(),
                    change,
                    &snap,
                    availability,
                    at(10 + WAIT),
                ),
                Err(error)
            );
            assert_eq!(state(&aggregate), before);
            let snap = snapshot(&f, &aggregate);
            assert!(
                aggregate
                    .complete_pending(
                        EmailChangeOperationId::new(),
                        change,
                        &snap,
                        EmailIdentityAvailability::Available,
                        at(10 + WAIT),
                    )
                    .is_ok()
            );
        }
    }

    #[test]
    fn pending_blocks_second_apply_and_initiate() {
        let f = fx();
        // Grant cũ mint trước lần chờ (Idle/hạn chế None tại at(10)),
        // trình sau khi đã pending chỉ để kiểm defense-in-depth của
        // aggregate; cổng hiện tại chặn thao tác mới ngay dưới đây.
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        let old_apply_grant = grant(
            &f,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.third_email,
            operation,
            at(10),
        );
        let old_initiate_grant = grant(
            &f,
            AccountRestriction::None,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.current,
            f.third_email,
            operation,
            at(10),
        );
        initiate_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            EmailChangeId::new(),
            f.new_email,
            at(10),
        );
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            snap.restriction,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.device)),
            }
        );
        // Cổng đường thường với hạn chế pending thật chặn thao tác mới
        // cả hai biến thể, không mint được grant để trình.
        for variant in [
            EmailChangeVariant::WithOldEmailAccess,
            EmailChangeVariant::WithoutOldEmailAccess,
        ] {
            assert_eq!(
                mint(
                    &f,
                    f.account,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Known(Some(f.device)),
                    },
                    variant,
                    f.current,
                    f.third_email,
                    operation,
                    ReauthenticationMethod::VaultPassword,
                    DeviceTrustState::TrustedPrimary,
                    Some(f.device),
                    SessionAuthentication::TrustedDevice,
                    at(20),
                    at(320),
                    at(20),
                )
                .err(),
                Some(SensitiveActionDenial::AccountRestricted),
                "{variant:?}"
            );
        }
        // Aggregate vẫn chặn grant cũ mint trước pending.
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                old_apply_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::PendingChangeAlreadyExists)
        );
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                old_initiate_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::PendingChangeAlreadyExists)
        );
        assert_eq!(state(&aggregate), before);
    }

    #[test]
    fn complete_before_deadline_rejected_boundary_passes() {
        let f = fx();
        let (mut aggregate, _op, change) = pending_agg(&f);
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(9 + WAIT),
            ),
            Err(EmailChangeError::SafetyWaitNotElapsed)
        );
        assert_eq!(state(&aggregate), before);
        let snap = snapshot(&f, &aggregate);
        assert!(
            aggregate
                .complete_pending(
                    EmailChangeOperationId::new(),
                    change,
                    &snap,
                    EmailIdentityAvailability::Available,
                    at(10 + WAIT),
                )
                .is_ok()
        );
    }

    #[test]
    fn cancel_channel_matrix_and_transplants() {
        let f = fx();
        // Kênh thiết bị: độ tin cậy/phiên không đủ đều từ chối.
        for (trust, session) in [
            (
                DeviceTrustState::Untrusted,
                SessionAuthentication::TrustedDevice,
            ),
            (
                DeviceTrustState::Revoked,
                SessionAuthentication::TrustedDevice,
            ),
            (
                DeviceTrustState::Unknown,
                SessionAuthentication::TrustedDevice,
            ),
            (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::OtpOnly,
            ),
            (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::PasskeyOnly,
            ),
            (
                DeviceTrustState::TrustedSecondary,
                SessionAuthentication::Unknown,
            ),
        ] {
            let (mut aggregate, _op, change) = pending_agg(&f);
            let before = state(&aggregate);
            let cancel_op = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.cancel_pending(
                    cancel_op,
                    change,
                    &snap,
                    trusted_cancel(&f, cancel_op, change, f.device, trust, session, at(20)),
                    policy(),
                    at(20),
                ),
                Err(EmailChangeError::CancellationNotAllowed),
                "trust {trust:?} session {session:?}"
            );
            assert_eq!(state(&aggregate), before);
        }
        // OTP email mới (danh tính đích) không hủy được; tráo tài
        // khoản/thao tác/change_id/danh tính ở cả hai kênh.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let other_change = EmailChangeId::new();
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        for evidence in [
            old_email_cancel(&f, cancel_op, change, f.new_email, at(20)),
            old_email_cancel(&f, cancel_op, change, f.other_email, at(20)),
            old_email_cancel(&f, EmailChangeOperationId::new(), change, f.current, at(20)),
            old_email_cancel(&f, cancel_op, other_change, f.current, at(20)),
            EmailChangeCancellationEvidence::OldEmail(
                VerifiedOldEmailCancellationAssertion::from_server_verification(
                    f.other_account,
                    cancel_op,
                    change,
                    f.current,
                    at(20),
                    at(320),
                ),
            ),
            trusted_cancel(
                &f,
                EmailChangeOperationId::new(),
                change,
                f.device,
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::TrustedDevice,
                at(20),
            ),
            trusted_cancel(
                &f,
                cancel_op,
                other_change,
                f.device,
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::TrustedDevice,
                at(20),
            ),
            EmailChangeCancellationEvidence::TrustedDevice(
                VerifiedTrustedDeviceCancellationAssertion::from_server_verification(
                    f.other_account,
                    cancel_op,
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(20),
                    at(320),
                ),
            ),
        ] {
            assert_eq!(
                aggregate.cancel_pending(cancel_op, change, &snap, evidence, policy(), at(20)),
                Err(EmailChangeError::AssertionMismatch)
            );
            assert!(aggregate.pending_change().is_some());
        }
        // Cửa sổ khẳng định hủy: quá trần, hết hạn, quan sát trước mốc
        // sự kiện cuối.
        for evidence in [
            EmailChangeCancellationEvidence::OldEmail(
                VerifiedOldEmailCancellationAssertion::from_server_verification(
                    f.account,
                    cancel_op,
                    change,
                    f.current,
                    at(20),
                    at(20 + OTP_CAP + 1),
                ),
            ),
            EmailChangeCancellationEvidence::OldEmail(
                VerifiedOldEmailCancellationAssertion::from_server_verification(
                    f.account,
                    cancel_op,
                    change,
                    f.current,
                    at(5),
                    at(305),
                ),
            ),
        ] {
            let result =
                aggregate.cancel_pending(cancel_op, change, &snap, evidence, policy(), at(20));
            assert!(matches!(
                result,
                Err(EmailChangeError::AssertionWindowTooLong
                    | EmailChangeError::AssertionOutsideValidityWindow)
            ));
            assert!(aggregate.pending_change().is_some());
        }
        // Hủy sau deadline được phép miễn chưa hoàn tất.
        let snap = snapshot(&f, &aggregate);
        assert!(
            aggregate
                .cancel_pending(
                    cancel_op,
                    change,
                    &snap,
                    old_email_cancel(&f, cancel_op, change, f.current, at(10 + WAIT + 500)),
                    policy(),
                    at(10 + WAIT + 500),
                )
                .is_ok()
        );
        assert_eq!(aggregate.current_email_identity(), f.current);
    }

    #[test]
    fn stale_change_id_and_no_pending_do_not_touch_new_pending() {
        let f = fx();
        // Hủy/hoàn tất khi Idle.
        let mut aggregate = agg(&f);
        let change = EmailChangeId::new();
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(10)),
                policy(),
                at(10),
            ),
            Err(EmailChangeError::NoPendingChange)
        );
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10),
            ),
            Err(EmailChangeError::NoPendingChange)
        );
        // Lần chờ cũ bị hủy, hết cooldown 24 giờ lần chờ mới khởi
        // tạo; hủy/hoàn tất của lần cũ phát lại (định danh thao tác
        // mới) là stale, không chạm lần chờ mới.
        let (mut aggregate, _op, old_change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                old_change,
                &snap,
                old_email_cancel(&f, cancel_op, old_change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let new_change = EmailChangeId::new();
        initiate_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            new_change,
            f.third_email,
            at(20 + COOLDOWN),
        );
        let before = state(&aggregate);
        let replay_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                replay_op,
                old_change,
                &snap,
                old_email_cancel(&f, replay_op, old_change, f.current, at(30 + COOLDOWN)),
                policy(),
                at(30 + COOLDOWN),
            ),
            Err(EmailChangeError::StaleChangeId)
        );
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                old_change,
                &snap,
                EmailIdentityAvailability::Available,
                at(20 + COOLDOWN + WAIT),
            ),
            Err(EmailChangeError::StaleChangeId)
        );
        assert_eq!(state(&aggregate), before);
        assert_eq!(aggregate.pending_change().unwrap().change_id, new_change);
    }

    #[test]
    fn snapshot_every_field_mismatch_and_inactive_unknown() {
        let f = fx();
        let operation = EmailChangeOperationId::new();
        let mut aggregate = agg(&f);
        let base = snapshot(&f, &aggregate);
        let cases: Vec<(EmailChangeSnapshot, EmailChangeError)> = vec![
            (
                EmailChangeSnapshot {
                    account_id: f.other_account,
                    ..base
                },
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    current_email: f.other_email,
                    ..base
                },
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                    ..base
                },
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    restriction: AccountRestriction::Unknown,
                    ..base
                },
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    account_state: AccountState::Inactive,
                    ..base
                },
                EmailChangeError::AccountNotActive,
            ),
            (
                EmailChangeSnapshot {
                    account_state: AccountState::Unknown,
                    ..base
                },
                EmailChangeError::AccountStateUnknown,
            ),
        ];
        for (snap, error) in cases {
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    policy(),
                    at(10),
                ),
                Err(error)
            );
            assert_eq!(aggregate.generation(), 1);
        }
        // Đang chờ: ảnh chụp hạn chế None/Unknown lệch, email hiện tại
        // lệch, tài khoản không hoạt động chặn cả hoàn tất lẫn hủy.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let base = snapshot(&f, &aggregate);
        for snap in [
            EmailChangeSnapshot {
                restriction: AccountRestriction::None,
                ..base
            },
            EmailChangeSnapshot {
                restriction: AccountRestriction::Unknown,
                ..base
            },
            EmailChangeSnapshot {
                current_email: f.new_email,
                ..base
            },
        ] {
            assert_eq!(
                aggregate.complete_pending(
                    EmailChangeOperationId::new(),
                    change,
                    &snap,
                    EmailIdentityAvailability::Available,
                    at(10 + WAIT),
                ),
                Err(EmailChangeError::SnapshotMismatch)
            );
        }
        for (account_state, error) in [
            (AccountState::Inactive, EmailChangeError::AccountNotActive),
            (AccountState::Unknown, EmailChangeError::AccountStateUnknown),
        ] {
            let snap = EmailChangeSnapshot {
                account_state,
                ..base
            };
            assert_eq!(
                aggregate.complete_pending(
                    EmailChangeOperationId::new(),
                    change,
                    &snap,
                    EmailIdentityAvailability::Available,
                    at(10 + WAIT),
                ),
                Err(error)
            );
            let cancel_op = EmailChangeOperationId::new();
            assert_eq!(
                aggregate.cancel_pending(
                    cancel_op,
                    change,
                    &snap,
                    old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                    policy(),
                    at(20),
                ),
                Err(error)
            );
            assert!(aggregate.pending_change().is_some());
        }
    }

    #[test]
    fn check_order_clock_conflict_snapshot_grant_assertion_specific() {
        let f = fx();
        // Đồng hồ lùi trước xung đột: thử lại khác fingerprint với
        // now lùi là ClockRollback.
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        apply_ok(&f, &mut aggregate, operation, f.new_email, at(100));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.third_email,
                    operation,
                    at(50)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(50)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(50)
                ),
                policy(),
                at(50),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        // Xung đột trước bằng chứng: grant hết hạn + khác fingerprint
        // vẫn là OperationConflict.
        let expired = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.third_email,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            at(100),
            at(110),
            at(100),
        )
        .unwrap();
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                expired,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(200)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(200)
                ),
                policy(),
                at(200),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        // Ảnh chụp trước grant, grant trước khẳng định, khẳng định
        // trước điều kiện riêng (đích trùng).
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        let bad_snap = EmailChangeSnapshot {
            current_email: f.other_email,
            ..snapshot(&f, &aggregate)
        };
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &bad_snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.other_email,
                    f.new_email,
                    operation,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.other_email,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10)
                ),
                policy(),
                at(10),
            ),
            Err(EmailChangeError::SnapshotMismatch)
        );
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.other_email,
                    f.new_email,
                    operation,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.other_email,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10)
                ),
                policy(),
                at(10),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.current,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.current,
                    operation,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.other_email,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.current,
                    at(10)
                ),
                policy(),
                at(10),
            ),
            Err(EmailChangeError::AssertionMismatch)
        );
    }

    #[test]
    fn retry_apply_already_applied_fresh_evidence_required_conflicts() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        apply_ok(&f, &mut aggregate, operation, f.new_email, at(10));
        let before = state(&aggregate);
        // Thử lại đúng fingerprint + bằng chứng tươi: AlreadyApplied,
        // không hiệu ứng/generation mới. Grant gắn cặp gốc từ/tới.
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyApplied)
        );
        assert_eq!(state(&aggregate), before);
        // Bằng chứng cũ khi thử lại bị từ chối: grant hết hạn, khẳng
        // định hết hạn, ảnh chụp cũ (email hiện tại là email cũ),
        // khả dụng Unknown.
        let expired_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            at(10),
            at(15),
            at(10),
        )
        .unwrap();
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                expired_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::GrantOutsideValidityWindow)
        );
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(20)
                ),
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10),
                    at(15)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::AssertionOutsideValidityWindow)
        );
        let stale_snap = EmailChangeSnapshot {
            current_email: f.current,
            ..snap
        };
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &stale_snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::SnapshotMismatch)
        );
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Unknown,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::EmailAvailabilityUnknown)
        );
        // Xung đột: khác đích, khác thiết bị, khác phương thức, khác
        // nguồn.
        let conflict_grants: Vec<(EmailIdentityId, SensitiveActionGrant)> = vec![
            (
                f.third_email,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.third_email,
                    operation,
                    at(20),
                ),
            ),
            (
                f.new_email,
                mint(
                    &f,
                    f.account,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    ReauthenticationMethod::VaultPassword,
                    DeviceTrustState::TrustedPrimary,
                    Some(f.other_device),
                    SessionAuthentication::TrustedDevice,
                    at(20),
                    at(320),
                    at(20),
                )
                .unwrap(),
            ),
            (
                f.new_email,
                mint(
                    &f,
                    f.account,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    ReauthenticationMethod::BiometricCurrentSet,
                    DeviceTrustState::TrustedPrimary,
                    Some(f.device),
                    SessionAuthentication::TrustedDevice,
                    at(20),
                    at(320),
                    at(20),
                )
                .unwrap(),
            ),
            (
                f.new_email,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.other_email,
                    f.new_email,
                    operation,
                    at(20),
                ),
            ),
        ];
        for (to, conflict_grant) in conflict_grants {
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    to,
                    &snap,
                    EmailIdentityAvailability::Available,
                    conflict_grant,
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(20)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        to,
                        at(20)
                    ),
                    policy(),
                    at(20),
                ),
                Err(EmailChangeError::OperationConflict)
            );
            assert_eq!(state(&aggregate), before);
        }
    }

    #[test]
    fn retry_initiate_already_pending_policy_bound_conflicts() {
        let f = fx();
        let (mut aggregate, operation, change) = pending_agg(&f);
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        // Grant thử lại mint đường riêng, binding/context từ bản ghi
        // pending (suy trước, không chép request).
        let binding = retry_binding(&aggregate);
        let retry_ctx = retry_context(&aggregate, binding);
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                mint_pending_retry_with(
                    retry_ctx,
                    binding,
                    retry_evidence(binding, at(20), at(320)),
                    at(20),
                )
                .unwrap(),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        assert_eq!(state(&aggregate), before);
        // Đổi thời gian chờ khi thử lại là xung đột (effective_at
        // fingerprint), kể cả ngắn hơn.
        for wait in [WAIT - 1, WAIT + 1, 1] {
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    change,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    mint_pending_retry_with(
                        retry_ctx,
                        binding,
                        retry_evidence(binding, at(20), at(320)),
                        at(20),
                    )
                    .unwrap(),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(20)
                    ),
                    EmailChangePolicy {
                        safety_wait_secs: wait,
                        max_otp_assertion_window_secs: OTP_CAP
                    },
                    at(20),
                ),
                Err(EmailChangeError::OperationConflict)
            );
        }
        // Khác change_id/đích/thiết bị/phương thức là xung đột.
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                mint_pending_retry_with(
                    retry_ctx,
                    binding,
                    retry_evidence(binding, at(20), at(320)),
                    at(20),
                )
                .unwrap(),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                mint_pending_retry_with(
                    retry_ctx,
                    binding,
                    retry_evidence(binding, at(20), at(320)),
                    at(20),
                )
                .unwrap(),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        // Bằng chứng cũ khi thử lại khởi tạo bị từ chối.
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                mint_pending_retry_with(
                    retry_ctx,
                    binding,
                    retry_evidence(binding, at(20), at(320)),
                    at(20),
                )
                .unwrap(),
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10),
                    at(15)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::AssertionOutsideValidityWindow)
        );
        assert_eq!(state(&aggregate), before);
    }

    #[test]
    fn retry_cancel_and_complete_already_outcomes_conflicts() {
        let f = fx();
        // Hủy kênh OTP: thử lại AlreadyCancelled, khác kênh/thiết bị/
        // change_id là xung đột, khẳng định cũ bị từ chối.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(30)),
                policy(),
                at(30),
            ),
            Ok(EmailChangeOutcome::AlreadyCancelled)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(30)
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                EmailChangeId::new(),
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(30)),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                EmailChangeCancellationEvidence::OldEmail(
                    VerifiedOldEmailCancellationAssertion::from_server_verification(
                        f.account,
                        cancel_op,
                        change,
                        f.current,
                        at(20),
                        at(25),
                    ),
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::AssertionOutsideValidityWindow)
        );
        assert_eq!(state(&aggregate), before);

        // Hủy kênh thiết bị: thử lại cùng thiết bị qua, khác thiết bị
        // xung đột, thiết bị nay bị thu hồi thì bằng chứng tươi từ chối.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(20),
                ),
                policy(),
                at(20),
            )
            .unwrap();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(30)
                ),
                policy(),
                at(30),
            ),
            Ok(EmailChangeOutcome::AlreadyCancelled)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.other_device,
                    DeviceTrustState::TrustedSecondary,
                    SessionAuthentication::TrustedDevice,
                    at(30)
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.device,
                    DeviceTrustState::Revoked,
                    SessionAuthentication::TrustedDevice,
                    at(30)
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::CancellationNotAllowed)
        );

        // Hoàn tất: thử lại AlreadyCompleted chỉ ảnh chụp + khả dụng,
        // khác change_id xung đột, ảnh chụp không hoạt động/khả dụng
        // Unknown khi thử lại bị từ chối.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let complete_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(20 + WAIT),
            ),
            Ok(EmailChangeOutcome::AlreadyCompleted)
        );
        assert_eq!(
            aggregate.complete_pending(
                complete_op,
                EmailChangeId::new(),
                &snap,
                EmailIdentityAvailability::Available,
                at(20 + WAIT),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        let inactive = EmailChangeSnapshot {
            account_state: AccountState::Inactive,
            ..snap
        };
        assert_eq!(
            aggregate.complete_pending(
                complete_op,
                change,
                &inactive,
                EmailIdentityAvailability::Available,
                at(20 + WAIT),
            ),
            Err(EmailChangeError::AccountNotActive)
        );
        assert_eq!(
            aggregate.complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Unknown,
                at(20 + WAIT),
            ),
            Err(EmailChangeError::EmailAvailabilityUnknown)
        );
        assert_eq!(state(&aggregate), before);
    }

    #[test]
    fn clock_rollback_every_transition() {
        let f = fx();
        let (mut aggregate, _op, change) = pending_agg(&f);
        let before = state(&aggregate);
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        // now = at(9) < last_event_at = at(10); grant dưới đây mint
        // tại at(9) trước lần chờ khởi tạo at(10) (Idle/None lúc mint),
        // trình cho snapshot pending chỉ kiểm đồng hồ lùi của
        // aggregate (defense-in-depth).
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.third_email,
                    operation,
                    at(9)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(9)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(9)
                ),
                policy(),
                at(9),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.current,
                    f.third_email,
                    operation,
                    at(9)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(9)
                ),
                policy(),
                at(9),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(
            aggregate.complete_pending(
                operation,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(9),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(
            aggregate.cancel_pending(
                operation,
                change,
                &snap,
                old_email_cancel(&f, operation, change, f.current, at(9)),
                policy(),
                at(9),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(state(&aggregate), before);
    }

    #[test]
    fn rehydrate_round_trip_and_expected_binding_mismatch() {
        let f = fx();
        // Idle mới, idle sau áp dụng, đang chờ, idle sau hủy, idle sau
        // hoàn tất: dựng lại khớp hàng rào.
        let aggregates: Vec<AccountEmailChange> = {
            let fresh = agg(&f);
            let mut applied = agg(&f);
            apply_ok(
                &f,
                &mut applied,
                EmailChangeOperationId::new(),
                f.new_email,
                at(10),
            );
            let (pending, _op, _change) = pending_agg(&f);
            let (mut cancelled, _op, change) = pending_agg(&f);
            let cancel_op = EmailChangeOperationId::new();
            let snap = snapshot(&f, &cancelled);
            cancelled
                .cancel_pending(
                    cancel_op,
                    change,
                    &snap,
                    old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                    policy(),
                    at(20),
                )
                .unwrap();
            let (mut completed, _op, change) = pending_agg(&f);
            let snap = snapshot(&f, &completed);
            completed
                .complete_pending(
                    EmailChangeOperationId::new(),
                    change,
                    &snap,
                    EmailIdentityAvailability::Available,
                    at(10 + WAIT),
                )
                .unwrap();
            vec![fresh, applied, pending, cancelled, completed]
        };
        for aggregate in &aggregates {
            let expected = ExpectedEmailChangeBinding {
                account_id: aggregate.account_id(),
                current_email: aggregate.current_email_identity(),
                generation: aggregate.generation(),
            };
            let rebuilt =
                AccountEmailChange::rehydrate(aggregate.to_record(), &expected, at(10 + WAIT))
                    .unwrap();
            assert_eq!(state(&rebuilt), state(aggregate));
            // Lệch từng trường hàng rào: SnapshotMismatch.
            for bad in [
                ExpectedEmailChangeBinding {
                    account_id: f.other_account,
                    ..expected
                },
                ExpectedEmailChangeBinding {
                    current_email: f.other_email,
                    ..expected
                },
                ExpectedEmailChangeBinding {
                    generation: expected.generation + 1,
                    ..expected
                },
            ] {
                assert_eq!(
                    AccountEmailChange::rehydrate(aggregate.to_record(), &bad, at(10 + WAIT))
                        .map(|_| ()),
                    Err(EmailChangeError::SnapshotMismatch)
                );
            }
        }
    }

    #[test]
    fn rehydrate_corrupt_record_every_invariant() {
        let f = fx();
        let (pending, _op, _change) = pending_agg(&f);
        let base = pending.to_record();
        let expected = ExpectedEmailChangeBinding {
            account_id: f.account,
            current_email: f.current,
            generation: 2,
        };
        let now = at(100);
        // Hàm dựng bản ghi hỏng từ bản ghi chờ hợp lệ, sửa một bất biến.
        let corrupt = |mutate: &dyn Fn(&mut AccountEmailChangeRecord)| {
            let mut record = AccountEmailChangeRecord::from_storage(
                base.account_id,
                base.current_email,
                base.generation,
                base.created_at,
                base.last_event_at,
                base.state,
                base.last_operation,
                base.initiation_history.clone(),
                base.last_cancelled_at,
            );
            mutate(&mut record);
            // Hàng rào neo theo bản ghi hỏng để lỗi là InvalidRecord,
            // không phải lệch hàng rào (trừ generation sửa kèm hàng rào).
            let expected = ExpectedEmailChangeBinding {
                account_id: record.account_id,
                current_email: record.current_email,
                generation: record.generation,
            };
            AccountEmailChange::rehydrate(record, &expected, now).map(|_| ())
        };
        let invalid = Err(EmailChangeError::InvalidRecord);
        assert_eq!(corrupt(&|r| r.generation = 0), invalid);
        assert_eq!(corrupt(&|r| r.created_at = at(11)), invalid);
        assert_eq!(corrupt(&|r| r.last_event_at = at(101)), invalid);
        // Bất biến lần chờ.
        let with_pending = |mutate: &dyn Fn(&mut PendingEmailChange)| {
            corrupt(&|r| {
                if let EmailChangeState::PendingSafetyWait(pending) = &mut r.state {
                    mutate(pending);
                }
            })
        };
        assert_eq!(with_pending(&|p| p.from = f.other_email), invalid);
        assert_eq!(with_pending(&|p| p.to = p.from), invalid);
        assert_eq!(with_pending(&|p| p.safety_wait_secs = 0), invalid);
        assert_eq!(with_pending(&|p| p.safety_wait_secs = -1), invalid);
        assert_eq!(with_pending(&|p| p.effective_at = at(9999)), invalid);
        assert_eq!(
            with_pending(&|p| {
                p.initiated_at = UnixSeconds::new(i64::MAX - 5);
                p.effective_at = UnixSeconds::new(i64::MAX);
            }),
            invalid
        );
        assert_eq!(
            with_pending(&|p| p.initiation_method = ReauthenticationMethod::BiometricCurrentSet),
            invalid
        );
        assert_eq!(with_pending(&|p| p.initiated_by_device = None), invalid);
        // Sửa trục khởi tạo lệch fingerprint đã ghi: InvalidRecord.
        assert_eq!(
            with_pending(&|p| p.initiated_by_device = Some(f.other_device)),
            invalid
        );
        assert_eq!(
            with_pending(&|p| p.change_id = EmailChangeId::new()),
            invalid
        );
        assert_eq!(corrupt(&|r| r.last_event_at = at(11)), invalid);
        assert_eq!(corrupt(&|r| r.generation = 1), invalid);
        assert_eq!(corrupt(&|r| r.last_operation = None), invalid);
        assert_eq!(
            corrupt(&|r| {
                if let Some(last) = &mut r.last_operation {
                    last.outcome = EmailChangeRecordedOutcome::Applied;
                }
            }),
            invalid
        );
        assert_eq!(
            corrupt(&|r| {
                if let Some(last) = &mut r.last_operation {
                    last.recorded_at = at(11);
                }
            }),
            invalid
        );
        assert_eq!(
            corrupt(&|r| {
                if let Some(last) = &mut r.last_operation {
                    last.resulting_current_email = f.new_email;
                }
            }),
            invalid
        );
        assert_eq!(
            corrupt(&|r| {
                if let Some(last) = &mut r.last_operation {
                    last.fingerprint = EmailChangeOperationFingerprint::CompletePending {
                        change_id: EmailChangeId::new(),
                        from: f.current,
                        to: f.new_email,
                    };
                }
            }),
            invalid
        );
        // Idle + thao tác khởi tạo, idle chưa thao tác mà generation > 1
        // hoặc mốc sự kiện khác mốc tạo.
        assert_eq!(corrupt(&|r| r.state = EmailChangeState::Idle), invalid);
        let fresh = agg(&f).to_record();
        let fresh_corrupt = |mutate: &dyn Fn(&mut AccountEmailChangeRecord)| {
            let mut record = AccountEmailChangeRecord::from_storage(
                fresh.account_id,
                fresh.current_email,
                fresh.generation,
                fresh.created_at,
                fresh.last_event_at,
                fresh.state,
                fresh.last_operation,
                fresh.initiation_history.clone(),
                fresh.last_cancelled_at,
            );
            mutate(&mut record);
            let expected = ExpectedEmailChangeBinding {
                account_id: record.account_id,
                current_email: record.current_email,
                generation: record.generation,
            };
            AccountEmailChange::rehydrate(record, &expected, now).map(|_| ())
        };
        assert_eq!(fresh_corrupt(&|r| r.generation = 2), invalid);
        assert_eq!(fresh_corrupt(&|r| r.last_event_at = at(5)), invalid);
        let _ = expected;
    }

    #[test]
    fn rehydrate_corrupt_idle_last_operation_variants() {
        let f = fx();
        // Bản ghi idle sau áp dụng/hủy/hoàn tất, sửa từng bất biến.
        let mut applied = agg(&f);
        apply_ok(
            &f,
            &mut applied,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        let (mut cancelled, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &cancelled);
        cancelled
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(20),
                ),
                policy(),
                at(20),
            )
            .unwrap();
        let (mut completed, _op, change) = pending_agg(&f);
        let snap = snapshot(&f, &completed);
        completed
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        let invalid = Err(EmailChangeError::InvalidRecord);
        for aggregate in [&applied, &cancelled, &completed] {
            let base = aggregate.to_record();
            let corrupt = |mutate: &dyn Fn(&mut AccountEmailChangeRecord)| {
                let mut record = AccountEmailChangeRecord::from_storage(
                    base.account_id,
                    base.current_email,
                    base.generation,
                    base.created_at,
                    base.last_event_at,
                    base.state,
                    base.last_operation,
                    base.initiation_history.clone(),
                    base.last_cancelled_at,
                );
                mutate(&mut record);
                let expected = ExpectedEmailChangeBinding {
                    account_id: record.account_id,
                    current_email: record.current_email,
                    generation: record.generation,
                };
                AccountEmailChange::rehydrate(record, &expected, at(10 + WAIT)).map(|_| ())
            };
            assert_eq!(corrupt(&|r| r.generation = 1), invalid);
            assert_eq!(
                corrupt(&|r| {
                    if let Some(last) = &mut r.last_operation {
                        last.recorded_at = at(1);
                    }
                }),
                invalid
            );
            assert_eq!(
                corrupt(&|r| {
                    if let Some(last) = &mut r.last_operation {
                        last.resulting_current_email = f.other_email;
                    }
                }),
                invalid
            );
            assert_eq!(
                corrupt(&|r| {
                    if let Some(last) = &mut r.last_operation {
                        last.outcome = EmailChangeRecordedOutcome::PendingInitiated;
                    }
                }),
                invalid
            );
        }
        // Áp dụng: đích không phải email hiện tại, nguồn trùng đích,
        // phương thức khóa khôi phục, thiết bị None.
        let base = applied.to_record();
        let corrupt_applied = |fingerprint: EmailChangeOperationFingerprint| {
            let mut record = AccountEmailChangeRecord::from_storage(
                base.account_id,
                base.current_email,
                base.generation,
                base.created_at,
                base.last_event_at,
                base.state,
                base.last_operation,
                base.initiation_history.clone(),
                base.last_cancelled_at,
            );
            if let Some(last) = &mut record.last_operation {
                last.fingerprint = fingerprint;
            }
            let expected = ExpectedEmailChangeBinding {
                account_id: record.account_id,
                current_email: record.current_email,
                generation: record.generation,
            };
            AccountEmailChange::rehydrate(record, &expected, at(100)).map(|_| ())
        };
        for fingerprint in [
            EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                device_id: Some(f.device),
                method: ReauthenticationMethod::VaultPassword,
                from: f.current,
                to: f.third_email,
            },
            EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                device_id: Some(f.device),
                method: ReauthenticationMethod::VaultPassword,
                from: f.new_email,
                to: f.new_email,
            },
            EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                device_id: Some(f.device),
                method: ReauthenticationMethod::RecoveryKey,
                from: f.current,
                to: f.new_email,
            },
            EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                device_id: None,
                method: ReauthenticationMethod::VaultPassword,
                from: f.current,
                to: f.new_email,
            },
            EmailChangeOperationFingerprint::CancelPending {
                change_id: EmailChangeId::new(),
                channel: EmailChangeCancellationChannel::TrustedDevice,
                device_id: None,
                from: f.new_email,
                to: f.third_email,
            },
            EmailChangeOperationFingerprint::CancelPending {
                change_id: EmailChangeId::new(),
                channel: EmailChangeCancellationChannel::OldEmailOtp,
                device_id: Some(f.device),
                from: f.new_email,
                to: f.third_email,
            },
            EmailChangeOperationFingerprint::CompletePending {
                change_id: EmailChangeId::new(),
                from: f.new_email,
                to: f.new_email,
            },
        ] {
            // Kết cục ghi phải khớp loại fingerprint để lỗi nằm ở bất
            // biến đang kiểm, không phải lệch kết cục.
            let outcome = match fingerprint {
                EmailChangeOperationFingerprint::ApplyWithOldEmailAccess { .. } => {
                    EmailChangeRecordedOutcome::Applied
                }
                EmailChangeOperationFingerprint::CancelPending { .. } => {
                    EmailChangeRecordedOutcome::PendingCancelled
                }
                _ => EmailChangeRecordedOutcome::PendingCompleted,
            };
            let mut record = AccountEmailChangeRecord::from_storage(
                base.account_id,
                base.current_email,
                base.generation,
                base.created_at,
                base.last_event_at,
                base.state,
                base.last_operation,
                base.initiation_history.clone(),
                base.last_cancelled_at,
            );
            if let Some(last) = &mut record.last_operation {
                last.fingerprint = fingerprint;
                last.outcome = outcome;
            }
            let expected = ExpectedEmailChangeBinding {
                account_id: record.account_id,
                current_email: record.current_email,
                generation: record.generation,
            };
            assert_eq!(
                AccountEmailChange::rehydrate(record, &expected, at(100)).map(|_| ()),
                invalid
            );
            let _ = corrupt_applied;
        }
    }

    #[test]
    fn generation_overflow_rejected_retry_still_works() {
        let f = fx();
        // Idle generation MAX sau áp dụng: chuyển mới tràn, thử lại
        // vẫn nhận kết cục đã ghi.
        let mut applied = agg(&f);
        let operation = EmailChangeOperationId::new();
        apply_ok(&f, &mut applied, operation, f.new_email, at(10));
        let mut record = applied.to_record();
        record.generation = u64::MAX;
        // Tài khoản già hơn cửa sổ khởi tạo: sàn lịch sử theo
        // generation chỉ áp khi chưa prune được, nên bản ghi
        // generation cực lớn chỉ dựng lại được ở tuổi này
        // (residual prune thật ở doc module).
        record.created_at = at(-WINDOW);
        let expected = ExpectedEmailChangeBinding {
            account_id: f.account,
            current_email: f.new_email,
            generation: u64::MAX,
        };
        let mut aggregate = AccountEmailChange::rehydrate(record, &expected, at(20)).unwrap();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyApplied)
        );
        let operation2 = EmailChangeOperationId::new();
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation2,
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.new_email,
                    f.third_email,
                    operation2,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation2,
                    EmailOtpPurpose::OldEmailForChange,
                    f.new_email,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation2,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::Overflow)
        );
        assert_eq!(aggregate.current_email_identity(), f.new_email);
        // Đang chờ generation MAX: hoàn tất/hủy tràn, lần chờ giữ nguyên.
        let (pending, _op, change) = pending_agg(&f);
        let mut record = pending.to_record();
        record.generation = u64::MAX;
        record.created_at = at(-WINDOW);
        let expected = ExpectedEmailChangeBinding {
            account_id: f.account,
            current_email: f.current,
            generation: u64::MAX,
        };
        let mut aggregate = AccountEmailChange::rehydrate(record, &expected, at(20)).unwrap();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            ),
            Err(EmailChangeError::Overflow)
        );
        let cancel_op = EmailChangeOperationId::new();
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::Overflow)
        );
        assert!(aggregate.pending_change().is_some());
    }

    #[test]
    fn debug_display_and_public_code_redacted_generic() {
        let f = fx();
        let (aggregate, operation, change) = pending_agg(&f);
        let secrets = [
            f.account.to_string(),
            f.device.to_string(),
            f.current.to_string(),
            f.new_email.to_string(),
            operation.to_string(),
            change.to_string(),
        ];
        let rendered = [
            format!("{aggregate:?}"),
            format!("{:?}", aggregate.to_record()),
            format!("{:?}", snapshot(&f, &aggregate)),
            format!("{:?}", aggregate.pending_change().unwrap()),
            format!("{:?}", aggregate.last_operation().unwrap()),
            format!(
                "{:?}",
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                )
            ),
            format!(
                "{:?}",
                old_email_cancel(&f, operation, change, f.current, at(20))
            ),
            format!(
                "{:?}",
                EmailChangeOutcome::PendingInitiated { effects: vec![] }
            ),
            format!(
                "{:?}",
                EmailChangeEffect::ReplaceCurrentEmailIdentity {
                    from: f.current,
                    to: f.new_email,
                }
            ),
        ];
        for text in rendered {
            for secret in &secrets {
                assert!(!text.contains(secret.as_str()), "leaked in {text}");
            }
        }
        // Mọi lỗi cùng Display + public_code generic.
        for error in [
            EmailChangeError::InvalidPolicy,
            EmailChangeError::ClockRollback,
            EmailChangeError::OperationConflict,
            EmailChangeError::SnapshotMismatch,
            EmailChangeError::AccountNotActive,
            EmailChangeError::AccountStateUnknown,
            EmailChangeError::PendingChangeAlreadyExists,
            EmailChangeError::NoPendingChange,
            EmailChangeError::StaleChangeId,
            EmailChangeError::EmailUnavailable,
            EmailChangeError::EmailAvailabilityUnknown,
            EmailChangeError::SameEmailIdentity,
            EmailChangeError::GrantMismatch,
            EmailChangeError::ObligationsMismatch,
            EmailChangeError::GrantMethodNotAllowed,
            EmailChangeError::GrantOutsideValidityWindow,
            EmailChangeError::AssertionMismatch,
            EmailChangeError::AssertionWindowTooLong,
            EmailChangeError::AssertionOutsideValidityWindow,
            EmailChangeError::CancellationNotAllowed,
            EmailChangeError::SafetyWaitNotElapsed,
            EmailChangeError::Overflow,
            EmailChangeError::InvalidRecord,
        ] {
            assert_eq!(error.to_string(), "email change not available");
            assert_eq!(error.public_code(), "email_change.not_available");
            assert_eq!(format!("{error:?}"), "EmailChangeError(..)");
        }
    }

    #[test]
    fn e2e_pending_retry_exact_axis_mismatches_and_flag_gates() {
        let f = fx();
        let (mut aggregate, operation, change) = pending_agg(&f);
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        let binding = retry_binding(&aggregate);
        let ctx = retry_context(&aggregate, binding);
        assert_eq!(
            ctx.restriction,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.device)),
            }
        );
        // Đổi email mới cả hai biến thể ở cổng thường khi đang chờ
        // thật: AccountRestricted, không mint được.
        for variant in [
            EmailChangeVariant::WithOldEmailAccess,
            EmailChangeVariant::WithoutOldEmailAccess,
        ] {
            assert_eq!(
                mint(
                    &f,
                    f.account,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Known(Some(f.device)),
                    },
                    variant,
                    f.current,
                    f.third_email,
                    EmailChangeOperationId::new(),
                    ReauthenticationMethod::VaultPassword,
                    DeviceTrustState::TrustedPrimary,
                    Some(f.device),
                    SessionAuthentication::TrustedDevice,
                    at(20),
                    at(320),
                    at(20),
                )
                .err(),
                Some(SensitiveActionDenial::AccountRestricted),
                "{variant:?}"
            );
        }
        // Thử lại exact binding từ bản ghi: grant cờ retry, nghĩa vụ
        // exact, AlreadyPending không đổi state/generation/last_op.
        let retry_grant = mint_pending_retry(&aggregate, binding, at(20));
        assert!(retry_grant.is_pending_email_change_retry());
        assert_eq!(
            retry_grant.obligations(),
            &[
                SensitiveActionObligation::VerifyNewEmailOtp,
                SensitiveActionObligation::EmailChangeSafetyWait,
            ]
        );
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        assert_eq!(state(&aggregate), before);

        // Lệch từng trục ở cổng thử lại: đúng mã từ chối, state nguyên.
        let mut other_device_ctx = ctx;
        other_device_ctx.device_id = Some(f.other_device);
        other_device_ctx.device_trust = DeviceTrustState::TrustedSecondary;
        let mut restriction_none_ctx = ctx;
        restriction_none_ctx.restriction = AccountRestriction::None;
        let mut restriction_unknown_ctx = ctx;
        restriction_unknown_ctx.restriction = AccountRestriction::Unknown;
        let mut inactive_ctx = ctx;
        inactive_ctx.account_state = AccountState::Inactive;
        let mut unknown_state_ctx = ctx;
        unknown_state_ctx.account_state = AccountState::Unknown;
        let stranger_binding = PendingEmailChangeRetryBinding {
            device_id: None,
            ..binding
        };
        let mut stranger_ctx = ctx;
        stranger_ctx.device_id = None;
        stranger_ctx.device_trust = DeviceTrustState::Untrusted;
        stranger_ctx.session_authentication = SessionAuthentication::OtpOnly;
        let biometric_binding = PendingEmailChangeRetryBinding {
            method: ReauthenticationMethod::BiometricCurrentSet,
            ..binding
        };
        let mismatch_cases: Vec<(
            SensitiveActionContext,
            PendingEmailChangeRetryBinding,
            VerifiedReauthentication,
            SensitiveActionDenial,
        )> = vec![
            // Tài khoản binding khác ngữ cảnh/bằng chứng.
            (
                ctx,
                PendingEmailChangeRetryBinding {
                    account_id: f.other_account,
                    ..binding
                },
                retry_evidence(binding, at(20), at(320)),
                SensitiveActionDenial::EvidenceMismatch,
            ),
            // UUID thao tác binding khác bằng chứng.
            (
                ctx,
                PendingEmailChangeRetryBinding {
                    operation_id: SensitiveOperationId::new(),
                    ..binding
                },
                retry_evidence(binding, at(20), at(320)),
                SensitiveActionDenial::EvidenceMismatch,
            ),
            // Current/new binding khác action bằng chứng.
            (
                ctx,
                PendingEmailChangeRetryBinding {
                    current_email: f.other_email,
                    ..binding
                },
                retry_evidence(binding, at(20), at(320)),
                SensitiveActionDenial::EvidenceMismatch,
            ),
            (
                ctx,
                PendingEmailChangeRetryBinding {
                    new_email: f.third_email,
                    ..binding
                },
                retry_evidence(binding, at(20), at(320)),
                SensitiveActionDenial::EvidenceMismatch,
            ),
            // Thiết bị nhất quán ngữ cảnh+bằng chứng nhưng khác binding.
            (
                other_device_ctx,
                binding,
                VerifiedReauthentication::from_server_verification_with_binding(
                    f.account,
                    Some(f.other_device),
                    binding.operation_id,
                    SensitiveAction::ChangeEmail {
                        variant: EmailChangeVariant::WithoutOldEmailAccess,
                        current_email: f.current,
                        new_email: f.new_email,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at(20),
                    at(320),
                    crate::sensitive_action::SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                ),
                SensitiveActionDenial::EvidenceMismatch,
            ),
            // Phương thức hợp lệ khác phương thức đã ghi trong binding.
            (
                ctx,
                PendingEmailChangeRetryBinding {
                    method: ReauthenticationMethod::RecoveryKey,
                    ..binding
                },
                retry_evidence(binding, at(20), at(320)),
                SensitiveActionDenial::EvidenceMismatch,
            ),
            // Sinh trắc học bị chặn ở bước phương thức.
            (
                ctx,
                biometric_binding,
                retry_evidence(biometric_binding, at(20), at(320)),
                SensitiveActionDenial::ReauthenticationMethodNotAllowed,
            ),
            // Bằng chứng action còn email cũ không khớp action tự dựng.
            (
                ctx,
                binding,
                VerifiedReauthentication::from_server_verification_with_binding(
                    f.account,
                    binding.device_id,
                    binding.operation_id,
                    SensitiveAction::ChangeEmail {
                        variant: EmailChangeVariant::WithOldEmailAccess,
                        current_email: f.current,
                        new_email: f.new_email,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at(20),
                    at(320),
                    crate::sensitive_action::SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                ),
                SensitiveActionDenial::EvidenceMismatch,
            ),
            (
                restriction_none_ctx,
                binding,
                retry_evidence(binding, at(20), at(320)),
                SensitiveActionDenial::AccountRestricted,
            ),
            (
                restriction_unknown_ctx,
                binding,
                retry_evidence(binding, at(20), at(320)),
                SensitiveActionDenial::RestrictionUnknown,
            ),
            (
                inactive_ctx,
                binding,
                retry_evidence(binding, at(20), at(320)),
                SensitiveActionDenial::AccountNotActive,
            ),
            (
                unknown_state_ctx,
                binding,
                retry_evidence(binding, at(20), at(320)),
                SensitiveActionDenial::AccountStateUnknown,
            ),
            // Máy lạ + mật khẩu két không thay khóa khôi phục.
            (
                stranger_ctx,
                stranger_binding,
                retry_evidence(stranger_binding, at(20), at(320)),
                SensitiveActionDenial::ReauthenticationMethodNotAllowed,
            ),
        ];
        for (case_ctx, case_binding, evidence, denial) in mismatch_cases {
            assert_eq!(
                mint_pending_retry_with(case_ctx, case_binding, evidence, at(20)).err(),
                Some(denial)
            );
            assert_eq!(state(&aggregate), before);
        }

        // Dương: khởi tạo khóa khôi phục máy lạ device None, thử lại
        // exact qua cổng retry và aggregate.
        let mut stranger_agg = agg(&f);
        let stranger_op = EmailChangeOperationId::new();
        let stranger_change = EmailChangeId::new();
        let stranger_snap = snapshot(&f, &stranger_agg);
        let stranger_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.current,
            f.new_email,
            stranger_op,
            ReauthenticationMethod::RecoveryKey,
            DeviceTrustState::Untrusted,
            None,
            SessionAuthentication::OtpOnly,
            at(10),
            at(310),
            at(10),
        )
        .unwrap();
        assert!(!stranger_grant.is_pending_email_change_retry());
        assert!(matches!(
            initiate_with(
                &mut stranger_agg,
                stranger_op,
                stranger_change,
                f.new_email,
                &stranger_snap,
                EmailIdentityAvailability::Available,
                stranger_grant,
                otp_fresh(
                    &f,
                    stranger_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10)
                ),
                policy(),
                at(10),
            ),
            Ok(EmailChangeOutcome::PendingInitiated { .. })
        ));
        let stranger_before = state(&stranger_agg);
        let stranger_snap = snapshot(&f, &stranger_agg);
        let stranger_binding = retry_binding(&stranger_agg);
        assert_eq!(stranger_binding.device_id, None);
        assert_eq!(stranger_binding.method, ReauthenticationMethod::RecoveryKey);
        let stranger_retry_grant = mint_pending_retry(&stranger_agg, stranger_binding, at(20));
        assert!(stranger_retry_grant.is_pending_email_change_retry());
        assert_eq!(stranger_retry_grant.device_id(), None);
        assert_eq!(
            initiate_with(
                &mut stranger_agg,
                stranger_op,
                stranger_change,
                f.new_email,
                &stranger_snap,
                EmailIdentityAvailability::Available,
                stranger_retry_grant,
                otp_fresh(
                    &f,
                    stranger_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        assert_eq!(state(&stranger_agg), stranger_before);

        // Grant retry binding bịa operation/cặp mới khi đang chờ:
        // mint được ở cổng (binding caller trình) nhưng aggregate
        // chặn khởi tạo mới, state nguyên.
        let fabricated_op = EmailChangeOperationId::new();
        let fabricated_binding = PendingEmailChangeRetryBinding {
            operation_id: SensitiveOperationId::from_uuid(fabricated_op.as_uuid()).unwrap(),
            new_email: f.third_email,
            ..binding
        };
        let fabricated_grant = mint_pending_retry_with(
            ctx,
            fabricated_binding,
            retry_evidence(fabricated_binding, at(20), at(320)),
            at(20),
        )
        .unwrap();
        assert!(fabricated_grant.is_pending_email_change_retry());
        assert_eq!(
            initiate_with(
                &mut aggregate,
                fabricated_op,
                EmailChangeId::new(),
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                fabricated_grant,
                otp_fresh(
                    &f,
                    fabricated_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::PendingChangeAlreadyExists)
        );
        assert_eq!(state(&aggregate), before);

        // Grant retry exact trình khác change/new cùng operation:
        // OperationConflict. Khác operation là thao tác mới khi đang
        // chờ nên PendingChangeAlreadyExists theo thứ tự
        // conflict→state. Khác thiết bị/phương thức fingerprint cũng
        // xung đột.
        for (presented_change, presented_new) in
            [(EmailChangeId::new(), f.new_email), (change, f.third_email)]
        {
            let retry_grant = mint_pending_retry(&aggregate, binding, at(20));
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    presented_change,
                    presented_new,
                    &snap,
                    EmailIdentityAvailability::Available,
                    retry_grant,
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        presented_new,
                        at(20)
                    ),
                    policy(),
                    at(20),
                ),
                Err(EmailChangeError::OperationConflict)
            );
            assert_eq!(state(&aggregate), before);
        }
        let other_op = EmailChangeOperationId::new();
        let retry_grant = mint_pending_retry(&aggregate, binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                other_op,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    other_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::PendingChangeAlreadyExists)
        );
        let device_binding = PendingEmailChangeRetryBinding {
            device_id: Some(f.other_device),
            ..binding
        };
        let device_grant = mint_pending_retry_with(
            other_device_ctx,
            device_binding,
            retry_evidence(device_binding, at(20), at(320)),
            at(20),
        )
        .unwrap();
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                device_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        let method_binding = PendingEmailChangeRetryBinding {
            method: ReauthenticationMethod::RecoveryKey,
            ..binding
        };
        let method_grant = mint_pending_retry_with(
            ctx,
            method_binding,
            retry_evidence(method_binding, at(20), at(320)),
            at(20),
        )
        .unwrap();
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                method_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(state(&aggregate), before);

        // Grant thường trình cho thử lại khởi tạo: GrantMismatch ở
        // bước gắn kết cờ (grant thường mint trước pending/lệch
        // đường, defense-in-depth).
        let normal_grant = grant(
            &f,
            AccountRestriction::None,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            at(20),
        );
        assert!(!normal_grant.is_pending_email_change_retry());
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                normal_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(state(&aggregate), before);

        // Grant retry trình cho áp dụng (thử lại áp dụng lẫn áp dụng
        // mới): GrantMismatch. Grant cờ true ở đây mint dưới hạn chế
        // chờ trình bày, chỉ kiểm defense-in-depth của aggregate —
        // thử lại áp dụng thật mint đường thường cờ false.
        let mut applied = agg(&f);
        let apply_op = EmailChangeOperationId::new();
        apply_ok(&f, &mut applied, apply_op, f.new_email, at(10));
        let applied_before = state(&applied);
        let applied_snap = snapshot(&f, &applied);
        let apply_binding = PendingEmailChangeRetryBinding {
            account_id: f.account,
            operation_id: SensitiveOperationId::from_uuid(apply_op.as_uuid()).unwrap(),
            current_email: f.current,
            new_email: f.new_email,
            device_id: Some(f.device),
            method: ReauthenticationMethod::VaultPassword,
        };
        let apply_retry_grant = mint_pending_retry_with(
            ctx,
            apply_binding,
            retry_evidence(apply_binding, at(20), at(320)),
            at(20),
        )
        .unwrap();
        assert!(apply_retry_grant.is_pending_email_change_retry());
        // Trình đúng operation áp dụng đã ghi: fingerprint biến thể
        // WithoutOld của grant retry khác fingerprint WithOld đã ghi
        // nên OperationConflict ở bước xung đột, trước grant.
        assert_eq!(
            apply_with(
                &f,
                &mut applied,
                apply_op,
                f.new_email,
                &applied_snap,
                EmailIdentityAvailability::Available,
                apply_retry_grant,
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(state(&applied), applied_before);
        // Trình cho áp dụng mới: GrantMismatch ở bước gắn kết grant
        // (biến thể + cờ retry đều không thuộc đường áp dụng).
        let new_apply_op = EmailChangeOperationId::new();
        let new_apply_binding = PendingEmailChangeRetryBinding {
            account_id: f.account,
            operation_id: SensitiveOperationId::from_uuid(new_apply_op.as_uuid()).unwrap(),
            current_email: f.new_email,
            new_email: f.third_email,
            device_id: Some(f.device),
            method: ReauthenticationMethod::VaultPassword,
        };
        let new_apply_retry_grant = mint_pending_retry_with(
            ctx,
            new_apply_binding,
            retry_evidence(new_apply_binding, at(20), at(320)),
            at(20),
        )
        .unwrap();
        assert!(new_apply_retry_grant.is_pending_email_change_retry());
        assert_eq!(
            apply_with(
                &f,
                &mut applied,
                new_apply_op,
                f.third_email,
                &applied_snap,
                EmailIdentityAvailability::Available,
                new_apply_retry_grant,
                otp_fresh(
                    &f,
                    new_apply_op,
                    EmailOtpPurpose::OldEmailForChange,
                    f.new_email,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    new_apply_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(state(&applied), applied_before);

        // Grant retry không khởi tạo mới sau khi lần chờ đã hủy:
        // aggregate Idle đòi grant thường, cờ true là GrantMismatch.
        let (mut cancelled, cancel_init_op, cancel_change) = pending_agg(&f);
        let cancelled_binding = retry_binding(&cancelled);
        let cancelled_retry_grant = mint_pending_retry(&cancelled, cancelled_binding, at(20));
        let cancel_op = EmailChangeOperationId::new();
        let cancelled_snap = snapshot(&f, &cancelled);
        cancelled
            .cancel_pending(
                cancel_op,
                cancel_change,
                &cancelled_snap,
                old_email_cancel(&f, cancel_op, cancel_change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let cancelled_before = state(&cancelled);
        let idle_snap = snapshot(&f, &cancelled);
        assert_eq!(
            initiate_with(
                &mut cancelled,
                cancel_init_op,
                cancel_change,
                f.new_email,
                &idle_snap,
                EmailIdentityAvailability::Available,
                cancelled_retry_grant,
                otp_fresh(
                    &f,
                    cancel_init_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(30)
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(state(&cancelled), cancelled_before);
    }

    #[test]
    fn retry_initiate_policy_wait_original_otp_cap_current() {
        let f = fx();
        let (mut aggregate, operation, change) = pending_agg(&f);
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        let binding = retry_binding(&aggregate);
        // safety_wait trình lại khác gốc (0/âm/cực lớn) là xung đột
        // fingerprint trước chính sách/grant/OTP.
        for wait in [0, -1, i64::MAX] {
            let grant = mint_pending_retry(&aggregate, binding, at(20));
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    change,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant,
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(20)
                    ),
                    EmailChangePolicy {
                        safety_wait_secs: wait,
                        max_otp_assertion_window_secs: OTP_CAP,
                    },
                    at(20),
                ),
                Err(EmailChangeError::OperationConflict),
                "wait {wait}"
            );
            assert_eq!(state(&aggregate), before);
        }
        // Wait đúng gốc nhưng trần OTP hiện hành 0: InvalidPolicy.
        let grant = mint_pending_retry(&aggregate, binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                EmailChangePolicy {
                    safety_wait_secs: WAIT,
                    max_otp_assertion_window_secs: 0,
                },
                at(20),
            ),
            Err(EmailChangeError::InvalidPolicy)
        );
        assert_eq!(state(&aggregate), before);
        // Trần OTP hiện hành khác lúc khởi tạo (600): trần nhỏ hơn
        // 120, khẳng định trong trần qua, vượt trần bị chặn dù cửa sổ
        // 300 vẫn trong trần gốc.
        let grant = mint_pending_retry(&aggregate, binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant,
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20),
                    at(120),
                ),
                EmailChangePolicy {
                    safety_wait_secs: WAIT,
                    max_otp_assertion_window_secs: 120,
                },
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        let grant = mint_pending_retry(&aggregate, binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                EmailChangePolicy {
                    safety_wait_secs: WAIT,
                    max_otp_assertion_window_secs: 120,
                },
                at(20),
            ),
            Err(EmailChangeError::AssertionWindowTooLong)
        );
        // Trần hiện hành đúng trần CTO 600: khẳng định cửa sổ 600
        // qua dù vượt trần nhỏ hơn ở đoạn trên.
        let grant = mint_pending_retry(&aggregate, binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant,
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20),
                    at(620),
                ),
                EmailChangePolicy {
                    safety_wait_secs: WAIT,
                    max_otp_assertion_window_secs: 600,
                },
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        assert_eq!(state(&aggregate), before);
    }

    #[test]
    fn check_order_availability_policy_conflict_locked() {
        let f = fx();
        let invalid_policy = EmailChangePolicy {
            safety_wait_secs: 0,
            max_otp_assertion_window_secs: 0,
        };
        // Khởi tạo/áp dụng mới: khả dụng trước chính sách.
        for (availability, error) in [
            (
                EmailIdentityAvailability::Unavailable,
                EmailChangeError::EmailUnavailable,
            ),
            (
                EmailIdentityAvailability::Unknown,
                EmailChangeError::EmailAvailabilityUnknown,
            ),
        ] {
            let operation = EmailChangeOperationId::new();
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    availability,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    invalid_policy,
                    at(10),
                ),
                Err(error)
            );
            assert_eq!(aggregate.generation(), 1);
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    EmailChangeId::new(),
                    f.new_email,
                    &snap,
                    availability,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithoutOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    invalid_policy,
                    at(10),
                ),
                Err(error)
            );
            assert_eq!(aggregate.generation(), 1);
        }
        // Ảnh chụp/trạng thái trước khả dụng + chính sách.
        let operation = EmailChangeOperationId::new();
        let mut aggregate = agg(&f);
        let bad_snap = EmailChangeSnapshot {
            current_email: f.other_email,
            ..snapshot(&f, &aggregate)
        };
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &bad_snap,
                EmailIdentityAvailability::Unavailable,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10)
                ),
                invalid_policy,
                at(10),
            ),
            Err(EmailChangeError::SnapshotMismatch)
        );
        let (mut pending, pending_op, pending_change) = pending_agg(&f);
        let pending_before = state(&pending);
        let pending_snap = snapshot(&f, &pending);
        // Grant thường None ở đây là grant cũ defense-in-depth;
        // trạng thái pending xét trước khả dụng/chính sách/grant.
        assert_eq!(
            initiate_with(
                &mut pending,
                EmailChangeOperationId::new(),
                EmailChangeId::new(),
                f.third_email,
                &pending_snap,
                EmailIdentityAvailability::Unavailable,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.current,
                    f.third_email,
                    EmailChangeOperationId::new(),
                    at(20)
                ),
                otp_fresh(
                    &f,
                    pending_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                invalid_policy,
                at(20),
            ),
            Err(EmailChangeError::PendingChangeAlreadyExists)
        );
        assert_eq!(state(&pending), pending_before);
        // Chính sách trước grant: grant lệch cặp + trần OTP 0 vẫn
        // InvalidPolicy (wait đúng để không xung đột ở khởi tạo mới
        // không áp dụng; ở đây thao tác mới).
        let cap_zero = EmailChangePolicy {
            safety_wait_secs: WAIT,
            max_otp_assertion_window_secs: 0,
        };
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.other_email,
                    f.new_email,
                    operation,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10)
                ),
                cap_zero,
                at(10),
            ),
            Err(EmailChangeError::InvalidPolicy)
        );
        // Grant (gồm cờ) trước OTP: grant thường cho thử lại khởi tạo
        // + OTP sai danh tính vẫn GrantMismatch.
        let normal_grant = grant(
            &f,
            AccountRestriction::None,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.current,
            f.new_email,
            pending_op,
            at(20),
        );
        assert_eq!(
            initiate_with(
                &mut pending,
                pending_op,
                pending_change,
                f.new_email,
                &pending_snap,
                EmailIdentityAvailability::Available,
                normal_grant,
                otp_fresh(
                    &f,
                    pending_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(state(&pending), pending_before);

        // Thử lại khác fingerprint + trần OTP 0 (wait đúng) là
        // OperationConflict ở khởi tạo/áp dụng/hủy: xung đột trước
        // ảnh chụp/khả dụng/chính sách/grant/OTP.
        let pending_binding = retry_binding(&pending);
        let retry_grant = mint_pending_retry(&pending, pending_binding, at(20));
        let bad_pending_snap = EmailChangeSnapshot {
            current_email: f.third_email,
            ..pending_snap
        };
        assert_eq!(
            initiate_with(
                &mut pending,
                pending_op,
                EmailChangeId::new(),
                f.new_email,
                &bad_pending_snap,
                EmailIdentityAvailability::Unavailable,
                retry_grant,
                otp_fresh(
                    &f,
                    pending_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                cap_zero,
                at(20),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(state(&pending), pending_before);
        let mut applied = agg(&f);
        let apply_op = EmailChangeOperationId::new();
        apply_ok(&f, &mut applied, apply_op, f.new_email, at(10));
        let applied_snap = snapshot(&f, &applied);
        assert_eq!(
            apply_with(
                &f,
                &mut applied,
                apply_op,
                f.third_email,
                &applied_snap,
                EmailIdentityAvailability::Unavailable,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.third_email,
                    apply_op,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                cap_zero,
                at(20),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        let (mut cancelled, _init_op, cancel_change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let cancel_snap = snapshot(&f, &cancelled);
        cancelled
            .cancel_pending(
                cancel_op,
                cancel_change,
                &cancel_snap,
                old_email_cancel(&f, cancel_op, cancel_change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let cancelled_snap = snapshot(&f, &cancelled);
        assert_eq!(
            cancelled.cancel_pending(
                cancel_op,
                cancel_change,
                &cancelled_snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    cancel_change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(30)
                ),
                cap_zero,
                at(30),
            ),
            Err(EmailChangeError::OperationConflict)
        );

        // Hoàn tất: khả dụng trước điều kiện deadline.
        assert_eq!(
            pending.complete_pending(
                EmailChangeOperationId::new(),
                pending_change,
                &pending_snap,
                EmailIdentityAvailability::Unavailable,
                at(20),
            ),
            Err(EmailChangeError::EmailUnavailable)
        );
        assert_eq!(state(&pending), pending_before);
        // Thử lại exact khởi tạo: khả dụng Unavailable/Unknown xét
        // trước chính sách (trần OTP 0) và grant/OTP, pending nguyên.
        for (availability, error) in [
            (
                EmailIdentityAvailability::Unavailable,
                EmailChangeError::EmailUnavailable,
            ),
            (
                EmailIdentityAvailability::Unknown,
                EmailChangeError::EmailAvailabilityUnknown,
            ),
        ] {
            let retry_grant = mint_pending_retry(&pending, pending_binding, at(20));
            assert_eq!(
                initiate_with(
                    &mut pending,
                    pending_op,
                    pending_change,
                    f.new_email,
                    &pending_snap,
                    availability,
                    retry_grant,
                    otp_fresh(
                        &f,
                        pending_op,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(20)
                    ),
                    cap_zero,
                    at(20),
                ),
                Err(error)
            );
            assert_eq!(state(&pending), pending_before);
        }
    }

    #[test]
    fn obligations_and_method_device_consistent_matrix() {
        let f = fx();
        // Bảng nghĩa vụ duy nhất phía cổng exact hai biến thể; grant
        // thật của cổng mang đúng tập đó (aggregate kiểm lại theo
        // cùng bảng, không constructor grant test-only để dựng grant
        // sai nghĩa vụ).
        assert_eq!(
            email_change_obligations(EmailChangeVariant::WithOldEmailAccess),
            &[SensitiveActionObligation::VerifyOldAndNewEmailOtp]
        );
        assert_eq!(
            email_change_obligations(EmailChangeVariant::WithoutOldEmailAccess),
            &[
                SensitiveActionObligation::VerifyNewEmailOtp,
                SensitiveActionObligation::EmailChangeSafetyWait,
            ]
        );
        for variant in [
            EmailChangeVariant::WithOldEmailAccess,
            EmailChangeVariant::WithoutOldEmailAccess,
        ] {
            let operation = EmailChangeOperationId::new();
            let real_grant = grant(
                &f,
                AccountRestriction::None,
                variant,
                f.current,
                f.new_email,
                operation,
                at(10),
            );
            assert_eq!(real_grant.obligations(), email_change_obligations(variant));
            assert!(!real_grant.is_pending_email_change_retry());
        }
        let (pending, _op, _change) = pending_agg(&f);
        let binding = retry_binding(&pending);
        let retry_grant = mint_pending_retry(&pending, binding, at(20));
        assert_eq!(
            retry_grant.obligations(),
            email_change_obligations(EmailChangeVariant::WithoutOldEmailAccess)
        );
        assert!(retry_grant.is_pending_email_change_retry());
        // Ma trận method_device_consistent 2 biến thể × 4 phương thức
        // × device Some/None = 16 ca.
        let cases: [(
            EmailChangeVariant,
            ReauthenticationMethod,
            Option<DeviceId>,
            bool,
        ); 16] = [
            (
                EmailChangeVariant::WithOldEmailAccess,
                ReauthenticationMethod::VaultPassword,
                Some(f.device),
                true,
            ),
            (
                EmailChangeVariant::WithOldEmailAccess,
                ReauthenticationMethod::VaultPassword,
                None,
                false,
            ),
            (
                EmailChangeVariant::WithOldEmailAccess,
                ReauthenticationMethod::BiometricCurrentSet,
                Some(f.device),
                true,
            ),
            (
                EmailChangeVariant::WithOldEmailAccess,
                ReauthenticationMethod::BiometricCurrentSet,
                None,
                false,
            ),
            (
                EmailChangeVariant::WithOldEmailAccess,
                ReauthenticationMethod::RecoveryKey,
                Some(f.device),
                false,
            ),
            (
                EmailChangeVariant::WithOldEmailAccess,
                ReauthenticationMethod::RecoveryKey,
                None,
                false,
            ),
            (
                EmailChangeVariant::WithOldEmailAccess,
                ReauthenticationMethod::Unknown,
                Some(f.device),
                false,
            ),
            (
                EmailChangeVariant::WithOldEmailAccess,
                ReauthenticationMethod::Unknown,
                None,
                false,
            ),
            (
                EmailChangeVariant::WithoutOldEmailAccess,
                ReauthenticationMethod::VaultPassword,
                Some(f.device),
                true,
            ),
            (
                EmailChangeVariant::WithoutOldEmailAccess,
                ReauthenticationMethod::VaultPassword,
                None,
                false,
            ),
            (
                EmailChangeVariant::WithoutOldEmailAccess,
                ReauthenticationMethod::BiometricCurrentSet,
                Some(f.device),
                false,
            ),
            (
                EmailChangeVariant::WithoutOldEmailAccess,
                ReauthenticationMethod::BiometricCurrentSet,
                None,
                false,
            ),
            (
                EmailChangeVariant::WithoutOldEmailAccess,
                ReauthenticationMethod::RecoveryKey,
                Some(f.device),
                true,
            ),
            (
                EmailChangeVariant::WithoutOldEmailAccess,
                ReauthenticationMethod::RecoveryKey,
                None,
                true,
            ),
            (
                EmailChangeVariant::WithoutOldEmailAccess,
                ReauthenticationMethod::Unknown,
                Some(f.device),
                false,
            ),
            (
                EmailChangeVariant::WithoutOldEmailAccess,
                ReauthenticationMethod::Unknown,
                None,
                false,
            ),
        ];
        for (variant, method, device, expected) in cases {
            assert_eq!(
                method_device_consistent(variant, method, device),
                expected,
                "{variant:?} {method:?} {device:?}"
            );
        }
    }

    /// PoC bảo mật (Security Bug Hunter): bản ghi `Idle` mà thao tác
    /// cuối là hủy/hoàn tất ở `generation == 2` là lịch sử bất khả
    /// thi — hủy/hoàn tất luôn cần một lần khởi tạo chờ trước đó
    /// (`create` gen 1 → khởi tạo gen ≥ 2 → hủy/hoàn tất gen ≥ 3) —
    /// và hoàn tất ghi tại đúng mốc tạo cũng bất khả thi (khởi tạo
    /// không trước mốc tạo, chờ dương nên hoàn tất sau mốc tạo).
    /// Bản ghi độc như vậy không được dựng lại thành aggregate dùng
    /// được cho thử lại `AlreadyCancelled`/`AlreadyCompleted`.
    #[test]
    fn security_poc_rehydrate_impossible_cancel_complete_history() {
        let f = fx();
        let change = EmailChangeId::new();
        let cancel_record = |generation: u64, recorded_at: UnixSeconds| {
            AccountEmailChangeRecord::from_storage(
                f.account,
                f.current,
                generation,
                T0,
                recorded_at,
                EmailChangeState::Idle,
                Some(EmailChangeLastOperation {
                    id: EmailChangeOperationId::new(),
                    fingerprint: EmailChangeOperationFingerprint::CancelPending {
                        change_id: change,
                        channel: EmailChangeCancellationChannel::OldEmailOtp,
                        device_id: None,
                        from: f.current,
                        to: f.new_email,
                    },
                    outcome: EmailChangeRecordedOutcome::PendingCancelled,
                    recorded_at,
                    resulting_current_email: f.current,
                }),
                vec![T0],
                Some(recorded_at),
            )
        };
        let complete_record = |generation: u64, recorded_at: UnixSeconds| {
            AccountEmailChangeRecord::from_storage(
                f.account,
                f.new_email,
                generation,
                T0,
                recorded_at,
                EmailChangeState::Idle,
                Some(EmailChangeLastOperation {
                    id: EmailChangeOperationId::new(),
                    fingerprint: EmailChangeOperationFingerprint::CompletePending {
                        change_id: change,
                        from: f.current,
                        to: f.new_email,
                    },
                    outcome: EmailChangeRecordedOutcome::PendingCompleted,
                    recorded_at,
                    resulting_current_email: f.new_email,
                }),
                vec![T0],
                None,
            )
        };
        let rehydrate = |record: AccountEmailChangeRecord| {
            let expected = ExpectedEmailChangeBinding {
                account_id: record.account_id,
                current_email: record.current_email,
                generation: record.generation,
            };
            AccountEmailChange::rehydrate(record, &expected, at(10 + WAIT)).map(|_| ())
        };
        // Lịch sử bất khả thi: hủy/hoàn tất là thao tác đầu tiên.
        assert_eq!(
            rehydrate(cancel_record(2, at(20))),
            Err(EmailChangeError::InvalidRecord)
        );
        assert_eq!(
            rehydrate(complete_record(2, at(10 + WAIT))),
            Err(EmailChangeError::InvalidRecord)
        );
        // Hoàn tất tại đúng mốc tạo: chờ dương nên không thể.
        assert_eq!(
            rehydrate(complete_record(3, T0)),
            Err(EmailChangeError::InvalidRecord)
        );
        // Đối chứng hợp lệ: khởi tạo + hủy cùng giây tạo (gen 3) và
        // hoàn tất sau mốc tạo (gen 3) vẫn dựng lại được.
        assert_eq!(rehydrate(cancel_record(3, T0)), Ok(()));
        assert_eq!(rehydrate(complete_record(3, at(1))), Ok(()));
    }

    /// Khóa tấn công phát lại qua chuyển trung gian: hủy/hoàn tất
    /// exact của lần chờ cũ (cùng operation + change_id, bằng chứng
    /// hủy tươi) trình sau khi lần chờ mới đã khởi tạo phải stale,
    /// không chạm lần chờ mới; dùng lại operation của khởi tạo cho
    /// hủy/hoàn tất (khác loại) là xung đột.
    #[test]
    fn security_replay_exact_cancel_complete_after_intermediate_pending() {
        let f = fx();
        // Hủy exact lần cũ phát lại sau lần chờ mới.
        let (mut aggregate, init_op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        // Hết cooldown 24 giờ sau hủy mới khởi tạo lần chờ mới.
        initiate_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            EmailChangeId::new(),
            f.third_email,
            at(20 + COOLDOWN),
        );
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(30 + COOLDOWN)),
                policy(),
                at(30 + COOLDOWN),
            ),
            Err(EmailChangeError::StaleChangeId)
        );
        assert_eq!(state(&aggregate), before);
        let _ = init_op;

        // Hoàn tất exact lần cũ phát lại sau lần chờ mới.
        let (mut aggregate, _init_op, change) = pending_agg(&f);
        let complete_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        initiate_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            EmailChangeId::new(),
            f.third_email,
            at(20 + WAIT),
        );
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(30 + WAIT),
            ),
            Err(EmailChangeError::StaleChangeId)
        );
        assert_eq!(state(&aggregate), before);

        // Dùng lại operation khởi tạo cho hủy/hoàn tất: xung đột
        // khác loại, lần chờ nguyên.
        let (mut aggregate, init_op, change) = pending_agg(&f);
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                init_op,
                change,
                &snap,
                old_email_cancel(&f, init_op, change, f.current, at(20)),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(
            aggregate.complete_pending(
                init_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            ),
            Err(EmailChangeError::OperationConflict)
        );
        assert_eq!(state(&aggregate), before);
    }

    /// Khóa transplant grant thử lại sang lần chờ mới cùng cặp
    /// from/to/thiết bị/phương thức: grant cờ retry của lần chờ cũ
    /// không nhận `AlreadyPending` của lần chờ mới dù trình đúng
    /// operation/change của lần mới (UUID grant lệch) hay của lần cũ
    /// (không còn thao tác cuối). Thử lại exact sau deadline vẫn
    /// `AlreadyPending` và không dời deadline.
    #[test]
    fn security_retry_grant_transplant_new_pending_and_retry_after_deadline() {
        let f = fx();
        let (mut aggregate, operation, change) = pending_agg(&f);
        let binding = retry_binding(&aggregate);
        // Thử lại exact sau deadline: vẫn AlreadyPending, state nguyên.
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        let retry_grant = mint_pending_retry(&aggregate, binding, at(20 + WAIT));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20 + WAIT)
                ),
                policy(),
                at(20 + WAIT),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        assert_eq!(state(&aggregate), before);

        // Grant retry của lần chờ này, hủy rồi khởi tạo lần chờ mới
        // cùng cặp/thiết bị/phương thức: grant cũ không transplant.
        let stale_retry_grant = mint_pending_retry(&aggregate, binding, at(30 + WAIT));
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(40 + WAIT)),
                policy(),
                at(40 + WAIT),
            )
            .unwrap();
        let new_operation = EmailChangeOperationId::new();
        let new_change = EmailChangeId::new();
        // Hết cooldown 24 giờ sau hủy mới khởi tạo lần chờ mới.
        initiate_ok(
            &f,
            &mut aggregate,
            new_operation,
            new_change,
            f.new_email,
            at(40 + WAIT + COOLDOWN),
        );
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        // Trình đúng operation/change của lần chờ mới với grant cũ:
        // fingerprint khớp nhưng UUID grant lệch là GrantMismatch.
        assert_eq!(
            initiate_with(
                &mut aggregate,
                new_operation,
                new_change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                stale_retry_grant,
                otp_fresh(
                    &f,
                    new_operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(50 + WAIT + COOLDOWN)
                ),
                policy(),
                at(50 + WAIT + COOLDOWN),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(state(&aggregate), before);
    }

    /// QA biên thời gian: deadline -1/đúng/+1 với chờ tối thiểu 1
    /// giây, hủy đúng deadline, đua hủy/hoàn tất ở domain (bên thắng
    /// ghi trước, bên thua `NoPendingChange`), cửa sổ grant/khẳng
    /// định `observed == now == last_event_at`, `valid == now + 1`
    /// qua và `valid == now`/tương lai bị chặn ở từng khẳng định.
    #[test]
    fn qa_time_boundaries_deadline_race_and_window_edges() {
        let f = fx();
        let wait_one = EmailChangePolicy {
            safety_wait_secs: WAIT,
            max_otp_assertion_window_secs: OTP_CAP,
        };
        let initiate_wait_one = |aggregate: &mut AccountEmailChange| {
            let operation = EmailChangeOperationId::new();
            let change = EmailChangeId::new();
            let snap = snapshot(&f, aggregate);
            initiate_with(
                aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    T0,
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    T0,
                ),
                wait_one,
                T0,
            )
            .unwrap();
            change
        };
        // Khởi tạo cùng giây tạo; hoàn tất tại deadline - 1 bị chặn,
        // đúng deadline qua, deadline + 1 là thử lại/thao tác mới đều
        // không còn lần chờ.
        let mut aggregate = agg(&f);
        let change = initiate_wait_one(&mut aggregate);
        assert_eq!(aggregate.pending_change().unwrap().effective_at, at(WAIT));
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                T0,
            ),
            Err(EmailChangeError::SafetyWaitNotElapsed)
        );
        assert_eq!(state(&aggregate), before);
        let complete_op = EmailChangeOperationId::new();
        assert!(matches!(
            aggregate.complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(WAIT),
            ),
            Ok(EmailChangeOutcome::PendingCompleted { .. })
        ));
        // Đua: hoàn tất thắng tại deadline, hủy cùng giây thua.
        let snap = snapshot(&f, &aggregate);
        let cancel_op = EmailChangeOperationId::new();
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(1)),
                policy(),
                at(WAIT),
            ),
            Err(EmailChangeError::NoPendingChange)
        );
        // Thử lại hoàn tất cùng giây mốc cuối qua; deadline + 1 vẫn qua.
        for now in [at(WAIT), at(WAIT + 1)] {
            assert_eq!(
                aggregate.complete_pending(
                    complete_op,
                    change,
                    &snap,
                    EmailIdentityAvailability::Available,
                    now,
                ),
                Ok(EmailChangeOutcome::AlreadyCompleted)
            );
        }
        // Đua ngược: hủy đúng deadline thắng, hoàn tất cùng giây thua;
        // thử lại hủy cùng giây qua.
        let mut aggregate = agg(&f);
        let change = initiate_wait_one(&mut aggregate);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.other_device,
                    DeviceTrustState::TrustedSecondary,
                    SessionAuthentication::TrustedDevice,
                    at(WAIT),
                ),
                policy(),
                at(WAIT),
            ),
            Ok(EmailChangeOutcome::PendingCancelled { .. })
        ));
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(WAIT),
            ),
            Err(EmailChangeError::NoPendingChange)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.other_device,
                    DeviceTrustState::TrustedSecondary,
                    SessionAuthentication::TrustedDevice,
                    at(WAIT),
                ),
                policy(),
                at(WAIT),
            ),
            Ok(EmailChangeOutcome::AlreadyCancelled)
        );

        // Cửa sổ tối thiểu 1 giây: observed == now == last_event_at,
        // valid == now + 1, trần OTP đúng 1.
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let narrow_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            T0,
            at(1),
            T0,
        )
        .unwrap();
        assert!(matches!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                narrow_grant,
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    T0,
                    at(1)
                ),
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    T0,
                    at(1)
                ),
                EmailChangePolicy {
                    safety_wait_secs: WAIT,
                    max_otp_assertion_window_secs: 1,
                },
                T0,
            ),
            Ok(EmailChangeOutcome::Applied { .. })
        ));
        // valid == now bị chặn riêng ở grant, OTP cũ, OTP mới (mốc tạo
        // sớm hơn để không lẫn observed trước last_event_at); observed
        // tương lai bị chặn ở OTP.
        let early = || AccountEmailChange::create(f.account, f.current, at(-100));
        let mut aggregate = early();
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let expiring_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            at(0),
            at(10),
            at(0),
        )
        .unwrap();
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                expiring_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(10)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(10)
                ),
                policy(),
                at(10),
            ),
            Err(EmailChangeError::GrantOutsideValidityWindow)
        );
        for (old_window, new_window) in [
            ((at(0), at(10)), (at(10), at(310))),
            ((at(10), at(310)), (at(0), at(10))),
            ((at(11), at(311)), (at(10), at(310))),
            ((at(10), at(310)), (at(11), at(311))),
        ] {
            let mut aggregate = early();
            let operation = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            let before = state(&aggregate);
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10),
                    ),
                    otp(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        old_window.0,
                        old_window.1,
                    ),
                    otp(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        new_window.0,
                        new_window.1,
                    ),
                    policy(),
                    at(10),
                ),
                Err(EmailChangeError::AssertionOutsideValidityWindow),
                "old {old_window:?} new {new_window:?}"
            );
            assert_eq!(state(&aggregate), before);
        }
        // Khẳng định hủy: cửa sổ 1 giây đúng trần qua ở cả hai kênh;
        // valid == now và observed tương lai bị chặn ở cả hai kênh;
        // đúng trần tại valid - 1 qua, tại valid bị chặn.
        let cap_one = EmailChangePolicy {
            safety_wait_secs: WAIT,
            max_otp_assertion_window_secs: 1,
        };
        for trusted in [false, true] {
            let (mut aggregate, _op, change) = pending_agg(&f);
            let cancel_op = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            let evidence = if trusted {
                EmailChangeCancellationEvidence::TrustedDevice(
                    VerifiedTrustedDeviceCancellationAssertion::from_server_verification(
                        f.account,
                        cancel_op,
                        change,
                        f.device,
                        DeviceTrustState::TrustedPrimary,
                        SessionAuthentication::TrustedDevice,
                        at(20),
                        at(21),
                    ),
                )
            } else {
                EmailChangeCancellationEvidence::OldEmail(
                    VerifiedOldEmailCancellationAssertion::from_server_verification(
                        f.account,
                        cancel_op,
                        change,
                        f.current,
                        at(20),
                        at(21),
                    ),
                )
            };
            assert!(matches!(
                aggregate.cancel_pending(cancel_op, change, &snap, evidence, cap_one, at(20)),
                Ok(EmailChangeOutcome::PendingCancelled { .. })
            ));
            for (observed, valid) in [(at(19), at(20)), (at(21), at(22))] {
                let (mut aggregate, _op, change) = pending_agg(&f);
                let before = state(&aggregate);
                let cancel_op = EmailChangeOperationId::new();
                let snap = snapshot(&f, &aggregate);
                let evidence = if trusted {
                    EmailChangeCancellationEvidence::TrustedDevice(
                        VerifiedTrustedDeviceCancellationAssertion::from_server_verification(
                            f.account,
                            cancel_op,
                            change,
                            f.device,
                            DeviceTrustState::TrustedPrimary,
                            SessionAuthentication::TrustedDevice,
                            observed,
                            valid,
                        ),
                    )
                } else {
                    EmailChangeCancellationEvidence::OldEmail(
                        VerifiedOldEmailCancellationAssertion::from_server_verification(
                            f.account, cancel_op, change, f.current, observed, valid,
                        ),
                    )
                };
                assert_eq!(
                    aggregate.cancel_pending(cancel_op, change, &snap, evidence, policy(), at(20)),
                    Err(EmailChangeError::AssertionOutsideValidityWindow)
                );
                assert_eq!(state(&aggregate), before);
            }
        }
        for now in [at(19 + OTP_CAP), at(20 + OTP_CAP)] {
            let (mut aggregate, _op, change) = pending_agg(&f);
            let cancel_op = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            let result = aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                EmailChangeCancellationEvidence::OldEmail(
                    VerifiedOldEmailCancellationAssertion::from_server_verification(
                        f.account,
                        cancel_op,
                        change,
                        f.current,
                        at(20),
                        at(20 + OTP_CAP),
                    ),
                ),
                policy(),
                now,
            );
            if now == at(19 + OTP_CAP) {
                assert!(result.is_ok());
            } else {
                assert_eq!(
                    result,
                    Err(EmailChangeError::AssertionOutsideValidityWindow)
                );
            }
        }
    }

    /// QA hủy đủ kênh: ma trận độ tin cậy × phiên 5×4 đầy đủ (chỉ
    /// tin cậy chính/phụ + phiên thiết bị tin cậy qua) và thứ tự lỗi
    /// exact khi nhiều lỗi cùng lúc ở khẳng định hủy/OTP.
    #[test]
    fn qa_cancel_trust_session_matrix_and_exact_error_order() {
        let f = fx();
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Revoked,
            DeviceTrustState::Unknown,
        ] {
            for session in [
                SessionAuthentication::OtpOnly,
                SessionAuthentication::PasskeyOnly,
                SessionAuthentication::TrustedDevice,
                SessionAuthentication::Unknown,
            ] {
                let (mut aggregate, _op, change) = pending_agg(&f);
                let before = state(&aggregate);
                let cancel_op = EmailChangeOperationId::new();
                let snap = snapshot(&f, &aggregate);
                let result = aggregate.cancel_pending(
                    cancel_op,
                    change,
                    &snap,
                    trusted_cancel(&f, cancel_op, change, f.device, trust, session, at(20)),
                    policy(),
                    at(20),
                );
                let allowed = matches!(
                    trust,
                    DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary
                ) && session == SessionAuthentication::TrustedDevice;
                if allowed {
                    assert!(
                        matches!(result, Ok(EmailChangeOutcome::PendingCancelled { .. })),
                        "trust {trust:?} session {session:?}"
                    );
                } else {
                    assert_eq!(
                        result,
                        Err(EmailChangeError::CancellationNotAllowed),
                        "trust {trust:?} session {session:?}"
                    );
                    assert_eq!(state(&aggregate), before);
                }
            }
        }
        // Gắn kết trước độ tin cậy/cửa sổ; độ tin cậy/phiên trước cửa
        // sổ; độ dài cửa sổ trước observed-trước-mốc-cuối/chứa-now.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let before = state(&aggregate);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let too_long_valid = at(21 + OTP_CAP);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                EmailChangeCancellationEvidence::TrustedDevice(
                    VerifiedTrustedDeviceCancellationAssertion::from_server_verification(
                        f.other_account,
                        cancel_op,
                        change,
                        f.device,
                        DeviceTrustState::Revoked,
                        SessionAuthentication::OtpOnly,
                        at(20),
                        too_long_valid,
                    ),
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::AssertionMismatch)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                EmailChangeCancellationEvidence::TrustedDevice(
                    VerifiedTrustedDeviceCancellationAssertion::from_server_verification(
                        f.account,
                        cancel_op,
                        change,
                        f.device,
                        DeviceTrustState::Revoked,
                        SessionAuthentication::TrustedDevice,
                        at(20),
                        too_long_valid,
                    ),
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::CancellationNotAllowed)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                EmailChangeCancellationEvidence::TrustedDevice(
                    VerifiedTrustedDeviceCancellationAssertion::from_server_verification(
                        f.account,
                        cancel_op,
                        change,
                        f.device,
                        DeviceTrustState::TrustedPrimary,
                        SessionAuthentication::PasskeyOnly,
                        at(19),
                        at(20),
                    ),
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::CancellationNotAllowed)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                EmailChangeCancellationEvidence::OldEmail(
                    VerifiedOldEmailCancellationAssertion::from_server_verification(
                        f.account,
                        cancel_op,
                        change,
                        f.new_email,
                        at(20),
                        too_long_valid,
                    ),
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::AssertionMismatch)
        );
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                EmailChangeCancellationEvidence::OldEmail(
                    VerifiedOldEmailCancellationAssertion::from_server_verification(
                        f.account,
                        cancel_op,
                        change,
                        f.current,
                        at(5),
                        at(6 + OTP_CAP),
                    ),
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::AssertionWindowTooLong)
        );
        assert_eq!(state(&aggregate), before);
        // OTP cũ xét trước OTP mới: cũ quá dài thắng mới lệch gắn kết,
        // cũ lệch gắn kết thắng mới quá dài.
        for error in [
            EmailChangeError::AssertionWindowTooLong,
            EmailChangeError::AssertionMismatch,
        ] {
            let mut aggregate = agg(&f);
            let operation = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            let (old_otp, new_otp) = if error == EmailChangeError::AssertionWindowTooLong {
                (
                    otp(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(10),
                        at(11 + OTP_CAP),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.other_email,
                        at(10),
                    ),
                )
            } else {
                (
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.other_email,
                        at(10),
                    ),
                    otp(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10),
                        at(11 + OTP_CAP),
                    ),
                )
            };
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10),
                    ),
                    old_otp,
                    new_otp,
                    policy(),
                    at(10),
                ),
                Err(error)
            );
        }
    }
    /// QA chính sách/miền thời gian cực trị: `i64::MIN` ở từng trường
    /// chính sách bị chặn ở mọi chuyển nhận chính sách; chờ/trần
    /// `i64::MAX` và deadline đúng `i64::MAX` qua được, vượt một giây
    /// tràn; mốc `i64::MIN` dùng được; cửa sổ khẳng định tràn miền bị
    /// chặn kể cả trần `i64::MAX`. Tại `now == i64::MAX` hoàn tất
    /// (không bằng chứng) qua nhưng khẳng định hủy không thể chứa
    /// `now` vì `valid_until > i64::MAX` không biểu diễn được.
    #[test]
    fn qa_policy_and_time_domain_extremes() {
        let f = fx();
        for bad in [
            EmailChangePolicy {
                safety_wait_secs: i64::MIN,
                max_otp_assertion_window_secs: OTP_CAP,
            },
            EmailChangePolicy {
                safety_wait_secs: WAIT,
                max_otp_assertion_window_secs: i64::MIN,
            },
            EmailChangePolicy {
                safety_wait_secs: i64::MIN,
                max_otp_assertion_window_secs: i64::MIN,
            },
        ] {
            let operation = EmailChangeOperationId::new();
            let mut aggregate = agg(&f);
            let before = state(&aggregate);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(10)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    bad,
                    at(10),
                ),
                Err(EmailChangeError::InvalidPolicy)
            );
            assert_eq!(state(&aggregate), before);
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    EmailChangeId::new(),
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithoutOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10)
                    ),
                    bad,
                    at(10),
                ),
                Err(EmailChangeError::InvalidPolicy)
            );
            assert_eq!(state(&aggregate), before);
            let (mut aggregate, _op, change) = pending_agg(&f);
            let before = state(&aggregate);
            let cancel_op = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.cancel_pending(
                    cancel_op,
                    change,
                    &snap,
                    old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                    bad,
                    at(20),
                ),
                Err(EmailChangeError::InvalidPolicy)
            );
            assert_eq!(state(&aggregate), before);
        }

        let zero = UnixSeconds::new(0);
        let grant_at_zero = |variant, operation| {
            mint(
                &f,
                f.account,
                AccountRestriction::None,
                variant,
                f.current,
                f.new_email,
                operation,
                ReauthenticationMethod::VaultPassword,
                DeviceTrustState::TrustedPrimary,
                Some(f.device),
                SessionAuthentication::TrustedDevice,
                zero,
                UnixSeconds::new(300),
                zero,
            )
            .unwrap()
        };
        // Trần OTP đúng trần CTO 600, chờ i64::MAX (sàn): qua.
        let mut aggregate = AccountEmailChange::create(f.account, f.current, zero);
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert!(matches!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant_at_zero(EmailChangeVariant::WithOldEmailAccess, operation),
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    zero,
                    UnixSeconds::new(600),
                ),
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    zero,
                    UnixSeconds::new(600),
                ),
                EmailChangePolicy {
                    safety_wait_secs: i64::MAX,
                    max_otp_assertion_window_secs: 600,
                },
                zero,
            ),
            Ok(EmailChangeOutcome::Applied { .. })
        ));
        // Chờ i64::MAX từ 0: deadline đúng i64::MAX; hoàn tất MAX-1
        // bị chặn, MAX qua. Hủy tại MAX không chứa được cửa sổ khẳng
        // định nên bị chặn và lần chờ nguyên, sau đó hoàn tất qua.
        for cancel_at_max in [false, true] {
            let mut aggregate = AccountEmailChange::create(f.account, f.current, zero);
            let operation = EmailChangeOperationId::new();
            let change = EmailChangeId::new();
            let snap = snapshot(&f, &aggregate);
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant_at_zero(EmailChangeVariant::WithoutOldEmailAccess, operation),
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    zero,
                    UnixSeconds::new(300),
                ),
                EmailChangePolicy {
                    safety_wait_secs: i64::MAX,
                    max_otp_assertion_window_secs: OTP_CAP,
                },
                zero,
            )
            .unwrap();
            assert_eq!(
                aggregate.pending_change().unwrap().effective_at,
                UnixSeconds::new(i64::MAX)
            );
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                aggregate.complete_pending(
                    EmailChangeOperationId::new(),
                    change,
                    &snap,
                    EmailIdentityAvailability::Available,
                    UnixSeconds::new(i64::MAX - 1),
                ),
                Err(EmailChangeError::SafetyWaitNotElapsed)
            );
            if cancel_at_max {
                let before = state(&aggregate);
                let cancel_op = EmailChangeOperationId::new();
                assert_eq!(
                    aggregate.cancel_pending(
                        cancel_op,
                        change,
                        &snap,
                        EmailChangeCancellationEvidence::OldEmail(
                            VerifiedOldEmailCancellationAssertion::from_server_verification(
                                f.account,
                                cancel_op,
                                change,
                                f.current,
                                UnixSeconds::new(i64::MAX - 300),
                                UnixSeconds::new(i64::MAX),
                            ),
                        ),
                        policy(),
                        UnixSeconds::new(i64::MAX),
                    ),
                    Err(EmailChangeError::AssertionOutsideValidityWindow)
                );
                assert_eq!(state(&aggregate), before);
            }
            assert!(matches!(
                aggregate.complete_pending(
                    EmailChangeOperationId::new(),
                    change,
                    &snap,
                    EmailIdentityAvailability::Available,
                    UnixSeconds::new(i64::MAX),
                ),
                Ok(EmailChangeOutcome::PendingCompleted { .. })
            ));
        }
        // Deadline đúng MAX qua chờ thường; chờ dài hơn phần còn lại
        // một giây thì tràn, state nguyên.
        let start = UnixSeconds::new(i64::MAX - WAIT);
        let mut aggregate = AccountEmailChange::create(f.account, f.current, start);
        let operation = EmailChangeOperationId::new();
        let change = EmailChangeId::new();
        let snap = snapshot(&f, &aggregate);
        let late_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            start,
            UnixSeconds::new(start.get() + 300),
            start,
        )
        .unwrap();
        initiate_with(
            &mut aggregate,
            operation,
            change,
            f.new_email,
            &snap,
            EmailIdentityAvailability::Available,
            late_grant,
            otp(
                &f,
                operation,
                EmailOtpPurpose::NewEmailForChange,
                f.new_email,
                start,
                UnixSeconds::new(start.get() + 300),
            ),
            policy(),
            start,
        )
        .unwrap();
        assert_eq!(
            aggregate.pending_change().unwrap().effective_at,
            UnixSeconds::new(i64::MAX)
        );
        let mut aggregate = agg(&f);
        let before = state(&aggregate);
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    T0,
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    T0
                ),
                EmailChangePolicy {
                    safety_wait_secs: i64::MAX - T0.get() + 1,
                    max_otp_assertion_window_secs: OTP_CAP,
                },
                T0,
            ),
            Err(EmailChangeError::Overflow)
        );
        assert_eq!(state(&aggregate), before);

        // Mốc i64::MIN: áp dụng cùng giây tạo qua; khởi tạo chờ 1 giây
        // hoàn tất MIN bị chặn, MIN + 1 qua; rehydrate now == mốc cuối.
        let min = UnixSeconds::new(i64::MIN);
        let mut aggregate = AccountEmailChange::create(f.account, f.current, min);
        let expected = ExpectedEmailChangeBinding {
            account_id: f.account,
            current_email: f.current,
            generation: 1,
        };
        assert!(AccountEmailChange::rehydrate(aggregate.to_record(), &expected, min).is_ok());
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let min_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            min,
            UnixSeconds::new(i64::MIN + 300),
            min,
        )
        .unwrap();
        assert!(matches!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                min_grant,
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    min,
                    UnixSeconds::new(i64::MIN + 300),
                ),
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    min,
                    UnixSeconds::new(i64::MIN + 300),
                ),
                policy(),
                min,
            ),
            Ok(EmailChangeOutcome::Applied { .. })
        ));
        let mut aggregate = AccountEmailChange::create(f.account, f.current, min);
        let operation = EmailChangeOperationId::new();
        let change = EmailChangeId::new();
        let snap = snapshot(&f, &aggregate);
        let min_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            min,
            UnixSeconds::new(i64::MIN + 300),
            min,
        )
        .unwrap();
        initiate_with(
            &mut aggregate,
            operation,
            change,
            f.new_email,
            &snap,
            EmailIdentityAvailability::Available,
            min_grant,
            otp(
                &f,
                operation,
                EmailOtpPurpose::NewEmailForChange,
                f.new_email,
                min,
                UnixSeconds::new(i64::MIN + 300),
            ),
            EmailChangePolicy {
                safety_wait_secs: WAIT,
                max_otp_assertion_window_secs: OTP_CAP,
            },
            min,
        )
        .unwrap();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                min,
            ),
            Err(EmailChangeError::SafetyWaitNotElapsed)
        );
        assert!(
            aggregate
                .complete_pending(
                    EmailChangeOperationId::new(),
                    change,
                    &snap,
                    EmailIdentityAvailability::Available,
                    UnixSeconds::new(i64::MIN + WAIT),
                )
                .is_ok()
        );
        // Cửa sổ khẳng định [MIN, MAX): độ dài tràn miền, trần MAX
        // vẫn không chứa được.
        let mut aggregate = AccountEmailChange::create(f.account, f.current, min);
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let min_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.new_email,
            operation,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            min,
            UnixSeconds::new(i64::MIN + 300),
            min,
        )
        .unwrap();
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                min_grant,
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    min,
                    UnixSeconds::new(i64::MAX),
                ),
                otp(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    min,
                    UnixSeconds::new(i64::MIN + 300),
                ),
                EmailChangePolicy {
                    safety_wait_secs: WAIT,
                    max_otp_assertion_window_secs: OTP_CAP,
                },
                min,
            ),
            Err(EmailChangeError::AssertionWindowTooLong)
        );
    }
    /// QA đồng hồ lùi ở chuyển mới trên `Idle` và ở thử lại từng
    /// loại; ảnh chụp lệch từng trường ở từng chuyển mới và từng thử
    /// lại; khả dụng `Unavailable`/`Unknown` ở thử lại còn thiếu.
    /// Mọi từ chối giữ nguyên generation/last_event/last_op/state.
    #[test]
    fn qa_rollback_and_snapshot_matrix_every_transition_and_retry() {
        let f = fx();
        // Chuyển mới trên Idle với now trước mốc tạo: cả bốn chuyển
        // đều ClockRollback trước mọi kiểm khác (kể cả NoPendingChange).
        let mut aggregate = agg(&f);
        let before = state(&aggregate);
        let operation = EmailChangeOperationId::new();
        let change = EmailChangeId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(-1),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(-1)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(-1)
                ),
                policy(),
                at(-1),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(-1),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(-1)
                ),
                policy(),
                at(-1),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(
            aggregate.complete_pending(
                operation,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(-1),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(
            aggregate.cancel_pending(
                operation,
                change,
                &snap,
                old_email_cancel(&f, operation, change, f.current, at(-1)),
                policy(),
                at(-1),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(state(&aggregate), before);

        // Thử lại exact từng loại với now = recorded_at - 1.
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        apply_ok(&f, &mut aggregate, operation, f.new_email, at(10));
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(9),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(9)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(9)
                ),
                policy(),
                at(9),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(state(&aggregate), before);

        let (mut aggregate, operation, change) = pending_agg(&f);
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        let binding = retry_binding(&aggregate);
        let retry_grant = mint_pending_retry(&aggregate, binding, at(9));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(9)
                ),
                policy(),
                at(9),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(state(&aggregate), before);

        let (mut aggregate, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(19)),
                policy(),
                at(19),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(state(&aggregate), before);

        let (mut aggregate, _op, change) = pending_agg(&f);
        let complete_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(9 + WAIT),
            ),
            Err(EmailChangeError::ClockRollback)
        );
        assert_eq!(state(&aggregate), before);

        // Ảnh chụp lệch từng trường × từng chuyển mới.
        for transition in 0..4 {
            for case in 0..6 {
                let (mut aggregate, change) = if transition < 2 {
                    (agg(&f), EmailChangeId::new())
                } else {
                    let (aggregate, _op, change) = pending_agg(&f);
                    (aggregate, change)
                };
                let before = state(&aggregate);
                let base = snapshot(&f, &aggregate);
                let wrong_restriction = match base.restriction {
                    AccountRestriction::None => {
                        AccountRestriction::PendingEmailChangeWithoutOldEmail {
                            initiator: RestrictionInitiator::Unknown,
                        }
                    }
                    _ => AccountRestriction::None,
                };
                let (snap, error) = match case {
                    0 => (
                        EmailChangeSnapshot {
                            account_id: f.other_account,
                            ..base
                        },
                        EmailChangeError::SnapshotMismatch,
                    ),
                    1 => (
                        EmailChangeSnapshot {
                            current_email: f.other_email,
                            ..base
                        },
                        EmailChangeError::SnapshotMismatch,
                    ),
                    2 => (
                        EmailChangeSnapshot {
                            restriction: wrong_restriction,
                            ..base
                        },
                        EmailChangeError::SnapshotMismatch,
                    ),
                    3 => (
                        EmailChangeSnapshot {
                            restriction: AccountRestriction::Unknown,
                            ..base
                        },
                        EmailChangeError::SnapshotMismatch,
                    ),
                    4 => (
                        EmailChangeSnapshot {
                            account_state: AccountState::Inactive,
                            ..base
                        },
                        EmailChangeError::AccountNotActive,
                    ),
                    _ => (
                        EmailChangeSnapshot {
                            account_state: AccountState::Unknown,
                            ..base
                        },
                        EmailChangeError::AccountStateUnknown,
                    ),
                };
                let operation = EmailChangeOperationId::new();
                let result = match transition {
                    0 => apply_with(
                        &f,
                        &mut aggregate,
                        operation,
                        f.new_email,
                        &snap,
                        EmailIdentityAvailability::Available,
                        grant(
                            &f,
                            AccountRestriction::None,
                            EmailChangeVariant::WithOldEmailAccess,
                            f.current,
                            f.new_email,
                            operation,
                            at(20),
                        ),
                        otp_fresh(
                            &f,
                            operation,
                            EmailOtpPurpose::OldEmailForChange,
                            f.current,
                            at(20),
                        ),
                        otp_fresh(
                            &f,
                            operation,
                            EmailOtpPurpose::NewEmailForChange,
                            f.new_email,
                            at(20),
                        ),
                        policy(),
                        at(20),
                    )
                    .map(|_| ()),
                    1 => initiate_with(
                        &mut aggregate,
                        operation,
                        change,
                        f.new_email,
                        &snap,
                        EmailIdentityAvailability::Available,
                        grant(
                            &f,
                            AccountRestriction::None,
                            EmailChangeVariant::WithoutOldEmailAccess,
                            f.current,
                            f.new_email,
                            operation,
                            at(20),
                        ),
                        otp_fresh(
                            &f,
                            operation,
                            EmailOtpPurpose::NewEmailForChange,
                            f.new_email,
                            at(20),
                        ),
                        policy(),
                        at(20),
                    )
                    .map(|_| ()),
                    2 => aggregate
                        .complete_pending(
                            operation,
                            change,
                            &snap,
                            EmailIdentityAvailability::Available,
                            at(20),
                        )
                        .map(|_| ()),
                    _ => aggregate
                        .cancel_pending(
                            operation,
                            change,
                            &snap,
                            old_email_cancel(&f, operation, change, f.current, at(20)),
                            policy(),
                            at(20),
                        )
                        .map(|_| ()),
                };
                assert_eq!(result, Err(error), "transition {transition} case {case}");
                assert_eq!(state(&aggregate), before);
            }
        }

        // Ảnh chụp lệch ở thử lại từng loại (mỗi loại xoay một trường
        // khác nhau cộng trạng thái tài khoản) và khả dụng ở thử lại
        // áp dụng/hoàn tất.
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        apply_ok(&f, &mut aggregate, operation, f.new_email, at(10));
        let before = state(&aggregate);
        let base = snapshot(&f, &aggregate);
        for (snap, availability, error) in [
            (
                EmailChangeSnapshot {
                    account_id: f.other_account,
                    ..base
                },
                EmailIdentityAvailability::Available,
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                    ..base
                },
                EmailIdentityAvailability::Available,
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    account_state: AccountState::Inactive,
                    ..base
                },
                EmailIdentityAvailability::Available,
                EmailChangeError::AccountNotActive,
            ),
            (
                base,
                EmailIdentityAvailability::Unavailable,
                EmailChangeError::EmailUnavailable,
            ),
        ] {
            assert_eq!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    availability,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(20),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(20)
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(20)
                    ),
                    policy(),
                    at(20),
                ),
                Err(error)
            );
            assert_eq!(state(&aggregate), before);
        }

        let (mut aggregate, operation, change) = pending_agg(&f);
        let before = state(&aggregate);
        let base = snapshot(&f, &aggregate);
        for (snap, error) in [
            (
                EmailChangeSnapshot {
                    account_id: f.other_account,
                    ..base
                },
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    current_email: f.new_email,
                    ..base
                },
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    restriction: AccountRestriction::None,
                    ..base
                },
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    account_state: AccountState::Unknown,
                    ..base
                },
                EmailChangeError::AccountStateUnknown,
            ),
        ] {
            let binding = retry_binding(&aggregate);
            let retry_grant = mint_pending_retry(&aggregate, binding, at(20));
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    change,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    retry_grant,
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(20)
                    ),
                    policy(),
                    at(20),
                ),
                Err(error)
            );
            assert_eq!(state(&aggregate), before);
        }

        let (mut aggregate, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let before = state(&aggregate);
        let base = snapshot(&f, &aggregate);
        for (snap, error) in [
            (
                EmailChangeSnapshot {
                    current_email: f.new_email,
                    ..base
                },
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    restriction: AccountRestriction::Unknown,
                    ..base
                },
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    account_state: AccountState::Inactive,
                    ..base
                },
                EmailChangeError::AccountNotActive,
            ),
        ] {
            assert_eq!(
                aggregate.cancel_pending(
                    cancel_op,
                    change,
                    &snap,
                    old_email_cancel(&f, cancel_op, change, f.current, at(30)),
                    policy(),
                    at(30),
                ),
                Err(error)
            );
            assert_eq!(state(&aggregate), before);
        }

        let (mut aggregate, _op, change) = pending_agg(&f);
        let complete_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        let before = state(&aggregate);
        let base = snapshot(&f, &aggregate);
        for (snap, availability, error) in [
            (
                EmailChangeSnapshot {
                    account_id: f.other_account,
                    ..base
                },
                EmailIdentityAvailability::Available,
                EmailChangeError::SnapshotMismatch,
            ),
            (
                EmailChangeSnapshot {
                    restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                    ..base
                },
                EmailIdentityAvailability::Available,
                EmailChangeError::SnapshotMismatch,
            ),
            (
                base,
                EmailIdentityAvailability::Unavailable,
                EmailChangeError::EmailUnavailable,
            ),
        ] {
            assert_eq!(
                aggregate
                    .complete_pending(complete_op, change, &snap, availability, at(20 + WAIT),),
                Err(error)
            );
            assert_eq!(state(&aggregate), before);
        }
    }
    /// QA xung đột khác loại: operation của thao tác cuối trình cho
    /// bất kỳ loại chuyển nào khác đều `OperationConflict` (4×3),
    /// stale `change_id` xét sau ảnh chụp nhưng trước khả dụng/chính
    /// sách, và phát lại khởi tạo/áp dụng sau chuyển trung gian không
    /// nhận kết cục cũ.
    #[test]
    fn qa_cross_kind_conflicts_stale_order_and_replay_after_intermediate() {
        let f = fx();
        let now = at(20 + WAIT);
        for last_kind in 0..4 {
            let (mut aggregate, operation, change) = match last_kind {
                0 => {
                    let mut aggregate = agg(&f);
                    let operation = EmailChangeOperationId::new();
                    apply_ok(&f, &mut aggregate, operation, f.new_email, at(10));
                    (aggregate, operation, EmailChangeId::new())
                }
                1 => pending_agg(&f),
                2 => {
                    let (mut aggregate, _op, change) = pending_agg(&f);
                    let cancel_op = EmailChangeOperationId::new();
                    let snap = snapshot(&f, &aggregate);
                    aggregate
                        .cancel_pending(
                            cancel_op,
                            change,
                            &snap,
                            old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                            policy(),
                            at(20),
                        )
                        .unwrap();
                    (aggregate, cancel_op, change)
                }
                _ => {
                    let (mut aggregate, _op, change) = pending_agg(&f);
                    let complete_op = EmailChangeOperationId::new();
                    let snap = snapshot(&f, &aggregate);
                    aggregate
                        .complete_pending(
                            complete_op,
                            change,
                            &snap,
                            EmailIdentityAvailability::Available,
                            at(10 + WAIT),
                        )
                        .unwrap();
                    (aggregate, complete_op, change)
                }
            };
            let before = state(&aggregate);
            let current = aggregate.current_email_identity();
            let snap = snapshot(&f, &aggregate);
            for present_kind in 0..4 {
                if present_kind == last_kind {
                    continue;
                }
                let result = match present_kind {
                    0 => apply_with(
                        &f,
                        &mut aggregate,
                        operation,
                        f.third_email,
                        &snap,
                        EmailIdentityAvailability::Available,
                        grant(
                            &f,
                            AccountRestriction::None,
                            EmailChangeVariant::WithOldEmailAccess,
                            current,
                            f.third_email,
                            operation,
                            now,
                        ),
                        otp_fresh(
                            &f,
                            operation,
                            EmailOtpPurpose::OldEmailForChange,
                            current,
                            now,
                        ),
                        otp_fresh(
                            &f,
                            operation,
                            EmailOtpPurpose::NewEmailForChange,
                            f.third_email,
                            now,
                        ),
                        policy(),
                        now,
                    )
                    .map(|_| ()),
                    1 => initiate_with(
                        &mut aggregate,
                        operation,
                        EmailChangeId::new(),
                        f.third_email,
                        &snap,
                        EmailIdentityAvailability::Available,
                        grant(
                            &f,
                            AccountRestriction::None,
                            EmailChangeVariant::WithoutOldEmailAccess,
                            current,
                            f.third_email,
                            operation,
                            now,
                        ),
                        otp_fresh(
                            &f,
                            operation,
                            EmailOtpPurpose::NewEmailForChange,
                            f.third_email,
                            now,
                        ),
                        policy(),
                        now,
                    )
                    .map(|_| ()),
                    2 => aggregate
                        .cancel_pending(
                            operation,
                            change,
                            &snap,
                            old_email_cancel(&f, operation, change, current, now),
                            policy(),
                            now,
                        )
                        .map(|_| ()),
                    _ => aggregate
                        .complete_pending(
                            operation,
                            change,
                            &snap,
                            EmailIdentityAvailability::Available,
                            now,
                        )
                        .map(|_| ()),
                };
                assert_eq!(
                    result,
                    Err(EmailChangeError::OperationConflict),
                    "last {last_kind} present {present_kind}"
                );
                assert_eq!(state(&aggregate), before);
            }
        }

        // Stale sau ảnh chụp, trước khả dụng/chính sách/bằng chứng.
        let (mut aggregate, _op, _change) = pending_agg(&f);
        let before = state(&aggregate);
        let stale = EmailChangeId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                stale,
                &snap,
                EmailIdentityAvailability::Unavailable,
                at(10 + WAIT),
            ),
            Err(EmailChangeError::StaleChangeId)
        );
        let cancel_op = EmailChangeOperationId::new();
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                stale,
                &snap,
                old_email_cancel(&f, cancel_op, stale, f.current, at(20)),
                EmailChangePolicy {
                    safety_wait_secs: 0,
                    max_otp_assertion_window_secs: 0,
                },
                at(20),
            ),
            Err(EmailChangeError::StaleChangeId)
        );
        let bad_snap = EmailChangeSnapshot {
            account_state: AccountState::Inactive,
            ..snap
        };
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                stale,
                &bad_snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            ),
            Err(EmailChangeError::AccountNotActive)
        );
        assert_eq!(state(&aggregate), before);

        // Phát lại khởi tạo exact sau hủy trung gian: grant cờ retry
        // trình cho khởi tạo không còn là thao tác cuối là
        // GrantMismatch, không AlreadyPending/khởi tạo mới.
        let (mut aggregate, operation, change) = pending_agg(&f);
        let binding = retry_binding(&aggregate);
        let stale_retry_grant = mint_pending_retry(&aggregate, binding, at(20));
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                stale_retry_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(30)
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(state(&aggregate), before);

        // Phát lại khởi tạo exact sau hoàn tất trung gian cũng vậy
        // (cờ xét trước cửa sổ grant đã hết hạn).
        let (mut aggregate, operation, change) = pending_agg(&f);
        let binding = retry_binding(&aggregate);
        let stale_retry_grant = mint_pending_retry(&aggregate, binding, at(20));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                stale_retry_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20 + WAIT),
                ),
                policy(),
                at(20 + WAIT),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(state(&aggregate), before);

        // Phát lại áp dụng exact sau khởi tạo trung gian đang chờ:
        // PendingChangeAlreadyExists, không AlreadyApplied.
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        apply_ok(&f, &mut aggregate, operation, f.new_email, at(10));
        initiate_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            EmailChangeId::new(),
            f.third_email,
            at(20),
        );
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(30),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(30)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(30)
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::PendingChangeAlreadyExists)
        );
        assert_eq!(state(&aggregate), before);
    }
    /// QA generation tràn từng loại: chuyển mới ở `u64::MAX` tràn
    /// (áp dụng/khởi tạo/hủy/hoàn tất), thử lại exact từng loại vẫn
    /// nhận kết cục đã ghi ở `MAX`, `MAX - 1` chuyển thành công lên
    /// đúng `MAX`, và điều kiện riêng/bằng chứng xét trước tràn.
    #[test]
    fn qa_generation_overflow_every_kind_and_retry_at_max() {
        let f = fx();
        let with_generation =
            |aggregate: &AccountEmailChange, generation: u64, now: UnixSeconds| {
                let mut record = aggregate.to_record();
                record.generation = generation;
                // Già hơn cửa sổ khởi tạo để sàn lịch sử theo
                // generation (chỉ khi chưa prune được) không chặn
                // fixture tràn; xem residual prune ở doc module.
                record.created_at = at(-WINDOW);
                let expected = ExpectedEmailChangeBinding {
                    account_id: aggregate.account_id(),
                    current_email: aggregate.current_email_identity(),
                    generation,
                };
                AccountEmailChange::rehydrate(record, &expected, now).unwrap()
            };

        // Idle sau hủy ở MAX, xét sau cooldown 24 giờ để cô lập tràn:
        // thử lại hủy qua, áp dụng/khởi tạo mới tràn.
        let (mut cancelled, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &cancelled);
        cancelled
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let mut aggregate = with_generation(&cancelled, u64::MAX, at(20 + COOLDOWN));
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20 + COOLDOWN)),
                policy(),
                at(20 + COOLDOWN),
            ),
            Ok(EmailChangeOutcome::AlreadyCancelled)
        );
        for variant in [
            EmailChangeVariant::WithOldEmailAccess,
            EmailChangeVariant::WithoutOldEmailAccess,
        ] {
            let operation = EmailChangeOperationId::new();
            let result = match variant {
                EmailChangeVariant::WithOldEmailAccess => apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        variant,
                        f.current,
                        f.new_email,
                        operation,
                        at(20 + COOLDOWN),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(20 + COOLDOWN),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(20 + COOLDOWN),
                    ),
                    policy(),
                    at(20 + COOLDOWN),
                )
                .map(|_| ()),
                EmailChangeVariant::WithoutOldEmailAccess => initiate_with(
                    &mut aggregate,
                    operation,
                    EmailChangeId::new(),
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        variant,
                        f.current,
                        f.new_email,
                        operation,
                        at(20 + COOLDOWN),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(20 + COOLDOWN),
                    ),
                    policy(),
                    at(20 + COOLDOWN),
                )
                .map(|_| ()),
            };
            assert_eq!(result, Err(EmailChangeError::Overflow), "{variant:?}");
        }
        assert_eq!(state(&aggregate), before);

        // Idle sau hoàn tất ở MAX: thử lại hoàn tất qua, khởi tạo tràn.
        let (mut completed, _op, change) = pending_agg(&f);
        let complete_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &completed);
        completed
            .complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        let mut aggregate = with_generation(&completed, u64::MAX, at(20 + WAIT));
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.complete_pending(
                complete_op,
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(20 + WAIT),
            ),
            Ok(EmailChangeOutcome::AlreadyCompleted)
        );
        let operation = EmailChangeOperationId::new();
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.new_email,
                    f.third_email,
                    operation,
                    at(20 + WAIT),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20 + WAIT),
                ),
                policy(),
                at(20 + WAIT),
            ),
            Err(EmailChangeError::Overflow)
        );
        assert_eq!(state(&aggregate), before);

        // Đang chờ ở MAX: thử lại khởi tạo qua; hoàn tất trước deadline
        // và hủy bằng chứng lệch xét trước tràn generation.
        let (pending, operation, change) = pending_agg(&f);
        let mut aggregate = with_generation(&pending, u64::MAX, at(20));
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        let binding = retry_binding(&aggregate);
        let retry_grant = mint_pending_retry(&aggregate, binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(20),
            ),
            Err(EmailChangeError::SafetyWaitNotElapsed)
        );
        let cancel_op = EmailChangeOperationId::new();
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.new_email, at(20)),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::AssertionMismatch)
        );
        assert_eq!(state(&aggregate), before);

        // Idle sau áp dụng ở MAX: đích trùng xét trước tràn.
        let mut applied = agg(&f);
        apply_ok(
            &f,
            &mut applied,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        let mut aggregate = with_generation(&applied, u64::MAX, at(20));
        let before = state(&aggregate);
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.new_email,
                    f.new_email,
                    operation,
                    at(20),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.new_email,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::SameEmailIdentity)
        );
        assert_eq!(state(&aggregate), before);

        // MAX - 1: từng chuyển mới lên đúng MAX.
        let mut aggregate = with_generation(&applied, u64::MAX - 1, at(20));
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.third_email,
            at(30),
        );
        assert_eq!(aggregate.generation(), u64::MAX);

        // Sau cooldown hủy: khởi tạo mới lên đúng MAX.
        let mut aggregate = with_generation(&cancelled, u64::MAX - 1, at(20 + COOLDOWN));
        let operation = EmailChangeOperationId::new();
        let change = EmailChangeId::new();
        initiate_ok(
            &f,
            &mut aggregate,
            operation,
            change,
            f.new_email,
            at(20 + COOLDOWN),
        );
        assert_eq!(aggregate.generation(), u64::MAX);
        let snap = snapshot(&f, &aggregate);
        let binding = retry_binding(&aggregate);
        let retry_grant = mint_pending_retry(&aggregate, binding, at(30 + COOLDOWN));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(30 + COOLDOWN)
                ),
                policy(),
                at(30 + COOLDOWN),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        assert_eq!(
            aggregate.complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(20 + COOLDOWN + WAIT),
            ),
            Err(EmailChangeError::Overflow)
        );

        let (pending, _op, change) = pending_agg(&f);
        let mut aggregate = with_generation(&pending, u64::MAX - 1, at(20));
        let snap = snapshot(&f, &aggregate);
        aggregate
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        assert_eq!(aggregate.generation(), u64::MAX);

        let (pending, _op, change) = pending_agg(&f);
        let mut aggregate = with_generation(&pending, u64::MAX - 1, at(20));
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        assert_eq!(aggregate.generation(), u64::MAX);
    }
    /// QA rehydrate corrupt cô lập từng trường (fingerprint đang chờ
    /// từng trục, hủy/hoàn tất ở gen 3 để lỗi không bị che bởi kiểm
    /// generation, áp dụng từng trục) kèm đối chứng hợp lệ gen 3,
    /// recovery có/không thiết bị, `now == last_event_at`, deadline
    /// đã qua và generation `MAX`.
    #[test]
    fn qa_rehydrate_corrupt_isolated_fields_and_valid_counterparts() {
        let f = fx();
        let invalid = Err(EmailChangeError::InvalidRecord);
        let corrupt = |base: &AccountEmailChange,
                       mutate: &dyn Fn(&mut AccountEmailChangeRecord),
                       now: UnixSeconds| {
            let stored = base.to_record();
            let mut record = AccountEmailChangeRecord::from_storage(
                stored.account_id,
                stored.current_email,
                stored.generation,
                stored.created_at,
                stored.last_event_at,
                stored.state,
                stored.last_operation,
                stored.initiation_history.clone(),
                stored.last_cancelled_at,
            );
            mutate(&mut record);
            let expected = ExpectedEmailChangeBinding {
                account_id: record.account_id,
                current_email: record.current_email,
                generation: record.generation,
            };
            AccountEmailChange::rehydrate(record, &expected, now).map(|_| ())
        };

        let (pending, _op, _change) = pending_agg(&f);
        // Fingerprint khởi tạo lệch từng trục so với lần chờ.
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                            device_id,
                            ..
                        } = &mut last.fingerprint
                    {
                        *device_id = Some(f.other_device);
                    }
                },
                at(100),
            ),
            invalid
        );
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                            method,
                            ..
                        } = &mut last.fingerprint
                    {
                        *method = ReauthenticationMethod::RecoveryKey;
                    }
                },
                at(100),
            ),
            invalid
        );
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                            from,
                            ..
                        } = &mut last.fingerprint
                    {
                        *from = f.other_email;
                    }
                },
                at(100),
            ),
            invalid
        );
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                            to,
                            ..
                        } = &mut last.fingerprint
                    {
                        *to = f.third_email;
                    }
                },
                at(100),
            ),
            invalid
        );
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                            change_id,
                            ..
                        } = &mut last.fingerprint
                    {
                        *change_id = EmailChangeId::new();
                    }
                },
                at(100),
            ),
            invalid
        );
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                            effective_at,
                            ..
                        } = &mut last.fingerprint
                    {
                        *effective_at = at(11 + WAIT);
                    }
                },
                at(100),
            ),
            invalid
        );
        // Trường lần chờ lệch từng trục.
        for mutate in [
            &(|r: &mut AccountEmailChangeRecord| {
                if let EmailChangeState::PendingSafetyWait(p) = &mut r.state {
                    p.to = f.third_email;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let EmailChangeState::PendingSafetyWait(p) = &mut r.state {
                    p.initiated_by_device = Some(f.other_device);
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let EmailChangeState::PendingSafetyWait(p) = &mut r.state {
                    p.initiation_method = ReauthenticationMethod::RecoveryKey;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let EmailChangeState::PendingSafetyWait(p) = &mut r.state {
                    p.safety_wait_secs = WAIT + 1;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let EmailChangeState::PendingSafetyWait(p) = &mut r.state {
                    p.effective_at = at(11 + WAIT);
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let EmailChangeState::PendingSafetyWait(p) = &mut r.state {
                    p.initiated_at = at(11);
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
        ] {
            assert_eq!(corrupt(&pending, mutate, at(100)), invalid);
        }
        // Đối chứng hợp lệ đang chờ: recovery kèm thiết bị và không
        // thiết bị (sửa cả pending lẫn fingerprint), khởi tạo cùng
        // giây tạo, now == last_event_at, deadline đã qua, gen MAX.
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    if let EmailChangeState::PendingSafetyWait(p) = &mut r.state {
                        p.initiation_method = ReauthenticationMethod::RecoveryKey;
                    }
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                            method,
                            ..
                        } = &mut last.fingerprint
                    {
                        *method = ReauthenticationMethod::RecoveryKey;
                    }
                },
                at(100),
            ),
            Ok(())
        );
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    if let EmailChangeState::PendingSafetyWait(p) = &mut r.state {
                        p.initiation_method = ReauthenticationMethod::RecoveryKey;
                        p.initiated_by_device = None;
                    }
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                            device_id,
                            method,
                            ..
                        } = &mut last.fingerprint
                    {
                        *device_id = None;
                        *method = ReauthenticationMethod::RecoveryKey;
                    }
                },
                at(100),
            ),
            Ok(())
        );
        assert_eq!(corrupt(&pending, &|_| {}, at(10)), Ok(()));
        assert_eq!(corrupt(&pending, &|_| {}, at(9)), invalid);
        assert_eq!(corrupt(&pending, &|_| {}, at(10 + WAIT + 500)), Ok(()));
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    r.generation = u64::MAX;
                    // Già hơn cửa sổ: sàn lịch sử không áp, prune
                    // thật không phân biệt được (residual doc module).
                    r.created_at = at(-WINDOW);
                },
                at(100),
            ),
            Ok(())
        );
        assert_eq!(
            corrupt(
                &pending,
                &|r| {
                    r.created_at = at(10);
                    r.last_event_at = at(10);
                    if let EmailChangeState::PendingSafetyWait(p) = &mut r.state {
                        p.initiated_at = at(10);
                    }
                },
                at(100),
            ),
            Ok(())
        );

        // Idle sau hủy gen 3 (kênh thiết bị tin cậy): cô lập từng trục.
        let (mut cancelled, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &cancelled);
        cancelled
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(20),
                ),
                policy(),
                at(20),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 3);
        for mutate in [
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::CancelPending { channel, .. } =
                        &mut last.fingerprint
                {
                    *channel = EmailChangeCancellationChannel::OldEmailOtp;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::CancelPending { device_id, .. } =
                        &mut last.fingerprint
                {
                    *device_id = None;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::CancelPending { from, .. } =
                        &mut last.fingerprint
                {
                    *from = f.other_email;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::CancelPending { to, .. } =
                        &mut last.fingerprint
                {
                    *to = f.current;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.outcome = EmailChangeRecordedOutcome::Applied;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.resulting_current_email = f.new_email;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.recorded_at = at(19);
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| r.generation = 2)
                as &dyn Fn(&mut AccountEmailChangeRecord),
        ] {
            assert_eq!(corrupt(&cancelled, mutate, at(100)), invalid);
        }
        // Đối chứng hủy kênh OTP email cũ gen 3 và gen MAX hợp lệ.
        assert_eq!(
            corrupt(
                &cancelled,
                &|r| {
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::CancelPending {
                            channel,
                            device_id,
                            ..
                        } = &mut last.fingerprint
                    {
                        *channel = EmailChangeCancellationChannel::OldEmailOtp;
                        *device_id = None;
                    }
                },
                at(100),
            ),
            Ok(())
        );
        assert_eq!(
            corrupt(
                &cancelled,
                &|r| {
                    r.generation = u64::MAX;
                    // Già hơn cửa sổ: sàn lịch sử không áp, prune
                    // thật không phân biệt được (residual doc module).
                    r.created_at = at(-WINDOW);
                },
                at(20),
            ),
            Ok(())
        );
        assert_eq!(corrupt(&cancelled, &|_| {}, at(19)), invalid);

        // Idle sau hoàn tất gen 3: cô lập từng trục.
        let (mut completed, _op, change) = pending_agg(&f);
        let snap = snapshot(&f, &completed);
        completed
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        assert_eq!(completed.generation(), 3);
        for mutate in [
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::CompletePending { from, .. } =
                        &mut last.fingerprint
                {
                    *from = f.new_email;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::CompletePending { to, .. } =
                        &mut last.fingerprint
                {
                    *to = f.third_email;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.outcome = EmailChangeRecordedOutcome::PendingCancelled;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.resulting_current_email = f.current;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.recorded_at = at(9 + WAIT);
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| r.generation = 2)
                as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| r.created_at = at(10 + WAIT))
                as &dyn Fn(&mut AccountEmailChangeRecord),
        ] {
            assert_eq!(corrupt(&completed, mutate, at(20 + WAIT)), invalid);
        }
        assert_eq!(
            corrupt(
                &completed,
                &|r| {
                    r.generation = u64::MAX;
                    // Già hơn cửa sổ: sàn lịch sử không áp, prune
                    // thật không phân biệt được (residual doc module).
                    r.created_at = at(-WINDOW);
                },
                at(10 + WAIT),
            ),
            Ok(())
        );
        assert_eq!(corrupt(&completed, &|_| {}, at(9 + WAIT)), invalid);

        // Idle sau áp dụng gen 2: cô lập từng trục; sinh trắc học là
        // đối chứng hợp lệ, gen MAX hợp lệ.
        let mut applied = agg(&f);
        apply_ok(
            &f,
            &mut applied,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        for mutate in [
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                        method, ..
                    } = &mut last.fingerprint
                {
                    *method = ReauthenticationMethod::Unknown;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                        method, ..
                    } = &mut last.fingerprint
                {
                    *method = ReauthenticationMethod::RecoveryKey;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                        device_id,
                        ..
                    } = &mut last.fingerprint
                {
                    *device_id = None;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::ApplyWithOldEmailAccess { from, .. } =
                        &mut last.fingerprint
                {
                    *from = f.new_email;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation
                    && let EmailChangeOperationFingerprint::ApplyWithOldEmailAccess { to, .. } =
                        &mut last.fingerprint
                {
                    *to = f.third_email;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.outcome = EmailChangeRecordedOutcome::PendingCompleted;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.resulting_current_email = f.current;
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.recorded_at = at(9);
                }
            }) as &dyn Fn(&mut AccountEmailChangeRecord),
            &(|r: &mut AccountEmailChangeRecord| r.generation = 1)
                as &dyn Fn(&mut AccountEmailChangeRecord),
        ] {
            assert_eq!(corrupt(&applied, mutate, at(100)), invalid);
        }
        assert_eq!(
            corrupt(
                &applied,
                &|r| {
                    if let Some(last) = &mut r.last_operation
                        && let EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                            method,
                            ..
                        } = &mut last.fingerprint
                    {
                        *method = ReauthenticationMethod::BiometricCurrentSet;
                    }
                },
                at(100),
            ),
            Ok(())
        );
        assert_eq!(
            corrupt(
                &applied,
                &|r| {
                    r.generation = u64::MAX;
                    // Già hơn cửa sổ: sàn lịch sử không áp, prune
                    // thật không phân biệt được (residual doc module).
                    r.created_at = at(-WINDOW);
                },
                at(10),
            ),
            Ok(())
        );

        // Bản ghi mới: generation 0, mốc tạo sau mốc cuối, now trước
        // mốc cuối đều hỏng; now == mốc tạo hợp lệ.
        let fresh = agg(&f);
        assert_eq!(corrupt(&fresh, &|r| r.generation = 0, at(100)), invalid);
        assert_eq!(corrupt(&fresh, &|r| r.created_at = at(1), at(100)), invalid);
        assert_eq!(corrupt(&fresh, &|_| {}, at(-1)), invalid);
        assert_eq!(corrupt(&fresh, &|_| {}, T0), Ok(()));
    }
    /// QA chuỗi vòng đời AC-46/47/48 cùng giây mốc cuối: áp dụng sinh
    /// trắc thiết bị phụ → khởi tạo khóa khôi phục máy lạ có thiết bị
    /// → thử lại exact → hủy thiết bị phụ → khởi tạo lại cùng đích →
    /// hoàn tất đúng deadline → áp dụng ngược email cũ. Hạn chế suy
    /// từ aggregate chặn/mở cổng §4.4 đúng lúc, rehydrate khớp từng
    /// bước, thông báo phía còn lại chỉ ở áp dụng/hoàn tất.
    #[test]
    fn qa_lifecycle_chain_same_second_restriction_gate_and_rehydrate() {
        let f = fx();
        let check_rehydrate = |aggregate: &AccountEmailChange, now: UnixSeconds| {
            let expected = ExpectedEmailChangeBinding {
                account_id: aggregate.account_id(),
                current_email: aggregate.current_email_identity(),
                generation: aggregate.generation(),
            };
            let rebuilt =
                AccountEmailChange::rehydrate(aggregate.to_record(), &expected, now).unwrap();
            assert_eq!(state(&rebuilt), state(aggregate));
            assert_eq!(rebuilt.restriction(), aggregate.restriction());
            assert_eq!(rebuilt.created_at(), aggregate.created_at());
        };
        let gate = |aggregate: &AccountEmailChange, action: SensitiveAction, now: UnixSeconds| {
            let operation = SensitiveOperationId::new();
            authorize_sensitive_action(
                SensitiveActionContext {
                    account_id: f.account,
                    account_state: AccountState::Active,
                    device_id: Some(f.device),
                    device_trust: DeviceTrustState::TrustedPrimary,
                    session_authentication: SessionAuthentication::TrustedDevice,
                    restriction: aggregate.restriction(),
                },
                action,
                Some(
                    VerifiedReauthentication::from_server_verification_with_binding(
                        f.account,
                        Some(f.device),
                        operation,
                        action,
                        ReauthenticationMethod::VaultPassword,
                        now,
                        UnixSeconds::new(now.get() + 300),
                        crate::sensitive_action::SensitiveGrantBinding {
                            param_digest: [1; 32],
                            fence_digest: [2; 32],
                            audience_digest: [3; 32],
                            digest_version: 1,
                        },
                    ),
                ),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 300,
                },
                now,
            )
            .map(|_| ())
        };
        let counterpart_notified = |outcome: &EmailChangeOutcome| match outcome {
            EmailChangeOutcome::Applied { effects }
            | EmailChangeOutcome::PendingInitiated { effects }
            | EmailChangeOutcome::PendingCancelled { effects }
            | EmailChangeOutcome::PendingCompleted { effects } => effects.iter().any(|effect| {
                matches!(
                    effect,
                    EmailChangeEffect::NotifySpaceCounterpartsEmailDisplayChanged { .. }
                )
            }),
            _ => false,
        };

        let mut aggregate = agg(&f);
        check_rehydrate(&aggregate, T0);
        // 1. AC-46 sinh trắc học máy chính, cùng giây tạo.
        let apply_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let biometric_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.new_email,
            apply_op,
            ReauthenticationMethod::BiometricCurrentSet,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            T0,
            at(300),
            T0,
        )
        .unwrap();
        let outcome = apply_with(
            &f,
            &mut aggregate,
            apply_op,
            f.new_email,
            &snap,
            EmailIdentityAvailability::Available,
            biometric_grant,
            otp_fresh(
                &f,
                apply_op,
                EmailOtpPurpose::OldEmailForChange,
                f.current,
                T0,
            ),
            otp_fresh(
                &f,
                apply_op,
                EmailOtpPurpose::NewEmailForChange,
                f.new_email,
                T0,
            ),
            policy(),
            T0,
        )
        .unwrap();
        assert!(counterpart_notified(&outcome));
        assert_eq!(aggregate.generation(), 2);
        assert_eq!(aggregate.restriction(), AccountRestriction::None);
        check_rehydrate(&aggregate, T0);
        // Thử lại exact sinh trắc/máy chính qua; đổi phương thức +
        // thiết bị là xung đột.
        let snap = snapshot(&f, &aggregate);
        let biometric_retry = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.new_email,
            apply_op,
            ReauthenticationMethod::BiometricCurrentSet,
            DeviceTrustState::TrustedPrimary,
            Some(f.device),
            SessionAuthentication::TrustedDevice,
            T0,
            at(300),
            T0,
        )
        .unwrap();
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                apply_op,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                biometric_retry,
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    T0
                ),
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    T0
                ),
                policy(),
                T0,
            ),
            Ok(EmailChangeOutcome::AlreadyApplied)
        );
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                apply_op,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    apply_op,
                    T0,
                ),
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    T0
                ),
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    T0
                ),
                policy(),
                T0,
            ),
            Err(EmailChangeError::OperationConflict)
        );

        // 2. AC-47 khóa khôi phục trên máy lạ có thiết bị chưa tin
        // cậy, cùng giây mốc cuối; email hiện tại chưa đổi.
        let initiate_op = EmailChangeOperationId::new();
        let change = EmailChangeId::new();
        let snap = snapshot(&f, &aggregate);
        let recovery_grant = mint(
            &f,
            f.account,
            AccountRestriction::None,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.new_email,
            f.third_email,
            initiate_op,
            ReauthenticationMethod::RecoveryKey,
            DeviceTrustState::Untrusted,
            Some(f.third_device),
            SessionAuthentication::OtpOnly,
            T0,
            at(300),
            T0,
        )
        .unwrap();
        let outcome = initiate_with(
            &mut aggregate,
            initiate_op,
            change,
            f.third_email,
            &snap,
            EmailIdentityAvailability::Available,
            recovery_grant,
            otp_fresh(
                &f,
                initiate_op,
                EmailOtpPurpose::NewEmailForChange,
                f.third_email,
                T0,
            ),
            policy(),
            T0,
        )
        .unwrap();
        assert!(!counterpart_notified(&outcome));
        assert_eq!(aggregate.current_email_identity(), f.new_email);
        assert_eq!(aggregate.generation(), 3);
        assert_eq!(
            aggregate.restriction(),
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.third_device)),
            }
        );
        check_rehydrate(&aggregate, T0);
        // Cổng thật với hạn chế suy từ aggregate (initiator là máy lạ
        // third_device): presenter máy chính f.device là thiết bị
        // khác nên InitiatorBlocked xóa tài khoản/space qua hạn chế.
        assert_eq!(gate(&aggregate, SensitiveAction::DeleteAccount, T0), Ok(()));
        assert_eq!(
            gate(
                &aggregate,
                SensitiveAction::DeleteSpace {
                    space: SpaceId::new(),
                },
                T0,
            ),
            Ok(())
        );
        // Thử lại exact khóa khôi phục kèm thiết bị máy lạ.
        let binding = retry_binding(&aggregate);
        assert_eq!(binding.device_id, Some(f.third_device));
        assert_eq!(binding.method, ReauthenticationMethod::RecoveryKey);
        let retry_grant = mint_pending_retry_with(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.third_device),
                device_trust: DeviceTrustState::Untrusted,
                session_authentication: SessionAuthentication::OtpOnly,
                restriction: aggregate.restriction(),
            },
            binding,
            retry_evidence(binding, T0, at(300)),
            T0,
        )
        .unwrap();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            initiate_with(
                &mut aggregate,
                initiate_op,
                change,
                f.third_email,
                &snap,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    initiate_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    T0
                ),
                policy(),
                T0,
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );

        // 3. Hủy bằng thiết bị phụ cùng giây; hạn chế hạ ngay.
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.other_device,
                    DeviceTrustState::TrustedSecondary,
                    SessionAuthentication::TrustedDevice,
                    T0,
                ),
                policy(),
                T0,
            )
            .unwrap();
        assert!(!counterpart_notified(&outcome));
        assert_eq!(aggregate.generation(), 4);
        assert_eq!(aggregate.restriction(), AccountRestriction::None);
        assert_eq!(gate(&aggregate, SensitiveAction::DeleteAccount, T0), Ok(()));
        check_rehydrate(&aggregate, T0);

        // 4. Khởi tạo lại đúng đích vừa hủy tại đúng biên cooldown
        // +24 giờ (lần khởi tạo thứ 3 trong cửa sổ), hoàn tất đúng
        // deadline; áp dụng ngược email cũ chờ hai mốc khởi tạo tại
        // T0 hết cửa sổ 30 ngày (đúng T0 + WINDOW hết tính).
        let change = EmailChangeId::new();
        let outcome = initiate_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            change,
            f.third_email,
            at(COOLDOWN),
        );
        assert!(!counterpart_notified(&outcome));
        assert_eq!(aggregate.generation(), 5);
        check_rehydrate(&aggregate, at(COOLDOWN));
        let snap = snapshot(&f, &aggregate);
        let outcome = aggregate
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(COOLDOWN + WAIT),
            )
            .unwrap();
        assert!(counterpart_notified(&outcome));
        assert_eq!(aggregate.current_email_identity(), f.third_email);
        assert_eq!(aggregate.generation(), 6);
        assert_eq!(aggregate.restriction(), AccountRestriction::None);
        check_rehydrate(&aggregate, at(COOLDOWN + WAIT));
        let outcome = apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.current,
            at(WINDOW),
        );
        assert!(counterpart_notified(&outcome));
        assert_eq!(aggregate.current_email_identity(), f.current);
        assert_eq!(aggregate.generation(), 7);
        assert_eq!(aggregate.last_event_at(), at(WINDOW));
        assert_eq!(
            aggregate.initiation_history(),
            [at(COOLDOWN), at(WINDOW)].as_slice()
        );
        check_rehydrate(&aggregate, at(WINDOW));
    }
    /// QA Debug exact mọi kiểu mang định danh của aggregate/cổng:
    /// chỉ tên kiểu đã che (aggregate thêm generation), không UUID
    /// nào lọt; Display/public_code generic đã khóa ở test trước.
    #[test]
    fn qa_debug_exact_redacted_every_identifier_type() {
        let f = fx();
        let (aggregate, operation, change) = pending_agg(&f);
        let binding = retry_binding(&aggregate);
        let context = retry_context(&aggregate, binding);
        let grant = mint_pending_retry(&aggregate, binding, at(20));
        let rendered = [
            format!("{aggregate:?}"),
            format!("{:?}", aggregate.to_record()),
            format!("{:?}", snapshot(&f, &aggregate)),
            format!("{:?}", aggregate.pending_change().unwrap()),
            format!(
                "{:?}",
                EmailChangeState::PendingSafetyWait(aggregate.pending_change().unwrap())
            ),
            format!("{:?}", EmailChangeState::Idle),
            format!("{:?}", aggregate.last_operation().unwrap()),
            format!(
                "{:?}",
                ExpectedEmailChangeBinding {
                    account_id: f.account,
                    current_email: f.current,
                    generation: 2,
                }
            ),
            format!(
                "{:?}",
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                )
            ),
            format!(
                "{:?}",
                VerifiedOldEmailCancellationAssertion::from_server_verification(
                    f.account,
                    operation,
                    change,
                    f.current,
                    at(20),
                    at(320),
                )
            ),
            format!(
                "{:?}",
                VerifiedTrustedDeviceCancellationAssertion::from_server_verification(
                    f.account,
                    operation,
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(20),
                    at(320),
                )
            ),
            format!(
                "{:?}",
                old_email_cancel(&f, operation, change, f.current, at(20))
            ),
            format!(
                "{:?}",
                trusted_cancel(
                    &f,
                    operation,
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(20),
                )
            ),
            format!("{binding:?}"),
            format!("{context:?}"),
            format!("{grant:?}"),
            format!(
                "{:?}",
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithoutOldEmailAccess,
                    current_email: f.current,
                    new_email: f.new_email,
                }
            ),
        ];
        assert_eq!(
            rendered,
            [
                "AccountEmailChange { generation: 2, .. }",
                "AccountEmailChangeRecord(..)",
                "EmailChangeSnapshot(..)",
                "PendingEmailChange(..)",
                "EmailChangeState(..)",
                "EmailChangeState(..)",
                "EmailChangeLastOperation(..)",
                "ExpectedEmailChangeBinding(..)",
                "VerifiedEmailOtpAssertion(..)",
                "VerifiedOldEmailCancellationAssertion(..)",
                "VerifiedTrustedDeviceCancellationAssertion(..)",
                "EmailChangeCancellationEvidence(..)",
                "EmailChangeCancellationEvidence(..)",
                "PendingEmailChangeRetryBinding(..)",
                "SensitiveActionContext(..)",
                "SensitiveActionGrant(..)",
                "SensitiveAction(..)",
            ]
        );
        for effect in [
            EmailChangeEffect::RecordAudit {
                kind: EmailChangeAuditKind::PendingChangeCancelled {
                    channel: EmailChangeCancellationChannel::TrustedDevice,
                },
            },
            EmailChangeEffect::ReserveNewEmailIdentity { to: f.new_email },
            EmailChangeEffect::ReleaseNewEmailReservation { to: f.new_email },
            EmailChangeEffect::ReplaceCurrentEmailIdentity {
                from: f.current,
                to: f.new_email,
            },
            EmailChangeEffect::InvalidateSessionsBoundToOldEmailIdentity { from: f.current },
            EmailChangeEffect::NotifyOldEmailAddress {
                kind: EmailChangeNotificationKind::PendingChangeInitiated,
            },
            EmailChangeEffect::NotifyNewEmailAddress {
                kind: EmailChangeNotificationKind::ChangeCompleted,
            },
            EmailChangeEffect::NotifyAllTrustedDevices {
                kind: EmailChangeNotificationKind::PendingChangeCancelled,
            },
            EmailChangeEffect::NotifySpaceCounterpartsEmailDisplayChanged { to: f.new_email },
        ] {
            assert_eq!(format!("{effect:?}"), "EmailChangeEffect(..)");
        }
        for outcome in [
            EmailChangeOutcome::Applied { effects: vec![] },
            EmailChangeOutcome::PendingInitiated { effects: vec![] },
            EmailChangeOutcome::PendingCancelled { effects: vec![] },
            EmailChangeOutcome::PendingCompleted { effects: vec![] },
            EmailChangeOutcome::AlreadyApplied,
            EmailChangeOutcome::AlreadyPending,
            EmailChangeOutcome::AlreadyCancelled,
            EmailChangeOutcome::AlreadyCompleted,
        ] {
            assert_eq!(format!("{outcome:?}"), "EmailChangeOutcome(..)");
        }
        for fingerprint in [
            EmailChangeOperationFingerprint::ApplyWithOldEmailAccess {
                device_id: Some(f.device),
                method: ReauthenticationMethod::VaultPassword,
                from: f.current,
                to: f.new_email,
            },
            EmailChangeOperationFingerprint::InitiateWithoutOldEmailAccess {
                device_id: None,
                method: ReauthenticationMethod::RecoveryKey,
                from: f.current,
                to: f.new_email,
                change_id: change,
                effective_at: at(10 + WAIT),
            },
            EmailChangeOperationFingerprint::CancelPending {
                change_id: change,
                channel: EmailChangeCancellationChannel::OldEmailOtp,
                device_id: None,
                from: f.current,
                to: f.new_email,
            },
            EmailChangeOperationFingerprint::CompletePending {
                change_id: change,
                from: f.current,
                to: f.new_email,
            },
        ] {
            assert_eq!(
                format!("{fingerprint:?}"),
                "EmailChangeOperationFingerprint(..)"
            );
        }
        // Không UUID nào xuất hiện trong bất kỳ bản render nào trên.
        for text in rendered {
            for id in [
                f.account.to_string(),
                f.device.to_string(),
                f.current.to_string(),
                f.new_email.to_string(),
                operation.to_string(),
                change.to_string(),
            ] {
                assert!(!text.contains(id.as_str()), "leaked in {text}");
            }
        }
    }

    /// QA transplant bằng chứng còn thiếu: OTP khởi tạo lệch từng
    /// trục, grant/OTP thử lại áp dụng và khởi tạo lệch UUID thao
    /// tác, bằng chứng thử lại hủy lệch operation.
    #[test]
    fn qa_retry_and_initiate_evidence_transplant_remaining_axes() {
        let f = fx();
        // OTP khởi tạo mới lệch mục đích/danh tính/tài khoản/thao tác.
        let operation = EmailChangeOperationId::new();
        for assertion in [
            otp_fresh(
                &f,
                operation,
                EmailOtpPurpose::OldEmailForChange,
                f.new_email,
                at(10),
            ),
            otp_fresh(
                &f,
                operation,
                EmailOtpPurpose::NewEmailForChange,
                f.current,
                at(10),
            ),
            VerifiedEmailOtpAssertion::from_server_verification(
                f.other_account,
                operation,
                EmailOtpPurpose::NewEmailForChange,
                f.new_email,
                at(10),
                at(310),
            ),
            otp_fresh(
                &f,
                EmailChangeOperationId::new(),
                EmailOtpPurpose::NewEmailForChange,
                f.new_email,
                at(10),
            ),
        ] {
            let mut aggregate = agg(&f);
            let before = state(&aggregate);
            let snap = snapshot(&f, &aggregate);
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    EmailChangeId::new(),
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithoutOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10),
                    ),
                    assertion,
                    policy(),
                    at(10),
                ),
                Err(EmailChangeError::AssertionMismatch)
            );
            assert_eq!(state(&aggregate), before);
        }

        // Thử lại áp dụng: grant lệch UUID là GrantMismatch, OTP lệch
        // operation là AssertionMismatch.
        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        apply_ok(&f, &mut aggregate, operation, f.new_email, at(10));
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    EmailChangeOperationId::new(),
                    at(20),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(20),
                ),
                otp_fresh(
                    &f,
                    EmailChangeOperationId::new(),
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::AssertionMismatch)
        );
        assert_eq!(state(&aggregate), before);

        // Thử lại khởi tạo: grant cờ retry lệch UUID là GrantMismatch,
        // OTP lệch operation là AssertionMismatch.
        let (mut aggregate, operation, change) = pending_agg(&f);
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        let mut wrong_uuid_binding = retry_binding(&aggregate);
        wrong_uuid_binding.operation_id = SensitiveOperationId::new();
        let wrong_uuid_grant = mint_pending_retry(&aggregate, wrong_uuid_binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                wrong_uuid_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::GrantMismatch)
        );
        let binding = retry_binding(&aggregate);
        let retry_grant = mint_pending_retry(&aggregate, binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    EmailChangeOperationId::new(),
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::AssertionMismatch)
        );
        assert_eq!(state(&aggregate), before);

        // Thử lại hủy: bằng chứng lệch operation là AssertionMismatch
        // ở cả hai kênh.
        let (mut aggregate, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(20)),
                policy(),
                at(20),
            )
            .unwrap();
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, EmailChangeOperationId::new(), change, f.current, at(30)),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::AssertionMismatch)
        );
        assert_eq!(state(&aggregate), before);

        let (mut aggregate, _op, change) = pending_agg(&f);
        let cancel_op = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        aggregate
            .cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    cancel_op,
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(20),
                ),
                policy(),
                at(20),
            )
            .unwrap();
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                trusted_cancel(
                    &f,
                    EmailChangeOperationId::new(),
                    change,
                    f.device,
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                    at(30),
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::AssertionMismatch)
        );
        assert_eq!(state(&aggregate), before);
    }

    /// QA độc lập mint→tiêu thụ theo trục khởi tạo: thiết bị tin cậy
    /// khác mint được ChangeEmail cả hai biến thể ở cổng thường lúc
    /// đang chờ (InitiatorBlocked chỉ chặn phía khởi tạo) nhưng
    /// aggregate đang chờ chặn khởi tạo/áp dụng lần hai
    /// `PendingChangeAlreadyExists` không đổi state; thử lại exact
    /// với ảnh chụp lệch trục là `SnapshotMismatch` (không phải
    /// AlreadyPending), và grant thử lại mint dưới hạn chế lệch trục
    /// (cổng thử lại không xét trục) trình kèm ảnh chụp lệch trục
    /// vẫn bị aggregate chặn — trục chỉ neo ở ảnh chụp aggregate.
    #[test]
    fn qa_email_change_wait_other_device_mint_aggregate_blocks_retry_axis() {
        let f = fx();
        let (mut aggregate, operation, change) = pending_agg(&f);
        let before = state(&aggregate);
        let base = snapshot(&f, &aggregate);
        let restriction = aggregate.restriction();

        // Thiết bị khác mint ở cổng thường với hạn chế chờ thật.
        let new_op = EmailChangeOperationId::new();
        let other_grant = mint(
            &f,
            f.account,
            restriction,
            EmailChangeVariant::WithoutOldEmailAccess,
            f.current,
            f.third_email,
            new_op,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.other_device),
            SessionAuthentication::TrustedDevice,
            at(20),
            at(320),
            at(20),
        )
        .unwrap();
        assert_eq!(
            initiate_with(
                &mut aggregate,
                new_op,
                EmailChangeId::new(),
                f.third_email,
                &base,
                EmailIdentityAvailability::Available,
                other_grant,
                otp_fresh(
                    &f,
                    new_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::PendingChangeAlreadyExists)
        );
        assert_eq!(state(&aggregate), before);

        // Áp dụng còn email cũ từ thiết bị khác: mint qua cổng,
        // aggregate chặn như trên.
        let apply_op = EmailChangeOperationId::new();
        let apply_grant = mint(
            &f,
            f.account,
            restriction,
            EmailChangeVariant::WithOldEmailAccess,
            f.current,
            f.third_email,
            apply_op,
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.other_device),
            SessionAuthentication::TrustedDevice,
            at(20),
            at(320),
            at(20),
        )
        .unwrap();
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                apply_op,
                f.third_email,
                &base,
                EmailIdentityAvailability::Available,
                apply_grant,
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20)
                ),
                otp_fresh(
                    &f,
                    apply_op,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::PendingChangeAlreadyExists)
        );
        assert_eq!(state(&aggregate), before);

        // Thử lại exact nhưng ảnh chụp lệch trục: SnapshotMismatch,
        // không AlreadyPending, không đổi state.
        let binding = retry_binding(&aggregate);
        for initiator in [
            RestrictionInitiator::Known(Some(f.other_device)),
            RestrictionInitiator::Known(None),
            RestrictionInitiator::Unknown,
        ] {
            let snap = EmailChangeSnapshot {
                restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator },
                ..base
            };
            let retry_grant = mint_pending_retry(&aggregate, binding, at(20));
            assert_eq!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    change,
                    f.new_email,
                    &snap,
                    EmailIdentityAvailability::Available,
                    retry_grant,
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(20)
                    ),
                    policy(),
                    at(20),
                ),
                Err(EmailChangeError::SnapshotMismatch),
                "{initiator:?}"
            );
            assert_eq!(state(&aggregate), before);
        }

        // Grant thử lại mint dưới hạn chế lệch trục vẫn mint (đường
        // thử lại chỉ đòi đúng loại hạn chế chờ); trình kèm ảnh chụp
        // lệch trục tương ứng vẫn bị aggregate chặn SnapshotMismatch.
        let mut wrong_ctx = retry_context(&aggregate, binding);
        wrong_ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Unknown,
        };
        let wrong_grant = mint_pending_retry_with(
            wrong_ctx,
            binding,
            retry_evidence(binding, at(20), at(320)),
            at(20),
        )
        .unwrap();
        let wrong_snap = EmailChangeSnapshot {
            restriction: wrong_ctx.restriction,
            ..base
        };
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &wrong_snap,
                EmailIdentityAvailability::Available,
                wrong_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20)
                ),
                policy(),
                at(20),
            ),
            Err(EmailChangeError::SnapshotMismatch)
        );
        assert_eq!(state(&aggregate), before);
    }

    /// CTO-EMAIL-01 mục 5: cooldown khởi tạo lại 24 giờ sau hủy
    /// chặn cả hai đường tại `+24 giờ - 1 giây`, đúng `+24 giờ`
    /// qua được; lần bị chặn không đổi trạng thái/lịch sử, lỗi
    /// công khai generic không lộ `retry-after`. Ảnh chụp lệch/
    /// khóa phòng thủ xét trước cooldown.
    #[test]
    fn reinitiation_cooldown_boundary_both_paths_ac47() {
        let f = fx();
        let (mut aggregate, _op, change) = pending_agg(&f);
        assert_eq!(aggregate.initiation_history(), [at(10)].as_slice());
        assert_eq!(aggregate.last_cancelled_at(), None);
        let cancel_op = cancel_ok(&f, &mut aggregate, change, at(20));
        // Hủy không ghi mốc khởi tạo mới, chỉ mốc hủy cuối.
        assert_eq!(aggregate.initiation_history(), [at(10)].as_slice());
        assert_eq!(aggregate.last_cancelled_at(), Some(at(20)));

        // Thử lại exact hủy trong cooldown: AlreadyCancelled, mốc
        // hủy/lịch sử nguyên.
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            aggregate.cancel_pending(
                cancel_op,
                change,
                &snap,
                old_email_cancel(&f, cancel_op, change, f.current, at(30)),
                policy(),
                at(30),
            ),
            Ok(EmailChangeOutcome::AlreadyCancelled)
        );
        assert_eq!(state(&aggregate), before);

        // Ảnh chụp lệch và khóa phòng thủ xét trước cooldown.
        let operation = EmailChangeOperationId::new();
        let bad_snap = EmailChangeSnapshot {
            current_email: f.other_email,
            ..snap
        };
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.third_email,
                &bad_snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.current,
                    f.third_email,
                    operation,
                    at(30),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(30),
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::SnapshotMismatch)
        );
        let locked_snap = EmailChangeSnapshot {
            restriction: AccountRestriction::Locked {
                pending_email_change_initiator: None,
            },
            ..snap
        };
        let operation = EmailChangeOperationId::new();
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.third_email,
                &locked_snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.current,
                    f.third_email,
                    operation,
                    at(30),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(30),
                ),
                policy(),
                at(30),
            ),
            Err(EmailChangeError::AccountRestricted)
        );
        assert_eq!(state(&aggregate), before);

        // +24 giờ - 1 giây: cả hai đường bị chặn, không đổi gì.
        let blocked_at = at(20 + COOLDOWN - 1);
        assert_eq!(
            initiate_attempt(&f, &mut aggregate, f.third_email, blocked_at),
            Err(EmailChangeError::ReinitiationCooldown)
        );
        assert_eq!(state(&aggregate), before);
        assert_eq!(
            apply_attempt(&f, &mut aggregate, f.third_email, blocked_at),
            Err(EmailChangeError::ReinitiationCooldown)
        );
        assert_eq!(state(&aggregate), before);
        assert_eq!(
            EmailChangeError::ReinitiationCooldown.public_code(),
            EmailChangeError::SnapshotMismatch.public_code()
        );

        // Đúng +24 giờ: đường mất email cũ qua, ghi mốc mới, mốc
        // hủy cũ giữ nguyên (tự hết hiệu lực).
        initiate_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            EmailChangeId::new(),
            f.third_email,
            at(20 + COOLDOWN),
        );
        assert_eq!(
            aggregate.initiation_history(),
            [at(10), at(20 + COOLDOWN)].as_slice()
        );
        assert_eq!(aggregate.last_cancelled_at(), Some(at(20)));

        // Đúng +24 giờ ở đường còn email cũ cũng qua.
        let (mut aggregate, _op, change) = pending_agg(&f);
        cancel_ok(&f, &mut aggregate, change, at(20));
        assert_eq!(
            apply_attempt(&f, &mut aggregate, f.third_email, at(20 + COOLDOWN - 1)),
            Err(EmailChangeError::ReinitiationCooldown)
        );
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.third_email,
            at(20 + COOLDOWN),
        );
        assert_eq!(aggregate.current_email_identity(), f.third_email);
        assert_eq!(
            aggregate.initiation_history(),
            [at(10), at(20 + COOLDOWN)].as_slice()
        );
    }

    /// Thử lại exact không bị cooldown/trần chặn ngược và không
    /// ghi mốc mới: trạng thái pending kèm mốc hủy gần (không tới
    /// được qua chuyển thường vì khởi tạo đã bị cooldown chặn —
    /// dựng white-box để khóa thứ tự xét thử lại trước giới hạn,
    /// phòng chính sách/đồng hồ đổi) vẫn nhận `AlreadyPending`;
    /// thử lại áp dụng exact tương tự `AlreadyApplied`.
    #[test]
    fn exact_retry_not_blocked_by_cooldown_or_rate_limit_ac47() {
        let f = fx();
        let (mut aggregate, operation, change) = pending_agg(&f);
        aggregate.last_cancelled_at = Some(at(15));
        aggregate.initiation_history = vec![at(10), at(10), at(10)];
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        let binding = retry_binding(&aggregate);
        let retry_grant = mint_pending_retry(&aggregate, binding, at(20));
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                change,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                retry_grant,
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyPending)
        );
        assert_eq!(state(&aggregate), before);

        let mut aggregate = agg(&f);
        let operation = EmailChangeOperationId::new();
        apply_ok(&f, &mut aggregate, operation, f.new_email, at(10));
        aggregate.last_cancelled_at = Some(at(15));
        aggregate.initiation_history = vec![at(10), at(10), at(10)];
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            apply_with(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(20),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::OldEmailForChange,
                    f.current,
                    at(20),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.new_email,
                    at(20),
                ),
                policy(),
                at(20),
            ),
            Ok(EmailChangeOutcome::AlreadyApplied)
        );
        assert_eq!(state(&aggregate), before);
    }

    /// CTO-EMAIL-01 mục 5: trần 3 lần khởi tạo thành công/30
    /// ngày tính chung hai đường — lần thứ 4 bị chặn ở cả hai
    /// đường, mốc đúng 30 ngày tuổi hết tính (cửa sổ nửa mở),
    /// prune chỉ khi khởi tạo thành công.
    #[test]
    fn initiation_rate_limit_fourth_and_window_expiry_ac47() {
        let f = fx();
        let mut aggregate = agg(&f);
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.current,
            at(20),
        );
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.third_email,
            at(30),
        );
        assert_eq!(
            aggregate.initiation_history(),
            [at(10), at(20), at(30)].as_slice()
        );

        // Lần thứ 4 trong cửa sổ: cả hai đường bị chặn, không đổi
        // trạng thái/lịch sử (không prune khi bị chặn).
        let before = state(&aggregate);
        assert_eq!(
            initiate_attempt(&f, &mut aggregate, f.new_email, at(40)),
            Err(EmailChangeError::InitiationRateLimited)
        );
        assert_eq!(state(&aggregate), before);
        assert_eq!(
            apply_attempt(&f, &mut aggregate, f.new_email, at(40)),
            Err(EmailChangeError::InitiationRateLimited)
        );
        assert_eq!(state(&aggregate), before);
        assert_eq!(
            EmailChangeError::InitiationRateLimited.public_code(),
            EmailChangeError::SnapshotMismatch.public_code()
        );

        // Mốc đầu 29 ngày 23:59:59 tuổi vẫn tính: vẫn đủ 3.
        assert_eq!(
            initiate_attempt(&f, &mut aggregate, f.new_email, at(10 + WINDOW - 1)),
            Err(EmailChangeError::InitiationRateLimited)
        );
        assert_eq!(state(&aggregate), before);

        // Mốc đầu đúng 30 ngày tuổi hết tính: khởi tạo qua, mốc
        // hết cửa sổ bị prune đúng lúc thành công này.
        initiate_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            EmailChangeId::new(),
            f.new_email,
            at(10 + WINDOW),
        );
        assert_eq!(
            aggregate.initiation_history(),
            [at(20), at(30), at(10 + WINDOW)].as_slice()
        );
    }

    /// Trần tính cả lần khởi tạo sau đó bị hủy/hoàn tất, hoàn tất
    /// và hủy không ghi mốc thêm: ba lần khởi tạo (áp dụng, chờ
    /// rồi hoàn tất, áp dụng) đủ trần; chuỗi hủy ba lần cũng đủ
    /// trần dù mỗi lần đều chờ hết cooldown.
    #[test]
    fn initiation_rate_limit_counts_cancelled_and_completed_ac47() {
        let f = fx();
        // Áp dụng + khởi tạo chờ + hoàn tất (không ghi mốc) + áp
        // dụng = 3 mốc; lần thứ 4 bị chặn.
        let mut aggregate = agg(&f);
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        let change = EmailChangeId::new();
        initiate_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            change,
            f.third_email,
            at(20),
        );
        let snap = snapshot(&f, &aggregate);
        aggregate
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(20 + WAIT),
            )
            .unwrap();
        assert_eq!(aggregate.initiation_history(), [at(10), at(20)].as_slice());
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.current,
            at(30 + WAIT),
        );
        assert_eq!(
            aggregate.initiation_history(),
            [at(10), at(20), at(30 + WAIT)].as_slice()
        );
        let before = state(&aggregate);
        assert_eq!(
            initiate_attempt(&f, &mut aggregate, f.new_email, at(40 + WAIT)),
            Err(EmailChangeError::InitiationRateLimited)
        );
        assert_eq!(state(&aggregate), before);

        // Ba lần khởi tạo đều bị hủy (mỗi lần chờ hết cooldown):
        // lần thứ 4 hết cooldown vẫn bị trần chặn.
        let mut aggregate = agg(&f);
        let mut now = 10;
        for _ in 0..3 {
            let change = EmailChangeId::new();
            initiate_ok(
                &f,
                &mut aggregate,
                EmailChangeOperationId::new(),
                change,
                f.new_email,
                at(now),
            );
            cancel_ok(&f, &mut aggregate, change, at(now + 10));
            now += 10 + COOLDOWN;
        }
        assert_eq!(aggregate.initiation_history().len(), 3);
        assert_eq!(aggregate.last_cancelled_at(), Some(at(now - COOLDOWN)));
        let before = state(&aggregate);
        assert_eq!(
            initiate_attempt(&f, &mut aggregate, f.new_email, at(now)),
            Err(EmailChangeError::InitiationRateLimited)
        );
        assert_eq!(
            apply_attempt(&f, &mut aggregate, f.new_email, at(now)),
            Err(EmailChangeError::InitiationRateLimited)
        );
        assert_eq!(state(&aggregate), before);
    }

    /// Cooldown và trần cùng active thì cooldown xét trước ở cả
    /// hai đường; operation-id bị từ chối bởi cooldown rồi trần
    /// không bị tiêu hao: trình lại cùng operation-id với bằng
    /// chứng tươi đúng biên mốc đầu hết cửa sổ thì khởi tạo
    /// thành công và prune mốc đầu.
    #[test]
    fn cooldown_priority_over_rate_limit_and_rejected_operation_reuse_ac47() {
        let f = fx();
        // Ba lần khởi tạo đều bị hủy, mỗi lần chờ hết cooldown:
        // lịch sử đủ 3 mốc trong cửa sổ và mốc hủy cuối còn trong
        // cooldown nên cả hai giới hạn cùng active.
        let mut aggregate = agg(&f);
        let mut now = 10;
        for _ in 0..3 {
            let change = EmailChangeId::new();
            initiate_ok(
                &f,
                &mut aggregate,
                EmailChangeOperationId::new(),
                change,
                f.new_email,
                at(now),
            );
            cancel_ok(&f, &mut aggregate, change, at(now + 10));
            now += 10 + COOLDOWN;
        }
        assert_eq!(aggregate.initiation_history().len(), 3);
        assert_eq!(aggregate.last_cancelled_at(), Some(at(now - COOLDOWN)));
        let before = state(&aggregate);
        let operation = EmailChangeOperationId::new();

        // +24 giờ - 1 giây kể từ mốc hủy cuối, trần cũng đã đủ:
        // lỗi là cooldown ở cả hai đường, không đổi trạng thái.
        assert_eq!(
            initiate_attempt_with_operation(
                &f,
                &mut aggregate,
                operation,
                f.new_email,
                at(now - 1),
            ),
            Err(EmailChangeError::ReinitiationCooldown)
        );
        assert_eq!(
            apply_attempt(&f, &mut aggregate, f.new_email, at(now - 1)),
            Err(EmailChangeError::ReinitiationCooldown)
        );
        assert_eq!(state(&aggregate), before);

        // Đúng +24 giờ cooldown hết nhưng trần còn active: cùng
        // operation-id bị trần chặn, vẫn không tiêu hao/đổi gì.
        assert_eq!(
            initiate_attempt_with_operation(&f, &mut aggregate, operation, f.new_email, at(now)),
            Err(EmailChangeError::InitiationRateLimited)
        );
        assert_eq!(state(&aggregate), before);

        // Mốc đầu đúng 30 ngày tuổi hết tính: dùng lại đúng
        // operation-id đã bị từ chối hai lần, bằng chứng tươi,
        // khởi tạo thành công ở biên và prune mốc đầu.
        let outcome = initiate_attempt_with_operation(
            &f,
            &mut aggregate,
            operation,
            f.new_email,
            at(10 + WINDOW),
        )
        .unwrap();
        assert!(matches!(
            outcome,
            EmailChangeOutcome::PendingInitiated { .. }
        ));
        assert_eq!(
            aggregate.initiation_history(),
            [
                at(10 + COOLDOWN + 10),
                at(10 + 2 * (COOLDOWN + 10)),
                at(10 + WINDOW),
            ]
            .as_slice()
        );
        assert_eq!(aggregate.last_operation().unwrap().id, operation);
        assert!(aggregate.pending_change().is_some());
    }

    /// Từ chối ở mọi cổng trước mutation không ghi mốc khởi tạo
    /// và không chạm mốc hủy: khả dụng, đích trùng, khẳng định
    /// lệch, ảnh chụp lệch — sau các lần từ chối vẫn khởi tạo đủ
    /// 3 lần thành công mới chạm trần.
    #[test]
    fn rejected_initiations_do_not_count_toward_rate_limit_ac47() {
        let f = fx();
        let mut aggregate = agg(&f);
        let before = state(&aggregate);
        // Khả dụng không có/không rõ ở cả hai đường.
        for availability in [
            EmailIdentityAvailability::Unavailable,
            EmailIdentityAvailability::Unknown,
        ] {
            let operation = EmailChangeOperationId::new();
            let snap = snapshot(&f, &aggregate);
            assert!(matches!(
                apply_with(
                    &f,
                    &mut aggregate,
                    operation,
                    f.new_email,
                    &snap,
                    availability,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::OldEmailForChange,
                        f.current,
                        at(10),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10),
                    ),
                    policy(),
                    at(10),
                ),
                Err(EmailChangeError::EmailUnavailable | EmailChangeError::EmailAvailabilityUnknown)
            ));
            let operation = EmailChangeOperationId::new();
            assert!(matches!(
                initiate_with(
                    &mut aggregate,
                    operation,
                    EmailChangeId::new(),
                    f.new_email,
                    &snap,
                    availability,
                    grant(
                        &f,
                        AccountRestriction::None,
                        EmailChangeVariant::WithoutOldEmailAccess,
                        f.current,
                        f.new_email,
                        operation,
                        at(10),
                    ),
                    otp_fresh(
                        &f,
                        operation,
                        EmailOtpPurpose::NewEmailForChange,
                        f.new_email,
                        at(10),
                    ),
                    policy(),
                    at(10),
                ),
                Err(EmailChangeError::EmailUnavailable | EmailChangeError::EmailAvailabilityUnknown)
            ));
        }
        // Đích trùng email hiện tại ở cả hai đường.
        assert_eq!(
            apply_attempt(&f, &mut aggregate, f.current, at(10)),
            Err(EmailChangeError::SameEmailIdentity)
        );
        assert_eq!(
            initiate_attempt(&f, &mut aggregate, f.current, at(10)),
            Err(EmailChangeError::SameEmailIdentity)
        );
        // Khẳng định OTP lệch danh tính.
        let operation = EmailChangeOperationId::new();
        let snap = snapshot(&f, &aggregate);
        assert_eq!(
            initiate_with(
                &mut aggregate,
                operation,
                EmailChangeId::new(),
                f.new_email,
                &snap,
                EmailIdentityAvailability::Available,
                grant(
                    &f,
                    AccountRestriction::None,
                    EmailChangeVariant::WithoutOldEmailAccess,
                    f.current,
                    f.new_email,
                    operation,
                    at(10),
                ),
                otp_fresh(
                    &f,
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    f.third_email,
                    at(10),
                ),
                policy(),
                at(10),
            ),
            Err(EmailChangeError::AssertionMismatch)
        );
        assert_eq!(state(&aggregate), before);
        assert!(aggregate.initiation_history().is_empty());
        assert_eq!(aggregate.last_cancelled_at(), None);

        // Ba lần thành công sau đó mới đủ trần, lần thứ 4 bị chặn:
        // các lần từ chối trên không ăn hạn mức.
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.new_email,
            at(20),
        );
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.current,
            at(30),
        );
        apply_ok(
            &f,
            &mut aggregate,
            EmailChangeOperationId::new(),
            f.new_email,
            at(40),
        );
        assert_eq!(
            aggregate.initiation_history(),
            [at(20), at(30), at(40)].as_slice()
        );
        assert_eq!(
            apply_attempt(&f, &mut aggregate, f.current, at(50)),
            Err(EmailChangeError::InitiationRateLimited)
        );
    }

    /// Rehydrate fail-closed từng bất biến lịch sử khởi tạo/mốc
    /// hủy CTO-EMAIL-01 mục 5: sửa một trường của bản ghi hợp lệ
    /// là `InvalidRecord`; bản ghi nguyên vẹn mọi trạng thái dựng
    /// lại khớp exact lịch sử/mốc hủy.
    #[test]
    fn rehydrate_initiation_history_and_last_cancelled_invariants_ac47() {
        let f = fx();
        // Đối chứng hợp lệ: mới, đang chờ, sau hủy, sau áp dụng,
        // sau hoàn tất, áp dụng sau hết cooldown, hoàn tất sau
        // hủy + khởi tạo lại.
        let fresh = agg(&f);
        let (pending, _op, _change) = pending_agg(&f);
        let (mut cancelled, _op, change) = pending_agg(&f);
        cancel_ok(&f, &mut cancelled, change, at(20));
        let mut applied = agg(&f);
        apply_ok(
            &f,
            &mut applied,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        let (mut completed, _op, change) = pending_agg(&f);
        let snap = snapshot(&f, &completed);
        completed
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        let (mut applied_after_cancel, _op, change) = pending_agg(&f);
        cancel_ok(&f, &mut applied_after_cancel, change, at(20));
        apply_ok(
            &f,
            &mut applied_after_cancel,
            EmailChangeOperationId::new(),
            f.third_email,
            at(20 + COOLDOWN),
        );
        let (mut completed_after_cancel, _op, change) = pending_agg(&f);
        cancel_ok(&f, &mut completed_after_cancel, change, at(20));
        let change = EmailChangeId::new();
        initiate_ok(
            &f,
            &mut completed_after_cancel,
            EmailChangeOperationId::new(),
            change,
            f.third_email,
            at(20 + COOLDOWN),
        );
        let snap = snapshot(&f, &completed_after_cancel);
        completed_after_cancel
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(20 + COOLDOWN + WAIT),
            )
            .unwrap();
        for aggregate in [
            &fresh,
            &pending,
            &cancelled,
            &applied,
            &completed,
            &applied_after_cancel,
            &completed_after_cancel,
        ] {
            let expected = ExpectedEmailChangeBinding {
                account_id: aggregate.account_id(),
                current_email: aggregate.current_email_identity(),
                generation: aggregate.generation(),
            };
            let rebuilt = AccountEmailChange::rehydrate(
                aggregate.to_record(),
                &expected,
                at(20 + COOLDOWN + WAIT),
            )
            .unwrap();
            assert_eq!(state(&rebuilt), state(aggregate));
        }

        let invalid = Err(EmailChangeError::InvalidRecord);
        let corrupt = |base: &AccountEmailChange,
                       mutate: &dyn Fn(&mut AccountEmailChangeRecord)| {
            let mut record = base.to_record();
            mutate(&mut record);
            let expected = ExpectedEmailChangeBinding {
                account_id: record.account_id,
                current_email: record.current_email,
                generation: record.generation,
            };
            AccountEmailChange::rehydrate(record, &expected, at(10 + WINDOW)).map(|_| ())
        };

        // Generation 1: lịch sử phải rỗng, chưa từng hủy.
        assert_eq!(
            corrupt(&fresh, &|r| r.initiation_history = vec![T0]),
            invalid
        );
        assert_eq!(
            corrupt(&fresh, &|r| r.last_cancelled_at = Some(T0)),
            invalid
        );
        // Độ dài > 3, không đơn điệu, mốc ngoài
        // [created_at, last_event_at].
        assert_eq!(
            corrupt(&pending, &|r| {
                r.initiation_history = vec![at(0), at(1), at(2), at(10)]
            }),
            invalid
        );
        assert_eq!(
            corrupt(&cancelled, &|r| {
                r.initiation_history = vec![at(10), at(5)]
            }),
            invalid
        );
        assert_eq!(
            corrupt(&pending, &|r| {
                r.initiation_history = vec![at(-1), at(10)]
            }),
            invalid
        );
        assert_eq!(
            corrupt(&cancelled, &|r| {
                r.initiation_history = vec![at(10), at(21)]
            }),
            invalid
        );
        // Đang chờ: mốc cuối phải đúng initiated_at, không rỗng.
        assert_eq!(
            corrupt(&pending, &|r| r.initiation_history = vec![at(9)]),
            invalid
        );
        assert_eq!(
            corrupt(&pending, &|r| r.initiation_history = Vec::new()),
            invalid
        );
        // Có thao tác cuối: lịch sử không rỗng, áp dụng neo mốc
        // cuối đúng recorded_at.
        assert_eq!(
            corrupt(&applied, &|r| r.initiation_history = Vec::new()),
            invalid
        );
        assert_eq!(
            corrupt(&applied, &|r| r.initiation_history = vec![at(9)]),
            invalid
        );
        // Mốc hủy: ngoài [created_at, last_event_at], thiếu/lệch
        // khi thao tác cuối là hủy.
        assert_eq!(
            corrupt(&cancelled, &|r| r.last_cancelled_at = Some(at(21))),
            invalid
        );
        assert_eq!(
            corrupt(&cancelled, &|r| r.last_cancelled_at = Some(at(-1))),
            invalid
        );
        assert_eq!(
            corrupt(&cancelled, &|r| r.last_cancelled_at = None),
            invalid
        );
        assert_eq!(
            corrupt(&cancelled, &|r| r.last_cancelled_at = Some(at(19))),
            invalid
        );
        // Mốc khởi tạo lọt vào cooldown sau hủy (cô lập: hoàn tất
        // sau hủy, dời mốc khởi tạo cuối vào trong 24 giờ sau
        // hủy, mọi bất biến khác vẫn thỏa).
        assert_eq!(
            corrupt(&completed_after_cancel, &|r| {
                r.initiation_history = vec![at(10), at(30)]
            }),
            invalid
        );
        // Thao tác cuối không phải hủy mà mốc hủy bằng mốc khởi
        // tạo cuối (khởi tạo tại đúng mốc hủy là không thể).
        assert_eq!(
            corrupt(&applied_after_cancel, &|r| {
                r.last_cancelled_at = Some(at(20 + COOLDOWN))
            }),
            invalid
        );
        // Lịch sử trải quá cửa sổ 30 ngày tính ngược từ mốc cuối
        // (prune lúc khởi tạo mốc cuối không thể giữ mốc đầu).
        let mut pruned = agg(&f);
        apply_ok(
            &f,
            &mut pruned,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        apply_ok(
            &f,
            &mut pruned,
            EmailChangeOperationId::new(),
            f.current,
            at(10 + WINDOW),
        );
        assert_eq!(pruned.initiation_history(), [at(10 + WINDOW)].as_slice());
        assert_eq!(
            corrupt(&pruned, &|r| {
                r.initiation_history = vec![at(10), at(10 + WINDOW)]
            }),
            invalid
        );
    }

    /// Hồi quy neo lịch sử vào generation: cắt lịch sử reset trần
    /// (ca A), phồng lịch sử (ca B/E và biến thể có mốc hủy) bị
    /// `InvalidRecord`, đối chứng hợp lệ ở đúng biên trần/sàn và
    /// prune thật tài khoản già vẫn dựng lại được.
    #[test]
    fn rehydrate_history_anchored_to_generation_ac47() {
        let f = fx();
        let invalid = Err(EmailChangeError::InvalidRecord);
        let corrupt = |base: &AccountEmailChange,
                       mutate: &dyn Fn(&mut AccountEmailChangeRecord)| {
            let mut record = base.to_record();
            mutate(&mut record);
            let expected = ExpectedEmailChangeBinding {
                account_id: record.account_id,
                current_email: record.current_email,
                generation: record.generation,
            };
            AccountEmailChange::rehydrate(record, &expected, at(10 + WINDOW)).map(|_| ())
        };

        // Ca A: gen 4 (T = 3) sau 3 lần áp dụng, lịch sử 3 mốc trẻ
        // hơn cửa sổ nên bằng tổng khởi tạo; cắt còn 1 mốc phá sàn
        // ceil((3 + 1) / 2) = 2. Đối chứng: nguyên bản và đúng sàn
        // 2 mốc qua được (biên không siết quá công thức).
        let mut applied3 = agg(&f);
        for (to, now) in [
            (f.new_email, at(10)),
            (f.current, at(20)),
            (f.new_email, at(30)),
        ] {
            apply_ok(&f, &mut applied3, EmailChangeOperationId::new(), to, now);
        }
        assert_eq!(applied3.generation(), 4);
        assert_eq!(applied3.initiation_history().len(), 3);
        assert_eq!(corrupt(&applied3, &|_| {}), Ok(()));
        assert_eq!(
            corrupt(&applied3, &|r| r.initiation_history = vec![at(30)]),
            invalid
        );
        assert_eq!(
            corrupt(&applied3, &|r| r.initiation_history = vec![at(20), at(30)]),
            Ok(())
        );
        // Ca A biến thể đang chờ: áp dụng, áp dụng, khởi tạo chờ
        // gen 4 lịch sử 3 cắt còn 1 cũng phá sàn khởi tạo.
        let mut pending3 = agg(&f);
        apply_ok(
            &f,
            &mut pending3,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        apply_ok(
            &f,
            &mut pending3,
            EmailChangeOperationId::new(),
            f.current,
            at(20),
        );
        initiate_ok(
            &f,
            &mut pending3,
            EmailChangeOperationId::new(),
            EmailChangeId::new(),
            f.new_email,
            at(30),
        );
        assert_eq!(pending3.generation(), 4);
        assert_eq!(corrupt(&pending3, &|_| {}), Ok(()));
        assert_eq!(
            corrupt(&pending3, &|r| r.initiation_history = vec![at(30)]),
            invalid
        );

        // Ca B: gen 2 (T = 1) phồng lịch sử 1 -> 3 phá trần mọi
        // tuổi, cả áp dụng lẫn đang chờ.
        let mut applied1 = agg(&f);
        apply_ok(
            &f,
            &mut applied1,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        assert_eq!(applied1.generation(), 2);
        assert_eq!(corrupt(&applied1, &|_| {}), Ok(()));
        assert_eq!(
            corrupt(&applied1, &|r| {
                r.initiation_history = vec![at(8), at(9), at(10)]
            }),
            invalid
        );
        let (pending1, _op, _change) = pending_agg(&f);
        assert_eq!(pending1.generation(), 2);
        assert_eq!(
            corrupt(&pending1, &|r| {
                r.initiation_history = vec![at(8), at(9), at(10)]
            }),
            invalid
        );

        // Ca E: hủy gen 3 (T = 2, trần trừ 1 còn 1) lịch sử 3 bị
        // từ chối; hoàn tất gen 3 tương tự. Đối chứng nguyên bản
        // lịch sử 1 qua được.
        let (mut cancelled, _op, change) = pending_agg(&f);
        cancel_ok(&f, &mut cancelled, change, at(20));
        assert_eq!(cancelled.generation(), 3);
        assert_eq!(corrupt(&cancelled, &|_| {}), Ok(()));
        assert_eq!(
            corrupt(&cancelled, &|r| {
                r.initiation_history = vec![at(8), at(9), at(10)]
            }),
            invalid
        );
        let (mut completed, _op, change) = pending_agg(&f);
        let snap = snapshot(&f, &completed);
        completed
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        assert_eq!(completed.generation(), 3);
        assert_eq!(corrupt(&completed, &|_| {}), Ok(()));
        assert_eq!(
            corrupt(&completed, &|r| {
                r.initiation_history = vec![at(8), at(9), at(10)]
            }),
            invalid
        );

        // Thao tác cuối khởi tạo nhưng đã từng hủy: trần vẫn trừ 1.
        // Khởi tạo chờ, hủy, áp dụng sau cooldown gen 4 (T = 3)
        // lịch sử 2 đúng trần trừ 1 qua được, phồng lên 3 bị từ
        // chối dù chưa trừ thì trần 3 sẽ cho qua.
        let (mut applied_after_cancel, _op, change) = pending_agg(&f);
        cancel_ok(&f, &mut applied_after_cancel, change, at(20));
        apply_ok(
            &f,
            &mut applied_after_cancel,
            EmailChangeOperationId::new(),
            f.third_email,
            at(20 + COOLDOWN),
        );
        assert_eq!(applied_after_cancel.generation(), 4);
        assert_eq!(corrupt(&applied_after_cancel, &|_| {}), Ok(()));
        assert_eq!(
            corrupt(&applied_after_cancel, &|r| {
                r.initiation_history = vec![at(9), at(10), at(20 + COOLDOWN)]
            }),
            invalid
        );
        // Biến thể đang chờ sau hủy: khởi tạo, hủy, khởi tạo lại.
        let (mut pending_after_cancel, _op, change) = pending_agg(&f);
        cancel_ok(&f, &mut pending_after_cancel, change, at(20));
        initiate_ok(
            &f,
            &mut pending_after_cancel,
            EmailChangeOperationId::new(),
            EmailChangeId::new(),
            f.third_email,
            at(20 + COOLDOWN),
        );
        assert_eq!(pending_after_cancel.generation(), 4);
        assert_eq!(corrupt(&pending_after_cancel, &|_| {}), Ok(()));
        assert_eq!(
            corrupt(&pending_after_cancel, &|r| {
                r.initiation_history = vec![at(9), at(10), at(20 + COOLDOWN)]
            }),
            invalid
        );

        // Sàn hủy/hoàn tất: hai vòng khởi tạo-hủy gen 5 (T = 4)
        // lịch sử trẻ 2 đúng sàn ceil(4 / 2) qua được, cắt còn 1
        // bị từ chối. Hoàn tất hai vòng tương tự.
        let (mut cancelled2, _op, change) = pending_agg(&f);
        cancel_ok(&f, &mut cancelled2, change, at(20));
        let change = EmailChangeId::new();
        initiate_ok(
            &f,
            &mut cancelled2,
            EmailChangeOperationId::new(),
            change,
            f.third_email,
            at(20 + COOLDOWN),
        );
        cancel_ok(&f, &mut cancelled2, change, at(30 + COOLDOWN));
        assert_eq!(cancelled2.generation(), 5);
        assert_eq!(corrupt(&cancelled2, &|_| {}), Ok(()));
        assert_eq!(
            corrupt(&cancelled2, &|r| {
                r.initiation_history = vec![at(20 + COOLDOWN)]
            }),
            invalid
        );
        let (mut completed2, _op, change) = pending_agg(&f);
        let snap = snapshot(&f, &completed2);
        completed2
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(10 + WAIT),
            )
            .unwrap();
        let change = EmailChangeId::new();
        initiate_ok(
            &f,
            &mut completed2,
            EmailChangeOperationId::new(),
            change,
            f.third_email,
            at(20 + WAIT),
        );
        let snap = snapshot(&f, &completed2);
        completed2
            .complete_pending(
                EmailChangeOperationId::new(),
                change,
                &snap,
                EmailIdentityAvailability::Available,
                at(20 + 2 * WAIT),
            )
            .unwrap();
        assert_eq!(completed2.generation(), 5);
        assert_eq!(corrupt(&completed2, &|_| {}), Ok(()));
        assert_eq!(
            corrupt(&completed2, &|r| {
                r.initiation_history = vec![at(20 + WAIT)]
            }),
            invalid
        );

        // Biên trẻ/già của sàn: mốc cuối đúng `created_at + WINDOW`
        // thì prune có thể đã xảy ra nên sàn tắt (cắt còn 1 ở gen 4
        // qua được — residual tài khoản già), trước đó 1 giây sàn
        // vẫn bật và cắt bị từ chối.
        let mut boundary = agg(&f);
        apply_ok(
            &f,
            &mut boundary,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        apply_ok(
            &f,
            &mut boundary,
            EmailChangeOperationId::new(),
            f.current,
            at(20),
        );
        apply_ok(
            &f,
            &mut boundary,
            EmailChangeOperationId::new(),
            f.new_email,
            at(WINDOW - 1),
        );
        assert_eq!(
            corrupt(&boundary, &|r| {
                r.initiation_history = vec![at(WINDOW - 1)]
            }),
            invalid
        );
        assert_eq!(
            corrupt(&boundary, &|r| {
                r.initiation_history = vec![at(WINDOW)];
                if let Some(last) = &mut r.last_operation {
                    last.recorded_at = at(WINDOW);
                }
                r.last_event_at = at(WINDOW);
            }),
            Ok(())
        );
        // Prune thật tài khoản già: áp dụng cách nhau đúng cửa sổ
        // lịch sử còn 1 mốc ở gen 3 vẫn dựng lại được.
        let mut pruned = agg(&f);
        apply_ok(
            &f,
            &mut pruned,
            EmailChangeOperationId::new(),
            f.new_email,
            at(10),
        );
        apply_ok(
            &f,
            &mut pruned,
            EmailChangeOperationId::new(),
            f.current,
            at(10 + WINDOW),
        );
        assert_eq!(pruned.initiation_history(), [at(10 + WINDOW)].as_slice());
        assert_eq!(corrupt(&pruned, &|_| {}), Ok(()));
    }

    /// BFS mọi chuỗi chuyển tới được (áp dụng/khởi tạo chờ từ
    /// `Idle`, hủy/hoàn tất từ đang chờ) tới độ sâu 16: biên
    /// trần/sàn không brick state hợp lệ nào — tài khoản trẻ lịch
    /// sử bằng tổng khởi tạo `I` qua được, tài khoản già mọi độ
    /// dài prune khả thi `1..=min(3, I)` qua được.
    #[test]
    fn history_generation_bounds_hold_for_all_reachable_sequences() {
        // (đang chờ, thao tác cuối là khởi tạo, đã từng hủy,
        // generation, tổng khởi tạo)
        let mut stack = vec![(false, None, false, 1_u64, 0_usize)];
        let mut visited = 0_usize;
        while let Some((pending, last_is_initiation, cancelled, generation, initiations)) =
            stack.pop()
        {
            visited += 1;
            if initiations == 0 {
                assert!(history_anchored_to_generation(
                    generation,
                    0,
                    last_is_initiation,
                    cancelled,
                    true
                ));
            } else {
                assert!(
                    history_anchored_to_generation(
                        generation,
                        initiations,
                        last_is_initiation,
                        cancelled,
                        true
                    ),
                    "young gen={generation} I={initiations} last={last_is_initiation:?} cancelled={cancelled}"
                );
                for pruned_len in 1..=initiations.min(3) {
                    assert!(
                        history_anchored_to_generation(
                            generation,
                            pruned_len,
                            last_is_initiation,
                            cancelled,
                            false
                        ),
                        "old gen={generation} len={pruned_len} last={last_is_initiation:?} cancelled={cancelled}"
                    );
                }
            }
            if generation > 16 {
                continue;
            }
            if pending {
                // Hủy (ghi mốc hủy) và hoàn tất.
                stack.push((false, Some(false), true, generation + 1, initiations));
                stack.push((false, Some(false), cancelled, generation + 1, initiations));
            } else {
                // Áp dụng ngay và khởi tạo chờ, đều là khởi tạo.
                stack.push((
                    false,
                    Some(true),
                    cancelled,
                    generation + 1,
                    initiations + 1,
                ));
                stack.push((true, Some(true), cancelled, generation + 1, initiations + 1));
            }
        }
        assert!(visited > 1_000, "visited={visited}");
    }
}
