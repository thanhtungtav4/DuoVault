//! Quy tắc nghiệp vụ thuần của DuoVault.
//!
//! Crate này không phụ thuộc framework web, ORM hay client HTTP (ADR-0003,
//! coding-standards §2), để gọi và kiểm thử được mà không cần server.
//!
//! # Bất biến phía tầng gọi
//!
//! Domain thuần chỉ quyết định trên các giá trị được truyền vào; tính đúng
//! đắn của các giá trị đó và tính nguyên tử của thao tác thuộc tầng gọi:
//!
//! - **Mọi giá trị thẩm quyền suy từ CSDL/server theo actor + space +
//!   `policy_version`, không bao giờ lấy từ request**: vai trò, quyền thành
//!   viên, `added_by_actor`, trạng thái space, số người, số space đã
//!   sở hữu/đã tham gia, dung lượng đã dùng/đã đặt chỗ, loại dữ liệu
//!   ([`quota::UsageCategory`]) và chế độ đếm thời hạn
//!   ([`invite::InviteDeadlineMode`]).
//! - **Cấp quyền nội dung qua
//!   [`lifecycle::SpaceLifecycle::authorize_action`]**:
//!   [`permission::authorize`] trần (trạng thái, vai trò, quyền thành
//!   viên, tác vụ, thiết bị) là điều kiện cần, chưa đủ vì không biết
//!   pha/deadline vòng đời. Ma trận FR-06 không công khai và không có hàm
//!   tắt suy quyền từ trạng thái. Trạng thái hiệu lực tính lại từ tập
//!   trạng thái gốc; `None` là fail-closed (xem
//!   [`status::effective_status`]).
//! - **Kiểm tra + ghi phải nguyên tử**: xét quota/đặt chỗ, đếm hạn mức tham
//!   gia/tiêu hao lời mời, thay lời mời — tất cả trong cùng một giao dịch
//!   hoặc CAS trên `policy_version`/phiên bản bản ghi. Domain thuần không tự
//!   nguyên tử nếu tầng gọi xét trên ảnh chụp cũ.
//! - **Lời mời không clone/cache qua request**: [`invite::Invite`] và
//!   [`invite::SpaceInviteSlot`] không `Clone`; dựng lại từ CSDL
//!   (`invite::Invite::rehydrate`) trong giao dịch, chỉ lưu bản băm của
//!   mã/link bí mật, rate-limit mọi endpoint thử mã mời, và generic hóa lỗi
//!   ra ngoài qua [`invite::InviteError::public_code`] (chỉ
//!   `JoinLimitReached` được phân biệt).
//! - **Lease phiên xem không tự cấp quyền nội dung** ([`lease::Lease`],
//!   FR-08/FR-09): ảnh chụp thẩm quyền đầy đủ, bằng chứng hiện diện/xác
//!   thực gắn chặt chủ thể/phiên, chính sách lease
//!   ([`lease::LeasePolicy`], gồm thời lượng phiên tối đa chốt hạn tuyệt
//!   đối của phiên) và thời gian đều suy từ CSDL/server, không bao giờ từ
//!   request hay đồng hồ máy khách; lease/bản ghi không `Clone`/cache qua
//!   request, dựng lại bằng `lease::Lease::rehydrate` (đối chiếu chủ
//!   thể/phiên/hàng rào kỳ vọng, chính sách và giờ server) trong giao
//!   dịch. CSDL là nguồn sự thật: mọi lần ghi cấp/làm mới/thu hồi/kết
//!   thúc/hết hạn là giao dịch hoặc CAS bắt buộc trên `generation` của bản
//!   ghi (tăng mỗi lần ghi), kèm ràng buộc duy nhất một lease `Active` cho
//!   mỗi phiên; định danh lease/phiên sinh bằng CSPRNG, không tái dùng
//!   phiên, phê duyệt của chủ tiêu hao nguyên tử khi cấp và dùng tiếp khi
//!   làm mới cùng phiên. Lease còn dùng được là điều kiện **cần, không
//!   đủ** để chạm ciphertext: FR-11 gọi
//!   [`lease::authorize_lease_request`] với ảnh chụp đầy đủ mới đọc ở mọi
//!   request (hàng rào epoch/`policy_version` bằng nhau, trôi lệch/rollback
//!   kết thúc lease; phê duyệt mới — `approval_id` đổi — bắt buộc
//!   `policy_version` tiến riêng, epoch tiến một mình vẫn là trôi lệch kết
//!   thúc lease ở cả làm mới lẫn request; đổi tài khoản phía kia khi hàng
//!   rào không đổi cũng là trôi lệch, đổi thiết bị phía kia thì hợp lệ).
//!   Hạn xem tiếp sau mất kết nối
//!   ([`lease::Lease::continuation_deadline`]) chỉ còn ân hạn khi hạn trả
//!   về lớn hơn giờ server hiện tại — tầng gọi phải so `deadline > now`,
//!   `Some` một mình chưa đủ. Không làm mới nền, resume phải xác thực lại
//!   và cấp phiên mới, phiên kết thúc thì kết thúc lease. Lease không
//!   phải vé proxy; vé một lần qua proxy/broker là aggregate riêng
//!   [`access_ticket::AccountAccessTickets`] (CTO-BS2-01, bullet
//!   dưới). Cấm đưa
//!   `Display`/`Debug` của lỗi/lease/bản ghi/ảnh chụp/bằng chứng ra API
//!   hay log (đã che), chỉ trả `public_code` generic; lease/bản ghi không
//!   chứa khóa, token hay dữ liệu người dùng. Thời lượng
//!   lease/làm mới/phiên tối đa/dung sai đồng hồ đã chốt ở
//!   [`cto_policy`] (CTO-BS2-01, constructor
//!   [`lease::LeasePolicy::cto`]), không `Default`; trần TTL/phiên
//!   thực thi trong [`lease::LeasePolicy::new`], dung sai đồng hồ
//!   chỉ để hiển thị/cảnh báo.
//! - **Vé truy cập một lần qua proxy/broker**
//!   ([`access_ticket::AccountAccessTickets`], CTO-BS2-01):
//!   aggregate cấp tài khoản, genesis lười duy nhất mỗi tài
//!   khoản ở CSDL (không nối bundle tạo tài khoản); cấp vé tuyến
//!   tính hóa một giao dịch (ảnh chụp vòng đời/phiên suy từ
//!   CSDL/server + [`lease::authorize_lease_request`] + CAS
//!   `generation` vé/vòng đời), domain tự kiểm binding/fence/
//!   trạng thái/quyền vòng đời/khóa bảo mật/dấu thu hồi/trần
//!   outstanding 4/20 + cấp 60/phút + TTL 90 giây + khoảng
//!   64 MiB; tiêu thụ đúng một lần kèm khẳng định PoP mờ server
//!   đã xác minh (challenge replay cùng thiết bị bị chặn khi còn
//!   giữ), phá hủy đòi khẳng định kiểm online/CAS fence exact
//!   (không chứng minh CAS commit — cùng giao dịch DB, CAS fail
//!   vé cháy); dấu thu hồi ghi cùng giao dịch thu hồi/khóa ở
//!   nguồn (`committed_at` bằng giờ ghi dấu, dấu ghi muộn bị
//!   từ chối; fanout tầng gọi kèm bump trục mở lại sau chuyển
//!   trạng thái), thành viên/thiết bị ân hạn chỉ đọc trong hạn
//!   dưới đặt chỗ byte H1 256 MiB/khóa + 1,25 GiB/dấu không
//!   hoàn (Write/Overwrite/Delete sau dấu ân hạn bị chặn, vé
//!   in-flight từ trước dấu giữ đặt chỗ phần chưa phục vụ),
//!   khóa space/tài khoản cắt ngay, mở khóa tài khoản ghi dấu
//!   `AccountUnlock` supersede dấu khóa theo sequence thay vì
//!   so fence space; thiết bị bị thu hồi chặn cấp lại vĩnh
//!   viễn theo `DeviceId`. Không định
//!   dạng/ký vé, không chọn thuật toán PoP/khóa thiết bị (ADR
//!   G1/G2), không proxy/kho mạnh/DB/provider trong domain; URL
//!   provider cấm tới khi chứng minh vô hiệu tại fetch khi
//!   `Locked`/`Frozen`. Idempotency fingerprint exact trên mục
//!   vé/dấu, CSDL duy nhất vĩnh viễn `(account_id, operation
//!   UUID)` + `ticket_id` chống A-B-A sau purge; aggregate/bản
//!   ghi/khẳng định không `Clone`/`Serialize`/cache, `Debug`
//!   che, ra ngoài chỉ `public_code` generic
//!   `access_ticket.not_available`.
//! - **Giới hạn lần thử khóa khôi phục**
//!   ([`recovery_key_attempts::AccountRecoveryKeyAttempts`],
//!   CTO-AUTH-01 bổ sung 22/12/2026): aggregate cấp tài khoản
//!   khóa `(account_id, recovery_key_version)`, genesis lười
//!   duy nhất mỗi tài khoản ở CSDL, mọi mục đích trình khóa
//!   dùng chung một bộ đếm sai liên tiếp (không tách
//!   IP/thiết bị/mục đích): sai 1–4 không chờ, 5→15 phút,
//!   6→1 giờ, 7→4 giờ, 8→12 giờ, từ 9→24 giờ trần nạp lại
//!   mỗi sai tiếp, không khóa vĩnh viễn; reset khi thành
//!   công, xoay khóa `version + 1` (đi được trong cooldown
//!   bằng mật khẩu két, định danh thao tác xoay tường minh
//!   tách rời `attempt_id`) hoặc decay 30 ngày không sai xét
//!   tại thời điểm kết cục trước khi đếm (hết TTL quan sát
//!   muộn đã decay ngay về 0 thì không thông báo khóa tạm);
//!   tối đa
//!   một lần thử đang bay/tài khoản TTL 120 giây, hết TTL
//!   chưa kết cục tính một sai fail-closed không đếm đôi khi
//!   quan sát lặp. Chỉ chặn đường trình khóa khôi phục; máy
//!   chính/mật khẩu két/sinh trắc không bị ảnh hưởng. Hợp
//!   đồng tầng gọi: nguyên tử một giao dịch/CAS `generation`
//!   (kể cả kết cục `Rejected` kèm hiệu ứng quan sát hết TTL
//!   vẫn phải ghi, không rollback mất lần sai), không mint
//!   `VerifiedRecoveryKey*Assertion` nếu chưa admission +
//!   ghi `Succeeded` cho đúng lần thử đó trong cùng giao dịch
//!   với thao tác tiêu thụ, khử trùng lặp `attempt_id` vĩnh
//!   viễn ở CSDL theo `(account_id, attempt UUID)` chống
//!   A-B-A, khử trùng lặp định danh xoay tương tự; mỗi
//!   `attempt_id`/admission gắn đúng một lần kiểm khóa với
//!   đúng vật liệu trình bày của lần thử đó, ghi outcome ngay
//!   sau lần kiểm duy nhất trong giao dịch ghi kết cục, begin
//!   idempotent chỉ retry cùng thao tác trình khóa (cấm kiểm
//!   lại khóa khác/nhiều ứng viên trước `record_outcome`),
//!   `attempt_id` server sinh CSPRNG không nhận từ client
//!   (idempotency-key client nếu có bind đúng một lần trình,
//!   lần trình khác định danh khác đếm riêng). Audit mọi
//!   lần sai + thành công sau sai + xoay khóa, mỗi hiệu ứng
//!   mang định danh của chính sự kiện (lần thử/thao tác xoay,
//!   không dùng chung UUID hai entry khác kind), thông báo
//!   khóa tạm chỉ ở sai 5 và 9. Aggregate/
//!   bản ghi không `Clone`/`Serialize`/cache, `Debug` che,
//!   không lưu khóa/plaintext/digest, ra ngoài chỉ
//!   `public_code` generic `recovery_key.not_available`;
//!   `retry_after` chỉ hiển thị cho phiên đã xác thực của
//!   chính tài khoản. Persistence nháp slice
//!   `0021_account_recovery_key_attempts` (append-after-grants,
//!   genesis lười vắng hàng unknown fail-closed, đầu sổ mười
//!   hai trục record + trục mutation DB-only, namespace ref
//!   một không gian UUID thô attempt/xoay chống A-B-A chéo,
//!   guard bảy chuyển gộp decay/expire/cooldown/xoay exact,
//!   sàn generation gương rehydrate (chuỗi 0 đang bay + lần
//!   cuối `Failed` sàn 3 do begin-after-expire decay muộn
//!   gộp một mutation, + `Succeeded` sàn 4), validator
//!   deferred đòi ref từng snapshot; chưa áp
//!   PostgreSQL thật) — residual tầng gọi G1/G2: chưa nối
//!   endpoint/CAS thật, không chọn crypto/KDF/entropy.
//! - **Phòng thủ OTP + passkey**
//!   ([`otp_passkey_defence::AccountOtpDefence`], CTO-AUTH-01
//!   bổ sung 22/12/2026): aggregate cấp tài khoản genesis lười,
//!   challenge gắn bất biến mục đích đóng + danh tính email,
//!   TTL 600 giây, tối đa 5 lần sai/challenge, cooldown gửi
//!   lại 60 giây cùng mục đích, trần 5 challenge/giờ/tài khoản
//!   dùng chung mọi mục đích/danh tính (xin mã mới không reset
//!   ngân sách đoán), challenge mới hủy cũ cùng mục đích, một
//!   admission kiểm mã đang bay/challenge TTL 30 giây hết hạn
//!   tính một sai fail-closed, mã đúng tiêu thụ một lần sinh
//!   khẳng định gắn mục đích/danh tính; ma trận chống
//!   downgrade đóng: OTP chỉ đủ mức thấp, passkey không thay
//!   máy chính cho nhạy cảm/thêm-gỡ passkey, phòng thủ cần OTP
//!   email cũ + passkey tươi user-verified ≤300 giây (nhánh
//!   trong `sensitive_action` vẫn đóng tới ma trận G1).
//!   Audit/thông báo nhân chứng (CTO-AUTH-01/CTO-NOTIFY-01 bổ
//!   sung 22/12/2026): đốt challenge ở lần sai thứ 5 tối đa
//!   một cặp audit + thông báo mỗi tài khoản trong cửa sổ 24
//!   giờ (trong cửa sổ chỉ đếm nén, payload witness kế tiếp
//!   báo số nén rồi reset, thành công không reset), mã đúng
//!   sau ít nhất một lần sai chỉ audit; phát hành/sai
//!   1–4/hết hạn/thay thế/cooldown/trần/đúng không sai và
//!   passkey không kind. Người nhận nhân chứng (cùng bảng
//!   khóa tạm khóa khôi phục): push mọi máy tin cậy `Active`
//!   đúng tài khoản trần 10 + đúng một email hiện tại, không
//!   máy `Active` chỉ email, cấm đích email mới chưa chứng
//!   minh/cựu người nhận/giữ lại đóng tài khoản/space/ops/
//!   tài khoản khác; email hiện tại + tập push đầy đủ là
//!   nghĩa vụ tầng gọi residual. Mã OTP/thẻ HMAC/WebAuthn
//!   thật không chạm domain (pepper/entropy/thư viện G1/G2),
//!   trần email/thiết bị/IP là residual G1; cả ba đường
//!   issue/begin/record trả kết cục đóng `#[must_use]` mang
//!   hiệu ứng mọi nhánh kể cả từ chối tràn thời gian/đồng hồ
//!   lùi (quan sát trước khi từ chối; ngoại lệ `generation`
//!   cực đại không mutate/hiệu ứng) và thử lại exact, hợp
//!   đồng tầng gọi nguyên tử một giao dịch/CAS `generation`
//!   và thực thi hiệu ứng kể cả khi lỗi, khử trùng lặp
//!   challenge/attempt
//!   vĩnh viễn ở CSDL, ra ngoài chỉ `otp.not_available`
//!   generic. Persistence nháp slice
//!   `0022_account_otp_defence` (append-after-grants, genesis
//!   lười vắng hàng unknown fail-closed, đầu sổ trải phẳng năm
//!   slot mục đích + năm issue compact + trục mutation DB-only
//!   gồm `time_observed`, namespace ref một không gian UUID thô
//!   challenge/attempt chống A-B-A chéo, guard một chuyển gộp
//!   quan sát thứ tự mục đích + nhánh exact gồm witness/nén
//!   86400 và sàn generation gương rehydrate, validator
//!   deferred đòi ref từng snapshot; OTP-only, không bảng
//!   passkey, chưa áp PostgreSQL thật) — residual tầng gọi
//!   G1/G2: chưa nối endpoint/CAS/email thật, không chọn
//!   crypto/pepper/entropy.
//! - **Khóa tài khoản phòng thủ**
//!   ([`account_lock::AccountAccountLock`], CTO-AUTH-01 bổ sung
//!   22/12/2026): khóa ngay không trần bằng thiết bị tin cậy +
//!   reauth grant `LockAccount`, cặp OTP email cũ + passkey tươi
//!   goal `LockAccount` (chỉ aggregate này tiêu thụ, không mint
//!   grant nhạy cảm) hoặc khóa khôi phục scope đóng; mở hai pha
//!   chờ hủy 24 giờ vẫn khóa khi chờ, khởi tạo mở chỉ máy chính +
//!   mật khẩu két grant `UnlockAccount { lock }` exact episode
//!   hoặc khóa khôi phục, trần 3 khởi tạo/24 giờ cửa sổ trượt
//!   xuyên episode hủy không hoàn, không tự mở theo đồng hồ,
//!   không mở thủ công MVP. Hạn chế `Locked` trục kép với chờ
//!   đổi email ở cổng §4.4; hiệu ứng đóng thứ tự audit → thông
//!   báo → nghĩa vụ tầng gọi nguyên tử/outbox (cắt vé ngay không
//!   ân hạn, thu hồi mọi phiên giữ push token, hủy pending thiết
//!   bị, đóng băng đổi email), `lock_epoch` tăng mỗi khóa/
//!   effectuate fence grant cũ, lease không cấp/làm mới khi khóa
//!   phía tầng gọi. Genesis bundle tạo tài khoản, thiếu bản ghi
//!   tài khoản cũ không suy `Unlocked`; persistence nháp slice
//!   `0020_account_lock` (đầu sổ ba pha + operations append-only
//!   một không gian định danh thao tác khử trùng lặp vĩnh viễn
//!   A-B-A + lịch sử khởi tạo trần 3/24 giờ sàn retention,
//!   genesis fail-closed không backfill) chưa áp PostgreSQL
//!   thật; endpoint/hiệu ứng phiên/vé/outbox/scheduler/mẫu thư
//!   residual G1/G2, ra ngoài chỉ `account_lock.not_available`
//!   generic.
//! - **Vòng đời space FR-14/FR-15** ([`lifecycle::SpaceLifecycle`]):
//!   aggregate tự tính trạng thái hiệu lực từ pha + điều kiện nền bị che
//!   và không nhận trạng thái từ ảnh chụp; cấp quyền nội dung qua
//!   [`lifecycle::SpaceLifecycle::authorize_action`] —
//!   [`permission::authorize`] trần là điều kiện cần, chưa đủ (không biết
//!   đóng băng ghi khi chép chuyển chủ, hết hạn chờ gia hạn, chuyển chủ
//!   đang diễn ra). Mọi chuyển trạng thái ghi bản ghi
//!   ([`lifecycle::SpaceLifecycle::to_record`]) và thực thi hiệu ứng đúng
//!   một lần trong cùng giao dịch/CAS `generation`; thử lại ngay sau thao
//!   tác cuối cùng `LifecycleOperationId` + tham số nhận lại kết cục đã
//!   ghi, tầng gọi khử trùng lặp định danh vĩnh viễn (A-B-A). Token giữ
//!   riêng/xóa nguồn là nghĩa vụ độc lập pha, join/commit thứ hai bị chặn
//!   khi xóa nguồn chưa xong; đóng tài khoản chọn xóa đi được từ mọi pha
//!   chưa terminal chủ còn hành động được, bỏ qua hold.
//!   Aggregate/bản ghi không `Clone`/cache qua request, dựng lại bằng
//!   `lifecycle::SpaceLifecycle::rehydrate` đối chiếu hàng rào kỳ vọng;
//!   `Debug` đã che, ra ngoài chỉ `public_code` generic. Điểm chưa chốt
//!   (chủ cũ sau commit, thành viên rời khi chờ đóng tài khoản, xóa hủy
//!   chuyển chủ, chuyển chủ chỉ `Active`, nộp yêu cầu xóa offline, nhật
//!   ký/quota tới `Deleted`, vượt hạn mức gồm số space + dung lượng,
//!   readiness `Unknown` không chép, chủ ghi khi hết hạn, token 7 ngày
//!   so với xóa nền 30 ngày, ô quyền thừa hưởng) đóng fail-closed trong
//!   doc của [`lifecycle`], chờ Smith.
//! - **Xóa từng tệp** ([`item_deletion::ItemDeletion`]): thẩm quyền, chế
//!   độ xóa và thời gian suy từ CSDL/server (aggregate vòng đời +
//!   [`lifecycle::LifecycleSnapshot`] + bằng chứng gắn chặt tệp/thao tác),
//!   không bao giờ từ request hay đồng hồ máy khách; cấp quyền luôn qua
//!   [`lifecycle::SpaceLifecycle::authorize_action`], không
//!   [`permission::authorize`] trần. Aggregate/bản ghi không `Clone`/cache
//!   qua request, dựng lại bằng
//!   `item_deletion::ItemDeletion::rehydrate` đối chiếu hàng rào kỳ vọng
//!   trong giao dịch; ghi bản ghi tệp + vòng đời với CAS `generation` cả
//!   hai, audit và outbox hiệu ứng đúng một lần trong cùng một giao dịch,
//!   sổ quota theo `item_id` đúng một lần trên mọi đường (chỉ giải phóng
//!   ở `Deleted` trên đường xóa tệp; quota giải phóng theo đường xóa
//!   space phải được sổ đánh dấu theo `item_id` để không giải phóng
//!   đôi), rate-limit endpoint xóa/khôi phục và nộp bằng chứng provider.
//!   Hiệu ứng `Notify` của xóa tệp chỉ mang vai trò người nhận tại
//!   thời điểm sự kiện, không mang tài khoản: outbox tầng gọi phải
//!   chốt tài khoản người nhận cụ thể tại thời điểm sự kiện trong
//!   cùng giao dịch đó và dispatch đúng tài khoản đã chốt, không suy
//!   lại người nhận từ vai trò hiện tại lúc gửi, để đổi thành
//!   viên/chủ sau sự kiện không làm thông báo tới sai người.
//!   `InvalidateItemAccess`/`ClearItemCacheOnNextConnect` là yêu cầu
//!   thực thi của tầng gọi, độ trễ/ân hạn vé đã cấp theo
//!   CTO-BS2-01 ở [`access_ticket`] (dấu thu hồi cùng giao dịch
//!   nguồn); retention
//!   nhật ký đã chốt ở tầng lưu trữ (giữ 90 ngày, xóa cùng space), chỉ
//!   chống sửa còn chờ Smith/G2, không hash-chain ở domain. Liên
//!   aggregate đóng fail-closed (không bắt đầu chép chuyển chủ khi còn
//!   tệp chưa `Present`/`Deleted` — chờ chốt; khi space đã `Deleted`,
//!   yêu cầu xóa/khôi phục bị chặn ở ủy quyền vòng đời còn tầng gọi
//!   không gọi `observe_time`/`confirm_provider_deletion` nữa), và các
//!   điểm chờ Smith (xóa/khôi phục ở trạng thái non-`Active`
//!   thừa hưởng bảng quyền, thành viên khôi phục tệp mình bị từ chối, đối
//!   tượng dùng chung/manifest, thông báo audit-only, bằng chứng khôi
//!   phục + TTL, offline không chờ gửi, người đã rời/đổi chủ) ghi trong
//!   doc của [`item_deletion`]. `Debug` đã che, ra ngoài chỉ
//!   `public_code` generic.
//! - **Tải lên một tệp** ([`upload::SpaceItemUpload`]): thẩm quyền, ảnh
//!   chụp quota (gắn đúng đích và chủ đích), đích lưu trữ và mọi bằng
//!   chứng (kiểm chứng bundle, hủy hệ thống, dọn đối tượng tạm) suy từ
//!   CSDL/server, không bao giờ từ request hay đồng hồ máy khách; đặt
//!   chỗ/commit chỉ qua
//!   [`lifecycle::SpaceLifecycle::authorize_action`] với `AddItem` hiện
//!   tại, commit đối chiếu hàng rào lịch sử trong bản ghi với vòng đời
//!   hiện tại (epoch/`policy_version`/chủ/đích còn nguyên), hàng rào
//!   lệch không commit không tự hủy (hàng rào commit upload/manifest
//!   liên aggregate là residual tầng gọi, fence vé không thay thế).
//!   Hủy bởi người tải
//!   chỉ đòi đúng người tải + đúng thiết bị chính còn hoạt động, không
//!   đòi `can_add`/tư cách thành viên/chủ hiện tại, nên vẫn dọn được
//!   sau chuyển chủ/thành viên rời/space `Deleted`; thiết bị phụ bị từ
//!   chối. Kiểm tra + đặt chỗ/commit/dọn dẹp cùng một giao dịch/CAS
//!   `generation` của upload + vòng đời + sổ quota theo `item_id`,
//!   ràng buộc duy nhất vĩnh viễn `upload_id`/`item_id`/`operation_id`
//!   (khử trùng lặp A-B-A ở tầng gọi); thử lại đặt chỗ cùng định danh +
//!   tham số trả bản ghi đã có mà không phát lại hiệu ứng đặt chỗ, khác
//!   tham số là xung đột — domain không có `AlreadyApplied` cho đặt
//!   chỗ. Audit/outbox hiệu ứng đúng một lần trong cùng giao dịch đó;
//!   tệp `Present` chỉ sinh từ commit đã kiểm chứng, lưu cùng giao dịch
//!   với bản ghi upload; quota chỉ giải phóng sau bằng chứng dọn
//!   `Complete` khớp tập loại bundle, đúng một lần. Đường dữ liệu chunk
//!   ngoài domain xét lại quyền từng request, tên tạm do server sinh,
//!   không ghi vượt kích thước khai; đường dữ liệu qua proxy dùng
//!   vé [`access_ticket`] một lần, định dạng/ký vé + kho mạnh chờ
//!   ADR G1/S10. Phiên
//!   chỉ-OTP/chưa tin cậy không bao giờ được ánh xạ thành thiết bị
//!   chính còn hoạt động: đặt chỗ/commit chỉ từ thiết bị tin cậy/máy
//!   chính. Không bắt đầu chép chuyển chủ khi còn upload chưa đóng;
//!   quota giải phóng theo đường xóa space phải được sổ đánh dấu theo
//!   `item_id` để không giải phóng đôi với đường dọn upload; rate-limit
//!   endpoint upload/nộp bằng chứng, trần upload đồng thời chờ Smith.
//!   Hiệu ứng thông báo chỉ mang vai trò phía kia tại thời điểm commit:
//!   outbox chốt tài khoản người nhận trong cùng giao dịch, không suy
//!   lại lúc gửi. Aggregate/bản ghi không `Clone`/cache qua request,
//!   dựng lại bằng `upload::SpaceItemUpload::rehydrate` đối chiếu
//!   [`upload::ExpectedUploadBinding`] **lịch sử** suy từ hàng chỉ mục
//!   đặt chỗ/sổ quota theo `item_id` độc lập — hàng chỉ mục/sổ quota đó
//!   phải lưu mọi trường của hàng rào, gồm `reserve_operation_id` lúc
//!   đặt chỗ, và lệch trường này khi dựng lại là `SnapshotMismatch` —
//!   không phải hàng space hiện tại, không chép từ bản ghi — nên
//!   epoch/`policy_version`/chủ/đích hiện tại đổi vẫn dựng lại được để
//!   hủy/hủy hệ thống/hết hạn/
//!   dọn dẹp/thử lại. `Debug` đã che, ra ngoài chỉ `public_code`
//!   generic. TTL đặt chỗ/trần của nó và đơn vị GiB byte canonical
//!   đã chốt ở [`cto_policy`] (CTO-QUOTA-01; hằng/constructor chưa
//!   tự thực thi trần, tầng cấu hình chặn cấu hình vượt số CTO).
//!   Điểm chờ Smith còn lại (trần cửa sổ bằng chứng/gia
//!   hạn/resume, O12, đếm quota, downgrade, bundle
//!   preview/thumbnail, tệp 0 byte, chủ hủy hộ, audit/thông báo
//!   thất bại, manifest/hash/provider) đóng fail-closed trong doc
//!   của [`upload`].
//! - **Xác thực lại thao tác nhạy cảm §4.4**
//!   ([`sensitive_action::authorize_sensitive_action`], FR-02b,
//!   AC-46/47/51): server suy ngữ cảnh/độ tin cậy/hạn chế/bằng chứng/
//!   `now` từ CSDL/server trong cùng giao dịch với hiệu ứng, không từ
//!   request hay đồng hồ máy khách; phiên chỉ-OTP không bao giờ ánh xạ
//!   thành thiết bị tin cậy/máy chính. Chỉ mint
//!   [`sensitive_action::VerifiedReauthentication`] sau khi server xác
//!   minh khẳng định thiết bị/khóa khôi phục (cơ chế G2), `observed_at`
//!   là giờ server xác minh, không bí mật chạm server/domain/log. Tiêu
//!   hao [`ids::SensitiveOperationId`] lần đầu nguyên tử vĩnh viễn
//!   chống A-B-A theo khóa `(account_id, operation UUID)` cùng giao
//!   dịch/CAS với hiệu ứng + audit + outbox; cùng một tài khoản, một
//!   UUID không tái dùng giữa định danh nhạy cảm/thiết bị/đổi
//!   email/tư cách thành viên/kết nối cloud/đóng tài khoản/sao lưu
//!   két/chuyển két cho thao tác
//!   khác. Bảy
//!   ngoại lệ tiêu hao, cả bảy chỉ cho thử
//!   lại exact còn là thao tác cuối + fingerprint mọi trục trình
//!   grant tươi cùng UUID nhận kết cục đã ghi không tiêu hao lại/
//!   không sổ-hit xung đột/không hiệu ứng/không sửa sổ: (1) đổi
//!   email (khởi tạo đang chờ đúng `change_id`) — khởi tạo qua
//!   [`sensitive_action::authorize_pending_email_change_retry`] với
//!   binding suy từ bản ghi `last_operation`/`pending_change` cùng
//!   giao dịch sau khi sổ + bản ghi nhận diện exact, áp dụng qua đường
//!   thường vì đã `Idle`/`None` — nhận `AlreadyPending`/
//!   `AlreadyApplied`; (2) thu hồi thiết bị FR-02 còn là thao tác
//!   cuối của sổ thiết bị, grant `RevokeDevice` tươi, nhận
//!   `AlreadyApplied`; (3) thu hồi thành viên FR-06 còn là thao tác
//!   cuối của aggregate tư cách thành viên, grant `RevokeMember`
//!   tươi, nhận `AlreadyApplied` không xoay epoch lần hai; (4) ngắt
//!   kết nối cloud FR-11 còn là thao tác cuối của aggregate kết nối
//!   cloud, grant `DisconnectCloud` tươi cùng UUID với
//!   [`ids::CloudConnectionOperationId`], nhận `AlreadyApplied`;
//!   (5) tắt sao lưu két FR-13 còn là thao tác cuối của aggregate
//!   sao lưu két, grant `DisableBackup` tươi cùng UUID với
//!   [`ids::VaultBackupOperationId`], nhận `AlreadyApplied`;
//!   (6) khởi tạo chuyển két FR-02a còn là thao tác cuối của
//!   aggregate chuyển két, grant `TransferVault` tươi cùng UUID
//!   với [`ids::VaultTransferOperationId`] bind exact phiên
//!   nguồn hiện tại (grant tiêu thụ lúc khởi tạo), nhận
//!   `AlreadyApplied`; (7) khởi tạo promote chuyển két FR-02a
//!   còn là thao tác cuối của aggregate chuyển két, grant
//!   `PromoteVaultTransfer` tươi cùng UUID với
//!   [`ids::VaultTransferOperationId`] bind exact phiên đích
//!   hiện tại (grant tiêu thụ lúc khởi tạo promote, mở cửa sổ
//!   hủy 24 giờ), nhận `AlreadyApplied` không đặt lại mốc hiệu
//!   lực.
//!   Thử lại promote
//!   chuyển máy chính trực tiếp không trình grant nên không phải
//!   ngoại lệ; đăng ký thiết bị, chuyển máy chính từ bản sao lưu,
//!   hoàn tất tham gia, tự rời và rời hệ thống không dùng
//!   `SensitiveOperationId`. Khác trục là xung đột, A-B-A bị sổ chặn
//!   trước khi mint. Hạn chế chờ đổi email mang trục thiết bị khởi
//!   tạo suy từ aggregate cùng giao dịch (cấm chép request, cấm mặc
//!   định `Known`; initiator `Unknown` fail-closed trừ
//!   `CancelEmailChange`, phòng thủ phá hoại cấm từ phía khởi tạo,
//!   enum không liệt kê giữ chặn toàn tài khoản, trục phiên residual
//!   G1): đường thường chặn `ChangeEmail` từ phía khởi tạo/`Unknown`
//!   khi đang chờ kể cả thử lại exact, thiết bị khác qua hạn chế
//!   nhưng aggregate đang chờ vẫn chặn lần hai, không cờ caller nào
//!   miễn hạn chế. Thử
//!   lại đúng thao tác/đích/tham số ngoài bảy ngoại lệ trên chỉ sau
//!   kiểm quyền hiện tại + bằng chứng tươi; bị từ chối không tiêu
//!   hao định danh/không đổi sổ nhưng bằng chứng/grant đã trình bị
//!   cháy không
//!   dùng cho đích khác, thử lại bằng bằng chứng tươi cùng UUID được.
//!   Cả cổng quyền đích lẫn cổng này đều bắt buộc, lỗi generic
//!   duy nhất tránh oracle IDOR; cảnh báo AC-51 và rate-limit thuộc
//!   tầng gọi. Grant đổi email không tự đổi email: tầng gọi không áp
//!   hiệu ứng đổi email trước khi hoàn tất nghĩa vụ OTP của grant (cả
//!   hai email khi còn email cũ; email mới khi mất email cũ), và ở
//!   biến thể mất email cũ còn phải qua hết chờ an toàn mà không bị
//!   hủy — OTP/chờ chưa xong hoặc bị hủy thì email cũ giữ nguyên hiệu
//!   lực. Trần cửa sổ xác thực lại do tầng cấu hình truyền phải có
//!   chặn trên khi Smith chốt số; trần cực lớn là cấu hình sai mở cửa
//!   sổ phát lại (xem
//!   [`sensitive_action::SensitiveActionPolicy`]); grant thu hồi
//!   thiết bị còn bị sổ thiết bị kiểm lại cửa sổ theo trần
//!   [`device_registry::DeviceRegistryPolicy`], grant chuyển két
//!   bị aggregate chuyển két kiểm lại theo trần
//!   [`vault_transfer::VaultTransferPolicy`] lúc khởi tạo, nên các
//!   trần phối hợp ở tầng cấu hình, trần hiệu dụng cho mỗi grant là
//!   trần nhỏ hơn;
//!   grant thu hồi thành viên còn bị aggregate tư cách thành viên
//!   kiểm lại cửa sổ theo trần [`membership::MembershipPolicy`] với
//!   cùng nguyên tắc trần nhỏ hơn.
//!   [`lifecycle::SensitiveOperationEvidence`]/
//!   [`item_deletion::ItemSensitiveEvidence`] chỉ là biên nhận gắn kết
//!   mint bằng tiêu hao grant, tự thân không chứng minh mức xác thực
//!   lại; trường `pub` của chúng là rủi ro tồn dư — cấm dựng trực tiếp,
//!   thu hẹp visibility là refactor riêng. Điểm chờ Smith đóng
//!   fail-closed trong doc của [`sensitive_action`] (thiết bị phụ được
//!   làm thao tác nào trong 9 thao tác máy-chính hiện tại khi §4.4 chỉ
//!   đòi thiết bị tin cậy, căng thẳng AC-47 câu chung chặn thao tác
//!   nhạy cảm trong chờ an toàn vs danh sách hẹp FR-02b — hiện theo
//!   FR-02b, batch, hạng mục cấu hình cần máy chính, thu hồi chính
//!   thiết bị đang dùng, chênh lệch thêm thiết bị/xuất két giữa
//!   security-rules §5.3 và §4.4, mặt OTP mức thấp, thời lượng chờ đổi
//!   email, giá trị cửa sổ xác thực lại).
//! - **Vòng đời đổi email FR-02b**
//!   ([`email_change::AccountEmailChange`], AC-46/47/48): domain
//!   không chứa địa chỉ email/PII, chỉ
//!   [`ids::EmailIdentityId`]; còn email cũ thì grant §4.4 gắn cặp
//!   danh tính hiện tại/đích + OTP cả hai email, hiệu lực ngay; mất
//!   email cũ thì grant mật khẩu két thiết bị tin cậy/khóa khôi phục
//!   (sinh trắc học bị từ chối) + OTP email mới vào chờ an toàn tối đa
//!   một lần chờ, email cũ chưa đổi, hạn chế kèm trục thiết bị khởi
//!   tạo exact suy từ trạng thái để cổng §4.4 chặn theo trục
//!   (ảnh chụp lệch trục `SnapshotMismatch`), hủy bằng OTP email cũ
//!   hoặc thiết bị
//!   tin cậy (OTP email mới/khóa khôi phục/passkey-only không hủy
//!   được), hết chờ hoàn tất không nhận chính sách. Chính sách chờ/
//!   trần cửa sổ OTP truyền tường minh, không `Default`/hằng số,
//!   deadline tính một lần lúc khởi tạo và lưu bản ghi. Chỉ mục duy
//!   nhất email chuẩn hóa + đặt chỗ danh tính đích + ghi bản ghi CAS
//!   `generation` + audit + outbox chốt người nhận tại sự kiện phải
//!   cùng một giao dịch; thử lại cùng định danh + fingerprint nhận
//!   kết cục đã ghi chỉ sau kiểm ảnh chụp + bằng chứng tươi (hoàn tất
//!   chỉ ảnh chụp + khả dụng), tầng gọi khử trùng lặp định danh vĩnh
//!   viễn (A-B-A) theo khóa `(account_id, operation UUID)` và tiêu
//!   hao `SensitiveOperationId` lần đầu nguyên tử cùng giao dịch đó,
//!   với ngoại lệ tiêu hao đổi email cho thử lại exact còn là thao
//!   tác cuối như bullet §4.4 trên (một trong bảy ngoại lệ; khởi tạo
//!   grant cờ thử lại `true` từ đường riêng, áp dụng grant thường cờ
//!   `false`; lệch cờ `GrantMismatch`). Khả dụng đích suy theo vai giữ
//!   đích (trống hoặc chính mình giữ đúng vai là `Available`, cấm ánh
//!   xạ đặt chỗ của mình thành `Unavailable`; hủy không nhận khả
//!   dụng), `Unavailable`/`Unknown` giữ nguyên
//!   lần chờ không tự hủy, lỗi generic duy nhất không lộ email tồn
//!   tại, rate-limit endpoint đổi email/OTP/hủy. Chuẩn hóa email là
//!   một hàm canonical duy nhất (đăng ký/đổi/đăng nhập/lời mời), mỗi
//!   địa chỉ chuẩn hóa đúng một danh tính toàn cục, server phân giải
//!   danh tính đích + sinh `change_id` không tái dùng, mã OTP tiêu
//!   hao một lần khi xác minh; hoàn tất không mang bằng chứng nên
//!   endpoint/job hoàn tất phải tự xác thực chủ tài khoản hoặc job
//!   nội bộ (`change_id` không phải capability), và trong chờ tầng
//!   gọi chặn thêm thiết bị theo hạn chế suy từ aggregate. Aggregate/bản ghi/
//!   khẳng định không `Clone`/cache, dựng lại đối chiếu hàng rào kỳ
//!   vọng độc lập, `Debug` đã che. Phi-hiệu-ứng tường minh: không hủy
//!   lời mời/thiết bị/passkey/khóa/gói/cloud. Điểm chờ Smith đóng
//!   fail-closed trong doc của [`email_change`] (giá trị/chặn trên
//!   thời gian chờ, trần cửa sổ/TTL OTP B-S3/G2, AC-47 vs FR-02b,
//!   phạm vi thu hồi phiên, hủy/hoàn tất không xác thực lại/OTP lại,
//!   xung đột duy nhất lúc hoàn tất giữ lần chờ, tài khoản không hoạt
//!   động trong chờ chặn hoàn tất/hủy, thiết bị thu hồi không tự hủy,
//!   cách ly/chuẩn hóa email cũ, tập nhận thông báo, hủy sau
//!   `effective_at` cho phép miễn chưa hoàn tất).
//! - **Cấu hình space FR-04** ([`space_config::SpaceConfiguration`]):
//!   giá trị cấu hình đóng (quyền thành viên, chế độ truy cập, thời hạn
//!   tùy chọn, watermark, cache, chính sách thiết bị lạ), không
//!   `Default`/hằng số mặc định (tầng tạo preselect mặc định của spec
//!   rồi truyền tường minh), không cloud/quota/giá (O11/O12), giới
//!   hạn/TTL cache, bí danh watermark hay khóa chụp màn hình. Phần chế
//!   độ xóa của FR-04 đã ở vòng đời (`change_delete_mode` + cổng nhạy
//!   cảm riêng), aggregate cấu hình không sao chép `delete_mode`.
//!   `policy_version` duy nhất do vòng đời/hàng space sở hữu (khởi đầu
//!   1 khi tạo), cấu hình không lưu nó; `generation` bản ghi cấu hình
//!   khởi đầu 1. Tạo mới không tự cấp quyền tạo: quota sở hữu + sẵn
//!   sàng cloud + tạo space/vòng đời/ô lời mời/cấu hình phải nguyên tử
//!   một giao dịch. Đổi cấu hình chỉ chủ hiện tại trên thiết bị chính,
//!   ảnh chụp thẩm quyền đầy đủ suy từ CSDL/server; bằng chứng ủy
//!   quyền chỉ mint qua
//!   [`lifecycle::SpaceLifecycle::authorize_configuration`] (tự kiểm
//!   [`lifecycle::SpaceLifecycle::authorize_action`] với
//!   `RevokeOrConfigure` trên ảnh chụp vòng đời đầy đủ hiện tại, pha
//!   đóng là không mint) và bằng chứng xác thực lại §4.4 chỉ mint qua
//!   chuyển đổi tiêu hao grant
//!   [`sensitive_action::SensitiveActionGrant::into_configuration_evidence`]
//!   sau cổng `ChangeSpaceConfiguration` thật (máy chính + mật khẩu
//!   két/sinh trắc, tiêu hao grant nguyên tử ở wiring fake phía
//!   app trong bound một critical section, giao dịch DB thật là
//!   residual G1), cả
//!   hai trong cùng giao dịch, gắn định danh thao tác + fingerprint
//!   cấu hình đề xuất, epoch/thành viên kỳ vọng/mốc thành viên tham
//!   gia/`policy_version` neo ở vòng đời và đối chiếu chéo ảnh chụp ↔
//!   bằng chứng, `observed_at` của cả hai không trước mốc sự kiện cuối
//!   đã ghi và `policy_version` ảnh chụp của thao tác mới không thấp
//!   hơn kết cục thao tác cuối (rollback/stale bị chặn). Composite
//!   không re-check pha vòng đời tại consume: bằng chứng phải mint
//!   tươi cùng giao dịch (pha kiểm tại mint), hàng rào
//!   `policy_version`/epoch chặn chuyển pha đã tăng hai hàng rào đó.
//!   Account restriction thì domain tự re-check tại consume trong
//!   `validate_authorization` theo bảng phân loại
//!   `ChangeSpaceConfiguration` trên giá trị `restriction` của ảnh
//!   chụp, phủ đường tươi/`NoChange`/thử lại exact (không miễn vì
//!   kết cục đã ghi); giá trị đó ở tầng domain vẫn server-asserted
//!   (ảnh chụp domain không sealed/forgeable ngoài crate, không
//!   tuyên bố đóng forge ở tầng domain); wiring fake phía app suy
//!   restriction duy nhất từ aggregate khóa/email caller giữ +
//!   suy-mint ảnh chụp/evidence/fingerprint trong bound, cấm chép
//!   request/binding, thiếu record khóa = từ chối cấm suy
//!   `Unlocked` (chi tiết residual dưới); domain vẫn
//!   tự kiểm chủ/thiết bị chính/mọi trạng thái fail-closed.
//!   Đường đổi ngoài crate duy nhất là composite **năm aggregate**
//!   [`space_config::SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`]
//!   (trần `change_configuration` + composite hai aggregate đã thu
//!   `pub(crate)`, chỉ nội bộ crate): thẩm quyền cấu hình xét trước
//!   tra cứu cả hai sổ khử trùng lặp (space + tài khoản của chủ),
//!   mọi kiểm tra đích (advance vòng đời, append audit pha
//!   `Open`/trần entry, record hai sổ trần làn thường) tiền kiểm
//!   qua plan/commit nội bộ trước mutation đầu tiên rồi commit tất
//!   cả vô điều kiện, lỗi là nguyên trạng cả năm; đổi
//!   thật tăng `generation` checked, composite tự advance
//!   `policy_version` vòng đời `from -> to = from + 1` checked,
//!   append đúng một entry audit `ConfigurationChanged` tập trường
//!   đã đổi (khẳng định mint trong domain, actor/mốc suy từ
//!   aggregate), ghi đúng một mục sổ space `Change`/`Applied`
//!   (`resulting_generation` là `generation` sau tăng) và một mục
//!   sổ tài khoản họ `Sensitive`/`ChangeSpaceConfiguration`/
//!   `Applied` (`resulting_generation = None`), cặp nhạy cảm
//!   `ChangeSpaceConfiguration`, một fingerprint ý định duy nhất
//!   dùng chung hai sổ do tầng gọi trình khác 0 ràng buộc siêu tập
//!   trục gồm `account_id` + trục `Sensitive` — domain không băm)
//!   nguyên tử trong cùng lần gọi, rút
//!   hiệu ứng `RecordAudit`/Advance khỏi kết cục để không thực thi
//!   hai lần (hàng rào lease), giữ thông báo thành viên trước lần
//!   xem kế tiếp khi đã có thành viên (mọi thay đổi, đóng fail-safe
//!   chờ Smith, kể cả thiết bị lạ/cache), xóa cache thành viên khi
//!   tắt cache, hoặc hủy lời mời đang chờ khi chưa có thành viên;
//!   đề xuất bằng cấu hình hiện tại là `NoChange` vẫn ghi thao tác
//!   cuối với kết cục `policy_version` hiện tại, tăng `generation`
//!   và ghi mục `NoChangeRecorded` ở cả hai sổ, không
//!   audit/advance/hiệu ứng nào khác. Ghi CAS `generation` cả năm
//!   bản ghi cấu hình/vòng đời/audit/hai sổ (composite đã ghi trong
//!   domain), outbox (enqueue trước lần xem kế tiếp, người nhận chốt
//!   tại thời điểm sự kiện không suy lại lúc gửi)/hàng rào lease/hủy
//!   lời mời/đồng bộ bản sao cấu hình ở aggregate khác cùng giao
//!   dịch; thử lại exact cùng định danh + tham số + fingerprint nhận
//!   kết cục đã ghi sau kiểm quyền + cả hai bằng chứng tươi,
//!   `policy_version` hiện tại bằng đúng kết cục đã ghi, tra cứu cả
//!   hai sổ `ExactRetry` khớp kết cục/`recorded_at` mục mỗi sổ
//!   bằng `recorded_at` thao tác cuối (sổ space thêm
//!   `resulting_generation == generation` hiện tại)
//!   cấu hình và entry audit còn theo dõi exact (vắng do purge được
//!   phép ở `Applied`), không append/record và không bị chặn bởi
//!   đầy trần/đồng hồ/pha đích; UUID cũ đã ghi một sổ nhưng không
//!   còn là thao tác cuối (A-B-A), divergence một sổ
//!   `ExactRetry`/`Conflict` một sổ `Unseen` hay đích còn thiếu
//!   (heal) đều xung đột fail-closed, chỉ `Unseen` cả hai sổ mới
//!   đi đường tươi, đồng hồ cấu hình
//!   không lùi. Wiring fake phía app đã nối endpoint/limiter/
//!   journal fake + genesis account_lock aggregate thứ chín +
//!   grant prepare/commit hai pha trong bound — qualifier kề
//!   claim: fake/in-memory một tiến trình/Mutex, mất khi restart,
//!   không bằng chứng G1/production/AC. Deadline/lời mời suy từ cấu
//!   hình qua domain, không tự cộng duration; `TimeLimited` đếm từ
//!   tham gia mà chưa tham gia thì chưa có deadline và không cấp lease.
//!   Đề xuất `TimeLimited` mà deadline tính được đã tới hạn (kể cả
//!   thời hạn không đổi), sửa thời hạn sau khi đã tới hạn, đổi mốc đếm
//!   sau khi thành viên đã tham gia, thêm lại thời hạn đếm từ lúc tạo
//!   sau khi đã tham gia (bỏ-rồi-thêm không lách được) và đề xuất
//!   deadline đã qua đều đóng fail-closed chờ Smith. Aggregate/bản ghi
//!   không `Clone`/cache, dựng lại đối chiếu hàng rào kỳ vọng độc lập
//!   (space/chủ/`generation`), chuyển chủ cập nhật chủ + tăng
//!   `generation` bản ghi cùng giao dịch commit còn `policy_version`
//!   vòng đời tự tăng ngoài cấu hình, `Debug` đã che, ra ngoài chỉ
//!   `public_code` generic. Residual còn mở rõ: BLOCK
//!   HTTP/router/DTO/auth thật/resolver mint assertion/main
//!   nguyên, cấm facade `pub` nhận ID/cấu hình/binding trần mint
//!   hộ; journal fake đã ghi nhưng không dispatch thật, không
//!   phải outbox/audit đã xác thực, Notify/Clear không resolve
//!   người nhận, cấm dedup theo journal thay outbox; aggregate
//!   khóa/email caller giữ swap/drop/transplant là kỷ luật
//!   caller, không slot account đối chiếu generation, G1 thật
//!   một transaction + CAS; fingerprint mờ deterministic không
//!   mật mã, domain không băm, binding mờ không chứng minh
//!   reauth; không tick gate/nâng AC/khóa crypto.
//! - **Sổ thiết bị tin cậy + máy chính duy nhất FR-02/FR-02a**
//!   ([`device_registry::AccountDeviceRegistry`]): vai suy từ con trỏ
//!   máy chính + trạng thái mục (phụ `Active`, chính `Active` đúng
//!   con trỏ, `Revoked` terminal không hồi sinh/tái dùng định danh);
//!   thu hồi máy chính giữ con trỏ trỏ thiết bị đã thu hồi — không
//!   máy chính hoạt động, không tự nâng phụ. Đăng ký chỉ bằng phê
//!   duyệt thiết bị tin cậy đang hoạt động khác ứng viên hoặc khóa
//!   khôi phục (kể cả còn thiết bị tin cậy), ứng viên thành phụ,
//!   không biến thể OTP/passkey và không bootstrap sổ rỗng bằng OTP;
//!   sổ chỉ sinh nguyên tử cùng tài khoản + két FR-01. Thu hồi tiêu
//!   hao grant §4.4 `RevokeDevice` (thiết bị trình đang tin cậy khác
//!   đích, mật khẩu két/sinh trắc mọi đích hoặc khóa khôi phục chỉ
//!   đích máy chính, không nghĩa vụ/cờ thử lại, UUID trùng thao tác,
//!   tự thu hồi/OTP/passkey/lạ cấm); chuyển máy chính đích phụ
//!   `Active` đã nhận két
//!   — trực tiếp không có biến thể ở bằng chứng promote pub
//!   (chỉ khôi phục sao lưu/exact-retry presenter máy đích):
//!   token hoàn tất [`device_registry::VaultTransferCompletion`]
//!   mint tại `effectuate_promotion` nội bộ `pub(crate)` của
//!   [`vault_transfer`] và chỉ sống/tiêu hao nội bộ composite
//!   domain, gắn tài khoản/nguồn/đích/ảnh chụp két và exact
//!   phiên presenter máy đích (bundle suy binding từ scope
//!   đích sau `check_scope_session`, presenter đích `Active`;
//!   aggregate đối chiếu token/bằng chứng với
//!   `expected_session_binding` composite/bundle truyền —
//!   trong composite đối chiếu token tautological vì cùng
//!   presenter binding vừa mint token vừa làm phiên kỳ vọng;
//!   aggregate không thẩm định phiên tồn tại/còn sống/thuộc
//!   presenter; kiểu token
//!   vẫn pub nameable, chỉ không construct/obtain/nộp ngoài
//!   domain), con trỏ đúng máy nguồn `Active`/`Revoked`
//!   đều được, không grant ở promote (grant `TransferVault` tiêu
//!   thụ lúc khởi tạo chuyển két, fingerprint lấy phương thức từ
//!   token, trục sao lưu `None`); khôi phục sao lưu khẳng định khóa
//!   tươi đúng loại đã khôi phục + biên nhận exact chuỗi D5 chỉ khi
//!   máy chính cũ đã thu hồi (còn hoạt động `PrimaryStillActive`),
//!   mật khẩu két chỉ máy đích tin cậy, hạn promote 30 ngày nửa mở
//!   từ hoàn tất khôi phục không trước thu hồi, thử lại exact chỉ
//!   biên nhận `ExactRetry` tươi mọi trục và không kiểm lại
//!   trạng thái/hạn. Ảnh chụp suy độc
//!   lập lệch là `SnapshotMismatch`; tài khoản không hoạt động/không
//!   rõ và hạn chế `Unknown` chặn mọi thao tác, chờ đổi email mất
//!   email cũ chặn đăng ký + chuyển máy chính, cho thu hồi. Bằng
//!   chứng trường riêng tư, không `Clone`, `Debug` che, tiêu hao theo
//!   giá trị kể cả từ chối, gắn kết exact trước cửa sổ, cửa sổ chứa
//!   `now`/không trước mốc sự kiện cuối/không vượt trần chính sách
//!   truyền tường minh (không `Default`/hằng số, chặn trên trần thuộc
//!   tầng cấu hình khi Smith chốt; trần sổ phối hợp trần
//!   [`sensitive_action::SensitiveActionPolicy`] vì grant thu hồi
//!   qua cả hai, trần hiệu dụng cho grant thu hồi là trần nhỏ hơn;
//!   token hoàn tất không cửa sổ); constructor
//!   `from_server_verification` là khẳng định tầng gọi sau xác minh
//!   thật ở server (cơ chế G2, rủi ro tồn dư trong doc module).
//!   Thử lại exact thao tác cuối + fingerprint mọi trục nhận
//!   `AlreadyApplied` không hiệu ứng/`generation`, chỉ sau ảnh chụp
//!   kèm bằng chứng tươi; tầng gọi khử trùng lặp vĩnh viễn (A-B-A)
//!   theo khóa `(account_id, operation UUID)`, cùng một tài khoản
//!   một UUID không tái dùng giữa định danh thiết bị/đổi email/tư
//!   cách thành viên/kết nối cloud/đóng tài khoản/sao lưu két/
//!   chuyển két/nhạy cảm cho thao tác khác, tiêu
//!   hao
//!   `SensitiveOperationId` lần đầu nguyên tử cùng giao
//!   dịch/CAS/audit/outbox với ngoại lệ tiêu
//!   hao thứ hai cho thử lại thu hồi exact còn là thao tác cuối
//!   trình grant tươi cùng UUID (không tiêu hao lại/không hiệu
//!   ứng); promote/thử lại promote chuyển trực tiếp không trình
//!   grant/không tiêu hao định danh nhạy cảm, đăng ký/khôi phục sao
//!   lưu không dùng `SensitiveOperationId`;
//!   từ chối không tiêu hao định danh nhưng bằng chứng cháy. Hiệu
//!   ứng thông báo mang `device_id`/`candidate_device_id` chủ thể
//!   sự kiện, không phải người nhận; bảng người nhận năm kind
//!   thiết bị (pending bắt đầu/hủy, đã đăng ký — AC-28 — đã thu
//!   hồi, đã chuyển máy chính) đã đóng ở
//!   [`device_registry::AccountDeviceRegistry::device_enrollment_notification_recipients`],
//!   [`device_registry::AccountDeviceRegistry::device_revoked_notification_recipients`]
//!   và
//!   [`device_registry::AccountDeviceRegistry::primary_transferred_notification_recipients`]
//!   (push mọi `Active` trừ chủ thể — chuyển máy chính trừ cả
//!   máy cũ lẫn máy mới — + đúng một email hiện tại, chốt sau
//!   mutation cùng giao dịch, đóng băng tại sự kiện; chủ thể
//!   không bao giờ nhận push của chính sự kiện đó, pending hết
//!   hạn không thông báo); yêu cầu xóa két là cờ bền vững giao dù
//!   phiên đã vô
//!   hiệu, chỉ xóa sau ack wipe G2; cấp khóa thiết bị cho máy phụ
//!   không cấp khóa két/VMK. Rủi ro tồn dư Low: hiệu ứng thu hồi
//!   không vô hiệu grant nhạy cảm §4.4 đã mint cho thiết bị bị thu
//!   hồi; giảm nhẹ là grant chỉ mint + tiêu hao trong cùng giao
//!   dịch với thao tác nó cấp quyền, không mint trước/giữ qua giao
//!   dịch khác (chi tiết ở doc [`device_registry`]). `DeviceId` CSPRNG duy
//!   nhất toàn cục gắn danh tính khóa thiết bị trong CSDL, không nhận
//!   định danh/khóa từ request; trần begin pending thành công
//!   theo tài khoản 5/giờ + 10/ngày cửa sổ trượt nửa mở đã đóng ở
//!   domain (chỉ `PendingCreated` tính, xoay ứng viên/pending/
//!   digest vẫn tính chung, thử lại exact/từ chối không tính, hủy
//!   không hạn mức/cooldown (sự kiện thông báo ba kind thật tối đa
//!   11/giờ + 21/ngày do một slot mang qua biên cửa sổ hủy/đăng ký
//!   trong cửa sổ, không phải 10/20; lượt gửi tới người nhận tối đa
//!   121/giờ + 231/ngày), đăng ký/thu hồi/chuyển máy chính
//!   không bị chặn, lịch sử tối đa 10 mốc gần nhất prune khi begin
//!   thành công và rehydrate fail-closed), còn rate-limit endpoint
//!   theo IP/session + mint khẳng định yêu cầu pending là residual
//!   G1/G4 cùng rate-limit endpoint đăng ký/thu hồi/chuyển/nộp
//!   bằng chứng; cấm `Debug`/`Display` lỗi/bằng chứng ra
//!   API/log, chỉ `public_code` generic;
//!   [`device_registry::AccountDeviceRegistry::trust_state`] là
//!   đường duy nhất lấy độ tin cậy thiết bị cho cổng §4.4/cổng khác,
//!   phiên chỉ-OTP không bao giờ thành thiết bị tin cậy/máy chính.
//!   Aggregate/bản ghi không `Clone`/cache, dựng lại đối chiếu hàng
//!   rào kỳ vọng độc lập (fingerprint thu hồi khóa khôi phục chỉ máy
//!   chính, promote sao lưu mọi trục/hạn, trực tiếp mọi trục `None`).
//!   Cổng D1–D7 đã chốt CTO không còn chờ Smith; điểm đóng fail-closed
//!   còn lại trong doc [`device_registry`] (chênh lệch xác thực lại
//!   khi thêm thiết bị — security-rules §5.3 đòi, khẳng định phê
//!   duyệt không mang phương thức, [`sensitive_action`] đã ghi chờ
//!   Smith; không máy chính hoạt động sau thu hồi máy chính, tự thu
//!   hồi, trần thiết bị/TTL đăng ký chờ/cấp khóa thất bại/đóng tài
//!   khoản, `VaultSnapshotId`/manifest/ack wipe G2, hai trần cửa sổ).
//! - **Tư cách thành viên duy nhất FR-05/FR-06**
//!   ([`membership::SpaceMembership`]): genesis rỗng nguyên tử cùng
//!   space/vòng đời/ô lời mời/cấu hình; aggregate không lưu chủ/pha/
//!   epoch/`policy_version` (vòng đời sở hữu, đối chiếu ảnh chụp mỗi
//!   thao tác neo hàng rào kỳ vọng + chủ liên tục của thao tác cuối,
//!   lệch `SnapshotMismatch`), không khóa/mã watermark
//!   thật/nội dung. Hoàn tất tham gia chỉ sau lời mời tiêu hao
//!   `Pending` đúng ứng viên/lần thử, chủ thiết bị chính, pha `Open`
//!   không khóa/vượt hạn mức/hết hạn/xóa nguồn chờ (đúng quan sát
//!   tham gia vòng đời), ứng viên khác chủ/`Active`, điều kiện tham
//!   gia xét lại đếm trong giao dịch, khẳng định cấp khóa gắn exact
//!   space/chủ/thiết bị/ứng viên/lời mời/lần thử/epoch/
//!   `policy_version`/thao tác trong cửa sổ trần chính sách truyền
//!   tường minh (không `Default`/hằng số, không TTL chờ xác nhận tự
//!   đặt; lời mời không tạo ở tương lai, khẳng định không quan sát
//!   trước mốc tạo lời mời, lần rời `SpaceDeleted` đóng mọi ứng viên
//!   và `MemberAccountClosed` đóng chính tài khoản đã đóng); đầy hạn
//!   mức từ chối không đổi trạng thái. Thu hồi chỉ qua
//!   grant §4.4 `RevokeMember` exact đích suy từ grant + ủy quyền
//!   vòng đời `RevokeOrConfigure`, tệp giữ lại; tự rời giữ tệp thiết
//!   bị phụ được, rút tệp chỉ `Active` + máy chính không phụ thuộc
//!   `can_delete_own_items`, thiếu điều kiện từ chối toàn bộ không
//!   tự đổi giữ tệp, không grant §4.4; rời hệ thống nguyên nhân đóng
//!   đối chiếu pha tiền chuyển (khôi phục sau xóa người yêu cầu không
//!   phải chủ/space sắp `Deleted` chấp nhận tài khoản
//!   `Active`|`Inactive` + thiết bị hoạt động|đã thu hồi, commit giữ
//!   `Active` + máy chính, đóng tài khoản thành viên là đường nội bộ
//!   tin cậy suy từ CSDL, cấm endpoint người dùng, mang lựa chọn
//!   giữ tệp hậu đóng hoặc rút tệp tiền rời `Active` + máy chính +
//!   ủy quyền vòng đời). Hiệu ứng đóng thứ tự cố định không trùng
//!   audit/thông báo/epoch vòng đời; ghi CAS `generation` tư cách
//!   thành viên + vòng đời + lời mời + cấu hình (`member_joined_at`
//!   đồng bộ cùng giao dịch: tham gia `Some(joined_at)`, mọi rời
//!   `None`, suy từ thành viên hiện tại) + sổ suất tham gia +
//!   audit/outbox chốt
//!   người nhận tại sự kiện một giao dịch, quan sát/chuyển vòng đời
//!   nguyên nhân lỗi hoặc hàng rào kết quả lệch kỳ vọng fingerprint
//!   (tham gia epoch nguyên/`policy_version` +1, rời epoch +1/
//!   `policy_version` +1) hủy toàn giao dịch; rút tệp liệt kê tệp
//!   `Present` của mình qua xóa tệp `WithdrawOnLeave` tiền rời/tiền
//!   đóng tài khoản cùng giao dịch, một lỗi hủy cả rời/đóng tài
//!   khoản. Thử lại exact thao tác cuối nhận
//!   `AlreadyApplied` không hiệu ứng chỉ sau ảnh chụp hiện tại +
//!   bằng chứng/grant tươi (tham gia/thu hồi) hoặc tài khoản/thiết
//!   bị còn hợp lệ (rời/rời hệ thống), khác trục xung đột, tầng gọi
//!   khử trùng lặp vĩnh viễn A-B-A `(account_id, UUID)` (rời hệ
//!   thống `(space_id, UUID)`), tiêu hao `SensitiveOperationId` thu
//!   hồi lần đầu nguyên tử với ngoại lệ thứ ba cho thử lại exact
//!   grant tươi cùng UUID. Bí danh watermark mờ CSPRNG duy nhất toàn
//!   lịch sử, không tái dùng sau rời (domain chặn dùng lại bí
//!   danh/lời mời/lần thử của lần rời gần nhất vô điều kiện, kể cả
//!   người khác); sinh/hiển thị watermark
//!   FR-10/G2, khóa/QR G2, quota/giá O12 ngoài phạm
//!   vi. Aggregate/bản ghi/khẳng định không `Clone`/cache, dựng lại
//!   đối chiếu hàng rào kỳ vọng độc lập (sàn `generation` chỉ chứng
//!   minh số lần ghi tối thiểu), `Debug` che, ra ngoài chỉ
//!   `public_code` generic, rate-limit endpoint tham gia/thu hồi/rời.
//!   Điểm chờ Smith đóng fail-closed trong doc của [`membership`]
//!   (TTL chờ xác nhận, trần cửa sổ, thiết bị phụ thu hồi, đóng tài
//!   khoản rút tệp khi chỉ có thiết bị phụ/không máy chính, ghi nhận
//!   rời sau `Deleted`, người nhận thông báo).
//! - **Kết nối cloud của chủ space FR-11/FR-12**
//!   ([`cloud_connection::AccountCloudConnection`], AC-38/51/57 chính;
//!   AC-36/54/55 biên không tuyên bố đạt): cặp bất biến
//!   (`CloudConnectionId` đích grant, `StorageConnectionId` đích
//!   upload) + chủ/provider/`ProviderAccountRefId`/
//!   `OAuthScopeBindingId` không ghép lại đối tác khác; trạng thái đóng
//!   `Connected`/`Degraded` (vẫn phục vụ)/`AuthorizationLost`/
//!   `DisconnectedByOwner`, truy vấn phục vụ
//!   `Usable`/`UsableDegraded`/`LockedCloud` không biến thể không rõ.
//!   Tạo/kết nối lại chỉ khẳng định broker đã xong OAuth + lưu token
//!   phía broker gắn exact mọi trục bất biến, chủ `Active` + thiết bị
//!   chính tin cậy qua
//!   [`device_registry::AccountDeviceRegistry::trust_state`] (nguồn duy
//!   nhất, phiên chỉ-OTP không thành thiết bị chính), provider đóng
//!   GoogleDrive/OneDrive; sức khỏe broker là đường hệ thống nội bộ cấm
//!   endpoint người dùng, kết luận đóng, `Unknown` fail-closed không
//!   đổi trạng thái, `Healthy`/`RefreshFailing` không hồi sinh mất ủy
//!   quyền/đã ngắt, cùng kết luận `NoChange` có ghi bản ghi không hiệu
//!   ứng/thông báo lại; ngắt chỉ qua grant §4.4 `DisconnectCloud` exact
//!   kết nối + thiết bị chính + mật khẩu két/sinh trắc + nghĩa vụ rỗng
//!   kèm cờ thử lại đổi email `false`, UUID trùng thao tác, trần cửa sổ
//!   grant là trần nhỏ hơn với
//!   [`sensitive_action::SensitiveActionPolicy`]. Hiệu ứng đóng thứ tự
//!   cố định đúng một lần (suy giảm thông báo một lần/đợt, khôi phục
//!   qua sức khỏe không thông báo, mất ủy quyền/ngắt khóa space + hủy
//!   refresh token phía broker + thông báo, kết nối lại mở khóa +
//!   thông báo); phi-hiệu-ứng tường minh không xóa đối tượng cloud/
//!   không đụng sao lưu két FR-13/không hủy lời mời/thiết bị/passkey/
//!   gói. Mọi giá trị thẩm quyền từ CSDL/server cùng giao dịch, không
//!   từ request/đồng hồ khách; CAS `generation` + audit + outbox +
//!   khóa/mở khóa qua vòng đời + nghĩa vụ broker một giao dịch, chỉ
//!   liệt kê trong giao dịch space còn gắn cặp đích và ở pha khóa
//!   được (`Deleted`/`DeletePendingProvider` không liệt kê, đã chặn
//!   quyền sẵn; hủy refresh token có thể làm tác vụ xóa provider
//!   đang chờ mất ủy quyền nên phải giữ tác vụ chờ, không tuyên bố
//!   `Deleted`/bỏ nghĩa vụ), một space trong danh sách lỗi hủy toàn
//!   bộ; kết nối lại từ `Degraded` phát `UnlockSpacesUsingConnection`
//!   nhưng không gỡ mù bool khóa gộp cloud/quota/chính sách, chỉ mint
//!   bằng chứng `Restored`/gỡ khi không còn lý do quota/chính sách
//!   khác; audit/thông báo từng space do vòng đời không trùng,
//!   người nhận chốt lúc sự kiện, khử trùng lặp thông báo chủ theo (kết
//!   nối, thao tác, loại); CSDL duy nhất cặp đích 1-1 vĩnh viễn + một
//!   kết nối hiệu lực mỗi (tài khoản, provider, tham chiếu), định danh
//!   CSPRNG server không nhận từ request/không tái dùng sau ngắt; chỉ
//!   mint khẳng định sau broker xác minh thật (rủi ro tồn dư trong doc
//!   [`cloud_connection`]), broker vẫn tự kiểm ủy quyền từng thao tác
//!   G1; upload/tạo space/chuyển chủ suy sẵn sàng đích từ
//!   `Usable`|`UsableDegraded` + cặp đích khớp chủ, không boolean tự
//!   khai; rate-limit endpoint, sức khỏe chỉ nộp khi phân loại đổi.
//!   Thử lại exact thao tác cuối + fingerprint mọi trục nhận kết cục đã
//!   ghi chỉ sau ảnh chụp hiện tại + bằng chứng/grant tươi, khác trục
//!   xung đột, tầng gọi khử trùng lặp vĩnh viễn A-B-A
//!   `(account_id, UUID)` và không tái dùng UUID giữa các không gian
//!   định danh thao tác cùng tài khoản; ngoại lệ tiêu hao thứ tư cho
//!   thử lại ngắt exact grant tươi cùng UUID không tiêu hao lại
//!   `SensitiveOperationId`/không hiệu ứng; từ chối không tiêu hao
//!   định danh nhưng bằng chứng đã trình bị cháy. Aggregate/bản ghi/
//!   khẳng định/bằng chứng/hiệu ứng/kết cục/fingerprint không
//!   `Clone`/`Copy`/`Default`/`Serialize`, dựng lại đối chiếu hàng rào
//!   kỳ vọng độc lập từ hàng kết nối + sổ broker (`generation` kết
//!   quả của fingerprint thao tác cuối phải bằng exact `generation`
//!   bản ghi, sàn `generation` theo số lần ghi tối thiểu không lách
//!   được bằng cách nâng `generation` bản ghi), `Debug` che, ra
//!   ngoài chỉ
//!   `public_code` generic. Điểm chờ Smith đóng fail-closed trong doc
//!   [`cloud_connection`] (iCloud O13/S3, cloud ứng dụng O11/O12 + trả
//!   phí, phạm vi kết nối lại rộng hơn/tương đương G1, ngưỡng/phân
//!   loại suy giảm broker/S1-S2 không đếm lỗi/không tự khóa theo thời
//!   gian, thiết bị phụ tạo/kết nối lại, chờ đổi email mất email cũ
//!   chặn tạo/kết nối lại còn ngắt theo §4.4, người nhận/nội dung
//!   thông báo, thu hồi access token proxy G1/G2, giá trị/chặn trên
//!   trần cửa sổ). Đóng tài khoản/token giữ riêng/`CloudDeletionTask`
//!   7/30 ngày thuộc [`account_closure`] sở hữu (bullet dưới), không
//!   còn chờ vòng đời.
//! - **Đóng tài khoản + tác vụ xóa nền FR-15/R9**
//!   ([`account_closure::AccountClosure`], AC-16/41/42/49 chính,
//!   AC-51 biên không tuyên bố đạt): đóng ngay terminal không ân hạn/
//!   mở lại/gia hạn, kế hoạch tường minh đầy đủ (mỗi space sở hữu xóa
//!   hoặc chuyển, mỗi space tham gia rời kèm lựa chọn giữ/rút, đúng
//!   một sao lưu disposition tường minh) — tính đầy đủ inventory là
//!   bất biến tầng gọi, domain không tự tuyên bố. Một giao dịch khóa
//!   hàng: ảnh chụp + inventory CSDL → mint grant cấp tài khoản + từng
//!   space → ghi nhận rời tư cách thành viên → vòng đời xóa/chuyển →
//!   `confirm_closure` cuối → CAS/audit/outbox/khử trùng lặp; lỗi hủy
//!   toàn bộ giữ `Active`. Grant `DeleteAccount` cấp tài khoản do
//!   aggregate này tiêu hao (máy chính kiểm lại, mật khẩu két/sinh
//!   trắc, nghĩa vụ rỗng, cờ thử lại `false`, UUID trùng thao tác, cửa
//!   sổ trong trần nhỏ hơn với [`sensitive_action::SensitiveActionPolicy`]);
//!   thử lại exact chỉ biên nhận `ExactRetry` không grant nên không
//!   phải ngoại lệ tiêu hao thứ bảy, cấm endpoint công khai dò trạng
//!   thái. Chờ đổi email mất email cũ/`Unknown` và chuyển két đang
//!   hoạt động/`Unknown` chặn đóng (`active_vault_transfer` suy từ
//!   [`vault_transfer::VaultTransfer::closure_state`], `None` chỉ
//!   khi CSDL chứng minh không còn chuyển active). Hạn chuyển 7 ngày, tác vụ xóa nền
//!   kèm giữ email/token tối đa 30 ngày từ `closed_at` (diễn giải chờ
//!   Smith, không gia hạn): không nghĩa vụ chờ thì không giữ email/
//!   token, không email kết quả; kết nối không tham chiếu hủy token
//!   ngay, kết nối tham chiếu chỉ hủy khi nghĩa vụ chờ cuối terminal
//!   đúng một lần, vật liệu broker dùng chung chỉ hủy khi cả vòng đời
//!   lẫn aggregate này hết nghĩa vụ trên kết nối đó. Chuyển chủ đủ pha
//!   commit → xóa nguồn xác nhận mới hoàn tất, timeout tại/sau 7 ngày
//!   sang xóa cùng tác vụ, xóa provider chỉ hoàn tất bằng bằng chứng
//!   xác nhận nội bộ broker/vòng đời, thu hồi ủy quyền một kết nối
//!   không dừng nghĩa vụ kết nối khác, job `observe_time` tại deadline
//!   30 ngày kết thúc tác vụ + một email kết quả chỉ định danh/loại.
//!   Khử trùng lặp hiệu ứng thu hồi phiên/thiết bị với vòng đời ở
//!   outbox; phi-hiệu-ứng: không xóa két người khác, `Keep` không
//!   đụng sao lưu, không hủy thuê bao (O12), không giải phóng danh
//!   tính email, không hủy lời mời đã nhận. Thử lại exact thao tác
//!   cuối + fingerprint mọi trục nhận kết cục đã ghi, khác trục xung
//!   đột, tầng gọi khử trùng lặp vĩnh viễn `(account_id, UUID)` không
//!   tái dùng UUID giữa các không gian định danh, tiêu hao
//!   `SensitiveOperationId` nguyên tử; terminal lặp định danh mới/
//!   `observe_time` trước hạn là `NoChange` không tăng `generation`.
//!   Aggregate/bản ghi/bằng chứng/kế hoạch/hiệu ứng/kết cục không
//!   `Clone`/`Copy`/`Default`/`Serialize`/cache, dựng lại đối chiếu
//!   hàng rào kỳ vọng độc lập, `Debug` che, ra ngoài chỉ `public_code`
//!   generic duy nhất `account.closure_not_available`, rate-limit +
//!   cảnh báo AC-51 thuộc tầng gọi. Điểm chờ Smith đóng fail-closed
//!   trong doc của [`account_closure`] (mốc 30 ngày từ `closed_at`,
//!   trần chính sách, thuê bao O12, giải phóng email, nội dung email
//!   kết quả, backoff job, sao lưu không kết nối khai tự xóa thiết
//!   bị).
//! - **Sao lưu két FR-13** ([`vault_backup::AccountVaultBackup`]):
//!   trạng thái đóng `NotConfigured`/`Disabled`/`Enabled`, cấu hình
//!   đóng chế độ/mạng/đích mờ + loại đích (không token/email/tên tài
//!   khoản/đường dẫn provider/khóa/mật khẩu/tên tệp/manifest), đích
//!   bất biến một khi đã có bất kỳ ảnh chụp nào. Cấu hình/bắt đầu chỉ
//!   máy chính tin cậy + `Active` (độ tin cậy chỉ qua
//!   [`device_registry::AccountDeviceRegistry::trust_state`], phiên
//!   chỉ-OTP không thành máy chính), chờ đổi email mất email cũ chặn
//!   cấu hình/bắt đầu/khôi phục fail-closed; tắt chỉ qua grant §4.4
//!   `DisableBackup` exact máy chính/phương thức hiện tại/nghĩa vụ
//!   rỗng/cờ thử lại `false`/UUID trùng thao tác, trần cửa sổ là trần
//!   nhỏ hơn với [`sensitive_action::SensitiveActionPolicy`], bản
//!   đang ghi thành thất bại `CancelledByDisable` kèm dọn, không đụng
//!   bản hoàn tất/cấu hình/đích; ngoại lệ tiêu hao thứ năm cho thử
//!   lại tắt exact grant tươi cùng UUID không tiêu hao lại
//!   `SensitiveOperationId`/không hiệu ứng. Ảnh chụp sequence đơn
//!   điệu checked không tái dùng + watermark tiền tố liên tục đã
//!   rời tập theo dõi (chỉ tiến tại prune-confirm qua tiền tố đã
//!   trống, không nhảy qua bản ghim/`Failed` cũ còn lại, có thể
//!   chậm hơn thực tế; chống hồi sinh dựa `next_sequence`/khử trùng
//!   lặp định danh vĩnh viễn), tối đa một
//!   `Writing` sequence cao nhất, hoàn tất chỉ qua khẳng định server
//!   gắn exact mọi trục (format không tụt, bytes/format dương),
//!   retention sàn cứng `min_retained_complete >= 2` không
//!   `Default`/hằng số, prune bản cũ nhất vượt sàn không bản mới
//!   nhất/không bản ghim thành `PrunePending` (vẫn tính retention,
//!   không khôi phục), bản thất bại/prune chỉ rời tập theo dõi khi
//!   khẳng định dọn đúng loại xác nhận (prune theo thứ tự sequence),
//!   trần theo dõi `>= min + 1` với đường thoát trần hạ bounded:
//!   tập đầy trần mà mọi entry là `Complete` trên sàn retention
//!   hiện hành (không `Writing`/`Failed`/`PrunePending`) thì
//!   `start` thêm đúng một `Writing` vượt trần để hoàn tất prune
//!   xuống sàn rồi dọn prune trở lại `<=` trần — hạ sàn/trần phía
//!   server không brick sao lưu, entry `Failed`/`PrunePending`
//!   thừa phải dọn trước nên không tích lũy qua đường thoát;
//!   sàn/trần là chính sách hiện hành cho thao tác mới — đổi chính
//!   sách server (§14.2) không hồi tố phán lịch sử, retention lịch
//!   sử suy từ bằng chứng (đã prune thì `Complete` chưa đánh dấu
//!   `>= 2`, bản hoàn tất mới nhất không `PrunePending`). Khôi phục
//!   chỉ bản `Complete` mới nhất hoặc fallback qua marker không dùng
//!   được của mọi bản cao hơn (chống rollback D4; marker chỉ từ
//!   complete `MissingData`/`IntegrityMismatch` đã ghi audit
//!   `RestoreFailed`, backup mới complete đóng fallback), qua khẳng
//!   định khóa loại đóng mật khẩu két/khóa khôi phục gắn exact tài
//!   khoản/thiết bị đích tin cậy/ảnh chụp/sequence/thao tác, format
//!   không vượt trần ứng dụng, pin một lần thử TTL ≤30 ngày không
//!   retention pin gỡ qua `observe_time` hết hạn (quan sát không hết
//!   hạn `NoChange` không ghi), không đòi `Enabled`; đích máy chính
//!   hoặc máy phụ khi máy chính cũ `Revoked` theo `primary_trust`
//!   nhất quán, máy phụ + máy chính cũ còn hoạt động chối không pin
//!   và complete kiểm lại, abort không bị cổng, exact-retry không bị
//!   cổng chặn ngược; begin khi còn bản `Writing` được nhưng
//!   complete kiểm lại chống rollback trước kết luận (bản `Writing`
//!   complete giữa begin–complete chặn bản cũ, pin giữ, không ghi
//!   marker), `Verified` xóa marker của chính sequence đó, máy pin
//!   bị thu hồi thì presenter tin cậy khác máy pin hủy pin qua
//!   đường riêng trục `pin_device_trust` `Revoked` suy cùng giao
//!   dịch. Tầng gọi không cấp ciphertext trước pin
//!   `Applied`; complete `Verified` phát `VaultRestoreVerified` mang
//!   chuỗi exact snapshot/sequence/đích/loại khóa/begin/complete/
//!   digest — không phải bằng chứng chuyển máy chính FR-02a, bản
//!   khôi phục ở quarantine, chỉ kích hoạt sau promote riêng qua
//!   [`device_registry`] khi máy chính cũ `Revoked` + khẳng định tươi
//!   đúng loại khóa + biên nhận exact trong hạn + ba trục freshness
//!   mint từ aggregate sao lưu cùng giao dịch promote (không
//!   `Writing`, không bản `Complete` mới hơn chưa marker trừ
//!   fallback qua marker), không promote thì
//!   xóa bản quarantine/thử chống hai két; mật khẩu máy chưa tin cậy
//!   và mất máy duy nhất chỉ-có-mật-khẩu fail-closed.
//!   Mọi giá trị thẩm quyền từ CSDL/server cùng giao dịch, không từ
//!   request/đồng hồ khách; CAS `generation` + audit + outbox hiệu
//!   ứng đóng thứ tự cố định đúng một lần (audit đầu; tắt:
//!   `Audit(Disabled)` → `CancelScheduledBackup` →
//!   `CleanupIncompleteSnapshot` nếu có bản dở →
//!   `NotifyOwnerSecurityEvent(BackupDisabled)`; xóa bản prune
//!   sequence tăng khi hoàn tất) một giao dịch, người nhận chốt lúc
//!   sự kiện, khử
//!   trùng lặp thông báo theo (tài khoản, thao tác, loại); scheduler
//!   chỉ bắt đầu khi `backup_due` đúng theo khoảng tầng gọi truyền
//!   và vẫn qua `start` với mạng quan sát thật (`WifiOnly` đòi Wifi,
//!   `Unknown` từ chối). Thử lại exact thao tác cuối + fingerprint
//!   mọi trục nhận kết cục đã ghi chỉ sau ảnh chụp hiện tại + grant/
//!   khẳng định tươi, khác trục xung đột, tầng gọi khử trùng lặp vĩnh
//!   viễn A-B-A `(account_id, UUID)` không tái dùng UUID giữa các
//!   không gian định danh (quan sát `NoChange` không ghi/không tiêu
//!   hao định danh, trình lại đúng UUID cho quan sát vẫn `NoChange`
//!   tới khi hết hạn ghi đúng một lần); bị từ chối không tiêu hao
//!   định danh nhưng bằng chứng đã trình bị cháy. Aggregate/bản
//!   ghi/khẳng định/fingerprint/hiệu ứng/kết cục không
//!   `Clone`/`Copy`/`Default`/`Serialize`/cache, dựng lại đối chiếu
//!   hàng rào kỳ vọng độc lập (tài khoản/đích + loại/`generation`/
//!   sequence kế/watermark) + `now`, chính sách trình chỉ kiểm hợp
//!   lệ nội tại không phán lịch sử (cùng bản ghi thật dựng lại dưới
//!   sàn/trần đã nâng/hạ), fingerprint `resulting_generation` bằng
//!   exact `generation` bản ghi, sàn `generation`/retention tính từ
//!   bằng chứng entry/sequence kế/watermark/fingerprint trục kết
//!   quả đối chiếu state/entry; `Debug` che, ra ngoài chỉ
//!   `public_code`
//!   generic duy nhất `vault.backup_not_available`, rate-limit
//!   endpoint sao lưu/khôi phục/nộp khẳng định. Phi-hiệu-ứng tường
//!   minh: không suy `BackupDisposition` đóng tài khoản (khai tường
//!   minh trong kế hoạch đóng), không xóa bản hoàn tất ngoài prune
//!   đã xác nhận, không đụng kết nối cloud/lời mời/thiết bị/passkey/
//!   gói; format/manifest/mật mã/scheduler/provider thật ngoài phạm
//!   vi, không mật mã sản phẩm trước G2, không tuyên bố AC đạt. Điểm
//!   chờ Smith đóng fail-closed còn lại trong doc của
//!   [`vault_backup`] (khoảng tự động, người nhận thông báo, iCloud
//!   chỉ-thiết-bị/disposition tương ứng, format/manifest/mật mã G2);
//!   cổng máy phụ/mật khẩu promote/rollback D1–D7 đã chốt CTO.
//! - **Chuyển két trực tiếp FR-02a**
//!   ([`vault_transfer::VaultTransfer`], AC-29/31-35 chính, AC-51
//!   biên không tuyên bố đạt): một két một máy chính, kênh bất biến
//!   cục bộ/relay thời gian thực/lưu tạm, pha `Paired ->
//!   Transferring -> (StoredOnRelay -> Receiving) ->
//!   ReceivedVerified -> Completed` + terminal hủy/hết hạn/vô
//!   hiệu/thất bại, cleanup relay `NotRequired`/`Pending`/
//!   `Confirmed`. Khởi tạo tiêu hao grant §4.4 `TransferVault`
//!   (máy trình = nguồn = máy chính, mật khẩu két/sinh trắc, nghĩa
//!   vụ rỗng, cờ thử lại `false`, UUID trùng thao tác, bind exact
//!   phiên nguồn kỳ vọng `expected_session_binding` non-`Option`;
//!   grant không bind tự fail) + khẳng định
//!   ghép cặp tại chỗ exact cùng tài khoản (cấm ghép cặp từ xa/OTP/
//!   passkey/cờ máy khách), nguồn `TrustedPrimary`, đích
//!   `TrustedSecondary`, tài khoản `Active`, hạn chế `None`, không
//!   chuyển active khác (`Unknown` chặn), relay đòi consent, di
//!   động chỉ khi đồng ý, khai báo dung lượng két ciphertext
//!   dương mọi kênh + trần gói relay checked theo khai báo
//!   (`Local` không trần gói/quota/số lần, AC-34), chính sách cửa sổ/TTL phiên/retention truyền tường
//!   minh dương không `Default`/hằng số (7 ngày chỉ đề xuất), hạn
//!   phiên/retention đã áp lưu bản ghi checked. Tiến trình hai trục
//!   gửi/nhận đơn điệu không tự hoàn tất, bằng cũ `NoChange` không
//!   ghi; lưu tạm chỉ qua khẳng định relay exact, nhận trong hạn
//!   retention, confirm chỉ qua khẳng định toàn vẹn exact (cấm cờ
//!   đã tải xong) đặt `received_deadline` TTL nhận 7 ngày, không
//!   mint token, lưu tạm phát xóa ciphertext relay ngay tại
//!   confirm (cleanup `Pending`/`Confirmed` được ở
//!   `ReceivedVerified`/`PromotePending`, thao tác kết thúc
//!   không phát lại/reset `Confirmed`); khởi tạo promote bằng
//!   grant `PromoteVaultTransfer` tươi bind exact phiên đích kỳ
//!   vọng trên máy đích mở cửa sổ hủy 24 giờ (`PromotePending`,
//!   chậm nhất 24 giờ trước `received_deadline`), effectuate sau
//!   cửa sổ mới mint token hoàn tất nội bộ composite bind exact
//!   phiên presenter máy đích (composite tự enforce actor máy
//!   đích, không nhận actor `None`/presenter nguồn; domain
//!   không thẩm định binding thuộc presenter nào, binding suy
//!   từ scope máy đích ở bundle; binding không vào
//!   fingerprint/bản ghi/rehydrate/CSDL) không
//!   `Clone`/transplant/escape, chỉ aggregate này mint được;
//!   nguồn
//!   thu hồi vẫn nhận/confirm/initiate/effectuate/complete trong
//!   hạn (AC-35),
//!   đích thu hồi vô hiệu mọi pha chưa terminal kèm cờ xóa két bền
//!   vững ở `ReceivedVerified`/`PromotePending` (chỉ xóa sau ack
//!   G2), hủy hai pha đó kèm wipe (nguồn/đích/máy thứ ba
//!   `TrustedSecondary`) nhưng đã effectuate là điểm không quay
//!   lại (token đã mint: hủy sai pha, quan sát sau deadline
//!   `NoChange`, tách giao dịch không lách được), thất bại cấm
//!   sau `ReceivedVerified`,
//!   hết hạn phiên/retention/nhận đúng mốc là hết (promote pending
//!   chưa effectuated chỉ sau `received_deadline`), xác nhận dọn relay chỉ bằng
//!   khẳng định xóa vật lý exact. Một giao dịch: orchestrator suy
//!   binding từ cùng scope máy đích, CAS/reuse/burned/capacity
//!   trước effectuate ở bundle, composite domain trên bản
//!   staged/derived effectuate -> promote (token nội bộ bind
//!   exact phiên presenter máy đích, không grant/không tiêu
//!   hao định danh nhạy cảm, đích phụ `Active`, con trỏ đúng
//!   nguồn `Active`/`Revoked`) -> complete (`AlreadyApplied`
//!   bất kỳ pha là lỗi composite không heal/ack, `Err` discard
//!   cả hai bản) -> CAS cả hai aggregate + audit/outbox đúng
//!   một lần, promote/complete reject rollback effectuate, cấm
//!   re-mint token qua request, lỗi hủy toàn bộ; không có
//!   đường scheduler sessionless cho effectuate theo thiết kế
//!   (effectuate presenter-transaction-only máy đích nội bộ
//!   composite, scheduler chỉ
//!   observe/expire/fail/invalidate/cleanup, cấm dummy
//!   UUID/`Option` bypass). Residual: composite domain pub
//!   với snapshot/binding tự khai là least-privilege không
//!   phải ranh giới chống code độc (`complete_promotion`
//!   private chỉ composite gọi, actor `None` của singles
//!   effectuate/complete chỉ còn ở private/`pub(crate)` nội
//!   bộ domain, composite enforce actor máy đích; bốn system
//!   singles pub vẫn nhận `None` sessionless, xem doc
//!   `vault_transfer`; visibility `rehydrate`/`from_storage`:
//!   mẫu số inventory 49 chỉ đếm hàm mang tên
//!   `rehydrate`/`from_storage` (gồm biến thể
//!   `rehydrate_with_legacy_provenance`) ở domain/app:
//!   42/49 đã thu `pub(crate)` kèm tripwire `compile_fail`
//!   từng hàm + disclaimer blindness ở doc module tương
//!   ứng, còn 7 hàm pub trong mẫu số —
//!   `AccountDeviceRegistryRecord::from_storage`,
//!   `AccountDeviceRegistry::rehydrate`,
//!   `AccountDeviceRegistry::rehydrate_with_legacy_provenance`
//!   (caller bundle app sổ thiết bị ngoài crate),
//!   `AccountOtpDefence::rehydrate` (caller kho PostgreSQL 0022,
//!   decode dưới khóa hàng, validate đối tượng kỳ vọng; được re-widen
//!   với adapter thật, tripwire tương ứng bỏ),
//!   `AccountOperationLedger::rehydrate` (caller
//!   `in_memory_dev_store` app), `VaultTransfer::rehydrate`
//!   (caller endpoint app) và
//!   `VaultTransferRecord::from_storage` (ngoại lệ
//!   grandfather dưới đây). Ngoài mẫu số 49, residual thứ 7 đã đóng:
//!   `SpaceInviteSlot::from_record` đã thu `pub(crate)` cùng
//!   `Invite::rehydrate` khi kho dev app chuyển sang giữ trực tiếp
//!   aggregate `SpaceInviteSlot` thay bản ghi lời mời (không còn caller
//!   ngoài crate; mẫu số giữ nguyên 42/49, 7 hàm pub trong mẫu số không
//!   đổi, không cộng vào mẫu số). Không claim đóng mọi đường forge:
//!   residual invite còn lại chỉ là đường phát hành tươi pub
//!   (`SpaceInviteSlot::new`/`issue_new`/`replace`, `Invite::issue`);
//!   `InviteRecord` (cả 6 field)/`Invite::to_record` đã thu
//!   `pub(crate)` cùng cặp `Invite::rehydrate`/
//!   `SpaceInviteSlot::from_record` vì không còn caller ngoài crate
//!   (ngoài mẫu số, 42/49 giữ nguyên); kho dev không còn exercise
//!   record round-trip/corrupt-record poison của lời mời, wiring
//!   persistence thật bắt buộc reintroduce rehydrate validation +
//!   poison, quyết lại visibility cả bộ bốn
//!   `InviteRecord`/`Invite::to_record`/`Invite::rehydrate`/
//!   `SpaceInviteSlot::from_record` trong phần riêng kèm
//!   CAS/unique/hash mã mời/rate limit — BLOCK mở lại pub chỉ để nối
//!   DB hay tiện fixture; re-widen phải nêu caller hợp lệ, gỡ/điều
//!   chỉnh tripwire cùng thay đổi, cross-review.
//!   Assertion constructor vẫn pub, kiểu token pub
//!   nameable chỉ không construct/obtain ngoài domain.
//!   Re-widen protocol: chỉ mở lại `pub` khi adapter
//!   wiring thật có caller hợp lệ ngoài crate, ghi rõ
//!   caller/lý do ở residual này, gỡ/điều chỉnh tripwire
//!   tương ứng trong cùng thay đổi, giữ cặp
//!   record/aggregate cùng mức và review lại; không mở vì
//!   tiện test/fixture. Ngoại lệ grandfather tường minh
//!   duy nhất: `VaultTransferRecord::from_storage` giữ
//!   pub vì fixture app dựng record — Tech Lead đã quyết
//!   giữ cặp cùng mức với `VaultTransfer::rehydrate`,
//!   không thu hẹp trong đợt này; đây không phải tiền lệ
//!   để mở pub vì tiện test/fixture cho hàm khác. Ngoài
//!   mẫu số 49 domain/app, 2 hàm relay admission
//!   `SessionByteMeter::rehydrate`/
//!   `RelayAdmissionLedger::rehydrate` (crate relay) đã
//!   thu `pub(crate)` kèm tripwire `compile_fail` +
//!   disclaimer blindness ở doc module admission của crate
//!   relay (không đổi 42/49, không cộng mẫu số; 7 hàm pub
//!   trong mẫu số giữ nguyên, residual thứ 7 ngoài mẫu
//!   số `SpaceInviteSlot::from_record` đã đóng; residual
//!   relay còn lại ghi ở doc module đó, không claim đóng
//!   mọi đường forge), fake/
//!   in-memory composite G1 thật chưa có).
//!   Grant
//!   `TransferVault`/`PromoteVaultTransfer` bind phiên ở domain
//!   (`create`/`retry_create` exact phiên nguồn cho cả grant lẫn
//!   khẳng định ghép cặp presenter máy nguồn, `mark_stored`
//!   exact phiên nguồn cho khẳng định lưu tạm relay presenter
//!   máy nguồn, `confirm_receipt` exact phiên đích cho khẳng
//!   định toàn vẹn presenter máy đích, `initiate_promotion`
//!   exact phiên đích, binding không
//!   vào fingerprint/bản ghi/rehydrate/hiệu ứng/audit; thử lại
//!   bằng chứng tươi bind phiên hiện tại/mới ack, không
//!   bind/bind phiên cũ không ack): residual domain không thẩm
//!   định binding thuộc presenter/phiên sống; endpoint chuyển
//!   két fake ở tầng app suy expected từ scope + enforce phiên
//!   sống/presenter đúng vai cho chín thao tác đơn pub +
//!   một composite presenter người dùng (ba grant + confirm +
//!   lưu tạm relay + begin/
//!   progress/begin-receipt/cancel, effectuate/complete đơn
//!   không tồn tại ở endpoint, domain complete private chỉ
//!   composite gọi, composite đường token duy nhất trong
//!   crate; aggregate caller
//!   giữ, thao tác hệ thống còn lại chưa endpoint phiên người dùng; điều kiện wiring G1: khẳng định
//!   lưu tạm re-mint được từ xác minh relay tươi trong phiên
//!   retry), khẳng định dọn relay cố ý không bind phiên người
//!   dùng (system attestation worker/scheduler sessionless,
//!   residual xác thực nội bộ + xác minh xóa relay là BLOCK
//!   sub-scope riêng), sổ grant nguyên tử đã trục phiên
//!   presenter nhưng chưa nối commit; con trỏ không đổi tới
//!   promote
//!   hiệu lực, chờ
//!   đổi email chặn create/confirm/initiate/effectuate nhưng dọn
//!   dẹp vẫn chạy. Hiệu ứng
//!   đóng thứ tự cố định audit đầu (cleanup relay: audit ->
//!   invalidate phiên -> xóa ciphertext -> thông báo chủ thể cặp
//!   máy, outbox chốt người nhận lúc sự kiện); phi-hiệu-ứng không
//!   dời con trỏ/xóa két nguồn (sổ thiết bị sở hữu), không xoay
//!   epoch/hủy lease/phiên, không đụng sao lưu/cloud/lời mời/
//!   passkey/gói/quota. Thử lại exact thao tác cuối + fingerprint
//!   mọi trục nhận `AlreadyApplied` chỉ sau ảnh chụp + grant/khẳng
//!   định tươi, khác trục xung đột, tầng gọi khử trùng lặp vĩnh
//!   viễn A-B-A `(account_id, UUID)` không tái dùng UUID giữa các
//!   không gian thao tác; ngoại lệ tiêu hao thứ sáu/thứ bảy cho
//!   thử lại khởi tạo/khởi tạo promote exact grant tươi cùng UUID
//!   không tiêu hao lại (thử lại effectuate exact nhận
//!   `AlreadyApplied` không token bất kể binding lượt thử lại);
//!   bị từ
//!   chối không tiêu hao định danh nhưng bằng chứng cháy, `NoChange`
//!   không ghi/không tiêu hao. Aggregate/bản ghi/khẳng định/token/
//!   fingerprint/hiệu ứng/kết cục không
//!   `Clone`/`Copy`/`Default`/`Serialize`/cache, dựng lại đối
//!   chiếu hàng rào kỳ vọng độc lập + chính sách chỉ kiểm nội tại
//!   không phán lịch sử, sàn `generation` theo pha/cleanup/thao tác
//!   cuối; `Debug` che, ra ngoài chỉ `public_code` generic duy
//!   nhất `vault.transfer_not_available`, rate-limit ghép cặp/
//!   relay/nộp khẳng định thuộc tầng gọi. Domain cấm khóa/bọc
//!   khóa/mã ghép cặp/QR/tên tệp/IP/token-vé relay/đường dẫn-URL/
//!   email-PII/nội dung két; mật mã/ghép cặp/toàn vẹn/ack wipe
//!   G1/G2 ngoài phạm vi. Điểm chờ Smith đóng fail-closed trong doc
//!   của [`vault_transfer`] (giá trị/chặn trên chính sách, kết nối
//!   cục bộ chéo nền tảng, người nhận thông báo, cảnh báo chưa sao
//!   lưu/thêm nội dung sau ảnh chụp, kiểm bộ nhớ đích, tiếp tục sau
//!   ngắt). Persistence nháp slice 0023
//!   (`account_vault_transfers` 39 cột trải phẳng bản ghi + trục
//!   thao tác cuối khử suy ra, refs append-only chống A-B-A chéo
//!   sổ chung, một chuyển active/tài khoản, CAS mười ba chuyển,
//!   validator deferred đòi ref + mục sổ từng snapshot và
//!   effectuate chỉ commit khi đã complete/invalidate, ACL tự
//!   mang app-only kể cả `manifest_digest` mờ cấm ra API/log;
//!   grant/khẳng định/hiệu ứng/relay admission tầng gọi, chưa
//!   PostgreSQL 17 thật, residual #17 không đóng).
//! - **Chuyển cloud của space FR-12**
//!   ([`space_cloud_migration::SpaceCloudStorage`], biên AC-14/AC-18,
//!   không tuyên bố AC đạt): phạm vi thu hẹp chuyển hoàn chỉnh cloud
//!   cá nhân → cloud cá nhân cùng chủ, nguồn còn đọc được; con trỏ
//!   đích là cặp bất biến của aggregate kết nối cloud hiện hành, sẵn
//!   sàng suy qua `destination_serving_state` không boolean tự khai,
//!   con trỏ chỉ đổi tại commit đã kiểm chứng hoặc quan sát commit
//!   chuyển chủ khi `Idle` (không audit/thông báo trùng vòng đời).
//!   Tối đa một lần chuyển chưa terminal/space; ghi đóng băng
//!   (`write_freeze`: upload reserve/commit, xóa/khôi phục tệp, đổi
//!   cấu hình, thành viên, chuyển chủ, xóa space, đóng tài khoản) trừ
//!   chính lần chuyển + xem từ nguồn, `referenced_connections` giữ
//!   nguồn + đích khỏi hủy vật liệu broker khi còn tham chiếu. Bắt
//!   đầu thủ công chủ + máy chính + xác thực lại cục bộ (không phải
//!   §4.4, không tiêu hao `SensitiveOperationId`) hoặc tự động đồng ý
//!   dự phòng exact + nguồn `UsableDegraded`; đích `Usable` thuộc
//!   chủ, kiểm kê/dung lượng trống/quota bản sao
//!   (`MigrationCopy` không tính trùng có điều kiện + TTL 7 ngày
//!   CTO-QUOTA-01, đã vượt quota thì chặn fail-closed) qua khẳng định broker
//!   trường riêng tư gắn exact hàng rào chủ/epoch/`policy_version`;
//!   tiến trình đơn điệu hai trục không tự hoàn tất, kiểm chứng/dọn
//!   chỉ kết luận broker đóng, mất ủy quyền/hết TTL miễn trừ quota
//!   giữa chừng chờ dọn bản đích dở không đổi con trỏ/không xóa
//!   nguồn (hết TTL không tự xóa bản sao provider, pha quyết định
//!   phía dọn, đã commit chỉ dọn nguồn; quota chỉ nhả khi dọn
//!   `Confirmed` terminal), chỉ dọn `Confirmed` mới terminal
//!   hóa/mở băng. Hiệu ứng đóng thứ tự cố định audit đầu
//!   đúng một lần, phi-hiệu-ứng không xoay epoch/hủy
//!   lease/lời mời/thiết bị/passkey/gói, không đụng sao lưu két/ngắt
//!   kết nối/giải phóng quota; ghi bản ghi CAS `generation` + audit +
//!   outbox + con trỏ hàng space cùng một giao dịch, thử lại exact
//!   thao tác cuối `AlreadyApplied` sau ảnh chụp + khẳng định tươi,
//!   tầng gọi khử trùng lặp vĩnh viễn `(space_id, UUID)` A-B-A, bị từ
//!   chối không tiêu hao định danh nhưng khẳng định cháy, `NoChange`
//!   không ghi. Aggregate/bản ghi/khẳng định/fingerprint/hiệu ứng
//!   không `Clone`/`Copy`/`Default`/`Serialize`/cache, dựng lại đối
//!   chiếu hàng rào kỳ vọng độc lập + chính sách chỉ kiểm nội tại;
//!   `Debug` che, ra ngoài chỉ `public_code` generic duy nhất
//!   `space.cloud_migration_not_available`. Điểm chờ Smith đóng
//!   fail-closed trong doc của [`space_cloud_migration`] (scheduler
//!   xóa bản sao hết TTL G1, khôi phục một phần, đồng ý dự phòng +
//!   ngưỡng suy giảm, xác thực lại/máy chính, phạm vi đóng băng +
//!   epoch đổi, dọn treo/leo thang, đích suy giảm/cùng tài khoản
//!   provider/free `Unknown`/chi phí, thông báo, trần cửa sổ).
//! - **Sổ nhật ký space §11** ([`space_audit_log::SpaceAuditLog`]):
//!   đích tiêu thụ phía server của hiệu ứng audit vòng đời/xóa tệp/
//!   upload/cấu hình/chuyển cloud, genesis rỗng nguyên tử cùng tạo
//!   space (`generation` 1) và `SpaceCreated` là entry sequence 1 qua
//!   append thường cùng giao dịch đó. Chỉ mint
//!   [`space_audit_log::VerifiedSpaceAuditAppendAssertion`] từ kết cục
//!   `Applied` của aggregate nguồn trong cùng giao dịch mà hiệu ứng
//!   audit chứa đúng kind này, actor/`occurred_at` của chính thao tác
//!   nguồn; bốn đường nguồn không mang định danh thao tác (tạo cấu
//!   hình, `observe_time`/`confirm_provider_deletion` của vòng đời/
//!   xóa tệp, `confirm_source_deletion` của vòng đời) tầng gọi mint
//!   đúng một định danh nguồn cho giao dịch `Applied` phát audit đó
//!   (`NoChange` không mint/không tiêu hao), trừ
//!   `Audit(SourceDeletionConfirmed)`/`Audit(SourceDeletionFailed)`
//!   sau khi vòng đời đã `Deleted` không tiêu thụ vào sổ space: không
//!   mint định danh/khẳng định, không append/hồi sinh tombstone/trì
//!   hoãn đóng sổ, `Notify`/hủy token vẫn thực thi. Một giao dịch
//!   nguồn phát hai audit chỉ ở ba cặp hợp lệ theo thứ tự hiệu ứng
//!   (`TransferCommitted`+`OverLimitStarted`,
//!   `ProviderDeletionStarted`/`TransferTimedOut`+`OverLimitOverdue`):
//!   cả hai append cùng giao dịch, entry thứ hai lỗi (kể cả đầy sổ)
//!   rollback toàn giao dịch.
//!   Entry payload tối thiểu đóng (sequence đơn điệu không tái dùng,
//!   nguồn/kind union đóng bọc nguyên enum hiện có, actor đóng,
//!   `item_id` chỉ nguồn tệp/upload, `recovery_deadline` chỉ yêu cầu
//!   xóa tệp giữ 24 giờ; trường thừa sự kiện nguồn loại tại biên),
//!   không lượt xem/kind tự do/tên tệp/nội dung/email/token/đường dẫn
//!   provider/hash. Trần entry theo dõi tầng gọi cấp toàn bộ dương lưu
//!   cùng bản ghi, không hằng số/`Default`, đầy không purge được là
//!   fail-closed không bỏ/ghi đè entry cũ. Purge đúng retention 90
//!   ngày §11, chỉ khi vòng đời không recovery hold/chờ xóa provider/
//!   `Deleted`, không entry hết hạn là `NoChange` không ghi/không tiêu
//!   hao định danh; đóng sổ tiêu thụ nguyên tử cặp
//!   `Audit(SpaceDeleted)` + `DeleteAuditLog` thành tombstone
//!   terminal giữ `last_sequence`/binding đóng, append/purge sau
//!   `Deleted` bị từ chối. Xem chỉ qua
//!   [`lifecycle::SpaceLifecycle::authorize_action`] `ViewAuditLog`
//!   trên ảnh chụp hiện tại (thành viên cũ/tài khoản khác/`Deleted`
//!   không xem được, `limit` tầng gọi cấp không mặc định trang).
//!   Hiệu ứng đóng đúng một mỗi lần ghi, phi-hiệu-ứng không thông báo/
//!   xoay epoch/hủy lease-lời mời/giải phóng quota/xóa nội dung; ghi
//!   CAS `generation` + aggregate nguồn + outbox một giao dịch, thử
//!   lại exact theo khóa append `(source UUID, kind)` (kind gồm
//!   payload) `AlreadyApplied`, cùng khóa khác trục/khác kind ngoài
//!   cặp hợp lệ/cặp ngược/entry thứ ba xung đột, tầng gọi khử trùng
//!   lặp vĩnh viễn `(space_id, operation UUID, kind)` cho append (tối
//!   đa hai bản ghi kind/UUID chỉ cặp hợp lệ) và `(space_id, UUID)`
//!   cho purge/đóng A-B-A, UUID purge/đóng tách rời mọi UUID nguồn đã
//!   tiêu hao và ngược lại. Aggregate/bản ghi/khẳng định/hiệu ứng/kết
//!   cục/fingerprint không `Clone`/`Copy`/`Default`/`Serialize`,
//!   entry/policy/actor/source/kind không `Default`/`Serialize`
//!   (policy/actor/source/kind `Clone`/`Copy` trục giá trị cố ý),
//!   không cache, dựng lại đối chiếu
//!   binding kỳ vọng độc lập (space + policy) fail-closed, `Debug`
//!   che, ra ngoài chỉ `public_code` generic duy nhất
//!   `space.audit_log_not_available`, rate-limit endpoint xem/nộp
//!   khẳng định. Chống sửa/hash-chain/chữ ký G2, thông báo, múi
//!   giờ/i18n, xuất nhật ký, job purge thật,
//!   retention khác 90 ngày, xem của thành viên cũ ngoài phạm vi,
//!   không tuyên bố AC đạt; điểm chờ Smith đóng fail-closed trong doc
//!   của [`space_audit_log`].
//! - **Tạo space FR-04** ([`space_creation::plan_space_creation`]):
//!   kế hoạch genesis nguyên tử duy nhất xét quyền tạo trên aggregate
//!   thẩm quyền thật theo tham chiếu (sổ thiết bị, đóng tài khoản, đổi
//!   email, kết nối cloud đích — không boolean/ảnh chụp tự khai, phiên
//!   chỉ-OTP không thành máy chính), thứ tự kiểm cố định cấu trúc →
//!   gắn kết chủ → tài khoản `Active` (chờ đổi email mất email cũ
//!   không chặn theo danh sách hẹp FR-02b, chờ Smith thống nhất
//!   AC-47) → chỉ máy chính tin cậy (đóng fail-closed chờ Smith) →
//!   hạn mức sở hữu đường tự tạo (không mượn đường chuyển chủ) → dựng
//!   bundle sáu aggregate genesis exact (vòng đời `Open`/chưa thành
//!   viên/epoch `INITIAL`/`policy_version` 1, cấu hình/thành viên rỗng
//!   `generation` 1, ô lời mời rỗng, đích cloud chủ/provider đóng/
//!   phục vụ gồm `UsableDegraded` chờ Smith, sổ nhật ký `Open` đúng
//!   `SpaceCreated` sequence 1) + fingerprint chỉ trục ý định (không
//!   `owned_spaces`/hạn mức/trạng thái phục vụ/`now`) + hiệu ứng đóng
//!   duy nhất entry đã ghi, không thông báo/lời mời/xoay epoch/đặt chỗ
//!   quota byte/đối tượng provider/cấp khóa. Một giao dịch duy nhất ở
//!   tầng gọi: đọc lại thẩm quyền + đếm sở hữu trong giao dịch, ghi
//!   sáu bản ghi + fingerprint vào sổ khử trùng lặp vĩnh viễn
//!   `(owner, operation_id)` (A-B-A), `space_id` duy nhất vĩnh viễn,
//!   lỗi rollback toàn bộ; thử lại sau commit tra sổ + phân loại
//!   fingerprint exact/xung đột trước khi gọi kế hoạch, exact trả
//!   space đã tạo không dựng bundle mới, hàng sổ fingerprint hỏng
//!   (trần nhật ký 0/UUID thao tác va nhau/cấu hình không nhất quán)
//!   bị từ chối khi đọc sổ và không bao giờ exact-retry. Cấu hình/`delete_mode`/trần
//!   nhật ký tường minh không mặc định (preselect/cảnh báo UI, tên
//!   space chờ sản phẩm), định nghĩa đếm sở hữu + hạn mức O12 + trần
//!   nhật ký tầng gọi truyền chờ Smith, tạo space không thêm thao tác
//!   nhạy cảm §4.4/grant. Bundle/yêu cầu/fingerprint không
//!   `Clone`/`Copy`/`Default`/`Serialize`/cache, dựng lại từng
//!   aggregate bằng hàng rào kỳ vọng độc lập fail-closed, `Debug` che,
//!   ra ngoài chỉ `public_code` generic trừ vượt hạn mức sở hữu, không
//!   tuyên bố AC đạt; điểm chờ Smith trong doc của [`space_creation`].
//! - **Tạo tài khoản FR-01** ([`account_creation::plan_account_creation`]):
//!   kế hoạch genesis nguyên tử duy nhất xét hai khẳng định server đã
//!   xác minh trình theo giá trị (OTP email đúng danh tính đích, nghi
//!   thức tạo két trên thiết bị đầu tiên hoàn tất kèm lựa chọn khôi
//!   phục đóng tệp/cụm từ — không boolean/ảnh chụp tự khai, không
//!   vật liệu mật mã trước G2), thứ tự kiểm cố định cấu trúc (trần
//!   cửa sổ + chính sách sổ nhật ký/quota/khử trùng lặp/chỉ thị
//!   thiết bị (`directive_policy`) dương, fingerprint ý định khác
//!   0, năm UUID đôi một khác nhau) → gắn kết exact trước cửa sổ →
//!   cửa sổ chứa `now`/không
//!   vượt trần → khả dụng danh tính email chỉ `Available` → dựng
//!   bundle chín aggregate genesis exact (sổ thiết bị máy chính duy
//!   nhất, đổi email `Idle`, đóng tài khoản `Active`, khóa tài khoản
//!   `Unlocked`/`lock_epoch = 0` (nguồn trục Locked cho restriction
//!   hai trục ở wiring phía app fake/in-memory đã nối — endpoint/
//!   limiter/journal fake, derivation tại endpoint; aggregate
//!   khóa/email vẫn caller giữ, chưa transaction CAS thật, BLOCK
//!   HTTP nguyên, không bằng chứng G1/AC),
//!   sao lưu
//!   `NotConfigured` với ảnh chụp suy tại chỗ từ bundle, sổ nhật ký
//!   bảo mật `AccountCreated` sequence 1 đã append tại chỗ, sổ
//!   quota rỗng, sổ khử trùng lặp thao tác mục genesis sequence 1
//!   chính thao tác tạo, sổ chỉ thị thiết bị rỗng `generation` 1) +
//!   fingerprint chỉ trục ý định (không khả dụng/`now`/cửa sổ/
//!   chính sách sao lưu/chính sách sổ nhật ký/`directive_policy`) +
//!   đúng hai hiệu ứng đóng đã tiêu thụ
//!   `AuditEntryRecorded { sequence: 1 }` +
//!   `OperationRecorded { sequence: 1 }`, không
//!   phiên/passkey/gói/space/cloud/thông báo. Một giao dịch duy
//!   nhất ở tầng gọi: kiểm khả dụng trong chỉ mục duy nhất email
//!   chuẩn hóa + ghi chín bản ghi + đặt chỗ danh tính (A-B-A khóa
//!   `(account_id, operation UUID)` của sổ khử trùng lặp, UUID
//!   không tái dùng trong mọi không gian định danh thao tác của tài
//!   khoản sau genesis), lỗi rollback toàn bộ; thử
//!   lại sau commit tra sổ + phân loại fingerprint exact/xung đột
//!   trước khi gọi kế hoạch, exact chỉ trả trong cùng phiên nghi thức
//!   genesis đã xác thực phía server và không cấp phiên, hàng sổ
//!   fingerprint hỏng (năm UUID va nhau) bị từ chối khi đọc sổ và
//!   không bao giờ exact-retry. Trần cửa sổ tường minh không mặc định
//!   (giá trị/chặn trên chờ Smith), định danh server sinh bằng CSPRNG,
//!   tạo tài khoản không thêm thao tác nhạy cảm §4.4/grant. Bundle/
//!   yêu cầu/khẳng định/fingerprint không
//!   `Clone`/`Copy`/`Default`/`Serialize`/cache, dựng lại từng
//!   aggregate bằng hàng rào kỳ vọng độc lập fail-closed, `Debug` che,
//!   ra ngoài chỉ `public_code` generic duy nhất
//!   `account.creation_not_available` kể cả email không khả dụng
//!   (không oracle tồn tại email), không tuyên bố AC đạt; điểm chờ
//!   Smith trong doc của [`account_creation`].
//! - **Sổ nhật ký bảo mật cấp tài khoản**
//!   ([`account_audit_log::AccountAuditLog`]): đích tiêu thụ phía
//!   server của hiệu ứng audit genesis/thiết bị/đổi email/kết nối
//!   cloud/sao lưu két/chuyển két/đóng tài khoản/khóa khôi phục,
//!   genesis `AccountCreated` sequence 1 append tại chỗ trong
//!   bundle tạo tài khoản (`generation` 2). Chỉ mint
//!   [`account_audit_log::VerifiedAccountAuditAppendAssertion`] từ kết
//!   cục `Applied` của aggregate nguồn trong cùng giao dịch mà hiệu
//!   ứng audit chứa đúng kind này, actor/chủ thể/`occurred_at` của
//!   chính thao tác nguồn; ba đường đóng tài khoản không mang định
//!   danh thao tác đóng fail-closed bằng nghĩa vụ tầng gọi trong doc
//!   của [`account_audit_log`]. Entry payload tối thiểu đóng
//!   (sequence đơn điệu không tái dùng, nguồn/kind union đóng 37
//!   kind bảy enum, actor/chủ thể đóng theo ma trận — sai khóa
//!   khôi phục hết TTL chỉ actor hệ thống, xoay khóa bắt buộc
//!   actor tài khoản có thiết bị qua nguồn xoay riêng,
//!   `device_id = None` chỉ hủy đổi email bằng OTP email cũ và
//!   trình khóa khôi phục chưa gắn phiên tin cậy), không lượt
//!   xem/kind tự do/
//!   email/tên thiết bị/token/khóa/kích thước/IP/PII. Pha `Open ->
//!   Closed -> Finished -> Deleted` (`Closed -> Deleted` khi purge
//!   rỗng, tombstone terminal không hồi sinh); trần entry + retention
//!   tầng gọi cấp tường minh dương lưu cùng bản ghi, không hằng số/
//!   `Default`, đầy fail-closed không bỏ/ghi đè/tự purge trừ hai
//!   kind đóng vượt trần tối đa 2. Purge tiền tố hết retention ở mọi
//!   pha trừ `Deleted`, không entry hết hạn là `NoChange` không ghi/
//!   không tiêu hao định danh, purge rỗng `Closed`/`Finished` phát
//!   cặp hiệu ứng purge + xóa sổ. Xem chỉ pha `Open`, tài khoản
//!   `Active` theo chính aggregate đóng tài khoản và thiết bị tin
//!   cậy chính/phụ theo chính sổ thiết bị (chỉ-OTP/chưa tin cậy/thu
//!   hồi/không rõ/tài khoản khác/đã đóng không xem được, `limit` tầng
//!   gọi cấp không mặc định trang, xem không ghi entry). Hiệu ứng
//!   đóng đúng một mỗi lần ghi (cặp purge-tombstone ngoại lệ),
//!   phi-hiệu-ứng không thông báo/thu hồi/xoay epoch/hủy lời mời/
//!   giải phóng quota/xóa nội dung; ghi CAS `generation` + aggregate
//!   nguồn + outbox + sổ khử trùng lặp vĩnh viễn một giao dịch, thử
//!   lại exact theo khóa append `(source UUID, kind)` `AlreadyApplied`
//!   khi còn entry theo dõi/fingerprint append cuối, cùng UUID khác
//!   kind/axes xung đột, tầng gọi khử trùng lặp vĩnh viễn
//!   `(account_id, source UUID, kind)`/`(account_id, operation UUID)`
//!   A-B-A và trả kết cục thử lại exact từ chính sổ đó (tra trước khi
//!   mint/append) — thử lại append exact ở `Deleted` fail-closed
//!   `InvalidPhase` từ domain, không `AlreadyApplied`/hồi sinh, trong
//!   khi thử lại purge exact còn là thao tác cuối vẫn `AlreadyApplied`
//!   kể cả `Deleted`; UUID purge tách rời mọi UUID nguồn. Không kéo
//!   dài `retention_seconds` trên sổ đang mang fingerprint purge
//!   (brick rehydrate `InvalidRecord`) — di trú chính sách theo giai
//!   đoạn, tombstone giữ retention đã lưu vĩnh viễn, như hợp đồng
//!   cấu hình ở doc [`account_audit_log`]. Aggregate/bản
//!   ghi/khẳng định/hiệu ứng/kết cục/fingerprint không
//!   `Clone`/`Copy`/`Default`/`Serialize`, entry/policy/source/kind/
//!   actor/chủ thể/pha không `Default`/`Serialize`, không cache, dựng
//!   lại đối chiếu binding kỳ vọng độc lập (tài khoản + chính sách)
//!   fail-closed, `Debug` che, ra ngoài chỉ `public_code` generic duy
//!   nhất `account.audit_log_not_available`, rate-limit endpoint xem/
//!   nộp khẳng định. Chống sửa/hash-chain/chữ ký G2, thông báo, xuất
//!   nhật ký, múi giờ/i18n, job purge thật ngoài phạm vi, không tuyên
//!   bố AC đạt; điểm chờ Smith đóng fail-closed/tham số hóa trong doc
//!   của [`account_audit_log`].
//! - **Sổ giao thông báo push/email §11**
//!   ([`notification_delivery::NotificationDelivery`]): đích tiêu thụ
//!   phía server của mọi hiệu ứng `Notify*`/gửi-email của mười một
//!   họ aggregate (vòng đời, xóa tệp, tải lên, đổi email, sổ thiết
//!   bị, kết nối cloud, sao lưu két, chuyển két, chuyển cloud space,
//!   đóng tài khoản, khóa tạm khóa khôi phục ưu tiên `Security` chỉ
//!   ở sai liên tiếp 5 và 9), trừ `NotifyMemberBeforeNextView` của
//!   cấu hình space (thông báo trong ứng dụng chờ Smith). Một bản
//!   ghi cho đúng
//!   một bộ ba (hiệu ứng nguồn, người nhận cụ thể chốt lúc sự kiện,
//!   kênh suy từ dạng người nhận); chỉ mint
//!   [`notification_delivery::VerifiedNotificationEnqueueAssertion`]
//!   từ kết cục `Applied` của aggregate nguồn trong cùng giao dịch
//!   mà hiệu ứng thông báo bằng đúng kind này, không fan-out ẩn,
//!   không suy người nhận từ trường chủ thể, không tự chọn tập người
//!   nhận/kênh/mẫu thư (nối dây sản phẩm chờ Smith chốt tập thông
//!   báo). Kind đóng bọc nguyên payload hiệu ứng nguồn + ngữ cảnh
//!   tối thiểu, không kind lượt xem/`item_id`/tên tệp/ảnh/tên space/
//!   tên thành viên/email/token/IP/PII; ma trận đóng
//!   nguồn/kind/người nhận/ngữ cảnh/lớp đủ điều kiện (còn đủ điều
//!   kiện vs cựu người nhận) ép ở enqueue + rehydrate. Chính sách
//!   giao (số lần thử, backoff đầu/trần, jitter, TTL claim, tuổi
//!   giao tối đa, retention terminal) tầng gọi truyền tường minh,
//!   không `Default`/hằng số, ảnh chụp lưu cùng bản ghi. Claim chỉ
//!   khi đến hạn + trong tuổi giao kèm khẳng định đủ điều kiện đúng
//!   lớp kiểm lại tại chính mốc claim (`observed_at` bằng đúng
//!   `now`, dung sai 0 giây; quan sát cũ từ enqueue/lần trước bị
//!   chối, người nhận bị thu hồi/rời space/đổi email thì ức chế
//!   bản ghi đang chờ thay vì dispatch), claim hết hạn thu hồi
//!   tính lần thử đã tiêu hao (lần cuối
//!   dead-letter + cảnh báo vận hành), kết cục chỉ qua claim hiện
//!   hành (ghi muộn chưa bị thu hồi được nhận), `Delivered` là
//!   provider đã chấp nhận không phải đã đọc, thử lại lùi hàm mũ +
//!   jitter kiểm biên/`RateLimited` retry-after, lịch vượt tuổi
//!   giao thành `Expired`, `PermanentProvider`/cạn lần thử
//!   dead-letter, `RecipientUnreachable` ức chế (+ vô hiệu push
//!   token nếu push), ức chế theo lý do đóng khớp dạng người nhận,
//!   purge terminal hết retention thành tombstone không hồi sinh.
//!   Đúng một hiệu ứng mỗi lần ghi `Applied` trừ hai cặp đóng
//!   dead-letter + cảnh báo và ức chế không tới được + vô hiệu
//!   token; phi-hiệu-ứng không đánh dấu đã đọc/thu hồi/xoay epoch/
//!   hủy lời mời/giải phóng quota/xóa nội dung/đổi tùy chọn. Một
//!   giao dịch duy nhất: aggregate nguồn CAS `generation` + mọi bản
//!   ghi giao của hiệu ứng + outbox + sổ khử trùng lặp vĩnh viễn
//!   khóa `(source UUID, kind exact, người nhận exact)` +
//!   `delivery_id` (A-B-A, fan-out tất-cả-hoặc-không), thử lại exact
//!   thao tác cuối `AlreadyApplied` kể cả terminal/tombstone, giao
//!   ít-nhất-một-lần không hứa exactly-once phía provider. Hàng đợi
//!   thật chờ ADR-0004 xác nhận ở G1, provider/mẫu thư/D11/sổ push
//!   token/bounce/hộp thư/tùy chọn ngoài phạm vi. Aggregate/bản
//!   ghi/khẳng định/hiệu ứng/kết cục/fingerprint không
//!   `Clone`/`Copy`/`Default`/`Serialize`, trục giá trị không
//!   `Default`/`Serialize`, không cache, dựng lại đối chiếu binding
//!   kỳ vọng độc lập fail-closed (ma trận, số lần thử, lịch backoff
//!   exact, fingerprint, khoảng `generation` sàn + trần), `Debug`
//!   che kể cả `claim_id`, ra ngoài chỉ `public_code` generic duy
//!   nhất `notification.delivery_not_available`, không tuyên bố AC
//!   đạt; điểm chờ Smith trong doc của [`notification_delivery`].
//! - **Sổ quota lưu trữ §10**
//!   ([`quota_ledger::AccountQuotaLedger`]): một sổ/tài khoản chủ
//!   space, đích tiêu thụ phía server của hiệu ứng quota đặt chỗ/
//!   commit/đóng upload, giải phóng quota xóa tệp ở `Deleted` (mục
//!   `Used` tính đủ kể cả recovery hold, không thao tác sổ lúc hold),
//!   giải phóng quota space `Deleted`, chuyển hạch toán khi chuyển
//!   chủ và giữ quota bản sao di chuyển cloud tới terminal sau dọn
//!   `Confirmed` cả hai hướng (chiếu thuần mục `Held` hết TTL miễn
//!   trừ cho scheduler quan sát hết hạn, hết TTL không tự xóa/nhả
//!   quota). Chỉ mint khẳng định
//!   `VerifiedQuota*Assertion` từ kết cục `Applied` của aggregate
//!   nguồn trong cùng giao dịch mà hiệu ứng quota bằng đúng thao tác
//!   đó; mục Item lưu đủ trục
//!   [`upload::ExpectedUploadBinding`] lịch sử, mục MigrationCopy
//!   tính đủ `total_bytes` (kể cả 0) vào phía đặt chỗ, marker giải
//!   phóng space/chuyển hạch toán cả hai phía chống giải phóng đôi/
//!   hồi sinh, phân loại chủ thêm/thành viên thêm suy từ `added_by`
//!   so chủ sổ hiện tại khi truy vấn. Tổng `u128` suy trực tiếp từ
//!   mục, không bộ đếm lưu; `limit` tầng gọi truyền tường minh mỗi
//!   lần xét đặt chỗ/giữ mới (đơn vị GiB byte canonical đã chốt ở
//!   [`cto_policy`], CTO-QUOTA-01; sổ không tự đổi
//!   [`cto_policy::FREE_STORAGE_BYTES`] thành `limit` của gói hiện
//!   hành — hạn mức trả phí O12 chưa chốt, hằng chưa tự thực thi
//!   trần — và không hằng số gói riêng), admission hai giới hạn
//!   độc lập tái dùng [`quota::upload_admission`] trên tổng kẹp
//!   `ByteCount` với
//!   shortfall exact khi tổng vượt `u64::MAX`, đã vượt hạn mức vẫn
//!   chặn đặt chỗ/giữ mới kể cả 0 byte còn convert/giải phóng/
//!   chuyển/purge không bị `limit`/trần chặn, nhận chuyển chủ vượt
//!   hạn mức vẫn nhận. Chính sách trần mục + retention terminal tầng
//!   gọi cấp dương, không `Default`; pha `Open -> Closed -> Deleted`
//!   (đóng chỉ khi hết nghĩa vụ quota, purge ở `Open`/`Closed`,
//!   `Deleted` tombstone mọi mutation fail-closed kể cả thử lại exact
//!   thao tác cuối). Đúng một hiệu ứng đóng mỗi lần ghi `Applied`
//!   (chuyển hạch toán mỗi sổ một), phi-hiệu-ứng không xóa provider/
//!   hủy upload-lời mời-lease/đổi limit-gói/giải phóng suất space.
//!   Thử lại exact theo dấu vết mục/marker hoặc fingerprint thao tác
//!   cuối `AlreadyApplied` không xét lại admission, tầng gọi khử
//!   trùng lặp vĩnh viễn `(account_id, operation UUID)` +
//!   `item_id`/`migration_id` toàn cục A-B-A; ghi một giao dịch/CAS
//!   `generation` gồm aggregate nguồn + sổ (cả hai sổ khi chuyển
//!   chủ) + audit + outbox. Aggregate/bản ghi/khẳng định/hiệu ứng/
//!   kết cục/fingerprint không `Clone`/`Copy`/`Default`/`Serialize`,
//!   không cache, dựng lại đối chiếu hàng rào kỳ vọng độc lập
//!   (tài khoản/`generation`/chính sách exact) fail-closed với
//!   phương trình bộ đếm/`generation` exact, `Debug` che, ra ngoài
//!   chỉ `quota.ledger_not_available` trừ
//!   `quota.app_quota_exceeded`/`quota.provider_capacity_exceeded`
//!   hiển thị riêng (cả hai chặn thì mã app), không tuyên bố AC đạt;
//!   điểm chờ Smith trong doc của [`quota_ledger`].
//! - **Sổ khử trùng lặp thao tác cấp tài khoản**
//!   ([`operation_ledger::AccountOperationLedger`]): một sổ/tài
//!   khoản sở hữu nghĩa vụ khử trùng lặp vĩnh viễn
//!   `(account_id, operation UUID)` A-B-A cho mười hai họ đóng (tạo
//!   tài khoản genesis sequence 1 trong bundle aggregate thứ bảy,
//!   tạo space phía chủ, thiết bị, đổi email, tư cách thành viên
//!   phía chủ thể, kết nối cloud, đóng tài khoản, sao lưu/chuyển
//!   két, purge nhật ký, quota phía chủ sổ, nhạy cảm đứng một mình
//!   đúng bốn thao tác); cặp UUID trùng có chủ đích là một mục, sáu
//!   ngoại lệ exact trình grant tươi nhận `ExactRetry` không ghi
//!   lại/không xung đột, tổ hợp cặp khác từ chối. Không outbox/job:
//!   không claim/lease/worker/dispatch/backoff/dead-letter/purge/
//!   TTL/eviction/blob/PII/token, ghi sau kết cục nguồn trong cùng
//!   giao dịch/CAS, đầy trần `LedgerFull` fail-closed hủy giao dịch
//!   nguồn còn lookup/exact vẫn được, mục bất biến kể cả sau đóng
//!   tài khoản. `sequence` từ 1 liên tục, `generation` =
//!   `last_sequence + 1` exact, `recorded_at` đơn điệu, chính sách
//!   trần dương tầng gọi truyền tường minh lưu cùng bản ghi không
//!   `Default`/hằng số, fingerprint ý định mờ 32 byte so-bằng domain
//!   không băm (toàn 0 từ chối, tầng gọi ràng buộc mọi trục ý định).
//!   Chỉ ghi kind nguồn tiêu hao UUID (`NoChange` không ghi không
//!   ghi sổ, trừ hai `NoChange` có ghi bản ghi phía nguồn: sức khỏe
//!   cloud, cấu hình sao lưu giống hệt); đúng một hiệu ứng
//!   `OperationRecorded` mỗi `Applied`, phi-hiệu-ứng không phát lại
//!   hiệu ứng nguồn/audit/thông báo/quota/thu hồi/epoch/blob.
//!   Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục/tóm tắt không
//!   `Clone`/`Copy`/`Default`/`Serialize`, trục giá trị không
//!   `Default`/`Serialize`, không cache, dựng lại đối chiếu binding
//!   tài khoản/chính sách/`generation` exact độc lập fail-closed
//!   (di trú trần mới phải lớn hơn hoặc bằng số mục hiện có, không
//!   evict; thu hẹp dưới số mục của sổ thì không dựng lại được,
//!   đầy trần ghi mới bị chặn), `Debug` che, ra
//!   ngoài chỉ `operation.ledger_not_available`, không tuyên bố AC
//!   đạt; điểm chờ Smith trong doc của [`operation_ledger`].
//! - **Sổ khử trùng lặp thao tác phía space**
//!   ([`space_operation_ledger::SpaceOperationLedger`]): một sổ/
//!   space sở hữu nghĩa vụ khử trùng lặp vĩnh viễn
//!   `(space_id, operation UUID)` A-B-A cho bảy họ đóng (vòng đời
//!   18 kind + 3 mint hệ thống, tệp + 2 mint, upload gồm đặt chỗ +
//!   2 mint, cấu hình, chuyển cloud, rời hệ thống, purge nhật ký);
//!   genesis hai mục sequence 1–2 config→storage trong bundle tạo
//!   space aggregate thứ bảy (`generation` 3, trần `>= 2`), cặp
//!   nhạy cảm §4.4 đóng sáu tổ hợp gồm `DeleteAccount` từng space
//!   (một UUID hai sổ), thao tác phụ cùng giao dịch UUID đôi một
//!   khác nhau ràng buộc trong fingerprint. Không outbox/job:
//!   không claim/lease/worker/dispatch/backoff/dead-letter/purge/
//!   TTL/eviction/blob/PII/token, chỉ ghi kind/kết cục nguồn đã
//!   tiêu hao UUID (`NoChange` có ghi phía nguồn bắt buộc ghi,
//!   `NoChange` không ghi không ghi, mint chỉ khi `Applied`), ghi
//!   sau kết cục nguồn trong cùng giao dịch/CAS, đầy trần
//!   `LedgerFull` fail-closed hủy giao dịch nguồn còn lookup/exact
//!   vẫn được, mục bất biến vĩnh viễn kể cả sau space `Deleted`/
//!   đóng tài khoản (không pha đóng, chờ R15), thứ tự khóa nhiều sổ
//!   xác định ở doc module. `sequence` từ 1 liên tục, `generation`
//!   = `last_sequence + 1` exact, `recorded_at` đơn điệu, chính
//!   sách trần dương tầng gọi truyền tường minh lưu cùng bản ghi
//!   không `Default`/hằng số, fingerprint ý định mờ 32 byte
//!   so-bằng tái dùng của sổ tài khoản (toàn 0 từ chối), trục kết
//!   quả exact riêng, generation nguồn tăng nghiêm ngặt theo
//!   instance, đúng một hiệu ứng `OperationRecorded` mỗi
//!   `Applied`. Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục/tóm
//!   tắt không `Clone`/`Copy`/`Default`/`Serialize`, trục giá trị
//!   không `Default`/`Serialize`, không cache, dựng lại đối chiếu
//!   binding space/chính sách/`generation` exact độc lập
//!   fail-closed, `Debug` che, ra ngoài chỉ
//!   `space.operation_ledger_not_available`, không tuyên bố AC
//!   đạt; điểm chờ Smith trong doc của [`space_operation_ledger`].
//! - **Sổ chỉ thị thiết bị bền vững**
//!   ([`device_directive::DeviceDirectiveLedger`]): một sổ/tài
//!   khoản sở hữu vòng đời ghi/giao/ack/dọn của chỉ thị
//!   máy-thực-thi lần-kết-nối-kế-tiếp (xóa két của sổ thiết bị/
//!   chuyển két, xóa cache space của vòng đời/cấu hình space, xóa
//!   cache tệp của xóa tệp), đích tài khoản/thiết bị chốt lúc sự
//!   kiện cho hiệu ứng trần, không suy đích lúc giao,
//!   `NotifyMemberBeforeNextView` loại trừ tường minh chờ Smith.
//!   Không thông báo người dùng/push token/provider/mẫu thư/trạng
//!   thái đã đọc, không vô hiệu phiên/lease/vé, không giới hạn bộ
//!   đệm FR-09a. Gộp trùng mục `Pending` theo trục đích (item
//!   dưới space `Pending` gộp, mục đã giao/ack không gộp), trần
//!   mục không-phải-wipe fail-closed `LedgerFull` hủy giao dịch
//!   nguồn còn `WipeVault` không bị trần chặn, giao lúc kết nối
//!   sau xác thực danh tính thiết bị (kể cả thiết bị thu hồi/tài
//!   khoản đóng, không cấp phiên/nội dung) thứ tự wipe trước,
//!   giao lại chưa ack at-least-once, ack chỉ mục đã giao qua
//!   khẳng định server đã xác minh, chưa ack không báo đã xóa.
//!   Chỉ thị chờ không hết hạn/purge kể cả sau đóng tài khoản, chỉ
//!   purge bản ghi đã ack quá retention; chính sách trần/
//!   retention/cửa sổ khẳng định tầng gọi truyền tường minh không
//!   `Default`/hằng số, genesis aggregate thứ tám trong bundle tạo
//!   tài khoản. Đúng một hiệu ứng đóng mỗi ghi thật, phi-hiệu-ứng
//!   không phát lại hiệu ứng nguồn/audit/thông báo/quota/cấp
//!   phiên, thứ tự khóa nhiều sổ xác định ở doc module.
//!   Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục/tóm tắt không
//!   `Clone`/`Copy`/`Default`/`Serialize`, trục giá trị không
//!   `Default`/`Serialize`, không cache, dựng lại đối chiếu hàng
//!   rào tài khoản/chính sách/`generation` exact độc lập
//!   fail-closed, `Debug` che, ra ngoài chỉ
//!   `device.directive_not_available`, không tuyên bố AC đạt; điểm
//!   chờ Smith trong doc của [`device_directive`].
//! - **Mint visibility (đợt narrow 48 hàm + seal 9 plain bind
//!   phiên + bind bắt buộc `VerifiedReauthentication`)**: đúng 48 hàm đã thu
//!   `pub(crate)` kèm một doctest `compile_fail` path-expression mỗi hàm
//!   gom ở doc module tương ứng (Tier A 10: ba khẳng định audit/lookup
//!   `from_server_verification` của
//!   `account_audit_log`/`space_audit_log`/`space_operation_ledger`,
//!   `Invite::record_join_outcome`, năm `create` genesis
//!   `AccountAuditLog`/`AccountQuotaLedger`/`SpaceAuditLog`/`SpaceCloudStorage`/`AccountVaultBackup`,
//!   `VaultBackupSnapshot::new`; Tier B 34: `from_server*` chỉ
//!   domain-test/nội bộ gọi ở
//!   `account_closure`/`account_lock`/`cloud_connection`/`device_directive`/`email_change`/`notification_delivery`/`otp_passkey_defence`/`quota_ledger`/`sensitive_action`
//!   (`with_binding`)/`space_cloud_migration`/`space_operation_ledger`/`vault_backup`;
//!   Tier C 4: `ConfigureAuthorizationEvidence::new`,
//!   `ConfigurationReauthenticationEvidence::new`,
//!   `ChangedFields::from_bits`, `SpaceCloudDestination::from_ids`).
//!   Không blanket-seal, không feature/re-export mở lại, không đổi
//!   semantics. Đợt tiếp seal 9 plain variant yếu hơn (không bind
//!   phiên — sáu ở `device_registry`: pending-request,
//!   pending-cancellation, primary-approval,
//!   recovery-key-enrollment, backup-restore-promotion,
//!   vault-receipt; ba ở `vault_transfer`: pairing, relay-stored,
//!   receipt-integrity) xuống `pub(crate)` kèm tripwire
//!   path-expression từng hàm ở doc hai module đó, không đổi chữ
//!   ký/body; app test negative fixture chuyển sang
//!   `_with_session` bind phiên khác hẳn scope. Grep inventory
//!   domain: hàm `from_server*` còn `pub` 65 → 28 → 19.
//!   Residual 19 còn `pub`, không claim đóng mọi đường mint/forge: 9
//!   biến thể `_with_session` tương ứng còn `pub` chỉ vì app test ngoài
//!   crate gọi: production app chưa wiring/gọi `_with_session`
//!   (plain đã seal, không còn caller ngoài crate), nên không claim
//!   production đang dùng biến thể mạnh hơn; seal plain **không**
//!   giảm bề mặt forge — `_with_session` còn `pub` và
//!   `GrantSessionBinding::from_server_session` còn `pub` (chỉ chặn
//!   nil) nên caller ngoài crate vẫn mint bind phiên tùy ý được,
//!   giá trị là forcing-function compile (cho 9 khẳng định này,
//!   ngoài crate không còn đường mint không-bind, phải nêu phiên
//!   tường minh) + registry inventory; aggregate
//!   `AccountDeviceRegistry` nay enforce trục phiên ở năm
//!   method mutate `pub` (+ promote nội bộ) qua
//!   `expected_session_binding` non-`Option` (mọi component
//!   bind exact, không bind fail như lệch phiên, trước thử lại/
//!   cửa sổ/ack/mutate) nhưng chỉ đối chiếu binding trình với
//!   phiên kỳ vọng caller khai — không thẩm định phiên tồn tại/
//!   còn sống/thuộc presenter, suy binding từ scope vẫn là kỷ
//!   luật bundle/endpoint và enforce này không giảm bề mặt
//!   forge (giá trị forcing-function + fail-closed, không claim
//!   đóng mint/production wiring);
//!   `VerifiedReauthentication::from_server_verification_with_binding_and_session`
//!   kèm `GrantSessionBinding::from_server_session`; và 8 singleton
//!   (`access_ticket` 2, `account_creation` 2,
//!   `VerifiedCloudConnectAssertion`,
//!   `VerifiedMemberKeyProvisionAssertion`,
//!   `VerifiedOperationRecordAssertion`,
//!   `VerifiedRelayCleanupAssertion`). Riêng seal
//!   `VerifiedReauthentication::from_server_verification_with_binding`
//!   (Tier B) kèm tham số phiên bắt buộc non-`Option` của bản
//!   `from_server_verification_with_binding_and_session` đóng đường
//!   mint `VerifiedReauthentication` không-bind ngoài crate
//!   (forcing-function: caller ngoài crate phải nêu phiên tường
//!   minh; bản plain `with_binding` `pub(crate)` chỉ còn nội bộ
//!   domain/test). Điều này **không** giảm bề mặt forge của
//!   `VerifiedReauthentication`: bản `_and_session` còn `pub` và
//!   `GrantSessionBinding::from_server_session` còn `pub` (chỉ chặn
//!   nil) nên caller ngoài crate forge được bind phiên tùy ý; chỉ
//!   endpoint bắt buộc bind phiên mới fail-closed grant lệch phiên,
//!   còn endpoint không bắt buộc bind vẫn nhận grant bind phiên bất
//!   kỳ. Không claim production wiring cho đường mint này. Coverage:
//!   phía app không còn test endpoint từ chối grant unbound thật
//!   (fixture `None` nay bind phiên tươi khác scope, chỉ phủ lệch
//!   phiên); ca unbound thật chỉ còn test nội bộ domain — không claim
//!   endpoint-level unbound rejection đã phủ trực tiếp phía app.
//!   Residual `pub` caller-trusted ngoài inventory mint (Low, không
//!   đổi ở đợt này): `ChangedFields` còn `pub` const singleton
//!   (`EMPTY` cộng sáu const trường, `Copy`, `bits`/`contains`) và
//!   variant `pub`
//!   `SpaceConfigAuditKind::ConfigurationChanged { changed_fields }`
//!   trong `SpaceConfigEffect::RecordAudit` — `from_bits` đã seal nên
//!   không dựng bitmask tổ hợp tùy ý, nhưng caller ngoài crate vẫn lấy
//!   singleton và dựng effect/audit-kind mang nó;
//!   `SpaceCloudDestination::of_connection` còn `pub` cùng các getter
//!   trả `Copy` (`destination`/`from`/`to`, đọc cặp id qua
//!   `cloud_connection_id`/`storage_connection_id`) — `from_ids` đã seal
//!   nhưng đích lấy từ `AccountCloudConnection` bất kỳ caller cầm và sao
//!   chép/transplant được; `Invite::issue`/`consume`/`cancel` còn `pub`
//!   với `SpaceJoinContext` trường `pub`
//!   (`status`/`participant_count`) caller-trusted — caller tự khai
//!   context invitable/eligibility/actor, domain không tự xác minh với
//!   CSDL hay danh tính thật, wiring phải đọc context cùng giao dịch và
//!   xác thực actor trước khi gọi. Doctest external-crate bắt
//!   visibility (mutation mở `pub` làm `compile_fail` đỏ) nhưng
//!   blindness: không phân biệt vắng
//!   mặt/private/`pub(crate)`/`cfg(test)`, không chặn rename/`From`/free
//!   function/trait/wrapper/re-export — chi tiết disclaimer + re-widen
//!   protocol ở doc từng module. Hợp đồng mint ở các bullet trên (chỉ
//!   mint từ kết cục `Applied`/xác minh thật cùng giao dịch) là điều kiện
//!   khi wiring thật re-widen có caller hợp lệ, không phải đường gọi
//!   ngoài crate hiện tại cho 48 + 9 hàm đã thu.
//! - **Registry constructor aggregate (visibility)**: inventory
//!   constructor dựng aggregate/bản ghi ở domain đếm 25 hàm `pub`
//!   trước đợt này; đã thu đúng 4 hàm không caller ngoài crate
//!   xuống `pub(crate)` kèm tripwire `compile_fail`
//!   path-expression từng hàm ở doc module tương ứng —
//!   `NotificationDelivery::create`,
//!   `AccountRecoveryKeyAttempts::create`,
//!   `AccountAccountLock::create`, `SpaceItemUpload::reserve`
//!   (chỉ domain test gọi) — còn 21 hàm `pub` giữ nguyên theo bốn
//!   lớp caller. Nhãn caller phân biệt mã app non-test (biên dịch
//!   ở build thường của crate app fake/in-memory, chưa nối
//!   binary/`main`/router/DB/xác thực thật — không phải wiring
//!   production thật hay bằng chứng G1) với caller chỉ
//!   test/spike: K1 caller app non-test cross-crate (6):
//!   `AccountDeviceRegistryRecord::from_storage`,
//!   `AccountDeviceRegistry::rehydrate`,
//!   `AccountDeviceRegistry::rehydrate_with_legacy_provenance`,
//!   `LegacyPendingProvenance::from_persistence_bundle` (caller
//!   bundle app sổ thiết bị fake/in-memory),
//!   `AccountOperationLedger::rehydrate` (caller helper non-test
//!   trong `in_memory_dev_store` app — kho dev-only dữ liệu giả,
//!   chưa nối binary/`main`), `VaultTransfer::rehydrate` (caller
//!   endpoint app fake); K2 đường tạo caller app non-test
//!   cross-crate (1): `VaultTransfer::create` (caller endpoint
//!   app fake); K3 grandfather tường minh (1):
//!   `VaultTransferRecord::from_storage` giữ `pub` vì fixture app
//!   dựng record, giữ cặp cùng mức với `VaultTransfer::rehydrate`,
//!   không phải tiền lệ mở vì tiện fixture; K4 genesis
//!   plan-nội-bộ, caller ngoài crate chỉ app-test/`cfg(test)`
//!   seed/spike (13): `AccountClosure::create`,
//!   `AccountEmailChange::create`,
//!   `AccountOperationLedger::create_genesis`,
//!   `AccountAccessTickets::create`,
//!   `AccountCloudConnection::create`, `SpaceMembership::create`,
//!   `SpaceLifecycle::new`, `AccountOtpDefence::genesis`,
//!   `AccountDeviceRegistry::create`, `Invite::issue`,
//!   `Lease::issue`, `SpaceInviteSlot::new`,
//!   `SpaceConfiguration::create` — trong đó 5 hàm
//!   `AccountOperationLedger::create_genesis`,
//!   `SpaceLifecycle::new`, `SpaceConfiguration::create`,
//!   `SpaceMembership::create`, `SpaceInviteSlot::new` có
//!   call-site ở `in_memory_dev_store.rs` ngoài `mod tests`
//!   nhưng nằm trong hàm seed `#[cfg(test)]`
//!   (`insert_account_operation_ledger_genesis`/
//!   `insert_space_slot`), nên không phải caller runtime
//!   non-test của kho dev. Nợ fixture/plan, không blanket-seal,
//!   quyết lại khi wiring thật có caller production hoặc fixture
//!   được viết lại trong phần riêng. Qualifier kề
//!   claim: seal 4 hàm này **không** giảm bề mặt forge —
//!   `from_server*` còn 19 hàm `pub`, field `Expected*Binding` còn
//!   `pub`, 21 constructor còn lại vẫn dựng được genesis/trạng
//!   thái đã validate từ giá trị caller tự khai, và `rehydrate`
//!   không thẩm định phiên tồn tại/còn sống/thuộc presenter; giá
//!   trị là forcing-function compile + registry inventory, không
//!   claim đóng forge. Mẫu số `rehydrate`/`from_storage` 42/49 và
//!   số `from_server*` 19 không đổi ở đợt này, không cộng gộp với
//!   registry 25 → 21. Re-widen protocol cho 4 hàm đã seal ở doc
//!   từng module: chỉ mở khi wiring thật có caller hợp lệ ngoài
//!   crate, ghi caller/lý do, gỡ tripwire +
//!   `#[allow(dead_code)]` cùng thay đổi, cross-review; cấm mở vì
//!   tiện fixture.
//! - **Điểm spec chưa chốt không tự đoán**: hạn mức gói trả phí (O12;
//!   hạn mức free 5 GiB byte canonical và TTL đặt chỗ upload đã chốt ở
//!   [`cto_policy`], CTO-QUOTA-01), trần cửa sổ bằng chứng của vòng
//!   đời đặt chỗ upload đã thu hẹp trong [`upload`], quota space khóa vô thời
//!   hạn (O11), quy tắc downgrade và các ô quyền chưa nêu rõ đều đóng
//!   fail-closed hoặc để tường minh chờ Smith chốt, không trình bày như đã
//!   thống nhất.
#![forbid(unsafe_code)]

pub mod access_ticket;
pub mod account_audit_log;
pub mod account_closure;
pub mod account_creation;
pub mod account_lock;
pub mod cloud_connection;
pub mod cto_policy;
pub mod device_directive;
pub mod device_registry;
pub mod email_address;
pub mod email_change;
pub mod ids;
pub mod invite;
pub mod item_deletion;
pub mod lease;
pub mod lifecycle;
pub mod login_policy;
pub mod membership;
pub mod notification_delivery;
pub mod operation_ledger;
pub mod otp_passkey_defence;
pub mod permission;
#[cfg(pg17_tests)]
pub mod pg17_space_fixture;
pub mod quota;
pub mod quota_ledger;
pub mod recovery_key_attempts;
pub mod sensitive_action;
pub mod space;
pub mod space_audit_log;
pub mod space_cloud_migration;
pub mod space_config;
pub mod space_creation;
pub mod space_operation_ledger;
pub mod status;
pub mod upload;
pub mod vault_backup;
pub mod vault_transfer;
