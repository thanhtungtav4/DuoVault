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
//! - **Cấp quyền chỉ qua [`permission::authorize`]** (hợp thành trạng thái,
//!   vai trò, quyền thành viên, tác vụ và thiết bị). Ma trận FR-06 không công khai
//!   và không có hàm tắt suy quyền từ trạng thái. Trạng thái hiệu lực tính
//!   lại từ tập trạng thái gốc; `None` là fail-closed (xem
//!   [`status::effective_status`]).
//! - **Kiểm tra + ghi phải nguyên tử**: xét quota/đặt chỗ, đếm hạn mức tham
//!   gia/tiêu hao lời mời, thay lời mời — tất cả trong cùng một giao dịch
//!   hoặc CAS trên `policy_version`/phiên bản bản ghi. Domain thuần không tự
//!   nguyên tử nếu tầng gọi xét trên ảnh chụp cũ.
//! - **Lời mời không clone/cache qua request**: [`invite::Invite`] và
//!   [`invite::SpaceInviteSlot`] không `Clone`; dựng lại từ CSDL
//!   ([`invite::Invite::rehydrate`]) trong giao dịch, chỉ lưu bản băm của
//!   mã/link bí mật, rate-limit mọi endpoint thử mã mời, và generic hóa lỗi
//!   ra ngoài qua [`invite::InviteError::public_code`] (chỉ
//!   `JoinLimitReached` được phân biệt).
//! - **Lease phiên xem không tự cấp quyền nội dung** ([`lease::Lease`],
//!   FR-08/FR-09): ảnh chụp thẩm quyền đầy đủ, bằng chứng hiện diện/xác
//!   thực gắn chặt chủ thể/phiên, chính sách lease
//!   ([`lease::LeasePolicy`], gồm thời lượng phiên tối đa chốt hạn tuyệt
//!   đối của phiên) và thời gian đều suy từ CSDL/server, không bao giờ từ
//!   request hay đồng hồ máy khách; lease/bản ghi không `Clone`/cache qua
//!   request, dựng lại bằng [`lease::Lease::rehydrate`] (đối chiếu chủ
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
//!   phải vé proxy; các điểm B-S2 (epoch-fence khi commit, giới hạn
//!   prefetch vé, proof-of-possession, độ trễ thu hồi gồm vé đã cấp) chưa
//!   chốt. Cấm đưa
//!   `Display`/`Debug` của lỗi/lease/bản ghi/ảnh chụp/bằng chứng ra API
//!   hay log (đã che), chỉ trả `public_code` generic; lease/bản ghi không
//!   chứa khóa, token hay dữ liệu người dùng. Thời lượng lease/làm mới/
//!   phiên tối đa/dung sai đồng hồ (O8) chưa chốt nên không có mặc định hay
//!   hằng số nào trong domain, trần cấu hình thuộc tầng gọi khi O8 chốt.
//! - **Điểm spec chưa chốt không tự đoán**: đơn vị GB/GiB, hạn mức gói trả
//!   phí (O12), vòng đời đặt chỗ đầy đủ, mức tính recovery hold/bản sao di
//!   chuyển ([`quota::QuotaTreatment::Undecided`]), quota space khóa vô thời
//!   hạn (O11), quy tắc downgrade và các ô quyền chưa nêu rõ đều đóng
//!   fail-closed hoặc để tường minh chờ Smith chốt, không trình bày như đã
//!   thống nhất.
#![forbid(unsafe_code)]

pub mod ids;
pub mod invite;
pub mod lease;
pub mod permission;
pub mod quota;
pub mod space;
pub mod status;
