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
//! - **Điểm spec chưa chốt không tự đoán**: đơn vị GB/GiB, hạn mức gói trả
//!   phí (O12), vòng đời đặt chỗ đầy đủ, mức tính recovery hold/bản sao di
//!   chuyển ([`quota::QuotaTreatment::Undecided`]), quota space khóa vô thời
//!   hạn (O11), quy tắc downgrade và các ô quyền chưa nêu rõ đều đóng
//!   fail-closed hoặc để tường minh chờ Smith chốt, không trình bày như đã
//!   thống nhất.
#![forbid(unsafe_code)]

pub mod ids;
pub mod invite;
pub mod permission;
pub mod quota;
pub mod space;
pub mod status;
