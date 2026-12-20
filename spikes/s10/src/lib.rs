//! Spike S10 — harness **giả lập xác định** cho lease + sai lệch đồng hồ
//! của chế độ Cùng online (O8/B-S2), mức logic thuần.
//!
//! Harness này **dùng lại** aggregate hiện có, không viết lại lease/vé:
//! [`duovault_domain::lease`], [`duovault_domain::access_ticket`] và
//! [`duovault_proxy::transfer_guard`]. Mọi hằng số chính sách đã chốt lấy
//! từ [`duovault_domain::cto_policy`] (CTO-BS2-01); harness không tự đặt
//! hằng số chính sách nào. Hai tham số kịch bản được truyền tường minh
//! qua [`ScenarioInputs`]; giá trị mặc định trùng hằng CTO bổ sung
//! 20/12/2026 đóng residual F2 trong `cto_policy.rs`:
//!
//! - `max_session_secs`: thời lượng phiên tối đa, mặc định trùng
//!   `MAX_SESSION_SECS` (3.600 giây, trần cứng `LeasePolicy::new`);
//!   ca biên truyền giá trị ngắn hơn trần qua `LeasePolicy::cto_with`.
//! - `clock_tolerance_secs`: dung sai đồng hồ máy ±2 phút, mặc định
//!   trùng `CLOCK_SKEW_TOLERANCE_SECS` (chỉ hiển thị/cảnh báo).
//!
//! Giới hạn (không tuyên bố gì ngoài phạm vi này): đồng hồ giả, dữ liệu
//! giả, không mạng, không staging VPS, không thiết bị thật, không
//! provider/Docker. Proof-of-possession chỉ là trait + fake khớp exact
//! ([`FakeExactPopVerifier`]); không chọn thuật toán ký vé/PoP (chờ ADR
//! G1/G2), không khóa crypto G2. Mọi con số đo trong test/báo cáo là số
//! **giả lập** trên logic thuần.
//!
//! Lệch quy trình đã biết: backlog yêu cầu code spike ở nhánh `spike/…`
//! không merge; harness này nằm trên `main` như tiền lệ S11 — sai lệch
//! chờ CTO quyết, ghi tường minh trong báo cáo spike.

#![forbid(unsafe_code)]

pub mod clock;
pub mod pop;
pub mod world;

pub use clock::{ClockSkewAssessment, FakeClock, assess_clock_skew};
pub use pop::{CanonicalPop, FakeExactPopVerifier, PopVerifier};
pub use world::{PrefetchGuard, ScenarioInputs, World};
