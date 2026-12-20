//! Spike S10 — harness **giả lập xác định** cho lease + sai lệch đồng hồ
//! của chế độ Cùng online (O8/B-S2), mức logic thuần.
//!
//! Harness này **dùng lại** aggregate hiện có, không viết lại lease/vé:
//! [`duovault_domain::lease`], [`duovault_domain::access_ticket`] và
//! [`duovault_proxy::transfer_guard`]. Mọi hằng số chính sách đã chốt lấy
//! từ [`duovault_domain::cto_policy`] (CTO-BS2-01); harness không tự đặt
//! hằng số chính sách nào. Hai tham số chưa chốt được truyền tường minh
//! qua [`ScenarioInputs`] và ghi rõ là đầu vào giả lập:
//!
//! - `max_session_secs`: thời lượng phiên tối đa chưa chốt (phần còn lại
//!   của O8; `LeasePolicy::cto_with` cố ý bắt tầng gọi truyền).
//! - `clock_tolerance_secs`: dung sai đồng hồ máy ±2 phút theo quyết định
//!   CTO mục O8 (chỉ hiển thị/cảnh báo) — **chưa có hằng số tương ứng
//!   trong `cto_policy.rs`** tại thời điểm viết harness; đây là phát hiện
//!   ghi trong báo cáo `docs/spikes/s10-lease-clock.md`, không phải hằng
//!   số harness tự chốt.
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
