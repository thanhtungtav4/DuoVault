//! Spike S11 — kiểm chứng logic trạng thái cho các lát OTP, passkey, workflow,
//! queue, WebSocket (xem `docs/spikes/README.md`).
//!
//! Module [`otp`] là lát OTP; [`passkey`] + [`device`] là lát S11a (passkey
//! và chữ ký thiết bị); [`queue`] là lát S11b (queue/workflow at-least-once
//! với lease, checkpoint phase và `execution_key` ổn định cho downstream
//! dedupe). Module `websocket` được để chỗ cho phần sau và chưa được viết.
//!
//! Đây là spike logic thuần: không server, không email thật, không tự cài đặt
//! thuật toán mật mã (security-rules §1). Thẻ HMAC, nguồn ngẫu nhiên CSPRNG và
//! đồng hồ được tiêm qua trait; chọn thư viện/khoá sản phẩm là việc của
//! G2/ADR-0006. Giới hạn đầy đủ ở `spikes/s11/README.md`.
#![forbid(unsafe_code)]

pub mod device;
pub mod otp;
pub mod passkey;
pub mod queue;
