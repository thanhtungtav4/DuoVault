//! Lõi quyết định thuần của relay chuyển két (FR-02a, kế
//! hoạch §3.4).
//!
//! Crate này hiện chỉ có [`admission`]: quyết nhận phiên và
//! ngân sách byte trên dây theo trần CTO-TRANSFER-01. Không
//! giữ ciphertext, không ghép cặp, không xóa vật lý, không
//! route/TURN/WebRTC/QUIC — các phần đó chờ ADR/spike sau. Vỏ
//! healthcheck ở `main.rs` giữ nguyên.
#![forbid(unsafe_code)]

pub mod admission;
pub mod persistence;
