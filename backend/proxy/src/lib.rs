//! Lõi quyết định thuần của proxy (kế hoạch §3.4).
//!
//! Crate này hiện chỉ có [`transfer_guard`]: canh một phiên
//! truyền ciphertext theo vé domain đã tiêu thụ. Không route
//! HTTP/WebSocket, không nối vào `main.rs`/`Router`, không
//! crypto/ký vé/PoP, không provider thật — các phần đó chờ
//! ADR G1/G2. Vỏ healthcheck ở `main.rs` giữ nguyên.
#![forbid(unsafe_code)]

pub mod transfer_guard;

#[cfg(feature = "dev-read")]
pub mod dev_read_proxy;
