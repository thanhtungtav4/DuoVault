//! Ứng viên định dạng mã hóa v1 của két và space.
//!
//! # Prototype tới cổng G2
//!
//! Bố cục và thuật toán ở đây **chưa được duyệt** (ADR-0006, ADR-0011). Mọi
//! định dạng mang phiên bản [`PROTOTYPE_VERSION`], nằm ngoài dải của bản phát
//! hành, nên trình đọc v1 thật sẽ từ chối dữ liệu tạo ở đây. Chỉ dùng với dữ
//! liệu giả. `duovault-core` không phụ thuộc crate này nên app không gọi được
//! (`tests/boundary.rs`).
//!
//! Đặc tả từng byte: `docs/design-notes/vault-crypto-v1-candidate.md`.
//!
//! | Module | Việc |
//! |---|---|
//! | [`file`] | Tệp mã hóa theo khúc, tua được, phát hiện cắt cụt khi mở |
//! | [`keys`] | Cây khóa: khóa két, khóa space theo epoch, khóa tệp, siêu dữ liệu |
//! | [`slots`] | Ba đường mở khóa két: mật khẩu, khóa khôi phục, khóa phần cứng |
//! | [`grant`] | Cấp khóa space cho thiết bị thành viên |
//! | [`manifest`] | Danh mục có chữ ký, chuỗi băm, chống quay lại bản cũ |
//! | [`vault`] | Nội dung một két đã khôi phục và việc kiểm đủ tệp |
//! | [`pairing`] | Ghép cặp hai máy bằng QR, Noise và X-Wing |
//! | [`transfer`] | Gói chuyển két và biên nhận |
//! | [`backup`] | Phần đầu của bản sao lưu két |
#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]

pub mod backup;
mod codec;
mod error;
pub mod file;
pub mod grant;
mod ids;
pub mod keys;
pub mod manifest;
mod padding;
pub mod pairing;
pub mod receipt_fork;
mod sealed;
pub mod slots;
pub mod transfer;
pub mod vault;

pub use error::Error;
pub use ids::{ContainerId, ContainerKind, DeviceId, FileId, Scope, TransferId};

/// Phiên bản ghi trong mọi định dạng của crate này. Bit cao nhất đánh dấu
/// prototype: bản phát hành chỉ được dùng `1..=0x7fff`.
pub const PROTOTYPE_VERSION: u16 = 0x8001;

pub(crate) fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

#[cfg(test)]
mod protocol_vectors;

#[cfg(test)]
mod vectors;

#[cfg(test)]
#[path = "../../test-vectors/parser_cases.rs"]
mod parser_cases;

#[cfg(test)]
mod h5_exposure;

#[cfg(test)]
mod h5_parser_properties;
