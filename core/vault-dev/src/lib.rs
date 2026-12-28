//! Két thử cho app: thêm ảnh, mã hóa, xem lại trên máy, xuất sang Swift bằng `UniFFI`.
//!
//! # Prototype tới cổng G2
//!
//! Chỉ dữ liệu giả, chỉ bản Debug trên simulator. `duovault-core`, thư viện của
//! bản phát hành, không phụ thuộc crate này (`tests/boundary.rs`), và
//! `tools/mobile/check_release_artifact.py` tìm dấu vết của nó trong bản phát hành.
//!
//! # Luồng
//!
//! Mọi hàm đều chặn: app gọi ngoài luồng giao diện. [`DevVault::lock`] thì gọi ở
//! đâu cũng được, và luôn thắng: việc đang chạy (dẫn xuất khóa, nhập, đọc) sẽ
//! kết thúc bằng [`VaultError::Locked`] chứ không mở lại két.
//!
//! # Bản rõ
//!
//! Không chạm đĩa. Bản sao phía Rust được xóa khi dùng xong; bản sao trong bộ đệm
//! của `UniFFI` và trong Swift thì không, nên app chỉ giữ ảnh khi đang hiện nó.
#![warn(clippy::pedantic)]

mod error;
mod metadata;
mod platform;
mod vault;

pub use error::VaultError;
pub use platform::{Platform, PlatformError, SecretItem};
pub use vault::{AddedPhoto, DevVault, NewPhoto, OpenedVault, Photo};

uniffi::setup_scaffolding!();
