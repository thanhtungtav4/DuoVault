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
//! đâu cũng được vì nó không đợi ai. Khi nó trả về thì không việc mới nào dùng được
//! két và không việc đang chạy nào mở lại được. Việc dài (dẫn xuất khóa, nhập, đọc)
//! kết thúc bằng [`VaultError::Locked`]. Bước ngắn đang ghi danh mục (đưa ảnh vào,
//! xóa) thì chạy nốt, vẫn thành công, rồi mới xóa khóa khỏi bộ nhớ; mở lại két phải
//! đợi nó. Một lần đọc vừa xong đúng lúc khóa vẫn có thể trả ảnh, nên app phải bỏ
//! kết quả đến sau khi đã khóa.
//!
//! # Bản rõ
//!
//! Không chạm đĩa. Bản sao phía Rust được xóa khi dùng xong; bản sao trong bộ đệm
//! của `UniFFI` và trong Swift thì không, nên app chỉ giữ ảnh khi đang hiện nó.
#![warn(clippy::pedantic)]

mod error;
mod metadata;
#[cfg(feature = "peer-upload-fixture")]
mod peer_upload_fixture;
mod platform;
mod scan_disk;
mod vault;

pub use error::VaultError;
#[cfg(feature = "peer-upload-fixture")]
pub use peer_upload_fixture::{
    DevPeerFixtureGrant, DevPeerFixtureImage, DevPeerFixtureOwner, DevPeerFixtureRecipient,
};
pub use platform::{Platform, PlatformError, SecretItem};
pub use vault::{AddedPhoto, DevVault, NewPhoto, OpenedVault, Photo, RemovedPhoto, ScanProgress};

uniffi::setup_scaffolding!();

#[cfg(test)]
#[path = "../../test-vectors/parser_cases.rs"]
mod parser_cases;
