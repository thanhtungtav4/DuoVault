//! Kho két trên máy (FR-03): nhập, xem, xóa và khôi phục, không mất két khi app
//! bị tắt, hết pin hay hết chỗ giữa chừng.
//!
//! # Prototype tới cổng G2
//!
//! Đứng trên `duovault-vault-crypto` nên chỉ dùng với dữ liệu giả, và chỉ
//! két thử trên simulator được phụ thuộc vào nó (`tests/boundary.rs`).
//!
//! # Trật tự ghi
//!
//! Danh mục đã ký và cặp khóa là các ứng viên trên đĩa. Mốc DVTR ngoài
//! thư mục mới là quyền chọn trạng thái, bằng CAS nguyên tử và bền.
//!
//! ```text
//! incoming/ID.part → fsync, đọc lại, xác thực → objects/ID → fsync hai thư mục
//!       → DVTR pending → catalog.copy → catalog → DVTR committed
//! ```
//!
//! - Chỉ `Ok` cùng `is_settled()` mới được coi là cam kết hẳn.
//! - Bản rõ chỉ ở bộ nhớ; tệp tạm được dọn khi mốc chính xác đã settled.
//! - Tệp hỏng không làm mất quyền đọc hoặc sửa các tệp khác. Mở két và thao tác
//!   thường không đọc nội dung ảnh: chỉ báo tệp mất hoặc sai độ dài.
//! - Xoay epoch đòi toàn thế hệ mới nguyên vẹn trước khi chọn nó; sau mốc
//!   committed, không quay về epoch cũ. Xem ADR-0020.
//!
//! Đặc tả: `docs/design-notes/vault-store.md`.
#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]

pub mod disk;
mod error;
mod files;
mod import;
mod restore;
mod ring;
pub mod space_history;
mod store;
mod trust;
#[cfg(test)]
mod vectors;

pub use error::Error;
pub use import::{Import, NewFile, SealedImport};
pub use restore::{Checker, Progress, Restore, RestoringObject};
pub use store::{
    AnchorStore, CommitStatus, LockedVault, PreparedCheck, Report, RotationReport, Secrets,
    Signing, Store, ensure_vacant, vault_exists,
};
pub use trust::{TrustRecord, TrustState};
