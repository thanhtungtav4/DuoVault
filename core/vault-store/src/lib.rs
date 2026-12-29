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
//! Danh mục đã ký là nhật ký giao dịch: thay đổi có hiệu lực đúng lúc tệp
//! `catalog` được đổi tên. Trước đó là chưa có gì, sau đó là đã xong.
//!
//! ```text
//! incoming/ID.part ── fsync, đọc lại, xác thực ──▶ objects/ID ── fsync hai thư mục
//!        ──▶ catalog.copy ──▶ catalog  (điểm cam kết) ──▶ mốc ở nơi an toàn
//! ```
//!
//! - Trả `Ok` nghĩa là thay đổi đã nằm trên đĩa bền.
//! - Mốc đi sau danh mục nhiều nhất một bước, nên khi mở lại vẫn nối được.
//! - Bản rõ không bao giờ chạm đĩa; khóa của tệp đang nhập chỉ ở trong bộ nhớ,
//!   nên lần nhập bị ngắt thì làm lại từ đầu và tệp tạm được dọn khi mở két.
//! - Tệp lạ chỉ bị dọn khi danh mục đọc được từ bản chính và nối đúng mốc: danh
//!   mục cũ không được phép làm mất tệp mà bản mới còn giữ.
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
mod store;
mod trust;
#[cfg(test)]
mod vectors;

pub use error::Error;
pub use import::{Import, NewFile, SealedImport};
pub use restore::{Checker, Progress, Restore, RestoringObject};
pub use store::{
    AnchorStore, CommitStatus, LockedVault, Report, RotationReport, Secrets, Signing, Store,
    ensure_vacant, vault_exists,
};
pub use trust::{TrustRecord, TrustState};
