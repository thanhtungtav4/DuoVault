//! Quy tắc nghiệp vụ thuần của DuoVault.
//!
//! Crate này không phụ thuộc framework web, ORM hay client HTTP (ADR-0003,
//! coding-standards §2), để gọi và kiểm thử được mà không cần server.
#![forbid(unsafe_code)]

pub mod ids;
pub mod space;
