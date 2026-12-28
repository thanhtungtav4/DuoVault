//! Lõi quyết định thuần của relay chuyển két (FR-02a, kế
//! hoạch §3.4).
//!
//! [`admission`] quyết nhận phiên và ngân sách byte trên dây
//! theo CTO-TRANSFER-01. `disk_store` là primitive đĩa Unix
//! cho opaque part, chưa nối thẩm quyền/PG/HTTP; không ghép
//! cặp, không tự cấp quyền và không tuyên bố xóa an toàn
//! vật lý. Vỏ healthcheck ở `main.rs` giữ nguyên.
#![forbid(unsafe_code)]

pub mod admission;
pub mod persistence;

#[cfg(unix)]
pub mod disk_store;
