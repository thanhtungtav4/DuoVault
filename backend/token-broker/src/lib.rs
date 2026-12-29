//! Lõi quyết định thuần của broker giữ vật liệu (kế hoạch §3.4).
//!
//! Crate này hiện chỉ có [`operation_guard`]: broker tự kiểm
//! chủ/space/đối tượng/thao tác/đích cho từng thao tác theo
//! allowlist đóng, không tin app nghiệp vụ/client (TM-006).
//! Module không có kiểu chứa vật liệu dưới bất kỳ dạng
//! nào, không giải mã/làm mới, không gọi provider, không
//! route — các phần đó chờ ADR G1/G2 và spike S1–S3. Vỏ
//! healthcheck ở `main.rs` giữ nguyên.
#![forbid(unsafe_code)]

pub mod operation_guard;

#[cfg(feature = "dev-upload")]
pub mod fake_provider;

#[cfg(feature = "dev-upload")]
mod fake_provider_client;

#[cfg(feature = "dev-upload")]
pub mod fake_upload_broker;

#[cfg(feature = "dev-read")]
pub mod fake_read_broker;

#[cfg(feature = "dev-lifecycle-worker")]
pub mod fake_lifecycle_worker;

#[cfg(feature = "dev-transfer")]
pub mod fake_transfer_worker;
