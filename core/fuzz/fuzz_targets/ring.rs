//! Tệp `keys` của két (DVKR). Bộ đọc là mã riêng của `vault-store`, nên biên dịch
//! thẳng tệp nguồn thay vì mở API công khai chỉ để fuzz.
#![no_main]
#![allow(dead_code)]
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

#[path = "../../vault-store/src/error.rs"]
mod error;
#[path = "../../vault-store/src/ring.rs"]
mod key_ring;
pub use error::Error;
use key_ring::KeyRing;

fuzz_target!(|data: &[u8]| {
    let _ = KeyRing::decode(data);
    // Mã băm cuối không phải khóa: tính lại để byte xấu tới được bộ đọc từng trường.
    let mut bytes = data.to_vec();
    bytes.extend_from_slice(&Sha256::digest(data));
    if let Ok(ring) = KeyRing::decode(&bytes) {
        assert_eq!(ring.encode(), bytes);
    }
});
