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

/// Mẫu đúng phải mở được và mẫu lật một bit phải bị từ chối. Không có nó thì một bộ
/// đọc từ chối mọi thứ cũng chạy "không lỗi" suốt buổi fuzz.
fn control() {
    let all: serde_json::Value =
        serde_json::from_str(include_str!("../../test-vectors/vault-store-v1.json")).unwrap();
    let rings = all["key_rings"].as_array().unwrap();
    assert!(!rings.is_empty());
    for ring in rings {
        let text = ring["ring"].as_str().unwrap();
        let mut bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect();
        assert_eq!(KeyRing::decode(&bytes).unwrap().encode(), bytes);
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        assert!(KeyRing::decode(&bytes).is_err());
    }
}

fuzz_target!(init: control(), |data: &[u8]| {
    let _ = KeyRing::decode(data);
    // Mã băm cuối không phải khóa: tính lại để byte xấu tới được bộ đọc từng trường.
    let mut bytes = data.to_vec();
    bytes.extend_from_slice(&Sha256::digest(data));
    if let Ok(ring) = KeyRing::decode(&bytes) {
        assert_eq!(ring.encode(), bytes);
    }
});
