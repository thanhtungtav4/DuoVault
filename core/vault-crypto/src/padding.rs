//! Đệm kích thước Padmé (spec §4.3a): lộ tối đa O(log log L) bit về độ dài,
//! phần tăng dưới 12%.

/// `len` phải từ 2 trở lên và cách xa trần `u64`; nơi gọi đã chặn cả hai.
pub(crate) const fn padme(len: u64) -> u64 {
    let exponent = len.ilog2();
    let kept_bits = exponent.ilog2() + 1;
    let mask = (1u64 << (exponent - kept_bits)) - 1;
    (len + mask) & !mask
}

#[cfg(test)]
mod tests {
    use super::padme;

    #[test]
    fn matches_published_examples_and_stays_canonical() {
        // Thuật toán 1, "Reducing Metadata Leakage from Encrypted Files" (PETS 2019).
        for (len, padded) in [
            (8, 8),
            (9, 10),
            (1000, 1024),
            (1025, 1088),
            (1 << 20, 1 << 20),
        ] {
            assert_eq!(padme(len), padded, "{len}");
        }
        let mut previous = 0;
        for len in 4..100_000u64 {
            let padded = padme(len);
            assert!(padded >= len && padded >= previous);
            assert_eq!(padme(padded), padded, "idempotent at {len}");
            assert!((padded - len) * 100 <= len * 12, "{len} -> {padded}");
            previous = padded;
        }
    }
}
