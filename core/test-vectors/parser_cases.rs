//! Deterministic malformed-input corpus for candidate format tests.
//!
//! Not a coverage-guided fuzzer. Each seed receives truncations, appended
//! bytes, random-length inputs and structured mutations. Never use this
//! generator for cryptographic material.
pub fn exercise(seed: &[u8], mut check: impl FnMut(&[u8])) {
    assert!(!seed.is_empty());
    let mut state = 0x7d26_a0b4_6532_91e5_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for len in [0, 1, 4, 8, seed.len() / 2, seed.len() - 1] {
        check(&seed[..len.min(seed.len())]);
    }
    let mut longer = seed.to_vec();
    longer.push(0);
    check(&longer);

    for case in 0..256 {
        let mut bytes = seed.to_vec();
        let at = usize::try_from(next() % seed.len() as u64).unwrap();
        let value = next().to_le_bytes()[0] | 1;
        match case % 5 {
            0 => bytes[at] ^= value,
            1 => bytes.insert(at, value),
            2 => {
                bytes.remove(at);
            }
            3 => bytes.truncate(at),
            _ => {
                let len = usize::try_from(next() % 1025).unwrap();
                bytes = (0..len).map(|_| next().to_le_bytes()[0]).collect();
            }
        }
        assert_ne!(bytes, seed);
        check(&bytes);
    }
}
