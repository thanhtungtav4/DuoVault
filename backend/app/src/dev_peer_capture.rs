//! Synthetic plaintext marker detection shared by all Work10 ingress lanes.
const MARKER: &[u8] = b"DUETVAULT-SYNTHETIC-IMAGE-NOT-USER-DATA";

pub(crate) fn plaintext_free(bytes: &[u8]) -> bool {
    // Every contiguous 8-byte marker fragment, even if a request contains
    // only part of the sentinel or embeds it after unrelated bytes. Shorter
    // arbitrary pieces are not reliable signatures in opaque ciphertext.
    const MIN_FRAGMENT: usize = 8;
    const BMP_HEADER: &[u8] = b"BM\x36\x03\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00";
    !bytes.starts_with(b"BM")
        && !bytes.windows(BMP_HEADER.len()).any(|x| x == BMP_HEADER)
        && !MARKER.windows(MIN_FRAGMENT).any(|marker| {
            bytes
                .windows(MIN_FRAGMENT)
                .any(|candidate| candidate == marker)
        })
}

#[test]
fn rejects_fragmented_fake_marker_and_embedded_bitmap() {
    let body = b"prefix: SYNTHETIC-IMAGE suffix";
    assert!(!plaintext_free(body));
    let mut bmp = b"prefix".to_vec();
    bmp.extend_from_slice(b"BM\x36\x03\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00");
    assert!(!plaintext_free(&bmp));
    assert!(!plaintext_free(MARKER));
    assert!(plaintext_free(b"DVFC\x00opaque-binary\x01"));
}
