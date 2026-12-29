//! Siêu dữ liệu của ảnh, nằm trong hộp đã mã hóa. Tạm thời tới G2.
//!
//! ```text
//! bản gốc:      1 | lúc thêm u64 | số byte u64 | tên UTF-8, tối đa 255 byte
//! ảnh thu nhỏ:  2 | ID bản gốc 16
//! ```

use duovault_vault_crypto::FileId;

use crate::VaultError;

pub(crate) const MAX_NAME_BYTES: usize = 255;
const PHOTO: u8 = 1;
const THUMBNAIL: u8 = 2;

#[derive(PartialEq, Eq)]
pub(crate) enum Metadata {
    Photo {
        added_at: u64,
        byte_count: u64,
        name: String,
    },
    ThumbnailOf(FileId),
}

impl std::fmt::Debug for Metadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Metadata { .. }")
    }
}

impl Metadata {
    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Self::Photo {
                added_at,
                byte_count,
                name,
            } => [
                &[PHOTO][..],
                &added_at.to_be_bytes(),
                &byte_count.to_be_bytes(),
                name.as_bytes(),
            ]
            .concat(),
            Self::ThumbnailOf(photo) => [&[THUMBNAIL][..], photo.as_bytes()].concat(),
        }
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, VaultError> {
        let (tag, rest) = bytes.split_first().ok_or(VaultError::Damaged)?;
        match *tag {
            PHOTO => {
                let (added_at, rest) = rest.split_first_chunk().ok_or(VaultError::Damaged)?;
                let (byte_count, name) = rest.split_first_chunk().ok_or(VaultError::Damaged)?;
                if name.len() > MAX_NAME_BYTES {
                    return Err(VaultError::Damaged);
                }
                Ok(Self::Photo {
                    added_at: u64::from_be_bytes(*added_at),
                    byte_count: u64::from_be_bytes(*byte_count),
                    name: std::str::from_utf8(name)
                        .map_err(|_| VaultError::Damaged)?
                        .to_owned(),
                })
            }
            THUMBNAIL => {
                let id = rest.try_into().map_err(|_| VaultError::Damaged)?;
                Ok(Self::ThumbnailOf(FileId::new(id)?))
            }
            _ => Err(VaultError::Damaged),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_debug_does_not_expose_names_or_fields() {
        let data = Metadata::Photo {
            name: "synthetic-private-name.jpg".into(),
            added_at: 234_567,
            byte_count: 456_789,
        };
        let text = format!("{data:?}");
        assert!(!text.contains("synthetic-private-name.jpg"));
        assert!(!text.contains("234567"));
        assert!(!text.contains("456789"));
    }
    #[test]
    fn metadata_round_trips_and_rejects_anything_else() {
        let id = FileId::new([7; 16]).expect("id");
        for metadata in [
            Metadata::Photo {
                added_at: 1_767_225_600,
                byte_count: 4_096,
                name: "ảnh Đà Lạt.jpg".into(),
            },
            Metadata::ThumbnailOf(id),
        ] {
            assert_eq!(Metadata::decode(&metadata.encode()), Ok(metadata));
        }
        let long = [&[PHOTO][..], &[0; 16], &[b'a'; MAX_NAME_BYTES + 1]].concat();
        let not_utf8 = [&[PHOTO][..], &[0; 16], &[0xff]].concat();
        for bad in [
            &[][..],
            &[0],
            &[3; 17],
            &[PHOTO; 16],
            &[THUMBNAIL; 16],
            &[THUMBNAIL; 18],
            &long,
            &not_utf8,
        ] {
            assert_eq!(Metadata::decode(bad), Err(VaultError::Damaged));
        }
    }
}

#[cfg(test)]
use crate::parser_cases;

#[cfg(test)]
#[test]
fn seeded_metadata_reader_roundtrips() {
    for value in [
        Metadata::Photo {
            added_at: 1,
            byte_count: 7,
            name: "ảnh giả.jpg".into(),
        },
        Metadata::ThumbnailOf(FileId::new([7; 16]).unwrap()),
    ] {
        let seed = value.encode();
        parser_cases::exercise(&seed, |candidate| {
            if let Ok(decoded) = Metadata::decode(candidate) {
                assert_eq!(decoded.encode(), candidate);
            }
        });
    }
}
