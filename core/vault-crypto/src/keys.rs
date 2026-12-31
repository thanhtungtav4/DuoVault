//! Cây khóa: khóa két hoặc khóa space theo epoch → khóa tệp và khóa siêu dữ
//! liệu → nội dung.
//!
//! Khóa mang sẵn [`Scope`] của nó, nên không thể lỡ bọc khóa tệp của space này
//! bằng khóa của space khác. Không kiểu khóa nào `Clone` hay in ra giá trị:
//!
//! ```compile_fail
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<duovault_vault_crypto::keys::ContainerKey>();
//! ```

use zeroize::{Zeroize, Zeroizing};

use crate::codec::Reader;
use crate::file::FileContext;
use crate::sealed::{self, Label, Purpose};
use crate::{Error, Scope};

/// Độ dài một khóa đã bọc.
pub const WRAPPED_KEY_LEN: usize = sealed::OVERHEAD + 32;
/// Trần siêu dữ liệu rõ của một tệp.
pub const MAX_METADATA_LEN: usize = 64 * 1024;
pub(crate) const MAX_SEALED_METADATA_LEN: usize =
    sealed::OVERHEAD + (4 + MAX_METADATA_LEN).next_multiple_of(METADATA_BLOCK);
const METADATA_BLOCK: usize = 256;

/// 256 bit trên heap: chuyển chủ chỉ chép con trỏ, hủy là xóa.
pub(crate) struct Secret(Box<Zeroizing<[u8; 32]>>);

impl Secret {
    pub(crate) fn generate() -> Result<Self, Error> {
        let mut secret = Self(Box::new(Zeroizing::new([0; 32])));
        getrandom::fill(secret.0.as_mut_slice()).map_err(|_| Error::Random)?;
        Ok(secret)
    }

    pub(crate) fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let mut secret = Self(Box::new(Zeroizing::new([0; 32])));
        if bytes.len() != 32 {
            return Err(Error::Malformed);
        }
        secret.0.copy_from_slice(bytes);
        Ok(secret)
    }

    pub(crate) fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

macro_rules! opaque_debug {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}
pub(crate) use opaque_debug;

/// Khóa của đúng một tệp mã hóa (DEK). Chỉ
/// [`FileEncryptor::create`](crate::file::FileEncryptor::create) sinh ra.
pub struct FileKey(Secret);
opaque_debug!(FileKey);

impl FileKey {
    pub(crate) fn generate() -> Result<Self, Error> {
        Secret::generate().map(Self)
    }

    #[cfg(test)]
    pub(crate) fn fixed(bytes: [u8; 32]) -> Self {
        Self(Secret::from_slice(&bytes).unwrap())
    }

    pub(crate) fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }
}

/// Khóa két (VMK) hoặc khóa space của một epoch, tùy [`Scope`].
pub struct ContainerKey {
    scope: Scope,
    secret: Secret,
}
opaque_debug!(ContainerKey);

impl ContainerKey {
    /// # Errors
    /// [`Error::Random`].
    pub fn generate(scope: Scope) -> Result<Self, Error> {
        Ok(Self {
            scope,
            secret: Secret::generate()?,
        })
    }

    pub(crate) fn from_slice(scope: Scope, bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            scope,
            secret: Secret::from_slice(bytes)?,
        })
    }

    pub(crate) fn expose(&self) -> &[u8; 32] {
        self.secret.expose()
    }

    #[must_use]
    pub const fn scope(&self) -> Scope {
        self.scope
    }

    /// # Errors
    /// [`Error::ContextMismatch`] khi tệp thuộc phạm vi hay epoch khác.
    pub fn wrap_file_key(&self, key: &FileKey, file: &FileContext) -> Result<Vec<u8>, Error> {
        sealed::seal(self.expose(), &self.file_label(file)?, key.expose())
    }

    /// # Errors
    /// [`Error::ContextMismatch`] hoặc [`Error::Authentication`].
    pub fn unwrap_file_key(&self, wrapped: &[u8], file: &FileContext) -> Result<FileKey, Error> {
        let bytes = sealed::open(self.expose(), &self.file_label(file)?, wrapped)?;
        Secret::from_slice(&bytes).map(FileKey)
    }

    /// Khóa siêu dữ liệu mới của phạm vi này, kèm bản bọc để lưu.
    ///
    /// # Errors
    /// [`Error::Random`].
    pub fn create_metadata_key(&self) -> Result<(MetadataKey, Vec<u8>), Error> {
        let secret = Secret::generate()?;
        let wrapped = sealed::seal(self.expose(), &self.metadata_label(), secret.expose())?;
        Ok((
            MetadataKey {
                scope: self.scope,
                secret,
            },
            wrapped,
        ))
    }

    /// # Errors
    /// [`Error::ContextMismatch`] hoặc [`Error::Authentication`].
    pub fn unwrap_metadata_key(&self, wrapped: &[u8]) -> Result<MetadataKey, Error> {
        let bytes = sealed::open(self.expose(), &self.metadata_label(), wrapped)?;
        Ok(MetadataKey {
            scope: self.scope,
            secret: Secret::from_slice(&bytes)?,
        })
    }

    pub(crate) fn file_label(&self, file: &FileContext) -> Result<Label<'static>, Error> {
        file_label(Purpose::FileKey, self.scope, file)
    }

    fn metadata_label(&self) -> Label<'static> {
        Label {
            purpose: Purpose::MetadataKey,
            scope: self.scope,
            subject: *self.scope.id().as_bytes(),
            version: self.scope.epoch(),
            bound: &[],
        }
    }
}

/// Mã hóa tên tệp, ngày chụp, album, chú thích, EXIF.
pub struct MetadataKey {
    scope: Scope,
    secret: Secret,
}
opaque_debug!(MetadataKey);

impl MetadataKey {
    /// Đệm lên bội số 256 byte để độ dài tên tệp không lộ.
    ///
    /// # Errors
    /// [`Error::LimitExceeded`] khi vượt [`MAX_METADATA_LEN`].
    pub fn seal(&self, file: &FileContext, metadata: &[u8]) -> Result<Vec<u8>, Error> {
        if metadata.len() > MAX_METADATA_LEN {
            return Err(Error::LimitExceeded);
        }
        let padded_len = (4 + metadata.len()).next_multiple_of(METADATA_BLOCK);
        let mut padded = Zeroizing::new(Vec::with_capacity(padded_len));
        let len = u32::try_from(metadata.len()).map_err(|_| Error::LimitExceeded)?;
        padded.extend_from_slice(&len.to_be_bytes());
        padded.extend_from_slice(metadata);
        padded.resize(padded_len, 0);
        let label = file_label(Purpose::Metadata, self.scope, file)?;
        sealed::seal(self.secret.expose(), &label, &padded)
    }

    /// # Errors
    /// [`Error::ContextMismatch`], [`Error::Authentication`] hoặc
    /// [`Error::Malformed`] khi phần đệm không chuẩn tắc.
    pub fn open(&self, file: &FileContext, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if sealed.len() > MAX_SEALED_METADATA_LEN {
            return Err(Error::LimitExceeded);
        }
        let label = file_label(Purpose::Metadata, self.scope, file)?;
        let mut padded = sealed::open(self.secret.expose(), &label, sealed)?;
        let len = Reader::new(&padded).u32()? as usize;
        if len > MAX_METADATA_LEN
            || (4 + len).next_multiple_of(METADATA_BLOCK) != padded.len()
            || padded[4 + len..].iter().any(|byte| *byte != 0)
        {
            return Err(Error::Malformed);
        }
        padded.copy_within(4..4 + len, 0);
        padded[len..].zeroize();
        padded.truncate(len);
        Ok(padded)
    }
}

fn file_label(purpose: Purpose, scope: Scope, file: &FileContext) -> Result<Label<'static>, Error> {
    if file.scope != scope {
        return Err(Error::ContextMismatch);
    }
    Ok(Label {
        purpose,
        scope,
        subject: *file.file.as_bytes(),
        version: file.object_version,
        bound: file.kind.label(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Writer;

    #[test]
    fn metadata_length_and_padding_must_be_canonical() {
        let mut raw = Writer::default();
        raw.u8(2)
            .bytes(&[1; 16])
            .u64(1)
            .bytes(&[2; 16])
            .u64(1)
            .u8(1);
        let file = FileContext::decode(&mut Reader::new(raw.as_slice())).unwrap();
        let key = MetadataKey {
            scope: file.scope,
            secret: Secret::generate().unwrap(),
        };
        let label = file_label(Purpose::Metadata, file.scope, &file).unwrap();
        let block = |len: u8, last: u8, size: usize| {
            let mut block = vec![0; size];
            block[3] = len;
            block[size - 1] = last;
            let sealed = sealed::seal(key.secret.expose(), &label, &block).unwrap();
            key.open(&file, &sealed).err()
        };
        assert_eq!(block(1, 0, 256), None);
        assert_eq!(block(1, 1, 256), Some(Error::Malformed));
        assert_eq!(block(1, 0, 512), Some(Error::Malformed));
        assert_eq!(block(253, 0, 256), Some(Error::Malformed));
    }
}

#[cfg(test)]
#[path = "h5_metadata_reader.rs"]
mod h5_metadata_reader;
