//! Định danh ràng buộc vào dữ liệu liên kết. Toàn số không bị từ chối để một
//! trường quên gán không thành một ngữ cảnh hợp lệ.

use crate::Error;
use crate::codec::{Reader, Writer};

macro_rules! id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 16]);

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(concat!(stringify!($name), " { .. }")) }
        }

        impl $name {
            /// # Errors
            /// [`Error::Malformed`] khi mọi byte bằng không.
            pub fn new(bytes: [u8; 16]) -> Result<Self, Error> {
                if bytes == [0; 16] {
                    Err(Error::Malformed)
                } else {
                    Ok(Self(bytes))
                }
            }

            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }
    };
}

id!(
    /// Két hoặc space.
    ContainerId
);
id!(
    /// Một đối tượng mã hóa: bản gốc, bản tối ưu hay ảnh thu nhỏ.
    FileId
);
impl FileId {
    /// # Errors
    /// [`Error::Random`].
    pub fn generate() -> Result<Self, Error> {
        Self::new(crate::random()?)
    }
}

id!(DeviceId);
id!(
    /// Một phiên chuyển két; ID mới cho mỗi lần ghép cặp.
    TransferId
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ContainerKind {
    Vault = 1,
    Space = 2,
}

/// Phạm vi của một khóa: đúng két/space nào, ở epoch nào.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scope {
    kind: ContainerKind,
    id: ContainerId,
    epoch: u64,
}

impl Scope {
    pub(crate) const ENCODED_LEN: usize = 1 + 16 + 8;

    /// # Errors
    /// [`Error::Malformed`] khi `epoch` bằng 0.
    pub fn new(kind: ContainerKind, id: ContainerId, epoch: u64) -> Result<Self, Error> {
        if epoch == 0 {
            return Err(Error::Malformed);
        }
        Ok(Self { kind, id, epoch })
    }

    #[must_use]
    pub const fn kind(&self) -> ContainerKind {
        self.kind
    }

    #[must_use]
    pub const fn id(&self) -> ContainerId {
        self.id
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Cùng két/space, bỏ qua epoch.
    #[must_use]
    pub fn same_container(&self, other: &Self) -> bool {
        self.kind == other.kind && self.id == other.id
    }

    pub(crate) fn encode(&self, out: &mut Writer) {
        out.u8(self.kind as u8)
            .bytes(self.id.as_bytes())
            .u64(self.epoch);
    }

    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self, Error> {
        let kind = match input.u8()? {
            1 => ContainerKind::Vault,
            2 => ContainerKind::Space,
            _ => return Err(Error::Malformed),
        };
        Self::new(kind, ContainerId::new(input.array()?)?, input.u64()?)
    }
}
