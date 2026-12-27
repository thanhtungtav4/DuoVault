//! Ghi cả tệp một cách nguyên tử, hai bản.

use std::io::{self, Write};

use duovault_vault_crypto::FileId;
use duovault_vault_crypto::file::ReadAt;

use crate::Error;
use crate::disk::{Dir, Disk};

pub(crate) const KEYS: Pair = Pair {
    main: "keys",
    copy: "keys.copy",
};
pub(crate) const CATALOG: Pair = Pair {
    main: "catalog",
    copy: "catalog.copy",
};

/// Bản sao chống lỗi một vùng đĩa: mất danh mục là mất mọi khóa tệp.
#[derive(Clone, Copy)]
pub(crate) struct Pair {
    pub main: &'static str,
    pub copy: &'static str,
}

impl Pair {
    /// Bản sao trước, bản chính sau: `Ok` nghĩa là cả hai đều mới. Điểm cam kết
    /// là lần đổi tên bản chính.
    pub(crate) fn replace<D: Disk>(&self, disk: &D, bytes: &[u8]) -> Result<(), Error> {
        write(disk, self.copy, bytes).map_err(Failed::definite)?;
        write(disk, self.main, bytes).map_err(|failed| match failed {
            Failed::Before(error) => error,
            // Đã gọi đổi tên: đĩa có thể giữ bản cũ hoặc bản mới.
            Failed::Unknown(_) => Error::ReopenRequired,
        })
    }

    /// Thử bản chính rồi bản sao. Trả kèm việc hai bản có giống nhau không và
    /// bản dùng được có phải bản chính không.
    pub(crate) fn read<D: Disk, T>(
        &self,
        disk: &D,
        max: usize,
        parse: impl Fn(&[u8]) -> Result<T, Error>,
    ) -> Result<Loaded<T>, Error> {
        let main = read_all(disk, Dir::Root, self.main, max)?;
        let copy = read_all(disk, Dir::Root, self.copy, max)?;
        let same = main == copy;
        let first = main.map(|bytes| parse(&bytes).map(|value| (value, bytes)));
        if let Some(Ok((value, bytes))) = first {
            return Ok(Loaded {
                value,
                bytes,
                from_main: true,
                same,
            });
        }
        let second = copy.map(|bytes| parse(&bytes).map(|value| (value, bytes)));
        match (first, second) {
            (_, Some(Ok((value, bytes)))) => Ok(Loaded {
                value,
                bytes,
                from_main: false,
                same,
            }),
            (Some(Err(error)), _) | (None, Some(Err(error))) => Err(error),
            _ => Err(Error::NotFound),
        }
    }

    pub(crate) fn exists<D: Disk>(&self, disk: &D) -> Result<bool, Error> {
        Ok(disk
            .list(Dir::Root)?
            .iter()
            .any(|(name, _)| name == self.main || name == self.copy))
    }
}

pub(crate) struct Loaded<T> {
    pub value: T,
    pub bytes: Vec<u8>,
    pub from_main: bool,
    pub same: bool,
}

enum Failed {
    Before(Error),
    Unknown(Error),
}

impl Failed {
    fn definite(self) -> Error {
        match self {
            Self::Before(error) | Self::Unknown(error) => error,
        }
    }
}

fn write<D: Disk>(disk: &D, name: &str, bytes: &[u8]) -> Result<(), Failed> {
    let part = format!("{name}.part");
    let staged = remove_if_present(disk, Dir::Root, &part).and_then(|()| {
        let mut file = disk.create(Dir::Root, &part)?;
        file.write_all(bytes)?;
        disk.sync(&mut file)
    });
    if let Err(error) = staged {
        let _ = disk.remove(Dir::Root, &part);
        return Err(Failed::Before(error.into()));
    }
    disk.rename((Dir::Root, &part), (Dir::Root, name))
        .and_then(|()| disk.sync_dir(Dir::Root))
        .map_err(|error| Failed::Unknown(error.into()))
}

pub(crate) fn remove_if_present<D: Disk>(disk: &D, dir: Dir, name: &str) -> io::Result<()> {
    match disk.remove(dir, name) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// `None` khi không có tệp, hoặc tệp dài quá mức có thể đúng.
fn read_all<D: Disk>(disk: &D, dir: Dir, name: &str, max: usize) -> Result<Option<Vec<u8>>, Error> {
    let file = match disk.open(dir, name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let Some(len) = usize::try_from(file.len()?).ok().filter(|len| *len <= max) else {
        return Ok(None);
    };
    let mut bytes = vec![0; len];
    // Vùng đĩa hỏng làm việc đọc lỗi; bản kia có thể vẫn lành.
    Ok(file.read_exact_at(0, &mut bytes).is_ok().then_some(bytes))
}

pub(crate) fn object_name(file: &FileId) -> String {
    use std::fmt::Write as _;
    file.as_bytes()
        .iter()
        .fold(String::with_capacity(32), |mut name, byte| {
            let _ = write!(name, "{byte:02x}");
            name
        })
}

pub(crate) fn part_name(file: &FileId) -> String {
    object_name(file) + ".part"
}
