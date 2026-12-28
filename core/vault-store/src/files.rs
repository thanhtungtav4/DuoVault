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
        write(disk, self.main, bytes).map_err(Failed::reopen)
    }

    /// Sau một lần [`Self::replace`] lỗi rõ ràng, bản chính còn cũ nhưng bản sao
    /// có thể đã mới. Đưa nó về `bytes`; không ghi được, ví dụ hết chỗ, thì bỏ
    /// nó: thiếu bản sao an toàn hơn bản sao của một thay đổi đã báo thất bại.
    /// Trả về hai bản có giống nhau không; lỗi nghĩa là bản sao có thể vẫn mới.
    pub(crate) fn revert_copy<D: Disk>(&self, disk: &D, bytes: &[u8]) -> Result<bool, Error> {
        if write(disk, self.copy, bytes).is_ok() {
            return Ok(true);
        }
        remove_if_present(disk, Dir::Root, self.copy)?;
        disk.sync_dir(Dir::Root)?;
        Ok(false)
    }

    /// Lần ghi đầu, khi chưa có bản nào. Bản chính trước: nếu lỗi thì chắc chắn
    /// chưa có gì, không để lại một bản sao trông như két đã tạo xong. Trả về
    /// bản sao đã ghi được chưa.
    pub(crate) fn establish<D: Disk>(&self, disk: &D, bytes: &[u8]) -> Result<bool, Error> {
        write(disk, self.main, bytes).map_err(Failed::reopen)?;
        Ok(write(disk, self.copy, bytes).is_ok())
    }

    /// Bỏ tệp tạm của lần ghi bị ngắt; trong đó có thể có khe chưa từng có hiệu
    /// lực. Không bao giờ được đọc nên luôn xóa được.
    pub(crate) fn clear_partial<D: Disk>(&self, disk: &D) {
        for name in [self.main, self.copy] {
            let _ = disk.remove(Dir::Root, &part_of(name));
        }
    }

    /// Thử bản chính rồi bản sao. Trả kèm việc hai bản có giống nhau không và
    /// bản dùng được có phải bản chính không. Một bản không đọc được thì vẫn dùng
    /// bản kia; [`Error::Io`] thắng mọi lỗi khác, vì chưa đọc được thì chưa thể
    /// nói là hỏng.
    pub(crate) fn read<D: Disk, T>(
        &self,
        disk: &D,
        max: usize,
        parse: impl Fn(&[u8]) -> Result<T, Error>,
    ) -> Result<Loaded<T>, Error> {
        let main = read_all(disk, self.main, max);
        let copy = read_all(disk, self.copy, max);
        let same = main.is_ok() && main == copy;
        let mut failure = None;
        for (from_main, read) in [(true, main), (false, copy)] {
            let parsed = match read {
                Ok(None) => continue,
                Ok(Some(bytes)) => parse(&bytes).map(|value| (value, bytes)),
                Err(error) => Err(error),
            };
            match parsed {
                Ok((value, bytes)) => {
                    return Ok(Loaded {
                        value,
                        bytes,
                        from_main,
                        same,
                    });
                }
                Err(Error::Io) => failure = Some(Error::Io),
                Err(error) => failure = failure.or(Some(error)),
            }
        }
        Err(failure.unwrap_or(Error::NotFound))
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

    /// Đã gọi đổi tên thì đĩa có thể giữ bản cũ hoặc bản mới.
    fn reopen(self) -> Error {
        match self {
            Self::Before(error) => error,
            Self::Unknown(_) => Error::ReopenRequired,
        }
    }
}

fn part_of(name: &str) -> String {
    format!("{name}.part")
}

fn write<D: Disk>(disk: &D, name: &str, bytes: &[u8]) -> Result<(), Failed> {
    let part = part_of(name);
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
fn read_all<D: Disk>(disk: &D, name: &str, max: usize) -> Result<Option<Vec<u8>>, Error> {
    let file = match disk.open(Dir::Root, name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let Some(len) = usize::try_from(file.len().map_err(|_| Error::Io)?)
        .ok()
        .filter(|len| *len <= max)
    else {
        return Ok(None);
    };
    let mut bytes = vec![0; len];
    file.read_exact_at(0, &mut bytes).map_err(|_| Error::Io)?;
    Ok(Some(bytes))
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

/// Tên của tệp đang được đưa xuống đĩa bền. Không bao giờ được nối tiếp: nếu
/// `sync` lỗi, hoặc app chết giữa chừng, thì không biết phần nào đã mất.
pub(crate) fn syncing_name(file: &FileId) -> String {
    object_name(file) + ".sync"
}
