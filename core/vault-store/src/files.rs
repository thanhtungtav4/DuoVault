//! Ghi cả tệp một cách nguyên tử, hai bản.

use std::io::{self, Write};

use duovault_vault_crypto::FileId;
use duovault_vault_crypto::file::ReadAt;

use crate::Error;
use crate::disk::{Dir, Disk};

pub(crate) const KEYS: Pair = Pair {
    main: "keys",
    copy: "keys.copy",
    epoch: 1,
};
pub(crate) const CATALOG: Pair = Pair {
    main: "catalog",
    copy: "catalog.copy",
    epoch: 1,
};

/// Bản sao chống lỗi một vùng đĩa: mất danh mục là mất mọi khóa tệp.
#[derive(Clone, Copy)]
pub(crate) struct Pair {
    pub main: &'static str,
    pub copy: &'static str,
    epoch: u64,
}

impl Pair {
    pub(crate) const fn at(self, epoch: u64) -> Self {
        Self { epoch, ..self }
    }

    fn main_name(self) -> String {
        scoped_name(self.epoch, self.main)
    }

    fn copy_name(self) -> String {
        scoped_name(self.epoch, self.copy)
    }

    /// Write both candidate copies durably. The external TrustRecord CAS,
    /// not a rename, is the commit authority.
    pub(crate) fn replace<D: Disk>(&self, disk: &D, bytes: &[u8]) -> Result<(), Error> {
        write(disk, &self.copy_name(), bytes).map_err(Failed::definite)?;
        write(disk, &self.main_name(), bytes).map_err(Failed::reopen)
    }

    /// Bỏ tệp tạm của lần ghi bị ngắt; trong đó có thể có khe chưa từng có hiệu
    /// lực. Không bao giờ được đọc nên luôn xóa được.
    pub(crate) fn clear_partial<D: Disk>(&self, disk: &D) {
        for name in [self.main_name(), self.copy_name()] {
            let _ = disk.remove(Dir::Root, &part_of(&name));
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
        let main = read_all(disk, &self.main_name(), max);
        let copy = read_all(disk, &self.copy_name(), max);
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

/// Epoch one retains the previous layout. New epochs use an unambiguous fixed
/// width filename namespace in each existing directory. No path component or
/// directory supplied by untrusted metadata is used.
pub(crate) fn scoped_name(epoch: u64, name: &str) -> String {
    if epoch == 1 {
        name.to_owned()
    } else {
        format!("@{epoch:016x}-{name}")
    }
}

pub(crate) fn name_in_epoch(epoch: u64, name: &str) -> bool {
    if epoch == 1 {
        !name.starts_with('@')
    } else {
        name.starts_with(&format!("@{epoch:016x}-"))
    }
}

pub(crate) fn key_epochs<D: Disk>(disk: &D) -> Result<Vec<u64>, Error> {
    let mut epochs = Vec::new();
    for (name, _) in disk.list(Dir::Root)? {
        if name == "keys" || name == "keys.copy" {
            epochs.push(1);
        } else if let Some((prefix, leaf)) = name.strip_prefix('@').and_then(|n| n.split_once('-'))
            && prefix.len() == 16
            && matches!(leaf, "keys" | "keys.copy")
            && let Ok(epoch) = u64::from_str_radix(prefix, 16)
            && epoch > 1
            && prefix == format!("{epoch:016x}")
        {
            epochs.push(epoch);
        }
    }
    epochs.sort_unstable();
    epochs.dedup();
    Ok(epochs)
}

/// Parse only the exact canonical epoch prefix. Epoch one has no prefix.
fn epoch_leaf(name: &str) -> Option<(u64, &str)> {
    if let Some(rest) = name.strip_prefix('@') {
        let (prefix, leaf) = rest.split_once('-')?;
        let epoch = u64::from_str_radix(prefix, 16).ok()?;
        if epoch > 1 && prefix == format!("{epoch:016x}") {
            Some((epoch, leaf))
        } else {
            None
        }
    } else {
        Some((1, name))
    }
}

/// Return known vault-generation files, excluding the lock and unknown root
/// files. No namespace can be selected or deleted from an untrusted path.
pub(crate) fn generation_files<D: Disk>(
    disk: &D,
    keep: impl Fn(u64) -> bool,
) -> Result<Vec<(Dir, String)>, Error> {
    let mut files = Vec::new();
    for dir in [Dir::Root, Dir::Objects, Dir::Incoming] {
        for (name, _) in disk.list(dir)? {
            let Some((epoch, leaf)) = epoch_leaf(&name) else {
                continue;
            };
            if keep(epoch)
                && (dir != Dir::Root
                    || matches!(
                        leaf,
                        "keys"
                            | "keys.copy"
                            | "keys.part"
                            | "keys.copy.part"
                            | "catalog"
                            | "catalog.copy"
                            | "catalog.part"
                            | "catalog.copy.part"
                    ))
            {
                files.push((dir, name));
            }
        }
    }
    Ok(files)
}

pub(crate) fn clear_generation<D: Disk>(disk: &D, keep: impl Fn(u64) -> bool) -> Result<(), Error> {
    let files = generation_files(disk, keep)?;
    for (dir, name) in files {
        remove_if_present(disk, dir, &name)?;
    }
    for dir in [Dir::Root, Dir::Objects, Dir::Incoming] {
        disk.sync_dir(dir)?;
    }
    Ok(())
}
