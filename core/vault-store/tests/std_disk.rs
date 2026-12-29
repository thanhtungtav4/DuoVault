//! Hệ tệp thật: khóa thư mục, quyền tệp, và giết tiến trình giữa lúc ghi.
#![allow(clippy::unwrap_used)]
mod support;

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use duovault_vault_crypto::DeviceId;
use duovault_vault_crypto::backup::Backup;
use duovault_vault_crypto::slots::{DeviceWrapKey, RecoveryKey};
use duovault_vault_store::disk::{Dir, Disk, StdDisk};
use duovault_vault_store::{AnchorStore, Error, LockedVault, Progress, Restore, Store};
use support::{ModelDisk, Phone, content, contents, import};

/// Mốc trong tệp bên cạnh, thay cho Keychain.
struct FileAnchors(PathBuf);

impl AnchorStore for FileAnchors {
    fn load(&self) -> Result<Option<Vec<u8>>, Error> {
        match fs::read(&self.0) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn compare_and_swap(&self, expected: Option<&[u8]>, replacement: &[u8]) -> Result<bool, Error> {
        use rustix::fs::{FlockOperation, flock};
        use std::io::Write;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.0.with_extension("lock"))?;
        flock(&lock, FlockOperation::LockExclusive).map_err(std::io::Error::from)?;
        if self.load()?.as_deref() != expected {
            return Ok(false);
        }
        let next = self.0.with_extension("next");
        let mut file = fs::File::create(&next)?;
        file.write_all(replacement)?;
        file.sync_all()?;
        fs::rename(next, &self.0)?;
        fs::File::open(self.0.parent().ok_or(Error::Io)?)?.sync_all()?;
        Ok(true)
    }
}

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("duovault-{name}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn disk(folder: &Path) -> Result<StdDisk, Error> {
    StdDisk::open(folder.join("vault"), || None)
}

fn anchors(folder: &Path) -> FileAnchors {
    FileAnchors(folder.join("anchor"))
}

#[test]
fn a_real_folder_behaves_like_the_model() {
    let folder = Folder::new("real");
    let phone = Phone::new(1);
    let mut store = phone
        .create(disk(&folder.0).unwrap(), anchors(&folder.0))
        .unwrap();
    assert_eq!(disk(&folder.0).err(), Some(Error::InUse));
    let big = content(1, 3_000_000);
    let ids = import(
        &mut store,
        phone.signing(),
        &[("to", &big), ("nhỏ", b"n"), ("bỏ", b"b")],
    )
    .unwrap();
    store.remove(&ids[2..], phone.signing()).unwrap();
    let expected = contents(&store);
    assert_eq!(expected["to"], big);
    drop(store);

    let root = folder.0.join("vault");
    assert_eq!(fs::read_dir(root.join("objects")).unwrap().count(), 2);
    assert_eq!(fs::read_dir(root.join("incoming")).unwrap().count(), 0);
    for entry in fs::read_dir(root.join("objects"))
        .unwrap()
        .chain(fs::read_dir(&root).unwrap())
    {
        let meta = entry.unwrap().metadata().unwrap();
        if meta.is_file() {
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
    }
    let (store, report) = phone
        .open(disk(&folder.0).unwrap(), anchors(&folder.0))
        .unwrap();
    assert_eq!(report, duovault_vault_store::Report::default());
    assert_eq!(contents(&store), expected);
}

/// Người ghi còn sống sau khi lần khôi phục của nó bị bỏ vẫn giữ khóa thư mục.
/// Nếu không, lần khôi phục sau kiểm xong tệp rồi nó mới ghi thêm vào.
#[test]
fn a_leftover_writer_keeps_the_folder_locked() {
    let folder = Folder::new("leftover");
    let phone = Phone::new(1);
    let mut store = phone
        .create(ModelDisk::default(), anchors(&folder.0))
        .unwrap();
    let file = import(&mut store, phone.signing(), &[("a", b"a")]).unwrap()[0];
    let head = store.backup(1, support::NOW).unwrap();
    let backup = Backup::read(&head, support::vault_id()).unwrap();
    let vault = backup.open_with_password(support::PASSWORD, 0).unwrap();

    let restore = Restore::begin(
        disk(&folder.0).unwrap(),
        &vault.manifest,
        &anchors(&folder.0),
    )
    .unwrap();
    let mut writer = restore.receive(&file).unwrap();
    drop(restore);
    assert_eq!(disk(&folder.0).err(), Some(Error::InUse));
    writer.write(b"x").unwrap();
    drop(writer);
    let restore = Restore::begin(
        disk(&folder.0).unwrap(),
        &vault.manifest,
        &anchors(&folder.0),
    )
    .unwrap();
    assert_eq!(restore.progress(&file).unwrap(), Progress::Partial(1));
}

/// Liên kết không do kho tạo ra: không ghi hay đọc xuyên qua nó.
#[test]
fn a_planted_link_is_never_followed() {
    let folder = Folder::new("link");
    let disk = disk(&folder.0).unwrap();
    let victim = folder.0.join("victim");
    fs::write(&victim, b"nguyen").unwrap();
    std::os::unix::fs::symlink(&victim, folder.0.join("vault/incoming/x")).unwrap();
    assert!(disk.append(Dir::Incoming, "x").is_err());
    assert!(disk.open(Dir::Incoming, "x").is_err());
    assert!(disk.create(Dir::Incoming, "x").is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"nguyen");
    let mode = fs::metadata(folder.0.join("vault")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o700);

    // Thư mục con, hoặc cả thư mục két, bị thay bằng liên kết.
    let elsewhere = folder.0.join("elsewhere");
    fs::create_dir_all(elsewhere.join("objects")).unwrap();
    let planted = folder.0.join("planted");
    fs::create_dir(&planted).unwrap();
    std::os::unix::fs::symlink(&elsewhere, planted.join("objects")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, folder.0.join("whole")).unwrap();
    for root in [planted, folder.0.join("whole")] {
        assert_eq!(StdDisk::open(root, || None).err(), Some(Error::Io));
    }
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);

    // Bản sao của một đĩa là cùng một thư mục, nên vẫn chỉ có một chủ.
    let phone = Phone::new(1);
    let store = phone.create(disk.clone(), anchors(&folder.0)).unwrap();
    assert_eq!(
        LockedVault::open(disk.clone(), &anchors(&folder.0), &phone.keys()).err(),
        Some(Error::InUse)
    );
    drop(store);
    LockedVault::open(disk, &anchors(&folder.0), &phone.keys()).unwrap();
}

const CHILD: &str = "DUOVAULT_STORE_TEST_FOLDER";
const DEVICE: [u8; 16] = [1; 16];

/// Không phải bài kiểm: tiến trình con của bài dưới, nhập mãi tới khi bị giết.
#[test]
fn child_process() {
    let Ok(folder) = std::env::var(CHILD) else {
        return;
    };
    let folder = PathBuf::from(folder);
    let wrap = DeviceId::new(DEVICE).unwrap();
    let wrap = DeviceWrapKey::from_hardware(wrap, &fs::read(folder.join("wrap")).unwrap()).unwrap();
    let identity = duovault_vault_crypto::grant::DeviceIdentity::open(
        &fs::read(folder.join("identity")).unwrap(),
        &wrap,
    )
    .unwrap();
    let phone = Phone {
        identity,
        wrap,
        recovery: RecoveryKey::generate().unwrap(),
    };
    let (mut store, _) = phone
        .open(disk(&folder).unwrap(), anchors(&folder))
        .unwrap();
    for turn in 0u8.. {
        let name = format!("{}-{turn}", std::process::id());
        import(
            &mut store,
            phone.signing(),
            &[(&name, &content(turn, 150_000))],
        )
        .unwrap();
        println!("\nđã nhập {name}");
    }
}

/// `SIGKILL` lúc bất kỳ, nhiều lần trên cùng một két: mọi tệp tiến trình con đã
/// báo xong đều còn và đọc được. Không thay được bài cắt điện, vì nhân hệ điều
/// hành vẫn sống; nó kiểm khóa thư mục và đường dọn dẹp trên hệ tệp thật.
#[test]
fn killing_the_process_never_loses_a_reported_import() {
    let folder = Folder::new("kill");
    let phone = Phone::new(1);
    drop(
        phone
            .create(disk(&folder.0).unwrap(), anchors(&folder.0))
            .unwrap(),
    );
    fs::write(folder.0.join("wrap"), phone.wrap.expose_for_hardware()).unwrap();
    fs::write(
        folder.0.join("identity"),
        phone.identity.seal(&phone.wrap).unwrap(),
    )
    .unwrap();

    let mut reported = Vec::new();
    for round in 0..8u64 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["child_process", "--exact", "--nocapture"])
            .env(CHILD, &folder.0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut done = || {
            lines
                .by_ref()
                .map_while(Result::ok)
                .find_map(|line| line.strip_prefix("đã nhập ").map(str::to_owned))
        };
        reported.push(done().unwrap());
        std::thread::sleep(Duration::from_millis(7 * round + 3));
        child.kill().unwrap();
        child.wait().unwrap();
        reported.extend(std::iter::from_fn(done));
    }

    let locked =
        LockedVault::open(disk(&folder.0).unwrap(), &anchors(&folder.0), &phone.keys()).unwrap();
    let key = locked.key_from_device(&phone.wrap).unwrap();
    let (store, report): (Store<_, _>, _) = locked
        .open_with(key, anchors(&folder.0), &phone.keys())
        .unwrap();
    assert!(report.missing.is_empty() && report.damaged.is_empty());
    let found = contents(&store);
    for name in &reported {
        let turn: u8 = name.split('-').next_back().unwrap().parse().unwrap();
        assert_eq!(found[name], content(turn, 150_000), "{name}");
    }
    assert!(reported.len() >= 8);
    // Mỗi lần bị giết nhiều nhất có một tệp đã vào két mà chưa kịp báo.
    assert!(found.len() <= reported.len() + 8);
}
