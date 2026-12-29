//! Cắt điện hoặc làm hỏng **từng** thao tác đĩa của mỗi việc, rồi mở lại két.
//!
//! Điều phải đúng ở mọi điểm: két là đúng trạng thái trước hoặc đúng trạng thái
//! sau, không có gì ở giữa; đã báo `Ok` thì là trạng thái sau.
#![allow(clippy::unwrap_used)]
mod support;

use std::collections::BTreeMap;

use duovault_vault_crypto::slots::PasswordCost;
use duovault_vault_store::disk::Dir;
use duovault_vault_store::{Error, LockedVault, Store};
use support::{Fault, ModelAnchors, ModelDisk, PASSWORD, Phone, Survives, content, import};

type Vault = Store<ModelDisk, ModelAnchors>;
type Contents = BTreeMap<String, Vec<u8>>;

const SURVIVALS: [Survives; 5] = [
    Survives::Nothing,
    Survives::Everything,
    Survives::Some(1),
    Survives::Some(2),
    Survives::Some(3),
];

struct Base {
    phone: Phone,
    disk: ModelDisk,
    anchors: ModelAnchors,
}

impl Base {
    fn new() -> Self {
        let phone = Phone::new(1);
        let disk = ModelDisk::default();
        let anchors = ModelAnchors::new(&disk);
        let mut store = phone.create(disk.clone(), anchors.clone()).unwrap();
        let (a, b) = (content(1, 70_000), content(2, 10));
        import(&mut store, phone.signing(), &[("a.jpg", &a), ("b.jpg", &b)]).unwrap();
        Self {
            phone,
            disk,
            anchors,
        }
    }

    fn fork(&self) -> (ModelDisk, ModelAnchors) {
        let disk = self.disk.fork();
        let anchors = self.anchors.on(&disk);
        (disk, anchors)
    }

    /// Mở lại sau sự cố và kiểm mọi bất biến không phụ thuộc kịch bản.
    fn reopen(&self, disk: &ModelDisk, anchors: &ModelAnchors, at: &str) -> Contents {
        let anchors = anchors.on(disk);
        let (store, report) = self
            .phone
            .open(disk.clone(), anchors.clone())
            .unwrap_or_else(|error| panic!("{at}: {error}"));
        assert!(report.missing.is_empty(), "{at}: {report:?}");
        assert!(report.damaged.is_empty(), "{at}: {report:?}");
        let found = support::contents(&store);
        assert_eq!(disk.names(Dir::Incoming), [""; 0], "{at}");
        assert_eq!(disk.names(Dir::Objects).len(), found.len(), "{at}");
        drop(store);

        // Mở lần hai không còn gì phải sửa, và két vẫn dùng tiếp được.
        let (mut store, report) = self.phone.open(disk.clone(), anchors.clone()).unwrap();
        assert_eq!(report, duovault_vault_store::Report::default(), "{at}");
        import(&mut store, self.phone.signing(), &[("sau.jpg", b"x")]).unwrap();
        drop(store);
        let (store, _) = self.phone.open(disk.clone(), anchors).unwrap();
        assert_eq!(store.files().len(), found.len() + 1, "{at}");
        found
    }

    /// Chạy `work` với từng loại sự cố ở từng bước.
    fn torture(&self, work: impl Fn(&Phone, &mut Vault) -> Result<(), Error> + Sync) {
        let (disk, anchors) = self.fork();
        let (mut store, _) = self.phone.open(disk.clone(), anchors.clone()).unwrap();
        let before = support::contents(&store);
        work(&self.phone, &mut store).unwrap();
        let after = support::contents(&store);
        assert_ne!(before, after);
        let faults = [
            Fault::Crash,
            Fault::Fails,
            Fault::LiesAboutFailing,
            Fault::Full,
        ];
        let (work, before, after) = (&work, &before, &after);
        std::thread::scope(|scope| {
            for fault in faults {
                scope.spawn(move || {
                    let mut step = 0;
                    while self.strike(step, fault, work, before, after) {
                        step += 1;
                    }
                    assert!(step > 8, "{fault:?} chỉ chạm {step} bước");
                });
            }
        });
    }

    /// Trả `false` khi việc đã xong trước khi tới bước này.
    fn strike(
        &self,
        step: u64,
        fault: Fault,
        work: &impl Fn(&Phone, &mut Vault) -> Result<(), Error>,
        before: &Contents,
        after: &Contents,
    ) -> bool {
        let at = format!("{fault:?} ở bước {step}");
        let (disk, anchors) = self.fork();
        let (mut store, _) = self.phone.open(disk.clone(), anchors.clone()).unwrap();
        disk.inject(step, fault);
        let result = work(&self.phone, &mut store);
        if !disk.fired() {
            result.unwrap();
            return false;
        }

        for survives in SURVIVALS {
            let at = format!("{at}, còn lại {survives:?}");
            let found = self.reopen(&disk.after_power_loss(survives), &anchors, &at);
            match result {
                Ok(()) => assert_eq!(&found, after, "{at}: đã báo xong"),
                Err(_) if fault == Fault::Crash => {
                    assert!(&found == before || &found == after, "{at}");
                }
                Err(Error::ReopenRequired) => {
                    assert!(&found == before || &found == after, "{at}");
                }
                Err(_) => assert_eq!(&found, before, "{at}: đã báo thất bại"),
            }
        }

        if fault != Fault::Crash {
            // App không tắt: lỗi rõ ràng thì làm lại ngay trên két đang mở được.
            disk.heal();
            match result {
                Err(Error::ReopenRequired) => {
                    assert_eq!(work(&self.phone, &mut store), Err(Error::ReopenRequired));
                }
                Err(error) => {
                    if fault == Fault::Full {
                        assert_eq!(error, Error::StorageFull, "{at}");
                    }
                    assert_eq!(&support::contents(&store), before, "{at}");
                    work(&self.phone, &mut store).unwrap();
                    assert_eq!(&support::contents(&store), after, "{at}");
                }
                Ok(()) => assert_eq!(&support::contents(&store), after, "{at}"),
            }
            drop(store);
            self.reopen(&disk, &anchors, &at);
        }
        true
    }
}

fn find(store: &Vault, name: &str) -> duovault_vault_crypto::FileId {
    let mut files = store.files().iter().map(|entry| entry.file.file);
    files
        .find(|file| store.metadata(file).unwrap().as_slice() == name.as_bytes())
        .unwrap()
}

#[test]
fn importing_a_pair_is_all_or_nothing() {
    let (big, small) = (content(3, 200_000), content(4, 900));
    Base::new().torture(|phone, store| {
        import(
            store,
            phone.signing(),
            &[("c.mov", &big), ("c-nhỏ.jpg", &small)],
        )
        .map(drop)
    });
}

#[test]
fn removing_is_all_or_nothing() {
    Base::new().torture(|phone, store| {
        let file = find(store, "a.jpg");
        store.remove(&[file], phone.signing()).map(|_| ())
    });
}

#[test]
fn renaming_is_all_or_nothing() {
    Base::new().torture(|phone, store| {
        let file = find(store, "a.jpg");
        store
            .set_metadata(&file, "a2.jpg".as_bytes(), phone.signing())
            .map(|_| ())
    });
}

/// Nhiều thay đổi liên tiếp: mốc và bản sao phải theo kịp giữa các bước.
#[test]
fn a_run_of_changes_stops_at_a_whole_change() {
    let base = Base::new();
    let work = |phone: &Phone, store: &mut Vault, done: &mut usize| {
        for name in ["1", "2", "3"] {
            import(store, phone.signing(), &[(name, name.as_bytes())])?;
            *done += 1;
        }
        Ok::<_, Error>(())
    };
    let run = |step, fault| {
        let (disk, anchors) = base.fork();
        let (mut store, _) = base.phone.open(disk.clone(), anchors.clone()).unwrap();
        let mut done = 0;
        disk.inject(step, fault);
        let result = work(&base.phone, &mut store, &mut done);
        (disk, anchors, done, result)
    };
    for fault in [Fault::Crash, Fault::Fails, Fault::LiesAboutFailing] {
        for step in 0.. {
            let (disk, anchors, done, result) = run(step, fault);
            if !disk.fired() {
                assert!(step > 30);
                break;
            }
            for survives in SURVIVALS {
                let at = format!("{fault:?} {step} {survives:?}");
                let found = base.reopen(&disk.after_power_loss(survives), &anchors, &at);
                let count = found.len() - 2;
                // Không mất lần nhập nào đã báo xong, và hơn nhiều nhất một lần.
                let slack = usize::from(result.is_err());
                assert!((done..=done + slack).contains(&count), "{at}");
                let names: Vec<_> = found.keys().filter(|n| n.len() == 1).collect();
                assert_eq!(names, ["1", "2", "3"][..count].iter().collect::<Vec<_>>());
            }
        }
    }
}

/// Lúc nào cũng có đúng một mật khẩu mở được két, và báo xong thì là cái mới.
#[test]
fn a_password_change_never_locks_the_owner_out() {
    let base = Base::new();
    for fault in [Fault::Crash, Fault::Fails, Fault::LiesAboutFailing] {
        for step in 0.. {
            let (disk, anchors) = base.fork();
            let (mut store, _) = base.phone.open(disk.clone(), anchors.clone()).unwrap();
            disk.inject(step, fault);
            let result = store.set_password("mới", PasswordCost::MINIMUM);
            if !disk.fired() {
                assert!(step > 8);
                break;
            }
            for survives in [Survives::Nothing, Survives::Everything, Survives::Some(5)] {
                let disk = disk.after_power_loss(survives);
                let anchors = anchors.on(&disk);
                let locked = LockedVault::open(disk, &anchors, &base.phone.keys()).unwrap();
                let old = locked.key_from_password(PASSWORD).is_ok();
                let new = locked.key_from_password("mới").is_ok();
                assert_ne!(old, new, "{fault:?} {step} {survives:?}");
                match result {
                    Ok(()) => assert!(new),
                    Err(Error::ReopenRequired) => {}
                    Err(_) if fault == Fault::Crash => {}
                    Err(_) => assert!(old),
                }
            }
        }
    }
}

/// Tạo két bị ngắt: hoặc chưa có két và tạo lại được, hoặc có két rỗng dùng được.
#[test]
fn an_interrupted_creation_can_be_repeated() {
    let phone = Phone::new(1);
    for fault in [Fault::Crash, Fault::Fails, Fault::LiesAboutFailing] {
        for step in 0.. {
            let disk = ModelDisk::default();
            let anchors = ModelAnchors::new(&disk);
            disk.inject(step, fault);
            let result = phone.create(disk.clone(), anchors.clone()).map(drop);
            if !disk.fired() {
                assert!(step > 15);
                break;
            }
            for survives in [Survives::Nothing, Survives::Everything, Survives::Some(7)] {
                let disk = disk.after_power_loss(survives);
                let anchors = anchors.on(&disk);
                match phone.open(disk.clone(), anchors.clone()) {
                    Ok((mut store, _)) => {
                        assert!(store.files().is_empty());
                        if result.is_ok() {
                            assert!(store.is_anchored() && store.is_settled());
                        } else if !store.is_anchored() {
                            // A complete disk candidate before initial CAS is not
                            // automatically trusted and cannot mutate or export.
                            assert_eq!(store.adopt(phone.signing()), Err(Error::Unanchored));
                            assert_eq!(store.source().err(), Some(Error::Unanchored));
                        }
                    }
                    Err(error) => {
                        assert_eq!(error, Error::NoVault, "{fault:?} {step} {survives:?}");
                        assert!(result.is_err());
                        phone.create(disk, anchors).unwrap();
                    }
                }
            }
        }
    }
}

/// Bản sao được ghi trước bản chính. Đã báo thất bại mà sau đó bản chính không đọc
/// được, thì bản sao không được kể chuyện của thay đổi đã thất bại.
#[test]
fn a_failed_change_never_survives_in_the_copy() {
    let base = Base::new();
    let mut checked = 0;
    for fault in [
        Fault::Fails,
        Fault::LiesAboutFailing,
        Fault::Full,
        Fault::Stuck,
    ] {
        for step in 0.. {
            let (disk, anchors) = base.fork();
            let (mut store, _) = base.phone.open(disk.clone(), anchors.clone()).unwrap();
            let before = support::contents(&store);
            disk.inject(step, fault);
            let result = import(&mut store, base.phone.signing(), &[("c", b"c")]);
            if !disk.fired() {
                break;
            }
            if result.is_ok() || matches!(result, Err(Error::ReopenRequired)) {
                continue;
            }
            for survives in SURVIVALS {
                let at = format!("{fault:?} {step} {survives:?}");
                let disk = disk.after_power_loss(survives);
                disk.lock(Dir::Root, "catalog");
                match base.phone.open(disk.clone(), anchors.on(&disk)) {
                    // Bản sao bị bỏ: chưa mở được, chứ không mở nhầm.
                    Err(error) => assert_eq!(error, Error::Io, "{at}"),
                    Ok((store, report)) => {
                        // Đĩa hỏng hẳn thì không lùi được, nhưng ảnh phải còn.
                        assert!(report.missing.is_empty(), "{at}: {report:?}");
                        if fault != Fault::Stuck {
                            assert_eq!(support::contents(&store), before, "{at}");
                        }
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 20, "{checked}");
}

#[test]
fn a_failed_password_change_never_survives_in_the_copy() {
    let base = Base::new();
    for fault in [Fault::Fails, Fault::LiesAboutFailing, Fault::Full] {
        for step in 0.. {
            let (disk, anchors) = base.fork();
            let (mut store, _) = base.phone.open(disk.clone(), anchors.clone()).unwrap();
            disk.inject(step, fault);
            let result = store.set_password("mới", PasswordCost::MINIMUM);
            if !disk.fired() {
                break;
            }
            if result.is_ok() || result == Err(Error::ReopenRequired) {
                continue;
            }
            let disk = disk.after_power_loss(Survives::Nothing);
            disk.lock(Dir::Root, "keys");
            let anchors = anchors.on(&disk);
            match LockedVault::open(disk, &anchors, &base.phone.keys()) {
                Err(error) => assert_eq!(error, Error::Io, "{fault:?} {step}"),
                Ok(locked) => {
                    assert!(
                        locked.key_from_password(PASSWORD).is_ok(),
                        "{fault:?} {step}"
                    );
                    assert!(locked.key_from_password("mới").is_err(), "{fault:?} {step}");
                }
            }
        }
    }
}
