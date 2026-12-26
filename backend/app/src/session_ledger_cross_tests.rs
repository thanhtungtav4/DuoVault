//! Test chéo hai store chứng minh một sổ phiên duy nhất dùng
//! chung (bundle thiết bị + kho dev cùng clone một
//! [`SessionLedger`]): register/revoke/trần/genesis/poison/
//! đồng thời nhìn thấy ở cả hai phía. Fake data, không bằng
//! chứng G1/AC.

use std::sync::mpsc;
use std::time::Duration;

use duovault_domain::account_audit_log::AccountAuditLogPolicy;
use duovault_domain::account_creation::{
    AccountCreationPolicy, AccountCreationRequest, RecoverySetup, VerifiedAccountEmailOtpAssertion,
    VerifiedVaultGenesisAssertion,
};
use duovault_domain::device_directive::DeviceDirectivePolicy;
use duovault_domain::email_change::EmailIdentityAvailability;
use duovault_domain::ids::{
    AccountCreationOperationId, AccountId, DeviceId, EmailIdentityId, SpaceId,
    VaultBackupOperationId,
};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::lifecycle::DeleteMode;
use duovault_domain::operation_ledger::{AccountOperationLedgerPolicy, OperationIntentFingerprint};
use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
use duovault_domain::vault_backup::VaultBackupPolicy;
use uuid::Uuid;

use crate::auth_scope::{AuthSessionId, AuthenticatedScope, VerifiedSpaceOwnershipAssertion};
use crate::device_registry_bundle::{
    DeviceRegistryBundleError, DeviceRegistryBundleStore, DeviceRegistryBundleStoreLimits,
};
use crate::in_memory_dev_store::{
    DevStoreLimits, InMemoryDevStore, StoreError, fake_space_config_for_test,
};
use crate::session_registry::{SessionLedger, SessionLedgerError};

const T0: i64 = 1_700_000_000;

fn at(offset: i64) -> UnixSeconds {
    UnixSeconds::new(T0 + offset)
}

fn new_session() -> AuthSessionId {
    AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
}

fn scope(account: AccountId, device: DeviceId, session: AuthSessionId) -> AuthenticatedScope {
    AuthenticatedScope::from_server_verification(account, device, session, at(0))
}

struct Pair {
    bundle: DeviceRegistryBundleStore,
    dev: InMemoryDevStore,
    sessions: SessionLedger,
}

fn pair(max_sessions: usize) -> Pair {
    let sessions = SessionLedger::new(max_sessions).unwrap();
    let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
    let bundle = DeviceRegistryBundleStore::new(
        DeviceRegistryBundleStoreLimits {
            max_bundles: 8,
            max_entries_per_bundle: 32,
            max_refs_per_bundle: 64,
            max_operation_refs_per_bundle: 64,
        },
        sessions.clone(),
        grant_ledger.clone(),
    )
    .unwrap();
    let dev = InMemoryDevStore::new(
        DevStoreLimits::new(8, 8, 8).unwrap(),
        sessions.clone(),
        grant_ledger,
    );
    Pair {
        bundle,
        dev,
        sessions,
    }
}

/// Genesis phía bundle, không tự register phiên nào.
fn genesis_bundle(pair: &Pair, account: AccountId, primary: DeviceId) {
    let operation = AccountCreationOperationId::new();
    let email = EmailIdentityId::new();
    let request = AccountCreationRequest {
        operation_id: operation,
        account_id: account,
        email_identity: email,
        device_id: primary,
        backup_operation_id: VaultBackupOperationId::new(),
        availability: EmailIdentityAvailability::Available,
        policy: AccountCreationPolicy {
            max_assertion_window_seconds: 600,
        },
        backup_policy: VaultBackupPolicy {
            max_assertion_window_seconds: 300,
            min_retained_complete: 2,
            max_tracked_snapshots: 6,
            restore_pin_ttl_seconds: 3600,
        },
        audit_policy: AccountAuditLogPolicy {
            max_tracked_entries: 100,
            retention_seconds: 90 * 24 * 60 * 60,
        },
        quota_policy: AccountQuotaLedgerPolicy {
            max_tracked_entries: 1000,
            terminal_retention_seconds: 90 * 24 * 60 * 60,
        },
        operation_ledger_policy: AccountOperationLedgerPolicy {
            max_tracked_entries: 10_000,
        },
        operation_ledger_fingerprint: OperationIntentFingerprint::from_bytes([0x5A; 32]),
        directive_policy: DeviceDirectivePolicy {
            max_tracked_entries: 100,
            terminal_retention_seconds: 90 * 24 * 60 * 60,
            max_assertion_window_seconds: 600,
        },
        now: at(0),
    };
    let otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
        account,
        operation,
        email,
        at(-60),
        at(240),
    );
    let vault = VerifiedVaultGenesisAssertion::from_server_verification(
        account,
        operation,
        primary,
        RecoverySetup::File,
        at(-60),
        at(240),
    );
    assert_eq!(
        pair.bundle
            .create_genesis_registry(request, otp, vault)
            .unwrap()
            .generation(),
        1
    );
}

/// Genesis phía kho dev (bootstrap miễn kiểm phiên).
fn genesis_dev(pair: &Pair, account: AccountId, device: DeviceId) {
    pair.dev
        .insert_account_operation_ledger_genesis(
            &scope(account, device, new_session()),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 10,
            },
            Uuid::new_v4(),
            OperationIntentFingerprint::from_bytes([0x11; 32]),
            at(0),
        )
        .unwrap();
}

fn bundle_live(pair: &Pair, account: AccountId, device: DeviceId, session: AuthSessionId) -> bool {
    pair.bundle
        .generation(account, device, session, at(10))
        .is_ok()
}

fn dev_live(pair: &Pair, account: AccountId, device: DeviceId, session: AuthSessionId) -> bool {
    pair.dev
        .account_operation_ledger_generation(&scope(account, device, session), at(10))
        .is_ok()
}

#[test]
fn register_one_side_live_both_revoke_one_side_dead_both() {
    let pair = pair(16);
    let (account, primary, secondary) = (AccountId::new(), DeviceId::new(), DeviceId::new());
    genesis_bundle(&pair, account, primary);
    genesis_dev(&pair, account, primary);

    // Register phía bundle: thao tác sổ + lời mời phía dev qua.
    let via_bundle = new_session();
    pair.bundle
        .register_session(account, primary, via_bundle, at(-100), at(10_000))
        .unwrap();
    assert!(bundle_live(&pair, account, primary, via_bundle));
    assert!(dev_live(&pair, account, primary, via_bundle));
    let space = SpaceId::new();
    pair.dev
        .insert_space_slot(
            &scope(account, primary, via_bundle),
            VerifiedSpaceOwnershipAssertion::from_server_verification(space, account),
            fake_space_config_for_test(),
            DeleteMode::Recovery24h,
            at(10),
        )
        .unwrap();

    // Register phía dev: bundle generation + with_live qua.
    let via_dev = new_session();
    pair.dev
        .register_session(account, secondary, via_dev, at(-100), at(10_000))
        .unwrap();
    assert!(dev_live(&pair, account, secondary, via_dev));
    assert!(bundle_live(&pair, account, secondary, via_dev));
    pair.bundle
        .with_live_presenter_session(account, secondary, via_dev, at(10), |_, _| ())
        .unwrap();

    // Revoke một phiên phía dev: chết cả phía bundle.
    pair.dev.revoke_session(account, via_bundle).unwrap();
    assert!(!dev_live(&pair, account, primary, via_bundle));
    assert!(!bundle_live(&pair, account, primary, via_bundle));
    assert!(bundle_live(&pair, account, secondary, via_dev));

    // Revoke theo thiết bị phía bundle: chết cả phía dev.
    pair.bundle
        .revoke_sessions_for_device(account, secondary)
        .unwrap();
    assert!(!bundle_live(&pair, account, secondary, via_dev));
    assert!(!dev_live(&pair, account, secondary, via_dev));

    // Revoke-all chéo phía: register dev, revoke-all bundle.
    let third = new_session();
    pair.dev
        .register_session(account, primary, third, at(-100), at(10_000))
        .unwrap();
    assert!(bundle_live(&pair, account, primary, third));
    pair.bundle.revoke_all_sessions(account).unwrap();
    assert!(!bundle_live(&pair, account, primary, third));
    assert!(!dev_live(&pair, account, primary, third));
}

#[test]
fn same_session_id_two_accounts_independent_and_unified_cap() {
    let pair = pair(3);
    let (a, b) = (AccountId::new(), AccountId::new());
    let (dev_a, dev_b) = (DeviceId::new(), DeviceId::new());
    for (account, device) in [(a, dev_a), (b, dev_b)] {
        genesis_bundle(&pair, account, device);
        genesis_dev(&pair, account, device);
    }
    // Cùng session_id hai tài khoản: khóa (account, session).
    let shared = new_session();
    pair.bundle
        .register_session(a, dev_a, shared, at(-100), at(10_000))
        .unwrap();
    pair.dev
        .register_session(b, dev_b, shared, at(-100), at(10_000))
        .unwrap();
    pair.dev.revoke_session(a, shared).unwrap();
    assert!(!bundle_live(&pair, a, dev_a, shared));
    assert!(bundle_live(&pair, b, dev_b, shared));
    assert!(dev_live(&pair, b, dev_b, shared));

    // Trùng session_id chéo phía trong một tài khoản bị chối.
    let dup = new_session();
    pair.bundle
        .register_session(a, dev_a, dup, at(-100), at(10_000))
        .unwrap();
    assert_eq!(
        pair.dev
            .register_session(a, dev_a, dup, at(-100), at(10_000))
            .unwrap_err(),
        StoreError::SessionIdAlreadyUsed
    );

    // Trần hợp nhất 3: nạp lẫn hai phía tới trần (a đã có
    // shared + dup), register tiếp phía nào cũng CapacityFull.
    pair.dev
        .register_session(a, dev_a, new_session(), at(-100), at(10_000))
        .unwrap();
    assert_eq!(
        pair.bundle
            .register_session(a, dev_a, new_session(), at(-100), at(10_000))
            .unwrap_err(),
        DeviceRegistryBundleError::CapacityFull
    );
    assert_eq!(
        pair.dev
            .register_session(a, dev_a, new_session(), at(-100), at(10_000))
            .unwrap_err(),
        StoreError::CapacityFull
    );
    // Trần là theo tài khoản: b vẫn register được.
    pair.dev
        .register_session(b, dev_b, new_session(), at(-100), at(10_000))
        .unwrap();
}

#[test]
fn genesis_second_side_keeps_sessions_existence_gates_hold() {
    let pair = pair(16);
    let (account, primary) = (AccountId::new(), DeviceId::new());

    // Chưa genesis phía nào: register/revoke hai phía NotFound.
    let session = new_session();
    assert_eq!(
        pair.bundle
            .register_session(account, primary, session, at(-100), at(10_000))
            .unwrap_err(),
        DeviceRegistryBundleError::NotFound
    );
    assert_eq!(
        pair.dev
            .register_session(account, primary, session, at(-100), at(10_000))
            .unwrap_err(),
        StoreError::NotFound
    );

    // Genesis dev + register dev; phía bundle chưa genesis vẫn
    // NotFound dù sổ đã có phiên (cổng tồn tại từng phía).
    genesis_dev(&pair, account, primary);
    pair.dev
        .register_session(account, primary, session, at(-100), at(10_000))
        .unwrap();
    assert!(dev_live(&pair, account, primary, session));
    assert_eq!(
        pair.bundle.revoke_session(account, session).unwrap_err(),
        DeviceRegistryBundleError::NotFound
    );
    assert!(dev_live(&pair, account, primary, session));

    // Genesis bundle phía thứ hai không xóa phiên: dùng được
    // ngay phía bundle. Genesis trùng dev không xóa phiên.
    genesis_bundle(&pair, account, primary);
    assert!(bundle_live(&pair, account, primary, session));
    assert!(
        pair.dev
            .insert_account_operation_ledger_genesis(
                &scope(account, primary, session),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: 10,
                },
                Uuid::new_v4(),
                OperationIntentFingerprint::from_bytes([0x22; 32]),
                at(10),
            )
            .is_err()
    );
    assert!(dev_live(&pair, account, primary, session));
    assert!(bundle_live(&pair, account, primary, session));

    // Ngược lại: tài khoản chỉ genesis bundle, register bundle,
    // thao tác lời mời phía dev vẫn mismatch gộp (cổng slot dev
    // trước khóa sổ), genesis dev sau đó phiên sống tiếp.
    let (account2, primary2) = (AccountId::new(), DeviceId::new());
    genesis_bundle(&pair, account2, primary2);
    let session2 = new_session();
    pair.bundle
        .register_session(account2, primary2, session2, at(-100), at(10_000))
        .unwrap();
    assert_eq!(
        pair.dev
            .insert_space_slot(
                &scope(account2, primary2, session2),
                VerifiedSpaceOwnershipAssertion::from_server_verification(
                    SpaceId::new(),
                    account2,
                ), fake_space_config_for_test(), DeleteMode::Recovery24h,
                at(10))
            .unwrap_err(),
        StoreError::ScopeSessionMismatch
    );
    genesis_dev(&pair, account2, primary2);
    assert!(dev_live(&pair, account2, primary2, session2));
}

#[test]
fn session_ledger_poison_fails_closed_both_stores() {
    let pair = pair(16);
    let (account, primary) = (AccountId::new(), DeviceId::new());
    genesis_bundle(&pair, account, primary);
    genesis_dev(&pair, account, primary);
    let session = new_session();
    pair.bundle
        .register_session(account, primary, session, at(-100), at(10_000))
        .unwrap();

    // Panic khi giữ guard sổ: mutex poison, cả hai facade
    // fail-closed Poisoned, không hồi phục.
    let sessions = pair.sessions.clone();
    let joined = std::thread::spawn(move || {
        let _guard = sessions.lock().unwrap();
        panic!("poison session ledger for test");
    })
    .join();
    assert!(joined.is_err());
    assert_eq!(
        pair.sessions.lock().unwrap_err(),
        SessionLedgerError::Poisoned
    );
    assert_eq!(
        pair.bundle
            .generation(account, primary, session, at(10))
            .unwrap_err(),
        DeviceRegistryBundleError::Poisoned
    );
    assert_eq!(
        pair.dev
            .account_operation_ledger_generation(&scope(account, primary, session), at(10))
            .unwrap_err(),
        StoreError::Poisoned
    );
    assert_eq!(
        pair.dev.revoke_session(account, session).unwrap_err(),
        StoreError::Poisoned
    );
    // Cổng tồn tại thắng poison sổ: tài khoản lạ vẫn NotFound.
    assert_eq!(
        pair.bundle
            .generation(AccountId::new(), primary, session, at(10))
            .unwrap_err(),
        DeviceRegistryBundleError::NotFound
    );
}

#[test]
fn revoke_cannot_interleave_with_live_presenter_closure() {
    let pair = pair(16);
    let (account, primary) = (AccountId::new(), DeviceId::new());
    genesis_bundle(&pair, account, primary);
    genesis_dev(&pair, account, primary);
    let session = new_session();
    pair.dev
        .register_session(account, primary, session, at(-100), at(10_000))
        .unwrap();

    // Closure with_live đang chạy (guard sổ giữ suốt): revoke
    // phía dev từ thread khác không hoàn tất được cho tới khi
    // closure thả; sau release phiên chết cả hai phía.
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let bundle = pair.bundle;
    let worker = std::thread::spawn(move || {
        bundle
            .with_live_presenter_session(account, primary, session, at(10), move |_, _| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            })
            .unwrap();
        bundle
    });
    entered_rx.recv().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let dev = pair.dev;
    let revoker = std::thread::spawn(move || {
        dev.revoke_session(account, session).unwrap();
        done_tx.send(()).unwrap();
        dev
    });
    assert!(
        done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "revoke chen ngang closure with_live"
    );
    release_tx.send(()).unwrap();
    let bundle = worker.join().unwrap();
    let dev = revoker.join().unwrap();
    done_rx.recv().unwrap();
    assert!(
        bundle
            .generation(account, primary, session, at(10))
            .is_err()
    );
    assert!(
        dev.account_operation_ledger_generation(&scope(account, primary, session), at(10))
            .is_err()
    );
}

#[test]
fn full_cap_expired_register_one_side_live_both_prune_scoped_per_account() {
    // Trần 2 đầy toàn bản ghi hết hạn: register phía dev tại
    // mốc >= expires thành công (prune kèm register) và phiên
    // mới sống cả phía bundle; ngược lại register phía bundle
    // sống cả phía dev. Prune ở tài khoản A không chạm cùng
    // session_id ở tài khoản B.
    let pair = pair(2);
    let (a, b, c) = (AccountId::new(), AccountId::new(), AccountId::new());
    let (dev_a, dev_b, dev_c) = (DeviceId::new(), DeviceId::new(), DeviceId::new());
    for (account, device) in [(a, dev_a), (b, dev_b), (c, dev_c)] {
        genesis_bundle(&pair, account, device);
        genesis_dev(&pair, account, device);
    }

    // A đầy trần bản ghi hết hạn tại at(100), một bản ghi dùng
    // chung session_id với B; B giữ cùng session_id cửa sổ dài.
    let shared = new_session();
    pair.bundle
        .register_session(a, dev_a, shared, at(0), at(100))
        .unwrap();
    pair.dev
        .register_session(a, dev_a, new_session(), at(0), at(100))
        .unwrap();
    pair.bundle
        .register_session(b, dev_b, shared, at(0), at(10_000))
        .unwrap();
    // Trước expires, A đầy trần cả hai phía.
    assert_eq!(
        pair.dev
            .register_session(a, dev_a, new_session(), at(50), at(1_000))
            .unwrap_err(),
        StoreError::CapacityFull
    );
    // Register phía dev tại mốc == expires: prune A, thành
    // công, sống cả hai phía tại at(110).
    let fresh_a = new_session();
    pair.dev
        .register_session(a, dev_a, fresh_a, at(100), at(1_000))
        .unwrap();
    assert!(pair.bundle.generation(a, dev_a, fresh_a, at(110)).is_ok());
    assert!(
        pair.dev
            .account_operation_ledger_generation(&scope(a, dev_a, fresh_a), at(110))
            .is_ok()
    );
    // Cùng session_id ở B không bị prune theo A: vẫn sống và
    // trùng vẫn chối.
    assert!(pair.bundle.generation(b, dev_b, shared, at(110)).is_ok());
    assert!(
        pair.dev
            .account_operation_ledger_generation(&scope(b, dev_b, shared), at(110))
            .is_ok()
    );
    assert_eq!(
        pair.dev
            .register_session(b, dev_b, shared, at(110), at(1_000))
            .unwrap_err(),
        StoreError::SessionIdAlreadyUsed
    );

    // Ngược lại: C đầy trần hết hạn, register phía bundle tại
    // mốc >= expires thành công, sống cả phía dev.
    pair.dev
        .register_session(c, dev_c, new_session(), at(0), at(100))
        .unwrap();
    pair.bundle
        .register_session(c, dev_c, new_session(), at(0), at(100))
        .unwrap();
    let fresh_c = new_session();
    pair.bundle
        .register_session(c, dev_c, fresh_c, at(100), at(1_000))
        .unwrap();
    assert!(pair.bundle.generation(c, dev_c, fresh_c, at(110)).is_ok());
    assert!(
        pair.dev
            .account_operation_ledger_generation(&scope(c, dev_c, fresh_c), at(110))
            .is_ok()
    );
}

pub(crate) mod join_review;
