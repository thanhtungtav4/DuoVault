//! Real disposable PG17 registry persistence. OTP proof simulated in domain;
//! app HTTP/OTP integration is exercised separately, not claimed by this test.
use super::{
    otp_write::{random_tag, seed_login_account_at},
    *,
};
use duovault_domain::{
    device_registry::{
        ExpectedDeviceBinding, PendingDeviceBinding, VerifiedPendingDeviceRequestAssertion,
    },
    ids::{DeviceId, OtpChallengeId, OtpVerificationAttemptId, PendingDeviceEnrollmentId},
    otp_passkey_defence::{
        AccountOtpDefence, OtpPurpose, OtpRecordOutcome, OtpVerificationOutcome,
    },
    sensitive_action::GrantSessionBinding,
};
use duovault_postgres::{FixtureCandidateStatus, FixturePendingResult};

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "requires disposable PG17")]
async fn device_registry_pending_current_otp_session_and_exact_retry() {
    let store = store().await;
    let mut conn = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    let (a, email) = seed_login_account_at(&store, 100, now).await;
    let primary: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(a.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let primary = DeviceId::from_uuid(primary).unwrap();
    let t = UnixSeconds::new(now);
    let mut otp = AccountOtpDefence::genesis(a, t);
    let challenge = OtpChallengeId::new();
    let attempt = OtpVerificationAttemptId::new();
    let _ = otp.issue(challenge, OtpPurpose::SignIn, email, t);
    let _ = otp.begin_verification(challenge, attempt, OtpPurpose::SignIn, email, t);
    let OtpRecordOutcome::Verified { assertion, .. } =
        otp.record_outcome(challenge, attempt, OtpVerificationOutcome::CodeMatched, t)
    else {
        panic!("fixture OTP proof")
    };
    let mut tx = store.begin().await.unwrap();
    let session = tx
        .create_otp_session(assertion, random_tag(), 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let candidate = DeviceId::new();
    assert_ne!(candidate, session.device_id());
    let pending = PendingDeviceEnrollmentId::new();
    let bind = PendingDeviceBinding {
        fingerprint_digest: [1; 32],
        platform_digest: [2; 32],
        digest_version: 1,
    };
    let request = || {
        let at = super::now();
        VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
            a,
            pending,
            candidate,
            bind,
            UnixSeconds::new(at),
            UnixSeconds::new(at + 60),
            GrantSessionBinding::from_server_session(session.session_id()).unwrap(),
        )
    };
    let expected = |generation| ExpectedDeviceBinding {
        account_id: a,
        generation,
        primary_device_id: primary,
    };
    assert!(
        store
            .begin_fake_device_pending(expected(1), Uuid::new_v4(), request())
            .await
            .is_err()
    );
    assert_eq!(
        store
            .begin_fake_device_pending(expected(1), session.session_id(), request())
            .await
            .unwrap(),
        FixturePendingResult::Created
    );
    assert_eq!(
        store
            .begin_fake_device_pending(expected(2), session.session_id(), request())
            .await
            .unwrap(),
        FixturePendingResult::AlreadyPending
    );
    assert_eq!(
        store
            .fake_candidate_status(expected(2), session.session_id(), candidate)
            .await
            .unwrap(),
        FixtureCandidateStatus::Pending
    );
    // Foreign session and another device ID cannot read the candidate slot.
    let (foreign, _) = seed_login_account_at(&store, 100, now).await;
    let foreign_primary: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(foreign.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let foreign_expected = ExpectedDeviceBinding {
        account_id: foreign,
        generation: 1,
        primary_device_id: DeviceId::from_uuid(foreign_primary).unwrap(),
    };
    assert!(
        store
            .fake_candidate_status(foreign_expected, session.session_id(), candidate)
            .await
            .is_err()
    );
    assert!(
        store
            .fake_candidate_status(expected(2), session.session_id(), primary)
            .await
            .is_err()
    );
    let (generation,count,notifications):(i64,i64,i64)=sqlx::query_as("SELECT generation,(SELECT count(*) FROM app.account_pending_device_begin_refs WHERE account_id=$1),(SELECT count(*) FROM app.notification_deliveries WHERE recipient_account_id=$1 AND source_kind='pending_device' AND variant_kind='pending_begun') FROM app.account_device_registries WHERE account_id=$1").bind(a.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!((generation, count, notifications), (2, 1, 2));
    let trusted: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM app.account_devices WHERE account_id=$1 AND device_id=$2)",
    )
    .bind(a.as_uuid())
    .bind(candidate.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert!(!trusted, "OTP/pending candidate not yet trusted");
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "requires disposable PG17")]
async fn device_registry_approval_bound_sessions_and_atomic_revoke() {
    use duovault_domain::{
        device_registry::VerifiedPrimaryDeviceApprovalAssertion,
        ids::{DeviceOperationId, SensitiveOperationId},
        sensitive_action::{ReauthenticationMethod, SensitiveAction, VerifiedReauthentication},
    };
    use duovault_postgres::{
        FixtureDeviceMutation, FixtureVerifiedDevice, fixture_device_grant_binding,
    };
    let store = store().await;
    let mut conn = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    let (a, email) = seed_login_account_at(&store, 100, now).await;
    let primary: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(a.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let primary = DeviceId::from_uuid(primary).unwrap();
    let t = UnixSeconds::new(now);
    let issue = || {
        let mut otp = AccountOtpDefence::genesis(a, t);
        let challenge = OtpChallengeId::new();
        let attempt = OtpVerificationAttemptId::new();
        let _ = otp.issue(challenge, OtpPurpose::SignIn, email, t);
        let _ = otp.begin_verification(challenge, attempt, OtpPurpose::SignIn, email, t);
        let OtpRecordOutcome::Verified { assertion, .. } =
            otp.record_outcome(challenge, attempt, OtpVerificationOutcome::CodeMatched, t)
        else {
            panic!("fixture OTP proof");
        };
        assertion
    };
    let primary_tag = random_tag();
    let candidate_tag = random_tag();
    let candidate2_tag = random_tag();
    let unrelated_tag = random_tag();
    let mut tx = store.begin().await.unwrap();
    let primary_session = tx
        .create_otp_session(issue(), primary_tag, 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = store.begin().await.unwrap();
    let candidate_session = tx
        .create_otp_session(issue(), candidate_tag, 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = store.begin().await.unwrap();
    let candidate2_session = tx
        .create_otp_session(issue(), candidate2_tag, 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = store.begin().await.unwrap();
    let unrelated_session = tx
        .create_otp_session(issue(), unrelated_tag, 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let candidate = DeviceId::new();
    assert_ne!(candidate, candidate_session.device_id());
    let pending = PendingDeviceEnrollmentId::new();
    let bind = PendingDeviceBinding {
        fingerprint_digest: [1; 32],
        platform_digest: [2; 32],
        digest_version: 1,
    };
    let expected = |generation| ExpectedDeviceBinding {
        account_id: a,
        generation,
        primary_device_id: primary,
    };
    let actor = |generation| FixtureVerifiedDevice {
        expected: expected(generation),
        session_id: primary_session.session_id(),
        device_id: primary,
    };
    let candidate_actor = |generation| FixtureVerifiedDevice {
        expected: expected(generation),
        session_id: candidate_session.session_id(),
        device_id: candidate,
    };
    let candidate_actor2 = |generation| FixtureVerifiedDevice {
        expected: expected(generation),
        session_id: candidate2_session.session_id(),
        device_id: candidate,
    };
    assert_ne!(primary_session.device_id(), primary);
    assert!(
        store.list_fake_devices(actor(1)).await.is_err(),
        "OTP without binding must refuse"
    );
    store.bind_fake_verified_device(actor(1)).await.unwrap();
    assert_eq!(store.list_fake_devices(actor(1)).await.unwrap().len(), 1);
    let bound_session_begin =
        VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
            a,
            PendingDeviceEnrollmentId::new(),
            DeviceId::new(),
            bind,
            t,
            UnixSeconds::new(now + 60),
            GrantSessionBinding::from_server_session(primary_session.session_id()).unwrap(),
        );
    assert!(
        store
            .begin_fake_device_pending(
                expected(1),
                primary_session.session_id(),
                bound_session_begin
            )
            .await
            .is_err(),
        "an already bound session cannot enroll another device"
    );
    assert_eq!(store.list_fake_devices(actor(1)).await.unwrap().len(), 1);
    let begin = VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
        a,
        pending,
        candidate,
        bind,
        t,
        UnixSeconds::new(now + 60),
        GrantSessionBinding::from_server_session(candidate_session.session_id()).unwrap(),
    );
    assert_eq!(
        store
            .begin_fake_device_pending(expected(1), candidate_session.session_id(), begin)
            .await
            .unwrap(),
        FixturePendingResult::Created
    );
    assert!(
        store
            .bind_fake_verified_device(candidate_actor(2))
            .await
            .is_err(),
        "pending isn't trusted"
    );
    let approval = DeviceOperationId::new();
    let approval_assertion = || {
        let at = super::now();
        VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
            a,
            approval,
            primary,
            candidate,
            pending,
            bind,
            UnixSeconds::new(at),
            UnixSeconds::new(at + 60),
            GrantSessionBinding::from_server_session(primary_session.session_id()).unwrap(),
        )
    };
    let reauth = |actor: FixtureVerifiedDevice, op: DeviceOperationId, target: DeviceId, enroll| {
        let at = super::now();
        VerifiedReauthentication::from_server_verification_with_binding_and_session(
            a,
            Some(actor.device_id),
            SensitiveOperationId::from_uuid(op.as_uuid()).unwrap(),
            if enroll {
                SensitiveAction::AddDevice { new_device: target }
            } else {
                SensitiveAction::RevokeDevice {
                    target_device: target,
                }
            },
            ReauthenticationMethod::VaultPassword,
            UnixSeconds::new(at),
            UnixSeconds::new(at + 60),
            fixture_device_grant_binding(actor, op, target, enroll),
            GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
        )
    };
    assert!(
        store
            .approve_fake_device(
                actor(2),
                unrelated_session.session_id(),
                candidate,
                approval,
                approval_assertion(),
                reauth(actor(2), approval, candidate, true)
            )
            .await
            .is_err()
    );
    // Two actual pool transactions race using the same generation. Before
    // approval target isn't enrolled; afterward the stale generation loses.
    let losing_revoke = DeviceOperationId::new();
    let (approved, early_revoke) = tokio::join!(
        store.approve_fake_device(
            actor(2),
            candidate_session.session_id(),
            candidate,
            approval,
            approval_assertion(),
            reauth(actor(2), approval, candidate, true)
        ),
        store.revoke_fake_device(
            actor(2),
            candidate,
            losing_revoke,
            reauth(actor(2), losing_revoke, candidate, false)
        )
    );
    assert_eq!(approved.unwrap(), FixtureDeviceMutation::Applied);
    assert!(early_revoke.is_err());
    assert_eq!(
        store
            .approve_fake_device(
                actor(3),
                candidate_session.session_id(),
                candidate,
                approval,
                approval_assertion(),
                reauth(actor(3), approval, candidate, true)
            )
            .await
            .unwrap(),
        FixtureDeviceMutation::AlreadyApplied
    );
    assert_eq!(
        store
            .list_fake_devices(candidate_actor(3))
            .await
            .unwrap()
            .len(),
        2
    );
    store
        .bind_fake_verified_device(candidate_actor2(3))
        .await
        .unwrap();
    let rebind = FixtureVerifiedDevice {
        expected: expected(3),
        session_id: primary_session.session_id(),
        device_id: candidate,
    };
    assert!(store.bind_fake_verified_device(rebind).await.is_err());
    let before:(i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE s.level='otp_only') FROM app.account_auth_session_device_bindings b JOIN app.account_auth_sessions s USING(account_id,session_id) WHERE b.account_id=$1").bind(a.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(before, (3, 3));
    // Direct app role cannot bypass immutable binding or back-date approval.
    for query in [
        "UPDATE app.account_auth_session_device_bindings SET device_id=$2 WHERE session_id=$1",
        "DELETE FROM app.account_auth_session_device_bindings WHERE session_id=$1 AND device_id=$2",
        "UPDATE app.account_pending_device_session_bindings SET candidate_device_id=$2 WHERE session_id=$1",
        "DELETE FROM app.account_pending_device_session_bindings WHERE session_id=$1 AND candidate_device_id=$2",
    ] {
        let e = sqlx::query(query)
            .bind(candidate_session.session_id())
            .bind(primary.as_uuid())
            .execute(&mut conn)
            .await
            .unwrap_err();
        assert_eq!(
            e.as_database_error().unwrap().code().as_deref(),
            Some("42501")
        );
    }
    let e=sqlx::query("INSERT INTO app.account_auth_session_device_bindings(session_id,account_id,device_id,bound_at,source_kind) VALUES($1,$2,$3,clock_timestamp(),'approved_pending')").bind(unrelated_session.session_id()).bind(a.as_uuid()).bind(candidate.as_uuid()).execute(&mut conn).await.unwrap_err();
    assert_eq!(
        e.as_database_error().unwrap().code().as_deref(),
        Some("55000")
    );
    let mut worker = admin().await;
    sqlx::query("SET ROLE duetvault_worker")
        .execute(&mut worker)
        .await
        .unwrap();
    for query in [
        "SELECT count(*) FROM app.account_auth_session_device_bindings",
        "SELECT count(*) FROM app.account_pending_device_session_bindings",
    ] {
        let e = sqlx::query(query).execute(&mut worker).await.unwrap_err();
        assert_eq!(
            e.as_database_error().unwrap().code().as_deref(),
            Some("42501")
        );
    }
    // Prove the deferred DB invariant independently of the adapter: even a
    // head/entry transition matching the source registry cannot commit with
    // associated live sessions. Force *only* this new constraint now.
    let mut raw = conn.begin().await.unwrap();
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut *raw)
        .await
        .unwrap();
    sqlx::query("UPDATE app.account_device_registries SET generation=4,last_event_at=to_timestamp($2),last_operation_id=$3,last_operation_kind='revoke',last_operation_recorded_at=to_timestamp($2),last_operation_resulting_primary_device_id=$4,last_operation_target_device_id=$5,last_operation_actor_device_id=$4,last_operation_enrollment_method=NULL,last_operation_reauth_method='vault_password',last_operation_was_primary=false,last_operation_pending_id=NULL,last_operation_pending_fingerprint_digest=NULL,last_operation_pending_platform_digest=NULL,last_operation_pending_digest_version=NULL WHERE account_id=$1").bind(a.as_uuid()).bind(at).bind(Uuid::new_v4()).bind(primary.as_uuid()).bind(candidate.as_uuid()).execute(&mut *raw).await.unwrap();
    sqlx::query("UPDATE app.account_devices SET status='revoked',revoked_at=to_timestamp($3) WHERE account_id=$1 AND device_id=$2").bind(a.as_uuid()).bind(candidate.as_uuid()).bind(at).execute(&mut *raw).await.unwrap();
    let e = sqlx::query("SET CONSTRAINTS app.trg_revoked_device_sessions IMMEDIATE")
        .execute(&mut *raw)
        .await
        .unwrap_err();
    assert_eq!(
        e.as_database_error().unwrap().code().as_deref(),
        Some("55000")
    );
    raw.rollback().await.unwrap();
    assert_eq!(store.list_fake_devices(actor(3)).await.unwrap().len(), 2);
    // Force a later whole second for the real revoke/rehydrate path.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let revoke = DeviceOperationId::new();
    assert_eq!(
        store
            .revoke_fake_device(
                actor(3),
                candidate,
                revoke,
                reauth(actor(3), revoke, candidate, false)
            )
            .await
            .unwrap(),
        FixtureDeviceMutation::Applied
    );
    assert_eq!(
        store
            .revoke_fake_device(
                actor(4),
                candidate,
                revoke,
                reauth(actor(4), revoke, candidate, false)
            )
            .await
            .unwrap(),
        FixtureDeviceMutation::AlreadyApplied
    );
    assert!(store.list_fake_devices(candidate_actor(4)).await.is_err());
    assert!(
        store
            .lookup_otp_session(candidate_tag, 1)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .lookup_otp_session(candidate2_tag, 1)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .lookup_otp_session(primary_tag, 1)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .lookup_otp_session(unrelated_tag, 1)
            .await
            .unwrap()
            .is_some()
    );
    let rows:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_auth_sessions s JOIN app.account_auth_session_device_bindings b USING(account_id,session_id) WHERE b.account_id=$1 AND b.device_id=$2 AND s.revoke_reason='device_revoked'),(SELECT count(*) FROM app.account_audit_log_entries WHERE account_id=$1 AND kind IN('device_enrolled','device_revoked')),(SELECT count(*) FROM app.notification_deliveries WHERE recipient_account_id=$1 AND source_kind='device_registry')").bind(a.as_uuid()).bind(candidate.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(rows, (2, 2, 4));
    // Emulate passage of eight days with the existing isolated owner clock
    // fixture convention. Re-enable the original guard before actual app
    // expiry deletion; the begin ref persists while its ephemeral mapping
    // and the approved association cascade.
    let mut owner = admin().await;
    let mut clock = owner.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_owner")
        .execute(&mut *clock)
        .await
        .unwrap();
    sqlx::query(
        "ALTER TABLE app.account_auth_sessions DISABLE TRIGGER trg_account_auth_sessions_guard",
    )
    .execute(&mut *clock)
    .await
    .unwrap();
    sqlx::query("UPDATE app.account_auth_sessions SET issued_at=issued_at-interval '8 days',expires_at=expires_at-interval '8 days' WHERE session_id=$1").bind(candidate_session.session_id()).execute(&mut *clock).await.unwrap();
    sqlx::query(
        "ALTER TABLE app.account_auth_sessions ENABLE TRIGGER trg_account_auth_sessions_guard",
    )
    .execute(&mut *clock)
    .await
    .unwrap();
    clock.commit().await.unwrap();
    sqlx::query("DELETE FROM app.account_auth_sessions WHERE session_id=$1")
        .bind(candidate_session.session_id())
        .execute(&mut conn)
        .await
        .unwrap();
    let retained:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_auth_session_device_bindings WHERE session_id=$1),(SELECT count(*) FROM app.account_pending_device_session_bindings WHERE session_id=$1),(SELECT count(*) FROM app.account_pending_device_begin_refs WHERE account_id=$2 AND pending_id=$3)").bind(candidate_session.session_id()).bind(a.as_uuid()).bind(pending.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(retained, (0, 0, 1));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "requires disposable PG17")]
async fn device_registry_revoke_destination_during_upload_and_source_after_stored() {
    use duovault_domain::vault_transfer::VaultTransferChannel;
    use duovault_domain::{
        ids::{DeviceOperationId, EmailIdentityId, SensitiveOperationId, VaultTransferOperationId},
        sensitive_action::{ReauthenticationMethod, SensitiveAction, VerifiedReauthentication},
    };
    use duovault_postgres::{
        FixtureDeviceMutation, FixtureObjectDeclaration, FixtureReserveOutcome,
        FixtureVerifiedDevice, fixture_device_grant_binding,
    };
    use duovault_relay::{
        disk_store::{DiskPartStore, OpaquePartStore, PartKey, PartMetadata},
        package_layout::{ObjectDeclaration, ObjectKind},
        part_journal::PartDescriptor,
        persistence::PresentedRelaySession,
    };
    use sha2::{Digest, Sha256};
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
    struct FakeDisk(PathBuf);
    impl Drop for FakeDisk {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    for source_after_stored in [false, true] {
        let root =
            FakeDisk(std::env::temp_dir().join(format!("device-revoke-upload-{}", Uuid::new_v4())));
        fs::create_dir(&root.0).unwrap();
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
        let mut disk = DiskPartStore::open(&root.0).unwrap();
        let store = store().await;
        let (account, transfer) = super::relay_admission::paired_transfer(&store, now()).await;
        let mut conn = PgConnection::connect(url(APP_URL_VAR).as_str())
            .await
            .unwrap();
        let (source,destination,email):(Uuid,Uuid,Uuid)=sqlx::query_as("SELECT t.source_device_id,t.destination_device_id,e.current_identity_id FROM app.account_vault_transfers t JOIN app.account_email_changes e USING(account_id) WHERE t.account_id=$1 AND t.transfer_id=$2").bind(account.as_uuid()).bind(transfer.as_uuid()).fetch_one(&mut conn).await.unwrap();
        let source = DeviceId::from_uuid(source).unwrap();
        let destination = DeviceId::from_uuid(destination).unwrap();
        let email = EmailIdentityId::from_uuid(email).unwrap();
        let issue = || {
            let at = UnixSeconds::new(now());
            let mut otp = AccountOtpDefence::genesis(account, at);
            let c = OtpChallengeId::new();
            let a = OtpVerificationAttemptId::new();
            let _ = otp.issue(c, OtpPurpose::SignIn, email, at);
            let _ = otp.begin_verification(c, a, OtpPurpose::SignIn, email, at);
            let OtpRecordOutcome::Verified { assertion, .. } =
                otp.record_outcome(c, a, OtpVerificationOutcome::CodeMatched, at)
            else {
                panic!("fixture OTP")
            };
            assertion
        };
        let source_tag = random_tag();
        let destination_tag = random_tag();
        let mut tx = store.begin().await.unwrap();
        let src = tx.create_otp_session(issue(), source_tag, 1).await.unwrap();
        tx.commit().await.unwrap();
        let mut tx = store.begin().await.unwrap();
        let dst = tx
            .create_otp_session(issue(), destination_tag, 1)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let expected = |generation| ExpectedDeviceBinding {
            account_id: account,
            generation,
            primary_device_id: source,
        };
        let actor = FixtureVerifiedDevice {
            expected: expected(3),
            session_id: src.session_id(),
            device_id: source,
        };
        let target = FixtureVerifiedDevice {
            expected: expected(3),
            session_id: dst.session_id(),
            device_id: destination,
        };
        store.bind_fake_verified_device(actor).await.unwrap();
        store.bind_fake_verified_device(target).await.unwrap();
        let mut owner = admin().await;
        sqlx::query("SET ROLE duetvault_owner")
            .execute(&mut owner)
            .await
            .unwrap();
        // Preserve other fixture reservations. This test finishes its own cleanup.
        sqlx::query("INSERT INTO app.relay_storage_budget VALUES(true,100000000,100,0,1) ON CONFLICT(singleton) DO UPDATE SET limit_bytes=app.relay_storage_budget.reserved_bytes+100000000,generation=app.relay_storage_budget.generation+1 WHERE app.relay_storage_budget.limit_bytes IS DISTINCT FROM app.relay_storage_budget.reserved_bytes+100000000").execute(&mut owner).await.unwrap();
        sqlx::query("INSERT INTO app.relay_upload_layout_limits(singleton,chunk_bytes,max_objects,max_parts,max_attempts,object_metadata_bytes,part_metadata_bytes,attempt_metadata_bytes,egress_request_metadata_bytes) VALUES(true,1000,3,5,26,1,1,1,1) ON CONFLICT(singleton) DO UPDATE SET chunk_bytes=EXCLUDED.chunk_bytes,max_objects=EXCLUDED.max_objects,max_parts=EXCLUDED.max_parts,max_attempts=EXCLUDED.max_attempts,object_metadata_bytes=EXCLUDED.object_metadata_bytes,part_metadata_bytes=EXCLUDED.part_metadata_bytes,attempt_metadata_bytes=EXCLUDED.attempt_metadata_bytes,egress_request_metadata_bytes=EXCLUDED.egress_request_metadata_bytes").execute(&mut owner).await.unwrap();
        drop(owner);
        let bytes = [5u8; 1000];
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        let object = Uuid::new_v4();
        let part = Uuid::new_v4();
        let objects = [FixtureObjectDeclaration {
            declaration: ObjectDeclaration {
                id: object,
                kind: ObjectKind::KeyPackage,
                bytes: 1000,
            },
            expected_sha256: hash,
        }];
        store
            .admit_fake_relay_package(
                account,
                transfer,
                source,
                &PresentedRelaySession {
                    transfer_id: transfer,
                    channel: VaultTransferChannel::StoreAndForward,
                    declared_bytes: 1000,
                    manifest_digest: [1; 32],
                },
                &objects,
                &disk,
            )
            .await
            .unwrap();
        store
            .begin_fake_relay_transfer(account, transfer, source, VaultTransferOperationId::new())
            .await
            .unwrap();
        let descriptor = PartDescriptor {
            id: part,
            object,
            offset: 0,
            bytes: 1000,
            sha256: hash,
        };
        let FixtureReserveOutcome::Reserved(reserved) = store
            .reserve_fake_initial_relay_part(account, transfer, source, descriptor, Uuid::new_v4())
            .await
            .unwrap()
        else {
            panic!("fixture reserved")
        };
        if source_after_stored {
            disk.publish(
                PartKey::from_ids(account, transfer, part).unwrap(),
                PartMetadata {
                    len: 1000,
                    sha256: hash,
                },
                &bytes,
            )
            .unwrap();
            store
                .commit_fake_initial_relay_part(reserved, &mut disk)
                .await
                .unwrap();
            let session = || GrantSessionBinding::from_server_session(src.session_id()).unwrap();
            store
                .mark_fake_relay_stored(
                    account,
                    transfer,
                    source,
                    VaultTransferOperationId::new(),
                    session(),
                    session(),
                    &mut disk,
                )
                .await
                .unwrap();
            sqlx::query("INSERT INTO app.account_device_directive_ledgers(account_id,max_tracked_entries,terminal_retention_seconds,max_assertion_window_seconds,generation,created_at,last_event_at,last_sequence,purged_count) SELECT account_id,100,3600,900,1,created_at,created_at,0,0 FROM app.accounts WHERE account_id=$1").bind(account.as_uuid()).execute(&mut conn).await.unwrap();
            let op = DeviceOperationId::new();
            let at = UnixSeconds::new(now());
            let reauth =
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    account,
                    Some(destination),
                    SensitiveOperationId::from_uuid(op.as_uuid()).unwrap(),
                    SensitiveAction::RevokeDevice {
                        target_device: source,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at,
                    UnixSeconds::new(at.get() + 60),
                    fixture_device_grant_binding(target, op, source, false),
                    GrantSessionBinding::from_server_session(dst.session_id()).unwrap(),
                );
            assert_eq!(
                store
                    .revoke_fake_device(target, source, op, reauth)
                    .await
                    .unwrap(),
                FixtureDeviceMutation::Applied
            );
            assert!(
                store
                    .lookup_otp_session(source_tag, 1)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                store
                    .lookup_otp_session(destination_tag, 1)
                    .await
                    .unwrap()
                    .is_some()
            );
            let (phase,reservation,wipes):(String,String,i64)=sqlx::query_as("SELECT t.phase,r.state,(SELECT count(*) FROM app.account_device_directive_entries d WHERE d.account_id=t.account_id AND d.device_id=$3 AND d.cause_code='primary_revoked' AND d.state='pending') FROM app.account_vault_transfers t JOIN app.relay_storage_reservations r USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2").bind(account.as_uuid()).bind(transfer.as_uuid()).bind(source.as_uuid()).fetch_one(&mut conn).await.unwrap();
            assert_eq!(
                (phase, reservation, wipes),
                ("stored_on_relay".into(), "reserved".into(), 1)
            );
            assert!(
                store
                    .reserve_fake_initial_relay_part(
                        account,
                        transfer,
                        source,
                        descriptor,
                        Uuid::new_v4()
                    )
                    .await
                    .is_err()
            );
            disk.recover(
                PartKey::from_ids(account, transfer, part).unwrap(),
                PartMetadata {
                    len: 1000,
                    sha256: hash,
                },
            )
            .unwrap();
            store
                .begin_fake_relay_receipt(account, transfer, destination)
                .await
                .unwrap();
            store
                .cancel_fake_relay_transfer(
                    account,
                    transfer,
                    destination,
                    VaultTransferOperationId::new(),
                )
                .await
                .unwrap();
            store
                .cleanup_fake_relay_transfer(
                    account,
                    transfer,
                    destination,
                    VaultTransferOperationId::new(),
                    &mut disk,
                )
                .await
                .unwrap();
            continue;
        }
        // The writer has a durable reservation, but no committed part/body yet.
        let op = DeviceOperationId::new();
        let at = UnixSeconds::new(now());
        let reauth = VerifiedReauthentication::from_server_verification_with_binding_and_session(
            account,
            Some(source),
            SensitiveOperationId::from_uuid(op.as_uuid()).unwrap(),
            SensitiveAction::RevokeDevice {
                target_device: destination,
            },
            ReauthenticationMethod::VaultPassword,
            at,
            UnixSeconds::new(at.get() + 60),
            fixture_device_grant_binding(actor, op, destination, false),
            GrantSessionBinding::from_server_session(src.session_id()).unwrap(),
        );
        assert_eq!(
            store
                .revoke_fake_device(actor, destination, op, reauth)
                .await
                .unwrap(),
            FixtureDeviceMutation::Applied
        );
        let snapshot:(String,String,bool,String,String)=sqlx::query_as("SELECT t.phase,t.relay_cleanup,l.active_store_forward_transfer_id IS NULL,s.revoke_reason,r.state FROM app.account_vault_transfers t JOIN app.account_relay_admission_ledgers l USING(account_id) JOIN app.relay_storage_reservations r USING(account_id,transfer_id) JOIN app.account_auth_sessions s USING(account_id) WHERE t.account_id=$1 AND t.transfer_id=$2 AND s.session_id=$3").bind(account.as_uuid()).bind(transfer.as_uuid()).bind(dst.session_id()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            snapshot,
            (
                "invalidated".into(),
                "not_required".into(), // domain sent_bytes=0; storage reservation remains durable
                true,
                "device_revoked".into(),
                "reserved".into()
            )
        );
        assert!(
            store
                .lookup_otp_session(destination_tag, 1)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .lookup_otp_session(source_tag, 1)
                .await
                .unwrap()
                .is_some()
        );
        // Simulate bytes in flight arriving after revoke while the disk owner is
        // still held. Durable ciphertext cannot turn into a committed part.
        disk.publish(
            PartKey::from_ids(account, transfer, part).unwrap(),
            PartMetadata {
                len: 1000,
                sha256: hash,
            },
            &bytes,
        )
        .unwrap();
        assert!(
            store
                .commit_fake_initial_relay_part(reserved, &mut disk)
                .await
                .is_err()
        );
        assert!(
            store
                .reserve_fake_initial_relay_part(
                    account,
                    transfer,
                    source,
                    descriptor,
                    Uuid::new_v4()
                )
                .await
                .is_err()
        );
        let committed:i64=sqlx::query_scalar("SELECT committed_bytes FROM app.relay_upload_progress WHERE account_id=$1 AND transfer_id=$2 AND object_id=$3").bind(account.as_uuid()).bind(transfer.as_uuid()).bind(object).fetch_one(&mut conn).await.unwrap();
        assert_eq!(committed, 0);
        store
            .cleanup_fake_relay_transfer(
                account,
                transfer,
                source,
                VaultTransferOperationId::new(),
                &mut disk,
            )
            .await
            .unwrap();
        let released:(String,String)=sqlx::query_as("SELECT t.relay_cleanup,r.state FROM app.account_vault_transfers t JOIN app.relay_storage_reservations r USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2").bind(account.as_uuid()).bind(transfer.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(released, ("not_required".into(), "released".into()));
        assert!(
            disk.recover(
                PartKey::from_ids(account, transfer, part).unwrap(),
                PartMetadata {
                    len: 1000,
                    sha256: hash
                }
            )
            .is_err()
        );
        let spent:i64=sqlx::query_scalar("SELECT used_bytes::bigint FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2").bind(account.as_uuid()).bind(transfer.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(spent, 1000);
    }
}

// Mix independent writers on the same native heads, rather than obtaining
// all predecessors from SQL or testing one writer on an empty journal.
#[tokio::test]
async fn n_last_operation_device_otp_lock_transition_cycle() {
    use super::space_fixture::{add_secondary, device_reauth, seed_actor};
    use duovault_domain::{
        account_lock::AccountLockReason,
        device_registry::DeviceStatus,
        ids::{
            AccountLockId, AccountLockOperationId, DeviceOperationId, EmailIdentityId,
            SensitiveOperationId,
        },
        sensitive_action::{ReauthenticationMethod, SensitiveAction, VerifiedReauthentication},
    };
    use duovault_postgres::{
        FixtureAccountLockIntent, FixtureAccountLockOutcome, FixtureDeviceMutation,
        OtpIssueWriteOutcome, OtpRequestTags, OtpVerificationWriteOutcome,
    };

    async fn audit(account: AccountId, kind: &str, expected: &[&str]) {
        let (actual, keys, same): (String, Vec<String>, bool) = sqlx::query_as(
            "SELECT h.last_operation_entry_kind, ARRAY(SELECT key FROM jsonb_each(to_jsonb(h)) WHERE key LIKE 'last_operation_%' AND value <> 'null'::jsonb ORDER BY key), h.last_operation_id=e.source_operation_id AND h.last_operation_recorded_at=e.occurred_at AND h.last_operation_sequence=e.sequence AND h.last_operation_source_kind=e.source_kind AND h.last_operation_actor_kind=e.actor_kind AND h.last_operation_actor_device_id IS NOT DISTINCT FROM e.actor_device_id AND h.last_operation_subject_kind=e.subject_kind AND h.last_operation_subject_id IS NOT DISTINCT FROM e.subject_id FROM app.account_audit_logs h JOIN app.account_audit_log_entries e ON e.account_id=h.account_id AND e.sequence=h.last_sequence WHERE h.account_id=$1",
        ).bind(account.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        let mut want = vec![
            "actor_kind",
            "entry_kind",
            "id",
            "kind",
            "recorded_at",
            "sequence",
            "source_kind",
            "subject_kind",
        ];
        want.extend_from_slice(expected);
        let mut want: Vec<String> = want
            .into_iter()
            .map(|s| format!("last_operation_{s}"))
            .collect();
        want.sort();
        assert_eq!(actual, kind);
        assert!(same, "audit head must match durable entry");
        assert_eq!(keys, want);
    }

    async fn registry(account: AccountId, kind: &str, expected: &[&str], target: DeviceId) {
        let (actual, keys, device): (String, Vec<String>, Uuid) = sqlx::query_as(
            "SELECT r.last_operation_kind, ARRAY(SELECT key FROM jsonb_each(to_jsonb(r)) WHERE key LIKE 'last_operation_%' AND value <> 'null'::jsonb ORDER BY key), r.last_operation_target_device_id FROM app.account_device_registries r WHERE r.account_id=$1",
        ).bind(account.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        let mut want = vec![
            "id",
            "kind",
            "recorded_at",
            "resulting_primary_device_id",
            "target_device_id",
            "actor_device_id",
            "reauth_method",
        ];
        want.extend_from_slice(expected);
        let mut want: Vec<String> = want
            .into_iter()
            .map(|s| format!("last_operation_{s}"))
            .collect();
        want.sort();
        assert_eq!(actual, kind);
        assert_eq!(device, target.as_uuid());
        assert_eq!(keys, want);
    }

    let pg = store().await;
    let (mut actor, _) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(actor).await.unwrap();
    let account = actor.expected.account_id;
    let enrollment = [
        "enrollment_method",
        "pending_id",
        "pending_fingerprint_digest",
        "pending_platform_digest",
        "pending_digest_version",
    ];
    let device_audit = ["actor_device_id", "subject_id", "enrollment_method"];
    let first = add_secondary(&pg, &mut actor).await;
    registry(account, "enroll", &enrollment, first.device_id).await;
    audit(account, "device_enrolled", &device_audit).await;
    assert!(
        pg.list_fake_devices(actor)
            .await
            .unwrap()
            .iter()
            .any(|d| d.device_id == first.device_id && d.status == DeviceStatus::Active)
    );

    // Real OTP Tx1/Tx2, not a planted audit row, after device-enrollment data.
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    let identity = EmailIdentityId::from_uuid(identity).unwrap();
    let challenge = OtpChallengeId::new();
    let tag = random_tag();
    let code = random_tag();
    let mut tx = pg.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            identity,
            challenge,
            OtpRequestTags::new(&tag, &code, 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::Issued
    );
    tx.commit().await.unwrap();
    let ticket = pg.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
    let mut tx = pg.begin().await.unwrap();
    assert!(matches!(
        tx.complete_otp_login(ticket, |_, _| Ok(false))
            .await
            .unwrap(),
        OtpVerificationWriteOutcome::Failed
    ));
    tx.commit().await.unwrap();
    let ticket = pg.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
    let mut tx = pg.begin().await.unwrap();
    assert!(matches!(
        tx.complete_otp_login(ticket, |stored, version| {
            assert_eq!(stored, &code);
            assert_eq!(version, 1);
            Ok(true)
        })
        .await
        .unwrap(),
        OtpVerificationWriteOutcome::Verified { .. }
    ));
    tx.commit().await.unwrap();
    audit(
        account,
        "otp_verified_after_failures",
        &["otp_purpose", "otp_previous_failed_attempts"],
    )
    .await;

    let revoke = DeviceOperationId::new();
    assert_eq!(
        pg.revoke_fake_device(
            actor,
            first.device_id,
            revoke,
            device_reauth(actor, revoke, first.device_id, false)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    actor.expected.generation += 1;
    registry(account, "revoke", &["was_primary"], first.device_id).await;
    audit(
        account,
        "device_revoked",
        &["actor_device_id", "subject_id", "was_primary"],
    )
    .await;
    let devices = pg.list_fake_devices(actor).await.unwrap();
    assert!(
        devices
            .iter()
            .any(|d| d.device_id == first.device_id && d.status == DeviceStatus::Revoked)
    );

    // A second independent verified pending request must replace revoke
    // parameters, while the revoked entry itself remains a domain tombstone.
    let second = add_secondary(&pg, &mut actor).await;
    registry(account, "enroll", &enrollment, second.device_id).await;
    audit(account, "device_enrolled", &device_audit).await;
    let devices = pg.list_fake_devices(actor).await.unwrap();
    assert!(
        devices
            .iter()
            .any(|d| d.device_id == first.device_id && d.status == DeviceStatus::Revoked)
    );
    assert!(
        devices
            .iter()
            .any(|d| d.device_id == second.device_id && d.status == DeviceStatus::Active)
    );

    let intent = FixtureAccountLockIntent {
        operation_id: AccountLockOperationId::new(),
        lock_id: AccountLockId::new(),
        reason: AccountLockReason::Precautionary,
        expected_generation: 1,
        expected_epoch: 0,
    };
    let proof = || {
        let at = UnixSeconds::new(super::now());
        VerifiedReauthentication::from_server_verification_with_binding_and_session(
            account,
            Some(actor.device_id),
            SensitiveOperationId::from_uuid(intent.operation_id.as_uuid()).unwrap(),
            SensitiveAction::LockAccount,
            ReauthenticationMethod::VaultPassword,
            at,
            UnixSeconds::new(at.get() + 60),
            duovault_postgres::fixture_lock_grant_binding(actor, intent),
            GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
        )
    };
    assert_eq!(
        pg.fixture_lock_account(actor, intent, proof())
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Marked
    );
    audit(
        account,
        "account_locked",
        &[
            "actor_device_id",
            "account_lock_reason",
            "account_lock_authority",
        ],
    )
    .await;
    let lock: (String, Uuid, String, String, Uuid) = sqlx::query_as("SELECT last_operation_kind,last_operation_lock_id,last_operation_reason,last_operation_authority,last_operation_actor_device_id FROM app.account_locks WHERE account_id=$1 AND last_operation_id=$2")
        .bind(account.as_uuid()).bind(intent.operation_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        lock,
        (
            "locked".into(),
            intent.lock_id.as_uuid(),
            "precautionary".into(),
            "trusted_device".into(),
            actor.device_id.as_uuid()
        )
    );
    assert_eq!(
        pg.fixture_lock_account(actor, intent, proof())
            .await
            .unwrap(),
        FixtureAccountLockOutcome::AlreadyApplied
    );
    assert!(pg.list_fake_devices(actor).await.is_err());
}
