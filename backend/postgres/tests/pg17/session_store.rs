//! Fake-data PG17 integration tests through the actual session repository.
use super::*;
use duovault_domain::ids::{EmailIdentityId, OtpChallengeId, OtpVerificationAttemptId};
use duovault_domain::otp_passkey_defence::{
    AccountOtpDefence, OtpBeginOutcome, OtpIssueOutcome, OtpPurpose, OtpRecordOutcome,
    OtpVerificationOutcome, VerifiedOtpAssertion,
};
use duovault_postgres::OtpSession;

fn tag() -> [u8; 32] {
    let mut value = [0; 32];
    value[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    value[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    value
}

// A disposable fixture, not a production seed or incomplete production genesis.
async fn seed(lock: bool, closure: bool) -> (AccountId, EmailIdentityId) {
    let account = AccountId::new();
    let email = EmailIdentityId::new();
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    let a = account.as_uuid();
    let e = email.as_uuid();
    sqlx::query(
        "INSERT INTO app.email_identities VALUES ($1,$2,1,date_trunc('second',CURRENT_TIMESTAMP))",
    )
    .bind(e)
    .bind(tag().as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO app.accounts VALUES ($1,1,date_trunc('second',CURRENT_TIMESTAMP))")
        .bind(a)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledgers (account_id,generation,entry_count,next_sequence,max_tracked_entries,created_at,updated_at) VALUES ($1,2,1,2,200000,date_trunc('second',CURRENT_TIMESTAMP),date_trunc('second',CURRENT_TIMESTAMP))")
        .bind(a).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries (account_id,operation_id,sequence,fingerprint,family,kind,outcome,recorded_at) VALUES ($1,$2,1,$3,'account_creation','create','created',date_trunc('second',CURRENT_TIMESTAMP))")
        .bind(a).bind(Uuid::new_v4()).bind(tag().as_slice()).execute(&mut *tx).await.unwrap();
    if lock {
        sqlx::query("INSERT INTO app.account_locks (account_id,state_kind,lock_epoch,generation,created_at,last_event_at) VALUES ($1,'unlocked',0,1,date_trunc('second',CURRENT_TIMESTAMP),date_trunc('second',CURRENT_TIMESTAMP))")
            .bind(a).execute(&mut *tx).await.unwrap();
    }
    if closure {
        sqlx::query("INSERT INTO app.account_closures (account_id,generation,created_at,last_event_at,state_kind,task_kind) VALUES ($1,1,date_trunc('second',CURRENT_TIMESTAMP),date_trunc('second',CURRENT_TIMESTAMP),'active','not_required')")
            .bind(a).execute(&mut *tx).await.unwrap();
    }
    sqlx::query("INSERT INTO app.account_email_changes (account_id,current_identity_id,generation,created_at,last_event_at,state_kind) VALUES ($1,$2,1,date_trunc('second',CURRENT_TIMESTAMP),date_trunc('second',CURRENT_TIMESTAMP),'idle')")
        .bind(a).bind(e).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    (account, email)
}

async fn db_seconds() -> i64 {
    sqlx::query_scalar("SELECT EXTRACT(EPOCH FROM date_trunc('second',clock_timestamp()))::bigint")
        .fetch_one(&mut admin().await)
        .await
        .unwrap()
}

fn otp_outcome(
    account: AccountId,
    email: EmailIdentityId,
    purpose: OtpPurpose,
    at: i64,
    outcome: OtpVerificationOutcome,
) -> OtpRecordOutcome {
    let at = UnixSeconds::new(at);
    let mut defence = AccountOtpDefence::genesis(account, at);
    let challenge = OtpChallengeId::new();
    let attempt = OtpVerificationAttemptId::new();
    assert!(matches!(
        defence.issue(challenge, purpose, email, at),
        OtpIssueOutcome::Issued { .. }
    ));
    assert!(matches!(
        defence.begin_verification(challenge, attempt, purpose, email, at),
        OtpBeginOutcome::Admitted { .. }
    ));
    defence.record_outcome(challenge, attempt, outcome, at)
}

fn assertion(
    account: AccountId,
    email: EmailIdentityId,
    purpose: OtpPurpose,
    at: i64,
) -> VerifiedOtpAssertion {
    let OtpRecordOutcome::Verified { assertion, .. } = otp_outcome(
        account,
        email,
        purpose,
        at,
        OtpVerificationOutcome::CodeMatched,
    ) else {
        panic!("expected assertion")
    };
    assertion
}

async fn create(
    store: &PgStore,
    account: AccountId,
    email: EmailIdentityId,
    token: [u8; 32],
) -> OtpSession {
    let mut tx = store.begin().await.unwrap();
    let session = tx
        .create_otp_session(
            assertion(account, email, OtpPurpose::SignIn, db_seconds().await),
            token,
            1,
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    session
}

async fn live(account: AccountId) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT session_id FROM app.account_auth_sessions WHERE account_id=$1 AND revoked_at IS NULL ORDER BY issued_at,session_id")
        .bind(account.as_uuid()).fetch_all(&mut admin().await).await.unwrap()
}

async fn reason(session: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT revoke_reason FROM app.account_auth_sessions WHERE session_id=$1")
        .bind(session)
        .fetch_one(&mut admin().await)
        .await
        .unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn session_repository_evicts_oldest_only_with_verified_otp_and_rolls_back_insert_failure() {
    let (account, email) = seed(true, true).await;
    let store = store().await;
    let mut entries = Vec::new();
    for _ in 0..5 {
        let t = tag();
        entries.push((t, create(&store, account, email, t).await.session_id()));
    }
    let before = live(account).await;
    assert_eq!(before.len(), 5);
    // A rejected code cannot mint the capability accepted by create_otp_session.
    assert!(matches!(
        otp_outcome(
            account,
            email,
            OtpPurpose::SignIn,
            now(),
            OtpVerificationOutcome::CodeRejected
        ),
        OtpRecordOutcome::Failed { .. }
    ));
    assert_eq!(live(account).await, before);
    for bad in [
        assertion(account, email, OtpPurpose::SignIn, db_seconds().await - 600),
        assertion(
            account,
            email,
            OtpPurpose::AccountCreation,
            db_seconds().await,
        ),
        assertion(
            account,
            EmailIdentityId::new(),
            OtpPurpose::SignIn,
            db_seconds().await,
        ),
    ] {
        let mut tx = store.begin().await.unwrap();
        assert_eq!(
            tx.create_otp_session(bad, tag(), 1).await.unwrap_err(),
            StoreError::InvalidOtpSessionProof
        );
        assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
        assert_eq!(live(account).await, before);
    }
    let mut tx = store.begin().await.unwrap();
    // Existing token tag forces the INSERT to fail after staging eviction.
    assert!(matches!(
        tx.create_otp_session(
            assertion(account, email, OtpPurpose::SignIn, db_seconds().await),
            entries[0].0,
            1
        )
        .await,
        Err(StoreError::Rejected(_))
    ));
    assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
    assert_eq!(live(account).await, before);
    let oldest = before[0];
    let oldest_tag = entries.iter().find(|(_, id)| *id == oldest).unwrap().0;
    let sixth = create(&store, account, email, tag()).await;
    assert_eq!(reason(oldest).await.as_deref(), Some("session_limit"));
    assert!(
        store
            .lookup_otp_session(oldest_tag, 1)
            .await
            .unwrap()
            .is_none()
    );
    let after = live(account).await;
    assert_eq!(after.len(), 5);
    assert!(after.contains(&sixth.session_id()));
    assert!(before[1..].iter().all(|id| after.contains(id)));
    for id in &before[1..] {
        assert_eq!(reason(*id).await, None);
    }
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn session_repository_expired_slots_reused_and_concurrent_logins_stay_bounded() {
    let (account, email) = seed(true, true).await;
    let first = store().await;
    let second = store().await;
    let expired_tag = tag();
    let expired = create(&first, account, email, expired_tag)
        .await
        .session_id();
    let mut others = Vec::new();
    for _ in 0..4 {
        others.push(create(&first, account, email, tag()).await.session_id());
    }
    // Admin-only test fixture sets exact lifetime to an expired DB-time instant.
    sqlx::query("UPDATE app.account_auth_sessions SET issued_at=date_trunc('second',CURRENT_TIMESTAMP)-interval '604800 seconds',expires_at=date_trunc('second',CURRENT_TIMESTAMP) WHERE session_id=$1")
        .bind(expired).execute(&mut admin().await).await.unwrap();
    assert!(
        first
            .lookup_otp_session(expired_tag, 1)
            .await
            .unwrap()
            .is_none()
    );
    first.logout_otp_session(expired_tag, 1).await.unwrap();
    assert_eq!(reason(expired).await, None);
    create(&first, account, email, tag()).await;
    assert_eq!(reason(expired).await.as_deref(), Some("expired"));
    for id in others {
        assert_eq!(reason(id).await, None);
    }
    let (a, b) = tokio::join!(
        create(&first, account, email, tag()),
        create(&second, account, email, tag())
    );
    assert_ne!(a.session_id(), b.session_id());
    assert_eq!(live(account).await.len(), 5);
}

// Real state transition from the existing 0030 lock bundle fixture.
async fn lock_account(account: AccountId) {
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    let lock = Uuid::new_v4();
    let operation = Uuid::new_v4();
    sqlx::query("UPDATE app.account_locks SET state_kind='locked',lock_id=$2,locked_at=date_trunc('second',CURRENT_TIMESTAMP),lock_reason='precautionary',lock_authority='recovery_key',lock_epoch=1,generation=2,last_event_at=date_trunc('second',CURRENT_TIMESTAMP),last_operation_id=$3,last_operation_kind='locked',last_operation_lock_id=$2,last_operation_reason='precautionary',last_operation_authority='recovery_key' WHERE account_id=$1")
        .bind(account.as_uuid()).bind(lock).bind(operation).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_lock_operations (account_id,operation_id,operation_kind,lock_id,reason,authority,actor_device_id,occurred_at,resulting_state_kind,resulting_lock_epoch,resulting_generation) VALUES ($1,$2,'locked',$3,'precautionary','recovery_key',NULL,date_trunc('second',CURRENT_TIMESTAMP),'locked',1,2)")
        .bind(account.as_uuid()).bind(operation).bind(lock).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

// Minimal schema-valid closed account (fake fixture only), no backup.
async fn close_account(account: AccountId, email: EmailIdentityId) {
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    let operation = Uuid::new_v4();
    sqlx::query("UPDATE app.account_closures SET state_kind='closed',generation=2,closure_id=$2,closed_at=date_trunc('second',CURRENT_TIMESTAMP),deletion_deadline=date_trunc('second',CURRENT_TIMESTAMP)+interval '2592000 seconds',last_event_at=date_trunc('second',CURRENT_TIMESTAMP),last_operation_id=$3,last_operation_kind='confirm_closure',last_operation_device_id=$4,last_operation_method='vault_password',last_operation_contact_identity_id=$5 WHERE account_id=$1")
        .bind(account.as_uuid()).bind(Uuid::new_v4()).bind(operation).bind(Uuid::new_v4()).bind(email.as_uuid()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_closure_obligations (account_id,item_kind,backup_disposition,status_kind,completed_kind) VALUES ($1,'backup','no_backup','completed','no_backup')")
        .bind(account.as_uuid()).execute(&mut *tx).await.unwrap();
    // The existing deferred closure validator expects the exact operation
    // ledger entry, inserted before advancing its head (0001).
    sqlx::query("INSERT INTO app.account_operation_ledger_entries (account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES ($1,$2,2,$3,'account_closure','confirm_closure','applied',2,date_trunc('second',CURRENT_TIMESTAMP))")
        .bind(account.as_uuid()).bind(operation).bind(tag().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=3,entry_count=2,next_sequence=3,updated_at=date_trunc('second',CURRENT_TIMESTAMP) WHERE account_id=$1")
        .bind(account.as_uuid()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn session_repository_lookup_is_current_and_logout_is_idempotent() {
    let (account, email) = seed(true, true).await;
    let first = store().await;
    let t = tag();
    let session = create(&first, account, email, t).await;
    let other = tag();
    create(&first, account, email, other).await;
    assert_eq!(
        session.expires_at().get() - session.issued_at().get(),
        604800
    );
    first.close().await;
    let restarted = store().await;
    let looked_up = restarted.lookup_otp_session(t, 1).await.unwrap().unwrap();
    assert_eq!(looked_up.session_id(), session.session_id());
    assert_eq!(looked_up.expires_at(), session.expires_at());
    assert_eq!(looked_up.account_id(), account);
    assert_eq!(looked_up.device_id(), session.device_id());
    let mut wrong = t;
    wrong[0] ^= 1;
    assert!(
        restarted
            .lookup_otp_session(wrong, 1)
            .await
            .unwrap()
            .is_none()
    );
    assert!(restarted.lookup_otp_session(t, 2).await.unwrap().is_none());
    restarted.logout_otp_session(wrong, 1).await.unwrap();
    restarted.logout_otp_session(t, 2).await.unwrap();
    assert!(restarted.lookup_otp_session(t, 1).await.unwrap().is_some());
    restarted.logout_otp_session(t, 1).await.unwrap();
    restarted.logout_otp_session(t, 1).await.unwrap();
    assert_eq!(
        reason(session.session_id()).await.as_deref(),
        Some("signed_out")
    );
    assert!(restarted.lookup_otp_session(t, 1).await.unwrap().is_none());
    assert!(
        restarted
            .lookup_otp_session(other, 1)
            .await
            .unwrap()
            .is_some()
    );
    lock_account(account).await;
    assert!(
        restarted
            .lookup_otp_session(other, 1)
            .await
            .unwrap()
            .is_none()
    );
    let (closed, identity) = seed(true, true).await;
    let closed_tag = tag();
    create(&restarted, closed, identity, closed_tag).await;
    close_account(closed, identity).await;
    assert!(
        restarted
            .lookup_otp_session(closed_tag, 1)
            .await
            .unwrap()
            .is_none()
    );
    for (unusable, identity) in [(account, email), (closed, identity)] {
        let before = live(unusable).await;
        let mut tx = restarted.begin().await.unwrap();
        assert_eq!(
            tx.create_otp_session(
                assertion(unusable, identity, OtpPurpose::SignIn, db_seconds().await),
                tag(),
                1
            )
            .await
            .unwrap_err(),
            StoreError::InvalidOtpSessionProof
        );
        assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
        assert_eq!(live(unusable).await, before);
    }
    for (lock, closure) in [(false, true), (true, false)] {
        let (account, email) = seed(lock, closure).await;
        let mut tx = restarted.begin().await.unwrap();
        assert_eq!(
            tx.create_otp_session(
                assertion(account, email, OtpPurpose::SignIn, db_seconds().await),
                tag(),
                1
            )
            .await
            .unwrap_err(),
            StoreError::InvalidOtpSessionProof
        );
        assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
        assert!(live(account).await.is_empty());
        // Existing persisted row on a malformed account (admin fixture only):
        // missing head must deny lookup, not silently default active/unlocked.
        let t = tag();
        sqlx::query("WITH t AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp()) AS n) INSERT INTO app.account_auth_sessions (session_id,account_id,slot,device_id,email_identity_id,level,token_tag,tag_key_version,issued_at,expires_at) SELECT $1,$2,1,$3,$4,'otp_only',$5,1,n,n+interval '604800 seconds' FROM t")
            .bind(Uuid::new_v4()).bind(account.as_uuid()).bind(Uuid::new_v4()).bind(email.as_uuid()).bind(t.as_slice()).execute(&mut admin().await).await.unwrap();
        assert!(restarted.lookup_otp_session(t, 1).await.unwrap().is_none());
    }
}
