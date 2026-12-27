//! Rate-limit store through its public entry point, using separate real pools.
use super::{admin, ledger, now, row_counts, store};
use duovault_domain::ids::AccountId;
use duovault_postgres::{PgStore, StoreError};
use sqlx::Connection;
use std::sync::Arc;
use tokio::sync::Barrier;
use uuid::Uuid;

fn tag() -> [u8; 32] {
    let mut result = [0; 32];
    result[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    result[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    result
}

async fn hits(axis: &str, key: [u8; 32]) -> Option<i32> {
    sqlx::query_scalar(
        "SELECT cardinality(hits) FROM app.auth_rate_limits WHERE axis=$1 AND key_tag=$2",
    )
    .bind(axis)
    .bind(key.as_slice())
    .fetch_optional(&mut admin().await)
    .await
    .unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn request_caps_and_atomic_rollback_every_axis() {
    let store = store().await;
    let ip = tag();
    let device = tag();
    assert!(!store.admit_otp_request(ip, device, [0; 32]).await.unwrap());
    assert_eq!(hits("otp_request_ip", ip).await, None);
    assert_eq!(hits("otp_request_device", device).await, None);
    for (axis_index, axis, cap) in [
        (0, "otp_request_ip", 20),
        (1, "otp_request_device", 5),
        (2, "otp_request_email", 5),
    ] {
        let full = tag();
        for _ in 0..cap {
            let mut tags = [tag(), tag(), tag()];
            tags[axis_index] = full;
            assert!(
                store
                    .admit_otp_request(tags[0], tags[1], tags[2])
                    .await
                    .unwrap()
            );
        }
        let tags = [tag(), tag(), tag()];
        // Existing other axes must also be unchanged on denial.
        assert!(
            store
                .admit_otp_request(tags[0], tags[1], tags[2])
                .await
                .unwrap()
        );
        let mut denied = tags;
        denied[axis_index] = full;
        assert!(
            !store
                .admit_otp_request(denied[0], denied[1], denied[2])
                .await
                .unwrap()
        );
        assert_eq!(hits(axis, full).await, Some(cap));
        for (index, other_axis) in ["otp_request_ip", "otp_request_device", "otp_request_email"]
            .into_iter()
            .enumerate()
        {
            assert_eq!(hits(other_axis, tags[index]).await, Some(1));
        }
        let mut new = [tag(), tag(), tag()];
        new[axis_index] = full;
        assert!(
            !store
                .admit_otp_request(new[0], new[1], new[2])
                .await
                .unwrap()
        );
        for (index, other_axis) in ["otp_request_ip", "otp_request_device", "otp_request_email"]
            .into_iter()
            .enumerate()
        {
            if index != axis_index {
                assert_eq!(hits(other_axis, new[index]).await, None);
            }
        }
    }
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn verification_caps_are_separate_and_atomic() {
    let store = store().await;
    for (axis_index, axis, cap) in [(0, "otp_verify_ip", 60), (1, "otp_verify_device", 20)] {
        let full = tag();
        for _ in 0..cap {
            let mut tags = [tag(), tag()];
            tags[axis_index] = full;
            assert!(
                store
                    .admit_otp_verification(tags[0], tags[1])
                    .await
                    .unwrap()
            );
        }
        let mut tags = [tag(), tag()];
        tags[axis_index] = full;
        assert!(
            !store
                .admit_otp_verification(tags[0], tags[1])
                .await
                .unwrap()
        );
        assert_eq!(hits(axis, full).await, Some(cap));
        let peer = 1 - axis_index;
        assert_eq!(
            hits(["otp_verify_ip", "otp_verify_device"][peer], tags[peer]).await,
            None
        );
        // This operation counts in the issuance family, not verification.
        assert!(
            store
                .admit_otp_request(tags[0], tags[1], tag())
                .await
                .unwrap()
        );
        assert_eq!(hits(axis, full).await, Some(cap));
    }
}

async fn run_pair(store: PgStore, barrier: Arc<Barrier>, email: [u8; 32]) -> bool {
    barrier.wait().await;
    store.admit_otp_request(tag(), tag(), email).await.unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn request_shared_cap_persists_after_pool_restart_and_later_rollback() {
    let first = store().await;
    let second = store().await;
    let email = tag();
    let barrier = Arc::new(Barrier::new(12));
    let mut jobs = Vec::new();
    for i in 0..12 {
        let pool = if i % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        jobs.push(tokio::spawn(run_pair(pool, barrier.clone(), email)));
    }
    let mut admitted = 0;
    for job in jobs {
        admitted += usize::from(job.await.unwrap());
    }
    assert_eq!(admitted, 5);
    // A later business transaction really fails at the database guard.
    // The first admitted counts must survive its rollback and pool restart.
    let stale = AccountId::new();
    let mut tx = first.begin().await.unwrap();
    let error = tx
        .insert_account_ledger_genesis(&ledger(stale, Uuid::new_v4(), 1, now() - 4_000))
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Rejected(code) if code.as_str() == "55000"));
    assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
    assert_eq!(row_counts(stale).await, (0, 0, 0));
    first.close().await;
    second.close().await;
    let reopened = store().await;
    assert!(
        !reopened
            .admit_otp_request(tag(), tag(), email)
            .await
            .unwrap()
    );
    assert_eq!(hits("otp_request_email", email).await, Some(5));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn request_window_prunes_old_hits_and_errors_fail_closed() {
    let store = store().await;
    let tags = [tag(), tag(), tag()];
    for _ in 0..5 {
        assert!(
            store
                .admit_otp_request(tags[0], tags[1], tags[2])
                .await
                .unwrap()
        );
    }
    // Move fixture timestamps one hour back, at a database-clock boundary.
    // No test-controlled clock or policy enters the public repository method.
    sqlx::query("WITH t AS MATERIALIZED (SELECT date_trunc('second', clock_timestamp()) - interval '3600 seconds' AS stamp) UPDATE app.auth_rate_limits SET hits=array_fill(t.stamp, ARRAY[5]), last_hit_at=t.stamp FROM t WHERE axis='otp_request_email' AND key_tag=$1")
        .bind(tags[2].as_slice()).execute(&mut admin().await).await.unwrap();
    assert!(
        store
            .admit_otp_request(tag(), tag(), tags[2])
            .await
            .unwrap()
    );
    assert_eq!(hits("otp_request_email", tags[2]).await, Some(1));
    store.close().await;
    assert_eq!(
        store.admit_otp_request(tags[0], tags[1], tags[2]).await,
        Err(StoreError::Unavailable)
    );
    assert_eq!(hits("otp_request_email", tags[2]).await, Some(1));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn cleanup_is_bounded_skips_locked_rows_and_keeps_live_hits() {
    let store = store().await;
    let live = tag();
    assert!(store.admit_otp_request(tag(), tag(), live).await.unwrap());
    let stale_locked = tag();
    let stale_free = tag();
    let mut connection = admin().await;
    for key in [stale_locked, stale_free] {
        sqlx::query("WITH t AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp())-interval '2 hours' AS stamp) INSERT INTO app.auth_rate_limits (axis,key_tag,hits,last_hit_at) SELECT 'otp_request_email',$1,ARRAY[stamp],stamp FROM t")
            .bind(key.as_slice()).execute(&mut connection).await.unwrap();
    }
    let mut locking = connection.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM app.auth_rate_limits WHERE axis='otp_request_email' AND key_tag=$1 FOR UPDATE").bind(stale_locked.as_slice()).execute(&mut *locking).await.unwrap();
    assert_eq!(store.cleanup_expired_auth_rate_limits().await.unwrap(), 1);
    assert_eq!(hits("otp_request_email", stale_locked).await, Some(1));
    assert_eq!(hits("otp_request_email", stale_free).await, None);
    assert_eq!(hits("otp_request_email", live).await, Some(1));
    locking.rollback().await.unwrap();
    assert_eq!(store.cleanup_expired_auth_rate_limits().await.unwrap(), 1);
    // Concurrent cleanup uses the shared advisory lock, not a wait.
    let mut guard = connection.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(33,1)")
        .execute(&mut *guard)
        .await
        .unwrap();
    assert_eq!(store.cleanup_expired_auth_rate_limits().await.unwrap(), 0);
    guard.rollback().await.unwrap();
    let keys: Vec<Vec<u8>> = (0..101).map(|_| tag().to_vec()).collect();
    sqlx::query("WITH t AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp())-interval '2 hours' AS stamp) INSERT INTO app.auth_rate_limits(axis,key_tag,hits,last_hit_at) SELECT 'otp_request_email',key,ARRAY[stamp],stamp FROM t, unnest($1::bytea[]) AS key")
        .bind(&keys).execute(&mut connection).await.unwrap();
    assert_eq!(store.cleanup_expired_auth_rate_limits().await.unwrap(), 100);
    assert_eq!(store.cleanup_expired_auth_rate_limits().await.unwrap(), 1);
    assert_eq!(hits("otp_request_email", live).await, Some(1));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn session_axes_caps_atomic_window_and_no_refund() {
    let store = store().await;
    for (axis_index, axis, cap) in [(0, "session_ip", 120), (1, "session_token", 30)] {
        let full = tag();
        for _ in 0..cap {
            let mut keys = [tag(), tag()];
            keys[axis_index] = full;
            assert!(store.admit_session_request(keys[0], keys[1]).await.unwrap());
        }
        let mut denied = [tag(), tag()];
        denied[axis_index] = full;
        assert!(
            !store
                .admit_session_request(denied[0], denied[1])
                .await
                .unwrap()
        );
        assert_eq!(hits(axis, full).await, Some(cap));
        assert_eq!(
            hits(
                ["session_ip", "session_token"][1 - axis_index],
                denied[1 - axis_index]
            )
            .await,
            None
        );
        // Exactly the lower 60-second boundary is outside the active window.
        sqlx::query("WITH t AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp())-interval '60 seconds' AS stamp) UPDATE app.auth_rate_limits SET hits=array_fill(t.stamp,ARRAY[$1]),last_hit_at=t.stamp FROM t WHERE axis=$2 AND key_tag=$3")
            .bind(cap).bind(axis).bind(full.as_slice()).execute(&mut admin().await).await.unwrap();
        assert!(
            store
                .admit_session_request(denied[0], denied[1])
                .await
                .unwrap()
        );
        assert_eq!(hits(axis, full).await, Some(1));
    }
    let ip = tag();
    let token = tag();
    assert!(store.admit_session_request(ip, token).await.unwrap());
    // A real subsequent operation fails; the admitted count is durable.
    let mut tx = store.begin().await.unwrap();
    let account = AccountId::new();
    assert!(matches!(
        tx.insert_account_ledger_genesis(&ledger(account, Uuid::new_v4(), 1, now() - 4000))
            .await,
        Err(StoreError::Rejected(_))
    ));
    assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
    assert_eq!(hits("session_ip", ip).await, Some(1));
    assert_eq!(hits("session_token", token).await, Some(1));
    store.close().await;
    assert_eq!(
        store.admit_session_request(ip, token).await,
        Err(StoreError::Unavailable)
    );
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn session_concurrent_admission_cannot_exceed_shared_token_cap() {
    let first = store().await;
    let second = store().await;
    let ip = tag();
    let token = tag();
    let barrier = Arc::new(Barrier::new(40));
    let mut jobs = Vec::new();
    for i in 0..40 {
        let pool = if i % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        let gate = barrier.clone();
        jobs.push(tokio::spawn(async move {
            gate.wait().await;
            pool.admit_session_request(ip, token).await.unwrap()
        }));
    }
    let mut admitted = 0;
    for job in jobs {
        admitted += usize::from(job.await.unwrap());
    }
    assert_eq!(admitted, 30);
    assert_eq!(hits("session_ip", ip).await, Some(30));
    assert_eq!(hits("session_token", token).await, Some(30));
    first.close().await;
    second.close().await;
    assert!(
        !store()
            .await
            .admit_session_request(tag(), token)
            .await
            .unwrap()
    );
}
