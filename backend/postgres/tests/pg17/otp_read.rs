//! Fixtures giả, chạy trong test target pg17 duy nhất.
use super::*;
use duovault_domain::ids::{EmailIdentityId, OtpChallengeId};
use duovault_domain::otp_passkey_defence::{AccountOtpDefence, OtpPurpose};

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_defence_reopens_real_head_and_keeps_row_lock() {
    let store = store().await;
    let account = AccountId::new();
    let mut tx = store.begin().await.unwrap();
    // Missing head is not an invented genesis.
    assert!(tx.lock_otp_defence(account).await.unwrap().is_none());
    tx.insert_account_ledger_genesis(&ledger(account, Uuid::new_v4(), 1, now()))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut fixture = admin().await;
    let at: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM date_trunc('second', clock_timestamp()))::bigint",
    )
    .fetch_one(&mut fixture)
    .await
    .unwrap();
    let mut setup = fixture.begin().await.unwrap();
    sqlx::query("INSERT INTO app.account_otp_defences (account_id, suppressed_burns, last_event_at, generation) VALUES ($1, 0, to_timestamp($2), 1)")
        .bind(account.as_uuid()).bind(at).execute(&mut *setup).await.unwrap();
    let mut expected = AccountOtpDefence::genesis(account, UnixSeconds::new(at));
    for (index, (purpose, label)) in OtpPurpose::ALL
        .into_iter()
        .zip([
            "sign_in",
            "account_creation",
            "old_email_for_change",
            "new_email_for_change",
            "defensive_old_email",
        ])
        .enumerate()
    {
        let challenge = OtpChallengeId::new();
        let identity = EmailIdentityId::new();
        let now = UnixSeconds::new(at);
        assert!(matches!(
            expected.issue(challenge, purpose, identity, now),
            duovault_domain::otp_passkey_defence::OtpIssueOutcome::Issued { .. }
        ));
        let n = index + 1;
        // SQL identifiers come only from the fixed test loop above; all values bound.
        let statement = format!(
            "UPDATE app.account_otp_defences SET {label}_challenge_id=$2,
            {label}_email_identity_id=$3, {label}_issued_at=to_timestamp($4),
            {label}_expires_at=to_timestamp($4+600), {label}_failed_attempts=0,
            issue_{n}_purpose=$5, issue_{n}_email_identity_id=$3,
            issue_{n}_issued_at=to_timestamp($4), generation=generation+1,
            last_mutation_kind='challenge_issued', last_mutation_id=$2 WHERE account_id=$1"
        );
        sqlx::query(&statement)
            .bind(account.as_uuid())
            .bind(challenge.as_uuid())
            .bind(identity.as_uuid())
            .bind(at)
            .bind(label)
            .execute(&mut *setup)
            .await
            .unwrap();
        sqlx::query("INSERT INTO app.account_otp_defence_refs (account_id, identifier, identifier_kind, purpose, email_identity_id, recorded_at, resulting_generation) VALUES ($1,$2,'challenge',$3,$4,to_timestamp($5),$6)")
            .bind(account.as_uuid()).bind(challenge.as_uuid()).bind(label).bind(identity.as_uuid())
            .bind(at).bind(i64::try_from(n+1).unwrap()).execute(&mut *setup).await.unwrap();
    }
    let record = expected.to_record();
    let sign_in = &record.challenges[0];
    let real_tag = [43u8; 32];
    sqlx::query("INSERT INTO app.email_identities(identity_id,lookup_tag,tag_key_version,created_at) VALUES ($1,$2,1,to_timestamp($3))")
        .bind(sign_in.email_identity.as_uuid()).bind(real_tag.as_slice()).bind(at)
        .execute(&mut *setup).await.unwrap();
    sqlx::query("INSERT INTO app.otp_login_requests(request_tag,account_id,challenge_id,email_identity_id,code_tag,tag_key_version,created_at,expires_at) VALUES ($1,$2,$3,$4,$5,1,to_timestamp($6),to_timestamp($6+600))")
        .bind(real_tag.as_slice()).bind(account.as_uuid()).bind(sign_in.challenge_id.as_uuid())
        .bind(sign_in.email_identity.as_uuid()).bind([44u8;32].as_slice()).bind(at)
        .execute(&mut *setup).await.unwrap();
    setup.commit().await.unwrap();
    let mut first = store.begin().await.unwrap();
    let real = first
        .read_otp_login_request(&real_tag)
        .await
        .unwrap()
        .unwrap();
    let binding = real.binding().unwrap();
    assert_eq!(binding.account_id, account);
    assert_eq!(binding.challenge_id, sign_in.challenge_id);
    assert_eq!(binding.email_identity_id, sign_in.email_identity);
    assert_eq!(real.code_tag(), &[44; 32]);
    let loaded = first.lock_otp_defence(account).await.unwrap().unwrap();
    assert_eq!(loaded.to_record(), expected.to_record());
    let second = tokio::spawn({
        let store = store.clone();
        async move {
            let mut tx = store.begin().await.unwrap();
            let loaded = tx.lock_otp_defence(account).await.unwrap().unwrap();
            tx.commit().await.unwrap();
            loaded.to_record()
        }
    });
    wait_for_blocked_backend().await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), expected.to_record());
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_request_reads_decoy_without_write_and_redacts_tags() {
    let store = store().await;
    let tag = *Uuid::new_v4().as_bytes();
    let mut request = [0; 32];
    request[..16].copy_from_slice(&tag);
    let code = [42u8; 32];
    let mut conn = admin().await;
    sqlx::query("INSERT INTO app.otp_login_requests(request_tag,code_tag,tag_key_version,created_at,expires_at)
      SELECT $1,$2,1,t,t+interval '600 seconds' FROM (SELECT date_trunc('second',clock_timestamp()) AS t) AS clock")
      .bind(request.as_slice()).bind(code.as_slice()).execute(&mut conn).await.unwrap();
    let mut tx = store.begin().await.unwrap();
    let row = tx.read_otp_login_request(&request).await.unwrap().unwrap();
    assert!(row.binding().is_none());
    assert_eq!(row.code_tag(), &code);
    assert_eq!(row.tag_key_version(), 1);
    assert_eq!(row.expires_at().get() - row.created_at().get(), 600);
    assert_eq!(format!("{row:?}"), "StoredOtpLoginRequest(..)");
    assert!(tx.read_otp_login_request(&[0; 32]).await.unwrap().is_none());
    tx.commit().await.unwrap();
}
