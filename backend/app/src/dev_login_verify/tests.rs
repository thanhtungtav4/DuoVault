#![allow(clippy::unwrap_used)]
use super::*;
use crate::dev_login_issue::{
    DevLoginIssue,
    tests::{admin, keys, request, seed, seed_with_audit_cap, store},
};
use duovault_contracts::login::LoginRequestRef;
use duovault_domain::ids::AccountId;
use duovault_postgres::OtpRequestTags;
use uuid::Uuid;
use zeroize::Zeroizing;

fn verification(reference: &LoginRequestRef, code: &[u8], installation: Uuid) -> OtpVerification {
    let reference = Zeroizing::new(serde_json::to_string(reference).unwrap());
    let text = Zeroizing::new(format!(
        r#"{{"login_request":{},"code":"{}","installation_id":"{installation}"}}"#,
        reference.as_str(),
        std::str::from_utf8(code).unwrap()
    ));
    OtpVerification::from_json_bytes(text.as_bytes()).unwrap()
}

fn wrong(code: &[u8]) -> Zeroizing<[u8; 6]> {
    let mut other = Zeroizing::new(<[u8; 6]>::try_from(code).unwrap());
    other[0] = if other[0] == b'0' { b'1' } else { b'0' };
    other
}

fn config() -> AppConfig {
    AppConfig {
        env: AppEnv::Dev,
        login: Some(keys()),
    }
}

#[test]
fn verification_refuses_nondev_and_disabled() {
    for env in [AppEnv::Dev, AppEnv::Staging, AppEnv::Production] {
        assert!(DevLoginVerify::from_config(&AppConfig { env, login: None }).is_none());
        assert_eq!(
            DevLoginVerify::from_config(&AppConfig {
                env,
                login: Some(keys())
            })
            .is_some(),
            env == AppEnv::Dev
        );
    }
}

async fn issue(
    store: &PgStore,
    config: &AppConfig,
    account_email: &str,
    ip: Ipv4Addr,
) -> (LoginRequestRef, crate::dev_login_issue::PendingOtpMail) {
    let (accepted, pending) = DevLoginIssue::from_config(config)
        .unwrap()
        .issue(store, ip, request(account_email, Uuid::new_v4()))
        .await
        .unwrap()
        .into_parts();
    (accepted.login_request, pending.unwrap())
}

async fn counts(account: AccountId) -> (i64, i64) {
    sqlx::query_as("SELECT count(*), count(*) FILTER (WHERE revoked_at IS NULL) FROM app.account_auth_sessions WHERE account_id=$1")
        .bind(account.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 17: tools/db/test_pg17.py --login-service-tests"]
async fn real_pg17_verify_wrong_correct_restart_replay_logout() {
    let store1 = store().await;
    let cfg = config();
    let keys = cfg.login.as_ref().unwrap();
    let svc = DevLoginVerify::from_config(&cfg).unwrap();
    let email = format!("verify-{}@example.test", Uuid::new_v4());
    let account = seed(&store1, keys, &email).await;
    let ip = Ipv4Addr::new(192, 0, 2, 81);
    let (reference, pending) = issue(&store1, &cfg, &email, ip).await;
    let install = Uuid::new_v4();
    assert!(
        svc.verify(
            &store1,
            ip,
            verification(&reference, &*wrong(pending.code_for_test()), install)
        )
        .await
        .unwrap()
        .is_none()
    );
    let mut tx = store1.begin().await.unwrap();
    let record = tx
        .lock_otp_defence(account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert_eq!(record.challenges[0].failed_attempts, 1);
    assert!(record.challenges[0].in_flight_attempt_id.is_none());
    tx.commit().await.unwrap();
    assert_eq!(counts(account).await, (0, 0));
    store1.close().await;
    let store2 = store().await;
    let verified = svc
        .verify(
            &store2,
            ip,
            verification(&reference, pending.code_for_test(), install),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(verified.session.level, SessionLevel::OtpOnly);
    assert_eq!(counts(account).await, (1, 1));
    assert!(
        svc.verify(
            &store2,
            ip,
            verification(&reference, pending.code_for_test(), install)
        )
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(counts(account).await, (1, 1));
    store2.close().await;
    let store3 = store().await;
    let status = svc
        .session(&store3, IpAddr::V4(ip), &verified.session_token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.level, SessionLevel::OtpOnly);
    assert_eq!(status.expires_at, verified.session.expires_at);
    svc.logout(&store3, IpAddr::V4(ip), &verified.session_token)
        .await
        .unwrap();
    svc.logout(&store3, IpAddr::V4(ip), &verified.session_token)
        .await
        .unwrap();
    assert!(
        svc.session(&store3, IpAddr::V4(ip), &verified.session_token)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(counts(account).await, (1, 0));
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 17: tools/db/test_pg17.py --login-service-tests"]
async fn real_pg17_decoy_match_and_audit_full_never_admit_or_create_session() {
    let store = store().await;
    let cfg = config();
    let keys = cfg.login.as_ref().unwrap();
    let svc = DevLoginVerify::from_config(&cfg).unwrap();
    let ip = Ipv4Addr::new(192, 0, 2, 82);
    let decoy = LoginRequestRef::from_random(random_256().unwrap());
    let digits = Zeroizing::new(*b"135790");
    let code_tag = keys.otp_code.digest(&[decoy.as_bytes(), digits.as_slice()]);
    let ref_tag = keys.login_request.digest(&[decoy.as_bytes()]);
    let mut tx = store.begin().await.unwrap();
    tx.insert_decoy_otp_request(OtpRequestTags::new(
        ref_tag.as_bytes(),
        code_tag.as_bytes(),
        1,
    ))
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let install = Uuid::new_v4();
    assert!(
        svc.verify(&store, ip, verification(&decoy, &*digits, install))
            .await
            .unwrap()
            .is_none()
    );
    let email = format!("audit-{}@example.test", Uuid::new_v4());
    let account = seed_with_audit_cap(&store, keys, &email, 1).await;
    let (reference, pending) = issue(&store, &cfg, &email, ip).await;
    for code in [
        pending.code_for_test(),
        wrong(pending.code_for_test()).as_slice(),
    ] {
        assert!(
            svc.verify(&store, ip, verification(&reference, code, install))
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut tx = store.begin().await.unwrap();
    let record = tx
        .lock_otp_defence(account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert_eq!(record.challenges[0].failed_attempts, 0);
    assert!(record.challenges[0].in_flight_attempt_id.is_none());
    tx.commit().await.unwrap();
    assert_eq!(counts(account).await, (0, 0));
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 17: tools/db/test_pg17.py --login-service-tests"]
async fn real_pg17_measure_failure_branches_and_apply_floor() {
    let store = store().await;
    let cfg = config();
    let keys = cfg.login.as_ref().unwrap();
    let svc = DevLoginVerify::from_config(&cfg).unwrap();
    let ip = Ipv4Addr::new(192, 0, 2, 83);
    let audit_email = format!("timing-audit-{}@example.test", Uuid::new_v4());
    seed_with_audit_cap(&store, keys, &audit_email, 1).await;
    let (audit_ref, audit_mail) = issue(&store, &cfg, &audit_email, ip).await;
    let unknown = format!("timing-unknown-{}@example.test", Uuid::new_v4());
    let (accepted, pending) = DevLoginIssue::from_config(&cfg)
        .unwrap()
        .issue(&store, ip, request(&unknown, Uuid::new_v4()))
        .await
        .unwrap()
        .into_parts();
    assert!(pending.is_none());
    let decoy_ref = accepted.login_request;
    let mut samples = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for _ in 0..3 {
        let email = format!("timing-{}@example.test", Uuid::new_v4());
        seed(&store, keys, &email).await;
        let (reference, pending) = issue(&store, &cfg, &email, ip).await;
        for _ in 0..4 {
            let missing = LoginRequestRef::from_random(random_256().unwrap());
            let bad = wrong(pending.code_for_test());
            for (index, req) in [
                verification(&missing, &*bad, Uuid::new_v4()),
                verification(&decoy_ref, &*bad, Uuid::new_v4()),
                verification(&reference, &*bad, Uuid::new_v4()),
                verification(&audit_ref, audit_mail.code_for_test(), Uuid::new_v4()),
            ]
            .into_iter()
            .enumerate()
            {
                let start = std::time::Instant::now();
                assert!(svc.verify_inner(&store, ip, req).await.unwrap().is_none());
                samples[index].push(start.elapsed().as_micros());
            }
        }
    }
    for (name, values) in ["missing", "unknown-decoy", "wrong", "audit-full"]
        .into_iter()
        .zip(&mut samples)
    {
        values.sort_unstable();
        println!(
            "unpaced {name} n={} min={} median={} max={} us",
            values.len(),
            values[0],
            values[values.len() / 2],
            values[values.len() - 1]
        );
    }
    // All unsuccessful results, including a deliberately capped device, use
    // the same minimum response delay. This is a floor, not constant time.
    let missing = LoginRequestRef::from_random(random_256().unwrap());
    let install = Uuid::new_v4();
    let capped_ip = Ipv4Addr::new(192, 0, 2, 84);
    let rate_ip = keys
        .rate_limit
        .digest(&[b"otp_verify_ip", &capped_ip.octets()]);
    let rate_device = keys
        .rate_limit
        .digest(&[b"otp_verify_device", install.as_bytes()]);
    for _ in 0..20 {
        assert!(
            store
                .admit_otp_verification(*rate_ip.as_bytes(), *rate_device.as_bytes())
                .await
                .unwrap()
        );
    }
    let paced_email = format!("timing-paced-{}@example.test", Uuid::new_v4());
    seed(&store, keys, &paced_email).await;
    let (paced_ref, paced_mail) = issue(&store, &cfg, &paced_email, ip).await;
    let paced_wrong = wrong(paced_mail.code_for_test());
    for (name, request_ip, req) in [
        (
            "wrong",
            ip,
            verification(&paced_ref, &*paced_wrong, Uuid::new_v4()),
        ),
        (
            "missing",
            ip,
            verification(&missing, b"000000", Uuid::new_v4()),
        ),
        (
            "unknown-decoy",
            ip,
            verification(&decoy_ref, b"000000", Uuid::new_v4()),
        ),
        (
            "audit-full",
            ip,
            verification(&audit_ref, b"000000", Uuid::new_v4()),
        ),
        (
            "rate-capped",
            capped_ip,
            verification(&missing, b"000000", install),
        ),
    ] {
        let start = std::time::Instant::now();
        assert!(svc.verify(&store, request_ip, req).await.unwrap().is_none());
        assert!(start.elapsed() >= FAILURE_FLOOR);
        println!("paced {name} {} us", start.elapsed().as_micros());
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 17: tools/db/test_pg17.py --login-service-tests"]
async fn real_pg17_fifth_wrong_burns_and_correct_only_evicts_oldest() {
    let store = store().await;
    let cfg = config();
    let keys = cfg.login.as_ref().unwrap();
    let svc = DevLoginVerify::from_config(&cfg).unwrap();
    let ip = Ipv4Addr::new(192, 0, 2, 85);
    let email = format!("burn-fixture-{}@example.test", Uuid::new_v4());
    let account = seed(&store, keys, &email).await;
    let (reference, pending) = issue(&store, &cfg, &email, ip).await;
    let incorrect = wrong(pending.code_for_test());
    for _ in 0..5 {
        assert!(
            svc.verify(
                &store,
                ip,
                verification(&reference, &*incorrect, Uuid::new_v4())
            )
            .await
            .unwrap()
            .is_none()
        );
    }
    assert!(
        svc.verify(
            &store,
            ip,
            verification(&reference, pending.code_for_test(), Uuid::new_v4())
        )
        .await
        .unwrap()
        .is_none()
    );
    let mut tx = store.begin().await.unwrap();
    assert!(
        tx.lock_otp_defence(account)
            .await
            .unwrap()
            .unwrap()
            .to_record()
            .challenges
            .is_empty()
    );
    tx.commit().await.unwrap();
    assert_eq!(counts(account).await, (0, 0));

    // Five pre-existing sessions, inserted into a disposable fixture only.
    // Verify itself must use app role and the real OTP transaction to evict.
    let email = format!("slots-fixture-{}@example.test", Uuid::new_v4());
    let account = seed(&store, keys, &email).await;
    let mut conn = admin().await;
    let mut tokens = Vec::new();
    for slot in 1..=5_i16 {
        let token = SessionToken::from_random(random_256().unwrap());
        let tag = keys.session_token.digest(&[token.as_bytes()]);
        sqlx::query("INSERT INTO app.account_auth_sessions(session_id,account_id,slot,device_id,email_identity_id,level,token_tag,tag_key_version,issued_at,expires_at) SELECT $1,account_id,$2,$3,current_identity_id,'otp_only',$4,1,t.issued,t.issued+interval '7 days' FROM app.account_email_changes CROSS JOIN LATERAL (SELECT date_trunc('second',clock_timestamp())-($5::bigint*interval '10 seconds') AS issued) t WHERE account_id=$6")
            .bind(Uuid::new_v4()).bind(slot).bind(Uuid::new_v4()).bind(tag.as_bytes().as_slice()).bind(i64::from(6-slot)).bind(account.as_uuid()).execute(&mut conn).await.unwrap();
        tokens.push(token);
    }
    let (reference, pending) = issue(&store, &cfg, &email, ip).await;
    assert!(
        svc.verify(
            &store,
            ip,
            verification(&reference, &*wrong(pending.code_for_test()), Uuid::new_v4())
        )
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(counts(account).await, (5, 5));
    for token in &tokens {
        assert!(
            svc.session(&store, IpAddr::V4(ip), token)
                .await
                .unwrap()
                .is_some()
        );
    }
    let created = svc
        .verify(
            &store,
            ip,
            verification(&reference, pending.code_for_test(), Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(counts(account).await, (6, 5));
    assert!(
        svc.session(&store, IpAddr::V4(ip), &tokens[0])
            .await
            .unwrap()
            .is_none()
    );
    for token in &tokens[1..] {
        assert!(
            svc.session(&store, IpAddr::V4(ip), token)
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        svc.session(&store, IpAddr::V4(ip), &created.session_token)
            .await
            .unwrap()
            .is_some()
    );
    let reason: String = sqlx::query_scalar("SELECT revoke_reason FROM app.account_auth_sessions WHERE account_id=$1 AND revoked_at IS NOT NULL")
        .bind(account.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(reason, "session_limit");
}

#[test]
fn session_rate_ip_groups_ipv6_64_and_mapped_v4() {
    let cfg = config();
    let svc = DevLoginVerify::from_config(&cfg).unwrap();
    let tag = |text: &str| svc.session_ip_tag(text.parse().unwrap());
    assert_eq!(
        tag("2001:db8:1:2::1").as_bytes(),
        tag("2001:db8:1:2:ffff:ffff:ffff:ffff").as_bytes()
    );
    assert_ne!(
        tag("2001:db8:1:2::1").as_bytes(),
        tag("2001:db8:1:3::1").as_bytes()
    );
    assert_eq!(
        tag("::ffff:192.0.2.1").as_bytes(),
        tag("192.0.2.1").as_bytes()
    );
    assert_ne!(tag("192.0.2.1").as_bytes(), tag("192.0.2.2").as_bytes());
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 17: tools/db/test_pg17.py --login-service-tests"]
async fn real_pg17_session_logout_cap_preserves_session_then_expires() {
    let store = store().await;
    let cfg = config();
    let keys = cfg.login.as_ref().unwrap();
    let svc = DevLoginVerify::from_config(&cfg).unwrap();
    let email = format!("limit-session-{}@example.test", Uuid::new_v4());
    let account = seed(&store, keys, &email).await;
    let issue_ip = Ipv4Addr::new(192, 0, 2, 86);
    let (reference, pending) = issue(&store, &cfg, &email, issue_ip).await;
    let verified = svc
        .verify(
            &store,
            issue_ip,
            verification(&reference, pending.code_for_test(), Uuid::new_v4()),
        )
        .await
        .unwrap()
        .unwrap();
    let ip1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let ip2: IpAddr = "2001:db8:1:2:ffff::2".parse().unwrap();
    for _ in 0..30 {
        assert!(
            svc.session(&store, ip1, &verified.session_token)
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(matches!(
        svc.logout(&store, ip2, &verified.session_token).await,
        Err(VerifyError::Unavailable)
    ));
    let token_tag = keys
        .session_token
        .digest(&[verified.session_token.as_bytes()]);
    assert!(
        store
            .lookup_otp_session(*token_tag.as_bytes(), token_tag.version().get())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(counts(account).await, (1, 1));
    let rate_tag = keys
        .rate_limit
        .digest(&[b"session_token", token_tag.as_bytes()]);
    // Guard-valid disposable fixture at lower half-open boundary. It is
    // exactly the token HMAC rate tag, not the bearer or storage tag itself.
    sqlx::query("WITH t AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp())-interval '60 seconds' AS stamp) UPDATE app.auth_rate_limits SET hits=array_fill(t.stamp,ARRAY[30]),last_hit_at=t.stamp FROM t WHERE axis='session_token' AND key_tag=$1")
        .bind(rate_tag.as_bytes().as_slice()).execute(&mut admin().await).await.unwrap();
    svc.logout(&store, ip2, &verified.session_token)
        .await
        .unwrap();
    assert!(
        store
            .lookup_otp_session(*token_tag.as_bytes(), token_tag.version().get())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(counts(account).await, (1, 0));
}
