//! Test only: actual fake-provider TCP source inventory, capacity, and
//! destination-only verified purge; native PG storage/quota/ledger, with
//! independent actual source read-proxy TCP before/after abort.
#![allow(clippy::unwrap_used)]
use crate::{
    dev_lifecycle_http::secondary_for_failure_test,
    dev_login_issue::tests::{admin, store},
    dev_read_http::{
        assert_current_source_read_tcp, fixture_bytes, http, listen, publish, setup_member, token,
    },
    dev_space_http::fixture::{create_input, seed_actor},
    dev_transfer_http::stage_cloud_test_upload,
};
use duovault_domain::{
    ids::{
        DeviceOperationId, SensitiveOperationId, SpaceCloudMigrationId,
        SpaceCloudMigrationOperationId, SpaceId, TicketId, UploadOperationId,
    },
    invite::UnixSeconds,
    lease::PolicyVersion,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
};
use duovault_postgres::{
    FixtureCloudMigrationInput, FixtureCloudMigrationProof, FixtureCloudMigrationPurgeProof,
    FixtureCommitUpload, FixtureReadPresentation, FixtureVerifiedDevice, PgStore,
};
use duovault_token_broker::fake_provider::transfer_capable_router;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::Connection;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use uuid::Uuid;

async fn db_now() -> UnixSeconds {
    UnixSeconds::new(
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut admin().await)
            .await
            .unwrap(),
    )
}

// Old ticket native permit remains authorized only for its actual source
// ciphertext. Read the exact provider range over TCP before recording egress.
async fn serve_old_source(
    pg: &PgStore,
    ticket: TicketId,
    provider: SocketAddr,
    read: &str,
    connection: Uuid,
    object: Uuid,
    expected: &[u8],
) {
    let len = u64::try_from(expected.len()).unwrap();
    let permit = pg.permit_fake_read_chunk(ticket, len).await.unwrap();
    let scope = pg.serve_fake_read_permit(permit.permit).await.unwrap();
    assert_eq!(
        (scope.connection, scope.object, scope.start, scope.len),
        (connection, object, 0, len)
    );
    let mut socket = TcpStream::connect(provider).await.unwrap();
    let request = format!(
        "GET /internal/fake/v1/objects/{connection}/{object}/range HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {read}\r\nRange: bytes=0-{}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        len - 1
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        socket.take(8192).read_to_end(&mut raw),
    )
    .await
    .unwrap()
    .unwrap();
    let cut = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..cut]).unwrap();
    assert_eq!(head.split_whitespace().nth(1), Some("206"));
    assert_eq!(&raw[cut + 4..], expected);
    pg.egress_fake_read_permit(permit.permit, len)
        .await
        .unwrap();
    pg.finish_fake_read_ticket(ticket, true).await.unwrap();
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum RevokeAt {
    Copying,
    Aborted,
}

#[allow(clippy::too_many_arguments)]
async fn revoke_during_storage(
    pg: &PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    lost: FixtureVerifiedDevice,
    space: SpaceId,
    migration: SpaceCloudMigrationId,
    source_cloud: Uuid,
    source_object: Uuid,
    destination: Uuid,
    expected_phase: &str,
    presentation: FixtureReadPresentation,
    old_inflight: TicketId,
    old_write: duovault_postgres::FixtureWriteTicket,
    version: i64,
) {
    // Native old in-flight permit created before security mutation, with no
    // recorded egress. Every post-revocation byte must deny.
    let permit = pg.permit_fake_read_chunk(old_inflight, 1024).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    let op = DeviceOperationId::new();
    let at = db_now().await;
    let proof = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(op.as_uuid()).unwrap(),
        SensitiveAction::RevokeDevice {
            target_device: lost.device_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        duovault_postgres::fixture_device_grant_binding(owner, op, lost.device_id, false),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    assert_eq!(
        pg.revoke_fake_device(owner, lost.device_id, op, proof)
            .await
            .unwrap(),
        duovault_postgres::FixtureDeviceMutation::Applied
    );
    let revoked:bool=sqlx::query_scalar("SELECT d.status='revoked' AND a.revoked_at IS NOT NULL FROM app.account_devices d JOIN app.account_auth_sessions a ON a.account_id=d.account_id WHERE d.account_id=$1 AND d.device_id=$2 AND a.session_id=$3")
        .bind(owner.expected.account_id.as_uuid()).bind(lost.device_id.as_uuid()).bind(lost.session_id).fetch_one(&mut admin().await).await.unwrap();
    assert!(revoked);
    let (phase,run_phase,quota,cloud,object_state,locked,head):(String,String,String,Uuid,String,bool,i64)=sqlx::query_as("SELECT st.phase,m.phase,q.state,st.destination_cloud_connection_id,o.state,l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=m.space_id),s.upload_state_version FROM app.space_fixture_cloud_migration_runs m JOIN app.space_cloud_storages st USING(space_id) JOIN app.spaces s USING(space_id) JOIN app.space_lifecycles l USING(space_id) JOIN app.account_quota_ledger_entries q ON q.account_id=m.owner AND q.entry_id=m.migration_id JOIN app.space_fixture_cloud_migration_objects o ON o.migration_id=m.migration_id WHERE m.migration_id=$1 AND o.source_object=$2 AND o.destination_object=$3")
        .bind(migration.as_uuid()).bind(source_object).bind(destination).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        (
            phase.as_str(),
            run_phase.as_str(),
            quota.as_str(),
            cloud,
            object_state.as_str(),
            locked,
            head
        ),
        (
            expected_phase,
            expected_phase,
            "held",
            source_cloud,
            "reserved",
            true,
            version + 1
        )
    );
    assert!(pg.consume_fake_read_ticket(presentation).await.is_err());
    assert!(
        pg.egress_fake_read_permit(permit.permit, 1024)
            .await
            .is_err()
    );
    assert!(pg.permit_fake_read_chunk(old_inflight, 1).await.is_err());
    let bytes: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(old_inflight.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(bytes, 0);
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
    assert!(
        pg.finish_fake_write_ticket(
            old_write.ticket_id,
            old_write.body_digest,
            old_write.byte_count
        )
        .await
        .is_err()
    );
    // Copy phase has no destination purge authority yet; aborted phase
    // retains exact destination-only cleanup claim even while security locked.
    let claim = pg
        .claim_fake_cloud_migration_purge(migration, Uuid::new_v4())
        .await
        .unwrap();
    if expected_phase == "copying" {
        assert!(claim.is_none())
    } else {
        assert_eq!(claim.unwrap().object, destination)
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_cloud_migration_tcp_begin_abort_verified_cleanup_old_upload_never_revives() {
    run_cloud_migration(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_cloud_migration_tcp_device_revoke_preserves_copying_and_aborted_obligations() {
    run_cloud_migration(Some(RevokeAt::Copying)).await;
    run_cloud_migration(Some(RevokeAt::Aborted)).await;
}
async fn run_cloud_migration(revoke_at: Option<RevokeAt>) {
    let pg = store().await;
    let (mut owner, source_cloud) = seed_actor(&pg).await;
    let (member, _) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    pg.bind_fake_verified_device(member).await.unwrap();
    let lost = if revoke_at.is_some() {
        Some(secondary_for_failure_test(&pg, &mut owner).await)
    } else {
        None
    };
    // Same owner, distinct actual connected genesis (provider identity and
    // pair distinct), created by native schema app writer, no live provider.
    let destination_cloud = Uuid::new_v4();
    let destination_storage = Uuid::new_v4();
    let destination_operation = Uuid::new_v4();
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let at = db_now().await;
    sqlx::query("INSERT INTO app.account_cloud_connections(cloud_connection_id,owner_account_id,storage_connection_id,provider,provider_account_ref_id,oauth_scope_binding_id,state_kind,created_at,last_event_at,generation,last_operation_id,last_operation_kind,last_operation_outcome,last_operation_recorded_at,last_operation_device_id,last_operation_base_generation,last_operation_resulting_generation,last_operation_resulting_state_kind) VALUES($1,$2,$3,'one_drive',$4,$5,'connected',to_timestamp($6),to_timestamp($6),1,$7,'create','applied',to_timestamp($6),$8,0,1,'connected')")
        .bind(destination_cloud).bind(owner.expected.account_id.as_uuid()).bind(destination_storage).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(at.get()).bind(destination_operation).bind(owner.device_id.as_uuid()).execute(&mut *tx).await.unwrap();
    let fingerprint: [u8; 32] = Sha256::digest(destination_operation.as_bytes()).into();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) SELECT $1,$2,next_sequence,$3,'cloud_connection','create','applied',1,to_timestamp($4) FROM app.account_operation_ledgers WHERE account_id=$1")
        .bind(owner.expected.account_id.as_uuid()).bind(destination_operation).bind(fingerprint.as_slice()).bind(at.get()).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1")
        .bind(owner.expected.account_id.as_uuid()).bind(at.get()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let create = create_input(source_cloud);
    let space = create.space_id;
    pg.create_fake_space(owner, create).await.unwrap();
    setup_member(&pg, owner, member, space).await;
    let sw = token();
    let sr = token();
    let sd = token();
    let dw = token();
    let dr = token();
    let dd = token();
    let (source, _s) = listen(transfer_capable_router(&sw, &sd, &sr).unwrap()).await;
    let (dest, _d) = listen(transfer_capable_router(&dw, &dd, &dr).unwrap()).await;
    let bytes = fixture_bytes(1024);
    let source_object = publish(&pg, owner, space, source_cloud, source, &sw, &bytes).await;
    let (old_upload, old_object, _) = stage_cloud_test_upload(
        &pg,
        owner,
        space,
        source_cloud,
        source,
        &sw,
        &fixture_bytes(54),
        true,
    )
    .await;
    let (_, _, inflight) = stage_cloud_test_upload(
        &pg,
        owner,
        space,
        source_cloud,
        source,
        &sw,
        &fixture_bytes(22),
        false,
    )
    .await;
    let (source_storage,e,p,version,manifest):(Uuid,i64,i64,i64,i64)=sqlx::query_as("SELECT st.destination_storage_connection_id,s.epoch,s.policy_version,s.upload_state_version,s.manifest_version FROM app.spaces s JOIN app.space_cloud_storages st USING(space_id) WHERE s.space_id=$1")
        .bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let mut input = FixtureCloudMigrationInput {
        space,
        migration: SpaceCloudMigrationId::new(),
        operation: SpaceCloudMigrationOperationId::new(),
        source_cloud: source_cloud.as_uuid(),
        source_storage,
        destination_cloud,
        destination_storage,
        epoch: Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(p).unwrap()),
    };
    let issued_actor = lost.unwrap_or(owner);
    let owner_lease = pg.issue_fake_read_lease(issued_actor, space).await.unwrap();
    let issued = pg
        .issue_fake_read_ticket(
            issued_actor,
            space,
            owner_lease.lease_id,
            source_object,
            0,
            1024,
            false,
        )
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(issued_actor, issued.ticket_id)
        .await
        .unwrap();
    let old_presentation = FixtureReadPresentation {
        ticket: issued.ticket_id,
        challenge: challenge.challenge_id,
        proof: challenge.proof,
        start: 0,
        len: 1024,
    };
    let member_lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    let old = pg
        .issue_fake_read_ticket(
            member,
            space,
            member_lease.lease_id,
            source_object,
            0,
            1024,
            false,
        )
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(member, old.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(FixtureReadPresentation {
        ticket: old.ticket_id,
        challenge: challenge.challenge_id,
        proof: challenge.proof,
        start: 0,
        len: 1024,
    })
    .await
    .unwrap();
    let inventory = pg
        .fake_cloud_migration_inventory(owner, input)
        .await
        .unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].object, source_object);
    // Independent actual fake-provider metadata (digest derived from stored
    // ciphertext, not from caller registry labels) and capacity over TCP.
    for o in &inventory {
        let path = format!(
            "/internal/fake/v1/objects/{}/{}/copy-status",
            input.source_cloud, o.object
        );
        let (status, raw) = http(source, "GET", &path, &sw, &[], 4096).await;
        assert_eq!(status, Some(200));
        let value: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(value["connection"], input.source_cloud.to_string());
        assert_eq!(value["object"], o.object.to_string());
        assert_eq!(value["state"], "complete");
        assert_eq!(value["size"], o.bytes);
        assert_eq!(value["sha256"], format!("{:x}", Sha256::digest(&bytes)));
        assert_eq!(o.digest, <[u8; 32]>::from(Sha256::digest(&bytes)));
    }
    let path = format!("/internal/fake/v1/capacity/{destination_cloud}");
    let (status, raw) = http(dest, "GET", &path, &dw, &[], 4096).await;
    assert_eq!(status, Some(200));
    let capacity: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(capacity["connection"], destination_cloud.to_string());
    let free = capacity["available_bytes"].as_u64().unwrap();
    let at = db_now().await;
    let until = UnixSeconds::new(at.get() + 60);
    // Test-only dedicated verified reauthentication fixture, no real PoP.
    pg.begin_fake_cloud_migration(
        owner,
        input,
        FixtureCloudMigrationProof::from_server_verification(
            owner, input, inventory, free, at, until,
        ),
    )
    .await
    .unwrap();
    let (phase,quota,held,v,actual_manifest,destination):(String,String,i64,i64,i64,Uuid)=sqlx::query_as("SELECT st.phase,q.state,q.bytes::bigint,s.upload_state_version,s.manifest_version,o.destination_object FROM app.space_fixture_cloud_migration_runs m JOIN app.space_cloud_storages st USING(space_id) JOIN app.spaces s USING(space_id) JOIN app.account_quota_ledger_entries q ON q.account_id=m.owner AND q.entry_id=m.migration_id JOIN app.space_fixture_cloud_migration_objects o ON o.migration_id=m.migration_id WHERE m.migration_id=$1")
        .bind(input.migration.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        (phase, quota, held, v, actual_manifest),
        ("copying".into(), "held".into(), 1024, version + 1, manifest)
    );
    assert_ne!(destination, source_object);
    assert_current_source_read_tcp(
        &pg,
        owner,
        member,
        space,
        source_object,
        destination,
        source,
        &sr,
        &bytes,
    )
    .await;
    if revoke_at == Some(RevokeAt::Copying) {
        revoke_during_storage(
            &pg,
            owner,
            member,
            lost.unwrap(),
            space,
            input.migration,
            input.source_cloud,
            source_object,
            destination,
            "copying",
            old_presentation,
            old.ticket_id,
            inflight,
            version + 1,
        )
        .await;
        return;
    }
    if revoke_at.is_none() {
        pg.consume_fake_read_ticket(old_presentation).await.unwrap();
        serve_old_source(
            &pg,
            issued.ticket_id,
            source,
            &sr,
            input.source_cloud,
            source_object,
            &bytes,
        )
        .await;
    }
    assert!(
        pg.finish_fake_write_ticket(
            inflight.ticket_id,
            inflight.body_digest,
            inflight.byte_count
        )
        .await
        .is_err()
    );
    assert!(
        pg.claim_fake_cloud_migration_purge(input.migration, Uuid::new_v4())
            .await
            .unwrap()
            .is_none()
    );
    let begun:i64=sqlx::query_scalar("SELECT count(*) FROM app.notification_deliveries WHERE source_kind='space_cloud_migration' AND subkind='begun' AND state_kind='pending' AND context_space_id=$1 AND source_operation_id=$2 AND recipient_account_id=ANY($3)")
        .bind(space.as_uuid()).bind(input.operation.as_uuid()).bind(vec![owner.expected.account_id.as_uuid(),member.expected.account_id.as_uuid()]).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(begun, if lost.is_some() { 5 } else { 4 });
    input.operation = SpaceCloudMigrationOperationId::new();
    pg.abort_fake_cloud_migration(owner, input).await.unwrap();
    let (phase,quota,v):(String,String,i64)=sqlx::query_as("SELECT st.phase,q.state,s.upload_state_version FROM app.space_fixture_cloud_migration_runs m JOIN app.space_cloud_storages st USING(space_id) JOIN app.spaces s USING(space_id) JOIN app.account_quota_ledger_entries q ON q.account_id=m.owner AND q.entry_id=m.migration_id WHERE m.migration_id=$1").bind(input.migration.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        (phase, quota, v),
        ("aborted_cleanup_pending".into(), "held".into(), version + 2)
    );
    assert_current_source_read_tcp(
        &pg,
        owner,
        member,
        space,
        source_object,
        destination,
        source,
        &sr,
        &bytes,
    )
    .await;
    if revoke_at == Some(RevokeAt::Aborted) {
        revoke_during_storage(
            &pg,
            owner,
            member,
            lost.unwrap(),
            space,
            input.migration,
            input.source_cloud,
            source_object,
            destination,
            "aborted_cleanup_pending",
            old_presentation,
            old.ticket_id,
            inflight,
            version + 2,
        )
        .await;
        return;
    }
    serve_old_source(
        &pg,
        old.ticket_id,
        source,
        &sr,
        input.source_cloud,
        source_object,
        &bytes,
    )
    .await;
    let aborted:i64=sqlx::query_scalar("SELECT count(*) FROM app.notification_deliveries WHERE source_kind='space_cloud_migration' AND subkind='aborted' AND state_kind='pending' AND context_space_id=$1 AND source_operation_id=$2 AND recipient_account_id=ANY($3)")
        .bind(space.as_uuid()).bind(input.operation.as_uuid()).bind(vec![owner.expected.account_id.as_uuid(),member.expected.account_id.as_uuid()]).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(aborted, 4);
    // Direct role cannot mark terminal before verified exact destination purge.
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query("UPDATE app.space_fixture_cloud_migration_runs SET phase='complete',cleanup_operation=$2,release_quota_operation=$3,cleanup_at=date_trunc('second',clock_timestamp()) WHERE migration_id=$1")
        .bind(input.migration.as_uuid()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).execute(&mut *tx).await.is_err());
    tx.rollback().await.unwrap();
    let claim = pg
        .claim_fake_cloud_migration_purge(input.migration, Uuid::new_v4())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claim.object, destination);
    assert_eq!(claim.destination_cloud, destination_cloud);
    let object_path = format!("/internal/fake/v1/objects/{destination_cloud}/{destination}");
    let (status, raw) = http(
        dest,
        "GET",
        &format!("{object_path}/verification"),
        &dd,
        &[],
        4096,
    )
    .await;
    assert_eq!(status, Some(200));
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["state"],
        "unknown"
    );
    assert_eq!(
        http(dest, "DELETE", &object_path, &dd, &[], 4096).await.0,
        Some(204)
    );
    let (status, raw) = http(
        dest,
        "GET",
        &format!("{object_path}/verification"),
        &dd,
        &[],
        4096,
    )
    .await;
    assert_eq!(status, Some(200));
    let verified: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(verified["state"], "absent");
    assert_eq!(verified["object"], destination.to_string());
    assert_eq!(verified["connection"], destination_cloud.to_string());
    pg.complete_fake_cloud_migration_purge(
        FixtureCloudMigrationPurgeProof::from_server_verification(claim, db_now().await),
    )
    .await
    .unwrap();
    let (phase,quota,version_after,source_after):(String,String,i64,Uuid)=sqlx::query_as("SELECT st.phase,q.state,s.upload_state_version,st.destination_cloud_connection_id FROM app.space_fixture_cloud_migration_runs m JOIN app.space_cloud_storages st USING(space_id) JOIN app.spaces s USING(space_id) JOIN app.account_quota_ledger_entries q ON q.account_id=m.owner AND q.entry_id=m.migration_id WHERE m.migration_id=$1").bind(input.migration.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        (phase, quota, version_after, source_after),
        (
            "idle".into(),
            "released".into(),
            version + 3,
            input.source_cloud
        )
    );
    assert!(
        pg.finish_fake_write_ticket(
            inflight.ticket_id,
            inflight.body_digest,
            inflight.byte_count
        )
        .await
        .is_err()
    );
    assert!(
        pg.fake_upload_manifest_version(owner, old_object)
            .await
            .is_err()
    );
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: old_upload,
                operation_id: UploadOperationId::new()
            },
            u64::try_from(manifest).unwrap()
        )
        .await
        .is_err()
    );
    assert!(
        pg.claim_fake_cloud_migration_purge(input.migration, Uuid::new_v4())
            .await
            .unwrap()
            .is_none()
    );
    assert_current_source_read_tcp(
        &pg,
        owner,
        member,
        space,
        source_object,
        destination,
        source,
        &sr,
        &bytes,
    )
    .await;
    // Actual fresh source publication proves terminal reopen rather than
    // universally failing all writes because historical quota is present.
    let fresh = publish(
        &pg,
        owner,
        space,
        source_cloud,
        source,
        &sw,
        &fixture_bytes(77),
    )
    .await;
    assert_ne!(fresh, source_object);
    assert_ne!(fresh, destination);
}
