//! Raw native negative controls only. All provisional migration rows live
//! in rollback-only transactions, never represent provider verification.
use super::{
    admin, space_transfer_fixture::joined, space_upload_fixture::reserve_and_fake_verify, store,
};
use duovault_domain::ids::{SpaceId, UploadOperationId};
use duovault_postgres::{FixtureCommitUpload, FixtureVerifiedDevice};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

struct Candidate {
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    space: SpaceId,
    migration: Uuid,
    begin: Uuid,
    hold: Uuid,
    source_storage: Uuid,
    destination_cloud: Uuid,
    destination_storage: Uuid,
    count: i64,
    bytes: i64,
    now: i64,
}
async fn stage(
    conn: &mut PgConnection,
    c: &Candidate,
    session: Uuid,
    member: Option<Uuid>,
    source_storage: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO app.space_fixture_cloud_migration_runs(migration_id,space_id,owner,member,actor_device,actor_session,source_cloud,source_storage,destination_cloud,destination_storage,source_storage_genesis_operation,epoch,policy_version,manifest_version,total_objects,total_bytes,availability_bytes,begin_operation,hold_quota_operation,begin_at,begin_txid,phase) SELECT $1,s.space_id,s.owner_account_id,$2,$3,$4,st.destination_cloud_connection_id,$5,$6,$7,st.last_operation_id,s.epoch,s.policy_version,s.manifest_version,$8,$9,$10,$11,$12,to_timestamp($13),pg_current_xact_id(),'copying' FROM app.spaces s JOIN app.space_cloud_storages st USING(space_id) WHERE s.space_id=$14")
        .bind(c.migration).bind(member).bind(c.owner.device_id.as_uuid()).bind(session).bind(source_storage).bind(c.destination_cloud).bind(c.destination_storage).bind(c.count).bind(c.bytes).bind(c.bytes+1).bind(c.begin).bind(c.hold).bind(c.now).bind(c.space.as_uuid()).execute(conn).await?;
    Ok(())
}
async fn raw_storage_begin(
    conn: &mut PgConnection,
    c: &Candidate,
    free: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app.space_cloud_storages st SET phase='copying',migration_id=r.migration_id,last_migration_id=r.migration_id,from_cloud_connection_id=r.source_cloud,from_storage_connection_id=r.source_storage,to_cloud_connection_id=r.destination_cloud,to_storage_connection_id=r.destination_storage,total_objects=r.total_objects,total_bytes=r.total_bytes,copied_objects=0,copied_bytes=0,fence_epoch=r.epoch,fence_policy_version=r.policy_version,generation=2,last_event_at=r.begin_at,last_operation_id=r.begin_operation,last_operation_kind='begin',base_generation=1,resulting_generation=2,resulting_phase='copying',resulting_destination_cloud_connection_id=r.source_cloud,resulting_destination_storage_connection_id=r.source_storage,resulting_copied_objects=0,resulting_copied_bytes=0,operation_epoch=r.epoch,operation_policy_version=r.policy_version,actor_account_id=r.owner,device_id=r.actor_device,method='vault_password',mode='manual',source_provider=a.provider,destination_provider=b.provider,source_provider_account_ref_id=a.provider_account_ref_id,destination_provider_account_ref_id=b.provider_account_ref_id,source_oauth_scope_binding_id=a.oauth_scope_binding_id,destination_oauth_scope_binding_id=b.oauth_scope_binding_id,source_serving='usable',destination_serving='usable',free_space_bytes=$2,quota_used_bytes=r.total_bytes,quota_reserved_bytes=0,quota_limit_bytes=5368709120 FROM app.space_fixture_cloud_migration_runs r JOIN app.account_cloud_connections a ON a.cloud_connection_id=r.source_cloud JOIN app.account_cloud_connections b ON b.cloud_connection_id=r.destination_cloud WHERE st.space_id=r.space_id AND r.migration_id=$1")
        .bind(c.migration).bind(free).execute(conn).await?;
    Ok(())
}
fn denied(e: &sqlx::Error) {
    assert_eq!(
        e.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
}
#[tokio::test]
async fn raw_cloud_migration_axes_witness_and_roles_fail_closed() {
    let pg = store().await;
    let (owner, member, space) = joined(&pg).await;
    let upload = reserve_and_fake_verify(&pg, owner, space).await;
    let manifest = pg
        .fake_upload_manifest_version(owner, upload.objects[0].object_id)
        .await
        .unwrap();
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        },
        manifest,
    )
    .await
    .unwrap();
    let (source_storage,count,bytes,now):(Uuid,i64,i64,i64)=sqlx::query_as("SELECT st.destination_storage_connection_id,(SELECT count(*) FROM app.space_upload_object_registry o WHERE o.space_id=st.space_id AND o.state='committed'),(SELECT sum(o.ciphertext_size)::bigint FROM app.space_upload_object_registry o WHERE o.space_id=st.space_id AND o.state='committed'),floor(extract(epoch FROM clock_timestamp()))::bigint FROM app.space_cloud_storages st WHERE st.space_id=$1")
        .bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let c = Candidate {
        owner,
        member,
        space,
        migration: Uuid::new_v4(),
        begin: Uuid::new_v4(),
        hold: Uuid::new_v4(),
        source_storage,
        destination_cloud: Uuid::new_v4(),
        destination_storage: Uuid::new_v4(),
        count,
        bytes,
        now,
    };
    // Lawful second synthetic connected genesis; exact native account ledger
    // entry. No provider proof constructed in this raw-negative suite.
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let op = Uuid::new_v4();
    let fp: [u8; 32] = Sha256::digest(op.as_bytes()).into();
    sqlx::query("INSERT INTO app.account_cloud_connections(cloud_connection_id,owner_account_id,storage_connection_id,provider,provider_account_ref_id,oauth_scope_binding_id,state_kind,created_at,last_event_at,generation,last_operation_id,last_operation_kind,last_operation_outcome,last_operation_recorded_at,last_operation_device_id,last_operation_base_generation,last_operation_resulting_generation,last_operation_resulting_state_kind) VALUES($1,$2,$3,'one_drive',$4,$5,'connected',to_timestamp($6),to_timestamp($6),1,$7,'create','applied',to_timestamp($6),$8,0,1,'connected')")
        .bind(c.destination_cloud).bind(owner.expected.account_id.as_uuid()).bind(c.destination_storage).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(now).bind(op).bind(owner.device_id.as_uuid()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) SELECT $1,$2,next_sequence,$3,'cloud_connection','create','applied',1,to_timestamp($4) FROM app.account_operation_ledgers WHERE account_id=$1")
        .bind(owner.expected.account_id.as_uuid()).bind(op).bind(fp.as_slice()).bind(now).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1")
        .bind(owner.expected.account_id.as_uuid()).bind(now).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    for (session, member, source) in [
        (
            c.member.session_id,
            Some(c.member.expected.account_id.as_uuid()),
            c.source_storage,
        ),
        (c.owner.session_id, None, c.source_storage),
        (
            c.owner.session_id,
            Some(c.member.expected.account_id.as_uuid()),
            c.destination_storage,
        ),
    ] {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        denied(
            &stage(&mut tx, &c, session, member, source)
                .await
                .unwrap_err(),
        );
        tx.rollback().await.unwrap();
    }
    for (head_bump, free) in [(false, c.bytes + 1), (true, c.bytes + 2)] {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        stage(
            &mut tx,
            &c,
            c.owner.session_id,
            Some(c.member.expected.account_id.as_uuid()),
            c.source_storage,
        )
        .await
        .unwrap();
        if head_bump {
            sqlx::query("UPDATE app.spaces SET generation=generation+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(space.as_uuid()).bind(now).execute(&mut *tx).await.unwrap();
        } else {
            // Pure manifest CAS is not the independent write fence witness.
            sqlx::query("UPDATE app.spaces SET generation=generation+1,manifest_version=manifest_version+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(space.as_uuid()).bind(now).execute(&mut *tx).await.unwrap();
        }
        denied(&raw_storage_begin(&mut tx, &c, free).await.unwrap_err());
        tx.rollback().await.unwrap();
    }
    // Valid-shaped raw provisional head with witness still cannot *commit*
    // absent actual native quota/journal/audit/covered destination plan.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    stage(
        &mut tx,
        &c,
        c.owner.session_id,
        Some(c.member.expected.account_id.as_uuid()),
        c.source_storage,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE app.spaces SET generation=generation+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(space.as_uuid()).bind(now).execute(&mut *tx).await.unwrap();
    raw_storage_begin(&mut tx, &c, c.bytes + 1).await.unwrap();
    assert!(
        sqlx::query("SET CONSTRAINTS ALL IMMEDIATE")
            .execute(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    denied(&sqlx::query("INSERT INTO app.space_fixture_object_ids(object_id,origin) VALUES($1,'cloud_migration_destination')").bind(Uuid::new_v4()).execute(&mut *tx).await.unwrap_err());
    tx.rollback().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("SELECT migration_id FROM app.space_fixture_cloud_migration_runs")
            .execute(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        stage(
            &mut tx,
            &c,
            c.owner.session_id,
            Some(c.member.expected.account_id.as_uuid()),
            c.source_storage
        )
        .await
        .is_err()
    );
    tx.rollback().await.unwrap();
    let (phase,runs,objects):(String,i64,i64)=sqlx::query_as("SELECT st.phase,(SELECT count(*) FROM app.space_fixture_cloud_migration_runs m WHERE m.space_id=st.space_id),(SELECT count(*) FROM app.space_fixture_cloud_migration_objects o WHERE o.migration_id=$2) FROM app.space_cloud_storages st WHERE st.space_id=$1")
        .bind(space.as_uuid()).bind(c.migration).fetch_one(&mut conn).await.unwrap();
    assert_eq!((phase, runs, objects), ("idle".into(), 0, 0));
}
