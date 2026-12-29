-- Explicit definitive provider-failure receipt, fixture only.
-- PROVISIONAL reordered prior 0057 catalog pin; measure before executing.
BEGIN;

-- Exact prior catalog/ACL fingerprint; ignores ledger contents.
DO $preflight$
DECLARE observed text;
BEGIN
    SELECT actual INTO observed FROM (
WITH ns AS (
    SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = 'app'
), user_ns AS (
    SELECT oid, nspname, nspowner, nspacl
        FROM pg_catalog.pg_namespace
        WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'
), acl_objects (kind, identity, owner_oid, privileges) AS (
    SELECT 'database', pg_catalog.jsonb_build_array('database'), d.datdba,
            COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))
        FROM pg_catalog.pg_database AS d
        WHERE d.datname = pg_catalog.current_database()
    UNION ALL
    SELECT 'schema', pg_catalog.jsonb_build_array(n.nspname), n.nspowner,
            COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
        FROM user_ns AS n
    UNION ALL
    SELECT 'relation', pg_catalog.jsonb_build_array(n.nspname, c.relname),
            c.relowner, COALESCE(c.relacl, CASE WHEN c.relkind = 'S'
                THEN pg_catalog.acldefault('s', c.relowner)
                ELSE pg_catalog.acldefault('r', c.relowner) END)
        FROM pg_catalog.pg_class AS c JOIN user_ns AS n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    UNION ALL
    SELECT 'column', pg_catalog.jsonb_build_array(n.nspname, c.relname, a.attname),
            c.relowner, a.attacl
        FROM pg_catalog.pg_attribute AS a
        JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid
        JOIN user_ns AS n ON n.oid = c.relnamespace
        WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
    UNION ALL
    SELECT 'function', pg_catalog.jsonb_build_array(n.nspname, p.proname,
            pg_catalog.pg_get_function_identity_arguments(p.oid)),
            p.proowner, COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
        FROM pg_catalog.pg_proc AS p JOIN user_ns AS n ON n.oid = p.pronamespace
    UNION ALL
    SELECT 'type', pg_catalog.jsonb_build_array(n.nspname, t.typname),
            t.typowner, COALESCE(t.typacl, pg_catalog.acldefault('T', t.typowner))
        FROM pg_catalog.pg_type AS t JOIN user_ns AS n ON n.oid = t.typnamespace
    UNION ALL
    SELECT 'default', pg_catalog.jsonb_build_array(n.nspname,
            pg_catalog.pg_get_userbyid(d.defaclrole), d.defaclobjtype),
            d.defaclrole, d.defaclacl
        FROM pg_catalog.pg_default_acl AS d
        LEFT JOIN user_ns AS n ON n.oid = d.defaclnamespace
        WHERE d.defaclnamespace = 0 OR n.oid IS NOT NULL
), facts (fact) AS (
    SELECT pg_catalog.concat_ws('|', 'rel', c.relname, c.relkind,
            c.relrowsecurity, c.relforcerowsecurity,
            CASE WHEN c.relkind IN ('i', 'I')
                THEN pg_catalog.pg_get_indexdef(c.oid) END)
        FROM pg_catalog.pg_class AS c
        WHERE c.relnamespace = (SELECT oid FROM ns)
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'col', c.relname, a.attnum, a.attname,
            pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull,
            pg_catalog.pg_get_expr(d.adbin, d.adrelid))
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_attribute AS a ON a.attrelid = c.oid
        LEFT JOIN pg_catalog.pg_attrdef AS d
            ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        WHERE c.relnamespace = (SELECT oid FROM ns)
            AND c.relkind NOT IN ('i', 'I')
            AND a.attnum > 0 AND NOT a.attisdropped
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'con', k.conrelid::pg_catalog.regclass,
            k.conname, k.convalidated, pg_catalog.pg_get_constraintdef(k.oid))
        FROM pg_catalog.pg_constraint AS k
        WHERE k.connamespace = (SELECT oid FROM ns)
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'trg', c.relname, t.tgenabled,
            pg_catalog.pg_get_triggerdef(t.oid))
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_trigger AS t ON t.tgrelid = c.oid
        WHERE c.relnamespace = (SELECT oid FROM ns) AND NOT t.tgisinternal
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'fn', p.proname,
            pg_catalog.pg_get_function_identity_arguments(p.oid), p.prosecdef,
            p.proconfig, pg_catalog.md5(p.prosrc))
        FROM pg_catalog.pg_proc AS p
        WHERE p.pronamespace = (SELECT oid FROM ns)
    UNION ALL
    SELECT pg_catalog.jsonb_build_array('acl-owner', a.kind, a.identity,
            CASE WHEN a.kind = 'database' THEN pg_catalog.jsonb_build_array('database-owner')
                ELSE pg_catalog.jsonb_build_array('role', pg_catalog.pg_get_userbyid(a.owner_oid)) END)::text
        FROM acl_objects AS a WHERE a.kind <> 'column'
    UNION ALL
    SELECT pg_catalog.jsonb_build_array('acl', a.kind, a.identity,
            CASE WHEN a.kind = 'database' AND x.grantor = a.owner_oid
                THEN pg_catalog.jsonb_build_array('database-owner')
                ELSE pg_catalog.jsonb_build_array('role', pg_catalog.pg_get_userbyid(x.grantor)) END,
            CASE WHEN x.grantee = 0 THEN pg_catalog.jsonb_build_array('public')
                WHEN a.kind = 'database' AND x.grantee = a.owner_oid THEN pg_catalog.jsonb_build_array('database-owner')
                ELSE pg_catalog.jsonb_build_array('role', pg_catalog.pg_get_userbyid(x.grantee)) END,
            x.privilege_type, x.is_grantable)::text
        FROM acl_objects AS a CROSS JOIN LATERAL pg_catalog.aclexplode(a.privileges) AS x
    UNION ALL
    SELECT pg_catalog.jsonb_build_array('rls-policy', n.nspname, c.relname,
            p.polname, p.polcmd, p.polpermissive,
            ARRAY(SELECT role_name FROM (
                SELECT CASE WHEN role_oid = 0 THEN NULL
                    ELSE pg_catalog.pg_get_userbyid(role_oid)::text END AS role_name
                FROM pg_catalog.unnest(p.polroles) AS roles(role_oid)
            ) AS names ORDER BY role_name COLLATE "C" NULLS FIRST),
            pg_catalog.pg_get_expr(p.polqual, p.polrelid),
            pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid))::text
        FROM pg_catalog.pg_policy AS p
        JOIN pg_catalog.pg_class AS c ON c.oid = p.polrelid
        JOIN user_ns AS n ON n.oid = c.relnamespace
)
SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        COALESCE(pg_catalog.string_agg(fact, E'\n' ORDER BY fact COLLATE "C"), ''),
        'UTF8')), 'hex')
FROM facts ) AS pinned(actual);
    IF observed IS DISTINCT FROM
        '675ebbec1e2e7d0a42bce220cc1a671ecee9362855f6e97cc32610d2665b7e7b' THEN
        RAISE EXCEPTION 'duetvault provider failure fixture preflight failed';
    END IF;
END;
$preflight$;

-- A typed receipt means explicit independently verified fixture failure,
-- not absence, transport error, quota release, or a terminal job.
CREATE TABLE app.space_fixture_provider_failure_receipts (
    receipt_id uuid PRIMARY KEY CHECK(receipt_id<>'00000000-0000-0000-0000-000000000000'),
    claim_id uuid UNIQUE NOT NULL,
    worker_id uuid NOT NULL,
    fence bigint NOT NULL CHECK(fence BETWEEN 1 AND 1000000000),
    space_id uuid NOT NULL,
    episode_operation_id uuid NOT NULL,
    registered_object_id uuid NOT NULL REFERENCES app.space_fixture_deletion_jobs(object_id),
    provider_object_id uuid NOT NULL,
    connection_id uuid NOT NULL REFERENCES app.account_cloud_connections(cloud_connection_id),
    lifecycle_operation_id uuid,
    provider_total_bytes bigint NOT NULL CHECK(provider_total_bytes>0),
    provider_deleted_bytes bigint NOT NULL CHECK(provider_deleted_bytes>=0 AND provider_deleted_bytes<provider_total_bytes),
    observed_at timestamptz NOT NULL,
    source_txid xid8 NOT NULL,
    FOREIGN KEY(space_id,episode_operation_id) REFERENCES app.space_fixture_deletion_episodes(space_id,episode_operation_id),
    FOREIGN KEY(space_id,lifecycle_operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id),
    UNIQUE(space_id,lifecycle_operation_id),
    CHECK(claim_id<>'00000000-0000-0000-0000-000000000000' AND worker_id<>'00000000-0000-0000-0000-000000000000' AND provider_object_id<>'00000000-0000-0000-0000-000000000000')
);
CREATE FUNCTION app.guard_space_fixture_provider_failure_receipt() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE observed timestamptz; total bigint; deleted bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
 observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
 IF NEW.observed_at<>pg_catalog.date_trunc('second',NEW.observed_at) OR NEW.observed_at>observed OR NEW.observed_at<observed-interval '2 seconds' OR NEW.source_txid<>pg_catalog.pg_current_xact_id() THEN PERFORM app.guard_fail(); END IF;
 IF NOT EXISTS(
    SELECT 1 FROM app.space_fixture_deletion_jobs j JOIN app.space_upload_object_registry o USING(object_id)
    JOIN app.spaces s ON s.space_id=j.space_id JOIN app.space_lifecycles l ON l.space_id=j.space_id
    JOIN app.space_fixture_deletion_episodes d ON d.space_id=j.space_id AND d.episode_operation_id=NEW.episode_operation_id
    JOIN app.space_operation_ledger_entries episode ON episode.space_id=d.space_id AND episode.operation_id=d.episode_operation_id
    LEFT JOIN LATERAL (SELECT x.destination_object,r.destination_cloud,r.destination_storage,r.to_owner FROM app.space_fixture_transfer_objects x JOIN app.space_fixture_transfer_runs r USING(transfer_id) WHERE x.source_object=o.object_id AND r.space_id=j.space_id AND r.phase IN ('published','complete') AND x.state IN ('published','source_purge_claimed','source_purged')) dst ON true
    JOIN app.account_cloud_connections c ON c.cloud_connection_id=COALESCE(dst.destination_cloud,o.cloud_connection_id) AND c.storage_connection_id=COALESCE(dst.destination_storage,o.storage_connection_id)
    JOIN app.space_cloud_storages st ON st.space_id=j.space_id AND st.owner_account_id=s.owner_account_id AND st.destination_cloud_connection_id=c.cloud_connection_id AND st.destination_storage_connection_id=c.storage_connection_id
    WHERE j.object_id=NEW.registered_object_id AND j.space_id=NEW.space_id AND j.claim_id=NEW.claim_id AND j.worker_id=NEW.worker_id AND j.generation=NEW.fence AND j.state='claimed' AND j.lease_until>observed
      AND o.state='committed' AND o.space_id=j.space_id AND c.owner_account_id=s.owner_account_id AND (dst.destination_object IS NULL OR dst.to_owner=s.owner_account_id)
      AND c.cloud_connection_id=NEW.connection_id AND COALESCE(dst.destination_object,o.object_id)=NEW.provider_object_id
      AND l.phase_kind='delete_pending_provider' AND d.cause=l.delete_cause AND l.provider_definitive_failure AND l.provider_failure_kind='definitive_failure'
      AND l.provider_progress_total_bytes=NEW.provider_total_bytes AND l.provider_progress_deleted_bytes=NEW.provider_deleted_bytes
      AND NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries later WHERE later.space_id=d.space_id AND later.sequence>episode.sequence AND later.family='lifecycle' AND later.kind='recover' AND later.outcome='applied')
      AND NOT EXISTS(SELECT 1 FROM app.space_fixture_deletion_episodes later JOIN app.space_operation_ledger_entries le ON le.space_id=later.space_id AND le.operation_id=later.episode_operation_id WHERE later.space_id=d.space_id AND le.sequence>episode.sequence)
      AND (NEW.lifecycle_operation_id IS NULL OR EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_fixture_lifecycle_refs r USING(space_id,operation_id) JOIN app.space_audit_log_entries a ON a.space_id=e.space_id AND a.source_operation_id=e.operation_id AND a.source_kind='lifecycle' AND a.kind='provider_deletion_failed' WHERE e.space_id=j.space_id AND e.operation_id=NEW.lifecycle_operation_id AND e.family='lifecycle' AND e.kind='confirm_provider_deletion' AND r.kind=e.kind AND r.actor_account_id IS NULL AND e.outcome='applied' AND e.resulting_generation=l.generation AND e.recorded_at=NEW.observed_at AND e.xmin=pg_catalog.pg_current_xact_id()::xid AND l.xmin=pg_catalog.pg_current_xact_id()::xid))
 ) THEN PERFORM app.guard_fail(); END IF;
 SELECT COALESCE(sum(o.ciphertext_size) FILTER(WHERE o.state='committed'),0)::bigint,
        COALESCE(sum(o.ciphertext_size) FILTER(WHERE o.state='committed' AND j.state='verified'),0)::bigint
 INTO total,deleted FROM app.space_upload_object_registry o LEFT JOIN app.space_fixture_deletion_jobs j USING(object_id) WHERE o.space_id=NEW.space_id;
 IF (total,deleted) IS DISTINCT FROM (NEW.provider_total_bytes,NEW.provider_deleted_bytes) THEN PERFORM app.guard_fail(); END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_provider_failure_receipt BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_provider_failure_receipts FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_provider_failure_receipt();
-- A changed definitive-failure observation requires a new exact native
-- operation and receipt in this transaction; a no-change receipt cannot
-- be used to manufacture a failure flag or progress update.
CREATE FUNCTION app.validate_space_fixture_provider_failure() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM app.space_fixture_provider_failure_receipts f JOIN app.space_operation_ledger_entries e ON e.space_id=f.space_id AND e.operation_id=f.lifecycle_operation_id WHERE f.space_id=NEW.space_id AND f.source_txid=pg_catalog.pg_current_xact_id() AND e.resulting_generation=NEW.generation AND f.provider_total_bytes=NEW.provider_progress_total_bytes AND f.provider_deleted_bytes=NEW.provider_progress_deleted_bytes AND f.observed_at=NEW.last_event_at) THEN PERFORM app.guard_fail(); END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_fixture_provider_failure_valid AFTER UPDATE ON app.space_lifecycles DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN(NEW.provider_failure_kind='definitive_failure' AND (OLD.provider_failure_kind IS DISTINCT FROM NEW.provider_failure_kind OR OLD.provider_progress_total_bytes IS DISTINCT FROM NEW.provider_progress_total_bytes OR OLD.provider_progress_deleted_bytes IS DISTINCT FROM NEW.provider_progress_deleted_bytes)) EXECUTE FUNCTION app.validate_space_fixture_provider_failure();
-- No same-claim false success: only a new lawful claim and its independently
-- verified absence can later use the ordinary deletion completion path.
CREATE FUNCTION app.guard_space_fixture_failed_claim_completion() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 IF NEW.state='verified' AND EXISTS(SELECT 1 FROM app.space_fixture_provider_failure_receipts f WHERE f.claim_id=OLD.claim_id) THEN PERFORM app.guard_fail(); END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_failed_claim_completion BEFORE UPDATE ON app.space_fixture_deletion_jobs FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_failed_claim_completion();
REVOKE ALL ON TABLE app.space_fixture_provider_failure_receipts FROM PUBLIC;
GRANT SELECT,INSERT ON TABLE app.space_fixture_provider_failure_receipts TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_space_fixture_provider_failure_receipt(),app.validate_space_fixture_provider_failure(),app.guard_space_fixture_failed_claim_completion() FROM PUBLIC;
COMMIT;
