"""0046 destination wipe guard tests on disposable PG17, actual app role.
The paired/received state is a synthetic schema fixture; HTTP integrity and
opaque bytes are exercised separately in the Rust native relay fixture.
"""
import contextlib
import concurrent.futures
import subprocess
import time
import uuid


def run(r):
    require=r.require
    checked=r.lock_privilege_checks.checked
    def reject(s,sql,code="55000"):
        s.send(sql)
        require(any(code in e for e in s.errors),"0046 expected SQLSTATE "+code)
    def uid(): return str(uuid.uuid4())
    def now(s): return int(s.send("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint;")[0])
    def wait_to(s,at):
        checked(s,f"SELECT pg_sleep(greatest(0, extract(epoch FROM to_timestamp({at})-clock_timestamp())));")
        require(now(s)>=at,"DB clock did not reach test boundary")
    def op(s,p,kind,phase,gen,seq,at,extra="",actor="source_device_id",outcome="applied"):
        a,t,_,_,_,_=p; oid=uid(); ts=f"to_timestamp({at})"
        method="'vault_password'" if kind=="initiate_promotion" else "NULL";reason="'user_cancelled'" if kind=="cancel" else "NULL"
        checked(s,f"UPDATE app.account_vault_transfers SET phase='{phase}',generation={gen},last_event_at={ts},last_operation_id='{oid}',last_operation_kind='{kind}',last_operation_actor_device_id={actor},last_operation_method={method},last_operation_reason={reason},last_operation_cause=NULL{extra} WHERE account_id='{a}' AND transfer_id='{t}';")
        checked(s,f"INSERT INTO app.account_vault_transfer_operations VALUES('{a}','{oid}','{t}','{kind}',{gen},{ts});")
        checked(s,f"INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES('{a}','{oid}',{seq},decode(repeat('06',32),'hex'),'vault_transfer','{kind}','{outcome}',{gen},{ts});")
        checked(s,f"UPDATE app.account_operation_ledgers SET generation={seq+1},entry_count={seq},next_sequence={seq+1},updated_at={ts} WHERE account_id='{a}';")
        return oid
    def make_pair(s,stage):
        a,t=r.relay_fixture_pair(s,admit=False,received_ttl=6,promote_window=1)
        source,dest,at,snapshot=s.send(f"SELECT source_device_id,destination_device_id,extract(epoch FROM created_at)::bigint,vault_snapshot_id FROM app.account_vault_transfers WHERE account_id='{a}' AND transfer_id='{t}';")[0].split('|');at=int(at)
        p=(a,t,source,dest,at,snapshot)
        checked(s,"BEGIN;")
        checked(s,f"INSERT INTO app.account_device_directive_ledgers(account_id,max_tracked_entries,terminal_retention_seconds,max_assertion_window_seconds,generation,created_at,last_event_at,last_sequence,purged_count) SELECT account_id,100,3600,900,1,created_at,created_at,0,0 FROM app.accounts WHERE account_id='{a}';")
        if stage!='paired':
            op(s,p,'begin_transfer','transferring',2,4,at)
            op(s,p,'report_progress','transferring',3,5,at,',sent_bytes=1000')
            op(s,p,'mark_stored','stored_on_relay',4,6,at,f',stored_at=to_timestamp({at}),retention_deadline=to_timestamp({at+604800})')
            op(s,p,'begin_receipt','receiving',5,7,at,actor='destination_device_id')
            op(s,p,'report_progress','receiving',6,8,at,',received_bytes=1000',actor='destination_device_id')
            op(s,p,'confirm_receipt','received_verified',7,9,at,f",received_verified_at=to_timestamp({at}),received_deadline=to_timestamp({at+6}),relay_cleanup='pending'",actor='destination_device_id',outcome='receipt_verified')
            if stage=='promote_pending':
                # last_operation_method independently bound to initiation.
                op(s,p,'initiate_promotion','promote_pending',8,10,at,f",promote_initiated_at=to_timestamp({at}),promote_effective_at=to_timestamp({at+1})",actor='destination_device_id')
        checked(s,"COMMIT;")
        return p
    def lock(s,p):
        a=p[0];checked(s,"BEGIN; SET LOCAL lock_timeout='10s';")
        checked(s,f"SELECT generation FROM app.account_device_registries WHERE account_id='{a}' FOR UPDATE;")
    def terminal(s,p,kind,oldgen,at):
        return op(s,p, 'cancel' if kind=='cancel' else 'observe_time', 'cancelled' if kind=='cancel' else 'expired',oldgen+1,oldgen+3,at,'',actor='source_device_id' if kind=='cancel' else 'NULL')
    def directive(s,p,oid,at,cause,target=None,expected_error=False):
        a,t,source,dest,_,_=p; target=target or dest; d=uid()
        seq=int(checked(s,f"UPDATE app.account_device_directive_ledgers SET generation=generation+1,last_event_at=to_timestamp({at}),last_sequence=last_sequence+1,last_operation_kind='record',last_operation_recorded_at=to_timestamp({at}),last_operation_device_id='{target}',last_operation_directive_id='{d}',last_operation_purged_count=NULL,last_operation_delivered_total=NULL WHERE account_id='{a}' RETURNING last_sequence;")[0])
        sql=f"INSERT INTO app.account_device_directive_entries(account_id,sequence,directive_id,device_id,kind,source,source_operation_uuid,cause_code,enqueued_at,state,delivered_count) VALUES('{a}',{seq},'{d}','{target}','wipe_vault','vault_transfer','{oid}','{cause}',to_timestamp({at}),'pending',0);"
        if expected_error: reject(s,sql)
        else: checked(s,sql)
    def promote_registry(s,p,at,seq):
        a,t,source,dest,_,snap=p; opid=uid();ts=f"to_timestamp({at})"
        checked(s,f"UPDATE app.account_device_registries SET generation=4,last_event_at={ts},primary_device_id='{dest}',last_operation_id='{opid}',last_operation_kind='promote',last_operation_recorded_at={ts},last_operation_resulting_primary_device_id='{dest}',last_operation_target_device_id='{dest}',last_operation_from_device_id='{source}',last_operation_actor_device_id='{source}',last_operation_enrollment_method=NULL,last_operation_reauth_method='vault_password',last_operation_transfer_path='direct_transfer',last_operation_was_primary=NULL,last_operation_vault_snapshot_id='{snap}',last_operation_pending_id=NULL,last_operation_pending_fingerprint_digest=NULL,last_operation_pending_platform_digest=NULL,last_operation_pending_digest_version=NULL,last_operation_snapshot_sequence=NULL,last_operation_begin_operation_id=NULL,last_operation_complete_operation_id=NULL,last_operation_manifest_digest=NULL,last_operation_restore_completed_at=NULL,last_operation_latest_complete_sequence=NULL,last_operation_writing_present=NULL,last_operation_newer_complete_all_unusable=NULL WHERE account_id='{a}';")
        checked(s,f"INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES('{a}','{opid}',{seq},decode(repeat('08',32),'hex'),'device','promote','promoted',4,{ts});")
        checked(s,f"UPDATE app.account_operation_ledgers SET generation={seq+1},entry_count={seq},next_sequence={seq+1},updated_at={ts} WHERE account_id='{a}';")
    def promote(s,p,at):
        op(s,p,'effectuate_promotion','promote_pending',9,11,at,f',promote_effectuated_at=to_timestamp({at})',actor='destination_device_id',outcome='promote_ready')
        promote_registry(s,p,at,12)
        op(s,p,'complete_promotion','completed',10,13,at,actor='destination_device_id')
    def state(s,p):
        a,t,source,dest,_,_=p
        return s.send(f"SELECT t.phase,r.primary_device_id,(SELECT count(*) FROM app.account_device_directive_entries d WHERE d.account_id=t.account_id AND d.source='vault_transfer'),COALESCE((SELECT string_agg(d.cause_code,',') FROM app.account_device_directive_entries d WHERE d.account_id=t.account_id AND d.source='vault_transfer'),'none') FROM app.account_vault_transfers t JOIN app.account_device_registries r USING(account_id) WHERE t.account_id='{a}' AND t.transfer_id='{t}';")[0]
    def cause(kind): return 'received_vault_transfer_cancelled' if kind=='cancel' else 'received_vault_transfer_expired'
    with r.fixture() as cid:
        cmd=r.psql(cid,"postgres")
        require(170000<=int(subprocess.check_output([*cmd,"-c","SHOW server_version_num;"],text=True))<180000,"PG major must be 17")
        subprocess.run([*cmd,"-f","-"],input=(r.DB / "bootstrap/0000_roles.sql").read_bytes(),check=True)
        r.run(cid,range(1,r.LAST_MIGRATION+1),final=False)
        with contextlib.closing(r.Session(cid,user="duetvault_app",on_error_stop=False)) as a,contextlib.closing(r.Session(cid,user="duetvault_app",on_error_stop=False)) as b:
            for s in (a,b): checked(s,"\\set VERBOSITY sqlstate");checked(s,"SET search_path='';")
            # Wrong source / arbitrary other device / wrong cause, missing
            # effect at COMMIT, duplicate/delayed insert, never received.
            p=make_pair(a,'received_verified');before=state(a,p)
            for target,wrong in [(p[2],cause('cancel')),(uid(),cause('cancel')),(p[3],cause('expire'))]:
                at=now(a);lock(a,p);oid=terminal(a,p,'cancel',7,at)
                directive(a,p,oid,at,wrong,target,expected_error=True)
                checked(a,"ROLLBACK;");require(state(a,p)==before,"bad wipe changed committed state")
            lock(a,p);oid=terminal(a,p,'cancel',7,now(a));reject(a,"COMMIT;")
            require(state(a,p)==before,"missing wipe committed cancellation")
            # The final primary pointer is independently fenced, even if a
            # registry writer uses its legal direct-transfer transition after
            # recording a valid wipe within one transaction.
            lock(a,p);at=now(a);oid=terminal(a,p,'cancel',7,at)
            directive(a,p,oid,at,cause('cancel'));promote_registry(a,p,at,11)
            reject(a,"COMMIT;");require(state(a,p)==before,"primary pointer crossed committed wipe")
            lock(a,p);at=now(a);oid=terminal(a,p,'cancel',7,at);promote_registry(a,p,at,11)
            directive(a,p,oid,at,cause('cancel'),expected_error=True);checked(a,"ROLLBACK;")
            require(state(a,p)==before,"primary target accepted")
            lock(a,p);at=now(a);oid=terminal(a,p,'cancel',7,at);directive(a,p,oid,at,cause('cancel'))
            directive(a,p,oid,at,cause('cancel'),expected_error=True);checked(a,"ROLLBACK;")
            require(state(a,p)==before,"duplicate wipe changed commit")
            lock(a,p);at=now(a);oid=terminal(a,p,'cancel',7,at);directive(a,p,oid,at,cause('cancel'));checked(a,"COMMIT;")
            require(state(a,p)==f"cancelled|{p[2]}|1|{cause('cancel')}","one exact cancellation wipe missing")
            lock(a,p);directive(a,p,oid,at,cause('cancel'),expected_error=True);checked(a,"ROLLBACK;")
            p=make_pair(a,'paired');lock(a,p);at=now(a);oid=terminal(a,p,'cancel',1,at)
            directive(a,p,oid,at,cause('cancel'),expected_error=True);checked(a,"ROLLBACK;")
            lock(a,p);terminal(a,p,'cancel',1,now(a));checked(a,"COMMIT;")
            require(state(a,p)==f"cancelled|{p[2]}|0|none","pre-receipt cancellation emitted wipe")
            # Two actual connections blocked at canonical registry lock; both
            # orders of cancel/expiry versus effectuate+complete. Each winner
            # performs real CAS + refs + ledger; loser tries stale transition.
            pid_a=int(a.send("SELECT pg_backend_pid();")[0]);pid_b=int(b.send("SELECT pg_backend_pid();")[0])
            for kind in ('cancel','expire'):
                for winner in ('terminal','promotion'):
                    p=make_pair(a,'promote_pending');base=p[4];effective=base+1;deadline=base+6
                    wait_to(a,deadline+1 if kind=='expire' and winner=='terminal' else effective)
                    lock(a,p)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                        waiter=pool.submit(lock,b,p)
                        until=time.monotonic()+3;blocked=False
                        while time.monotonic()<until:
                            blocked=a.send(f"SELECT {pid_a}=ANY(pg_blocking_pids({pid_b}));")==["t"]
                            if blocked:break
                            time.sleep(.02)
                        require(blocked,"race did not actually block on registry lock")
                        if winner=='terminal':
                            at=max(now(a),deadline+1 if kind=='expire' else effective);oid=terminal(a,p,kind,8,at);directive(a,p,oid,at,cause(kind));checked(a,"COMMIT;")
                            waiter.result(timeout=10)
                            reject(b,f"UPDATE app.account_vault_transfers SET promote_effectuated_at=to_timestamp({effective}),generation=9,last_event_at=to_timestamp({effective}),last_operation_id='{uid()}',last_operation_kind='effectuate_promotion',last_operation_actor_device_id=destination_device_id,last_operation_reason=NULL WHERE account_id='{p[0]}' AND transfer_id='{p[1]}';");checked(b,"ROLLBACK;")
                            require(state(a,p)==f"{'cancelled' if kind=='cancel' else 'expired'}|{p[2]}|1|{cause(kind)}","terminal winner lost or extra wipe")
                        else:
                            at=max(effective,min(now(a),deadline));promote(a,p,at);checked(a,"COMMIT;")
                            waiter.result(timeout=10)
                            if kind=='expire':wait_to(b,deadline+1)
                            stamp=max(now(b),deadline+1 if kind=='expire' else at)
                            phase='cancelled' if kind=='cancel' else 'expired';opkind='cancel' if kind=='cancel' else 'observe_time';reason="'user_cancelled'" if kind=='cancel' else 'NULL';actor="source_device_id" if kind=='cancel' else 'NULL'
                            reject(b,f"UPDATE app.account_vault_transfers SET phase='{phase}',generation=9,last_event_at=to_timestamp({stamp}),last_operation_id='{uid()}',last_operation_kind='{opkind}',last_operation_actor_device_id={actor},last_operation_reason={reason} WHERE account_id='{p[0]}' AND transfer_id='{p[1]}';");checked(b,"ROLLBACK;")
                            completed_op=a.send(f"SELECT last_operation_id FROM app.account_vault_transfers WHERE account_id='{p[0]}' AND transfer_id='{p[1]}';")[0]
                            lock(a,p);directive(a,p,completed_op,stamp,cause(kind),expected_error=True);checked(a,"ROLLBACK;")
                            require(state(a,p)==f"completed|{p[3]}|0|none","promotion winner acquired wipe")
                    print(f"0046 real blocked race: {kind} vs promote, {winner} won",flush=True)
        print("0046 destination-only wipe, exact cause/transaction, missing/duplicate/late/source/wrong/primary/pre-receipt/complete denied; four real lock races",flush=True)
