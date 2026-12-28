"""Measure the actual 0044 journal validators at 11,000 historical requests.

Owned disposable PG17 only. Large synthetic committed history is planted
under owner in a local transaction with user triggers disabled solely for
fixture speed. CHECK/FK/index constraints remain in force; every trigger is
restored and old sums/geometry checked before measuring real app-role
reservations and completions. No production configuration or claim of
network throughput.
"""
import contextlib
import subprocess
import time
import uuid


def run(runner):
    require=runner.require
    checked=runner.lock_privilege_checks.checked
    with runner.fixture() as cid:
        cmd=runner.psql(cid,"postgres")
        require(170000<=int(subprocess.check_output([*cmd,"-c","SHOW server_version_num;"],text=True))<180000,"PG major must be 17")
        subprocess.run([*cmd,"-f","-"],input=(runner.DB/"bootstrap/0000_roles.sql").read_bytes(),check=True)
        runner.run(cid,range(1,runner.LAST_MIGRATION+1),final=False)
        instant=runner._INSTANT_0031
        with contextlib.closing(runner.Session(cid,user="duetvault_app")) as app, contextlib.closing(runner.Session(cid,user="postgres")) as owner:
            checked(owner,"SET ROLE duetvault_owner; INSERT INTO app.relay_storage_budget VALUES(true,100000,100,0,1); INSERT INTO app.relay_upload_layout_limits VALUES(true,1,1,5500,11016,1,1,1,1);")
            account,transfer=runner.relay_fixture_pair(app,total=5500)
            obj=str(uuid.uuid4())
            def op(kind,phase,generation,seq,extra=""):
                oid=str(uuid.uuid4())
                checked(app,f"UPDATE app.account_vault_transfers SET phase='{phase}',generation={generation},last_event_at={instant},last_operation_id='{oid}',last_operation_kind='{kind}',last_operation_actor_device_id=source_device_id{extra} WHERE account_id='{account}' AND transfer_id='{transfer}';")
                checked(app,f"INSERT INTO app.account_vault_transfer_operations VALUES('{account}','{oid}','{transfer}','{kind}',{generation},{instant});")
                checked(app,f"INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES('{account}','{oid}',{seq},decode(repeat('06',32),'hex'),'vault_transfer','{kind}','applied',{generation},{instant});")
                checked(app,runner._0031_ledger_head_update(account,seq+1,seq))
            checked(app,"BEGIN;")
            checked(app,f"INSERT INTO app.relay_storage_reservations VALUES('{account}','{transfer}',33034,'reserved',1);")
            checked(app,"UPDATE app.relay_storage_budget SET reserved_bytes=33034,generation=2 WHERE singleton;")
            checked(app,f"INSERT INTO app.relay_upload_packages VALUES('{account}','{transfer}',5500,1,5500,1,11016,5502,11016);")
            checked(app,f"INSERT INTO app.relay_upload_objects VALUES('{account}','{transfer}','{obj}','key_package',5500,decode(repeat('01',32),'hex'),1);")
            op("begin_transfer","transferring",2,4)
            checked(app,f"INSERT INTO app.relay_upload_progress VALUES('{account}','{transfer}','{obj}',0,1,NULL);")
            checked(app,"COMMIT;")
            # Populate a valid synthetic journal in one disposable historical
            # setup transaction. Do not execute real operations with disabled triggers.
            tables=("relay_upload_parts","relay_upload_attempts","relay_upload_progress","account_relay_admission_meters")
            checked(owner,"BEGIN;")
            for table in tables:
                checked(owner,f"ALTER TABLE app.{table} DISABLE TRIGGER USER;")
            checked(owner,f"INSERT INTO app.relay_upload_parts SELECT '{account}','{transfer}',gen_random_uuid(),'{obj}',n,1,decode(repeat('01',32),'hex'),'committed',2 FROM generate_series(0,5499) n;")
            checked(owner,f"INSERT INTO app.relay_upload_attempts SELECT account_id,transfer_id,part_id,gen_random_uuid(),gen_random_uuid(),1,'initial','committed',2 FROM app.relay_upload_parts WHERE account_id='{account}' AND transfer_id='{transfer}';")
            checked(owner,f"UPDATE app.relay_upload_progress SET committed_bytes=5500,generation=5501,last_part_id=(SELECT part_id FROM app.relay_upload_parts WHERE account_id='{account}' AND transfer_id='{transfer}' AND offset_bytes=5499) WHERE account_id='{account}' AND transfer_id='{transfer}';")
            checked(owner,f"UPDATE app.account_relay_admission_meters SET used_bytes=5500,generation=5501 WHERE account_id='{account}' AND transfer_id='{transfer}';")
            for table in tables:
                checked(owner,f"ALTER TABLE app.{table} ENABLE TRIGGER USER;")
            checked(owner,"COMMIT;")
            require(app.send("SELECT count(*),sum(part_bytes),min(offset_bytes),max(offset_bytes) FROM app.relay_upload_parts;")==["5500|5500|0|5499"],"invalid benchmark part history")
            require(app.send("SELECT count(*),sum(reserved_bytes) FROM app.relay_upload_attempts;")==["5500|5500"],"invalid benchmark attempt history")
            checked(app,"BEGIN;");op("report_progress","transferring",3,5,",sent_bytes=5500");checked(app,"COMMIT;")
            checked(app,"BEGIN;");op("mark_stored","stored_on_relay",4,6,f",stored_at={instant},retention_deadline={instant}+interval '604800 seconds'");checked(app,"COMMIT;")
            checked(owner,f"INSERT INTO app.relay_egress_allowances VALUES('{account}','{transfer}',16788216,60,11016,1);")
            checked(app,f"INSERT INTO app.relay_egress_meters VALUES('{account}','{transfer}',0,1);")
            checked(owner,"BEGIN; ALTER TABLE app.relay_egress_readers DISABLE TRIGGER USER; ALTER TABLE app.relay_egress_meters DISABLE TRIGGER USER;")
            checked(owner,f"INSERT INTO app.relay_egress_readers(account_id,transfer_id,request_id,object_id,owner_fence,offset_bytes,range_bytes,created_at,lease_until,state,generation) SELECT '{account}','{transfer}',gen_random_uuid(),'{obj}',gen_random_uuid(),n%5500,1,date_trunc('second',clock_timestamp())-interval '1 second',date_trunc('second',clock_timestamp())+interval '59 seconds','completed',2 FROM generate_series(1,11000) n;")
            checked(owner,f"UPDATE app.relay_egress_meters SET used_bytes=11000,generation=11001 WHERE account_id='{account}' AND transfer_id='{transfer}';")
            checked(owner,"ALTER TABLE app.relay_egress_readers ENABLE TRIGGER USER; ALTER TABLE app.relay_egress_meters ENABLE TRIGGER USER; COMMIT;")
            require(owner.send("SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='app'::regnamespace AND NOT t.tgisinternal AND t.tgenabled<>'O';")==["0"],"benchmark left disabled triggers")
            require(app.send("SELECT count(*),sum(range_bytes) FROM app.relay_egress_readers;")==["11000|11000"],"invalid benchmark reader history")
            # Actual validator workload (not just SELECT explain): 8 app-role
            # reader reserve + meter CAS transactions and 8 settlements on
            # a real 11k-row journal, including deferred exact sum at COMMIT.
            reserve_ms=[];finish_ms=[]
            for n in range(8):
                rid,fence=str(uuid.uuid4()),str(uuid.uuid4())
                started=time.perf_counter()
                checked(app,"BEGIN;")
                checked(app,f"INSERT INTO app.relay_egress_readers(account_id,transfer_id,request_id,object_id,owner_fence,offset_bytes,range_bytes,lease_until,state,generation) VALUES('{account}','{transfer}','{rid}','{obj}','{fence}',{n},1,date_trunc('second',clock_timestamp())+interval '60 seconds','reserved',1);")
                checked(app,f"UPDATE app.relay_egress_meters SET used_bytes=11001+{n},generation=11002+{n} WHERE account_id='{account}' AND transfer_id='{transfer}';")
                checked(app,"COMMIT;")
                reserve_ms.append(round((time.perf_counter()-started)*1000,3))
                started=time.perf_counter()
                checked(app,f"UPDATE app.relay_egress_readers SET state='completed',generation=2 WHERE request_id='{rid}' AND owner_fence='{fence}';")
                finish_ms.append(round((time.perf_counter()-started)*1000,3))
            require(app.send("SELECT count(*),sum(range_bytes) FROM app.relay_egress_readers;")==["11008|11008"],"benchmark journal mismatch")
            require(app.send("SELECT used_bytes,generation FROM app.relay_egress_meters;")==["11008|11009"],"benchmark meter mismatch")
            print("relay egress 11000 historical rows: reserve+commit ms",reserve_ms,"settle ms",finish_ms,flush=True)
            print("local p50/max reserve ms",round(sum(sorted(reserve_ms)[3:5])/2,3),max(reserve_ms),"settle",round(sum(sorted(finish_ms)[3:5])/2,3),max(finish_ms),flush=True)
