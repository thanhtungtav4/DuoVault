"""PG17 membership owner-transfer regression (disposable fixture only)."""
import ast
import contextlib
from pathlib import Path
import re

from lock_privilege_checks import checked

OLD = "a4050000-0000-4000-8000-000000000001"
NEW = "a4050000-0000-4000-8000-000000000002"
SPACE = "a4050000-0000-4000-8000-000000000003"
CONTROL = "a4050000-0000-4000-8000-000000000004"
INVITE = "a4050000-0000-4000-8000-000000000005"
ATTEMPT = "a4050000-0000-4000-8000-000000000006"
ALIAS = "a4050000-0000-4000-8000-000000000007"
JOIN = "a4050000-0000-4000-8000-000000000008"
DEPART = "a4050000-0000-4000-8000-000000000009"
OLD_DEVICE = "a4050000-0000-4000-8000-000000000020"
NEW_DEVICE = "a4050000-0000-4000-8000-000000000021"
NOW = "pg_catalog.date_trunc('second', pg_catalog.transaction_timestamp())"
DIGEST = "pg_catalog.decode(pg_catalog.repeat('05',32),'hex')"


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def genesis_space(s, space):
    for q in [
        f"""INSERT INTO app.spaces (space_id,owner_account_id,generation,epoch,
            policy_version,membership_version,manifest_version,created_at,updated_at)
            VALUES ('{space}','{OLD}',1,1,1,1,1,{NOW},{NOW});""",
        f"""INSERT INTO app.space_invite_slots (space_id,owner_account_id,generation,
            created_at,updated_at) VALUES ('{space}','{OLD}',1,{NOW},{NOW});""",
        f"""INSERT INTO app.space_operation_ledgers (space_id,generation,entry_count,
            next_sequence,max_tracked_entries,created_at,updated_at)
            VALUES ('{space}',3,2,3,200000,{NOW},{NOW});""",
        *[f"""INSERT INTO app.space_operation_ledger_entries (space_id,operation_id,sequence,
            fingerprint,family,kind,outcome,resulting_generation,recorded_at)
            VALUES ('{space}', 'a4050000-0000-4000-8000-{10+i:012d}', {i},
            {DIGEST},'space','create','created',1,{NOW});""" for i in (1,2)],
    ]:
        checked(s, q)


def begin(s):
    checked(s, "BEGIN; SET LOCAL ROLE duetvault_app; SET LOCAL search_path = '';")
    checked(s, "\\set VERBOSITY verbose")


def facts(s):
    return checked(s, f"""SELECT s.owner_account_id, s.generation, s.epoch,
        s.policy_version, s.membership_version, i.owner_account_id, i.generation,
        m.generation, m.current_account_id, m.last_operation_kind,
        m.last_departure_cause
        FROM app.spaces s JOIN app.space_invite_slots i USING(space_id)
        JOIN app.space_memberships m USING(space_id) WHERE s.space_id='{SPACE}';""")


def joined(s, genesis, device):
    begin(s)
    for a, dev in ((OLD, OLD_DEVICE), (NEW, NEW_DEVICE)):
        for q in genesis(a):
            checked(s, q.replace(device, dev))
    genesis_space(s, SPACE)
    checked(s, f"""INSERT INTO app.space_memberships (space_id,generation,last_event_at)
        VALUES ('{SPACE}',1,{NOW});""")
    checked(s, f"""INSERT INTO app.space_invites (invite_id,space_id,owner_account_id,
        generation,state,code_digest,created_at,expires_at,updated_at)
        VALUES ('{INVITE}','{SPACE}','{OLD}',1,'active',{DIGEST},{NOW},
        {NOW}+interval '3600 seconds',{NOW});""")
    checked(s, f"""UPDATE app.space_invite_slots SET generation=2,
        current_invite_id='{INVITE}',updated_at={NOW} WHERE space_id='{SPACE}';""")
    # 0049 samples actual DB time on consume. Force a genuine second
    # boundary relative to the transaction's original genesis clock.
    checked(s, "SELECT pg_sleep(1.1);")
    checked(s, f"""UPDATE app.space_invites SET generation=2,state='consumed',
        code_digest=NULL,consumed_by_account_id='{NEW}',join_attempt_id='{ATTEMPT}',
        join_outcome='pending',updated_at={NOW} WHERE invite_id='{INVITE}';""")
    consumed = checked(s, f"SELECT extract(epoch FROM consumed_at)::bigint FROM app.space_invites WHERE invite_id='{INVITE}' AND consumed_at=updated_at AND consumed_at>{NOW};")
    require(len(consumed)==1 and consumed[0].isdigit(), "actual consume did not cross the real DB second")
    checked(s, f"""UPDATE app.space_invite_slots SET generation=3,
        current_invite_id=NULL,updated_at={NOW} WHERE space_id='{SPACE}';""")
    checked(s, f"""UPDATE app.spaces SET generation=2, policy_version=2,
        membership_version=2, updated_at={NOW} WHERE space_id='{SPACE}';""")
    checked(s, f"""UPDATE app.space_memberships SET generation=2,last_event_at={NOW},
        current_account_id='{NEW}',current_joined_at={NOW},
        current_watermark_alias_id='{ALIAS}',current_invite_id='{INVITE}',
        current_join_attempt_id='{ATTEMPT}',last_operation_kind='join',
        last_operation_id='{JOIN}',last_operation_owner_account_id='{OLD}',
        last_operation_member_account_id='{NEW}',last_operation_device_id='{OLD_DEVICE}',
        last_operation_invite_id='{INVITE}',last_operation_join_attempt_id='{ATTEMPT}',
        last_operation_watermark_alias_id='{ALIAS}',last_operation_base_epoch=1,
        last_operation_base_policy_version=1,last_operation_expected_epoch=1,
        last_operation_expected_policy_version=2 WHERE space_id='{SPACE}';""")
    # Use fresh DB seconds, not the transaction clock from before consume.
    checked(s, f"""UPDATE app.space_invites SET generation=3,join_outcome='accepted',
        updated_at=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()) WHERE invite_id='{INVITE}';""")
    accepted = checked(s, f"SELECT extract(epoch FROM consumed_at)::bigint FROM app.space_invites WHERE invite_id='{INVITE}' AND join_outcome='accepted' AND updated_at>=consumed_at AND updated_at<consumed_at+interval '259200 seconds';")
    require(accepted==consumed, "actual acceptance changed consumed_at or pending window")
    checked(s, "COMMIT;")


def transfer(s):
    checked(s, f"""UPDATE app.spaces SET owner_account_id='{NEW}',generation=3,
        epoch=2,policy_version=3,membership_version=3,updated_at={NOW}
        WHERE space_id='{SPACE}';""")
    checked(s, f"""UPDATE app.space_invite_slots SET owner_account_id='{NEW}',
        generation=4,updated_at={NOW} WHERE space_id='{SPACE}';""")


def check(session, genesis, device, *, require_verified_owner_composite=False):
    with contextlib.closing(session()) as s:
        joined(s, genesis, device)
        before = facts(s)
        require(before == [f"{OLD}|2|1|2|2|{OLD}|3|2|{NEW}|join|"],
                f"0035 joined baseline invalid: {before}")
        begin(s)
        transfer(s)
        s.send("COMMIT;")
        if not s.errors:
            raise RuntimeError(f"0035 owner transfer without membership update COMMITTED: {facts(s)}")
        require(any("55000" in err for err in s.errors)
                and not any("42501" in err for err in s.errors),
                "0035 owner transfer without membership update committed or wrong SQLSTATE")
        require(facts(s) == before, "0035 rejected transfer did not rollback exact state")
        print("0035 incomplete transfer: COMMIT 55000, exact state unchanged", flush=True)

        begin(s)
        transfer(s)
        checked(s, f"""UPDATE app.space_memberships SET generation=3,last_event_at={NOW},
            current_account_id=NULL,current_joined_at=NULL,current_watermark_alias_id=NULL,
            current_invite_id=NULL,current_join_attempt_id=NULL,
            last_departure_account_id='{NEW}',last_departure_watermark_alias_id='{ALIAS}',
            last_departure_invite_id='{INVITE}',last_departure_join_attempt_id='{ATTEMPT}',
            last_departure_cause='system_ownership_transfer_committed',last_departure_at={NOW},
            last_operation_kind='system_departure',last_operation_id='{DEPART}',
            last_operation_leave_choice='keep_items',
            last_operation_system_cause='ownership_transfer_committed',
            last_operation_base_epoch=1,last_operation_base_policy_version=2,
            last_operation_expected_epoch=2,last_operation_expected_policy_version=3
            WHERE space_id='{SPACE}';""")
        if require_verified_owner_composite:
            # 0054 adds exact typed verified lifecycle/storage publication.
            # The historical 0035 fixture intentionally constructs only the
            # membership/slot subset; it must no longer authorize owner change.
            s.send("COMMIT;")
            require(any("55000" in err for err in s.errors)
                    and not any("42501" in err for err in s.errors),
                    "0054 legacy owner subset committed or wrong SQLSTATE")
            require(facts(s) == before, "0054 incomplete owner composite changed rows")
            print("0054 legacy owner subset: COMMIT 55000, exact state unchanged", flush=True)
        else:
            checked(s, "COMMIT;")
            require(facts(s) == [
                f"{NEW}|3|2|3|3|{NEW}|4|3||system_departure|system_ownership_transfer_committed"],
                "0035 full owner transfer did not commit exact membership/slot/fence")
            print("0035 complete transfer: COMMIT accepted", flush=True)

        # Sentinel deliberately omits membership only in this transaction.
        # If the new validator fires on unchanged owner it MUST reject this
        # row. Drain constraints to prove no event, then rollback sentinel.
        begin(s)
        genesis_space(s, CONTROL)
        checked(s, f"""UPDATE app.spaces SET owner_account_id=owner_account_id,
            generation=2,updated_at={NOW} WHERE space_id='{CONTROL}';""")
        checked(s, "SET CONSTRAINTS ALL IMMEDIATE;")
        checked(s, "ROLLBACK;")
        print("0035 same-owner UPDATE: no membership-validator event", flush=True)


def check_fingerprint(session):
    """Execute exactly the app's schema fingerprint SQL as app, no DSN."""
    path = Path(__file__).resolve().parents[2] / "backend/postgres/src/schema.rs"
    rust = path.read_text(encoding="utf-8")
    sql_match = re.search(r'const SCHEMA_FINGERPRINT_SQL: &str = "(.*?)";', rust, re.S)
    pin = re.search(r'EXPECTED_SCHEMA_SHA256: &str =\s*"([a-f0-9]{64})"', rust)
    require(sql_match is not None and pin is not None, "application fingerprint source/pin missing")
    query = ast.literal_eval('"""' + sql_match.group(1) + '"""')
    with contextlib.closing(session()) as s:
        begin(s)
        observed = checked(s, query + ";")
        checked(s, "ROLLBACK;")
    print(f"app-role schema fingerprint: {observed}", flush=True)
    require(observed == [pin.group(1)], "application schema fingerprint mismatch")
