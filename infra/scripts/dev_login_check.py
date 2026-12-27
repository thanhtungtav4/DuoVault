#!/usr/bin/env python3
"""Real local-only login E2E. Fresh project, actual HTTP/Mailpit/PG17.

Run on a clean worktree with no .env.dev. Uses the G0 checker ownership
rules and only deletes resources that this run owns. No gate/AC claims.
A genuinely issued OTP expires on the database clock after 600 seconds;
expect this full test to take at least ten minutes.
"""
import argparse
import hashlib
import hmac
import json
import re
import secrets
import statistics
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import g0_stack_check as g

API = "http://127.0.0.1:18080"
MAIL = "http://127.0.0.1:18025"
REQUEST = "/v1/auth/otp/requests"
VERIFY = "/v1/auth/otp/verifications"
SESSION = "/v1/session"
ENVFILE = g.ROOT / "infra/compose/.env.dev"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def exchange(method, path, *, payload=None, token=None, headers=None):
    selected = dict(headers or {})
    body = None
    if payload is not None:
        body = json.dumps(payload, separators=(",", ":")).encode()
        selected["Content-Type"] = "application/json"
    if token is not None:
        selected["Authorization"] = "Bearer " + token
    req = urllib.request.Request(API + path, data=body, method=method, headers=selected)
    start = time.monotonic()
    try:
        response = OPENER.open(req, timeout=10)
    except urllib.error.HTTPError as err:
        response = err
    with response:
        raw = response.read(4097)
        require(len(raw) <= 4096, "unexpected large response")
        return response.status, response.headers, raw, (time.monotonic() - start) * 1000


def expect(result, status):
    code, headers, body, _ = result
    require(code == status, f"HTTP status {code}, expected {status}")
    require(headers.get("Cache-Control") == "no-store", "missing no-store")
    require(headers.get("Retry-After") is None, "unexpected retry-after")
    if status == 204:
        require(not body, "logout body must be empty")
        return None
    return json.loads(body)


def otp_request(email, **headers):
    result = exchange("POST", REQUEST, payload={"email": email, "installation_id": str(uuid.uuid4())},
                      headers=headers)
    reply = expect(result, 202)
    require(set(reply) == {"login_request", "expires_in_seconds", "resend_after_seconds"},
            "accepted shape")
    require(re.fullmatch(r"[0-9a-f]{64}", reply["login_request"]) is not None, "opaque ref")
    require(reply["expires_in_seconds"] == 600 and reply["resend_after_seconds"] == 60,
            "accepted timing contract")
    return reply["login_request"], result[3]


def verify(ref, code):
    return exchange("POST", VERIFY, payload={
        "login_request": ref, "code": code, "installation_id": str(uuid.uuid4())})


def mail_json(path):
    with OPENER.open(MAIL + path, timeout=10) as response:
        return json.load(response)


def messages(email):
    return [m for m in mail_json("/api/v1/messages?limit=100").get("messages", [])
            if m.get("Subject") == "DuetVault dev OTP"
            and any(a.get("Address") == email for a in m.get("To", []))]


def code_for(email, previous=0):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        rows = messages(email)
        if len(rows) > previous:
            require(len(rows) == previous + 1, "unexpected duplicate OTP email")
            detail = mail_json("/api/v1/message/" + rows[0]["ID"])
            code = re.search(r"Code: ([0-9]{6})", detail.get("Text", ""))
            require(code is not None, "Mailpit OTP payload missing")
            return code.group(1)
        time.sleep(0.2)
    raise RuntimeError("app-originated OTP did not reach Mailpit")


def wrong(code):
    return ("1" if code[0] == "0" else "0") + code[1:]


def sql(cid, query):
    # Only owned disposable Postgres, narrow app role, query strings built
    # entirely from generated UUIDs and fake HMAC tags. No SQL/secret logs.
    proc = subprocess.run(["docker", "exec", "-i", cid, "psql", "-U", "duetvault_app",
                           "-d", g.pg17.DATABASE, "-Atq", "-v", "ON_ERROR_STOP=1",
                           "-v", "VERBOSITY=terse", "-f", "-"],
                          input=query, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        # Diagnose only the first error line; omit DETAIL/CONTEXT/SQL.
        # All fixture values are synthetic, but do not disclose them anyway.
        line = next((line for line in proc.stderr.splitlines()
                     if "ERROR:" in line or "FATAL:" in line), "psql failed")
        line = re.sub(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32,}", "[redacted]", line)
        raise RuntimeError("disposable SQL fixture/check failed: " + line[:240])
    return proc.stdout.strip()


def digest(keys, purpose, field):
    material = bytes.fromhex(keys[purpose].split(":", 1)[1])
    labels = {"DEV_DIGEST_KEY_EMAIL_LOOKUP": b"email-lookup\0",
              "DEV_DIGEST_KEY_SESSION_TOKEN": b"session-token\0",
              "DEV_DIGEST_KEY_LOGIN_REQUEST": b"login-request\0"}
    return hmac.new(material, b"duetvault/server-digest/v1\0" + labels[purpose]
                    + len(field).to_bytes(8, "big") + field, hashlib.sha256).hexdigest()


def check_fixture_digest_vectors():
    # Pin the test-only Python fixture encoding against the same checked-in
    # synthetic vectors used by the Rust implementation, before Docker.
    vectors = json.loads((g.ROOT / "core/test-vectors/server-digest-v1.json").read_text())["cases"]
    purposes = {"email-lookup": "DEV_DIGEST_KEY_EMAIL_LOOKUP",
                "session-token": "DEV_DIGEST_KEY_SESSION_TOKEN",
                "login-request": "DEV_DIGEST_KEY_LOGIN_REQUEST"}
    checked = set()
    for case in vectors:
        if case["purpose"] in purposes:
            purpose = purposes[case["purpose"]]
            require(len(case["fields"]) == 1, "unexpected fixture digest vector")
            fixture = {purpose: "1:" + case["mac_input_key"]}
            require(digest(fixture, purpose, bytes.fromhex(case["fields"][0])) == case["mac"],
                    "test fixture digest differs from repository vector")
            checked.add(case["purpose"])
    require(checked == set(purposes), "fixture digest vectors incomplete")


def account_for(cid, keys, email):
    tag = digest(keys, "DEV_DIGEST_KEY_EMAIL_LOOKUP", email.encode())
    row = sql(cid, f"""SELECT a.account_id,a.current_identity_id
        FROM app.account_email_changes a JOIN app.email_identities e
        ON a.current_identity_id=e.identity_id
        WHERE e.tag_key_version=1 AND e.lookup_tag=decode('{tag}','hex');""")
    require(len(row.split("|")) == 2, "expected exactly one current seeded identity")
    account, identity = row.split("|")
    return str(uuid.UUID(account)), str(uuid.UUID(identity))


def capped_audit_fixture(cid, keys, email):
    # Special negative fixture (not the normal seed command): exact
    # guard-valid minimal genesis with a full one-entry audit head.
    account, identity, device, op = (str(uuid.uuid4()) for _ in range(4))
    tag = digest(keys, "DEV_DIGEST_KEY_EMAIL_LOOKUP", email.encode())
    fp = secrets.token_hex(32)
    # transaction_timestamp() is shared by all genesis rows, whole seconds.
    t = "date_trunc('second',transaction_timestamp())"
    sql(cid, f"""BEGIN;
    INSERT INTO app.accounts(account_id,generation,created_at) VALUES('{account}',1,{t});
    INSERT INTO app.account_operation_ledgers(account_id,generation,entry_count,next_sequence,max_tracked_entries,created_at,updated_at) VALUES('{account}',2,1,2,200000,{t},{t});
    INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES('{account}','{op}',1,decode('{fp}','hex'),'account_creation','create','created',NULL,{t});
    INSERT INTO app.email_identities(identity_id,lookup_tag,tag_key_version,created_at) VALUES('{identity}',decode('{tag}','hex'),1,{t});
    INSERT INTO app.account_device_registries(account_id,primary_device_id,generation,created_at,last_event_at) VALUES('{account}','{device}',1,{t},{t});
    INSERT INTO app.account_devices(account_id,device_id,status,enrolled_at) VALUES('{account}','{device}','active',{t});
    INSERT INTO app.account_email_changes(account_id,current_identity_id,generation,created_at,last_event_at,state_kind) VALUES('{account}','{identity}',1,{t},{t},'idle');
    INSERT INTO app.account_closures(account_id,state_kind,task_kind,generation,created_at,last_event_at) VALUES('{account}','active','not_required',1,{t},{t});
    INSERT INTO app.account_locks(account_id,state_kind,lock_epoch,generation,created_at,last_event_at) VALUES('{account}','unlocked',0,1,{t},{t});
    INSERT INTO app.account_audit_logs(account_id,phase,max_tracked_entries,retention_seconds,generation,first_sequence,last_sequence,purged_count,created_at,last_occurred_at,last_operation_kind,last_operation_id,last_operation_recorded_at,last_operation_source_kind,last_operation_entry_kind,last_operation_actor_kind,last_operation_actor_device_id,last_operation_subject_kind,last_operation_subject_id,last_operation_sequence)
    VALUES('{account}','open',1,31536000,2,1,1,0,{t},{t},'append','{op}',{t},'genesis','account_created','account','{device}','device','{device}',1);
    INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_device_id,subject_kind,subject_id,occurred_at) VALUES('{account}',1,'genesis','{op}','account_created','account','{device}','device','{device}',{t});
    COMMIT;""")
    return account


def five_session_fixture(cid, keys, email):
    account, identity = account_for(cid, keys, email)
    tokens = [secrets.token_hex(32) for _ in range(5)]
    for slot, token in enumerate(tokens, 1):
        tag = digest(keys, "DEV_DIGEST_KEY_SESSION_TOKEN", bytes.fromhex(token))
        issued = f"date_trunc('second',transaction_timestamp())-interval '{(6-slot)*10} seconds'"
        sql(cid, f"""INSERT INTO app.account_auth_sessions(session_id,account_id,slot,device_id,email_identity_id,level,token_tag,tag_key_version,issued_at,expires_at)
            VALUES('{uuid.uuid4()}','{account}',{slot},'{uuid.uuid4()}','{identity}','otp_only',
            decode('{tag}','hex'),1,{issued},{issued}+interval '7 days');""")
    return account, tokens


def summary_timing(name, values):
    require(bool(values), "missing timing samples")
    print(f"HTTP {name}: n={len(values)} min/median/max ms "
          f"{min(values):.1f}/{statistics.median(values):.1f}/{max(values):.1f}", flush=True)


def check_release_image(image):
    for env, extra, expected in [
        ("production", [], "LOGIN_ENABLED must not be true"),
        ("staging", [], "LOGIN_ENABLED must not be true"),
        ("dev", [], "DEV_DIGEST_KEY_EMAIL_LOOKUP is not set"),
        ("dev", ["-e", "DEV_DIGEST_KEY_EMAIL_LOOKUP="], "DEV_DIGEST_KEY_EMAIL_LOOKUP must be"),
        ("dev", ["-e", "DEV_DIGEST_KEY_EMAIL_LOOKUP=invalid"], "DEV_DIGEST_KEY_EMAIL_LOOKUP must be"),
    ]:
        run = subprocess.run(["docker", "run", "--rm", "--network", "none", "-e", f"APP_ENV={env}",
                              "-e", "LOGIN_ENABLED=true", *extra, image],
                             capture_output=True, text=True, check=False)
        require(run.returncode == 1 and expected in run.stderr, "release image startup must refuse")
    g.passed("actual app image refuses enabled staging/production and missing dev keys")


def run_enabled(rows, keys):
    cid = rows["postgres"]["Id"]
    for email in ("journey@example.test", "expiry@example.test", "burn@example.test", "slots@example.test"):
        g.dev("seed", email)
    audit = capped_audit_fixture(cid, keys, "audit@example.test")
    slots, old_tokens = five_session_fixture(cid, keys, "slots@example.test")
    issue_times, unknown_times, capped_issue = [], [], []
    failed_times = {"wrong": [], "unknown": [], "audit-full": [], "rate-capped": []}
    sent_values = []
    issued_requests = 0
    # Contract rejection without issuing, consuming, or authorizing anything.
    expect(exchange("POST", REQUEST, payload={"email":"malformed@example.test","installation_id":str(uuid.uuid4()),"device_id":str(uuid.uuid4())}),400)
    expect(exchange("POST", REQUEST,payload={"email":"x"*1100,"installation_id":str(uuid.uuid4())}),413)
    expect(exchange("GET",SESSION,payload={"not":"allowed"}),413)
    expect(exchange("GET",SESSION),404)

    def request(email, **headers):
        nonlocal issued_requests
        issued_requests += 1
        ref, ms = otp_request(email, **headers)
        issue_times.append(ms)
        return ref

    expiry_ref = request("expiry@example.test")
    expiry_code = code_for("expiry@example.test")
    deadline = time.monotonic() + 601
    sent_values.extend([expiry_ref, expiry_code])
    ref = request("journey@example.test")
    code = code_for("journey@example.test")
    sent_values.extend([ref, code])
    cooldown = request("journey@example.test")
    require(cooldown != ref, "early resend must not reuse real ref")
    time.sleep(0.3)
    require(len(messages("journey@example.test")) == 1, "cooldown sent extra OTP")
    a = verify(cooldown, code)
    generic = expect(a, 404)
    require(generic["error"]["code"] == "otp.not_available", "verification generic error")
    unknown = request("unknown@example.test")
    for _ in range(4):
        r = verify(unknown, "000000")
        require(expect(r, 404) == generic, "unknown oracle")
        failed_times["unknown"].append(r[3])
    require(not messages("unknown@example.test"), "unknown sent OTP")
    incorrect = verify(ref, wrong(code))
    require(expect(incorrect, 404) == generic, "wrong OTP oracle")
    failed_times["wrong"].append(incorrect[3])
    confirmed = expect(verify(ref, code), 200)
    token = confirmed["session_token"]
    sent_values.append(token)
    require(confirmed["session"]["level"] == "otp_only", "scope escalation")
    status = expect(exchange("GET", SESSION, token=token), 200)
    require(status["level"] == "otp_only" and status["expires_at"] == confirmed["session"]["expires_at"], "session status")
    require(expect(verify(ref, code), 404) == generic, "OTP replay accepted")
    # Reconnect the actual app, retaining the Caddy/host source IP and
    # database. A full down/up may allocate a different edge subnet; that
    # changes the legitimate IP rate key and confounds the cap regression.
    # The G0 portion already proves full-stack down/up on the same volume.
    app = g.containers()["app"]["Id"]
    subprocess.run(["docker", "restart", app], check=True, capture_output=True)
    g.wait_ready(200)
    require(g.containers()["postgres"]["Id"] == cid, "unexpected database restart")
    require(expect(exchange("GET", SESSION, token=token), 200)["expires_at"] == status["expires_at"], "session lost on reconnect")
    expect(exchange("DELETE", SESSION, token=token), 204)
    expect(exchange("DELETE", SESSION, token=token), 204)
    require(expect(exchange("GET", SESSION, token=token), 404)["error"]["code"] == "auth.not_available", "logout token survived")

    burn_ref = request("burn@example.test")
    burn_code = code_for("burn@example.test")
    sent_values.extend([burn_ref, burn_code])
    for _ in range(5):
        r = verify(burn_ref, wrong(burn_code))
        require(expect(r, 404) == generic, "burn failure")
        failed_times["wrong"].append(r[3])
    require(expect(verify(burn_ref, burn_code), 404) == generic, "burned OTP accepted")

    audit_ref = request("audit@example.test")
    audit_code = code_for("audit@example.test")
    sent_values.extend([audit_ref, audit_code])
    for _ in range(4):
        r = verify(audit_ref, audit_code)
        require(expect(r, 404) == generic, "audit-full comparison result differs")
        failed_times["audit-full"].append(r[3])
    require(sql(cid, f"SELECT count(*) FROM app.account_auth_sessions WHERE account_id='{audit}';") == "0", "audit-full issued session")
    require(sql(cid, f"SELECT sign_in_failed_attempts, sign_in_in_flight_attempt_id IS NULL FROM app.account_otp_defences WHERE account_id='{audit}';") == "0|t", "audit-full burned a verification")

    slots_ref = request("slots@example.test")
    slots_code = code_for("slots@example.test")
    require(expect(verify(slots_ref, wrong(slots_code)), 404) == generic, "wrong Q13 case")
    for old in old_tokens:
        expect(exchange("GET", SESSION, token=old), 200)
    new = expect(verify(slots_ref, slots_code), 200)["session_token"]
    sent_values.extend([slots_ref, slots_code, new])
    expect(exchange("GET", SESSION, token=old_tokens[0]), 404)
    for old in old_tokens[1:]:
        expect(exchange("GET", SESSION, token=old), 200)
    require(sql(cid, f"SELECT count(*) FROM app.account_auth_sessions WHERE account_id='{slots}' AND revoked_at IS NULL;") == "5", "six active sessions")
    require(sql(cid, f"SELECT revoke_reason FROM app.account_auth_sessions WHERE account_id='{slots}' AND revoked_at IS NOT NULL;") == "session_limit", "wrong eviction reason")

    # Shared token quota includes GET and DELETE. An admitted logout only
    # after the half-open window expires must revoke exactly this token.
    for _ in range(30):
        expect(exchange("GET", SESSION, token=new), 200)
    expect(exchange("DELETE", SESSION, token=new), 503)
    require(sql(cid, f"SELECT count(*) FROM app.account_auth_sessions WHERE account_id='{slots}' AND revoked_at IS NULL;") == "5", "capped logout revoked a session")
    session_deadline = time.monotonic() + 61

    for i in range(4):
        _, ms = otp_request(f"unknown-timing-{i}@example.test")
        issued_requests += 1
        unknown_times.append(ms)
    while issued_requests < 20:
        request(f"fill-{issued_requests}@example.test")
    require(sql(cid, "SELECT count(*)::text || '|' || COALESCE(sum(cardinality(hits)),0)::text FROM app.auth_rate_limits WHERE axis='otp_request_ip';") == "1|20",
            "expected one trusted IP with exactly 20 admitted requests before spoof test")
    before = sql(cid, "SELECT count(*) FROM app.otp_login_requests;")
    for i in range(4):
        _, ms = otp_request(f"capped-{i}@example.test", **{
            "X-DuetVault-Client-IP": f"192.0.2.{i+1}",
            "X-Forwarded-For": f"198.51.100.{i+1}"})
        capped_issue.append(ms)
    require(sql(cid, "SELECT count(*) FROM app.otp_login_requests;") == before, "spoofed header bypassed issue cap")
    for i in range(4):
        require(not messages(f"capped-{i}@example.test"), "capped issue sent mail")
    require(all(not messages(f"unknown-timing-{i}@example.test") for i in range(4)), "unknown timing issue sent mail")

    if time.monotonic() < session_deadline:
        time.sleep(session_deadline-time.monotonic())
    expect(exchange("DELETE", SESSION, token=new), 204)
    expect(exchange("GET", SESSION, token=new), 404)

    print("Waiting for genuinely issued OTP to expire at DB clock, no clock override", flush=True)
    if time.monotonic() < deadline:
        time.sleep(deadline-time.monotonic())
    require(expect(verify(expiry_ref, expiry_code), 404) == generic, "expired OTP accepted")
    # Fill the same trusted IP verification counter through real HTTP.
    # It has 60 admitted attempts per hour; use DB count to avoid assumptions.
    counter = int(sql(cid, "SELECT COALESCE(max(cardinality(hits)),0) FROM app.auth_rate_limits WHERE axis='otp_verify_ip';"))
    require(0 < counter <= 60, "verify IP tally")
    for _ in range(60-counter):
        require(expect(verify(secrets.token_hex(32), "000000"),404) == generic, "missing ref oracle")
    for _ in range(4):
        r = verify(secrets.token_hex(32), "000000")
        require(expect(r,404) == generic, "rate-capped verification oracle")
        failed_times["rate-capped"].append(r[3])

    for name, values in [("issue accepted",issue_times),("issue unknown",unknown_times),
                         ("issue capped",capped_issue),*failed_times.items()]:
        summary_timing(name, values)
        require(min(values) >= 95, "HTTP failure/acceptance floor missing")
    log_result = subprocess.run(["docker","logs",g.containers()["app"]["Id"]],
                                capture_output=True,text=True,check=True)
    logs = log_result.stdout + log_result.stderr
    # Fake-value sentinels: no operator-visible address, code, bearer or ref.
    # Short codes can coincidentally occur in timestamps, so inspect explicit
    # fake addresses and opaque secrets here; code plaintext covered by unit
    # redaction and never printed by this harness.
    require(not any(v in logs for v in sent_values if len(v) >= 64), "opaque secret in app logs")
    require(not any(e in logs for e in ("journey@example.test","expiry@example.test","audit@example.test")), "email in app logs")
    g.passed("HTTP OTP -> app Mailpit -> verify -> persisted otp_only -> logout; all negative cases incl actual expiry, caps and Q13 fixture")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary",type=Path)
    args = parser.parse_args()
    check_fixture_digest_vectors()
    require(not ENVFILE.exists() and not ENVFILE.is_symlink(), "fresh worktree .env.dev required")
    with g.g0_stack_lock.acquire() as lock:
        g._run_lock = lock
        g.pin_daemon()
        require(not g.project_inventory(), "existing project untouched")
        started=time.monotonic()
        try:
            rows=g.check()
            check_release_image(rows["app"]["Image"])
            status, _, _, _ = exchange("POST", REQUEST, payload={"email":"off@example.test","installation_id":str(uuid.uuid4())})
            require(status==404, "login routes enabled by default")
            g.passed("route absent at default-off startup")
            previous=ENVFILE.read_bytes()
            require(b"LOGIN_ENABLED=" not in previous,"unexpected dev login flag")
            # This file was generated by the owned run in a fresh worktree.
            ENVFILE.write_bytes(previous+b"LOGIN_ENABLED=true\n")
            try:
                keys=dict(line.split("=",1) for line in previous.decode().splitlines())
                g.dev("up")
                g.wait_ready(200)
                run_enabled(g.containers(),keys)
            finally:
                ENVFILE.write_bytes(previous)
        finally:
            g.cleanup_owned()
            # Start proved the file did not exist; the stack is now empty.
            # Never delete any pre-existing env or credentials with a live DB.
            if not ENVFILE.is_symlink() and ENVFILE.is_file():
                ENVFILE.unlink()
        print(f"Dev login E2E: PASS ({time.monotonic()-started:.0f}s), no gate/AC claim",flush=True)
        if args.summary:
            with args.summary.open("a",encoding="utf-8") as report:
                report.write("\n## Dev login E2E (fake only)\n"+"\n".join("- PASS "+r for r in g.results)+"\n")

if __name__=="__main__":
    main()
