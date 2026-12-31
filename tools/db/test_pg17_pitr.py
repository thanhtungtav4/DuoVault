#!/usr/bin/env python3
"""Local-only PG17 base backup + archived-WAL PITR evidence on fake rows.

No DSN, host mounts, external archives, staging, or production credentials.
All clusters and ordinary WAL copies exist only inside this test's tmpfs.
This is not an encrypted/offsite backup implementation or a production RPO/SLO.
"""
import contextlib
import os
import re
import subprocess
import sys
import time
import uuid

import test_pg17 as fixture

ROOT = '/pitr'
TAG = 'com.duetvault.pitr-fixture'
TIMEOUT = 90
TAGS = ('81' * 32, '82' * 32, '83' * 32)


def command(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, timeout=TIMEOUT, **kwargs).stdout


def docker(*args, **kwargs):
    return command('docker', *args, **kwargs)


def output(*args):
    return docker(*args, capture_output=True).strip()


def exec_in(cid, *args, capture=False):
    return docker('exec', cid, *args, capture_output=capture)


def sql(cid, query, user='postgres'):
    return command(*fixture.psql(cid, user), '-c', query, capture_output=True).strip()


def local_image():
    # Refuse ambient remote/context overrides before running any container.
    fixture.require(not os.environ.get('DOCKER_HOST') and not os.environ.get('DOCKER_CONTEXT'),
                    'ambient Docker endpoint override refused')
    context = output('context', 'show')
    endpoint = output('context', 'inspect', '--format', '{{.Endpoints.docker.Host}}', context)
    fixture.require(endpoint.startswith('unix:///') and not any(c in endpoint for c in '\n\r'),
                    'local Unix Docker endpoint required')
    image = output('image', 'inspect', fixture.IMAGE, '--format', '{{.Id}}')
    fixture.require(re.fullmatch(r'sha256:[0-9a-f]{64}', image) is not None,
                    'cached immutable PostgreSQL image required (no pull)')
    # Pin the verified context for all subprocesses, including fixture.Session.
    os.environ['DOCKER_CONTEXT'] = context
    return image


@contextlib.contextmanager
def owned_container():
    image = local_image()
    nonce = uuid.uuid4().hex
    label = TAG + '=' + nonce
    cid = output('run', '--detach', '--rm', '--pull', 'never', '--network', 'none',
                 '--label', label, '--memory', '1536m', '--cpus', '1.5',
                 '--tmpfs', ROOT + ':rw,size=1024m,mode=1777',
                 '--tmpfs', '/var/lib/postgresql/data:rw,size=16m',
                 '--user', 'postgres', '--entrypoint', 'sleep', image, 'infinity')
    fixture.require(re.fullmatch(r'[0-9a-f]{64}', cid) is not None, 'invalid fixture container ID')
    try:
        identity = output('inspect', '--format', '{{index .Config.Labels "' + TAG + '"}}', cid)
        fixture.require(identity == nonce, 'fixture ownership mismatch')
        yield cid
    finally:
        # Only the nonce-owned, synthetic tmpfs container created above.
        if output('inspect', '--format', '{{index .Config.Labels "' + TAG + '"}}', cid) == nonce:
            docker('stop', '-t', '3', cid, stdout=subprocess.DEVNULL)
        os.environ.pop('DOCKER_CONTEXT', None)


def start(cid, name):
    exec_in(cid, 'pg_ctl', '-D', ROOT + '/' + name, '-l', ROOT + '/' + name + '.log',
            '-w', '-t', '60', 'start')


def stop(cid, name, mode='fast'):
    exec_in(cid, 'pg_ctl', '-D', ROOT + '/' + name, '-w', '-t', '60', '-m', mode, 'stop')


def append_conf(cid, name, lines):
    # Fixed paths and configuration only; no external input or shell substitution.
    subprocess.run(['docker', 'exec', '-i', cid, 'sh', '-ec',
                    'cat >> "$1/postgresql.auto.conf"', 'fixture', ROOT + '/' + name],
                   input='\n' + '\n'.join(lines) + '\n', text=True, check=True, timeout=TIMEOUT)


def initialize(cid):
    exec_in(cid, 'mkdir', ROOT + '/wal', ROOT + '/missing')
    exec_in(cid, 'initdb', '-D', ROOT + '/source', '--auth-local=trust', '--auth-host=reject')
    append_conf(cid, 'source', ["listen_addresses = ''", 'wal_level = replica',
                               'archive_mode = on', 'archive_timeout = 5s',
                               "archive_command = 'if test -f /pitr/wal/%f; then cmp -s %p /pitr/wal/%f; else cp %p /pitr/wal/%f.tmp && mv /pitr/wal/%f.tmp /pitr/wal/%f; fi'"])
    start(cid, 'source')
    fixture.require(170000 <= int(exec_in(cid, 'psql', '-XqAt', '-U', 'postgres', '-d', 'postgres', '-c', 'SHOW server_version_num;', capture=True).strip()) < 180000,
                    'PG17 required')


def create_database(cid):
    exec_in(cid, 'createdb', '-U', 'postgres', fixture.DATABASE)
    subprocess.run(fixture.psql(cid, 'postgres') + ['-f', '-'],
                   input=(fixture.DB / 'bootstrap/0000_roles.sql').read_bytes(),
                   check=True, timeout=TIMEOUT)
    migrate(cid, "apply")
    return assert_schema(cid)


def migrate(cid, action):
    command(sys.executable, str(fixture.DB / "migration_executor.py"), action,
            "--container", cid, "--database", fixture.DATABASE)


def assert_schema(cid):
    # The full fresh-apply fixture includes seeded historical row plants;
    # use the real executor read-only plan plus its exact app-role hash here.
    migrate(cid, "plan")
    with contextlib.closing(fixture.Session(cid)) as session:
        session.send("\n".join(fixture.runner.SESSION_SETUP_STATEMENTS))
        plan = fixture.plan(session)
        fixture.require(len(plan.applied) == fixture.LAST_MIGRATION and not plan.pending,
                        "recovered migration ledger mismatch")
        fixture.require(session.send(fixture.runner.ADVISORY_UNLOCK_STATEMENT) == ["t"], "unlock failed")
    fixture.space_owner_checks.check_fingerprint(lambda: fixture.Session(cid, user="duetvault_app"))
    return tuple(plan.applied)


def insert(cid, tag):
    fixture.require(tag in TAGS, 'fixture tags only')
    sql(cid, "WITH tick AS (SELECT clock_timestamp() AS t) INSERT INTO app.auth_rate_limits "
             "(axis,key_tag,hits,last_hit_at) SELECT 'session_ip',decode('" + tag + "','hex'),ARRAY[t],t FROM tick",
        user='duetvault_app')
    return time.monotonic()


def rows(cid):
    result = sql(cid, "SELECT encode(key_tag,'hex') || '|' || axis || '|' || hits::text || '|' || "
                      "last_hit_at::text FROM app.auth_rate_limits ORDER BY key_tag", user='duetvault_app')
    return result.splitlines() if result else []


def archive_point(cid, point):
    fixture.require(point in ("dot_pitr_a", "dot_pitr_b"), "fixture restore points only")
    lsn = sql(cid, "SELECT pg_create_restore_point('" + point + "');")
    fixture.require(re.fullmatch(r'[0-9A-F]+/[0-9A-F]+', lsn) is not None, 'invalid LSN')
    segment = sql(cid, "SELECT pg_walfile_name('" + lsn + "'::pg_lsn);")
    fixture.require(re.fullmatch(r'[0-9A-F]{24}', segment) is not None, 'invalid WAL segment')
    # Wait for the real archiver; do not call pg_switch_wal(). Exact filename
    # after atomic publication, not a greater last_archived_wal heuristic.
    begin = time.monotonic()
    while time.monotonic() - begin < 45:
        test = subprocess.run(['docker', 'exec', cid, 'test', '-s', ROOT + '/wal/' + segment],
                              timeout=TIMEOUT, capture_output=True)
        if test.returncode == 0:
            print(f'archive {point}: {segment} in {time.monotonic() - begin:.3f}s', flush=True)
            return segment
        fixture.require(test.returncode == 1, 'archive probe failed')
        time.sleep(0.25)
    raise RuntimeError('archive timeout for ' + point)


def clone(cid, name, point=None, missing=False):
    fixture.require(name in ("latest", "earlier", "base_only", "missing_wal"), "fixture clone name only")
    fixture.require(point in (None, "dot_pitr_a", "dot_pitr_b"), "fixture target only")
    exec_in(cid, 'cp', '-a', ROOT + '/base', ROOT + '/' + name)
    options = ["listen_addresses = ''", 'archive_mode = off', 'hot_standby = off']
    if point:
        archive = '/pitr/missing' if missing else '/pitr/wal'
        options += ["restore_command = 'cp " + archive + "/%f %p'",
                    "recovery_target_name = '" + point + "'", "recovery_target_action = 'promote'"]
        exec_in(cid, 'touch', ROOT + '/' + name + '/recovery.signal')
    append_conf(cid, name, options)


def assert_ready(cid, expected, ledger):
    fixture.require(sql(cid, 'SELECT pg_is_in_recovery();') == 'f', 'not promoted')
    fixture.require(rows(cid) == expected, 'sentinel rows differ from exact oracle')
    # Real ledger plan and app-role exact catalog hash, including ACL.
    fixture.require(assert_schema(cid) == ledger, "recovered migration ledger differs from source")
    fixture.require(sql(cid, "SHOW transaction_read_only;", user="duetvault_app") == "off",
                    "restored app session not writable")
    sql(cid, "BEGIN; WITH tick AS (SELECT clock_timestamp() AS t) "
             "INSERT INTO app.auth_rate_limits(axis,key_tag,hits,last_hit_at) "
             "SELECT 'session_ip',decode(repeat('84',32),'hex'),ARRAY[t],t FROM tick; ROLLBACK;",
        user="duetvault_app")
    fixture.require(rows(cid) == expected, 'readiness probe changed sentinel rows')


def assert_no_listener(cid, detail):
    probe = subprocess.run(['docker', 'exec', cid, 'pg_isready', '-q',
                            '-U', 'postgres', '-d', fixture.DATABASE], timeout=TIMEOUT)
    fixture.require(probe.returncode == 2, detail)


def main():
    with owned_container() as cid:
        # The database is created after source startup; initial version query
        # uses postgres database, then all checks use the fixture database.
        initialize(cid)
        ledger = create_database(cid)
        insert(cid, TAGS[0]); pre = rows(cid)
        fixture.require(len(pre) == 1 and pre[0].startswith(TAGS[0] + '|session_ip|'), 'prebase oracle')
        exec_in(cid, 'pg_basebackup', '-U', 'postgres', '-D', ROOT + '/base', '-X', 'stream', '-c', 'fast', '--manifest-checksums=SHA256')
        exec_in(cid, 'pg_verifybackup', ROOT + '/base')
        a_commit = insert(cid, TAGS[1]); a = rows(cid)
        fixture.require(len(a) == 2 and a[0] == pre[0] and a[1].startswith(TAGS[1] + '|session_ip|'), 'A oracle')
        a_segment = archive_point(cid, 'dot_pitr_a'); a_archive = time.monotonic()
        b_commit = insert(cid, TAGS[2]); b = rows(cid)
        fixture.require(len(b) == 3 and b[:2] == a and b[2].startswith(TAGS[2] + '|session_ip|'), 'B oracle')
        b_segment = archive_point(cid, 'dot_pitr_b'); b_archive = time.monotonic()
        fixture.require(a_segment != b_segment, 'restore targets need distinct archived WAL segments')
        outage = time.monotonic()
        stop(cid, 'source', 'immediate')
        assert_no_listener(cid, 'source still accepts connections after simulated loss')
        clone(cid, 'latest', 'dot_pitr_b'); start(cid, 'latest'); assert_ready(cid, b, ledger)
        recovered = time.monotonic()
        stop(cid, 'latest')
        clone(cid, 'earlier', 'dot_pitr_a'); start(cid, 'earlier'); assert_ready(cid, a, ledger); stop(cid, 'earlier')
        clone(cid, 'base_only'); start(cid, 'base_only'); assert_ready(cid, pre, ledger); stop(cid, 'base_only')
        clone(cid, 'missing_wal', 'dot_pitr_b', missing=True)
        result = subprocess.run(['docker', 'exec', cid, 'pg_ctl', '-D', ROOT + '/missing_wal',
                                 '-l', ROOT + '/missing_wal.log', '-w', '-t', '30', 'start'],
                                timeout=45, capture_output=True, text=True)
        fixture.require(result.returncode != 0, 'missing archived WAL incorrectly started writable')
        log = exec_in(cid, 'cat', ROOT + '/missing_wal.log', capture=True)
        fixture.require('recovery ended before configured recovery target was reached' in log,
                        'missing-WAL control must fail at recovery target, not arbitrary error')
        assert_no_listener(cid, 'missing WAL target still accepts connections')
        print('missing-WAL control: exact recovery-target failure; no listener', flush=True)
        # Sample bounds, not production SLO. Start from the confirmed commit
        # (post-response), not last archived file mtime or a fabricated clock.
        archive_a = a_archive - a_commit; archive_b = b_archive - b_commit
        rpo = outage - b_commit; rto = recovered - outage
        fixture.require(max(archive_a, archive_b, rpo) <= 900 and rto <= 14400, 'local sample outside O10 bounds')
        print(f'LOCAL PITR CHECKED: base, earlier, latest, missing-WAL; archive_a={archive_a:.3f}s '
              f'archive_b={archive_b:.3f}s sample_recovery_point_age={rpo:.3f}s sample_rto={rto:.3f}s; '
              'not offsite/encrypted/production evidence', flush=True)


if __name__ == '__main__':
    main()
