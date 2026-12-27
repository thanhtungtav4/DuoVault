"""Exact projection catalog assertions in the owned disposable PG17 fixture."""
import re


def fingerprint_sql(db_dir):
    src = (db_dir.parent / 'postgres/src/schema.rs').read_text()
    match = re.search(r'const SCHEMA_FINGERPRINT_SQL: &str = "\\\n(.*?)";', src, re.S)
    if match is None:
        raise RuntimeError('could not read actual readiness fingerprint query')
    return match[1].replace(r'\"', '"').replace(r'\\', '\\') + ';'


def check_catalog(db_dir, s, version=39):
    """Pin observed PG17 exact schema, not only privileges inferred from SQL."""
    expected = {38: 'c360f120069f6b635dc055f6c17891f4a5302766bb20c08330d1c9a944b31804',
                39: '926877fdabc20e4c0e0fe2003ac76127e0474e5bd2a11a5b833d59ce2e534abd',
                40: 'c170721cb319ee32a5055cb4e5dafd9c4cb825f51125bf8911028fc46ce356bb',
                41: 'f28271a0c0e16c853f60d4ad592a29b16ee9491e08e4db0f151c970974be7dd8',
                42: '0c86624a3a77566c6ad8baa19de0ed5ea6087a9267cb376eb68c4c5397e54577',
                43: '7e88683bb2c95a7bb6ac4d35de530d1bde7a52d7f212be2931cfa8e177b3b59a'}[version]
    if s.send(fingerprint_sql(db_dir)) != [expected]:
        raise RuntimeError('0038 catalog fingerprint drift')
    rows = s.send("""SELECT a.attname, pg_catalog.format_type(a.atttypid,a.atttypmod), a.attnotnull,
        pg_catalog.has_column_privilege('duetvault_app',a.attrelid,a.attname,'UPDATE'),
        pg_catalog.has_column_privilege('duetvault_worker',a.attrelid,a.attname,'UPDATE'),
        pg_catalog.has_column_privilege('duetvault_worker',a.attrelid,a.attname,'SELECT')
        FROM pg_catalog.pg_attribute a WHERE a.attrelid='app.notification_eligibility'::regclass AND a.attnum>0
        ORDER BY a.attnum;""")
    if rows != ['delivery_id|uuid|t|f|f|t','eligible|boolean|t|t|f|t','version|bigint|t|t|f|t']:
        raise RuntimeError('0038 exact projection column ACL/shape drift')
    rows = s.send("""SELECT relowner='duetvault_owner'::regrole,
        has_table_privilege('duetvault_app',oid,'SELECT'),
        has_table_privilege('duetvault_app',oid,'INSERT'),
        has_table_privilege('duetvault_app',oid,'UPDATE'),
        has_table_privilege('duetvault_app',oid,'DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
        has_table_privilege('duetvault_worker',oid,'SELECT'),
        has_table_privilege('duetvault_worker',oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
        has_table_privilege('public',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
        FROM pg_class WHERE oid='app.notification_eligibility'::regclass;""")
    if rows != ['t|t|t|f|f|t|f|f']:
        raise RuntimeError('0038 exact projection table ACL drift')
    rows = s.send("""SELECT proname, proowner='duetvault_owner'::regrole, NOT prosecdef,
        has_function_privilege('duetvault_app',oid,'EXECUTE'),
        has_function_privilege('duetvault_worker',oid,'EXECUTE'),has_function_privilege('public',oid,'EXECUTE')
        FROM pg_proc WHERE pronamespace='app'::regnamespace
        AND proname IN ('guard_notification_eligibility','invalidate_notification_eligibility') ORDER BY proname;""")
    if rows != ['guard_notification_eligibility|t|t|f|f|f', 'invalidate_notification_eligibility|t|t|f|f|f']:
        raise RuntimeError('0038 invoker function ACL drift')
    print('0038 exact projection catalog, 3 columns, invoker functions and app/worker ACL',flush=True)

    if version >= 39:
        rows = s.send("""SELECT pg_catalog.format_type(a.atttypid,a.atttypmod), a.attnotnull,a.atthasdef,
            pg_catalog.has_column_privilege('duetvault_app',a.attrelid,a.attname,'UPDATE'),
            pg_catalog.has_column_privilege('duetvault_worker',a.attrelid,a.attname,'UPDATE')
            FROM pg_catalog.pg_attribute a WHERE a.attrelid='app.notification_deliveries'::regclass
            AND a.attname='last_claim_projection_version' AND NOT a.attisdropped;""")
        if rows != ['bigint|f|f|f|t']:
            raise RuntimeError('0039 exact nullable last claim fence/ACL drift')
        rows = s.send("""SELECT p.proowner='duetvault_owner'::regrole, NOT p.prosecdef,
            NOT has_function_privilege('public',p.oid,'EXECUTE'),
            NOT has_function_privilege('duetvault_worker',p.oid,'EXECUTE'),
            t.tgenabled='O',t.tgtype=23
            FROM pg_proc p JOIN pg_trigger t ON t.tgfoid=p.oid
            WHERE t.tgrelid='app.notification_deliveries'::regclass
              AND t.tgname='trg_notification_deliveries_projection_fence'
              AND p.proname='guard_notification_claim_projection_fence';""")
        if rows != ['t|t|t|t|t|t']:
            raise RuntimeError('0039 claim trigger/ACL drift')
        print('0039 exact nullable claim fence, invoker trigger and unchanged projection ACL',flush=True)
