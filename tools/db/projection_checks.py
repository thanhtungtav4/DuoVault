"""Exact projection catalog assertions in the owned disposable PG17 fixture."""
import re


def fingerprint_sql(db_dir):
    src = (db_dir.parent / 'postgres/src/schema.rs').read_text()
    match = re.search(r'const SCHEMA_FINGERPRINT_SQL: &str = "\\\n(.*?)";', src, re.S)
    if match is None:
        raise RuntimeError('could not read actual readiness fingerprint query')
    return match[1].replace(r'\"', '"').replace(r'\\', '\\') + ';'


def check_catalog(db_dir, s):
    """Pin observed PG17 exact schema, not only privileges inferred from SQL."""
    expected = 'c360f120069f6b635dc055f6c17891f4a5302766bb20c08330d1c9a944b31804'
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
