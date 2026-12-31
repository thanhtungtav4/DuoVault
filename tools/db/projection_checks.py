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
                40: '7a1caaf3a5050de1c57778c7d2b5de335ed1b7dd4aa633c57d742773856df18a',
                41: '8da46738275d66ada4b58ae38a1e4d842f1f1284f53b82f6ae8dcae082dd9f38',
                42: 'b143114b238371274ec1609d601d416ac2fbe05d8fc5ed57723324da12e3a7de',
                43: 'a360a0669239adb64da06f62bff15225fbbd993b51f747a2e0bdf105735a1fa9',
                44: 'c9bf8e45e4303843dd3ef5cd7060af4a92139461a2e1f9488cb9ecfdfaf608b9',
                45: '712e80979bd01a19838208662cf9e4dfc131d8635cf1d37f7f6da9005fecdb22',
                46: '283b782b8a587696eb09e50523b209d4c1331a4264676e45d1a5d602eaaf14f5',
                47: '9395be3d0bc929b1c8406198073d8ce4ecab3989a6040a6b38bd45802f71f5f5',
                48: '2ee26cbf49728bd1783c9e378dc90d9afe55a933977bed808a541a06b8fe0321',
                49: 'adaa4e9f68dd1cdb9954930623ed4ec180687e43e8cc9c588e7ce93471b4ce55',
                50: '70d01bd6e10321dfb833866a1fce38ec1932f1156b1d080f33759294c2846d3c',
                51: 'a34e525202a83a5d98aaa366d2e4d57079106e4cc933d295c75337339b2251cf',
                52: '624bd7fcb5aee53b41b8e3e289c4c2bd7a890839ba81f4c9bd04e7ff6296be0d',
                53: '375528eb1dc7776e5627288367997823f9482b791182facaa8d3c9d7a30ed9b3',
                54: '6c0b74634df86bc3f0dbd21667a1a07ad3aa935fdd0339e86549f26cbd2fa8c2',
                55: 'a2b72824b32effa245d0474a6ed2d3313772cec7a50f4d8c50512bfc72b6f120',
                56: '22b29ac5e1b8424ea53dc580291765e367cfab32dca5a059027adc8accecebfe',
                57: '675ebbec1e2e7d0a42bce220cc1a671ecee9362855f6e97cc32610d2665b7e7b',
                58: 'a961634f45fb2b38a986b2e795df40af4de7723e394999c55e8b00ffaf9ebd62',
                59: '7a590b6118e122f2aef7adfe12f1e5c9f6911784a12d46902ddb76579ded9899',
                60: '7f5059d7e72771eea86d87dd906b47be69536eac11646c35c86b5618d3f6bb95',
                61: 'f53b64d932b22f2f59155123bdedb174675066bbfaa6c623ddcab6864c695ec8',
                62: '10fb59fbe2436884619dfbc902f29c461f8c20bf23c3637a14bdc12f6266a964',
                63: '491742feb281f3933a01974a3a6a10ee131bb34a83215239d136883f413e10dd',
                64: 'c9573524ae2b8ae70ea26e4e528d342844127031f146dace1f9f095053093a16',
                65: '5ff0bbd856c94b7f2d7bf26f63422497f6da29d637a52fe00b6f791bbc5d1eb2',
                66: 'd7d12bca3f065426096a03120a126739f51b3cbaa02c91fa452c624e1ba78582',
                67: 'efde00946592a97c8474c6403361eb3e50b796fa844ac66ae929934a3c25605e',
                68: 'd517fe57f840f3ac943c8f106d62160b9f52316979637acc72bed1eb2f93be5b',
                69: '8b38279baf9c78731915ac523b35d5989fccc6acdd562b73a8139a6503b5fbbb',
                70: '27d0f6fcc378ab6a3b86798ffc963fdc1478cf47e971d373bb1ef5a943ec4fef',
                71: '5d81d9823a993282a2a178da1226b112d2efba87501a5b00b326992394a911c5',
                72: '8add076034c6aeb97adb35eac6f2d34b9968db680ef7f3fddfb33a368941bea0',
                73: '726270f497842efd3347a52b0028ca2e129c47c5ae974ea71ed4c7493f32c045',
                74: 'c5fe32cca3e43a0a544a61f146b7c14fe98c9ac9b686b4c405a1f7d1395377a7'}[version]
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
