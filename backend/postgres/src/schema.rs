//! Kiểm mức migration bằng dấu vân tay catalog của schema `app`.
//!
//! Sổ `migration.applied_migrations` là nguồn thật của mức migration, nhưng
//! 0019 cố ý không cấp cho `duetvault_app` quyền nào trên schema `migration`,
//! nên app không đọc được. Thay vào đó app băm những gì mọi role đều đọc được
//! trong `pg_catalog`: bảng, cột, ràng buộc, index, trigger, thân hàm app,
//! ACL của database/non-system schemas, default ACL và policy RLS.
//!
//! Chứng minh được: hình schema khớp exact với hình sau
//! [`EXPECTED_MIGRATION_VERSION`]; thiếu migration, dư migration có đổi
//! catalog, hay sửa tay đều lệch. ACL chuẩn hóa theo quyền/grantor/grantee
//! và tên role (không OID); policy được ghi kể cả RLS đang tắt.
//! Không chứng minh được: hàng trong sổ (tên, sha256), migration chỉ kiểm toán không đổi catalog (như
//! 0028).

use sqlx::PgConnection;
use thiserror::Error;

/// Migration cuối mà bản build này mong đợi đã áp dụng.
pub const EXPECTED_MIGRATION_VERSION: u32 = 35;

/// SHA-256 của danh sách sự kiện catalog sau [`EXPECTED_MIGRATION_VERSION`]
/// trên PostgreSQL 17. Thêm migration thì đổi cả hai hằng cùng lúc; cách lấy
/// giá trị mới ở `backend/README.md`.
pub const EXPECTED_SCHEMA_SHA256: &str =
    "2c003f7a817eb2038c08c999d1351749502bd936e8649d518853bab6c296eaef";

/// Lý do chưa sẵn sàng, chỉ cho log nội bộ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NotReady {
    #[error("database unavailable")]
    Unavailable,
    #[error("schema does not match the expected migration level")]
    SchemaMismatch,
}

/// Sự kiện cấu trúc cũ là dòng phân cách trường; ACL/policy dùng JSON
/// tuple để tên và qualifier có dấu phân cách không gây nhập nhằng.
/// Sort theo byte, không hash OID, tên DB hay mật khẩu; database owner
/// quy về marker riêng cho cluster admin khác nhau.
const SCHEMA_FINGERPRINT_SQL: &str = "\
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
            ) AS names ORDER BY role_name COLLATE \"C\" NULLS FIRST),
            pg_catalog.pg_get_expr(p.polqual, p.polrelid),
            pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid))::text
        FROM pg_catalog.pg_policy AS p
        JOIN pg_catalog.pg_class AS c ON c.oid = p.polrelid
        JOIN user_ns AS n ON n.oid = c.relnamespace
)
SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        COALESCE(pg_catalog.string_agg(fact, E'\\n' ORDER BY fact COLLATE \"C\"), ''),
        'UTF8')), 'hex')
FROM facts";

pub(crate) async fn fingerprint(conn: &mut PgConnection) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(SCHEMA_FINGERPRINT_SQL)
        .fetch_one(conn)
        .await
}

pub(crate) async fn check(conn: &mut PgConnection) -> Result<(), NotReady> {
    let actual = fingerprint(conn).await.map_err(|_| NotReady::Unavailable)?;
    if actual == EXPECTED_SCHEMA_SHA256 {
        Ok(())
    } else {
        Err(NotReady::SchemaMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Thêm migration mà quên nâng mức mong đợi phải đỏ ngay ở unit test,
    /// không chờ tới lúc triển khai mới thấy `/v1/ready` trả 503.
    #[test]
    fn expected_level_is_the_last_migration_in_the_repo() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../db/migrations");
        let last = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| {
                let name = entry.unwrap().file_name().into_string().unwrap();
                name.ends_with(".sql")
                    .then(|| name[..4].parse::<u32>().unwrap())
            })
            .max();
        assert_eq!(last, Some(EXPECTED_MIGRATION_VERSION));
    }

    #[test]
    fn expected_fingerprint_is_a_sha256_digest() {
        assert_eq!(EXPECTED_SCHEMA_SHA256.len(), 64);
        assert!(
            EXPECTED_SCHEMA_SHA256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
    }
}
