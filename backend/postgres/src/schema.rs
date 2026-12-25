//! Kiểm mức migration bằng dấu vân tay catalog của schema `app`.
//!
//! Sổ `migration.applied_migrations` là nguồn thật của mức migration, nhưng
//! 0019 cố ý không cấp cho `duetvault_app` quyền nào trên schema `migration`,
//! nên app không đọc được. Thay vào đó app băm những gì mọi role đều đọc được
//! trong `pg_catalog`: bảng, cột, ràng buộc, index, trigger và thân hàm của
//! schema `app`.
//!
//! Chứng minh được: hình schema khớp exact với hình sau
//! [`EXPECTED_MIGRATION_VERSION`]; thiếu migration, dư migration có đổi
//! catalog, hay sửa tay đều lệch. Không chứng minh được: hàng trong sổ (tên,
//! sha256), grant, và một migration chỉ kiểm toán không đổi catalog (như
//! 0028).

use sqlx::PgConnection;
use thiserror::Error;

/// Migration cuối mà bản build này mong đợi đã áp dụng.
pub const EXPECTED_MIGRATION_VERSION: u32 = 32;

/// SHA-256 của danh sách sự kiện catalog sau [`EXPECTED_MIGRATION_VERSION`]
/// trên PostgreSQL 17. Thêm migration thì đổi cả hai hằng cùng lúc; cách lấy
/// giá trị mới ở `backend/README.md`.
pub const EXPECTED_SCHEMA_SHA256: &str =
    "7ef7c297850367893295774e5db6356198ff49bf6520b20cd69f0231edb0b74a";

/// Lý do chưa sẵn sàng, chỉ cho log nội bộ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NotReady {
    #[error("database unavailable")]
    Unavailable,
    #[error("schema does not match the expected migration level")]
    SchemaMismatch,
}

/// Mỗi sự kiện là một dòng `loại|bảng|tên|…`, sắp theo byte để không phụ
/// thuộc collation.
const SCHEMA_FINGERPRINT_SQL: &str = "\
WITH ns AS (
    SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = 'app'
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
