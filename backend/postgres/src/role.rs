//! Cổng role ít quyền: app chỉ được chạy bằng đúng role `duetvault_app` mà
//! `backend/db/bootstrap/0000_roles.sql` tạo ra.

use sqlx::PgConnection;
use thiserror::Error;

/// Role duy nhất app được dùng.
pub const APP_ROLE: &str = "duetvault_app";
/// Role reserved exclusively for the queue worker.
pub const WORKER_ROLE: &str = "duetvault_worker";

#[derive(Clone, Copy)]
enum ExpectedRole {
    App,
    Worker,
}

impl ExpectedRole {
    const fn name(self) -> &'static str {
        match self {
            Self::App => APP_ROLE,
            Self::Worker => WORKER_ROLE,
        }
    }
}

/// Lý do từ chối role của kết nối. Cố ý không mang tên role đã đọc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RoleRefusal {
    #[error("the database role is a superuser")]
    Superuser,
    #[error("the database role can bypass row level security")]
    BypassRls,
    #[error("the database role owns the database, a schema or an object in it")]
    Owner,
    #[error("the database role can create roles or databases, or replicate")]
    Administrative,
    #[error("the database role is a member of another role")]
    RoleMember,
    #[error("the database role is not the application role")]
    UnexpectedRole,
    #[error("the application role has unexpected database or schema privileges")]
    UnexpectedGrant,
}

/// Đọc chỉ từ `pg_catalog`, nơi mọi role đều đọc được. Sở hữu được xét trên
/// toàn database hiện tại (trừ schema hệ thống): role ứng dụng không bao giờ
/// tạo object nào. `search_path` bị ghim rỗng để mọi tên phải ghi rõ schema,
/// kể cả khi thiết lập mức role bị ai đó đổi.
const ROLE_FACTS_SQL: &str = "\
SELECT pg_catalog.set_config('search_path', '', false),
    r.rolname::text,
    session_user = current_user,
    r.rolsuper,
    r.rolbypassrls,
    r.rolcreaterole OR r.rolcreatedb OR r.rolreplication,
    EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members AS m
        WHERE m.member = r.oid),
    EXISTS (SELECT 1 FROM pg_catalog.pg_database AS d
        WHERE d.datname = pg_catalog.current_database() AND d.datdba = r.oid)
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n
        WHERE n.nspowner = r.oid)
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_class AS c
        WHERE c.relowner = r.oid)
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc AS p
        WHERE p.proowner = r.oid),
    pg_catalog.has_database_privilege(r.oid, pg_catalog.current_database(), 'CREATE')
    OR pg_catalog.has_database_privilege(r.oid, pg_catalog.current_database(), 'TEMP')
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n
        WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
            AND (pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')
                 OR (n.nspname <> 'app'
                     AND pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE'))))
FROM pg_catalog.pg_roles AS r
WHERE r.rolname = current_user";

#[derive(Debug, Clone)]
struct RoleFacts {
    name: String,
    session_is_current: bool,
    superuser: bool,
    bypass_rls: bool,
    administrative: bool,
    member: bool,
    owner: bool,
    unexpected_grant: bool,
}

impl RoleFacts {
    /// Lý do cụ thể nhất trước, tên role cuối cùng: superuser tên lạ được báo
    /// là superuser.
    fn refusal(&self, expected: ExpectedRole) -> Option<RoleRefusal> {
        if self.superuser {
            Some(RoleRefusal::Superuser)
        } else if self.bypass_rls {
            Some(RoleRefusal::BypassRls)
        } else if self.owner {
            Some(RoleRefusal::Owner)
        } else if self.administrative {
            Some(RoleRefusal::Administrative)
        } else if self.member {
            Some(RoleRefusal::RoleMember)
        } else if self.name != expected.name() || !self.session_is_current {
            Some(RoleRefusal::UnexpectedRole)
        } else if self.unexpected_grant {
            Some(RoleRefusal::UnexpectedGrant)
        } else {
            None
        }
    }
}

/// Kiểm role của một kết nối vừa mở và ghim `search_path` của nó.
pub(crate) async fn refusal(conn: &mut PgConnection) -> Result<Option<RoleRefusal>, sqlx::Error> {
    refusal_for(conn, ExpectedRole::App).await
}

pub(crate) async fn worker_refusal(
    conn: &mut PgConnection,
) -> Result<Option<RoleRefusal>, sqlx::Error> {
    refusal_for(conn, ExpectedRole::Worker).await
}

async fn refusal_for(
    conn: &mut PgConnection,
    expected: ExpectedRole,
) -> Result<Option<RoleRefusal>, sqlx::Error> {
    let (
        _,
        name,
        session_is_current,
        superuser,
        bypass_rls,
        administrative,
        member,
        owner,
        unexpected_grant,
    ): (String, String, bool, bool, bool, bool, bool, bool, bool) =
        sqlx::query_as(ROLE_FACTS_SQL).fetch_one(conn).await?;
    Ok(RoleFacts {
        name,
        session_is_current,
        superuser,
        bypass_rls,
        administrative,
        member,
        owner,
        unexpected_grant,
    }
    .refusal(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_and_app_expected_roles_do_not_alias() {
        let mut facts = app();
        assert_eq!(facts.refusal(ExpectedRole::App), None);
        assert_eq!(
            facts.refusal(ExpectedRole::Worker),
            Some(RoleRefusal::UnexpectedRole)
        );
        facts.name = WORKER_ROLE.into();
        assert_eq!(
            facts.refusal(ExpectedRole::App),
            Some(RoleRefusal::UnexpectedRole)
        );
        assert_eq!(facts.refusal(ExpectedRole::Worker), None);
        facts.member = true;
        assert_eq!(
            facts.refusal(ExpectedRole::Worker),
            Some(RoleRefusal::RoleMember)
        );
    }

    fn app() -> RoleFacts {
        RoleFacts {
            name: APP_ROLE.to_owned(),
            session_is_current: true,
            superuser: false,
            bypass_rls: false,
            administrative: false,
            member: false,
            owner: false,
            unexpected_grant: false,
        }
    }

    #[test]
    fn only_the_plain_application_role_passes() {
        assert_eq!(app().refusal(ExpectedRole::App), None);
        type Change = fn(&mut RoleFacts);
        let cases: [(Change, RoleRefusal); 8] = [
            (|f| f.superuser = true, RoleRefusal::Superuser),
            (|f| f.bypass_rls = true, RoleRefusal::BypassRls),
            (|f| f.owner = true, RoleRefusal::Owner),
            (|f| f.administrative = true, RoleRefusal::Administrative),
            (|f| f.member = true, RoleRefusal::RoleMember),
            (|f| f.unexpected_grant = true, RoleRefusal::UnexpectedGrant),
            (
                |f| f.name = "duetvault_worker".to_owned(),
                RoleRefusal::UnexpectedRole,
            ),
            (
                |f| f.session_is_current = false,
                RoleRefusal::UnexpectedRole,
            ),
        ];
        for (change, expected) in cases {
            let mut facts = app();
            change(&mut facts);
            assert_eq!(facts.refusal(ExpectedRole::App), Some(expected));
        }
    }

    #[test]
    fn superuser_wins_over_every_other_reason() {
        let facts = RoleFacts {
            name: "postgres".to_owned(),
            session_is_current: true,
            superuser: true,
            bypass_rls: true,
            administrative: true,
            member: true,
            owner: true,
            unexpected_grant: true,
        };
        assert_eq!(
            facts.refusal(ExpectedRole::App),
            Some(RoleRefusal::Superuser)
        );
    }
}
