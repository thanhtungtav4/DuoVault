-- DuetVault owner-transfer membership guard, slice 0035.
-- DRAFT / NHAP: disposable PostgreSQL 17 only, no gate/AC.
-- Reuse the existing deferred membership validator on owner changes.
-- No function, grant, or row rewrite. See
-- docs/design-notes/postgres-schema-space-owner-membership-trigger.md.
BEGIN;

CREATE CONSTRAINT TRIGGER trg_spaces_membership_owner_valid
    AFTER UPDATE OF owner_account_id ON app.spaces
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN (OLD.owner_account_id IS DISTINCT FROM NEW.owner_account_id)
    EXECUTE FUNCTION app.validate_space_membership();

COMMIT;
