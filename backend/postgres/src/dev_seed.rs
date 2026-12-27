//! Explicitly feature-gated fake account genesis, never a production route.
//! Uses a fresh domain genesis bundle and the least-privileged app connection,
//! committing every head together. No repair of partial/duplicate accounts.

use duovault_domain::{
    account_audit_log::AccountAuditLogPolicy,
    account_creation::{
        AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
        VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion,
        plan_production_account_creation,
    },
    device_directive::DeviceDirectivePolicy,
    email_address::NormalizedEmail,
    email_change::EmailIdentityAvailability,
    ids::{
        AccountCreationOperationId, AccountId, DeviceId, EmailIdentityId, VaultBackupOperationId,
    },
    invite::UnixSeconds,
    operation_ledger::{AccountOperationLedgerPolicy, OperationIntentFingerprint},
    quota_ledger::AccountQuotaLedgerPolicy,
    vault_backup::VaultBackupPolicy,
};

use crate::{LedgerGenesisOutcome, PgStore, StoreError};

const FAKE_RETENTION_SECS: i64 = 90 * 24 * 3600;

impl PgStore {
    /// Fake-only genesis for the dedicated dev seed tool. The caller has
    /// validated APP_ENV=dev, LOGIN_ENABLED, fixed Compose DB and key config.
    /// The suffix is enforced again here; only the supplied lookup tag enters
    /// SQL. No claim of a verified real email or vault creation ceremony.
    ///
    /// # Errors
    /// Duplicate tag, invalid fake input, failed domain plan, unavailable DB
    /// or a guard violation. Every write rolls back, no partial seed or heal.
    pub async fn seed_dev_account(
        &self,
        email: &NormalizedEmail,
        lookup_tag: &[u8; 32],
        intent: OperationIntentFingerprint,
    ) -> Result<AccountId, StoreError> {
        if !email.as_str().ends_with("@example.test") {
            return Err(StoreError::InvalidGenesis);
        }
        self.check_ready()
            .await
            .map_err(|_| StoreError::Unavailable)?;
        let mut tx = self.begin().await?;
        let exists: bool = tx.run(async |conn| {
            Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.email_identities WHERE tag_key_version=1 AND lookup_tag=$1)")
                .bind(lookup_tag.as_slice()).fetch_one(conn).await?)
        }).await?;
        if exists {
            return Err(StoreError::AlreadyExists);
        }
        let now = tx
            .run(async |conn| {
                Ok(sqlx::query_scalar::<_, i64>(
                    "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
                )
                .fetch_one(conn)
                .await?)
            })
            .await?;
        let at = UnixSeconds::new(now);
        let until = UnixSeconds::new(now.checked_add(60).ok_or(StoreError::InvalidGenesis)?);
        let account = AccountId::new();
        let operation = AccountCreationOperationId::new();
        let identity = EmailIdentityId::new();
        let device = DeviceId::new();
        let backup_operation = VaultBackupOperationId::new();
        let bundle = plan_production_account_creation(
            AccountCreationRequest {
                operation_id: operation,
                account_id: account,
                email_identity: identity,
                device_id: device,
                backup_operation_id: backup_operation,
                availability: EmailIdentityAvailability::Available,
                policy: AccountCreationPolicy::cto(),
                backup_policy: VaultBackupPolicy::cto_with(6, 3600)
                    .map_err(|_| StoreError::InvalidGenesis)?,
                audit_policy: AccountAuditLogPolicy::cto(),
                quota_policy: AccountQuotaLedgerPolicy {
                    max_tracked_entries: 1000,
                    terminal_retention_seconds: FAKE_RETENTION_SECS,
                },
                operation_ledger_policy: AccountOperationLedgerPolicy::cto(),
                operation_ledger_fingerprint: intent,
                directive_policy: DeviceDirectivePolicy::cto_with(FAKE_RETENTION_SECS),
                now: at,
            },
            // These assertions are deliberately synthetic, exclusively in this
            // feature-gated tool, never sourced from a client or real account.
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                account, operation, identity, at, until,
            ),
            VerifiedVaultGenesisAssertion::from_server_verification(
                account,
                operation,
                device,
                RecoverySetup::File,
                at,
                until,
            ),
        )
        .map_err(|_| StoreError::InvalidGenesis)?;
        if tx
            .insert_account_ledger_genesis(bundle.operation_ledger())
            .await?
            != LedgerGenesisOutcome::Created
        {
            return Err(StoreError::AlreadyExists);
        }
        let fp = bundle.fingerprint();
        let account = fp.account_id();
        let identity = fp.email_identity();
        let device = fp.device_id();
        let operation = fp.operation_id();
        let backup = bundle.vault_backup();
        let audit = bundle.audit_log();
        let quota = bundle.quota_ledger();
        let directive = bundle.device_directive_ledger();
        let audit_max = i64::try_from(audit.policy().max_tracked_entries)
            .map_err(|_| StoreError::InvalidGenesis)?;
        let quota_max = i64::try_from(quota.policy().max_tracked_entries)
            .map_err(|_| StoreError::InvalidGenesis)?;
        let directive_max = i64::try_from(directive.policy().max_tracked_entries)
            .map_err(|_| StoreError::InvalidGenesis)?;
        // The domain constructors above yield exactly the genesis shapes.
        // Explicit column sets preserve each schema null/empty/default matrix.
        tx.run(async |conn| {
            sqlx::query("INSERT INTO app.email_identities(identity_id,lookup_tag,tag_key_version,created_at) VALUES($1,$2,1,to_timestamp($3))")
                .bind(identity.as_uuid()).bind(lookup_tag.as_slice()).bind(now).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_device_registries(account_id,primary_device_id,generation,created_at,last_event_at) VALUES($1,$2,1,to_timestamp($3),to_timestamp($3))")
                .bind(account.as_uuid()).bind(device.as_uuid()).bind(now).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_devices(account_id,device_id,status,enrolled_at) VALUES($1,$2,'active',to_timestamp($3))")
                .bind(account.as_uuid()).bind(device.as_uuid()).bind(now).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_email_changes(account_id,current_identity_id,generation,created_at,last_event_at,state_kind) VALUES($1,$2,1,to_timestamp($3),to_timestamp($3),'idle')")
                .bind(account.as_uuid()).bind(identity.as_uuid()).bind(now).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_closures(account_id,state_kind,task_kind,generation,created_at,last_event_at) VALUES($1,'active','not_required',1,to_timestamp($2),to_timestamp($2))")
                .bind(account.as_uuid()).bind(now).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_locks(account_id,state_kind,lock_epoch,generation,created_at,last_event_at) VALUES($1,'unlocked',0,1,to_timestamp($2),to_timestamp($2))")
                .bind(account.as_uuid()).bind(now).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_vault_backups(account_id,generation,created_at,last_event_at,state_kind,next_sequence,pruned_through_sequence,last_operation_id,last_operation_kind,last_operation_outcome,last_operation_device_id) VALUES($1,1,to_timestamp($2),to_timestamp($2),'not_configured',1,0,$3,'create','applied',$4)")
                .bind(account.as_uuid()).bind(now).bind(backup.last_operation().id.as_uuid()).bind(device.as_uuid()).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_audit_logs(account_id,phase,max_tracked_entries,retention_seconds,generation,first_sequence,last_sequence,purged_count,created_at,last_occurred_at,last_operation_kind,last_operation_id,last_operation_recorded_at,last_operation_source_kind,last_operation_entry_kind,last_operation_actor_kind,last_operation_actor_device_id,last_operation_subject_kind,last_operation_subject_id,last_operation_sequence) VALUES($1,'open',$2,$3,2,1,1,0,to_timestamp($4),to_timestamp($4),'append',$5,to_timestamp($4),'genesis','account_created','account',$6,'device',$6,1)")
                .bind(account.as_uuid()).bind(audit_max).bind(audit.policy().retention_seconds).bind(now).bind(operation.as_uuid()).bind(device.as_uuid()).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_device_id,subject_kind,subject_id,occurred_at) VALUES($1,1,'genesis',$2,'account_created','account',$3,'device',$3,to_timestamp($4))")
                .bind(account.as_uuid()).bind(operation.as_uuid()).bind(device.as_uuid()).bind(now).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_quota_ledgers(account_id,phase,max_tracked_entries,terminal_retention_seconds,generation,entries_created,entries_purged,entries_transferred_in,entries_transferred_out,markers_purged,reserve_writes,convert_writes,release_writes,hold_writes,migration_release_writes,space_release_writes,transfer_writes,purge_writes,close_writes,delete_writes,created_at,last_operation_at) VALUES($1,'open',$2,$3,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,to_timestamp($4),to_timestamp($4))")
                .bind(account.as_uuid()).bind(quota_max).bind(quota.policy().terminal_retention_seconds).bind(now).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_device_directive_ledgers(account_id,max_tracked_entries,terminal_retention_seconds,max_assertion_window_seconds,generation,created_at,last_event_at,last_sequence,purged_count) VALUES($1,$2,$3,$4,1,to_timestamp($5),to_timestamp($5),0,0)")
                .bind(account.as_uuid()).bind(directive_max).bind(directive.policy().terminal_retention_seconds).bind(directive.policy().max_assertion_window_seconds).bind(now).execute(&mut *conn).await?;
            Ok(())
        }).await?;
        tx.commit().await?;
        Ok(account)
    }
}
