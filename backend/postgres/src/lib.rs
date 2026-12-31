//! Lớp truy cập PostgreSQL của app nghiệp vụ (ADR-0003, ADR-0004).
//!
//! Hướng phụ thuộc: `app` → `duovault-postgres` → `duovault-domain`; crate
//! `domain` không biết gì về CSDL. Mọi SQL của app nằm ở đây, là chuỗi tĩnh,
//! tham số luôn bind.
//!
//! - [`DatabaseConfig`]: đọc `DATABASE_URL` một lần lúc khởi động, không bao
//!   giờ in lại giá trị.
//! - [`PgStore`]: pool có trần và timeout; mọi kết nối vật lý đều phải qua
//!   cổng role ít quyền ([`RoleRefusal`]) trước khi vào pool.
//! - [`PgStore::check_ready`]: CSDL trả lời và schema `app` đúng mức
//!   [`EXPECTED_MIGRATION_VERSION`].
//! - [`StoreTransaction`]: giao dịch có cờ lỗi, và thao tác kho đầu tiên là
//!   genesis sổ thao tác tài khoản.
//!
//! Lỗi của crate chỉ mang phân loại đóng và tối đa mã SQLSTATE: thông điệp
//! của server/driver có thể chứa định danh, giá trị hàng hoặc chuỗi kết nối
//! nên không bao giờ được chuyển tiếp (security-rules §4).
#![forbid(unsafe_code)]

#[cfg(all(unix, pg17_tests))]
mod account_cut_journal;
#[cfg(all(unix, pg17_tests))]
mod account_cut_reconciliation_fixture;
#[cfg(all(unix, pg17_tests))]
mod account_cut_worker;
#[cfg(all(unix, pg17_tests))]
pub use account_cut_worker::FixtureAccountCutDrain;
#[cfg(all(unix, pg17_tests))]
mod account_lock_fixture;
#[cfg(all(unix, pg17_tests))]
pub use account_cut_journal::FixtureCutAlertOutcome;
#[cfg(all(unix, pg17_tests))]
pub use account_cut_reconciliation_fixture::{FixtureAccountCutSource, FixtureCutReceiptOutcome};
#[cfg(all(unix, pg17_tests))]
pub use account_lock_fixture::{
    FixtureAccountLockIntent, FixtureAccountLockOutcome, FixtureLockRollbackProbe,
    fixture_lock_grant_binding,
};
mod account_ledger;
mod auth_rate_limits;
mod auth_session;
mod config;
#[cfg(feature = "dev-seed")]
mod dev_seed;
#[cfg(all(unix, pg17_tests))]
mod device_registry_fixture;
#[cfg(all(unix, pg17_tests))]
mod device_registry_read;
#[cfg(all(unix, pg17_tests))]
mod device_registry_write;
#[cfg(all(unix, pg17_tests))]
pub use device_registry_fixture::{
    FixtureCandidateStatus, FixtureDeviceMutation, FixturePendingResult, FixtureVerifiedDevice,
    fixture_device_grant_binding,
};
mod error;
mod otp_cleanup;
mod otp_effects;
mod otp_read;
mod otp_write;
mod pool;
mod relay_admission_read;
#[cfg(all(unix, pg17_tests))]
mod relay_authority;
#[cfg(all(unix, pg17_tests))]
mod relay_egress_write;
#[cfg(all(unix, pg17_tests))]
mod relay_lifecycle;
#[cfg(all(unix, pg17_tests))]
mod relay_reader_recovery;
#[cfg(all(unix, pg17_tests))]
pub use relay_admission_read::{FixtureAdmissionOutcome, FixtureObjectDeclaration};
#[cfg(all(unix, pg17_tests))]
pub use relay_egress_write::{FixtureReader, FixtureReaderOutcome};
#[cfg(all(unix, pg17_tests))]
pub use relay_lifecycle::fake_relay_crash_checkpoint;
#[cfg(all(unix, pg17_tests))]
pub use relay_reader_recovery::FixtureRecoveryOwner;
#[cfg(unix)]
mod relay_upload_read;
#[cfg(unix)]
pub use relay_upload_read::{CompleteRelayObject, CompleteRelayPackage};
#[cfg(all(unix, pg17_tests))]
pub use relay_upload_read::{FixtureCleanupOutcome, FixtureReservation, FixtureReserveOutcome};
mod role;
mod schema;
mod worker;

pub use account_ledger::LedgerGenesisOutcome;
pub use auth_session::OtpSession;
pub use config::{ConfigError, DATABASE_URL_VAR, DatabaseConfig};
pub use error::{AccountCutJournalRefusal, SqlState, StoreError};
pub use otp_read::{LoginEmailCandidate, OtpLoginBinding, StoredOtpLoginRequest};
pub use otp_write::{
    OtpAdmissionTicket, OtpIssueWriteOutcome, OtpRequestTags, OtpVerificationWriteOutcome,
};
pub use pool::{ConnectError, PgStore, StoreTransaction};
pub use role::{APP_ROLE, RoleRefusal, WORKER_ROLE};
pub use schema::{EXPECTED_MIGRATION_VERSION, EXPECTED_SCHEMA_SHA256, NotReady};

pub use worker::{
    NotificationExpiryOutcome, SecurityExpiryAlert, SecurityExpiryAlertSink,
    SecurityExpirySinkError, WORKER_DATABASE_URL_VAR, WorkerConfigError, WorkerConnectError,
    WorkerDatabaseConfig, WorkerPgStore,
};

#[cfg(pg17_tests)]
mod space_fixture_create;
#[cfg(pg17_tests)]
pub use space_fixture_create::{FixtureSpaceCreate, FixtureSpaceCreateOutcome};
#[cfg(pg17_tests)]
mod space_fixture_invite;
#[cfg(pg17_tests)]
pub use space_fixture_invite::{
    FixtureInviteIssue, FixtureInviteOutcome, FixtureInviteProof, FixtureIssuedInvite,
    FixturePendingAction, FixtureSpaceSummary,
};
#[cfg(pg17_tests)]
mod space_fixture_ledger;

#[cfg(pg17_tests)]
mod space_fixture_membership_read;
#[cfg(pg17_tests)]
mod space_fixture_security;

#[cfg(pg17_tests)]
mod space_fixture_membership;
#[cfg(pg17_tests)]
pub use space_fixture_membership::{
    FixtureConfirmMember, FixtureMemberDeparture, FixtureMemberWithdrawProof,
    fixture_confirm_member_binding, fixture_departure_binding, fixture_withdraw_binding,
};

#[cfg(pg17_tests)]
mod space_fixture_upload;
#[cfg(pg17_tests)]
pub use space_fixture_upload::{
    FixtureCommitUpload, FixtureCommitUploadOutcome, FixtureOrphanClaim, FixtureReserveUpload,
    FixtureReserveUploadOutcome, FixtureUploadObject,
};

#[cfg(pg17_tests)]
mod space_fixture_write_ticket;
#[cfg(pg17_tests)]
pub use space_fixture_write_ticket::{
    FixtureCompletePermit, FixtureWritePermit, FixtureWriteTicket,
};

#[cfg(pg17_tests)]
mod space_fixture_read_lease;
#[cfg(pg17_tests)]
pub use space_fixture_read_lease::FixtureReadLease;

#[cfg(pg17_tests)]
mod space_fixture_read_ledger;
#[cfg(pg17_tests)]
mod space_fixture_read_purge;

#[cfg(pg17_tests)]
mod space_fixture_read;
#[cfg(pg17_tests)]
pub use space_fixture_read::{
    FixtureReadChallenge, FixtureReadConsume, FixtureReadPermit, FixtureReadPresentation,
    FixtureReadServe, FixtureReadTicket,
};

#[cfg(pg17_tests)]
mod space_fixture_item_deletion;
#[cfg(pg17_tests)]
pub use space_fixture_item_deletion::{
    FixtureItemMutation, FixtureItemOperation, FixtureItemRestoreProof, fixture_item_binding,
};
#[cfg(pg17_tests)]
mod space_fixture_cloud_policy;
#[cfg(pg17_tests)]
pub use space_fixture_cloud_policy::{FixtureCloudPolicyCapacityProof, FixtureCloudPolicyScope};

#[cfg(pg17_tests)]
mod space_fixture_delete_mode;
#[cfg(pg17_tests)]
pub use space_fixture_delete_mode::fixture_delete_mode_binding;
#[cfg(pg17_tests)]
mod space_fixture_lifecycle;
#[cfg(pg17_tests)]
mod space_fixture_lifecycle_last;
#[cfg(pg17_tests)]
pub use space_fixture_lifecycle_last::fixture_lifecycle_last_operation_columns;
#[cfg(pg17_tests)]
mod space_fixture_lifecycle_notice;
#[cfg(pg17_tests)]
pub use space_fixture_lifecycle::{
    FixtureLifecycleExtendProof, FixtureLifecycleMutation, FixtureLifecycleOperation,
    FixtureLifecycleRestoreProof, fixture_lifecycle_binding,
};
#[cfg(pg17_tests)]
mod space_fixture_deletion_worker;
#[cfg(pg17_tests)]
pub use space_fixture_deletion_worker::{FixtureDefinitiveFailureReceipt, FixtureDeletionClaim};

#[cfg(pg17_tests)]
mod space_fixture_system_departure;
#[cfg(all(unix, pg17_tests))]
mod space_fixture_transfer_publish_rows;

#[cfg(pg17_tests)]
mod space_fixture_notice_dispatch;

#[cfg(pg17_tests)]
mod space_fixture_transfer;
#[cfg(pg17_tests)]
pub use space_fixture_transfer::{
    FixtureTransferMutation, FixtureTransferOperation, FixtureTransferReadiness,
    fixture_transfer_binding,
};

#[cfg(pg17_tests)]
mod space_fixture_transfer_quota;

#[cfg(pg17_tests)]
mod space_fixture_transfer_copy;
#[cfg(pg17_tests)]
pub use space_fixture_transfer_copy::{
    FixtureTransferCapacityProof, FixtureTransferCopyPlan, FixtureTransferCopyStarted,
    FixtureTransferEndpoint, FixtureTransferPurgeKind, FixtureTransferPurgePlan,
    FixtureTransferRequirements, fixture_transfer_begin_binding,
};
#[cfg(pg17_tests)]
pub use space_fixture_transfer_quota::FixtureQuotaTransferPreview;

#[cfg(pg17_tests)]
mod space_fixture_transfer_commit;
#[cfg(pg17_tests)]
pub use space_fixture_transfer_commit::{
    FixtureTransferCommitOutcome, fixture_transfer_commit_binding,
};

#[cfg(pg17_tests)]
mod space_fixture_cloud_migration;
#[cfg(pg17_tests)]
mod space_fixture_cloud_migration_storage;
#[cfg(pg17_tests)]
pub use space_fixture_cloud_migration::{
    FixtureCloudMigrationInput, FixtureCloudMigrationObject, FixtureCloudMigrationProof,
    FixtureCloudMigrationPurgeClaim, FixtureCloudMigrationPurgeProof,
};

#[cfg(pg17_tests)]
mod space_fixture_read_revocation_debt;

#[cfg(pg17_tests)]
pub use space_fixture_security::{FixtureTopologyEvent, FixtureTopologyProbe};
