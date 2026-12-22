//! Hợp đồng registry mã lỗi công khai giữa `duovault-domain`,
//! `duovault-app` (tầng gọi) và `duovault-contracts`, kiểm từ phía
//! app (lớp sẽ ánh xạ lỗi ra API trong tương lai).
//!
//! Bảng dưới đây tường minh từng kiểu lỗi có `public_code`
//! (35 kiểu thuộc 29 module; riêng `lease` có 6 kiểu) kèm mã kỳ vọng
//! viết tay, không suy từ registry: đổi mã, contracts thiếu mã, hay
//! registry thừa mã đều làm test đỏ. Tập mã của bảng phải bằng đúng
//! registry trừ 4 mã transport (32 mã phân biệt). Ngoài bảng viết
//! tay, test drift tự động quét literal mã trong code production của
//! `domain`/`app`/`proxy`/`relay`/`token-broker` và assert hai
//! chiều tập quét bằng registry trừ 4 mã transport, để kiểu lỗi
//! mới quên thêm vào bảng/registry cũng làm test đỏ (giới hạn của
//! parser quét ghi ở mục drift bên dưới).
//!
//! Checklist kiểu `public_code` mới nhất:
//! - `account_lock::AccountLockError` →
//!   `account_lock.not_available` và
//!   `otp_passkey_defence::OtpDefenceError` → `otp.not_available`
//!   (hai mã registry mới, đều 404, không retryable, không
//!   `Retry-After`): không phân biệt trạng thái khóa/challenge,
//!   thẩm quyền hay lý do nội bộ ra ngoài.
//! - `recovery_key_attempts::RecoveryKeyAttemptError` →
//!   `recovery_key.not_available` (404, không retryable).
//! - `caller_guard::CallerGuardError` và
//!   `caller_guard::CoOnlineExitApplyError` → dùng chung
//!   `access_ticket.not_available`: không có mã riêng cho tầng
//!   guard, tránh oracle phân biệt tầng chặn và lộ tên module nội
//!   bộ; mã gần đúng kiểu đó bị registry/transport từ chối.
//!
//! Giới hạn của test này:
//! - Kiểu lỗi một mã còn lại chỉ trình một biến thể đại diện (kèm
//!   vài biến thể dễ rò mã riêng như quota của upload/join-limit của
//!   membership): test không chứng minh từng biến thể còn lại, chỉ
//!   khóa mã của kiểu.
//! - Ba enum đa mã (`InviteError` 21 biến thể, `QuotaLedgerError`
//!   15, `SpaceCreationError` 19) cùng các kiểu một mã ở checklist
//!   trên (`AccountLockError` 21 biến thể, `OtpDefenceError` 9,
//!   `CallerGuardError` 21 biến thể, `CoOnlineExitApplyError`
//!   2 nhánh, `RecoveryKeyAttemptError` 9 biến thể) được liệt kê
//!   **mọi biến thể/nhánh** và assert `public_code` của từng biến
//!   thể bằng mã kỳ vọng, kèm `match` exhaustive không wildcard:
//!   thêm biến thể mới là lỗi biên dịch tại hàm kỳ vọng, buộc liệt
//!   kê và chốt mã cho biến thể đó ở đây.
//! - `space::EpochError` không có `public_code` nên không thuộc
//!   bảng; nếu domain cấp mã cho nó, phải thêm dòng vào bảng cùng
//!   lúc với registry, nếu không tập mã sẽ lệch và test đỏ.
//! - Test chỉ khóa bề mặt `public_code`/registry/health, không
//!   chứng minh endpoint, xác thực hay AC nào. Riêng giới hạn
//!   oracle ở endpoint (G1): registry/transport thuần không chứng
//!   minh endpoint thật trả đồng nhất 404/thân lỗi/header (kể cả
//!   vắng `Retry-After`), thứ tự xác thực hay thời gian phản hồi
//!   cho các trạng thái nội bộ khác nhau; wiring endpoint ở G1
//!   phải tự kiểm oracle đó, không suy từ test này.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use duovault_app::caller_guard::{CallerGuardError, CoOnlineExitApplyError};
use duovault_contracts::{
    ApiError, ApiErrorBody, ErrorTransport, HealthResponse, PUBLIC_ERROR_REGISTRY, REQUEST_INVALID,
    REQUEST_TOO_LARGE, REQUEST_UNSUPPORTED_VERSION, RetryAfterSeconds, SERVICE_UNAVAILABLE,
};
use duovault_domain::access_ticket::AccessTicketError;
use duovault_domain::account_audit_log::AccountAuditLogError;
use duovault_domain::account_closure::AccountClosureError;
use duovault_domain::account_creation::AccountCreationError;
use duovault_domain::account_lock::AccountLockError;
use duovault_domain::cloud_connection::CloudConnectionError;
use duovault_domain::device_directive::DeviceDirectiveLedgerError;
use duovault_domain::device_registry::DeviceRegistryError;
use duovault_domain::email_change::EmailChangeError;
use duovault_domain::invite::InviteError;
use duovault_domain::item_deletion::ItemDeletionError;
use duovault_domain::lease::{
    LeaseDenial, LeaseIssueError, LeasePolicyError, LeaseRehydrateError, LeaseRenewError,
    LeaseRequestError,
};
use duovault_domain::lifecycle::LifecycleError;
use duovault_domain::membership::MembershipError;
use duovault_domain::notification_delivery::NotificationDeliveryError;
use duovault_domain::operation_ledger::AccountOperationLedgerError;
use duovault_domain::otp_passkey_defence::OtpDefenceError;
use duovault_domain::quota::ByteCount;
use duovault_domain::quota_ledger::QuotaLedgerError;
use duovault_domain::recovery_key_attempts::RecoveryKeyAttemptError;
use duovault_domain::sensitive_action::SensitiveActionDenial;
use duovault_domain::space_audit_log::SpaceAuditLogError;
use duovault_domain::space_cloud_migration::SpaceCloudMigrationError;
use duovault_domain::space_config::SpaceConfigError;
use duovault_domain::space_creation::SpaceCreationError;
use duovault_domain::space_operation_ledger::SpaceOperationLedgerError;
use duovault_domain::upload::UploadError;
use duovault_domain::vault_backup::VaultBackupError;
use duovault_domain::vault_transfer::VaultTransferError;

/// Bảng tường minh (kiểu lỗi, `public_code` thực tế, mã kỳ vọng viết
/// tay). Kiểu đa mã có nhiều dòng; lease đủ 6 kiểu; tầng gọi
/// (`caller_guard`) dùng chung mã vé truy cập, không có mã riêng.
fn public_code_table() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "access_ticket::AccessTicketError",
            AccessTicketError::InvalidPolicy.public_code(),
            "access_ticket.not_available",
        ),
        (
            "account_audit_log::AccountAuditLogError",
            AccountAuditLogError::InvalidPolicy.public_code(),
            "account.audit_log_not_available",
        ),
        (
            "account_closure::AccountClosureError",
            AccountClosureError::InvalidPolicy.public_code(),
            "account.closure_not_available",
        ),
        (
            "account_creation::AccountCreationError",
            AccountCreationError::InvalidPolicy.public_code(),
            "account.creation_not_available",
        ),
        (
            "account_lock::AccountLockError",
            AccountLockError::ClockRollback.public_code(),
            "account_lock.not_available",
        ),
        (
            "caller_guard::CallerGuardError",
            CallerGuardError::PresenceEvidenceWindowTooLong.public_code(),
            "access_ticket.not_available",
        ),
        (
            "caller_guard::CoOnlineExitApplyError",
            CoOnlineExitApplyError::Guard(CallerGuardError::PresenceEvidenceWindowTooLong)
                .public_code(),
            "access_ticket.not_available",
        ),
        (
            "cloud_connection::CloudConnectionError",
            CloudConnectionError::InvalidPolicy.public_code(),
            "cloud.connection_not_available",
        ),
        (
            "device_directive::DeviceDirectiveLedgerError",
            DeviceDirectiveLedgerError::InvalidPolicy.public_code(),
            "device.directive_not_available",
        ),
        (
            "device_registry::DeviceRegistryError",
            DeviceRegistryError::InvalidPolicy.public_code(),
            "device_registry.not_available",
        ),
        (
            "email_change::EmailChangeError",
            EmailChangeError::InvalidPolicy.public_code(),
            "email_change.not_available",
        ),
        (
            "invite::InviteError::Expired",
            InviteError::Expired.public_code(),
            "invite.invalid",
        ),
        (
            "invite::InviteError::JoinLimitReached",
            InviteError::JoinLimitReached.public_code(),
            "invite.join_limit_reached",
        ),
        (
            "item_deletion::ItemDeletionError",
            ItemDeletionError::ClockRollback.public_code(),
            "space.item_not_available",
        ),
        (
            "lease::LeaseDenial",
            LeaseDenial::EpochRollback.public_code(),
            "lease.not_available",
        ),
        (
            "lease::LeaseIssueError",
            LeaseIssueError::Denied(LeaseDenial::EpochRollback).public_code(),
            "lease.not_available",
        ),
        (
            "lease::LeaseRenewError",
            LeaseRenewError::GenerationExhausted.public_code(),
            "lease.not_available",
        ),
        (
            "lease::LeaseRequestError",
            LeaseRequestError::SessionMismatch.public_code(),
            "lease.not_available",
        ),
        (
            "lease::LeasePolicyError",
            LeasePolicyError::NonPositiveTtl.public_code(),
            "lease.not_available",
        ),
        (
            "lease::LeaseRehydrateError",
            LeaseRehydrateError::InvalidRecord.public_code(),
            "lease.not_available",
        ),
        (
            "lifecycle::LifecycleError",
            LifecycleError::ClockRollback.public_code(),
            "space.lifecycle_not_available",
        ),
        (
            "membership::MembershipError",
            MembershipError::InvalidPolicy.public_code(),
            "space.membership_not_available",
        ),
        (
            // Join limit phía membership không được rò mã invite riêng.
            "membership::MembershipError::JoinLimitReached",
            MembershipError::JoinLimitReached.public_code(),
            "space.membership_not_available",
        ),
        (
            "notification_delivery::NotificationDeliveryError",
            NotificationDeliveryError::InvalidPolicy.public_code(),
            "notification.delivery_not_available",
        ),
        (
            "operation_ledger::AccountOperationLedgerError",
            AccountOperationLedgerError::LedgerFull.public_code(),
            "operation.ledger_not_available",
        ),
        (
            "otp_passkey_defence::OtpDefenceError",
            OtpDefenceError::NotAvailable.public_code(),
            "otp.not_available",
        ),
        (
            "quota_ledger::QuotaLedgerError::InvalidPolicy",
            QuotaLedgerError::InvalidPolicy.public_code(),
            "quota.ledger_not_available",
        ),
        (
            "quota_ledger::QuotaLedgerError::AppQuotaExceeded",
            QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1),
            }
            .public_code(),
            "quota.app_quota_exceeded",
        ),
        (
            "quota_ledger::QuotaLedgerError::ProviderCapacityExceeded",
            QuotaLedgerError::ProviderCapacityExceeded {
                shortfall: ByteCount::new(1),
            }
            .public_code(),
            "quota.provider_capacity_exceeded",
        ),
        (
            "quota_ledger::QuotaLedgerError::BothQuotaExceeded",
            QuotaLedgerError::BothQuotaExceeded {
                app_shortfall: ByteCount::new(1),
                provider_shortfall: ByteCount::new(1),
            }
            .public_code(),
            "quota.app_quota_exceeded",
        ),
        (
            "recovery_key_attempts::RecoveryKeyAttemptError",
            RecoveryKeyAttemptError::ClockRollback.public_code(),
            "recovery_key.not_available",
        ),
        (
            "sensitive_action::SensitiveActionDenial",
            SensitiveActionDenial::InvalidPolicy.public_code(),
            "sensitive_action.not_available",
        ),
        (
            "space_audit_log::SpaceAuditLogError",
            SpaceAuditLogError::InvalidPolicy.public_code(),
            "space.audit_log_not_available",
        ),
        (
            "space_cloud_migration::SpaceCloudMigrationError",
            SpaceCloudMigrationError::InvalidPolicy.public_code(),
            "space.cloud_migration_not_available",
        ),
        (
            "space_config::SpaceConfigError",
            SpaceConfigError::InvalidConfiguration.public_code(),
            "space.configuration_not_available",
        ),
        (
            "space_creation::SpaceCreationError::InvalidOwnedSpaceLimit",
            SpaceCreationError::InvalidOwnedSpaceLimit.public_code(),
            "space.creation_not_available",
        ),
        (
            "space_creation::SpaceCreationError::OwnedSpaceLimitReached",
            SpaceCreationError::OwnedSpaceLimitReached.public_code(),
            "space.owned_limit_reached",
        ),
        (
            "space_operation_ledger::SpaceOperationLedgerError",
            SpaceOperationLedgerError::InvalidPolicy.public_code(),
            "space.operation_ledger_not_available",
        ),
        (
            "upload::UploadError",
            UploadError::ClockRollback.public_code(),
            "space.upload_not_available",
        ),
        (
            // Vượt quota phía upload không được rò mã quota riêng.
            "upload::UploadError::AppQuotaExceeded",
            UploadError::AppQuotaExceeded.public_code(),
            "space.upload_not_available",
        ),
        (
            "upload::UploadError::ProviderCapacityExceeded",
            UploadError::ProviderCapacityExceeded.public_code(),
            "space.upload_not_available",
        ),
        (
            "vault_backup::VaultBackupError",
            VaultBackupError::InvalidPolicy.public_code(),
            "vault.backup_not_available",
        ),
        (
            "vault_transfer::VaultTransferError",
            VaultTransferError::InvalidPolicy.public_code(),
            "vault.transfer_not_available",
        ),
    ]
}

#[test]
fn public_codes_match_registry_minus_transport() {
    let table = public_code_table();
    // 35 kiểu lỗi + dòng phụ cho biến thể đa mã/dễ rò mã.
    assert_eq!(table.len(), 43);
    for (label, actual, expected) in &table {
        assert_eq!(actual, expected, "{label}");
    }

    let table_codes: BTreeSet<&str> = table.iter().map(|(_, _, expected)| *expected).collect();
    assert_eq!(
        table_codes.len(),
        32,
        "đúng 32 mã phân biệt ngoài transport"
    );

    let transport_codes: BTreeSet<&str> = [
        REQUEST_INVALID,
        REQUEST_TOO_LARGE,
        REQUEST_UNSUPPORTED_VERSION,
        SERVICE_UNAVAILABLE,
    ]
    .into_iter()
    .collect();
    assert_eq!(transport_codes.len(), 4);
    assert!(table_codes.is_disjoint(&transport_codes));

    let registry_codes: BTreeSet<&str> = PUBLIC_ERROR_REGISTRY
        .iter()
        .map(|spec| spec.code())
        .collect();
    assert_eq!(PUBLIC_ERROR_REGISTRY.len(), 36);
    assert_eq!(registry_codes.len(), 36, "registry không trùng mã");
    let registry_non_transport_codes: BTreeSet<&str> = registry_codes
        .difference(&transport_codes)
        .copied()
        .collect();
    assert_eq!(
        table_codes, registry_non_transport_codes,
        "tập mã của bảng phải bằng registry trừ 4 mã transport"
    );
}

#[test]
fn every_registry_code_roundtrips_and_only_service_unavailable_is_retryable() {
    let mut retryable_codes = Vec::new();
    for spec in PUBLIC_ERROR_REGISTRY {
        let error = ApiError::from_public_code(spec.code())
            .unwrap_or_else(|| panic!("mã registry {} không dựng được ApiError", spec.code()));
        assert_eq!(error.code(), spec.code());
        assert_eq!(error.message(), spec.message());
        assert_eq!(error.retryable(), spec.retryable());
        if error.retryable() {
            retryable_codes.push(spec.code());
        }

        // Roundtrip qua JSON thân lỗi chuẩn của contracts.
        let json = serde_json::to_string(&error.into_body()).unwrap();
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(parsed.error().code(), spec.code());
        assert_eq!(parsed.error().message(), spec.message());
        assert_eq!(parsed.error().retryable(), spec.retryable());
    }
    assert_eq!(retryable_codes, [SERVICE_UNAVAILABLE]);
}

/// Mã kỳ vọng theo từng biến thể `InviteError`: `match` exhaustive
/// không wildcard, thêm biến thể mới là lỗi biên dịch tại đây.
fn invite_expected_code(error: InviteError) -> &'static str {
    match error {
        InviteError::JoinLimitReached => "invite.join_limit_reached",
        InviteError::SpaceAlreadyExpired
        | InviteError::TimestampOutOfRange
        | InviteError::SpaceNotInvitable
        | InviteError::NotYetValid
        | InviteError::Expired
        | InviteError::AlreadyUsed
        | InviteError::Superseded
        | InviteError::Cancelled
        | InviteError::OwnerCannotJoin
        | InviteError::NotOwner
        | InviteError::WrongSpace
        | InviteError::WrongOwner
        | InviteError::DuplicateInviteId
        | InviteError::StaleInvite
        | InviteError::InviteNotActive
        | InviteError::NoCurrentInvite
        | InviteError::InvalidRecord
        | InviteError::NotConsumed
        | InviteError::OutcomeAlreadyRecorded
        | InviteError::InvalidJoinOutcome => "invite.invalid",
    }
}

/// Mã kỳ vọng theo từng biến thể `QuotaLedgerError`: `match` exhaustive
/// không wildcard.
fn quota_ledger_expected_code(error: QuotaLedgerError) -> &'static str {
    match error {
        QuotaLedgerError::AppQuotaExceeded { .. } | QuotaLedgerError::BothQuotaExceeded { .. } => {
            "quota.app_quota_exceeded"
        }
        QuotaLedgerError::ProviderCapacityExceeded { .. } => "quota.provider_capacity_exceeded",
        QuotaLedgerError::InvalidPolicy
        | QuotaLedgerError::ClockRollback
        | QuotaLedgerError::InvalidPhase
        | QuotaLedgerError::AssertionMismatch
        | QuotaLedgerError::OperationConflict
        | QuotaLedgerError::InvalidState
        | QuotaLedgerError::LedgerFull
        | QuotaLedgerError::MigrationStartRateLimited
        | QuotaLedgerError::GenerationExhausted
        | QuotaLedgerError::CounterExhausted
        | QuotaLedgerError::SnapshotMismatch
        | QuotaLedgerError::InvalidRecord => "quota.ledger_not_available",
    }
}

/// Mã kỳ vọng theo từng biến thể `SpaceCreationError`: `match`
/// exhaustive không wildcard.
fn space_creation_expected_code(error: SpaceCreationError) -> &'static str {
    match error {
        SpaceCreationError::OwnedSpaceLimitReached => "space.owned_limit_reached",
        SpaceCreationError::InvalidOwnedSpaceLimit
        | SpaceCreationError::InvalidAuditPolicy
        | SpaceCreationError::InvalidSpaceOperationLedgerPolicy
        | SpaceCreationError::InvalidSpaceOperationLedgerFingerprint
        | SpaceCreationError::OperationIdCollision
        | SpaceCreationError::DeviceRegistryAuthorityMismatch
        | SpaceCreationError::AccountClosureAuthorityMismatch
        | SpaceCreationError::EmailChangeAuthorityMismatch
        | SpaceCreationError::CloudConnectionAuthorityMismatch
        | SpaceCreationError::AccountNotActive
        | SpaceCreationError::DeviceNotTrustedPrimary
        | SpaceCreationError::InvalidConfiguration
        | SpaceCreationError::ConfigurationOverflow
        | SpaceCreationError::DestinationMismatch
        | SpaceCreationError::UnsupportedDestinationProvider
        | SpaceCreationError::DestinationNotUsable
        | SpaceCreationError::AuditAppendRejected
        | SpaceCreationError::GenesisRejected => "space.creation_not_available",
    }
}

/// Mã kỳ vọng theo từng biến thể `CallerGuardError`: `match`
/// exhaustive không wildcard, mọi biến thể cùng mã vé truy cập —
/// không mã riêng cho tầng guard (tránh oracle tầng chặn/lộ module).
fn caller_guard_expected_code(error: CallerGuardError) -> &'static str {
    match error {
        CallerGuardError::PresenceEvidenceWindowTooLong
        | CallerGuardError::PresenceEvidenceStale
        | CallerGuardError::InvalidViewingContext
        | CallerGuardError::WrongItem
        | CallerGuardError::OutsideViewingSegments
        | CallerGuardError::BindingMismatch
        | CallerGuardError::DerivedSessionStale
        | CallerGuardError::ExitPlanAlreadyApplied
        | CallerGuardError::LeaseNotCoOnlineActive
        | CallerGuardError::FenceRollback
        | CallerGuardError::RevocationPlanStale
        | CallerGuardError::ExpectedRegistryFull
        | CallerGuardError::ExpectedDuplicate
        | CallerGuardError::ExpectedWindowInvalid
        | CallerGuardError::ExpectedAccountMismatch
        | CallerGuardError::ExpectedNotFound
        | CallerGuardError::ExpectedMismatch
        | CallerGuardError::ExpectedExpired
        | CallerGuardError::ClockRollback
        | CallerGuardError::InvalidChunk
        | CallerGuardError::DeadlineReached => "access_ticket.not_available",
    }
}

/// Mã kỳ vọng theo từng nhánh `CoOnlineExitApplyError`: `match`
/// exhaustive không wildcard; nhánh guard đi qua kỳ vọng exhaustive
/// của `CallerGuardError`, nhánh vé cùng mã vé truy cập.
fn co_online_exit_apply_expected_code(error: CoOnlineExitApplyError) -> &'static str {
    match error {
        CoOnlineExitApplyError::Guard(guard) => caller_guard_expected_code(guard),
        CoOnlineExitApplyError::Ticket(ticket) => {
            let _ticket = ticket;
            "access_ticket.not_available"
        }
    }
}

/// Mã kỳ vọng theo từng biến thể `RecoveryKeyAttemptError`: `match`
/// exhaustive không wildcard, mọi biến thể cùng một mã generic.
fn recovery_key_attempt_expected_code(error: RecoveryKeyAttemptError) -> &'static str {
    match error {
        RecoveryKeyAttemptError::ClockRollback
        | RecoveryKeyAttemptError::InvalidVersion
        | RecoveryKeyAttemptError::InvalidRotation
        | RecoveryKeyAttemptError::UnknownAttempt
        | RecoveryKeyAttemptError::OutcomeConflict
        | RecoveryKeyAttemptError::CounterOverflow
        | RecoveryKeyAttemptError::GenerationExhausted
        | RecoveryKeyAttemptError::SnapshotMismatch
        | RecoveryKeyAttemptError::InvalidRecord => "recovery_key.not_available",
    }
}

/// Mã kỳ vọng theo từng biến thể `AccountLockError`: `match`
/// exhaustive không wildcard, mọi biến thể cùng một mã generic —
/// không oracle phân biệt trạng thái khóa/thẩm quyền/lý do nội bộ.
fn account_lock_expected_code(error: AccountLockError) -> &'static str {
    match error {
        AccountLockError::ClockRollback
        | AccountLockError::OperationConflict
        | AccountLockError::SnapshotMismatch
        | AccountLockError::AccountNotActive
        | AccountLockError::AccountStateUnknown
        | AccountLockError::RestrictionUnknown
        | AccountLockError::AccountRestricted
        | AccountLockError::AuthorityMismatch
        | AccountLockError::AuthorityStale
        | AccountLockError::AlreadyLocked
        | AccountLockError::NotLocked
        | AccountLockError::UnlockAlreadyPending
        | AccountLockError::UnlockNotPending
        | AccountLockError::UnlockNotDue
        | AccountLockError::UnlockDueObserveFirst
        | AccountLockError::UnlockInitiateLimitReached
        | AccountLockError::InvalidTarget
        | AccountLockError::InvalidRecipients
        | AccountLockError::GenerationExhausted
        | AccountLockError::InvalidRecord
        | AccountLockError::Overflow => "account_lock.not_available",
    }
}

/// Mã kỳ vọng theo từng biến thể `OtpDefenceError`: `match`
/// exhaustive không wildcard, mọi biến thể cùng một mã generic —
/// không oracle phân biệt tồn tại/trạng thái challenge, cooldown,
/// trần phát hành hay lý do nội bộ.
fn otp_defence_expected_code(error: OtpDefenceError) -> &'static str {
    match error {
        OtpDefenceError::NotAvailable
        | OtpDefenceError::ResendCooldown
        | OtpDefenceError::IssueLimitReached
        | OtpDefenceError::VerificationInFlight
        | OtpDefenceError::Conflict
        | OtpDefenceError::ClockRollback
        | OtpDefenceError::InvalidRecord
        | OtpDefenceError::SnapshotMismatch
        | OtpDefenceError::Overflow => "otp.not_available",
    }
}

/// Mọi biến thể `CallerGuardError`, dùng chung cho hai test
/// exhaustive bên dưới: một nguồn duy nhất, tránh hai danh sách
/// lệch nhau khi thêm biến thể (việc thêm biến thể vẫn bị `match`
/// exhaustive ở [`caller_guard_expected_code`] chặn biên dịch,
/// buộc cập nhật cả bảng này).
const CALLER_GUARD_ERRORS: [CallerGuardError; 21] = [
    CallerGuardError::PresenceEvidenceWindowTooLong,
    CallerGuardError::PresenceEvidenceStale,
    CallerGuardError::InvalidViewingContext,
    CallerGuardError::WrongItem,
    CallerGuardError::OutsideViewingSegments,
    CallerGuardError::BindingMismatch,
    CallerGuardError::DerivedSessionStale,
    CallerGuardError::ExitPlanAlreadyApplied,
    CallerGuardError::LeaseNotCoOnlineActive,
    CallerGuardError::FenceRollback,
    CallerGuardError::RevocationPlanStale,
    CallerGuardError::ExpectedRegistryFull,
    CallerGuardError::ExpectedDuplicate,
    CallerGuardError::ExpectedWindowInvalid,
    CallerGuardError::ExpectedAccountMismatch,
    CallerGuardError::ExpectedNotFound,
    CallerGuardError::ExpectedMismatch,
    CallerGuardError::ExpectedExpired,
    CallerGuardError::ClockRollback,
    CallerGuardError::InvalidChunk,
    CallerGuardError::DeadlineReached,
];

/// Mọi biến thể `RecoveryKeyAttemptError`, dùng chung cho hai test
/// exhaustive bên dưới (cùng lý do như [`CALLER_GUARD_ERRORS`]).
const RECOVERY_KEY_ATTEMPT_ERRORS: [RecoveryKeyAttemptError; 9] = [
    RecoveryKeyAttemptError::ClockRollback,
    RecoveryKeyAttemptError::InvalidVersion,
    RecoveryKeyAttemptError::InvalidRotation,
    RecoveryKeyAttemptError::UnknownAttempt,
    RecoveryKeyAttemptError::OutcomeConflict,
    RecoveryKeyAttemptError::CounterOverflow,
    RecoveryKeyAttemptError::GenerationExhausted,
    RecoveryKeyAttemptError::SnapshotMismatch,
    RecoveryKeyAttemptError::InvalidRecord,
];

/// Mọi biến thể `AccountLockError` (cùng lý do như
/// [`CALLER_GUARD_ERRORS`]: một nguồn duy nhất, `match` exhaustive ở
/// [`account_lock_expected_code`] chặn thêm biến thể chưa chốt mã).
const ACCOUNT_LOCK_ERRORS: [AccountLockError; 21] = [
    AccountLockError::ClockRollback,
    AccountLockError::OperationConflict,
    AccountLockError::SnapshotMismatch,
    AccountLockError::AccountNotActive,
    AccountLockError::AccountStateUnknown,
    AccountLockError::RestrictionUnknown,
    AccountLockError::AccountRestricted,
    AccountLockError::AuthorityMismatch,
    AccountLockError::AuthorityStale,
    AccountLockError::AlreadyLocked,
    AccountLockError::NotLocked,
    AccountLockError::UnlockAlreadyPending,
    AccountLockError::UnlockNotPending,
    AccountLockError::UnlockNotDue,
    AccountLockError::UnlockDueObserveFirst,
    AccountLockError::UnlockInitiateLimitReached,
    AccountLockError::InvalidTarget,
    AccountLockError::InvalidRecipients,
    AccountLockError::GenerationExhausted,
    AccountLockError::InvalidRecord,
    AccountLockError::Overflow,
];

/// Mọi biến thể `OtpDefenceError` (cùng lý do như
/// [`ACCOUNT_LOCK_ERRORS`]).
const OTP_DEFENCE_ERRORS: [OtpDefenceError; 9] = [
    OtpDefenceError::NotAvailable,
    OtpDefenceError::ResendCooldown,
    OtpDefenceError::IssueLimitReached,
    OtpDefenceError::VerificationInFlight,
    OtpDefenceError::Conflict,
    OtpDefenceError::ClockRollback,
    OtpDefenceError::InvalidRecord,
    OtpDefenceError::SnapshotMismatch,
    OtpDefenceError::Overflow,
];

#[test]
fn single_code_checklist_enums_match_exhaustive_expectations() {
    // Mọi biến thể/nhánh của ba kiểu checklist trước, đếm tường
    // minh để rút bớt một dòng cũng làm test đỏ.
    assert_eq!(CALLER_GUARD_ERRORS.len(), 21);
    for error in CALLER_GUARD_ERRORS {
        assert_eq!(
            error.public_code(),
            caller_guard_expected_code(error),
            "{error:?}"
        );
        assert_eq!(format!("{error}"), "access ticket not available");
    }

    let co_online_exit_apply_errors = [
        CoOnlineExitApplyError::Guard(CallerGuardError::DeadlineReached),
        CoOnlineExitApplyError::Ticket(AccessTicketError::InvalidPolicy),
    ];
    assert_eq!(co_online_exit_apply_errors.len(), 2);
    for error in co_online_exit_apply_errors {
        assert_eq!(
            error.public_code(),
            co_online_exit_apply_expected_code(error),
            "{error:?}"
        );
        assert_eq!(format!("{error}"), "access ticket not available");
    }

    assert_eq!(RECOVERY_KEY_ATTEMPT_ERRORS.len(), 9);
    for error in RECOVERY_KEY_ATTEMPT_ERRORS {
        assert_eq!(
            error.public_code(),
            recovery_key_attempt_expected_code(error),
            "{error:?}"
        );
    }
}

#[test]
fn account_lock_and_otp_enums_match_exhaustive_expectations() {
    // Đủ 21 + 9 biến thể, đếm tường minh để rút bớt một dòng khỏi
    // danh sách cũng làm test đỏ; thêm biến thể mới bị `match`
    // exhaustive không wildcard ở hàm kỳ vọng chặn biên dịch.
    assert_eq!(ACCOUNT_LOCK_ERRORS.len(), 21);
    for error in ACCOUNT_LOCK_ERRORS {
        assert_eq!(
            error.public_code(),
            account_lock_expected_code(error),
            "{error:?}"
        );
        // Display/Debug cũng generic/che: không lộ biến thể nội bộ.
        assert_eq!(format!("{error}"), "account lock not available");
        assert_eq!(format!("{error:?}"), "AccountLockError { .. }");
    }

    assert_eq!(OTP_DEFENCE_ERRORS.len(), 9);
    for error in OTP_DEFENCE_ERRORS {
        assert_eq!(
            error.public_code(),
            otp_defence_expected_code(error),
            "{error:?}"
        );
    }
}

#[test]
fn account_lock_and_otp_codes_are_404_generic_without_retry_after() {
    // Golden wire viết tay (không suy từ registry) cho hai mã mới:
    // đúng ba trường, message chốt cứng, 404, không retryable,
    // không `Retry-After` mặc định và không gắn được ở cả hai biên.
    for (code, message, golden) in [
        (
            "account_lock.not_available",
            "The account lock is not available.",
            r#"{"error":{"code":"account_lock.not_available","message":"The account lock is not available.","retryable":false}}"#,
        ),
        (
            "otp.not_available",
            "The one-time code is not available.",
            r#"{"error":{"code":"otp.not_available","message":"The one-time code is not available.","retryable":false}}"#,
        ),
    ] {
        let error = ApiError::from_public_code(code).unwrap();
        assert_eq!(error.code(), code);
        assert_eq!(error.message(), message, "{code}");
        assert!(!error.retryable(), "{code}");
        assert_eq!(serde_json::to_string(&error.into_body()).unwrap(), golden);

        let transport = ErrorTransport::for_code(code).unwrap();
        assert_eq!(transport.http_status(), 404, "{code}");
        assert!(!transport.retryable(), "{code}");
        assert_eq!(transport.retry_after(), None, "{code}");
        for seconds in [1, 3600] {
            assert_eq!(
                transport.with_retry_after(RetryAfterSeconds::new(seconds).unwrap()),
                None,
                "{code} with {seconds}s"
            );
        }
    }

    // Gần đúng của hai mã mới (hoa/thường, khoảng trắng, dấu nối,
    // thiếu gạch dưới, mã thay thế, thừa hậu tố) đều `None` ở cả
    // dựng lỗi lẫn transport: registry đóng, không khớp mờ.
    for near_miss in [
        "account_lock.not_available ",
        " account_lock.not_available",
        "account_lock.not_available\n",
        "account_lock.not_available\u{0}",
        "ACCOUNT_LOCK.NOT_AVAILABLE",
        "Account_Lock.not_available",
        "account-lock.not_available",
        "accountlock.not_available",
        "account.lock_not_available",
        "account_lock.invalid",
        "account_lock.not_available2",
        "account_lock..not_available",
        "otp.not_available ",
        " otp.not_available",
        "otp.not_available\n",
        "otp.not_available\u{0}",
        "OTP.NOT_AVAILABLE",
        "Otp.not_available",
        "otp.not-available",
        "otp.invalid",
        "otp.not_available2",
        "otp..not_available",
        "one_time_code.not_available",
        "passkey.not_available",
    ] {
        assert!(
            ApiError::from_public_code(near_miss).is_none(),
            "mã gần đúng {near_miss:?} không được nhận"
        );
        assert_eq!(
            ErrorTransport::for_code(near_miss),
            None,
            "mã gần đúng {near_miss:?} không có transport"
        );
    }
}

#[test]
fn multi_code_enums_match_exhaustive_expectations() {
    // Mọi biến thể của cả ba enum đa mã, theo thứ tự khai báo trong
    // domain. Đếm tường minh để rút bớt một dòng khỏi danh sách cũng
    // làm test đỏ, không chỉ thêm biến thể mới (vốn đã lỗi biên dịch ở
    // các hàm kỳ vọng `match` không wildcard phía trên).
    let invite_errors = [
        InviteError::SpaceAlreadyExpired,
        InviteError::TimestampOutOfRange,
        InviteError::SpaceNotInvitable,
        InviteError::NotYetValid,
        InviteError::Expired,
        InviteError::AlreadyUsed,
        InviteError::Superseded,
        InviteError::Cancelled,
        InviteError::JoinLimitReached,
        InviteError::OwnerCannotJoin,
        InviteError::NotOwner,
        InviteError::WrongSpace,
        InviteError::WrongOwner,
        InviteError::DuplicateInviteId,
        InviteError::StaleInvite,
        InviteError::InviteNotActive,
        InviteError::NoCurrentInvite,
        InviteError::InvalidRecord,
        InviteError::NotConsumed,
        InviteError::OutcomeAlreadyRecorded,
        InviteError::InvalidJoinOutcome,
    ];
    assert_eq!(invite_errors.len(), 21);
    for error in invite_errors {
        assert_eq!(
            error.public_code(),
            invite_expected_code(error),
            "{error:?}"
        );
    }

    let quota_ledger_errors = [
        QuotaLedgerError::InvalidPolicy,
        QuotaLedgerError::ClockRollback,
        QuotaLedgerError::InvalidPhase,
        QuotaLedgerError::AssertionMismatch,
        QuotaLedgerError::OperationConflict,
        QuotaLedgerError::InvalidState,
        QuotaLedgerError::LedgerFull,
        QuotaLedgerError::MigrationStartRateLimited,
        QuotaLedgerError::GenerationExhausted,
        QuotaLedgerError::CounterExhausted,
        QuotaLedgerError::SnapshotMismatch,
        QuotaLedgerError::InvalidRecord,
        QuotaLedgerError::AppQuotaExceeded {
            shortfall: ByteCount::new(1),
        },
        QuotaLedgerError::ProviderCapacityExceeded {
            shortfall: ByteCount::new(1),
        },
        QuotaLedgerError::BothQuotaExceeded {
            app_shortfall: ByteCount::new(1),
            provider_shortfall: ByteCount::new(1),
        },
    ];
    assert_eq!(quota_ledger_errors.len(), 15);
    for error in quota_ledger_errors {
        assert_eq!(
            error.public_code(),
            quota_ledger_expected_code(error),
            "{error:?}"
        );
    }

    let space_creation_errors = [
        SpaceCreationError::InvalidOwnedSpaceLimit,
        SpaceCreationError::InvalidAuditPolicy,
        SpaceCreationError::InvalidSpaceOperationLedgerPolicy,
        SpaceCreationError::InvalidSpaceOperationLedgerFingerprint,
        SpaceCreationError::OperationIdCollision,
        SpaceCreationError::DeviceRegistryAuthorityMismatch,
        SpaceCreationError::AccountClosureAuthorityMismatch,
        SpaceCreationError::EmailChangeAuthorityMismatch,
        SpaceCreationError::CloudConnectionAuthorityMismatch,
        SpaceCreationError::AccountNotActive,
        SpaceCreationError::DeviceNotTrustedPrimary,
        SpaceCreationError::OwnedSpaceLimitReached,
        SpaceCreationError::InvalidConfiguration,
        SpaceCreationError::ConfigurationOverflow,
        SpaceCreationError::DestinationMismatch,
        SpaceCreationError::UnsupportedDestinationProvider,
        SpaceCreationError::DestinationNotUsable,
        SpaceCreationError::AuditAppendRejected,
        SpaceCreationError::GenesisRejected,
    ];
    assert_eq!(space_creation_errors.len(), 19);
    for error in space_creation_errors {
        assert_eq!(
            error.public_code(),
            space_creation_expected_code(error),
            "{error:?}"
        );
    }
}

// --- Drift tự động: literal mã production ↔ registry ---
//
// Quét đệ quy mọi `*.rs` trong `src` của `domain`, `app`, `proxy`,
// `relay`, `token-broker` (gốc suy từ `CARGO_MANIFEST_DIR` của crate
// `app`, không phụ thuộc thư mục làm việc), cắt bỏ từ `#[cfg(test)]`
// đầu tiên của mỗi file, trích mọi string literal nguyên vẹn đúng
// dạng `[a-z0-9_]+\.[a-z0-9_]+` bằng parser tay test-only (không
// thêm dependency), rồi assert hai chiều: tập quét được bằng đúng
// registry trừ 4 mã transport. Literal production ngoài registry
// (quên đăng ký mã mới) và mã registry không còn literal production
// nào (mã mồ côi/đổi tên một phía) đều làm test đỏ, kể cả khi bảng
// viết tay phía trên chưa được cập nhật.
//
// Giới hạn của parser/quét này (không chứng minh hơn thế):
// - Chỉ thấy string literal nguyên vẹn trong 5 gốc `src` trên. Mã
//   dựng động (`format!`/`concat!` ghép mảnh, nối chuỗi, giải mã
//   byte/escape, hằng số lấy từ crate khác) không bị quét thấy:
//   thêm mã kiểu đó vẫn phải thêm vào bảng + registry bằng tay.
// - Crate/`src` root mới ngoài danh sách 5 gốc không được quét cho
//   tới khi thêm gốc vào đây; mã phát hành từ crate mới có thể
//   drift mà test này không thấy.
// - Dùng lại sai một mã cũ đã có trong registry (kiểu lỗi mới trả
//   nhầm mã của kiểu khác) không đổi tập quét nên test này không
//   bắt được; bảng tường minh + `match` exhaustive phía trên mới
//   khóa ngữ nghĩa từng kiểu đã liệt kê.
// - Cắt tại `#[cfg(test)]` đầu tiên là quy ước đơn giản: production
//   code nằm sau một `#[cfg(test)]` (hoặc chuỗi/comment chứa đúng
//   mẫu đó sớm hơn) sẽ bị cắt khỏi phạm vi quét.
// - Như ghi ở đầu file: test này không chứng minh oracle ở
//   endpoint thật (G1) — status/thân/header/thứ tự xác thực/thời
//   gian phản hồi đồng nhất hay không vẫn là việc của wiring G1.

/// Phần production của một file nguồn: mọi thứ trước `#[cfg(test)]`
/// đầu tiên (test module thường nằm cuối file).
fn production_source(source: &str) -> &str {
    match source.find("#[cfg(test)]") {
        Some(index) => &source[..index],
        None => source,
    }
}

/// Literal có đúng dạng mã công khai `[a-z0-9_]+\.[a-z0-9_]+` không:
/// đúng một dấu chấm, hai đoạn đều không rỗng và chỉ gồm
/// `[a-z0-9_]`.
fn is_public_code_literal(literal: &str) -> bool {
    let Some((head, tail)) = literal.split_once('.') else {
        return false;
    };
    let segment_ok = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    };
    segment_ok(head) && segment_ok(tail)
}

/// Byte ngay trước `index` có phải ký tự định danh không (để không
/// nhận tiền tố `r`/`b`/`c` nằm giữa một định danh dài hơn).
fn preceded_by_ident(bytes: &[u8], index: usize) -> bool {
    index > 0 && (bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_')
}

/// Nếu tại `index` bắt đầu một raw string (`r"..."`, `r#"..."#`,
/// `br#"..."#`, `cr#"..."#`), trả `(khoảng nội dung nếu đóng được,
/// chỉ số ngay sau literal)`. Raw identifier (`r#type`) không phải
/// raw string nên trả `None`.
fn consume_raw_string(bytes: &[u8], index: usize) -> Option<(Option<(usize, usize)>, usize)> {
    if preceded_by_ident(bytes, index) {
        return None;
    }
    let prefix_len = if bytes[index] == b'r' {
        1
    } else if matches!(bytes[index], b'b' | b'c') && bytes.get(index + 1) == Some(&b'r') {
        2
    } else {
        return None;
    };
    let mut cursor = index + prefix_len;
    let mut hashes = 0;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }
    let content_start = cursor + 1;
    let mut scan = content_start;
    while scan < bytes.len() {
        if bytes[scan] == b'"'
            && (0..hashes).all(|offset| bytes.get(scan + 1 + offset) == Some(&b'#'))
        {
            return Some((Some((content_start, scan)), scan + 1 + hashes));
        }
        scan += 1;
    }
    // Không đóng được: tiêu thụ tới hết file, không trích nội dung.
    Some((None, bytes.len()))
}

/// Nếu tại `index` bắt đầu một string thường/byte/C (`"..."`,
/// `b"..."`, `c"..."`), trả `(khoảng nội dung nếu đóng được, chỉ số
/// ngay sau literal)`. Escape (`\"`, `\\`, ...) không kết thúc chuỗi;
/// nội dung chứa escape không khớp dạng mã nên không bị trích.
fn consume_quoted_string(bytes: &[u8], index: usize) -> Option<(Option<(usize, usize)>, usize)> {
    if preceded_by_ident(bytes, index) {
        return None;
    }
    let quote = if bytes[index] == b'"' {
        index
    } else if matches!(bytes[index], b'b' | b'c') && bytes.get(index + 1) == Some(&b'"') {
        index + 1
    } else {
        return None;
    };
    let content_start = quote + 1;
    let mut scan = content_start;
    while scan < bytes.len() {
        match bytes[scan] {
            b'\\' => scan += 2,
            b'"' => return Some((Some((content_start, scan)), scan + 1)),
            _ => scan += 1,
        }
    }
    Some((None, bytes.len()))
}

/// Nếu tại `index` là một char literal (`'x'`, `'"'`, `'\''`,
/// `'\n'`, `'\u{27}'`), trả chỉ số ngay sau nó. Lifetime/label
/// (`'a`, `'static`, `'outer:`) không phải char literal: trả `None`
/// để parser đi tiếp từng byte.
fn consume_char_literal(source: &str, bytes: &[u8], index: usize) -> Option<usize> {
    debug_assert_eq!(bytes[index], b'\'');
    let mut cursor = index + 1;
    if bytes.get(cursor) == Some(&b'\\') {
        // Escape: `\xNN`, `\u{...}` hoặc một ký tự đơn.
        cursor += 1;
        match bytes.get(cursor) {
            Some(b'x') => cursor += 3,
            Some(b'u') if bytes.get(cursor + 1) == Some(&b'{') => {
                cursor += 2;
                while bytes.get(cursor).is_some_and(|byte| *byte != b'}') {
                    cursor += 1;
                }
                cursor += 1;
            }
            Some(_) => cursor += 1,
            None => return None,
        }
    } else {
        // Một ký tự Unicode duy nhất rồi dấu nháy đóng.
        let ch = source[cursor..].chars().next()?;
        if ch == '\'' || ch == '\n' {
            return None;
        }
        cursor += ch.len_utf8();
    }
    (bytes.get(cursor) == Some(&b'\'')).then_some(cursor + 1)
}

/// Trích mọi string literal nguyên vẹn đúng dạng mã công khai trong
/// `source`, bỏ qua comment dòng/block (kể cả lồng nhau), char
/// literal và lifetime. Literal chứa mã như một phần của chuỗi dài
/// hơn không bị trích (chỉ nguyên vẹn mới tính).
fn extract_public_code_literals(source: &str) -> BTreeSet<String> {
    let bytes = source.as_bytes();
    let mut codes = BTreeSet::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"//") {
            // Comment dòng (gồm doc comment): bỏ tới hết dòng.
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
        } else if bytes[index..].starts_with(b"/*") {
            // Comment block, có lồng nhau như Rust.
            let mut depth = 0_usize;
            while index < bytes.len() {
                if bytes[index..].starts_with(b"/*") {
                    depth += 1;
                    index += 2;
                } else if bytes[index..].starts_with(b"*/") {
                    depth -= 1;
                    index += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    index += 1;
                }
            }
        } else if let Some((content, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            if let Some((start, end)) = content {
                let literal = &source[start..end];
                if is_public_code_literal(literal) {
                    codes.insert(literal.to_owned());
                }
            }
            index = after;
        } else if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            index = after;
        } else {
            index += 1;
        }
    }
    codes
}

/// Thu đệ quy mọi file `*.rs` dưới `dir`, thứ tự xác định (sắp xếp
/// theo tên) để thông báo lỗi ổn định giữa các lần chạy.
fn collect_rs_files(dir: &Path, files: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("không đọc được gốc quét {}: {error}", dir.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| {
                    panic!("không đọc được mục trong {}: {error}", dir.display())
                })
                .path()
        })
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

#[test]
fn production_public_code_literals_match_registry_minus_transport() {
    // `CARGO_MANIFEST_DIR` là `backend/app`; các crate anh em nằm
    // cùng thư mục `backend`.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let backend_dir = manifest_dir
        .parent()
        .expect("CARGO_MANIFEST_DIR của app phải có thư mục cha backend");

    let mut scanned: BTreeSet<String> = BTreeSet::new();
    let mut total_files = 0_usize;
    for crate_name in ["domain", "app", "proxy", "relay", "token-broker"] {
        let root = backend_dir.join(crate_name).join("src");
        assert!(
            root.is_dir(),
            "gốc quét production phải tồn tại: {}",
            root.display()
        );
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);
        assert!(
            !files.is_empty(),
            "gốc quét production phải có ít nhất một file .rs: {}",
            root.display()
        );
        total_files += files.len();
        for file in &files {
            let source = fs::read_to_string(file)
                .unwrap_or_else(|error| panic!("không đọc được {}: {error}", file.display()));
            scanned.extend(extract_public_code_literals(production_source(&source)));
        }
    }
    assert!(total_files > 0, "phải quét ít nhất một file production");

    let transport_codes: BTreeSet<&str> = [
        REQUEST_INVALID,
        REQUEST_TOO_LARGE,
        REQUEST_UNSUPPORTED_VERSION,
        SERVICE_UNAVAILABLE,
    ]
    .into_iter()
    .collect();
    let registry_non_transport: BTreeSet<String> = PUBLIC_ERROR_REGISTRY
        .iter()
        .map(|spec| spec.code())
        .filter(|code| !transport_codes.contains(code))
        .map(str::to_owned)
        .collect();
    assert_eq!(registry_non_transport.len(), 32);

    // Assert hai chiều tường minh để lỗi chỉ đúng phía drift.
    let unregistered: Vec<&String> = scanned.difference(&registry_non_transport).collect();
    assert!(
        unregistered.is_empty(),
        "literal mã production ngoài registry (quên đăng ký?): {unregistered:?}"
    );
    let orphaned: Vec<&String> = registry_non_transport.difference(&scanned).collect();
    assert!(
        orphaned.is_empty(),
        "mã registry không còn literal production nào (mã mồ côi/đổi tên một phía?): {orphaned:?}"
    );
    assert_eq!(scanned, registry_non_transport);
    assert_eq!(scanned.len(), 32);
}

#[test]
fn public_code_literal_parser_synthetic_cases() {
    // Nguồn tổng hợp: chỉ các literal nguyên vẹn ngoài comment,
    // trước `#[cfg(test)]`, mới được trích.
    let source = r###"
        const A: &str = "alpha.one";
        // "commented.out"
        /// Doc comment nhắc "doc.comment" cũng không tính.
        /* "block.comment" /* lồng "nested.block" */ vẫn comment "still.comment" */
        const B: &str = "beta.two"; // đuôi dòng "trailing.comment"
        const EMBEDDED: &str = "prefix gamma.three suffix";
        const NEAR_CASE: &str = "delta.Four";
        const NEAR_SPACE: &str = "epsilon.five ";
        const MULTI_DOT: &str = "zeta.six.seven";
        const EMPTY_SEGMENT: &str = ".eta";
        const RAW: &str = r#"eta.eight"#;
        const RAW_HASHES: &str = r##"theta.nine"##;
        const BYTE_RAW: &[u8] = br#"iota.ten"#;
        const BYTE: &[u8] = b"kappa.eleven";
        const C_STRING: &str = c"lambda.twelve";
        const ESCAPED_QUOTE: &str = "quote \" mu.thirteen";
        const COMMENT_IN_STRING: &str = "// nu.fourteen";
        const CHAR_QUOTE: char = '"';
        const CHAR_ESCAPED: char = '\'';
        const CHAR_UNICODE_ESCAPE: char = '\u{27}';
        fn lifetime<'a>(value: &'a str) -> &'a str { value }
        const AFTER_CHAR_AND_LIFETIME: &str = "xi.fifteen";
        const DUPLICATE: &str = "alpha.one";
        #[cfg(test)]
        mod tests {
            const TEST_ONLY: &str = "test.only";
        }
    "###;
    let expected: BTreeSet<String> = [
        "alpha.one",
        "beta.two",
        "eta.eight",
        "theta.nine",
        "iota.ten",
        "kappa.eleven",
        "lambda.twelve",
        "xi.fifteen",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(
        extract_public_code_literals(production_source(source)),
        expected
    );
    // Không cắt `#[cfg(test)]` thì mã trong test module bị thấy:
    // việc cắt là bước riêng, parser tự nó không biết cfg.
    assert!(extract_public_code_literals(source).contains("test.only"));

    // Raw identifier không phải raw string; mã sau nó vẫn được trích.
    assert_eq!(
        extract_public_code_literals(r#"let r#type = "omicron.sixteen";"#),
        BTreeSet::from(["omicron.sixteen".to_owned()])
    );
    // Rỗng / không literal / chỉ comment: tập rỗng, không panic.
    assert!(extract_public_code_literals("").is_empty());
    assert!(extract_public_code_literals("let value = 1;").is_empty());
    assert!(extract_public_code_literals("// \"pi.seventeen\"").is_empty());
    // Comment/string không đóng: không trích, không treo, không panic.
    assert!(extract_public_code_literals("/* \"rho.eighteen\"").is_empty());
    assert!(extract_public_code_literals("\"sigma.nineteen").is_empty());
    assert!(extract_public_code_literals("r#\"tau.twenty").is_empty());
}

#[tokio::test]
async fn app_health_oneshot_returns_contracts_health_response() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    // Router nghiệp vụ rỗng: health do runtime gắn, route lạ 404.
    let router =
        duovault_runtime::with_health(duovault_app::SERVICE_INFO, duovault_app::build_router());
    let response = router
        .clone()
        .oneshot(Request::get("/v1/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let health = HealthResponse::from_json_bytes(&bytes).unwrap();
    assert_eq!(health.status(), "ok");
    assert_eq!(health.service(), "app");
    assert_eq!(health.version(), env!("CARGO_PKG_VERSION"));
    assert_eq!(health, HealthResponse::ok("app", env!("CARGO_PKG_VERSION")));

    let response = router
        .oneshot(Request::get("/v1/unknown").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[test]
fn security_poc_registry_near_miss_and_store_codes_registered() {
    // Mã gần đúng (thừa/thiếu khoảng trắng, hoa, tiền tố, mã lạ) không
    // dựng được ApiError: registry đóng, không khớp mờ.
    for near_miss in [
        "",
        "service.unavailable ",
        " service.unavailable",
        "SERVICE.UNAVAILABLE",
        "service",
        "service.unavailable2",
        "invite.invalid2",
        "unknown.code",
    ] {
        assert!(
            ApiError::from_public_code(near_miss).is_none(),
            "mã gần đúng {near_miss:?} không được nhận"
        );
    }
    assert!(ApiError::from_public_code(SERVICE_UNAVAILABLE).is_some());

    // Mã riêng cho tầng guard không tồn tại trong registry: bị từ
    // chối ở cả dựng lỗi lẫn transport (không oracle tầng chặn,
    // không lộ tên module nội bộ).
    assert!(ApiError::from_public_code("caller_guard.not_available").is_none());
    assert_eq!(ErrorTransport::for_code("caller_guard.not_available"), None);

    // Mọi public_code mà kho dev có thể phát ra đều nằm trong registry
    // (không drift giữa bề mặt kho và contracts); lỗi hạ tầng kho
    // không có mã nên không ánh xạ thẳng ra API được.
    let registry_codes: BTreeSet<&str> = PUBLIC_ERROR_REGISTRY
        .iter()
        .map(|spec| spec.code())
        .collect();
    for store_error in [
        duovault_app::StoreError::Ledger(AccountOperationLedgerError::LedgerFull),
        duovault_app::StoreError::Ledger(AccountOperationLedgerError::OperationConflict),
        duovault_app::StoreError::Invite(InviteError::AlreadyUsed),
        duovault_app::StoreError::Invite(InviteError::JoinLimitReached),
    ] {
        let code = store_error.public_code().expect("lỗi domain có mã");
        assert!(
            registry_codes.contains(code),
            "mã kho {code} ngoài registry"
        );
        assert!(ApiError::from_public_code(code).is_some());
    }
    for store_error in [
        duovault_app::StoreError::InvalidLimits,
        duovault_app::StoreError::NotFound,
        duovault_app::StoreError::AlreadyExists,
        duovault_app::StoreError::CapacityFull,
        duovault_app::StoreError::CasConflict,
        duovault_app::StoreError::Poisoned,
    ] {
        assert_eq!(store_error.public_code(), None);
    }
}

// --- QA độc lập: hình dạng registry và router app chưa được khóa ở trên ---

#[test]
fn qa_registry_code_and_message_shape_and_unicode_near_misses() {
    // Mọi mã registry đúng dạng hai đoạn `segment.segment` với ký tự
    // [a-z0-9_], message in được, không khoảng trắng thừa ở hai đầu.
    for spec in PUBLIC_ERROR_REGISTRY {
        let segments: Vec<&str> = spec.code().split('.').collect();
        assert_eq!(
            segments.len(),
            2,
            "mã {} phải có đúng hai đoạn",
            spec.code()
        );
        for segment in segments {
            assert!(
                !segment.is_empty()
                    && segment.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'_'),
                "đoạn mã {segment:?} trong {}",
                spec.code()
            );
        }
        let message = spec.message();
        assert!(!message.is_empty(), "message của {} rỗng", spec.code());
        assert_eq!(message, message.trim(), "message của {}", spec.code());
        assert!(
            message.bytes().all(|byte| (0x20..=0x7e).contains(&byte)),
            "message của {} phải là ASCII in được",
            spec.code()
        );
    }

    // Gần đúng kiểu unicode/ký tự điều khiển cũng không khớp mờ.
    for near_miss in [
        "service.unavailable\u{0}",
        "service.unavailable\n",
        "service\u{2024}unavailable",
        "service．unavailable",
        "invite\u{200b}.invalid",
        "invite.invalid\u{feff}",
    ] {
        assert!(
            ApiError::from_public_code(near_miss).is_none(),
            "mã gần đúng {near_miss:?} không được nhận"
        );
    }
}

#[tokio::test]
async fn qa_app_router_alone_has_no_health_route() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    // Danh tính dịch vụ app tường minh và hợp lệ cho health.
    assert_eq!(duovault_app::SERVICE_INFO.name, "app");
    assert_eq!(
        duovault_app::SERVICE_INFO.version,
        env!("CARGO_PKG_VERSION")
    );
    assert!(!duovault_app::SERVICE_INFO.version.is_empty());

    // Router nghiệp vụ tự thân không có route nào, kể cả /v1/health:
    // health chỉ xuất hiện khi runtime gắn (kiểm ở test phía trên),
    // nên POST cũng là 404 chứ không phải 405 của route health.
    let router = duovault_app::build_router();
    for (method, path) in [
        ("GET", "/v1/health"),
        ("POST", "/v1/health"),
        ("GET", "/"),
        ("GET", "/v1"),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
}

#[test]
fn qa_caller_guard_near_miss_matrix_and_wire_old_code_is_opaque() {
    // Mã riêng tầng guard (kể cả dạng cũ trước c7cb526) và mọi gần
    // đúng của nó/mã dùng chung/mã mới đều không dựng được ApiError
    // phía server và không có transport: không oracle tầng chặn,
    // không khớp mờ hoa/thường/khoảng trắng/dấu nối.
    for near_miss in [
        "caller_guard.not_available",
        "caller_guard.not_available ",
        " caller_guard.not_available",
        "caller_guard.not_available\n",
        "caller_guard.not_available\u{0}",
        "CALLER_GUARD.NOT_AVAILABLE",
        "Caller_Guard.not_available",
        "caller-guard.not_available",
        "callerguard.not_available",
        "caller_guard.invalid",
        "caller_guard.not_available2",
        "caller_guard..not_available",
        "access_ticket.not_available2",
        "access_ticket.invalid",
        "access-ticket.not_available",
        "recovery_key.not_available2",
        "recovery-key.not_available",
        "recovery_key.invalid",
    ] {
        assert!(
            ApiError::from_public_code(near_miss).is_none(),
            "mã gần đúng {near_miss:?} không được nhận"
        );
        assert_eq!(
            ErrorTransport::for_code(near_miss),
            None,
            "mã gần đúng {near_miss:?} không có transport"
        );
    }

    // Mã cũ đến từ dây (server cũ/lạ) kèm retryable/status/Retry-After
    // giả: chỉ parse opaque, retryable bị ép false, không transport
    // và không tái phát hành như lỗi server được.
    let parsed = ApiErrorBody::from_json_bytes(
        br#"{"error":{"code":"caller_guard.not_available","message":"caller guard not available","retryable":true,"http_status":503,"retry_after":30}}"#,
    )
    .unwrap();
    assert_eq!(parsed.error().code(), "caller_guard.not_available");
    assert!(!parsed.error().retryable());
    assert_eq!(ErrorTransport::for_error(parsed.error()), None);
    assert!(serde_json::to_string(&parsed).is_err());
    assert!(serde_json::to_string(parsed.error()).is_err());

    // Gần đúng sai định dạng trên dây bị từ chối hẳn, không parse opaque.
    assert!(
        ApiErrorBody::from_json_bytes(
            br#"{"error":{"code":"caller_guard.not_available ","message":"x","retryable":false}}"#,
        )
        .is_err()
    );
}

#[test]
fn qa_co_online_wrapper_exhaustive_inner_and_handwritten_wire_golden() {
    // Mọi biến thể trong của cả hai nhánh wrapper (21 guard + 16 vé),
    // không chỉ một đại diện mỗi nhánh: mã/Display/Debug che đồng nhất,
    // Debug không lộ biến thể/lý do nội bộ.
    assert_eq!(CALLER_GUARD_ERRORS.len(), 21);
    for error in CALLER_GUARD_ERRORS {
        assert_eq!(format!("{error:?}"), "CallerGuardError { .. }");
        let wrapped = CoOnlineExitApplyError::Guard(error);
        assert_eq!(wrapped.public_code(), "access_ticket.not_available");
        assert_eq!(format!("{wrapped}"), "access ticket not available");
        assert_eq!(format!("{wrapped:?}"), "CoOnlineExitApplyError { .. }");
    }

    let ticket_errors = [
        AccessTicketError::InvalidPolicy,
        AccessTicketError::ClockRollback,
        AccessTicketError::InvalidBinding,
        AccessTicketError::SnapshotMismatch,
        AccessTicketError::NotAuthorized,
        AccessTicketError::RevocationBlocked,
        AccessTicketError::OutstandingLimit,
        AccessTicketError::IssueRateLimit,
        AccessTicketError::TicketNotAvailable,
        AccessTicketError::OperationConflict,
        AccessTicketError::AlreadyConsumed,
        AccessTicketError::AssertionMismatch,
        AccessTicketError::ChallengeReplay,
        AccessTicketError::PostRevocationLimit,
        AccessTicketError::Overflow,
        AccessTicketError::InvalidRecord,
    ];
    assert_eq!(ticket_errors.len(), 16);
    for error in ticket_errors {
        assert_eq!(error.public_code(), "access_ticket.not_available");
        let wrapped = CoOnlineExitApplyError::Ticket(error);
        assert_eq!(wrapped.public_code(), "access_ticket.not_available");
        assert_eq!(format!("{wrapped}"), "access ticket not available");
        assert_eq!(format!("{wrapped:?}"), "CoOnlineExitApplyError { .. }");
    }

    // Recovery key: Display/Debug generic cho đủ 9 biến thể ở tầng
    // registry (test phía trên mới khóa public_code).
    assert_eq!(RECOVERY_KEY_ATTEMPT_ERRORS.len(), 9);
    for error in RECOVERY_KEY_ATTEMPT_ERRORS {
        assert_eq!(format!("{error}"), "recovery key not available");
        assert_eq!(format!("{error:?}"), "RecoveryKeyAttemptError { .. }");
    }

    // Golden wire viết tay (không suy từ registry) cho mã dùng chung
    // của caller_guard và mã registry mới: đúng ba trường, message
    // chốt cứng, 404, không retryable, không gắn được Retry-After ở
    // cả hai biên giá trị.
    for (code, golden) in [
        (
            "access_ticket.not_available",
            r#"{"error":{"code":"access_ticket.not_available","message":"The access ticket is not available.","retryable":false}}"#,
        ),
        (
            "recovery_key.not_available",
            r#"{"error":{"code":"recovery_key.not_available","message":"The recovery key is not available.","retryable":false}}"#,
        ),
    ] {
        let body = ApiError::from_public_code(code).unwrap().into_body();
        assert_eq!(serde_json::to_string(&body).unwrap(), golden, "{code}");
        let transport = ErrorTransport::for_code(code).unwrap();
        assert_eq!(transport.http_status(), 404, "{code}");
        assert!(!transport.retryable(), "{code}");
        assert_eq!(transport.retry_after(), None, "{code}");
        for seconds in [1, 3600] {
            assert_eq!(
                transport.with_retry_after(RetryAfterSeconds::new(seconds).unwrap()),
                None,
                "{code} with {seconds}s"
            );
        }
    }
}
