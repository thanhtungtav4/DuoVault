//! Hợp đồng registry mã lỗi công khai giữa `duovault-domain`,
//! `duovault-app` (tầng gọi) và `duovault-contracts`, kiểm từ phía
//! app (lớp sẽ ánh xạ lỗi ra API trong tương lai).
//!
//! Bảng dưới đây tường minh từng kiểu lỗi có `public_code`
//! (36 kiểu thuộc 30 module; riêng `lease` có 6 kiểu) kèm mã kỳ vọng
//! viết tay, không suy từ registry: đổi mã, contracts thiếu mã, hay
//! registry thừa mã đều làm test đỏ. Tập mã của bảng phải bằng đúng
//! registry trừ 4 mã transport (33 mã phân biệt). Ngoài bảng viết
//! tay, test drift tự động quét literal mã trong code production của
//! `domain`/`app`/`proxy`/`relay`/`token-broker`/`runtime` và assert
//! hai chiều tập quét bằng registry trừ 4 mã transport, để kiểu lỗi
//! mới quên thêm vào bảng/registry cũng làm test đỏ (giới hạn của
//! parser quét ghi ở mục drift bên dưới).
//!
//! Checklist kiểu `public_code` mới nhất:
//! - `login_session_endpoint::LoginSessionEndpointError` →
//!   `auth.not_available` (mã app mới, 404, không retryable,
//!   không `Retry-After`): facade login fake không phân biệt
//!   cửa sổ khẳng định/chưa genesis/máy `Revoked`/trùng phiên/
//!   đầy trần/poison ra ngoài.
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

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use duovault_app::caller_guard::{CallerGuardError, CoOnlineExitApplyError};
use duovault_app::login_session_endpoint::LoginSessionEndpointError;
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
            "login_session_endpoint::LoginSessionEndpointError",
            LoginSessionEndpointError.public_code(),
            "auth.not_available",
        ),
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
    // 36 kiểu lỗi + dòng phụ cho biến thể đa mã/dễ rò mã.
    assert_eq!(table.len(), 44);
    for (label, actual, expected) in &table {
        assert_eq!(actual, expected, "{label}");
    }

    let table_codes: BTreeSet<&str> = table.iter().map(|(_, _, expected)| *expected).collect();
    assert_eq!(
        table_codes.len(),
        33,
        "đúng 33 mã phân biệt ngoài transport"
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
    assert_eq!(PUBLIC_ERROR_REGISTRY.len(), 37);
    assert_eq!(registry_codes.len(), 37, "registry không trùng mã");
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
// `relay`, `token-broker`, `runtime` (gốc suy từ `CARGO_MANIFEST_DIR`
// của crate `app`, không phụ thuộc thư mục làm việc; `runtime` hiện
// không có literal mã nào nhưng vẫn nằm trong gốc quét để mã phát
// hành từ đó trong tương lai không drift ngoài tầm kiểm). Trong mỗi
// file, parser tay test-only (không thêm dependency) bỏ đúng span
// của từng item đơn giản bị gate bởi `cfg` chứa token `test` ở vị
// trí dương (kể cả `any(...)`/`all(...)`/lồng nhau/khoảng trắng tùy
// ý) hoặc vị từ `cfg` hằng-sai khi xét mọi phép gán atom (atom là
// định danh trần như `test`/`unix` và từng cặp `name = "value"` như
// `feature = "x"`, mỗi atom độc lập): `cfg(any())`,
// `cfg(all(test, not(test)))`, `cfg(all(feature = "x",
// not(feature = "x")))` không bao giờ biên dịch nên literal trong
// đó không phải bằng chứng production. Ngược lại vị từ hằng-đúng
// kiểu `cfg(any(test, not(test)))` luôn biên dịch ở production nên
// không gate mà quét. Vị từ không hằng (đúng ở phép gán này, sai ở
// phép gán khác) giữ policy cũ: chứa `test` dương thì gate, còn
// lại quét; xét hằng vượt ngân sách tìm kiếm thì fail-closed
// panic chứ không coi như không-hằng. Rồi quét tiếp phần
// còn lại: production code nằm sau một item `cfg(test)` vẫn bị quét,
// không bị giấu bởi điểm cắt. File module con khai báo dưới gate như
// vậy (file test tách riêng, kể cả module con của nó, khai báo trong
// inline module có/không `#[path]`, `#[path]` chứa escape) cũng bị
// loại, trừ khi file đó cũng được khai báo ở production (dùng chung
// thì vẫn quét). Sau đó trích mọi string literal nguyên vẹn đúng
// dạng `[a-z0-9_]+\.[a-z0-9_]+` và assert hai chiều: tập quét được
// bằng đúng registry trừ 4 mã transport. Literal production ngoài
// registry (quên đăng ký mã mới) và mã registry không còn literal
// production nào (mã mồ côi/đổi tên một phía) đều làm test đỏ, kể cả
// khi bảng viết tay phía trên chưa được cập nhật. Literal chỉ nằm
// trong test/dead-gate (inline hay file tách riêng) không tính là
// bằng chứng production nên không che được mã mồ côi.
//
// Giới hạn của parser/quét này (không chứng minh hơn thế):
// - Chỉ thấy string literal nguyên vẹn trong 6 gốc `src` trên. Mã
//   dựng động (`format!`/`concat!` ghép mảnh, nối chuỗi, giải mã
//   byte/escape, hằng số lấy từ crate khác) không bị quét thấy:
//   thêm mã kiểu đó vẫn phải thêm vào bảng + registry bằng tay.
//   Literal nằm trong thân `macro_rules!` được tính như production
//   (macro chỉ expand ở test có thể che mã mồ côi; ngược lại macro
//   expand ở production với mã chưa đăng ký thì bị bắt). Mọi token
//   `mod` trong thân `macro_rules!` là fail-closed panic bất kể
//   token kế tiếp là gì (tên/`$metavar`/`;`/`{`/`::`/cuối thân/...)
//   và bất kể gate (kể cả `cfg(test)`/hằng-sai, trong
//   `mod tests`/khối inner-gate/item bị gate, hay trong file test
//   tách riêng), trừ dạng đường dẫn `::mod::`: định nghĩa macro là
//   template parser không phân giải được, không được giấu khai báo
//   module trong đó. Token `mod` không kèm tên tĩnh (kể cả
//   `mod $metavar`) trong thân macro invocation cũng fail-closed
//   panic bất kể gate/ngữ cảnh: tên module sinh từ
//   metavariable/token khác không phân giải tĩnh được nên không
//   đăng ký/loại file con đúng được. Token `mod <tên>` trong macro
//   invocation phía production, và trong macro invocation bị
//   gate/nằm trong item bị gate, cũng fail-closed panic: khai báo
//   `mod` thường ngoài macro để được quét/loại đúng, hoặc chuyển
//   macro invocation vào `mod tests` (nơi `mod <tên>` được ghi
//   gated). Khai báo `mod` trong thân item đơn giản bị gate
//   (`fn`/`impl`/`const` block) và trong khối/file bị inner-gate
//   thì được ghi là gated, không đăng ký production. Khoảng trắng
//   giữa các token là đúng `Pattern_White_Space` của Rust (TAB/LF/
//   VT/FF/CR/space, NEL U+0085, LRM U+200E, RLM U+200F, LS U+2028,
//   PS U+2029); ký tự trắng Unicode khác (NBSP, EM SPACE, ...) không
//   phải khoảng trắng Rust nên không được parser bỏ qua như vậy.
// - Crate/`src` root mới ngoài danh sách 6 gốc không được quét cho
//   tới khi thêm gốc vào đây; mã phát hành từ crate mới có thể
//   drift mà test này không thấy.
// - Dùng lại sai một mã cũ đã có trong registry (kiểu lỗi mới trả
//   nhầm mã của kiểu khác) không đổi tập quét nên test này không
//   bắt được; bảng tường minh + `match` exhaustive phía trên mới
//   khóa ngữ nghĩa từng kiểu đã liệt kê.
// - `cfg(any(test, feature = "..."))` mơ hồ tĩnh (feature có thể bật
//   ở production): item vẫn bị bỏ như phía test, cố ý bảo thủ phía
//   mã mồ côi (đỏ oan) — nhưng mã chưa đăng ký chỉ nằm trong item
//   như vậy và feature thật sự bật ở production sẽ không bị quét
//   thấy; đừng đặt `public_code` dưới gate mơ hồ kiểu đó. Ngược lại
//   `cfg(not(test))`, `cfg(feature = "test")`, `cfg(testing)` và
//   mọi vị từ hằng-đúng (`cfg(all())`, `cfg(not(any()))`,
//   `cfg(any(all(), test))`, `cfg(any(test, not(test)))`,
//   `cfg(any(feature = "x", not(feature = "x")))` — giá trị hằng
//   xét mọi phép gán atom trước token `test` dương; atom
//   `feature = "x"` và `feature = "y"` độc lập, không suy loại trừ
//   lẫn nhau) không phải gate nên vẫn quét; mẫu `#[cfg(...test...)]`
//   nằm trong comment/chuỗi/char literal cũng không gate. Chỉ item
//   đơn giản trong whitelist (`mod`/`const`/`static`/`fn`/`impl`/
//   `struct`/`enum`/`trait`/`type`/`use`/`macro_rules!`/macro
//   invocation) mới được bỏ span; construct bị gate ngoài whitelist
//   (match arm/guard, `let`/`for`/statement, field/variant/param,
//   closure param, pattern/toán tử, turbofish statement,
//   block/biểu thức) là fail-closed panic yêu cầu chuyển vào
//   `mod tests`, thay vì parser đoán span. Macro invocation bị gate
//   mà ngay sau delimiter là continuation `(` (call), `[` (index)
//   hoặc guard `if` của match arm cũng fail-closed panic như vậy:
//   invocation khi đó là một phần của biểu thức/arm lớn hơn, span
//   item độc lập không chắc chắn. Inner gate
//   `#![cfg(test)]` chỉ được hỗ trợ ở đầu file/khối.
//   `#[cfg_attr(..., path = "...")]` fail-closed panic (đường dẫn
//   module phụ thuộc cfg không phân giải tĩnh được); dùng
//   `#[path]` thường. `cfg_attr` áp `cfg(...)`/`cfg_attr(...)`
//   (kể cả lồng nhau, inner `#![cfg_attr(...)]`, raw identifier
//   `r#cfg_attr`/`r#cfg`, tiền tố `::cfg`) cũng fail-closed panic
//   bất kể gate bao quanh: gate hiệu lực khi đó phụ thuộc hai lớp
//   vị từ parser không suy tĩnh; dùng `#[cfg(...)]` trực tiếp.
//   Vị từ `cfg` mà xét hằng (mọi phép gán atom) vượt ngân sách
//   tìm kiếm SAT cũng fail-closed panic, phân biệt với vị từ
//   không-hằng thật (đã tìm thấy cả phép gán đúng lẫn sai trong
//   ngân sách, giữ policy `test` dương): hết ngân sách không được
//   coi như không-hằng rồi đoán gate/quét.
// - Literal nguyên vẹn dạng mã (`[a-z0-9_]+\.[a-z0-9_]+`, kể cả
//   raw/byte/C string và dạng escape giải ra đúng dạng đó) nằm
//   trong bất kỳ attribute nào — outer/inner, `doc`,
//   `cfg_attr(test, doc = ...)`, `cfg(feature = ...)`,
//   `deprecated`, `export_name`, `link`, `target_feature`, hay
//   attribute lạ — đều fail-closed panic bất kể gate/ngữ cảnh
//   gated/thân macro/file test tách riêng, trừ literal nằm trong
//   span đã xoá trắng của `#[path = "..."]` và đối số
//   `include!`/`include_str!`/`include_bytes!` dựng sẵn trong
//   attribute: attribute không phải nơi phát hành mã, để literal
//   ở đó được trích như production sẽ che mã mồ côi khi literal
//   thật bị xoá. Dòng shebang (`#!...` không phải inner
//   attribute, chỉ ở đầu file sau BOM nếu có) được xoá trắng như
//   rustc bỏ qua: token/literal/attribute giả trong đó không
//   đăng ký, không gate và không tính là bằng chứng production,
//   còn inner attribute thật ngay sau shebang vẫn được xử lý.
// - File nạp bằng `include!`/`std::include!`/`core::include!` với
//   đường dẫn string literal tĩnh (tương đối với thư mục chứa file
//   gọi, như rustc) được đăng ký như cạnh production/gated tùy ngữ
//   cảnh gate của lời gọi, giống khai báo `mod`: file chỉ được
//   `include!` phía test thì bị loại, file được `include!` phía
//   production thì quét như production kể cả khi cũng có khai báo
//   phía test. `include!` production mà đối số không phải string
//   literal tĩnh (`concat!`/`env!`/biến/...) hoặc trỏ tới file
//   ngoài tập quét là fail-closed panic, vì literal trong file đó
//   không bị quét thấy. Token `include!`/`include_str!`/
//   `include_bytes!` trong thân `macro_rules!` panic bất kể gate
//   (đối số đường dẫn ở điểm expand không phân giải tĩnh được);
//   token `include!` trong thân macro invocation cũng panic trừ
//   khi invocation nằm trong inline module/inner-gate đã gated
//   (khi đó lời gọi được ghi gated như `mod <tên>`). Alias
//   `include`/`include_str`/`include_bytes` qua `use`/re-export
//   (kể cả rename `use std::include as inc;`, grouped/raw
//   identifier, `pub use std::include;` rồi `crate::include!`,
//   rename crate `use std as foo;`/`extern crate std as foo;`,
//   rename thành `std`/`core` kiểu `use foo as std;`/
//   `extern crate foo as core;`, nhập tên cuối `std`/`core` từ
//   đường dẫn khác kiểu `use foo::std;`/`use crate::core;`/
//   grouped `use foo::{std};` (nhưng `use std;`/`use core;`/
//   `use ::std;`/`use {std, core};`/`use std::{self};` là hợp lệ),
//   khai báo `mod std`/`mod core` che đường dẫn dựng sẵn, định
//   nghĩa `macro_rules! include`/`include_str`/`include_bytes`
//   che macro dựng sẵn cùng tên, glob `pub use std::*;`) và mọi
//   invocation đường dẫn lạ kết thúc
//   bằng `include`/`include_str`/`include_bytes`
//   (`foo::include!`, `self::include!`, `a::std::include!`), kể
//   cả invocation nằm trong attribute kiểu
//   `#[doc = foo::include_str!("...")]`, đều fail-closed panic
//   bất kể gate/ngữ cảnh/file test, kể cả trong thân macro: chỉ
//   gọi trực tiếp `include!`/`std::include!`/`core::include!`
//   (tương tự `include_str!`/`include_bytes!`) để parser đăng
//   ký/xoá trắng đúng; invocation dựng sẵn trong attribute
//   (`#[doc = include_str!("...")]`) được xoá trắng đối số như
//   lời gọi thường. Khai báo
//   `mod` thường (kèm `#[path = "..."]` kể cả escape, `#[path]`
//   trên inline module, `name.rs`/`name/mod.rs`, module con của
//   file test) thì được phân giải theo từng cạnh nạp và loại
//   đúng: cùng một file nạp bằng nhiều cạnh (mod thường,
//   `#[path]`, `include!`, gốc `lib.rs`/`main.rs`/`src/bin/*.rs`/
//   `src/bin/*/main.rs`, hay `lib.rs`/`main.rs` làm submodule)
//   có ngữ cảnh thư mục module riêng cho từng cạnh, gate cũng
//   theo từng cạnh — `mod` con trong file nạp bằng
//   `#[path]`/`include!` phân giải theo thư mục chứa file đó,
//   `mod main;`/`mod lib;` phân giải theo thư mục stem, bin root
//   `src/bin/tool.rs` phân giải theo `src/bin/`. Nhưng khai báo
//   `mod` phía production (kể cả trong file mồ côi trong gốc quét)
//   mà không phân giải được vào tập quét — `#[path]` trỏ file
//   `.txt`/file ngoài gốc quét/đường dẫn tuyệt đối, hay `mod x;`
//   không có file ứng viên trong tập quét — là fail-closed panic
//   thay vì bỏ qua lặng lẽ, vì file đó vẫn được rustc biên dịch
//   mà literal trong đó không bị quét. Khai báo phía test/gated
//   không phân giải được thì bỏ qua (file ngoài tập quét không bị
//   quét nên không che mã mồ côi).
// - Như ghi ở đầu file: test này không chứng minh oracle ở
//   endpoint thật (G1) — status/thân/header/thứ tự xác thực/thời
//   gian phản hồi đồng nhất hay không vẫn là việc của wiring G1.

/// Sáu gốc `src` được quét literal production, gồm `runtime` (hiện
/// không có literal mã; thêm gốc để mã tương lai ở đó không drift).
const PRODUCTION_SCAN_CRATES: [&str; 6] =
    ["domain", "app", "proxy", "relay", "token-broker", "runtime"];

/// Ký tự có thuộc `Pattern_White_Space` của Rust không: đúng tập
/// rustc coi là khoảng trắng giữa các token (TAB/LF/VT/FF/CR/space,
/// NEL, LRM, RLM, LS, PS). Ký tự trắng Unicode khác (NBSP, EM
/// SPACE, ...) không phải khoảng trắng Rust — rustc báo lỗi token
/// lạ — nên parser không được bỏ qua chúng như khoảng trắng, và
/// ngược lại VT/NEL/LRM/RLM/LS/PS phải được bỏ qua như rustc, nếu
/// không gate/khai báo cách nhau bằng chúng sẽ bị parser đọc lệch
/// (gate không nhận ra, `mod` không đăng ký) và giấu drift.
fn is_rust_pattern_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\t' | '\n'
            | '\u{b}'
            | '\u{c}'
            | '\r'
            | ' '
            | '\u{85}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Độ dài byte của ký tự `Pattern_White_Space` tại `index` trong
/// nguồn UTF-8, 0 nếu tại đó không phải khoảng trắng Rust. VT
/// (0x0B) không thuộc `u8::is_ascii_whitespace` nên phải liệt kê
/// tường minh cùng các ký tự nhiều byte.
fn rust_whitespace_len(bytes: &[u8], index: usize) -> usize {
    if index >= bytes.len() {
        return 0;
    }
    match bytes.get(index) {
        Some(0x09 | 0x0a | 0x0b | 0x0c | 0x0d | 0x20) => 1,
        _ if bytes[index..].starts_with("\u{85}".as_bytes()) => 2,
        _ if bytes[index..].starts_with("\u{200e}".as_bytes())
            || bytes[index..].starts_with("\u{200f}".as_bytes())
            || bytes[index..].starts_with("\u{2028}".as_bytes())
            || bytes[index..].starts_with("\u{2029}".as_bytes()) =>
        {
            3
        }
        _ => 0,
    }
}

/// Bỏ qua khoảng trắng Rust (`Pattern_White_Space`) và comment
/// (dòng/block lồng nhau) từ `index`. Comment dòng kết thúc đúng
/// tại `\n` như rustc: LS/PS/NEL/VT trong comment dòng không kết
/// thúc comment.
fn skip_ws_comments(bytes: &[u8], mut index: usize) -> usize {
    loop {
        let whitespace_len = rust_whitespace_len(bytes, index);
        if whitespace_len > 0 {
            index += whitespace_len;
            continue;
        }
        if bytes[index..].starts_with(b"//") {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
        } else if bytes[index..].starts_with(b"/*") {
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
        } else {
            return index;
        }
    }
}

/// Xoá trắng BOM đầu file và dòng shebang nếu có, giữ nguyên
/// newline: rustc bỏ qua cả hai, nên token trong shebang (kiểu
/// `#!/usr/bin/env x "orphan.code" #[cfg(test)] mod checks;`)
/// không được đăng ký khai báo, không gate item kế tiếp và không
/// tính là literal production che mã mồ côi. Shebang chỉ là
/// `#!` ngay đầu file (sau BOM) mà token không phải khoảng
/// trắng/comment đầu tiên sau nó không phải `[`: `#! [...]`,
/// `#!\n[...]` hay `#! /*c*/ [...]` là inner attribute thật,
/// không xoá. Shebang kết thúc ở `\n` đầu tiên (hoặc hết file);
/// `#!` ở bất kỳ vị trí nào khác không phải shebang. BOM đứng
/// một mình trước inner attribute/code cũng bị xoá trắng để vị
/// trí đầu file/khối không lệch.
fn whiten_shebang_line(source: &str) -> String {
    let bom_len = if source.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let rest = &source[bom_len..];
    let shebang_len = if rest.starts_with("#!") {
        let after = skip_ws_comments(rest.as_bytes(), 2);
        if rest.as_bytes().get(after) == Some(&b'[') {
            0
        } else {
            rest.find('\n').unwrap_or(rest.len())
        }
    } else {
        0
    };
    let whiten_end = bom_len + shebang_len;
    if whiten_end == 0 {
        return source.to_owned();
    }
    let mut whitened = String::with_capacity(source.len());
    for ch in source[..whiten_end].chars() {
        whitened.push(if ch == '\n' { '\n' } else { ' ' });
    }
    whitened.push_str(&source[whiten_end..]);
    whitened
}

/// Đọc một định danh tại `index` (kể cả raw identifier `r#name`, trả
/// về không có tiền tố `r#`), kèm chỉ số ngay sau nó.
fn parse_ident(source: &str, index: usize) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    let start = if bytes[index..].starts_with(b"r#")
        && source[index + 2..]
            .chars()
            .next()
            .is_some_and(|ch| ch.is_alphabetic() || ch == '_')
    {
        index + 2
    } else {
        index
    };
    let mut cursor = start;
    for ch in source[start..].chars() {
        if ch.is_alphanumeric() || ch == '_' {
            cursor += ch.len_utf8();
        } else {
            break;
        }
    }
    if cursor == start
        || !source[start..]
            .chars()
            .next()
            .is_some_and(|ch| ch.is_alphabetic() || ch == '_')
    {
        return None;
    }
    Some((source[start..cursor].to_owned(), cursor))
}

/// Token của một vị từ `cfg(...)`: định danh, chuỗi kèm giá trị đã
/// giải escape (để atom `name = "value"` phân biệt theo đúng giá
/// trị, và không nhận nhầm `feature = "test"` là token `test`), dấu
/// câu.
enum CfgToken {
    Ident(String),
    Str(String),
    Punct(u8),
}

fn cfg_tokens(predicate: &str) -> Vec<CfgToken> {
    let bytes = predicate.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        index = skip_ws_comments(bytes, index);
        if index >= bytes.len() {
            break;
        }
        if let Some((content, after)) = consume_raw_string(bytes, index) {
            // Raw string giữ nguyên văn giá trị.
            let value = content
                .map(|(start, end)| predicate[start..end].to_owned())
                .unwrap_or_default();
            tokens.push(CfgToken::Str(value));
            index = after;
        } else if let Some((content, after)) = consume_quoted_string(bytes, index) {
            // String thường giải escape để `feature = "x"` và
            // `feature = "\x78"` là cùng một atom.
            let value = content
                .map(|(start, end)| unescape_string_literal(&predicate[start..end]))
                .unwrap_or_default();
            tokens.push(CfgToken::Str(value));
            index = after;
        } else if let Some((ident, after)) = parse_ident(predicate, index) {
            tokens.push(CfgToken::Ident(ident));
            index = after;
        } else {
            tokens.push(CfgToken::Punct(bytes[index]));
            index += 1;
        }
    }
    tokens
}

/// Một vị từ con có chứa token `test` ở vị trí dương không: `test`
/// trần dưới `any`/`all`/lồng nhau là dương, dưới `not` là âm
/// (`not(not(test))` lại dương), còn `feature = "test"` hay định
/// danh chứa `test` như `testing` thì không tính.
fn cfg_predicate_has_positive_test(tokens: &[CfgToken], pos: &mut usize, negated: bool) -> bool {
    let Some(CfgToken::Ident(name)) = tokens.get(*pos) else {
        *pos += 1;
        return false;
    };
    let name = name.clone();
    *pos += 1;
    match tokens.get(*pos) {
        Some(CfgToken::Punct(b'(')) => {
            *pos += 1;
            let inner_negated = if name == "not" { !negated } else { negated };
            let mut found = false;
            loop {
                match tokens.get(*pos) {
                    None => break,
                    Some(CfgToken::Punct(b')')) => {
                        *pos += 1;
                        break;
                    }
                    Some(CfgToken::Punct(b',')) => *pos += 1,
                    _ => {
                        // Không dừng sớm: phải tiêu thụ hết vị từ con
                        // để con trỏ token không lệch.
                        if cfg_predicate_has_positive_test(tokens, pos, inner_negated) {
                            found = true;
                        }
                    }
                }
            }
            found
        }
        Some(CfgToken::Punct(b'=')) => {
            *pos += 1;
            if matches!(tokens.get(*pos), Some(CfgToken::Str(_))) {
                *pos += 1;
            }
            false
        }
        _ => name == "test" && !negated,
    }
}

fn cfg_has_positive_test(predicate: &str) -> bool {
    let tokens = cfg_tokens(predicate);
    let mut pos = 0;
    cfg_predicate_has_positive_test(&tokens, &mut pos, false)
}

/// Atom của vị từ `cfg`: định danh trần (`test`, `unix`, ...) hoặc
/// cặp `name = "value"` (`feature = "x"`, `target_os = "linux"`).
/// Mỗi atom độc lập khi xét mọi phép gán: `feature = "x"` và
/// `feature = "y"` là hai atom khác nhau (cả hai có thể cùng đúng),
/// không suy loại trừ lẫn nhau giữa các giá trị của cùng một tên.
type CfgAtom = (String, Option<String>);

/// Cây vị từ `cfg` gồm `any`/`all`/`not` và atom; dạng khác
/// (hàm lạ, `not` không đúng một con, thiếu dấu phẩy, thừa token)
/// không phân tích được và coi như không suy được giá trị hằng.
/// Atom được intern thành chỉ số vào danh sách atom theo thứ tự
/// xuất hiện đầu tiên khi phân tích: phép gán là mảng theo chỉ số
/// thay vì map theo chuỗi, để xét hằng tới hết ngân sách tìm kiếm
/// vẫn nhanh (thứ tự nhánh và cách đếm ngân sách không đổi).
enum CfgExpr {
    Atom(usize),
    Any(Vec<CfgExpr>),
    All(Vec<CfgExpr>),
    Not(Box<CfgExpr>),
}

fn cfg_intern_atom(atoms: &mut Vec<CfgAtom>, atom: CfgAtom) -> usize {
    match atoms.iter().position(|known| *known == atom) {
        Some(index) => index,
        None => {
            atoms.push(atom);
            atoms.len() - 1
        }
    }
}

fn cfg_parse_expr(
    tokens: &[CfgToken],
    pos: &mut usize,
    atoms: &mut Vec<CfgAtom>,
) -> Option<CfgExpr> {
    let Some(CfgToken::Ident(name)) = tokens.get(*pos) else {
        return None;
    };
    let name = name.clone();
    *pos += 1;
    match tokens.get(*pos) {
        Some(CfgToken::Punct(b'(')) => {
            if !matches!(name.as_str(), "any" | "all" | "not") {
                return None;
            }
            *pos += 1;
            let mut children = Vec::new();
            loop {
                match tokens.get(*pos) {
                    Some(CfgToken::Punct(b')')) => {
                        *pos += 1;
                        break;
                    }
                    _ => {
                        children.push(cfg_parse_expr(tokens, pos, atoms)?);
                        match tokens.get(*pos) {
                            Some(CfgToken::Punct(b',')) => *pos += 1,
                            Some(CfgToken::Punct(b')')) => {}
                            _ => return None,
                        }
                    }
                }
            }
            match name.as_str() {
                "any" => Some(CfgExpr::Any(children)),
                "all" => Some(CfgExpr::All(children)),
                _ => {
                    let [only] = children.try_into().ok()?;
                    Some(CfgExpr::Not(Box::new(only)))
                }
            }
        }
        Some(CfgToken::Punct(b'=')) => {
            *pos += 1;
            let Some(CfgToken::Str(value)) = tokens.get(*pos) else {
                return None;
            };
            let value = value.clone();
            *pos += 1;
            Some(CfgExpr::Atom(cfg_intern_atom(atoms, (name, Some(value)))))
        }
        _ => Some(CfgExpr::Atom(cfg_intern_atom(atoms, (name, None)))),
    }
}

/// Giá trị ba trị của vị từ dưới một phép gán một phần: `Some` khi
/// các atom đã gán quyết định kết quả bất kể atom còn lại
/// (`any` có con đúng, `all` có con sai, `any()` sai, `all()`
/// đúng), `None` khi còn phụ thuộc atom chưa gán.
fn cfg_expr_partial_value(expr: &CfgExpr, assignment: &[Option<bool>]) -> Option<bool> {
    match expr {
        CfgExpr::Atom(atom) => assignment[*atom],
        CfgExpr::Any(children) => {
            let mut all_false = true;
            for child in children {
                match cfg_expr_partial_value(child, assignment) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => all_false = false,
                }
            }
            all_false.then_some(false)
        }
        CfgExpr::All(children) => {
            let mut all_true = true;
            for child in children {
                match cfg_expr_partial_value(child, assignment) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => all_true = false,
                }
            }
            all_true.then_some(true)
        }
        CfgExpr::Not(child) => cfg_expr_partial_value(child, assignment).map(|value| !value),
    }
}

/// Có phép gán atom nào làm vị từ bằng `target` không, xét mọi
/// phép gán với cắt tỉa ba trị (nhánh đã quyết định ngược `target`
/// không cần xét tiếp). `None` chỉ khi vượt ngân sách tìm kiếm:
/// người gọi phải fail-closed panic, không được coi như vị từ
/// không-hằng (không-hằng là đã tìm thấy cả phép gán đúng lẫn
/// phép gán sai trong ngân sách).
fn cfg_expr_can_be(
    expr: &CfgExpr,
    target: bool,
    assignment: &mut [Option<bool>],
    budget: &mut usize,
) -> Option<bool> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    match cfg_expr_partial_value(expr, assignment) {
        Some(value) => Some(value == target),
        None => {
            // Atom chưa gán đầu tiên theo thứ tự xuất hiện, nhánh
            // đúng trước nhánh sai: cùng thứ tự tìm kiếm như trước
            // khi intern atom, ngân sách đếm cùng số node.
            let atom = assignment.iter().position(Option::is_none)?;
            for value in [true, false] {
                assignment[atom] = Some(value);
                let result = cfg_expr_can_be(expr, target, assignment, budget);
                assignment[atom] = None;
                match result {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => return None,
                }
            }
            Some(false)
        }
    }
}

/// Giá trị hằng của một vị từ `cfg` khi xét mọi phép gán atom:
/// `Some(true)` nếu đúng ở mọi phép gán (hằng-đúng kiểu
/// `any(test, not(test))`, `any(feature = "x",
/// not(feature = "x"))`, `all()`), `Some(false)` nếu sai ở mọi
/// phép gán (hằng-sai kiểu `all(test, not(test))`,
/// `all(unix, not(unix))`, `any()`), `None` nếu đúng ở phép gán
/// này và sai ở phép gán khác (không-hằng thật), hoặc vị từ không
/// phân tích được. Vượt ngân sách tìm kiếm SAT thì fail-closed
/// panic, phân biệt với không-hằng: hết ngân sách nghĩa là chưa
/// biết hằng-đúng/hằng-sai/không-hằng, đoán theo token `test`
/// dương có thể gate mất production hằng-đúng (giấu mã chưa đăng
/// ký) hoặc quét hằng-sai như production (che mã mồ côi). Item
/// dưới vị từ hằng-sai không bao giờ tồn tại, kể cả khi chạy
/// test, nên literal trong đó không phải
/// bằng chứng production; item dưới vị từ hằng-đúng luôn tồn tại ở
/// production nên phải quét.
fn cfg_predicate_known_value(predicate: &str) -> Option<bool> {
    let tokens = cfg_tokens(predicate);
    let mut pos = 0;
    let mut atoms = Vec::new();
    let expr = cfg_parse_expr(&tokens, &mut pos, &mut atoms)?;
    if pos != tokens.len() {
        return None;
    }
    // Vị từ `cfg` thật trong code chỉ vài atom; ngân sách này thừa
    // cho mọi dạng hằng-đúng/hằng-sai có cấu trúc cắt tỉa được, và
    // chặn treo test trước vị từ chế tác khổng lồ. Hết ngân sách
    // là fail-closed panic, không trả `None` như không-hằng thật:
    // hai trạng thái đó phải phân biệt được ở người gọi.
    let mut budget = 262_144_usize;
    let mut assignment = vec![None; atoms.len()];
    let snippet: String = predicate.chars().take(80).collect();
    let mut search = |target: bool| {
        cfg_expr_can_be(&expr, target, &mut assignment, &mut budget).unwrap_or_else(|| {
            panic!(
                "vị từ cfg vượt ngân sách SAT xét giá trị hằng (fail-closed, \
                 không coi như không-hằng): đơn giản hóa vị từ cfg hoặc chuyển \
                 vào `mod tests`: {snippet:?}"
            )
        })
    };
    let can_be_true = search(true);
    let can_be_false = search(false);
    match (can_be_true, can_be_false) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

/// Item dưới vị từ này có bị loại khỏi quét production không.
/// Giá trị hằng xét mọi phép gán atom trước token `test` dương:
/// vị từ hằng-đúng kiểu `cfg(any(test, not(test)))` luôn biên dịch
/// ở production nên không gate (dù chứa `test` dương), vị từ
/// hằng-sai kiểu `cfg(all(test, not(test)))` hay
/// `cfg(all(unix, not(unix)))` không bao giờ biên dịch nên gate.
/// Chỉ khi vị từ không hằng mới giữ policy cũ: xét `test` dương
/// (phía test, hoặc mơ hồ `any(test, feature = "...")`).
fn cfg_is_gated(predicate: &str) -> bool {
    match cfg_predicate_known_value(predicate) {
        Some(true) => false,
        Some(false) => true,
        None => cfg_has_positive_test(predicate),
    }
}

/// Giải escape nội dung string literal thường (`#[path = "..."]`,
/// giá trị atom `name = "value"` của `cfg`): `\\`, `\"`, `\xNN`,
/// `\u{...}`, nối dòng `\\<newline>`, ... thành giá trị thật
/// rustc dùng; escape lạ/không hợp lệ thì fail-closed panic thay vì
/// phân giải sai file/atom rồi quét nhầm file test như production.
/// Raw string không qua hàm này.
fn unescape_string_literal(content: &str) -> String {
    let mut unescaped = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            unescaped.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => unescaped.push('\\'),
            Some('"') => unescaped.push('"'),
            Some('\'') => unescaped.push('\''),
            Some('n') => unescaped.push('\n'),
            Some('r') => unescaped.push('\r'),
            Some('t') => unescaped.push('\t'),
            Some('0') => unescaped.push('\0'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                let value = u32::from_str_radix(&hex, 16)
                    .ok()
                    .filter(|value| hex.len() == 2 && *value <= 0x7f)
                    .unwrap_or_else(|| {
                        panic!("string literal chứa escape \\x không hợp lệ: {content:?}")
                    });
                unescaped.push(char::from_u32(value).expect("\\xNN ASCII là char hợp lệ"));
            }
            Some('u') => {
                assert_eq!(
                    chars.next(),
                    Some('{'),
                    "string literal chứa escape \\u không hợp lệ: {content:?}"
                );
                let mut hex = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some('_') => {}
                        Some(digit) if digit.is_ascii_hexdigit() => hex.push(digit),
                        _ => panic!(
                            "string literal chứa escape \\u{{...}} không hợp lệ: {content:?}"
                        ),
                    }
                }
                let value = u32::from_str_radix(&hex, 16)
                    .ok()
                    .filter(|_| !hex.is_empty() && hex.len() <= 6)
                    .unwrap_or_else(|| {
                        panic!("string literal chứa escape \\u{{...}} không hợp lệ: {content:?}")
                    });
                unescaped.push(char::from_u32(value).unwrap_or_else(|| {
                    panic!("string literal chứa escape \\u{{...}} không phải char: {content:?}")
                }));
            }
            // Nối dòng đúng ngữ pháp rustc: `\` ngay trước `\n` hoặc
            // `\r\n` bỏ qua newline đó và khoảng trắng đầu dòng
            // tiếp theo, nhưng chỉ space/tab/`\r`/`\n` mới bị bỏ.
            // Ký tự `Pattern_White_Space` khác (VT/FF/NEL/LRM/RLM/
            // LS/PS) và ký tự trắng Unicode khác (NBSP/...) ở đầu
            // dòng tiếp theo được rustc giữ nguyên trong giá trị
            // chuỗi (kèm cảnh báo), nên parser cũng phải giữ —
            // bỏ chúng sẽ phân giải sai file `#[path]`/`include!`.
            // `\` kèm space/tab/VT/... trước newline là escape
            // không hợp lệ ở rustc: rơi xuống nhánh panic dưới.
            Some('\n') => {
                while matches!(chars.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                    chars.next();
                }
            }
            Some('\r') => {
                assert_eq!(
                    chars.next(),
                    Some('\n'),
                    "string literal chứa escape khoảng trắng không hợp lệ: {content:?}"
                );
                while matches!(chars.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                    chars.next();
                }
            }
            other => panic!("string literal chứa escape không hỗ trợ {other:?}: {content:?}"),
        }
    }
    unescaped
}

/// Một attribute `#[...]`/`#![...]` đã phân tích: chỉ số ngay sau
/// `]`, có phải `cfg` gate khỏi production không (`test` dương hoặc
/// hằng-sai kiểu `cfg(any())`), là inner attribute (`#![...]`) hay
/// không, và giá trị `#[path = "..."]` đã giải escape nếu có.
struct ParsedAttribute {
    end: usize,
    gated: bool,
    inner: bool,
    path: Option<String>,
    /// Span của string literal giá trị `#[path = "..."]` (gồm tiền
    /// tố raw/dấu nháy), để `production_source` xoá trắng đối số
    /// đường dẫn: `"checks.rs"` là đường dẫn file, không phải
    /// literal mã công khai production.
    path_value_span: Option<(usize, usize)>,
}

/// Bỏ qua một cặp ngoặc cân bằng mở tại `index` (`(`, `[` hoặc `{`),
/// tôn trọng chuỗi/char/comment; trả chỉ số ngay sau ngoặc đóng.
fn skip_balanced(source: &str, index: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0_usize;
    let mut cursor = index;
    while cursor < bytes.len() {
        let skipped = skip_ws_comments(bytes, cursor);
        if skipped != cursor {
            cursor = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, cursor).or_else(|| consume_quoted_string(bytes, cursor))
        {
            cursor = after;
        } else if bytes[cursor] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, cursor)
        {
            cursor = after;
        } else {
            match bytes[cursor] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(cursor + 1);
                    }
                }
                _ => {}
            }
            cursor += 1;
        }
    }
    None
}

/// `cfg_attr(vị từ, attr, ...)` có áp attribute `cfg(...)` hoặc
/// `cfg_attr(...)` không: xét đầu mỗi attribute được áp (sau dấu
/// phẩy cấp cao nhất đầu tiên, từng attribute cách nhau bởi dấu
/// phẩy cấp cao nhất), gồm tiền tố `::` và raw identifier
/// (`r#cfg`/`r#cfg_attr` đã được [`cfg_tokens`] bỏ tiền tố `r#`).
/// `cfg_attr` lồng nhau bị bắt ngay ở lớp ngoài vì attribute được
/// áp là chính `cfg_attr`, bất kể lớp trong áp gì. Attribute khác
/// chứa token `cfg` trong đối số của nó (kiểu `doc(cfg(...))`)
/// không phải áp `cfg` nên không tính; đường dẫn nhiều đoạn kiểu
/// `foo::cfg` là attribute proc-macro, không phải `cfg` dựng sẵn.
fn cfg_attr_applies_cfg(tokens: &[CfgToken]) -> bool {
    // Dấu phẩy cấp cao nhất đầu tiên tách vị từ khỏi các attribute
    // được áp; dấu phẩy trong `any(...)`/`all(...)`/chuỗi không tính.
    let mut depth = 0_usize;
    let mut applied_start = None;
    for (index, token) in tokens.iter().enumerate() {
        match token {
            CfgToken::Punct(b'(' | b'[' | b'{') => depth += 1,
            CfgToken::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
            CfgToken::Punct(b',') if depth == 0 => {
                applied_start = Some(index + 1);
                break;
            }
            _ => {}
        }
    }
    let Some(mut index) = applied_start else {
        return false;
    };
    while index < tokens.len() {
        // Đầu một attribute được áp: bỏ tiền tố `::` nếu có, rồi
        // định danh đầu tiên là tên attribute.
        let mut head = index;
        if matches!(tokens.get(head), Some(CfgToken::Punct(b':')))
            && matches!(tokens.get(head + 1), Some(CfgToken::Punct(b':')))
        {
            head += 2;
        }
        if let Some(CfgToken::Ident(name)) = tokens.get(head) {
            // `foo::cfg`/`::foo::cfg` là đường dẫn nhiều đoạn, không
            // phải attribute dựng sẵn một đoạn `cfg`/`cfg_attr`.
            let multi_segment = matches!(tokens.get(head + 1), Some(CfgToken::Punct(b':')))
                && matches!(tokens.get(head + 2), Some(CfgToken::Punct(b':')));
            if !multi_segment && matches!(name.as_str(), "cfg" | "cfg_attr") {
                return true;
            }
        }
        // Sang attribute được áp kế tiếp: dấu phẩy cấp cao nhất.
        depth = 0;
        while index < tokens.len() {
            match &tokens[index] {
                CfgToken::Punct(b'(' | b'[' | b'{') => depth += 1,
                CfgToken::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                CfgToken::Punct(b',') if depth == 0 => {
                    index += 1;
                    break;
                }
                _ => {}
            }
            index += 1;
        }
    }
    false
}

/// Phân tích attribute bắt đầu tại `index` (byte `#`): nhận
/// khoảng trắng/comment tùy ý giữa các token, đường dẫn
/// `cfg`/`path` (kể cả tiền tố `::`), vị từ `cfg(...)` lồng nhau.
/// `cfg_attr` áp `path`/`cfg`/`cfg_attr` là fail-closed panic bất
/// kể inner/outer hay gate bao quanh (hàm này được gọi cả khi quét
/// span bị gate để tìm `macro_rules!`).
fn parse_attribute(source: &str, index: usize) -> Option<ParsedAttribute> {
    let bytes = source.as_bytes();
    debug_assert_eq!(bytes[index], b'#');
    let mut cursor = skip_ws_comments(bytes, index + 1);
    let inner = bytes.get(cursor) == Some(&b'!');
    if inner {
        cursor = skip_ws_comments(bytes, cursor + 1);
    }
    if bytes.get(cursor) != Some(&b'[') {
        return None;
    }
    let bracket = cursor;
    cursor = skip_ws_comments(bytes, cursor + 1);
    if bytes[cursor..].starts_with(b"::") {
        cursor = skip_ws_comments(bytes, cursor + 2);
    }
    let (head, after_head) = parse_ident(source, cursor)?;
    cursor = skip_ws_comments(bytes, after_head);
    // Đường dẫn nhiều đoạn (`foo::cfg`) không phải attribute cfg/path
    // của Rust: chỉ nhận đúng một đoạn.
    let single_segment = !bytes[cursor..].starts_with(b"::");
    if single_segment && head == "cfg" && bytes.get(cursor) == Some(&b'(') {
        let after_paren = skip_balanced(source, cursor)?;
        let predicate = &source[cursor + 1..after_paren - 1];
        let gated = cfg_is_gated(predicate);
        let close = skip_ws_comments(bytes, after_paren);
        if bytes.get(close) != Some(&b']') {
            return None;
        }
        return Some(ParsedAttribute {
            end: close + 1,
            gated,
            inner,
            path: None,
            path_value_span: None,
        });
    }
    if single_segment && head == "path" && bytes.get(cursor) == Some(&b'=') {
        let value_start = skip_ws_comments(bytes, cursor + 1);
        // `#[path]` chỉ nhận string literal thường/raw: byte/C
        // string là lỗi biên dịch ở rustc, fail-closed thay vì đoán.
        assert!(
            !matches!(bytes.get(value_start), Some(b'b' | b'c')),
            "#[path] phải là string literal thường hoặc raw, không phải byte/C string"
        );
        let raw = consume_raw_string(bytes, value_start);
        let (content, after_value) = raw.or_else(|| consume_quoted_string(bytes, value_start))?;
        let (start, end) = content?;
        let close = skip_ws_comments(bytes, after_value);
        if bytes.get(close) != Some(&b']') {
            return None;
        }
        // Raw string giữ nguyên văn; string thường phải giải escape
        // (`\u{63}`, `\\`, `\x63`, nối dòng) mới khớp file thật.
        let path = if raw.is_some() {
            source[start..end].to_owned()
        } else {
            unescape_string_literal(&source[start..end])
        };
        return Some(ParsedAttribute {
            end: close + 1,
            gated: false,
            inner,
            path: Some(path),
            path_value_span: Some((value_start, after_value)),
        });
    }
    if single_segment && head == "cfg_attr" && bytes.get(cursor) == Some(&b'(') {
        // Đường dẫn module phụ thuộc cfg không phân giải tĩnh được:
        // fail-closed thay vì quét nhầm file test như production.
        // Áp `cfg(...)`/`cfg_attr(...)` cũng vậy, kể cả lồng nhau,
        // inner attribute, raw identifier hay tiền tố `::`: gate
        // hiệu lực phụ thuộc hai lớp vị từ (kiểu
        // `cfg_attr(not(test), cfg(any()))` chỉ tồn tại phía test,
        // `cfg_attr(all(), cfg(test))` cũng vậy) mà parser không
        // suy tĩnh, bỏ qua sẽ quét literal phía test như production
        // hoặc gate mất production.
        let after_paren = skip_balanced(source, cursor)?;
        let tokens = cfg_tokens(&source[cursor + 1..after_paren - 1]);
        let has_path_attr = tokens.windows(2).any(|pair| {
            matches!(&pair[0], CfgToken::Ident(name) if name == "path")
                && matches!(pair[1], CfgToken::Punct(b'='))
        });
        assert!(
            !has_path_attr,
            "#[cfg_attr(..., path = \"...\")] không được parser drift hỗ trợ: dùng #[path] thường"
        );
        assert!(
            !cfg_attr_applies_cfg(&tokens),
            "#[cfg_attr(..., cfg(...)/cfg_attr(...))] không được parser drift hỗ trợ: \
             dùng #[cfg(...)] trực tiếp hoặc chuyển vào `mod tests`"
        );
    }
    // Attribute khác (`allow`, `derive`, `cfg_attr`, ...): bỏ qua cả
    // cặp ngoặc vuông, không coi là test-gate — `cfg_attr(test, ...)`
    // chỉ gắn thêm attribute khi test, item vẫn là production.
    Some(ParsedAttribute {
        end: skip_balanced(source, bracket)?,
        gated: false,
        inner,
        path: None,
        path_value_span: None,
    })
}

/// Fail-closed cho construct bị gate mà parser drift không suy chắc
/// span: chỉ item đơn giản trong whitelist mới được bỏ span, còn
/// lại (match arm/guard, `let`/`for`/statement, field/variant/
/// param, closure param, pattern/toán tử, turbofish statement,
/// block/biểu thức bị gate, ...) phải chuyển vào `mod tests` thay
/// vì parser đoán span rồi giấu drift (bỏ thừa production hoặc để
/// literal phía test rò thành bằng chứng production).
fn gated_construct_panic(source: &str, start: usize) -> ! {
    let snippet: String = source[start..]
        .lines()
        .next()
        .unwrap_or("")
        .trim_matches(is_rust_pattern_whitespace)
        .chars()
        .take(80)
        .collect();
    panic!(
        "construct bị gate cfg(test)/hằng-sai không phải item đơn giản được parser drift hỗ trợ \
         (chỉ mod/const/static/fn/impl/struct/enum/trait/type/use/macro_rules/macro invocation): \
         chuyển vào `mod tests` (#[cfg(test)] mod tests {{ ... }}) thay vì gate construct này: {snippet:?}"
    )
}

/// Định danh tại vị trí token tiếp theo từ `index` (qua khoảng
/// trắng/comment), kèm chỉ số ngay sau nó.
fn ident_at(source: &str, index: usize) -> Option<(String, usize)> {
    let start = skip_ws_comments(source.as_bytes(), index);
    parse_ident(source, start)
}

/// Byte tại vị trí token tiếp theo từ `index` (qua khoảng
/// trắng/comment).
fn byte_at(source: &str, index: usize) -> Option<u8> {
    let start = skip_ws_comments(source.as_bytes(), index);
    source.as_bytes().get(start).copied()
}

/// Macro invocation tại `index` (`name!{...}`, `a::b!(...)`,
/// `::a![...]`): trả `(chỉ số ngoặc mở thân, chỉ số ngay sau thân)`
/// nếu đúng dạng đường dẫn + `!` + delimiter cân bằng. Đường dẫn
/// không có `!` (biểu thức/turbofish `foo::<T>()`, `foo::bar != x`)
/// không phải invocation.
fn macro_invocation_at(source: &str, index: usize) -> Option<(usize, usize)> {
    let bytes = source.as_bytes();
    let mut cursor = skip_ws_comments(bytes, index);
    if bytes[cursor..].starts_with(b"::") {
        cursor = skip_ws_comments(bytes, cursor + 2);
    }
    loop {
        let (_, after_ident) = parse_ident(source, cursor)?;
        cursor = skip_ws_comments(bytes, after_ident);
        if bytes[cursor..].starts_with(b"::") {
            let next = skip_ws_comments(bytes, cursor + 2);
            if parse_ident(source, next).is_some() {
                cursor = next;
                continue;
            }
            return None;
        }
        break;
    }
    if bytes.get(cursor) != Some(&b'!') {
        return None;
    }
    let open = skip_ws_comments(bytes, cursor + 1);
    if !matches!(bytes.get(open), Some(b'(' | b'[' | b'{')) {
        return None;
    }
    let end = skip_balanced(source, open)?;
    Some((open, end))
}

/// Các đoạn đường dẫn của macro invocation tại `index`
/// (`a::b!{...}` → `["a", "b"]`, tiền tố `::` bị bỏ), `None` nếu
/// tại đó không phải macro invocation.
fn macro_invocation_segments(source: &str, index: usize) -> Option<Vec<String>> {
    let bytes = source.as_bytes();
    let mut cursor = skip_ws_comments(bytes, index);
    if bytes[cursor..].starts_with(b"::") {
        cursor = skip_ws_comments(bytes, cursor + 2);
    }
    let mut segments = Vec::new();
    loop {
        let (segment, after_ident) = parse_ident(source, cursor)?;
        segments.push(segment);
        cursor = skip_ws_comments(bytes, after_ident);
        if bytes[cursor..].starts_with(b"::") {
            let next = skip_ws_comments(bytes, cursor + 2);
            if parse_ident(source, next).is_some() {
                cursor = next;
                continue;
            }
            return None;
        }
        break;
    }
    (bytes.get(cursor) == Some(&b'!')).then_some(segments)
}

/// Macro invocation tại `index` có phải `include!` dựng sẵn của
/// Rust không (`include!`/`std::include!`/`core::include!`, kể cả
/// tiền tố `::` và khoảng trắng/comment `Pattern_White_Space` giữa
/// các token). Macro tên `include` ở đường dẫn khác
/// (`foo::include!`, `crate::include!`, `a::std::include!`) có
/// thể là re-export/alias của `include!` dựng sẵn nên bị
/// [`assert_no_include_alias_anywhere`] fail-closed panic, không
/// đăng ký file theo đối số của nó.
fn is_builtin_include_invocation(source: &str, index: usize) -> bool {
    macro_invocation_segments(source, index).is_some_and(|segments| {
        matches!(
            segments
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice(),
            ["include"] | ["std", "include"] | ["core", "include"]
        )
    })
}

/// Macro invocation tại `index` có phải macro dựng sẵn nhận đối số
/// đường dẫn file không (`include!`/`include_str!`/
/// `include_bytes!`, kể cả tiền tố `std::`/`core::`/`::`): đối số
/// của chúng là đường dẫn (kiểu `"notes.txt"`), không phải literal
/// mã công khai, nên `production_source` xoá trắng đối số. Chỉ
/// `include!` mới nạp code vào biên dịch nên mới đăng ký/panic
/// theo tập quét; `include_str!`/`include_bytes!` chỉ nạp dữ liệu.
fn is_builtin_path_macro_invocation(source: &str, index: usize) -> bool {
    macro_invocation_segments(source, index).is_some_and(|segments| {
        matches!(
            segments
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice(),
            ["include" | "include_str" | "include_bytes"]
                | ["std", "include" | "include_str" | "include_bytes"]
                | ["core", "include" | "include_str" | "include_bytes"]
        )
    })
}

/// Token thô cho quét alias `include` toàn file: định danh (raw
/// identifier đã bỏ `r#`), `::`, `!`, `;`, dấu phẩy (tách mục cây
/// `use` grouped), ngoặc nhọn, `*`, và mọi token khác gộp thành
/// `Other` (chuỗi/char/attribute cũng là `Other` để cắt đường dẫn;
/// invocation `include*` bên trong attribute được
/// [`attribute_include_argument_spans`] quét riêng vì đối số của
/// nó vẫn là literal trong nguồn). Comment/khoảng trắng bị bỏ.
#[derive(Clone, PartialEq, Eq)]
enum AliasToken {
    Ident(String),
    ColonColon,
    Bang,
    Semi,
    Comma,
    OpenBrace,
    CloseBrace,
    Star,
    /// `>` đóng turbofish/generic trong đường dẫn macro lạ
    /// (`foo::<T>::include_str!`): đoạn trước `::` không phải
    /// định danh nhưng đường dẫn vẫn không phải dựng sẵn.
    Gt,
    Other,
}

fn alias_tokens(source: &str) -> Vec<AliasToken> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let skipped = skip_ws_comments(bytes, index);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            tokens.push(AliasToken::Other);
            index = after;
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            tokens.push(AliasToken::Other);
            index = after;
            continue;
        }
        if bytes[index] == b'#'
            && let Some(attribute) = parse_attribute(source, index)
        {
            tokens.push(AliasToken::Other);
            index = attribute.end;
            continue;
        }
        if bytes[index..].starts_with(b"::") {
            tokens.push(AliasToken::ColonColon);
            index += 2;
            continue;
        }
        if let Some((ident, after_ident)) = parse_ident(source, index) {
            tokens.push(AliasToken::Ident(ident));
            index = after_ident;
            continue;
        }
        tokens.push(match bytes[index] {
            b'!' => AliasToken::Bang,
            b';' => AliasToken::Semi,
            b',' => AliasToken::Comma,
            b'{' => AliasToken::OpenBrace,
            b'}' => AliasToken::CloseBrace,
            b'*' => AliasToken::Star,
            b'>' => AliasToken::Gt,
            _ => AliasToken::Other,
        });
        index += source[index..].chars().next().map_or(1, char::len_utf8);
    }
    tokens
}

/// Quét invocation `include`/`include_str`/`include_bytes` bên
/// trong một attribute `start..end` (kể cả lồng trong đối số của
/// macro/attribute khác, `cfg_attr(...)` áp `doc = ...`, inner
/// attribute): invocation đường dẫn lạ (`foo::include_str!`,
/// `crate::include!`, `a::std::include_bytes!`, turbofish
/// `foo::<T>::include_str!`) là fail-closed panic như lời gọi
/// thường, vì attribute không được bỏ qua khi quét alias; trả
/// span đối số (phần trong delimiter) của mọi invocation dựng sẵn
/// (`include_str!`/`std::include_str!`/`core::include_bytes!`/
/// `::std::include!`, ...) để `production_source` xoá trắng đối
/// số đường dẫn — `#[doc = include_str!("prod.code")]` không được
/// trích `"prod.code"` như literal mã production che mã mồ côi.
/// Token trong comment/chuỗi/char literal không tính; định danh
/// `include_str` không kèm `!` không phải invocation.
fn attribute_include_argument_spans(source: &str, start: usize, end: usize) -> Vec<(usize, usize)> {
    let bytes = source.as_bytes();
    // Token thô kèm vị trí byte kết thúc (để tìm delimiter sau
    // `!`): chuỗi/char là `Other` cắt đường dẫn như `alias_tokens`.
    let mut tokens: Vec<(AliasToken, usize)> = Vec::new();
    let mut index = start;
    while index < end {
        let skipped = skip_ws_comments(bytes, index).min(end);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            index = after.min(end);
            tokens.push((AliasToken::Other, index));
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            index = after.min(end);
            tokens.push((AliasToken::Other, index));
            continue;
        }
        if bytes[index..].starts_with(b"::") {
            index += 2;
            tokens.push((AliasToken::ColonColon, index));
            continue;
        }
        if let Some((ident, after_ident)) = parse_ident(source, index) {
            index = after_ident.min(end);
            tokens.push((AliasToken::Ident(ident), index));
            continue;
        }
        let token = match bytes[index] {
            b'!' => AliasToken::Bang,
            b'>' => AliasToken::Gt,
            _ => AliasToken::Other,
        };
        index += source[index..].chars().next().map_or(1, char::len_utf8);
        tokens.push((token, index.min(end)));
    }
    let ident_at_token = |index: usize| match tokens.get(index) {
        Some((AliasToken::Ident(name), _)) => Some(name.as_str()),
        _ => None,
    };
    let mut spans = Vec::new();
    for index in 0..tokens.len() {
        let Some(name) = ident_at_token(index) else {
            continue;
        };
        if !matches!(name, "include" | "include_str" | "include_bytes")
            || !matches!(tokens.get(index + 1), Some((AliasToken::Bang, _)))
        {
            continue;
        }
        let mut segments = vec![name];
        let mut cursor = index;
        while cursor >= 2 && matches!(tokens.get(cursor - 1), Some((AliasToken::ColonColon, _))) {
            if let Some(segment) = ident_at_token(cursor - 2) {
                segments.push(segment);
            } else if matches!(tokens.get(cursor - 2), Some((AliasToken::Gt, _))) {
                // `foo::<T>::include_str!`: đường dẫn generic
                // không phải dựng sẵn dù đoạn trước `::` là `>`.
                segments.push("<generic>");
            } else {
                break;
            }
            cursor -= 2;
        }
        segments.reverse();
        assert!(
            matches!(segments.as_slice(), [_] | ["std" | "core", _]),
            "alias include qua đường dẫn macro lạ `{}` trong attribute không được parser \
             drift phân giải bất kể gate: gọi trực tiếp include!/std::include!/core::include! \
             (tương tự include_str!/include_bytes!) thay vì re-export/rename",
            segments.join("::")
        );
        // Đối số dựng sẵn: phần trong delimiter ngay sau `!` là
        // đường dẫn file, xoá trắng như lời gọi thường.
        let bang_end = tokens[index + 1].1;
        let open = skip_ws_comments(bytes, bang_end);
        if open < end
            && matches!(bytes.get(open), Some(b'(' | b'[' | b'{'))
            && let Some(delimiter_end) = skip_balanced(source, open)
            && delimiter_end <= end
        {
            spans.push((open + 1, delimiter_end - 1));
        }
    }
    spans
}

/// Mọi attribute trong file (bất kể gate/ngữ cảnh gated/thân
/// macro/file test) đều bị quét invocation `include*` bên trong:
/// đường dẫn lạ panic ngay cả khi attribute nằm trong span bị
/// gate mà vòng quét production sẽ bỏ qua.
fn assert_no_strange_include_invocation_in_attributes(source: &str) {
    let bytes = source.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let skipped = skip_ws_comments(bytes, index);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            index = after;
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            index = after;
            continue;
        }
        if bytes[index] == b'#'
            && let Some(attribute) = parse_attribute(source, index)
        {
            let _ = attribute_include_argument_spans(source, index, attribute.end);
            index = attribute.end;
            continue;
        }
        if let Some((_, after_ident)) = parse_ident(source, index) {
            index = after_ident;
            continue;
        }
        index += source[index..].chars().next().map_or(1, char::len_utf8);
    }
}

/// Literal nguyên vẹn dạng mã trong bất kỳ attribute nào là
/// fail-closed panic bất kể gate/ngữ cảnh gated/thân macro/file
/// test tách riêng, inner hay outer: `#[doc = "orphan.code"]`,
/// `#![doc = "orphan.code"]`,
/// `#[cfg_attr(test, doc = "orphan.code")]`,
/// `#[cfg(feature = "orphan.code")]`,
/// `#[deprecated(note = "orphan.code")]`,
/// `#[export_name = "orphan.code"]`,
/// `#[link(name = "orphan.code")]`,
/// `#[target_feature(enable = "orphan.code")]` hay attribute lạ
/// đều không phải nơi phát hành mã công khai — để literal ở đó
/// được trích như bằng chứng production sẽ che mã mồ côi khi
/// literal thật trong code bị xoá/đổi tên. Chỉ hai span đã được
/// `production_source` xoá trắng là ngoại lệ: giá trị
/// `#[path = "..."]` và đối số của invocation
/// `include!`/`include_str!`/`include_bytes!` dựng sẵn trong
/// attribute (`#[doc = include_str!("...")]`), vì đó là đường
/// dẫn file. Raw/byte/C string nguyên vẹn dạng mã cũng panic,
/// string thường chứa escape giải ra đúng dạng mã
/// (`"orphan\u{2e}code"`) cũng vậy; literal trong
/// comment/char literal bên trong attribute, doc comment và
/// dòng shebang không tính.
fn assert_no_public_code_literal_in_attributes(source: &str) {
    let whitened = whiten_shebang_line(source);
    let source = whitened.as_str();
    let bytes = source.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let skipped = skip_ws_comments(bytes, index);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            index = after;
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            index = after;
            continue;
        }
        if bytes[index] == b'#'
            && let Some(attribute) = parse_attribute(source, index)
        {
            let mut allowed_spans: Vec<(usize, usize)> =
                attribute_include_argument_spans(source, index, attribute.end);
            if let Some(span) = attribute.path_value_span {
                allowed_spans.push(span);
            }
            let mut cursor = index;
            while cursor < attribute.end {
                let skipped = skip_ws_comments(bytes, cursor).min(attribute.end);
                if skipped != cursor {
                    cursor = skipped;
                    continue;
                }
                let raw = consume_raw_string(bytes, cursor);
                if let Some((content, after)) = raw.or_else(|| consume_quoted_string(bytes, cursor))
                {
                    if let Some((start, end)) = content
                        && !allowed_spans.iter().any(|(span_start, span_end)| {
                            *span_start <= cursor && after <= *span_end
                        })
                    {
                        let literal = &source[start..end];
                        // String thường (không tiền tố byte/C, không
                        // raw) giải escape trước khi xét dạng mã:
                        // `"orphan\u{2e}code"` là cùng một giá trị
                        // với `"orphan.code"`.
                        let value =
                            if raw.is_none() && bytes[cursor] == b'"' && literal.contains('\\') {
                                unescape_string_literal(literal)
                            } else {
                                literal.to_owned()
                            };
                        assert!(
                            !is_public_code_literal(&value),
                            "literal dạng mã {value:?} trong attribute không được parser \
                             drift hỗ trợ bất kể gate: attribute không phát hành mã công \
                             khai, để literal ở đó sẽ che mã mồ côi; chỉ span \
                             #[path = \"...\"] và đối số include!/include_str!/\
                             include_bytes! dựng sẵn trong attribute mới được xoá trắng"
                        );
                    }
                    cursor = after.min(attribute.end);
                    continue;
                }
                if bytes[cursor] == b'\''
                    && let Some(after) = consume_char_literal(source, bytes, cursor)
                {
                    cursor = after.min(attribute.end);
                    continue;
                }
                cursor += source[cursor..].chars().next().map_or(1, char::len_utf8);
            }
            index = attribute.end;
            continue;
        }
        if let Some((_, after_ident)) = parse_ident(source, index) {
            index = after_ident;
            continue;
        }
        index += source[index..].chars().next().map_or(1, char::len_utf8);
    }
}

/// Cây `use` (phần sau token `use`, không gồm `;`) có nhập tên
/// cuối `std`/`core` từ một đường dẫn khác đường dẫn dựng sẵn
/// không: `use foo::std;`, `use crate::core;`,
/// `use foo::{std, bar};`, `use foo::bar::{core};`,
/// `use foo::std::{self};`, `use self::{std};` đều gắn tên
/// `std`/`core` trong phạm vi hiện tại vào module lạ, nên
/// `std::include!`/`core::include_str!` sau đó không còn là
/// macro dựng sẵn mà parser vẫn đăng ký/xoá trắng như dựng sẵn.
/// Ngược lại `use std;`, `use core;`, `use ::std;`,
/// `use {std, core};`, `use std::{self};`,
/// `use core::{self, fmt};` nhập đúng crate dựng sẵn nên hợp lệ,
/// và nhập tên cuối khác (`use foo::std::collections;`) không
/// gắn tên `std`/`core` nên cũng không panic ở đây (rename thành
/// `std`/`core`, rename/glob chính đoạn `std`/`core` kiểu
/// `use foo::std as bar;`/`use foo::std::*;` đã bị vòng quét
/// phẳng trong [`assert_no_include_alias_anywhere`] chặn).
/// Attribute trên mục grouped (`use foo::{#[cfg(test)] std};`)
/// là token `Other` đứng đầu mục và bị bỏ qua khi phân giải.
/// Glob (`use foo::*;`) không gắn tên tĩnh nào nên không xét ở
/// đây, như glob module con đã được chấp nhận từ trước.
fn assert_use_tree_does_not_import_std_or_core_from_other_path(
    tree: &[AliasToken],
    prefix: &[String],
) {
    // Tách các mục ở dấu phẩy cấp ngoài cùng của cây/mục grouped.
    let mut start = 0_usize;
    let mut depth = 0_usize;
    for end in 0..=tree.len() {
        if end == tree.len() || (depth == 0 && tree[end] == AliasToken::Comma) {
            assert_use_item_does_not_import_std_or_core_from_other_path(&tree[start..end], prefix);
            start = end + 1;
            continue;
        }
        match tree[end] {
            AliasToken::OpenBrace => depth += 1,
            AliasToken::CloseBrace => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
}

/// Một mục của cây `use` (đường dẫn trần, `path as alias`,
/// `path::{...}`, `path::*`, kèm attribute đứng đầu nếu có) với
/// tiền tố đường dẫn của mục grouped bao quanh: panic nếu mục
/// gắn tên `std`/`core` vào đường dẫn không phải đúng
/// `std`/`core` dựng sẵn. Xem
/// [`assert_use_tree_does_not_import_std_or_core_from_other_path`].
fn assert_use_item_does_not_import_std_or_core_from_other_path(
    item: &[AliasToken],
    prefix: &[String],
) {
    // Attribute trên mục grouped là một token `Other` duy nhất.
    let mut pos = 0_usize;
    while item.get(pos) == Some(&AliasToken::Other) {
        pos += 1;
    }
    if pos >= item.len() {
        return;
    }
    // Mục grouped trần `{std, core}` (cấp gốc của `use {std};`).
    if item[pos] == AliasToken::OpenBrace {
        let inner_end = item
            .iter()
            .rposition(|token| *token == AliasToken::CloseBrace)
            .unwrap_or(item.len());
        if inner_end > pos {
            assert_use_tree_does_not_import_std_or_core_from_other_path(
                &item[pos + 1..inner_end],
                prefix,
            );
        }
        return;
    }
    // Tiền tố `::` tuyệt đối: đường dẫn tính từ gốc crate, không
    // cộng tiền tố grouped bao quanh.
    let absolute = item.get(pos) == Some(&AliasToken::ColonColon);
    if absolute {
        pos += 1;
        if item.get(pos) == Some(&AliasToken::OpenBrace) {
            let inner_end = item
                .iter()
                .rposition(|token| *token == AliasToken::CloseBrace)
                .unwrap_or(item.len());
            if inner_end > pos {
                assert_use_tree_does_not_import_std_or_core_from_other_path(
                    &item[pos + 1..inner_end],
                    &[],
                );
            }
            return;
        }
    }
    let mut segments: Vec<String> = Vec::new();
    loop {
        let Some(AliasToken::Ident(segment)) = item.get(pos) else {
            return;
        };
        segments.push(segment.clone());
        pos += 1;
        if item.get(pos) != Some(&AliasToken::ColonColon) {
            break;
        }
        match item.get(pos + 1) {
            Some(AliasToken::OpenBrace) => {
                // `path::{...}`: tiền tố của các mục con là toàn
                // bộ đường dẫn tới đây.
                let mut group_prefix: Vec<String> = if absolute {
                    Vec::new()
                } else {
                    prefix.to_vec()
                };
                group_prefix.extend(segments);
                let inner_end = item
                    .iter()
                    .rposition(|token| *token == AliasToken::CloseBrace)
                    .unwrap_or(item.len());
                if inner_end > pos + 1 {
                    assert_use_tree_does_not_import_std_or_core_from_other_path(
                        &item[pos + 2..inner_end],
                        &group_prefix,
                    );
                }
                return;
            }
            // Glob không gắn tên tĩnh `std`/`core`.
            Some(AliasToken::Star) => return,
            // `pos` đang ở `::`, đoạn kế tiếp ngay sau nó.
            Some(AliasToken::Ident(_)) => pos += 1,
            _ => return,
        }
    }
    // `path as alias`: tên gắn là alias, không phải tên cuối của
    // đường dẫn; alias `std`/`core` đã panic ở vòng quét phẳng.
    if matches!(item.get(pos), Some(AliasToken::Ident(word)) if word == "as") {
        return;
    }
    let mut full_path: Vec<String> = if absolute {
        Vec::new()
    } else {
        prefix.to_vec()
    };
    full_path.extend(segments);
    // `...::{self}`/`path::self` gắn tên của chính đường dẫn cha.
    if full_path.last().map(String::as_str) == Some("self") {
        full_path.pop();
    }
    let Some(binding) = full_path.last() else {
        return;
    };
    assert!(
        !matches!(binding.as_str(), "std" | "core") || full_path.len() == 1,
        "alias include qua use nhập tên cuối `{binding}` từ đường dẫn khác `{}` không được \
         parser drift phân giải bất kể gate: không che đường dẫn dựng sẵn \
         std::include!/core::include! (tương tự include_str!/include_bytes!); \
         chỉ `use std;`/`use core;` nhập đúng crate dựng sẵn mới hợp lệ",
        full_path.join("::")
    );
}

/// Alias `include`/`include_str`/`include_bytes` qua
/// `use`/re-export/rename là fail-closed panic bất kể gate, ngữ
/// cảnh gated, thân macro hay file test tách riêng: parser chỉ
/// đăng ký/xoá trắng lời gọi trực tiếp dựng sẵn
/// (`include!`/`std::include!`/`core::include!` và tương tự
/// `include_str!`/`include_bytes!`), nên mọi đường vòng đều có
/// thể nạp file/đọc dữ liệu mà tập quét không thấy, hoặc để đối
/// số đường dẫn kiểu `"prod.code"` bị trích như literal mã che
/// mã mồ côi. Bắt mọi dạng:
/// - cây `use` chứa đoạn/đích rename `include`/`include_str`/
///   `include_bytes` (`use std::include as inc;`,
///   `pub use std::include;`, grouped `use std::{include as
///   inc};`, raw `r#include`, rename ngược `use foo::bar as
///   include;`, re-export chuỗi qua module trung gian — mắt xích
///   đầu tiên chứa `include` đã panic);
/// - rename/glob crate `std`/`core` (`use std as foo;`,
///   `use std::{self as foo};`, `pub use std::*;`,
///   `extern crate core as c;`) mở đường `foo::include!`;
/// - rename thành `std`/`core` (`use foo as std;`,
///   `use crate::evil as core;`, grouped `use foo::{bar as std};`,
///   `extern crate foo as std;`) che chính đường dẫn dựng sẵn:
///   `std::include_str!("prod.code")` khi đó không còn là macro
///   dựng sẵn mà parser vẫn xoá trắng/đăng ký như dựng sẵn;
/// - nhập tên cuối `std`/`core` từ đường dẫn khác không cần
///   rename (`use foo::std;`, `use crate::core;`,
///   `use self::{std};`, grouped/nested `use foo::{bar::core};`,
///   `use foo::std::{self};`) cũng che đường dẫn dựng sẵn như
///   trên; chỉ `use std;`/`use core;` (kể cả `use ::std;`,
///   `use {std, core};`, `use std::{self};`) nhập đúng crate
///   dựng sẵn mới hợp lệ;
/// - khai báo `mod std`/`mod core` (inline hay file con, mọi
///   visibility/raw identifier) che đường dẫn dựng sẵn trong
///   phạm vi module đó;
/// - định nghĩa `macro_rules! include`/`include_str`/
///   `include_bytes` (kể cả raw identifier, `#[macro_export]`,
///   lồng trong thân macro/macro invocation) che macro dựng sẵn
///   cùng tên: lời gọi `include!("gen.rs")` sau đó không còn nạp
///   file mà parser vẫn đăng ký, `include_str!("prod.code")`
///   không còn là đường dẫn mà parser vẫn xoá trắng;
/// - invocation đường dẫn lạ kết thúc bằng
///   `include`/`include_str`/`include_bytes` (`crate::include!`,
///   `self::include!`, `super::include!`, `foo::include!`,
///   `a::std::include!`, `foo::include_str!`), kể cả nằm trong
///   attribute (`#[doc = foo::include_str!("...")]`).
///
/// Token trong comment/chuỗi/char literal không tính;
/// trường/param tên `include`/`std` và `use` thường (kể cả rename
/// kiểu `use std::collections::HashMap as Map;`) không panic.
fn assert_no_include_alias_anywhere(source: &str) {
    // Dòng shebang bị rustc bỏ qua: token `use`/`include` giả
    // trong đó không phải alias thật.
    let whitened = whiten_shebang_line(source);
    let source = whitened.as_str();
    // Attribute bị `alias_tokens` gộp thành `Other`: quét riêng
    // invocation `include*` bên trong mọi attribute.
    assert_no_strange_include_invocation_in_attributes(source);
    let tokens = alias_tokens(source);
    let ident_at_token = |index: usize| match tokens.get(index) {
        Some(AliasToken::Ident(name)) => Some(name.as_str()),
        _ => None,
    };
    let is_include_name = |name: &str| matches!(name, "include" | "include_str" | "include_bytes");
    for index in 0..tokens.len() {
        let Some(name) = ident_at_token(index) else {
            continue;
        };
        // Invocation đường dẫn lạ kết thúc bằng include*.
        if is_include_name(name) && tokens.get(index + 1) == Some(&AliasToken::Bang) {
            let mut segments = vec![name];
            let mut cursor = index;
            while cursor >= 2 && tokens.get(cursor - 1) == Some(&AliasToken::ColonColon) {
                if let Some(segment) = ident_at_token(cursor - 2) {
                    segments.push(segment);
                } else if tokens.get(cursor - 2) == Some(&AliasToken::Gt) {
                    segments.push("<generic>");
                } else {
                    break;
                }
                cursor -= 2;
            }
            segments.reverse();
            assert!(
                matches!(segments.as_slice(), [_] | ["std" | "core", _]),
                "alias include qua đường dẫn macro lạ `{}` không được parser drift phân giải \
                 bất kể gate: gọi trực tiếp include!/std::include!/core::include! \
                 (tương tự include_str!/include_bytes!) thay vì re-export/rename",
                segments.join("::")
            );
        }
        // `extern crate std/core as <tên>;` và rename thành
        // `extern crate <crate> as std/core;` (che đường dẫn
        // dựng sẵn) đều panic.
        if name == "extern"
            && ident_at_token(index + 1) == Some("crate")
            && ident_at_token(index + 3) == Some("as")
            && (matches!(ident_at_token(index + 2), Some("std" | "core"))
                || matches!(ident_at_token(index + 4), Some("std" | "core")))
        {
            panic!(
                "alias include qua rename crate `extern crate {} as {}` không được parser \
                 drift phân giải bất kể gate: gọi trực tiếp std::include!/core::include!",
                ident_at_token(index + 2).unwrap_or(""),
                ident_at_token(index + 4).unwrap_or("")
            );
        }
        // Định nghĩa `macro_rules! include`/`include_str`/
        // `include_bytes` che macro dựng sẵn cùng tên bất kể
        // gate/ngữ cảnh/thân macro bao quanh: quét token toàn
        // file nên định nghĩa bị gate, trong `mod tests`, trong
        // thân `macro_rules!` khác hay macro invocation đều bị
        // bắt; mẫu trong comment/chuỗi/char/attribute không tính
        // vì `alias_tokens` đã gộp/bỏ chúng.
        if name == "macro_rules"
            && tokens.get(index + 1) == Some(&AliasToken::Bang)
            && matches!(
                ident_at_token(index + 2),
                Some("include" | "include_str" | "include_bytes")
            )
        {
            panic!(
                "alias include qua định nghĩa macro_rules! tên `{}` không được parser drift \
                 phân giải bất kể gate: không che macro dựng sẵn \
                 include!/include_str!/include_bytes!",
                ident_at_token(index + 2).unwrap_or("")
            );
        }
        // Khai báo `mod std`/`mod core` che đường dẫn dựng sẵn
        // bất kể gate/ngữ cảnh: token `mod` kèm ngay tên
        // `std`/`core` (raw identifier đã bỏ `r#`); dạng đường
        // dẫn `::mod::std` không khớp vì giữa `mod` và `std` là
        // `::`, trường/pattern `r#mod: std` cũng không khớp vì
        // giữa hai tên là dấu hai chấm đơn.
        if name == "mod" && matches!(ident_at_token(index + 1), Some("std" | "core")) {
            panic!(
                "alias include qua khai báo `mod {}` không được parser drift phân giải bất kể \
                 gate: không che đường dẫn dựng sẵn std::include!/core::include! \
                 (tương tự include_str!/include_bytes!)",
                ident_at_token(index + 1).unwrap_or("")
            );
        }
        // Cây `use ...;` (không phải đoạn đường dẫn `foo::use`).
        if name != "use" || (index > 0 && tokens.get(index - 1) == Some(&AliasToken::ColonColon)) {
            continue;
        }
        let mut depth = 0_usize;
        let mut end = index + 1;
        while end < tokens.len() {
            match tokens[end] {
                AliasToken::OpenBrace => depth += 1,
                AliasToken::CloseBrace => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                AliasToken::Semi if depth == 0 => break,
                _ => {}
            }
            end += 1;
        }
        let tree = &tokens[index + 1..end];
        let tree_ident = |offset: usize| match tree.get(offset) {
            Some(AliasToken::Ident(segment)) => Some(segment.as_str()),
            _ => None,
        };
        for offset in 0..tree.len() {
            let Some(segment) = tree_ident(offset) else {
                continue;
            };
            assert!(
                !is_include_name(segment),
                "alias include qua use/re-export rename không được parser drift phân giải \
                 bất kể gate: gọi trực tiếp include!/std::include!/core::include! \
                 (tương tự include_str!/include_bytes!) thay vì use/re-export/rename"
            );
            // Rename thành `std`/`core` ở bất kỳ vị trí nào trong
            // cây `use` (kể cả grouped/nested/root) che đường dẫn
            // dựng sẵn `std::include!`/`core::include_str!`.
            assert!(
                !(segment == "as" && matches!(tree_ident(offset + 1), Some("std" | "core"))),
                "alias include qua rename thành `{}` trong use/re-export không được parser \
                 drift phân giải bất kể gate: không che đường dẫn dựng sẵn \
                 std::include!/core::include! (tương tự include_str!/include_bytes!)",
                tree_ident(offset + 1).unwrap_or("")
            );
            if matches!(segment, "std" | "core") {
                let renamed_crate = tree_ident(offset + 1) == Some("as")
                    || (tree.get(offset + 1) == Some(&AliasToken::ColonColon)
                        && tree_ident(offset + 2) == Some("self")
                        && tree_ident(offset + 3) == Some("as"));
                let glob_crate = tree.get(offset + 1) == Some(&AliasToken::ColonColon)
                    && (tree.get(offset + 2) == Some(&AliasToken::Star)
                        || (tree.get(offset + 2) == Some(&AliasToken::OpenBrace)
                            && tree.get(offset + 3) == Some(&AliasToken::Star)));
                assert!(
                    !renamed_crate && !glob_crate,
                    "alias include qua rename/glob crate `{segment}` trong use/re-export \
                     không được parser drift phân giải bất kể gate: gọi trực tiếp \
                     std::include!/core::include!"
                );
            }
        }
        // Nhập tên cuối `std`/`core` từ đường dẫn khác (không
        // rename) cũng che đường dẫn dựng sẵn; `use std;`/
        // `use core;` nhập đúng crate dựng sẵn thì hợp lệ.
        assert_use_tree_does_not_import_std_or_core_from_other_path(tree, &[]);
    }
}

/// Đường dẫn tĩnh của `include!(...)` có thân delimiter
/// `open..end`: đúng một string literal thường/raw (kèm dấu phẩy
/// cuối tùy chọn), giải escape như `#[path]`. Đối số khác
/// (`concat!`/`env!`/biến/byte/C string/nhiều đối số) trả `None`:
/// phía production là fail-closed panic vì file nạp vào không
/// phân giải tĩnh được vào tập quét.
fn include_argument_path(source: &str, open: usize, end: usize) -> Option<String> {
    let bytes = source.as_bytes();
    let value_start = skip_ws_comments(bytes, open + 1);
    // Byte/C string không phải đường dẫn `include!` hợp lệ ở rustc.
    if matches!(bytes.get(value_start), Some(b'b' | b'c')) {
        return None;
    }
    let raw = consume_raw_string(bytes, value_start);
    let (content, after_value) = raw.or_else(|| consume_quoted_string(bytes, value_start))?;
    let (start, content_end) = content?;
    let mut cursor = skip_ws_comments(bytes, after_value);
    if bytes.get(cursor) == Some(&b',') {
        cursor = skip_ws_comments(bytes, cursor + 1);
    }
    if cursor != end - 1 {
        return None;
    }
    Some(if raw.is_some() {
        source[start..content_end].to_owned()
    } else {
        unescape_string_literal(&source[start..content_end])
    })
}

/// Thân định nghĩa `macro_rules!` tại `index` (chỉ số của token
/// `macro_rules`): trả `(chỉ số ngoặc mở thân, chỉ số ngay sau
/// thân)` nếu đúng dạng `macro_rules! <tên> <delimiter cân bằng>`.
fn macro_rules_body_at(source: &str, index: usize) -> Option<(usize, usize)> {
    let bytes = source.as_bytes();
    let (head, after_head) = parse_ident(source, index)?;
    if head != "macro_rules" {
        return None;
    }
    let bang = skip_ws_comments(bytes, after_head);
    if bytes.get(bang) != Some(&b'!') {
        return None;
    }
    let (_, after_name) = ident_at(source, bang + 1)?;
    let open = skip_ws_comments(bytes, after_name);
    if !matches!(bytes.get(open), Some(b'(' | b'[' | b'{')) {
        return None;
    }
    let end = skip_balanced(source, open)?;
    Some((open, end))
}

/// Thân `macro_rules!` chứa token `mod` (bất kể token kế tiếp, trừ
/// dạng đường dẫn `::mod::`) hoặc token invocation
/// `include!`/`include_str!`/`include_bytes!` là fail-closed
/// panic bất kể gate: định nghĩa macro là template parser không
/// phân giải được (đối số đường dẫn có thể đến từ metavariable ở
/// điểm expand, literal ở điểm gọi bị trích như mã production),
/// kể cả khi định nghĩa nằm dưới `cfg(test)`/hằng-sai, trong
/// `mod tests`/khối inner-gate/item bị gate, hay trong file test
/// tách riêng — không được giấu khai báo module/file nạp vào
/// trong đó rồi trông cậy gate để loại file con.
fn assert_macro_rules_has_no_mod_or_include(source: &str, open: usize, end: usize) {
    assert!(
        !macro_body_has_mod_decl(source, open, end),
        "token `mod` trong macro_rules! không được parser drift phân giải bất kể gate \
         (bất kể token kế tiếp, trừ ::mod::): khai báo mod thường ngoài macro"
    );
    assert!(
        !macro_body_has_include_path_macro(source, open, end),
        "token `include!`/`include_str!`/`include_bytes!` trong macro_rules! không được \
         parser drift phân giải bất kể gate: gọi include!/include_str!/include_bytes! \
         thường ngoài macro để đăng ký/xoá trắng đúng"
    );
}

/// Quét toàn file tìm mọi định nghĩa `macro_rules!` chứa token
/// `mod`/`include*` và panic bất kể gate/ngữ cảnh gated bao quanh:
/// span bị gate bao quanh (`mod tests`, khối inner-gate, item bị
/// gate) bị bỏ khỏi phần production nên vòng quét chính không tới
/// được định nghĩa bên trong, nhưng miễn trừ phía test không còn
/// nữa. Token trong comment/chuỗi/char literal/attribute không
/// tính.
fn assert_no_macro_rules_mod_or_include_anywhere(source: &str) {
    let whitened = whiten_shebang_line(source);
    let source = whitened.as_str();
    let bytes = source.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let skipped = skip_ws_comments(bytes, index);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            index = after;
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            index = after;
            continue;
        }
        if bytes[index] == b'#'
            && let Some(attribute) = parse_attribute(source, index)
        {
            index = attribute.end;
            continue;
        }
        if let Some((ident, after_ident)) = parse_ident(source, index) {
            if ident == "macro_rules"
                && let Some((open, end)) = macro_rules_body_at(source, index)
            {
                assert_macro_rules_has_no_mod_or_include(source, open, end);
            }
            index = after_ident;
            continue;
        }
        index += source[index..].chars().next().map_or(1, char::len_utf8);
    }
}

/// Chỉ số ngay sau một item bị gate kết thúc bằng khối/macro
/// delimiter tại `end`: nuốt một `;` ngay sau nếu có (câu rỗng),
/// nhưng token tiếp nối biểu thức/danh sách (`,`/`.`/`?`/toán tử/
/// `else`/`as`/`where`/`in`) nghĩa là construct bị gate không phải
/// item độc lập có span chắc chắn nên fail-closed panic.
fn after_gated_block_end(source: &str, end: usize, item_start: usize) -> usize {
    let bytes = source.as_bytes();
    let next = skip_ws_comments(bytes, end);
    match bytes.get(next) {
        Some(b';') => next + 1,
        Some(
            b',' | b'.' | b'?' | b'+' | b'-' | b'*' | b'/' | b'%' | b'=' | b'<' | b'>' | b'&'
            | b'|' | b'^' | b'!',
        ) => gated_construct_panic(source, item_start),
        Some(b':') if !bytes[next..].starts_with(b"::") => {
            gated_construct_panic(source, item_start)
        }
        _ => {
            if ident_at(source, next)
                .is_some_and(|(word, _)| matches!(word.as_str(), "else" | "as" | "where" | "in"))
            {
                gated_construct_panic(source, item_start);
            }
            end
        }
    }
}

/// Chỉ số ngay sau một macro invocation bị gate kết thúc tại `end`.
/// Ngoài các continuation mà [`after_gated_block_end`] đã chặn,
/// `(` (call kết quả macro), `[` (index kết quả macro) hoặc guard
/// `if` của match arm ngay sau delimiter cũng là continuation của
/// cùng biểu thức/arm: invocation không phải item độc lập có span
/// chắc chắn nên fail-closed panic thay vì bỏ đúng thân macro rồi
/// quét phần continuation/guard/thân arm như production độc lập.
/// Chỉ áp cho macro invocation: sau item khối bị gate
/// (`fn`/`mod`/...), `(`/`[`/`if` mở đầu câu biểu thức production
/// kế tiếp là hợp lệ và vẫn được quét; gated macro invocation
/// muốn đứng trước câu `if` độc lập thì kết thúc bằng `;`.
fn after_gated_macro_invocation_end(source: &str, end: usize, item_start: usize) -> usize {
    let next = skip_ws_comments(source.as_bytes(), end);
    if matches!(source.as_bytes().get(next), Some(b'(' | b'[')) {
        gated_construct_panic(source, item_start);
    }
    if ident_at(source, next).is_some_and(|(word, _)| word == "if") {
        gated_construct_panic(source, item_start);
    }
    after_gated_block_end(source, end, item_start)
}

/// Span của item bị gate kết thúc bằng `;` ở độ sâu ngoặc 0
/// (`const`/`static`/`type`/`use`): thân khởi tạo/kiểu/use-tree
/// chứa ngoặc cân bằng, closure, match/if block, turbofish, tuple
/// type đều nằm trong span tới `;` đầu tiên ở độ sâu 0. Ngoặc đóng
/// của khối bao quanh xuất hiện trước `;` là span mơ hồ: panic.
fn gated_semi_item_end(source: &str, start: usize, item_start: usize) -> usize {
    let bytes = source.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut index = start;
    while index < bytes.len() {
        let skipped = skip_ws_comments(bytes, index);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            index = after;
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            index = after;
            continue;
        }
        if bytes[index] == b'#'
            && let Some(attribute) = parse_attribute(source, index)
        {
            index = attribute.end;
            continue;
        }
        if let Some((_, after_ident)) = parse_ident(source, index) {
            index = after_ident;
            continue;
        }
        match bytes[index] {
            b'(' | b'[' | b'{' => stack.push(bytes[index]),
            b')' | b']' | b'}' => {
                let Some(open) = stack.pop() else {
                    gated_construct_panic(source, item_start);
                };
                if !matches!(
                    (open, bytes[index]),
                    (b'(', b')') | (b'[', b']') | (b'{', b'}')
                ) {
                    gated_construct_panic(source, item_start);
                }
            }
            b';' if stack.is_empty() => return index + 1,
            _ => {}
        }
        index += source[index..].chars().next().map_or(1, char::len_utf8);
    }
    gated_construct_panic(source, item_start)
}

/// Span của item bị gate có thân khối (`mod`/`fn`/`struct`/`enum`/
/// `trait`/`impl`): quét header tới `{` thân ở độ sâu ngoặc 0 và
/// ngoài generics (`<...>`), rồi bỏ khối cân bằng. `{` trong
/// generics là const-generic brace (`Foo<{ N }>`) nên bỏ cân bằng
/// rồi quét tiếp header; `{` trong params/kiểu mảng nằm ở độ sâu
/// ngoặc > 0. `;` ở độ sâu 0 kết thúc item khai báo (`mod x;`,
/// `fn` trong trait, unit/tuple struct) khi `allow_semi`. Token mơ
/// hồ trong header (`=>`, `|` closure/or-pattern, `=` ngoài
/// generics/where, `!{` macro delimiter/kiểu never, `>` không khớp
/// generics) là fail-closed panic thay vì đoán đâu là thân item.
fn gated_block_item_end(source: &str, start: usize, item_start: usize, allow_semi: bool) -> usize {
    let bytes = source.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut angle_depth = 0_usize;
    let mut seen_where = false;
    let mut index = start;
    while index < bytes.len() {
        let skipped = skip_ws_comments(bytes, index);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            index = after;
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            index = after;
            continue;
        }
        if bytes[index] == b'#'
            && let Some(attribute) = parse_attribute(source, index)
        {
            index = attribute.end;
            continue;
        }
        if let Some((ident, after_ident)) = parse_ident(source, index) {
            if ident == "where" && stack.is_empty() {
                seen_where = true;
            }
            index = after_ident;
            continue;
        }
        match bytes[index] {
            b'(' | b'[' => stack.push(bytes[index]),
            b')' | b']' => {
                let Some(open) = stack.pop() else {
                    gated_construct_panic(source, item_start);
                };
                if !matches!((open, bytes[index]), (b'(', b')') | (b'[', b']')) {
                    gated_construct_panic(source, item_start);
                }
            }
            b'{' if stack.is_empty() && angle_depth == 0 => {
                let Some(end) = skip_balanced(source, index) else {
                    gated_construct_panic(source, item_start);
                };
                return after_gated_block_end(source, end, item_start);
            }
            b'{' if stack.is_empty() => {
                // Const-generic brace trong `<...>`: bỏ cân bằng,
                // thân item vẫn ở phía sau.
                let Some(end) = skip_balanced(source, index) else {
                    gated_construct_panic(source, item_start);
                };
                index = end;
                continue;
            }
            b'{' => stack.push(b'{'),
            b'}' => {
                if stack.pop() != Some(b'{') {
                    gated_construct_panic(source, item_start);
                }
            }
            b';' if stack.is_empty() => {
                if allow_semi && angle_depth == 0 {
                    return index + 1;
                }
                gated_construct_panic(source, item_start);
            }
            b'<' if stack.is_empty() => angle_depth += 1,
            b'>' if stack.is_empty() => {
                let Some(depth) = angle_depth.checked_sub(1) else {
                    gated_construct_panic(source, item_start);
                };
                angle_depth = depth;
            }
            b'-' if stack.is_empty() && bytes.get(index + 1) == Some(&b'>') => {
                // Mũi tên kiểu trả về `->`, không đóng generics.
                index += 2;
                continue;
            }
            b'=' if stack.is_empty() => {
                if bytes.get(index + 1) == Some(&b'>') || (angle_depth == 0 && !seen_where) {
                    gated_construct_panic(source, item_start);
                }
            }
            b'|' if stack.is_empty() => gated_construct_panic(source, item_start),
            b'!' if stack.is_empty() && byte_at(source, index + 1) == Some(b'{') => {
                gated_construct_panic(source, item_start);
            }
            _ => {}
        }
        index += source[index..].chars().next().map_or(1, char::len_utf8);
    }
    gated_construct_panic(source, item_start)
}

/// Chỉ số ngay sau span của construct bắt đầu tại `start` (sau
/// chuỗi attribute gate), chỉ khi đó là item đơn giản trong
/// whitelist với span chắc chắn: `mod`/`const`/`static`/`fn`/
/// `impl`/`struct`/`enum`/`trait`/`type`/`use`/`macro_rules!`/
/// macro invocation, kèm qualifier `pub`/`async`/`unsafe`/
/// `const fn`/`extern "C" fn`/`default`/`crate`. Mọi construct bị
/// gate khác (match arm/guard, `let`/`for`/statement, field/
/// variant/param, closure param, pattern/toán tử, turbofish
/// statement, block/biểu thức, `union`/`extern` block, ...) đều
/// fail-closed panic yêu cầu chuyển vào `mod tests`, thay vì đoán
/// span; macro invocation bị gate có continuation `(`/`[`/guard
/// `if` ngay sau delimiter cũng panic như vậy. Production nằm sau
/// item đơn giản bị gate vẫn được quét tiếp vì span kết thúc đúng
/// tại `;`/khối cân bằng của item.
fn gated_item_end(source: &str, start: usize) -> usize {
    let bytes = source.as_bytes();
    let item_start = skip_ws_comments(bytes, start);
    let mut index = item_start;
    loop {
        index = skip_ws_comments(bytes, index);
        if bytes.get(index) == Some(&b'#')
            && let Some(attribute) = parse_attribute(source, index)
        {
            index = attribute.end;
            continue;
        }
        if bytes[index..].starts_with(b"::") {
            return match macro_invocation_at(source, index) {
                Some((_, end)) => after_gated_macro_invocation_end(source, end, item_start),
                None => gated_construct_panic(source, item_start),
            };
        }
        let Some((head, after_head)) = parse_ident(source, index) else {
            gated_construct_panic(source, item_start);
        };
        match head.as_str() {
            "pub" => {
                index = skip_ws_comments(bytes, after_head);
                if bytes.get(index) == Some(&b'(') {
                    let Some(end) = skip_balanced(source, index) else {
                        gated_construct_panic(source, item_start);
                    };
                    index = end;
                }
            }
            "crate" if !bytes[skip_ws_comments(bytes, after_head)..].starts_with(b"::") => {
                // Visibility `crate fn`/`crate mod`/..., không phải
                // đường dẫn `crate::...` (invocation xử lý ở nhánh
                // mặc định, biểu thức thì panic ở đó).
                match ident_at(source, after_head) {
                    Some((next, _))
                        if matches!(
                            next.as_str(),
                            "mod"
                                | "const"
                                | "static"
                                | "fn"
                                | "impl"
                                | "struct"
                                | "enum"
                                | "trait"
                                | "type"
                                | "use"
                                | "async"
                                | "unsafe"
                                | "extern"
                                | "default"
                        ) =>
                    {
                        index = after_head;
                    }
                    _ => gated_construct_panic(source, item_start),
                }
            }
            "async" => match ident_at(source, after_head) {
                Some((next, _)) if matches!(next.as_str(), "fn" | "unsafe") => {
                    index = after_head;
                }
                _ => gated_construct_panic(source, item_start),
            },
            "unsafe" => match ident_at(source, after_head) {
                Some((next, _)) if matches!(next.as_str(), "fn" | "impl" | "trait" | "extern") => {
                    index = after_head;
                }
                _ => gated_construct_panic(source, item_start),
            },
            "default" | "final" => match ident_at(source, after_head) {
                Some((next, _)) if matches!(next.as_str(), "fn" | "type" | "const" | "unsafe") => {
                    index = after_head;
                }
                _ => gated_construct_panic(source, item_start),
            },
            "gen" => match ident_at(source, after_head) {
                Some((next, _)) if next == "fn" => index = after_head,
                _ => gated_construct_panic(source, item_start),
            },
            "extern" => {
                let mut cursor = skip_ws_comments(bytes, after_head);
                if let Some((_, after_string)) = consume_raw_string(bytes, cursor)
                    .or_else(|| consume_quoted_string(bytes, cursor))
                {
                    cursor = after_string;
                }
                match ident_at(source, cursor) {
                    Some((next, _)) if matches!(next.as_str(), "fn" | "static") => {
                        index = cursor;
                    }
                    _ => gated_construct_panic(source, item_start),
                }
            }
            "const" => match ident_at(source, after_head) {
                Some((next, _)) if matches!(next.as_str(), "fn" | "async" | "unsafe") => {
                    index = after_head;
                }
                Some((_, after_name)) => {
                    if byte_at(source, after_name) != Some(b':') {
                        gated_construct_panic(source, item_start);
                    }
                    return gated_semi_item_end(source, after_head, item_start);
                }
                None => gated_construct_panic(source, item_start),
            },
            "static" => {
                let Some((name, after_name)) = ident_at(source, after_head) else {
                    gated_construct_panic(source, item_start);
                };
                let after_name = if name == "mut" {
                    match ident_at(source, after_name) {
                        Some((_, after)) => after,
                        None => gated_construct_panic(source, item_start),
                    }
                } else {
                    after_name
                };
                if byte_at(source, after_name) != Some(b':') {
                    gated_construct_panic(source, item_start);
                }
                return gated_semi_item_end(source, after_head, item_start);
            }
            "type" => {
                let Some((_, after_name)) = ident_at(source, after_head) else {
                    gated_construct_panic(source, item_start);
                };
                let next_ok =
                    matches!(byte_at(source, after_name), Some(b'<' | b'=' | b';' | b':'))
                        || ident_at(source, after_name).is_some_and(|(next, _)| next == "where");
                if !next_ok {
                    gated_construct_panic(source, item_start);
                }
                return gated_semi_item_end(source, after_head, item_start);
            }
            "use" => {
                let next_ok = ident_at(source, after_head).is_some()
                    || matches!(byte_at(source, after_head), Some(b':' | b'{'));
                if !next_ok {
                    gated_construct_panic(source, item_start);
                }
                return gated_semi_item_end(source, after_head, item_start);
            }
            "mod" => {
                let Some((_, after_name)) = ident_at(source, after_head) else {
                    gated_construct_panic(source, item_start);
                };
                if !matches!(byte_at(source, after_name), Some(b';' | b'{')) {
                    gated_construct_panic(source, item_start);
                }
                return gated_block_item_end(source, after_head, item_start, true);
            }
            "fn" => {
                let Some((_, after_name)) = ident_at(source, after_head) else {
                    gated_construct_panic(source, item_start);
                };
                if !matches!(byte_at(source, after_name), Some(b'<' | b'(')) {
                    gated_construct_panic(source, item_start);
                }
                return gated_block_item_end(source, after_head, item_start, true);
            }
            "struct" => {
                let Some((_, after_name)) = ident_at(source, after_head) else {
                    gated_construct_panic(source, item_start);
                };
                let next_ok =
                    matches!(byte_at(source, after_name), Some(b'<' | b'(' | b'{' | b';'))
                        || ident_at(source, after_name).is_some_and(|(next, _)| next == "where");
                if !next_ok {
                    gated_construct_panic(source, item_start);
                }
                return gated_block_item_end(source, after_head, item_start, true);
            }
            "enum" => {
                let Some((_, after_name)) = ident_at(source, after_head) else {
                    gated_construct_panic(source, item_start);
                };
                let next_ok = matches!(byte_at(source, after_name), Some(b'<' | b'{'))
                    || ident_at(source, after_name).is_some_and(|(next, _)| next == "where");
                if !next_ok {
                    gated_construct_panic(source, item_start);
                }
                return gated_block_item_end(source, after_head, item_start, false);
            }
            "trait" => {
                let Some((_, after_name)) = ident_at(source, after_head) else {
                    gated_construct_panic(source, item_start);
                };
                let next_ok = matches!(byte_at(source, after_name), Some(b'<' | b':' | b'{'))
                    || ident_at(source, after_name).is_some_and(|(next, _)| next == "where");
                if !next_ok {
                    gated_construct_panic(source, item_start);
                }
                return gated_block_item_end(source, after_head, item_start, false);
            }
            "impl" => {
                if matches!(byte_at(source, after_head), Some(b';' | b'{' | b'}') | None) {
                    gated_construct_panic(source, item_start);
                }
                return gated_block_item_end(source, after_head, item_start, false);
            }
            "macro_rules" => {
                let Some((open, end)) = macro_rules_body_at(source, index) else {
                    gated_construct_panic(source, item_start);
                };
                // Chứa `mod` thì panic bất kể gate của chính định
                // nghĩa này, không bỏ span như item bị gate thường.
                assert_macro_rules_has_no_mod_or_include(source, open, end);
                return after_gated_block_end(source, end, item_start);
            }
            _ => {
                return match macro_invocation_at(source, index) {
                    Some((_, end)) => after_gated_macro_invocation_end(source, end, item_start),
                    None => gated_construct_panic(source, item_start),
                };
            }
        }
    }
}

/// Chỉ số của ngoặc `}` đóng khối bao quanh tại độ sâu
/// `brace_depth` (giữ lại ngoặc đó), hoặc hết file nếu ở cấp file:
/// span bị inner attribute gate (`#![cfg(test)]` trong inline
/// module/file test tách riêng) kéo dài tới hết khối chứa nó.
fn enclosing_block_end(source: &str, start: usize, brace_depth: usize) -> usize {
    if brace_depth == 0 {
        return source.len();
    }
    let bytes = source.as_bytes();
    let mut depth = brace_depth;
    let mut index = start;
    while index < bytes.len() {
        let skipped = skip_ws_comments(bytes, index);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            index = after;
        } else if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            index = after;
        } else if bytes[index] == b'#'
            && let Some(attribute) = parse_attribute(source, index)
        {
            index = attribute.end;
        } else {
            match bytes[index] {
                b'{' => depth += 1,
                b'}' => {
                    if depth == brace_depth {
                        return index;
                    }
                    depth -= 1;
                }
                _ => {}
            }
            index += 1;
        }
    }
    index
}

/// Phần production của một file nguồn: toàn bộ file trừ span của
/// từng item đơn giản bị gate bởi `cfg` chứa `test` dương (khi vị
/// từ không hằng) hoặc hằng-sai xét mọi phép gán atom
/// (`cfg(any())`, `cfg(all(test, not(test)))`) —
/// `#[cfg(test)] mod tests { ... }`,
/// `#[ cfg ( any ( test , feature = "x" ) ) ] fn helper() { ... }`
/// đều bị bỏ đúng span của nó, và quét tiếp production code nằm
/// sau item đó (không cắt file tại gate đầu tiên). Construct bị
/// gate ngoài whitelist item đơn giản (arm/guard, `let`/`for`/
/// statement, field/variant/param, closure param, pattern/toán tử,
/// turbofish statement, block/biểu thức) là fail-closed panic yêu
/// cầu chuyển vào `mod tests`, thay vì đoán span. Chuỗi attribute
/// liên tiếp chứa gate bị bỏ cùng item, kể cả `#[path]` đứng
/// trước/sau `#[cfg(test)]`, để attribute chờ không rò sang item
/// production kế tiếp. Inner attribute gate (`#![cfg(test)]`) chỉ
/// được hỗ trợ ở đầu file/khối và bỏ tới hết khối chứa nó; đặt ở
/// giữa khối là fail-closed panic. `#[cfg(not(test))]` và vị từ
/// hằng-đúng (`#[cfg(any(all(), test))]`,
/// `#[cfg(any(test, not(test)))]`) thì không bỏ; mẫu gate trong
/// comment/chuỗi/char literal cũng không bỏ. Macro invocation bị
/// gate có continuation `(`/`[`/guard `if`, `macro_rules!` chứa
/// `mod`/`include*` bất kể gate, và `cfg_attr` áp
/// `cfg`/`cfg_attr` đều fail-closed panic. Đối số đường dẫn của
/// `#[path = "..."]` và `include!`/`include_str!`/
/// `include_bytes!` phía production (kể cả invocation dựng sẵn
/// nằm trong attribute kiểu `#[doc = include_str!("...")]`) bị
/// xoá trắng: đó là đường dẫn file (kiểu `"checks.rs"`), không
/// phải literal mã công khai. Literal dạng mã trong bất kỳ
/// attribute nào ngoài hai span xoá trắng đó là fail-closed
/// panic bất kể gate, và dòng shebang đầu file bị xoá trắng như
/// rustc bỏ qua.
fn production_source(source: &str) -> String {
    // BOM/dòng shebang bị rustc bỏ qua: xoá trắng trước mọi vòng
    // quét để token/literal giả trong đó không gate/đăng ký/che
    // mã mồ côi, và inner attribute thật ngay sau shebang vẫn ở
    // vị trí đầu file.
    let whitened = whiten_shebang_line(source);
    let source = whitened.as_str();
    // Alias `include*` qua use/re-export/rename/đường dẫn lạ panic
    // bất kể gate, kể cả trong span gated bao quanh.
    assert_no_include_alias_anywhere(source);
    // Literal dạng mã trong attribute (ngoài span path/include đã
    // xoá trắng) panic bất kể gate: attribute không phát hành mã.
    assert_no_public_code_literal_in_attributes(source);
    // `macro_rules!` chứa `mod`/`include*` panic bất kể gate, kể cả
    // trong span gated bao quanh mà vòng quét chính sẽ bỏ qua.
    assert_no_macro_rules_mod_or_include_anywhere(source);
    let bytes = source.as_bytes();
    let mut production = String::with_capacity(source.len());
    let mut brace_depth = 0_usize;
    // Inner attribute chỉ hợp lệ ở đầu file/khối: theo dõi vị trí
    // đó để `#![cfg(test)]` giữa khối không giấu production phía
    // sau trong cùng khối.
    let mut at_block_start = true;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"//") || bytes[index..].starts_with(b"/*") {
            let after = skip_ws_comments(bytes, index);
            production.push_str(&source[index..after]);
            index = after;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            production.push_str(&source[index..after]);
            at_block_start = false;
            index = after;
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            production.push_str(&source[index..after]);
            at_block_start = false;
            index = after;
            continue;
        }
        if bytes[index] == b'#' {
            // Chuỗi attribute liên tiếp (qua khoảng trắng/comment):
            // gate ở bất kỳ attribute nào trong chuỗi cũng gate item
            // ngay sau chuỗi.
            let mut cursor = index;
            let mut gated = false;
            let mut inner_gated = false;
            let mut has_outer = false;
            let mut valid = true;
            let mut whiten_spans: Vec<(usize, usize)> = Vec::new();
            loop {
                match parse_attribute(source, cursor) {
                    Some(attribute) => {
                        gated |= attribute.gated && !attribute.inner;
                        inner_gated |= attribute.gated && attribute.inner;
                        has_outer |= !attribute.inner;
                        if let Some(span) = attribute.path_value_span {
                            whiten_spans.push(span);
                        }
                        // Đối số invocation `include*` dựng sẵn
                        // trong attribute (`#[doc =
                        // include_str!("...")]`, kể cả qua
                        // `cfg_attr(...)` áp `doc = ...`) cũng là
                        // đường dẫn file: xoá trắng như lời gọi
                        // thường; đường dẫn lạ đã panic ở quét
                        // alias toàn file phía trên.
                        whiten_spans.extend(attribute_include_argument_spans(
                            source,
                            cursor,
                            attribute.end,
                        ));
                        cursor = attribute.end;
                        let next = skip_ws_comments(bytes, cursor);
                        if bytes.get(next) == Some(&b'#') && parse_attribute(source, next).is_some()
                        {
                            cursor = next;
                        } else {
                            break;
                        }
                    }
                    None => {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid {
                production.push('#');
                at_block_start = false;
                index += 1;
                continue;
            }
            if inner_gated {
                assert!(
                    at_block_start && !has_outer,
                    "inner attribute cfg(test)/hằng-sai chỉ được parser drift hỗ trợ ở đầu \
                     file/khối: chuyển vào `mod tests` (#[cfg(test)] mod tests {{ ... }})"
                );
                index = enclosing_block_end(source, cursor, brace_depth);
                production.push(' ');
                at_block_start = false;
                continue;
            }
            if gated {
                index = gated_item_end(source, cursor);
                production.push(' ');
                at_block_start = false;
                continue;
            }
            // Xoá trắng giá trị `#[path = "..."]` và đối số
            // `include*` dựng sẵn trong attribute: đường dẫn file
            // không phải literal mã công khai production. Span
            // lồng nhau (`include_str!(include_str!("..."))`) chỉ
            // xoá span ngoài cùng bao phủ.
            whiten_spans.sort_unstable();
            let mut pushed = index;
            for (span_start, span_end) in whiten_spans {
                if span_start < pushed {
                    continue;
                }
                production.push_str(&source[pushed..span_start]);
                for ch in source[span_start..span_end].chars() {
                    production.push(if ch == '\n' { '\n' } else { ' ' });
                }
                pushed = span_end;
            }
            production.push_str(&source[pushed..cursor]);
            if has_outer {
                at_block_start = false;
            }
            index = cursor;
            continue;
        }
        // Macro đường dẫn dựng sẵn phía production
        // (`include!`/`include_str!`/`include_bytes!`): xoá trắng
        // đối số đường dẫn (file `include!` được đăng ký/quét
        // riêng qua cạnh include), giữ nguyên delimiter và
        // newline trong đối số.
        if (bytes[index] == b':' || parse_ident(source, index).is_some())
            && is_builtin_path_macro_invocation(source, index)
            && let Some((open, end)) = macro_invocation_at(source, index)
        {
            production.push_str(&source[index..=open]);
            for ch in source[open + 1..end - 1].chars() {
                production.push(if ch == '\n' { '\n' } else { ' ' });
            }
            production.push_str(&source[end - 1..end]);
            at_block_start = false;
            index = end;
            continue;
        }
        if let Some((ident, after_ident)) = parse_ident(source, index) {
            // `macro_rules!` chứa `mod`/`include*` panic bất kể gate;
            // định
            // nghĩa bị gate đã bị bỏ ở nhánh attribute phía trên
            // (và cũng panic trong `gated_item_end`), còn định
            // nghĩa tới được đây là phía production. Thân không
            // chứa `mod`/`include*` vẫn quét literal như production
            // như cũ.
            if ident == "macro_rules"
                && let Some((open, end)) = macro_rules_body_at(source, index)
            {
                assert_macro_rules_has_no_mod_or_include(source, open, end);
            }
            production.push_str(&source[index..after_ident]);
            at_block_start = false;
            index = after_ident;
            continue;
        }
        match bytes[index] {
            b'{' => {
                brace_depth += 1;
                at_block_start = true;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                at_block_start = false;
            }
            _ if rust_whitespace_len(bytes, index) > 0 => {}
            _ => at_block_start = false,
        }
        let ch_len = source[index..].chars().next().map_or(1, char::len_utf8);
        production.push_str(&source[index..index + ch_len]);
        index += ch_len;
    }
    production
}

/// Một đoạn thư mục của inline module bao quanh khai báo: tên module
/// thường, hoặc giá trị `#[path = "..."]` trên chính inline module
/// đó (segment đường dẫn thay tên module khi phân giải file con).
struct InlineSegment {
    segment: PathBuf,
    from_path: bool,
}

/// Một khai báo `mod name;` (file con) kèm attribute đi trước, gate
/// hiệu lực (attribute của chính nó hoặc inline module bao quanh),
/// và đường module inline bao quanh nó.
struct ModuleDecl {
    name: String,
    path_attr: Option<String>,
    gated: bool,
    inline_path: Vec<InlineSegment>,
}

/// Khai báo module trong thân macro: `mod <tên>` (tên tĩnh, parser
/// còn ghi được là gated khi invocation nằm trong inline
/// module/inner-gate đã gated) hoặc token `mod` không kèm tên tĩnh
/// (`mod $metavar`, `mod;`, `mod {`, `mod ::...`, `mod` cuối thân,
/// ...): tên module sinh từ metavariable/token khác không phân
/// giải tĩnh được ở bất kỳ ngữ cảnh nào.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MacroModDecl {
    Named,
    Unresolvable,
}

/// Một lời gọi `include!(...)` dựng sẵn trong file: đường dẫn tĩnh
/// nếu đối số là đúng một string literal (`None` nếu không phân
/// giải tĩnh được), và gate hiệu lực (attribute của chính nó,
/// inline module/inner-gate/item bị gate bao quanh).
struct IncludeDecl {
    path: Option<String>,
    gated: bool,
}

/// Mọi khai báo `mod name;` và lời gọi `include!(...)` trong một
/// file, theo thứ tự xuất hiện.
struct FileDeclarations {
    modules: Vec<ModuleDecl>,
    includes: Vec<IncludeDecl>,
}

/// Thân macro (định nghĩa `macro_rules!` hoặc macro invocation) có
/// chứa token `mod` không, và thuộc loại nào: khai báo module sinh
/// bởi macro parser không phân giải được. Mọi token `mod` đều tính
/// bất kể token kế tiếp là gì (tên/`$metavar`/`;`/`{`/`(`/`::`/
/// chuỗi/cuối thân/...), trừ dạng đường dẫn `::mod::` (kể cả
/// `a::mod::b`, `:: r#mod :: b`, khoảng trắng/comment
/// `Pattern_White_Space` quanh hai `::`). `mod` trong
/// comment/chuỗi/char literal không tính; `r#mod` tính như `mod`.
fn macro_body_mod_decl(source: &str, start: usize, end: usize) -> Option<MacroModDecl> {
    let bytes = source.as_bytes();
    // Quét hết thân: token `mod` không kèm tên tĩnh ở bất kỳ đâu
    // cũng thắng `mod <tên>` đứng trước nó, vì loại không phân giải
    // được panic bất kể ngữ cảnh còn loại có tên thì còn ghi gated
    // được.
    let mut named = false;
    // Token có nghĩa ngay trước vị trí hiện tại có phải `::` không
    // (khoảng trắng/comment không tính), để nhận dạng `::mod::`.
    let mut prev_colon_colon = false;
    let mut index = start;
    while index < end {
        let skipped = skip_ws_comments(bytes, index).min(end);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            prev_colon_colon = false;
            index = after.min(end);
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            prev_colon_colon = false;
            index = after.min(end);
            continue;
        }
        if let Some((ident, after_ident)) = parse_ident(source, index) {
            if ident == "mod" {
                let next = skip_ws_comments(bytes, after_ident);
                let next_colon_colon = next < end && bytes[next..].starts_with(b"::");
                if !(prev_colon_colon && next_colon_colon) {
                    if next < end && parse_ident(source, next).is_some() {
                        named = true;
                    } else {
                        return Some(MacroModDecl::Unresolvable);
                    }
                }
            }
            prev_colon_colon = false;
            index = after_ident;
            continue;
        }
        if bytes[index] == b':' && index + 1 < end && bytes[index + 1] == b':' {
            prev_colon_colon = true;
            index += 2;
            continue;
        }
        prev_colon_colon = false;
        index += source[index..].chars().next().map_or(1, char::len_utf8);
    }
    named.then_some(MacroModDecl::Named)
}

fn macro_body_has_mod_decl(source: &str, start: usize, end: usize) -> bool {
    macro_body_mod_decl(source, start, end).is_some()
}

/// Thân macro có chứa token invocation thuộc `names` không (định
/// danh kèm `!` sau khoảng trắng/comment tùy ý, kể cả
/// `std::include!`/`foo::include_str!` trong thân, raw identifier
/// `r#include_bytes!`): file/dữ liệu nạp vào bởi macro parser
/// không phân giải được như lời gọi thường ngoài macro, đối số
/// đường dẫn có thể đến từ metavariable ở điểm expand. Tên trong
/// comment/chuỗi/char literal, định danh trần không kèm `!` và
/// định danh chứa tên đó không tính.
fn macro_body_has_named_macro_invocation(
    source: &str,
    start: usize,
    end: usize,
    names: &[&str],
) -> bool {
    let bytes = source.as_bytes();
    let mut index = start;
    while index < end {
        let skipped = skip_ws_comments(bytes, index).min(end);
        if skipped != index {
            index = skipped;
            continue;
        }
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            index = after.min(end);
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            index = after.min(end);
            continue;
        }
        if let Some((ident, after_ident)) = parse_ident(source, index) {
            if names.contains(&ident.as_str()) {
                let next = skip_ws_comments(bytes, after_ident);
                if next < end && bytes[next] == b'!' {
                    return true;
                }
            }
            index = after_ident;
            continue;
        }
        index += source[index..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// Thân macro invocation có chứa token `include!` không: chỉ
/// `include!` mới nạp code nên mới đăng ký/panic theo tập quét ở
/// macro invocation; `include_str!`/`include_bytes!` trực tiếp
/// trong macro invocation được `production_source` xoá trắng đối
/// số như lời gọi thường.
fn macro_body_has_include_macro(source: &str, start: usize, end: usize) -> bool {
    macro_body_has_named_macro_invocation(source, start, end, &["include"])
}

/// Thân `macro_rules!` có chứa token invocation
/// `include!`/`include_str!`/`include_bytes!` không: cả ba đều
/// panic bất kể gate trong định nghĩa macro (template), khác
/// macro invocation phía trên.
fn macro_body_has_include_path_macro(source: &str, start: usize, end: usize) -> bool {
    macro_body_has_named_macro_invocation(
        source,
        start,
        end,
        &["include", "include_str", "include_bytes"],
    )
}

/// Mọi khai báo `mod name;` và lời gọi `include!(...)` dựng sẵn
/// trong file, theo thứ tự xuất hiện. Attribute chờ (`cfg`/`path`)
/// chỉ áp cho khai báo ngay sau nó (qua `pub`/`pub(...)` và các
/// attribute khác); token khác làm mất hiệu lực attribute chờ.
/// Gate của inline module bao quanh, của inner attribute
/// (`#![cfg(test)]` ở đầu file/khối), và của item đơn giản bao
/// quanh (`#[cfg(test)] fn`/`impl`/... chứa khai báo `mod`/
/// `include!` trong thân) đều lan xuống bên trong: khai báo/lời
/// gọi như vậy được ghi là gated, không đăng ký production.
/// `macro_rules!` chứa token `mod` (bất kể token kế, trừ
/// `::mod::`) hoặc `include!`/`include_str!`/`include_bytes!`
/// là fail-closed panic bất kể
/// gate/ngữ cảnh gated/file test tách riêng, vì thân định nghĩa
/// là template không phân giải tĩnh được. Macro invocation chứa
/// token `mod` không kèm tên tĩnh cũng panic bất kể ngữ cảnh: tên
/// module không tĩnh nên không ghi gated/loại file con được.
/// Macro invocation bị gate (hoặc nằm trong item bị gate) mà thân
/// chứa token `mod <tên>`/`include!` thì fail-closed panic như
/// vậy; macro invocation phía production chứa `mod`/`include!`
/// cũng panic. Chỉ macro invocation chứa `mod <tên>`/`include!`
/// nằm trong inline module/inner-gate đã gated mới được quét thân
/// để ghi các khai báo/lời gọi trong đó là gated. Construct bị
/// gate ngoài
/// whitelist item đơn giản (arm/guard, `let`/`for`/statement,
/// field/variant/param, closure param, pattern/toán tử, turbofish
/// statement, block/biểu thức) là fail-closed panic yêu cầu
/// chuyển vào `mod tests`, trừ khi construct đã nằm trong ngữ
/// cảnh gated (inline module/inner-gate/item bị gate bao quanh)
/// thì gate của nó thừa và không panic.
fn file_declarations(source: &str) -> FileDeclarations {
    // BOM/dòng shebang bị rustc bỏ qua: khai báo giả trong đó
    // không đăng ký cạnh nạp nào.
    let whitened = whiten_shebang_line(source);
    let source = whitened.as_str();
    // Alias `include*` panic bất kể gate/file test: hàm này quét
    // mọi file trong tập quét để phân giải khai báo.
    assert_no_include_alias_anywhere(source);
    // Literal dạng mã trong attribute panic bất kể gate/file
    // test: hàm này quét mọi file, kể cả file test tách riêng
    // mà `production_source` không tới.
    assert_no_public_code_literal_in_attributes(source);
    let bytes = source.as_bytes();
    let mut declarations = Vec::new();
    let mut includes = Vec::new();
    let mut pending_gated = false;
    let mut pending_path: Option<String> = None;
    let mut brace_depth = 0_usize;
    // (segment thư mục, độ sâu ngoặc của thân module, gate tích lũy)
    let mut inline_stack: Vec<(InlineSegment, usize, bool)> = Vec::new();
    // Chỉ số kết thúc span của item đơn giản bị gate bao quanh và
    // của khối bị inner-gate: khai báo `mod` trước chỉ số đó là
    // gated. Hai loại tách riêng vì macro chứa `mod` chỉ được quét
    // thân khi đã ở trong inline module/inner-gate, còn trong item
    // bị gate thì fail-closed panic.
    let mut gated_item_spans: Vec<usize> = Vec::new();
    let mut inner_gated_spans: Vec<usize> = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let skipped = skip_ws_comments(bytes, index);
        if skipped != index {
            index = skipped;
            continue;
        }
        let inline_gated = inline_stack.last().is_some_and(|(_, _, gated)| *gated);
        let item_gated = gated_item_spans.iter().any(|end| index < *end);
        let inner_gated = inner_gated_spans.iter().any(|end| index < *end);
        let context_gated = inline_gated || item_gated || inner_gated;
        if let Some((_, after)) =
            consume_raw_string(bytes, index).or_else(|| consume_quoted_string(bytes, index))
        {
            if pending_gated && !context_gated {
                gated_construct_panic(source, index);
            }
            pending_gated = false;
            pending_path = None;
            index = after;
            continue;
        }
        if bytes[index] == b'\''
            && let Some(after) = consume_char_literal(source, bytes, index)
        {
            if pending_gated && !context_gated {
                gated_construct_panic(source, index);
            }
            pending_gated = false;
            pending_path = None;
            index = after;
            continue;
        }
        if bytes[index] == b'#' {
            match parse_attribute(source, index) {
                Some(attribute) => {
                    if attribute.gated && attribute.inner {
                        inner_gated_spans.push(enclosing_block_end(
                            source,
                            attribute.end,
                            brace_depth,
                        ));
                    }
                    pending_gated |= attribute.gated && !attribute.inner;
                    if attribute.path.is_some() {
                        pending_path = attribute.path;
                    }
                    index = attribute.end;
                }
                None => {
                    if pending_gated && !context_gated {
                        gated_construct_panic(source, index);
                    }
                    pending_gated = false;
                    pending_path = None;
                    index += 1;
                }
            }
            continue;
        }
        // Macro invocation (kể cả đường dẫn `a::b!`/`::a!`): thân là
        // token tree, không quét token trong đó như item thật trừ
        // khi thân chứa `mod <tên>`/`include!` và đã ở trong inline
        // module/inner-gate (khi đó quét để ghi khai báo/lời gọi là
        // gated). Token `mod` không kèm tên tĩnh panic bất kể ngữ
        // cảnh vì tên không tĩnh. Riêng `include!` dựng sẵn ngoài
        // macro được ghi lại để đăng ký file nạp vào như cạnh
        // production/gated tùy ngữ cảnh gate.
        if let Some((open, end)) = macro_invocation_at(source, index) {
            if is_builtin_include_invocation(source, index) {
                includes.push(IncludeDecl {
                    path: include_argument_path(source, open, end),
                    gated: pending_gated || context_gated,
                });
                index = if pending_gated && !context_gated {
                    // Invocation bị gate là item đơn giản được hỗ
                    // trợ: span chắc chắn, token tiếp nối mơ hồ thì
                    // panic.
                    gated_item_end(source, index)
                } else {
                    let next = skip_ws_comments(bytes, end);
                    if bytes.get(next) == Some(&b';') {
                        next + 1
                    } else {
                        end
                    }
                };
                pending_gated = false;
                pending_path = None;
                continue;
            }
            let mod_decl = macro_body_mod_decl(source, open, end);
            let has_include = macro_body_has_include_macro(source, open, end);
            if mod_decl.is_some() || has_include {
                assert!(
                    mod_decl != Some(MacroModDecl::Unresolvable) && (inline_gated || inner_gated),
                    "token `mod` trong macro invocation / token `include!` trong macro \
                     invocation không được parser drift phân giải (kể cả `mod` không kèm \
                     tên tĩnh bất kể gate): khai báo mod/gọi include! thường ngoài macro, \
                     hoặc chuyển macro bị gate vào `mod tests`"
                );
                // Quét tiếp thân macro: các khai báo `mod`/lời gọi
                // `include!` trong đó được ghi gated nhờ ngữ cảnh
                // inline/inner-gate.
                pending_gated = false;
                pending_path = None;
                index = if bytes[index..].starts_with(b"::") {
                    index + 2
                } else {
                    parse_ident(source, index)
                        .map(|(_, after)| after)
                        .unwrap_or(index + 1)
                };
                continue;
            }
            index = if pending_gated && !context_gated {
                // Invocation bị gate là item đơn giản được hỗ trợ:
                // span chắc chắn, token tiếp nối mơ hồ thì panic.
                gated_item_end(source, index)
            } else {
                let next = skip_ws_comments(bytes, end);
                if bytes.get(next) == Some(&b';') {
                    next + 1
                } else {
                    end
                }
            };
            pending_gated = false;
            pending_path = None;
            continue;
        }
        if let Some((ident, after_ident)) = parse_ident(source, index) {
            match ident.as_str() {
                // `pub`/`pub(crate)`/`pub(in ...)` đứng giữa
                // attribute và item: giữ attribute chờ.
                "pub" => {
                    let next = skip_ws_comments(bytes, after_ident);
                    index = if bytes.get(next) == Some(&b'(') {
                        skip_balanced(source, next).unwrap_or(after_ident)
                    } else {
                        after_ident
                    };
                }
                "mod" => {
                    let gated = pending_gated || context_gated;
                    let name_start = skip_ws_comments(bytes, after_ident);
                    match parse_ident(source, name_start) {
                        Some((name, after_name)) => {
                            let next = skip_ws_comments(bytes, after_name);
                            match bytes.get(next) {
                                Some(b';') => {
                                    declarations.push(ModuleDecl {
                                        name,
                                        path_attr: pending_path.take(),
                                        gated,
                                        inline_path: inline_stack
                                            .iter()
                                            .map(|(segment, _, _)| InlineSegment {
                                                segment: segment.segment.clone(),
                                                from_path: segment.from_path,
                                            })
                                            .collect(),
                                    });
                                    index = next + 1;
                                }
                                Some(b'{') => {
                                    brace_depth += 1;
                                    // `#[path]` trên inline module thay
                                    // segment tên bằng segment đường
                                    // dẫn khi phân giải file con.
                                    let segment = match pending_path.take() {
                                        Some(path) => InlineSegment {
                                            segment: PathBuf::from(path),
                                            from_path: true,
                                        },
                                        None => InlineSegment {
                                            segment: PathBuf::from(name),
                                            from_path: false,
                                        },
                                    };
                                    inline_stack.push((segment, brace_depth, gated));
                                    index = next + 1;
                                }
                                _ => {
                                    if pending_gated && !context_gated {
                                        gated_construct_panic(source, index);
                                    }
                                    index = after_name;
                                }
                            }
                        }
                        None => {
                            if pending_gated && !context_gated {
                                gated_construct_panic(source, index);
                            }
                            index = after_ident;
                        }
                    }
                    pending_gated = false;
                    pending_path = None;
                }
                "macro_rules" => {
                    // Bỏ qua cả thân định nghĩa (token trong đó là
                    // template, không phải khai báo thật), nhưng
                    // token `mod` (bất kể token kế, trừ `::mod::`)
                    // hoặc `include!` trong thân là fail-closed
                    // panic bất kể gate: cả khi định
                    // nghĩa bị gate, nằm trong ngữ cảnh gated, hay
                    // trong file test tách
                    // riêng (hàm này quét mọi file để phân giải khai
                    // báo), không có miễn trừ phía test.
                    match macro_rules_body_at(source, index) {
                        Some((open, end)) => {
                            assert_macro_rules_has_no_mod_or_include(source, open, end);
                            index = if pending_gated && !context_gated {
                                gated_item_end(source, index)
                            } else {
                                end
                            };
                        }
                        _ => {
                            if pending_gated && !context_gated {
                                gated_construct_panic(source, index);
                            }
                            index = after_ident;
                        }
                    }
                    pending_gated = false;
                    pending_path = None;
                }
                _ if pending_gated && !context_gated => {
                    // Qualifier của item đơn giản: giữ gate chờ tới
                    // head item; qualifier của block/biểu thức
                    // (`async {}`/`unsafe {}`/`extern {}`/...) là
                    // construct mơ hồ, panic.
                    let qualifier_next = |allowed: &[&str]| {
                        ident_at(source, after_ident)
                            .is_some_and(|(next, _)| allowed.contains(&next.as_str()))
                    };
                    match ident.as_str() {
                        "async" if qualifier_next(&["fn", "unsafe"]) => {
                            pending_path = None;
                            index = after_ident;
                        }
                        "unsafe" if qualifier_next(&["fn", "impl", "trait", "extern"]) => {
                            pending_path = None;
                            index = after_ident;
                        }
                        "default" | "final"
                            if qualifier_next(&["fn", "type", "const", "unsafe"]) =>
                        {
                            pending_path = None;
                            index = after_ident;
                        }
                        "gen" if qualifier_next(&["fn"]) => {
                            pending_path = None;
                            index = after_ident;
                        }
                        "extern" => {
                            let mut cursor = skip_ws_comments(bytes, after_ident);
                            if let Some((_, after_string)) = consume_raw_string(bytes, cursor)
                                .or_else(|| consume_quoted_string(bytes, cursor))
                            {
                                cursor = after_string;
                            }
                            if ident_at(source, cursor)
                                .is_some_and(|(next, _)| matches!(next.as_str(), "fn" | "static"))
                            {
                                pending_path = None;
                                index = cursor;
                            } else {
                                gated_construct_panic(source, index);
                            }
                        }
                        "crate"
                            if !bytes[skip_ws_comments(bytes, after_ident)..]
                                .starts_with(b"::")
                                && qualifier_next(&[
                                    "mod", "const", "static", "fn", "impl", "struct", "enum",
                                    "trait", "type", "use", "async", "unsafe", "extern", "default",
                                ]) =>
                        {
                            pending_path = None;
                            index = after_ident;
                        }
                        "const" if qualifier_next(&["fn", "async", "unsafe"]) => {
                            pending_path = None;
                            index = after_ident;
                        }
                        // Head item đơn giản: ghi span bị gate để
                        // khai báo `mod` trong thân item được ghi
                        // gated, rồi quét tiếp thân item.
                        "fn" | "impl" | "struct" | "enum" | "trait" | "const" | "static"
                        | "type" | "use" => {
                            gated_item_spans.push(gated_item_end(source, index));
                            pending_gated = false;
                            pending_path = None;
                            index = after_ident;
                        }
                        _ => gated_construct_panic(source, index),
                    }
                }
                _ => {
                    pending_gated = false;
                    pending_path = None;
                    index = after_ident;
                }
            }
            continue;
        }
        if pending_gated && !context_gated {
            // Token không phải định danh sau gate (`(0, _)` arm,
            // `|x|` closure, `{ ... }` block, `[..]` pattern, ...)
            // là construct mơ hồ ngoài whitelist.
            gated_construct_panic(source, index);
        }
        match bytes[index] {
            b'{' => brace_depth += 1,
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                while inline_stack
                    .last()
                    .is_some_and(|(_, depth, _)| *depth > brace_depth)
                {
                    inline_stack.pop();
                }
            }
            _ => {}
        }
        pending_gated = false;
        pending_path = None;
        index += 1;
    }
    FileDeclarations {
        modules: declarations,
        includes,
    }
}

/// Chuẩn hóa đường dẫn thuần từ vựng (bỏ `.`, gộp `..`) để đường
/// dẫn phân giải từ khai báo `mod` khớp đường dẫn file đã thu thập.
fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push("..");
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Thư mục chứa file (rỗng nếu file trần không có thư mục cha).
fn parent_dir(path: &Path) -> PathBuf {
    path.parent()
        .map_or_else(PathBuf::new, |parent| parent.to_path_buf())
}

/// Ngữ cảnh nạp của một lần một file được biên dịch: thư mục
/// module (`mod child;` không `#[path]` tìm `child.rs`/
/// `child/mod.rs` dưới đó) và gốc tương đối của `#[path]`
/// (khai báo `#[path = "..."]` và `#[path]` trên inline module
/// phân giải tương đối với gốc này). Hai thư mục khác nhau ở
/// file module thường `foo.rs` (module `foo/`, gốc `#[path]` là
/// thư mục chứa `foo.rs`) và trùng nhau ở gốc crate, file
/// `foo/mod.rs`, file nạp bằng `#[path]`/`include!` (cả hai là
/// thư mục chứa file đó — `mod` con trong file như vậy không
/// cộng stem/tên module). Cùng một file nạp bằng nhiều cạnh có
/// nhiều ngữ cảnh: `main.rs` vừa là bin root (thư mục `src/`)
/// vừa là submodule qua `mod main;` (thư mục `src/main/`),
/// `foo.rs` vừa qua `mod foo;` vừa qua `#[path = "foo.rs"]`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct LoadContext {
    module_dir: PathBuf,
    path_base: PathBuf,
}

impl LoadContext {
    fn same_dir(dir: PathBuf) -> Self {
        Self {
            module_dir: dir.clone(),
            path_base: dir,
        }
    }
}

/// Một lần nạp một file: file, ngữ cảnh của cạnh nạp, và cạnh
/// đó có bị gate phía test không (khai báo/lời gọi gated, hoặc
/// file cha của cạnh này chỉ nạp phía test). File là test-only
/// khi mọi lần nạp của nó đều gated; một lần nạp production là
/// đủ để quét literal và để `mod`/`include!` production trong
/// đó phải phân giải được trong đúng ngữ cảnh của cạnh đó.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FileInstance {
    file: PathBuf,
    context: LoadContext,
    gated: bool,
}

/// Ngữ cảnh giả định cho file mồ côi trong gốc quét (không cạnh
/// nạp nào trong tập quét trỏ tới nó, không phải gốc crate):
/// như module thường theo stem (`foo.rs` → module `foo/`, gốc
/// `#[path]` là thư mục chứa; `lib.rs`/`main.rs`/`mod.rs` ngoài
/// vị trí gốc → cả hai là thư mục chứa). File mồ côi vẫn quét
/// như production và khai báo production trong đó vẫn phải
/// phân giải được, như trước; file có cạnh nạp thật thì chỉ
/// dùng ngữ cảnh của các cạnh đó, không cộng ngữ cảnh mồ côi.
fn orphan_context(file: &Path) -> LoadContext {
    let dir = parent_dir(file);
    let stem = file
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("");
    if matches!(stem, "lib" | "main" | "mod" | "") {
        LoadContext::same_dir(dir)
    } else {
        LoadContext {
            module_dir: normalize_path(&dir.join(stem)),
            path_base: dir,
        }
    }
}

/// Ngữ cảnh của inline module trong cùng bao quanh một khai báo,
/// suy từ ngữ cảnh nạp của file chứa khai báo: segment tên cộng
/// vào thư mục module, segment `#[path]` trên inline module
/// phân giải tương đối với gốc `#[path]` của module bao quanh
/// (trong `foo.rs` là thư mục chứa `foo.rs`, không cộng stem;
/// trong inline module thường là thư mục của inline đó).
fn enclosing_context(context: &LoadContext, decl: &ModuleDecl) -> LoadContext {
    let mut module_dir = context.module_dir.clone();
    let mut path_base = context.path_base.clone();
    for segment in &decl.inline_path {
        module_dir = if segment.from_path {
            normalize_path(&path_base.join(&segment.segment))
        } else {
            normalize_path(&module_dir.join(&segment.segment))
        };
        path_base.clone_from(&module_dir);
    }
    LoadContext {
        module_dir,
        path_base,
    }
}

/// Các file con ứng viên của một khai báo `mod` trong một ngữ
/// cảnh nạp cụ thể, kèm ngữ cảnh nạp của từng ứng viên:
/// `#[path = "..."]` là đúng một file tương đối với gốc
/// `#[path]` của module bao quanh, và file đó nạp với cả hai
/// thư mục là thư mục chứa nó; không `#[path]` là
/// `name.rs`/`name/mod.rs` dưới thư mục module bao quanh, nạp
/// với thư mục module `name/` và gốc `#[path]` lần lượt là thư
/// mục module bao quanh (file `name.rs`) / chính `name/`
/// (file `name/mod.rs`).
fn module_child_candidates(
    context: &LoadContext,
    decl: &ModuleDecl,
) -> Vec<(PathBuf, LoadContext)> {
    let enclosing = enclosing_context(context, decl);
    if let Some(path_attr) = &decl.path_attr {
        let child = normalize_path(&enclosing.path_base.join(path_attr));
        let child_context = LoadContext::same_dir(parent_dir(&child));
        return vec![(child, child_context)];
    }
    let child_module_dir = normalize_path(&enclosing.module_dir.join(&decl.name));
    vec![
        (
            normalize_path(&enclosing.module_dir.join(format!("{}.rs", decl.name))),
            LoadContext {
                module_dir: child_module_dir.clone(),
                path_base: enclosing.module_dir.clone(),
            },
        ),
        (
            normalize_path(&child_module_dir.join("mod.rs")),
            LoadContext::same_dir(child_module_dir),
        ),
    ]
}

/// File ứng viên của một lời gọi `include!("...")` theo luật
/// rustc: đường dẫn tương đối với thư mục chứa file gọi (không
/// phải thư mục module inline bao quanh), đường dẫn tuyệt đối giữ
/// nguyên. File nạp vào có ngữ cảnh cả hai thư mục là thư mục
/// chứa nó: `mod` con/`#[path]` trong file `include!` phân
/// giải theo thư mục đó, không theo module/file gọi.
fn include_child_candidate(parent: &Path, path: &str) -> PathBuf {
    normalize_path(&parent_dir(parent).join(path))
}

/// File gốc crate luôn là production, kể cả khi có khai báo lạ
/// trỏ tới nó: `src/lib.rs`/`src/main.rs` (kể cả file trần
/// `lib.rs`/`main.rs` trong synthetic), bin root
/// `src/bin/<tên>.rs` và `src/bin/<tên>/main.rs` (kể cả dạng
/// trần `bin/...`). Ngữ cảnh gốc là thư mục chứa file:
/// `src/bin/tool.rs` phân giải `mod helper;` thành
/// `src/bin/helper.rs` (không cộng stem `tool`), còn
/// `src/bin/tool/main.rs` thành `src/bin/tool/helper.rs`.
/// `lib.rs`/`main.rs` làm submodule (`mod lib;`/`mod main;`)
/// là một cạnh nạp riêng với thư mục stem, cộng thêm vào lần
/// nạp gốc chứ không thay thế.
fn is_crate_root(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    let dir_name = |path: &Path| {
        path.file_name()
            .and_then(|dir| dir.to_str())
            .map(str::to_owned)
    };
    let parent = parent_dir(path);
    if matches!(name, Some("lib.rs" | "main.rs"))
        && (parent.as_os_str().is_empty() || dir_name(&parent).as_deref() == Some("src"))
    {
        return true;
    }
    // `src/bin/<tên>.rs` / `bin/<tên>.rs`
    if dir_name(&parent).as_deref() == Some("bin") {
        let grandparent = parent_dir(&parent);
        if grandparent.as_os_str().is_empty() || dir_name(&grandparent).as_deref() == Some("src") {
            return true;
        }
    }
    // `src/bin/<tên>/main.rs` / `bin/<tên>/main.rs`
    if name == Some("main.rs") {
        let grandparent = parent_dir(&parent);
        if dir_name(&grandparent).as_deref() == Some("bin") {
            let great_grandparent = parent_dir(&grandparent);
            if great_grandparent.as_os_str().is_empty()
                || dir_name(&great_grandparent).as_deref() == Some("src")
            {
                return true;
            }
        }
    }
    false
}

/// Tập literal mã production quét được từ một tập file `(đường dẫn,
/// nội dung)`, phân giải theo từng cạnh nạp: mỗi lần một file
/// được nạp (gốc crate, `mod` thường, `#[path]`, `include!`,
/// file mồ côi) là một instance với ngữ cảnh thư mục và gate
/// riêng, lan truyền tới điểm cố định. File chỉ nạp phía test
/// (mọi instance gated) cùng module con/file `include!` của
/// riêng cạnh test đó bị loại; file cũng nạp production thì
/// vẫn quét, và `mod` con của cạnh production phân giải theo
/// ngữ cảnh cạnh production (không bị cạnh test che, không
/// mượn ứng viên của ngữ cảnh khác làm vật thế thân). Khai báo/
/// lời gọi production nằm sau một item `cfg(test)` trong cùng
/// file vẫn là production. Khai báo `mod` production trong bất
/// kỳ instance production nào mà không phân giải được vào tập
/// quét (file `.txt`/ngoài gốc quét/thiếu file ứng viên trong
/// đúng ngữ cảnh đó) và `include!` production không tĩnh hoặc
/// trỏ ngoài tập quét là fail-closed panic: rustc vẫn biên
/// dịch file đó mà literal trong đó không bị quét thấy. Khai
/// báo/lời gọi gated, hoặc trong instance gated, không phân
/// giải được thì bỏ qua. File còn lại chỉ quét phần production
/// (`production_source`).
fn production_codes_from_files(files: &[(PathBuf, String)]) -> BTreeSet<String> {
    let sources: BTreeMap<PathBuf, &str> = files
        .iter()
        .map(|(path, source)| (normalize_path(path), source.as_str()))
        .collect();
    let declarations_by_file: BTreeMap<PathBuf, FileDeclarations> = sources
        .iter()
        .map(|(path, source)| (path.clone(), file_declarations(source)))
        .collect();

    let mut instances: BTreeSet<FileInstance> = BTreeSet::new();
    for path in sources.keys() {
        if is_crate_root(path) {
            instances.insert(FileInstance {
                file: path.clone(),
                context: LoadContext::same_dir(parent_dir(path)),
                gated: false,
            });
        }
    }

    // Lan truyền instance theo cạnh nạp tới điểm cố định; file
    // chưa có instance nào sau lan truyền từ gốc là thành phần
    // mồ côi: chỉ file nguồn của thành phần (không file mồ côi
    // nào khác khai báo/include tới nó theo ngữ cảnh mồ côi)
    // mới nhận instance mồ côi production, rồi lan truyền tiếp
    // để file con của nó nhận đúng ngữ cảnh cạnh nạp thật thay
    // vì ngữ cảnh mồ côi theo stem. Chu trình mồ côi (không có
    // file nguồn) nhận instance mồ côi cho mọi file còn lại:
    // bảo thủ phía production.
    loop {
        loop {
            let mut added = false;
            for instance in instances.clone() {
                let declarations = &declarations_by_file[&instance.file];
                for decl in &declarations.modules {
                    for (child, child_context) in module_child_candidates(&instance.context, decl) {
                        if sources.contains_key(&child) {
                            added |= instances.insert(FileInstance {
                                file: child,
                                context: child_context,
                                gated: instance.gated || decl.gated,
                            });
                        }
                    }
                }
                for include in &declarations.includes {
                    if let Some(path) = &include.path {
                        let child = include_child_candidate(&instance.file, path);
                        if sources.contains_key(&child) {
                            let child_context = LoadContext::same_dir(parent_dir(&child));
                            added |= instances.insert(FileInstance {
                                file: child,
                                context: child_context,
                                gated: instance.gated || include.gated,
                            });
                        }
                    }
                }
            }
            assert!(
                instances.len() <= 100_000,
                "ngữ cảnh nạp module bùng nổ quá giới hạn parser drift: \
                 đơn giản hoá cạnh nạp mod/#[path]/include!"
            );
            if !added {
                break;
            }
        }
        let remaining: BTreeSet<PathBuf> = sources
            .keys()
            .filter(|path| !instances.iter().any(|instance| &instance.file == *path))
            .cloned()
            .collect();
        if remaining.is_empty() {
            break;
        }
        // File còn lại bị một file còn lại khác trỏ tới dưới bất
        // kỳ ngữ cảnh nạp plausible nào (thư mục chứa cho
        // gốc/`#[path]`/`include!`/`mod.rs`, thư mục stem cho
        // mod thường/submodule `lib`/`main`) thì không phải
        // nguồn mồ côi: nó phải nhận instance từ cạnh nạp thật
        // (kể cả cạnh gated) thay vì instance mồ côi production
        // cấp trước. Ứng viên plausible thừa chỉ trì hoãn một
        // vòng: file không được cạnh thật nào tới sẽ thành
        // nguồn ở vòng sau khi file trỏ tới nó đã có instance.
        let mut targeted: BTreeSet<PathBuf> = BTreeSet::new();
        for file in &remaining {
            let dir = parent_dir(file);
            let stem = file
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("");
            let stem_dir = normalize_path(&dir.join(stem));
            let plausible_contexts = [
                LoadContext::same_dir(dir.clone()),
                orphan_context(file),
                LoadContext {
                    module_dir: stem_dir.clone(),
                    path_base: dir,
                },
                LoadContext::same_dir(stem_dir),
            ];
            let declarations = &declarations_by_file[file];
            for decl in &declarations.modules {
                for context in &plausible_contexts {
                    for (child, _) in module_child_candidates(context, decl) {
                        if child != *file && remaining.contains(&child) {
                            targeted.insert(child);
                        }
                    }
                }
            }
            for include in &declarations.includes {
                if let Some(path) = &include.path {
                    let child = include_child_candidate(file, path);
                    if child != *file && remaining.contains(&child) {
                        targeted.insert(child);
                    }
                }
            }
        }
        let sources_of_orphans: Vec<PathBuf> = remaining.difference(&targeted).cloned().collect();
        let orphan_files = if sources_of_orphans.is_empty() {
            remaining.into_iter().collect::<Vec<_>>()
        } else {
            sources_of_orphans
        };
        for file in orphan_files {
            instances.insert(FileInstance {
                context: orphan_context(&file),
                file,
                gated: false,
            });
        }
    }

    // Fail-closed cho khai báo/lời gọi production không phân giải
    // được vào tập quét trong đúng ngữ cảnh của instance
    // production chứa nó. Instance gated (file test tách riêng
    // theo cạnh đó) và khai báo/lời gọi gated tường minh thì bỏ
    // qua: file ngoài tập quét phía test không bị quét nên không
    // che mã mồ côi, và ứng viên của ngữ cảnh khác không thế
    // thân được cho ngữ cảnh production này.
    for instance in &instances {
        if instance.gated {
            continue;
        }
        let declarations = &declarations_by_file[&instance.file];
        for decl in &declarations.modules {
            if decl.gated {
                continue;
            }
            let candidates: Vec<PathBuf> = module_child_candidates(&instance.context, decl)
                .into_iter()
                .map(|(child, _)| child)
                .collect();
            assert!(
                candidates.iter().any(|child| sources.contains_key(child)),
                "khai báo `mod {}` production trong {} không phân giải vào tập quét \
                 (ứng viên {candidates:?}, thư mục module {}, gốc #[path] {}): file \
                 .txt/ngoài gốc quét vẫn được rustc biên dịch mà literal trong đó không \
                 bị quét; đưa file vào gốc quét hoặc gate khai báo phía test",
                decl.name,
                instance.file.display(),
                instance.context.module_dir.display(),
                instance.context.path_base.display()
            );
        }
        for include in &declarations.includes {
            if include.gated {
                continue;
            }
            let Some(path) = &include.path else {
                panic!(
                    "include! production trong {} không phải string literal đường dẫn \
                     tĩnh: file nạp vào không phân giải được vào tập quét; dùng \
                     include!(\"đường/dẫn.rs\") tĩnh trong gốc quét",
                    instance.file.display()
                );
            };
            let child = include_child_candidate(&instance.file, path);
            assert!(
                sources.contains_key(&child),
                "include! production trong {} trỏ tới {} ngoài tập quét: literal trong \
                 file nạp vào không bị quét; đưa file vào gốc quét hoặc gate lời gọi \
                 phía test",
                instance.file.display(),
                child.display()
            );
        }
    }

    let test_only: BTreeSet<PathBuf> = sources
        .keys()
        .filter(|path| {
            instances
                .iter()
                .filter(|instance| &instance.file == *path)
                .all(|instance| instance.gated)
        })
        .cloned()
        .collect();
    let mut codes = BTreeSet::new();
    for (path, source) in &sources {
        if !test_only.contains(path) {
            codes.extend(extract_public_code_literals(&production_source(source)));
        }
    }
    codes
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
    let whitened = whiten_shebang_line(source);
    let source = whitened.as_str();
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

    // Đủ 6 gốc, gồm `runtime`: rút bớt một gốc khỏi danh sách cũng
    // làm test đỏ, không chỉ khi gốc biến mất khỏi đĩa.
    assert_eq!(
        PRODUCTION_SCAN_CRATES,
        ["domain", "app", "proxy", "relay", "token-broker", "runtime"]
    );
    let mut all_files: Vec<(PathBuf, String)> = Vec::new();
    for crate_name in PRODUCTION_SCAN_CRATES {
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
        for file in files {
            let source = fs::read_to_string(&file)
                .unwrap_or_else(|error| panic!("không đọc được {}: {error}", file.display()));
            all_files.push((file, source));
        }
    }
    assert!(
        !all_files.is_empty(),
        "phải quét ít nhất một file production"
    );
    // Loại file test tách riêng (khai báo dưới gate `cfg(test)`/
    // hằng-sai) rồi mới trích literal phần production của file còn
    // lại, gồm cả production nằm sau item `cfg(test)`.
    let scanned = production_codes_from_files(&all_files);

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
    assert_eq!(registry_non_transport.len(), 33);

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
    assert_eq!(scanned.len(), 33);
}

#[test]
fn public_code_literal_parser_synthetic_cases() {
    // Nguồn tổng hợp: chỉ các literal nguyên vẹn ngoài comment và
    // ngoài item `#[cfg(test)]` mới được trích.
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
        extract_public_code_literals(&production_source(source)),
        expected
    );
    // Không bỏ span `#[cfg(test)]` thì mã trong test module bị
    // thấy: việc bỏ là bước riêng, parser tự nó không biết cfg.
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

#[test]
fn cfg_test_variants_and_separate_test_files_do_not_hide_orphans() {
    // Mọi biến thể attribute `cfg` chứa token `test` ở vị trí dương
    // đều cắt phần sau nó: literal phía test không được tính là
    // bằng chứng production (không che mã mồ côi), bất kể
    // any/all/lồng nhau/khoảng trắng/attribute đi kèm.
    for gate in [
        "#[cfg(test)]",
        "#[ cfg ( test ) ]",
        "#[\n\tcfg(\n\t\ttest\n\t)\n]",
        "#[cfg(any(test, feature = \"x\"))]",
        "#[cfg(any(feature = \"x\", test))]",
        "#[cfg(all(test, unix))]",
        "#[cfg(all(unix, test))]",
        "#[cfg(any(all(test, unix), feature = \"y\"))]",
        "#[cfg(not(not(test)))]",
        "#[allow(dead_code)] #[cfg(any(test, feature = \"x\"))]",
        "#[cfg(any(test, feature = \"x\"))] #[allow(dead_code)]",
    ] {
        let source = format!(
            "const PROD: &str = \"prod.code\";\n{gate}\nmod tests {{\n    const T: &str = \"orphan.code\";\n}}\n"
        );
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            BTreeSet::from(["prod.code".to_owned()]),
            "gate {gate:?} phải bỏ literal phía test"
        );
        // Không bỏ span thì literal phía test bị thấy: việc bỏ là bước
        // riêng, parser literal tự nó không biết cfg.
        assert!(extract_public_code_literals(&source).contains("orphan.code"));
    }
    // Inner attribute ở đầu file test tách riêng: bỏ cả file.
    assert!(
        extract_public_code_literals(&production_source(
            "#![cfg(any(test, feature = \"x\"))]\nconst T: &str = \"orphan.code\";\n"
        ))
        .is_empty()
    );

    // Không phải test-gate thì không bỏ: `not(test)` là production,
    // `feature = "test"`/`testing`/`cfg_attr(test, ...)` không gate
    // item khỏi production, mẫu trong comment/chuỗi cũng không cắt.
    for source in [
        "#[cfg(not(test))]\nconst A: &str = \"prod.code\";\n",
        "#[cfg(all(not(test), unix))]\nconst A: &str = \"prod.code\";\n",
        "#[cfg(feature = \"test\")]\nconst A: &str = \"prod.code\";\n",
        "#[cfg(testing)]\nconst A: &str = \"prod.code\";\n",
        "#[cfg_attr(test, allow(dead_code))]\nconst A: &str = \"prod.code\";\n",
        "// #[cfg(any(test, feature = \"x\"))]\nconst A: &str = \"prod.code\";\n",
        "const S: &str = \"#[cfg(test)]\";\nconst A: &str = \"prod.code\";\n",
    ] {
        assert_eq!(
            extract_public_code_literals(&production_source(source)),
            BTreeSet::from(["prod.code".to_owned()]),
            "nguồn {source:?} không được bỏ"
        );
    }

    // File test tách riêng: khai báo `mod tests;` sau mọi biến thể
    // cfg chứa `test` dương thì file con (kể cả module con của nó)
    // bị loại khỏi quét; literal chỉ nằm ở đó không che mã mồ côi.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for gate in [
        "#[cfg(test)]",
        "#[ cfg ( any ( test , feature = \"x\" ) ) ]",
        "#[cfg(all(unix, test))]",
    ] {
        let scanned = production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                &format!("pub mod prod;\n{gate}\nmod tests;\n"),
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/tests.rs",
                "mod helper;\npub const T: &str = \"orphan.code\";\n",
            ),
            (
                "src/tests/helper.rs",
                "pub const H: &str = \"helper.code\";\n",
            ),
        ]));
        assert_eq!(
            scanned,
            BTreeSet::from(["prod.code".to_owned()]),
            "gate {gate:?}: file test tách riêng và module con của nó phải bị loại"
        );
    }

    // Dạng `name/mod.rs`, khai báo từ file không phải gốc crate
    // (`foo.rs` → `foo/tests.rs`), `#[path]` (cả hai thứ tự
    // attribute), và module con khai báo trong inline test module
    // đều bị loại như file test tách riêng.
    for entries in [
        vec![
            ("src/lib.rs", "pub mod prod;\n#[cfg(test)]\nmod tests;\n"),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/tests/mod.rs", "pub const T: &str = \"orphan.code\";\n"),
        ],
        vec![
            ("src/lib.rs", "pub mod foo;\n"),
            (
                "src/foo.rs",
                "pub const A: &str = \"prod.code\";\n#[cfg(any(test, feature = \"x\"))]\nmod tests;\n",
            ),
            ("src/foo/tests.rs", "pub const T: &str = \"orphan.code\";\n"),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\n#[path = \"spec/checks.rs\"]\nmod checks;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[path = \"spec/checks.rs\"]\n#[cfg(all(test, unix))]\npub(crate) mod checks;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\nmod tests {\n    mod helper;\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/tests/helper.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
    ] {
        assert_eq!(
            production_codes_from_files(&files(&entries)),
            BTreeSet::from(["prod.code".to_owned()]),
            "entries {entries:?}"
        );
    }

    // Khai báo production thì file con được quét, kể cả sau
    // `cfg(not(test))`; file dùng chung (khai báo cả production lẫn
    // phía test) vẫn quét như production.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "#[cfg(not(test))]\npub mod prod;\n#[cfg(test)]\n#[path = \"prod.rs\"]\nmod prod_test;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
}

#[test]
fn production_after_cfg_test_items_is_still_scanned() {
    // BLOCK vòng 3: chỉ item đơn giản trong whitelist mới được bỏ
    // span; production nằm sau từng item như vậy vẫn bị quét, và
    // construct mơ hồ (let/for/guard/turbofish/closure param) nằm
    // trong thân item bị gate thì bị bỏ cùng item, không rò ra.
    let source = r#"
        pub const BEFORE: &str = "before.code";
        #[cfg(test)]
        mod tests {
            const T: &str = "orphan.code";
        }
        pub const AFTER_MOD: &str = "after.mod";
        #[cfg(test)]
        fn helper() -> &'static str { "fn.orphan" }
        #[cfg(test)]
        const CONDITIONAL: &str = if true { "if.orphan" } else { "else.orphan" };
        pub const AFTER_CONST: &str = "after.const";
        #[cfg(test)]
        use std::collections::HashMap;
        #[cfg(test)]
        type Alias = std::collections::HashMap<String, String>;
        pub const AFTER_TYPE: &str = "after.type";
        #[cfg(test)]
        fn generic<T, U>(value: T) -> &'static str
        where
            T: Clone,
        {
            let _ = value;
            "generic.orphan"
        }
        pub const AFTER_GENERIC: &str = "after.generic";
        #[cfg(test)]
        struct TestRecord {
            test_field: u8,
        }
        #[cfg(test)]
        struct TestTuple(u8, u8);
        #[cfg(test)]
        struct TestUnit;
        #[cfg(test)]
        enum TestChoice {
            TestVariant,
            TestTuple(u8),
        }
        #[cfg(test)]
        trait TestTrait {
            const CODE: &'static str;
            fn code() -> &'static str;
        }
        pub const AFTER_TRAIT: &str = "after.trait";
        struct Thing;
        #[cfg(test)]
        impl Thing {
            fn test_method() -> &'static str { "impl.orphan" }
        }
        impl Thing {
            fn prod_method() -> &'static str { "prod.impl" }
        }
        #[cfg(test)]
        use std::collections::{HashMap, HashSet};
        #[cfg(test)]
        static TABLE: &[&str] = &["static.orphan"];
        #[cfg(test)]
        macro_rules! test_code {
            () => { "macro_rules.orphan" };
        }
        #[cfg(test)]
        some_macro! { "macro.orphan" }
        #[cfg(test)]
        other_macro!("macro.paren.orphan");
        pub const AFTER_MACRO: &str = "after.macro";
        #[cfg(test)]
        async fn async_helper() -> &'static str { "async.orphan" }
        #[cfg(test)]
        unsafe fn unsafe_helper() -> &'static str { "unsafe.orphan" }
        #[cfg(test)]
        const fn const_helper() -> &'static str { "const.fn.orphan" }
        #[cfg(test)]
        extern "C" fn foreign();
        pub const AFTER_QUALIFIERS: &str = "after.qualifiers";
        #[cfg(test)]
        fn ambiguous_inside() -> &'static str {
            let (a, b): (u8, u8) = (1, 2);
            for (x, y) in [(a, b)] {
                let _ = (x, y);
            }
            let closure = |(p, q): (u8, u8)| p + q;
            let _ = closure((a, b));
            foo::<(u8, u8)>();
            match (a, b) {
                (0, _) if b == 0 => "guard.orphan",
                (1, _) => "arm.orphan",
                _ => "inside.orphan",
            }
        }
        #[cfg(test)]
        fn const_generic<const N: usize = { 1 + 2 }>() -> &'static str { "const.generic.orphan" }
        #[cfg(test)]
        struct GenericDefault<T = Vec<(u8, u8)>>(T);
        #[cfg(test)]
        trait FnBound: Fn(u8) -> u8 {}
        #[cfg(test)]
        impl Foo<{ 3 }> for Thing {}
        #[cfg(test)]
        pub(crate) async fn qualified_helper() -> &'static str { "qualified.orphan" }
        #[cfg(test)]
        foo::bar! { "qualified.macro.orphan" }
        #[cfg(test)]
        ::foo!("leading.macro.orphan");
        pub const AFTER_AMBIGUOUS_INSIDE: &str = "after.ambiguous";
        fn prod_fn() -> &'static str {
            match 1_u8 {
                0 => "zero.code",
                _ => "prod.arm",
            }
        }
        mod outer {
            #![cfg(test)]
            pub const INNER: &str = "inner.orphan";
        }
        pub const FINAL: &str = "final.code";
    "#;
    assert_eq!(
        extract_public_code_literals(&production_source(source)),
        [
            "before.code",
            "after.mod",
            "after.const",
            "after.type",
            "after.generic",
            "after.trait",
            "prod.impl",
            "after.macro",
            "after.qualifiers",
            "after.ambiguous",
            "zero.code",
            "prod.arm",
            "final.code",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<String>>()
    );

    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    // Khai báo `mod` production sau item `cfg(test)` vẫn là
    // production (kể cả file dùng chung khai báo lại ở production
    // sau khai báo phía test), file test và module con của file
    // production khai báo dưới `cfg(test)` vẫn bị loại.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "#[cfg(test)]\nmod tests;\npub mod after;\n#[cfg(test)]\n#[path = \"shared.rs\"]\nmod shared_test;\npub mod shared;\n",
            ),
            ("src/tests.rs", "pub const T: &str = \"orphan.code\";\n"),
            (
                "src/after.rs",
                "pub const A: &str = \"after.code\";\n#[cfg(test)]\nmod checks;\n",
            ),
            (
                "src/after/checks.rs",
                "pub const T: &str = \"checks.orphan\";\n"
            ),
            ("src/shared.rs", "pub const S: &str = \"shared.code\";\n"),
        ])),
        BTreeSet::from(["after.code".to_owned(), "shared.code".to_owned()])
    );
    // `#[path]` đứng trước `#[cfg(test)]`: cả chuỗi attribute bị bỏ
    // cùng item, `#[path]` không rò sang khai báo production kế tiếp
    // (rò thì file test thành production-declared và bị quét).
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "#[path = \"spec/checks.rs\"]\n#[cfg(test)]\nmod checks;\npub mod prod;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n"
            ),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
}

#[test]
fn path_on_inline_module_and_escaped_path_resolve_test_files() {
    // BLOCK vòng 2: segment thư mục của inline module lấy từ
    // `#[path]` trên chính inline module đó (không phải tên module,
    // không cộng stem file ở cấp đầu), và giá trị `#[path]` chứa
    // escape được giải thành đường dẫn thật trước khi phân giải.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for entries in [
        // `#[path]` trên inline module ở gốc crate.
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[path = \"spec\"]\nmod outer {\n    #[cfg(test)]\n    mod checks;\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        // `#[path]` trên inline module cấp đầu trong `foo.rs`:
        // tương đối với `src/`, không cộng stem `foo`.
        vec![
            ("src/lib.rs", "pub mod foo;\n"),
            (
                "src/foo.rs",
                "pub const A: &str = \"prod.code\";\n#[path = \"spec\"]\nmod outer {\n    #[cfg(test)]\n    mod checks;\n}\n",
            ),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        // Inline module thường trong `foo.rs`: segment tên dưới stem.
        vec![
            ("src/lib.rs", "pub mod foo;\n"),
            (
                "src/foo.rs",
                "pub const A: &str = \"prod.code\";\nmod inner {\n    #[cfg(test)]\n    mod checks;\n}\n",
            ),
            (
                "src/foo/inner/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        // Inline thường lồng trong inline `#[path]`, và ngược lại.
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[path = \"spec\"]\nmod outer {\n    mod mid {\n        #[cfg(test)]\n        mod checks;\n    }\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/mid/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\nmod outer {\n    #[path = \"deep\"]\n    mod inner {\n        #[cfg(test)]\n        mod checks;\n    }\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/outer/deep/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        // Chính inline module `#[path]` bị gate: gate lan xuống
        // khai báo file con bên trong nó.
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\n#[path = \"spec\"]\nmod tests {\n    mod helper;\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/helper.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        // `#[path]` trên khai báo lá trong inline `#[path]`:
        // tương đối với thư mục của inline module bao quanh.
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[path = \"spec\"]\nmod outer {\n    #[cfg(test)]\n    #[path = \"deep.rs\"]\n    mod checks;\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/spec/deep.rs", "pub const T: &str = \"orphan.code\";\n"),
        ],
        // Escape trong `#[path]`: `\u{...}`, `\xNN`, `\\`, `\"`,
        // nối dòng, raw string, và escape trên inline module.
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\n#[path = \"spec/\\u{63}hecks.rs\"]\nmod checks;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\n#[path = \"spec/\\x63hecks.rs\"]\nmod checks;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\n#[path = \"spec\\\\checks.rs\"]\nmod checks;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec\\checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\n#[path = \"spec/che\\\"cks.rs\"]\nmod checks;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/che\"cks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\n#[path = \"spec/\\\n    checks.rs\"]\nmod checks;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\n#[path = r#\"spec/checks.rs\"#]\nmod checks;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
        vec![
            (
                "src/lib.rs",
                "pub mod prod;\n#[path = \"sp\\u{65}c\"]\nmod outer {\n    #[cfg(test)]\n    mod checks;\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ],
    ] {
        assert_eq!(
            production_codes_from_files(&files(&entries)),
            BTreeSet::from(["prod.code".to_owned()]),
            "entries {entries:?}"
        );
    }
}

#[test]
fn dead_cfg_any_gate_does_not_hide_orphans() {
    // Residual vòng 2: vị từ `cfg` hằng-sai (`cfg(any())` và dạng
    // gấp hằng của nó) gate item khỏi mọi lần biên dịch, nên literal
    // trong đó/file khai báo dưới đó không che mã mồ côi; vị từ
    // hằng-đúng thì vẫn là production.
    let source = r#"
        #[cfg(any())]
        const DEAD: &str = "dead.code";
        #[cfg(all(any(), test))]
        fn dead_fn() -> &'static str { "dead.fn" }
        #[cfg(not(all()))]
        mod dead_mod {
            pub const T: &str = "dead.mod";
        }
        #[cfg(any(any(), any()))]
        const DEAD_AGAIN: &str = "dead.again";
        #[cfg(all())]
        pub const ALIVE: &str = "alive.code";
        #[cfg(not(any()))]
        pub const ALIVE_AGAIN: &str = "alive.again";
        pub const AFTER: &str = "after.code";
    "#;
    assert_eq!(
        extract_public_code_literals(&production_source(source)),
        ["alive.code", "alive.again", "after.code"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<String>>()
    );

    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "#[cfg(any())]\nmod dead;\n#[cfg(any())]\n#[path = \"spec\"]\nmod dead_outer {\n    mod helper;\n}\n#[cfg(all())]\npub mod alive;\npub mod prod;\n",
            ),
            ("src/dead.rs", "pub const T: &str = \"orphan.code\";\n"),
            (
                "src/spec/helper.rs",
                "pub const T: &str = \"helper.orphan\";\n"
            ),
            ("src/alive.rs", "pub const A: &str = \"alive.code\";\n"),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        ])),
        BTreeSet::from(["alive.code".to_owned(), "prod.code".to_owned()])
    );

    // Macro không chứa token `mod` thì quét bình thường (literal
    // trong thân `macro_rules!` tính như production, đúng giới hạn
    // đã ghi); `macro_rules!` chứa `mod` thì fail-closed panic bất
    // kể gate (test riêng bên dưới), không còn miễn trừ phía test.
    // Macro invocation bị gate chứa `mod` cũng fail-closed panic
    // (test riêng bên dưới), không đăng ký file con là production.
    assert_eq!(
        production_codes_from_files(&files(&[(
            "src/lib.rs",
            "macro_rules! code {\n    () => { \"macro.code\" };\n}\npub const A: &str = \"prod.code\";\n#[cfg(test)]\nmacro_rules! test_code {\n    () => { \"test.macro\" };\n}\n",
        )])),
        BTreeSet::from(["macro.code".to_owned(), "prod.code".to_owned()])
    );
}

#[test]
#[should_panic(expected = "escape không hỗ trợ")]
fn invalid_escape_in_path_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "#[cfg(test)]\n#[path = \"spec\\qchecks.rs\"]\nmod checks;\n".to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "token `mod` trong macro_rules!")]
fn mod_token_in_macro_rules_is_fail_closed() {
    // Residual vòng 2: khai báo module sinh bởi macro không phân
    // giải tĩnh được nên fail-closed thay vì quét nhầm file test
    // như production (che mã mồ côi).
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "macro_rules! make {\n    () => { mod helper; };\n}\n".to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "token `mod` trong macro invocation")]
fn mod_token_in_macro_invocation_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "some_macro! {\n    mod helper;\n}\n".to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "cfg_attr")]
fn cfg_attr_path_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "#[cfg_attr(test, path = \"spec/checks.rs\")]\nmod checks;\n".to_owned(),
    )]);
}

#[test]
fn cfg_any_all_test_is_always_production_not_gated() {
    // BLOCK vòng 3: giá trị hằng xét trước `test` dương —
    // `cfg(any(all(), test))` luôn biên dịch ở production nên
    // literal/khai báo `mod` dưới đó phải bị quét như production,
    // không bị gate giấu drift; dạng hằng-sai của nó thì gate.
    let source = r#"
        #[cfg(any(all(), test))]
        pub const A: &str = "alpha.code";
        #[cfg(any(test, all()))]
        pub mod inner {
            pub const B: &str = "beta.code";
        }
        #[cfg(any(not(any()), test))]
        pub const C: &str = "gamma.code";
        #[cfg(not(any(all(), test)))]
        pub const DEAD: &str = "dead.code";
        #[cfg(all(any(), test))]
        fn dead_fn() -> &'static str { "dead.fn" }
        pub const AFTER: &str = "after.code";
    "#;
    assert_eq!(
        extract_public_code_literals(&production_source(source)),
        ["alpha.code", "beta.code", "gamma.code", "after.code"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<String>>()
    );

    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "#[cfg(any(all(), test))]\npub mod prod;\n#[cfg(not(any(all(), test)))]\nmod dead;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/dead.rs", "pub const T: &str = \"orphan.code\";\n"),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
}

/// Thông điệp panic từ `catch_unwind`, để assert fail-closed đúng
/// lý do chứ không chỉ "có panic".
fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_default()
}

#[test]
fn cfg_tautology_scans_and_contradiction_gates_over_all_atom_assignments() {
    // BLOCK vòng 4 (F1): giá trị hằng xét mọi phép gán atom, gồm
    // atom `name = "value"`. Hằng-đúng luôn biên dịch ở production
    // nên quét dù chứa `test` dương; hằng-sai không bao giờ biên
    // dịch nên gate dù không chứa `test`.
    for gate in [
        "#[cfg(any(test, not(test)))]",
        "#[cfg(any(not(test), test))]",
        "#[cfg(any(unix, not(unix)))]",
        "#[cfg(not(all(test, not(test))))]",
        "#[cfg(all(any(test, not(test)), any(unix, not(unix))))]",
        "#[cfg(any(all(test, unix), not(test), not(unix)))]",
        "#[cfg(any(feature = \"x\", not(feature = \"x\")))]",
        "#[cfg(any(feature=\"x\",not( feature = \"x\" )))]",
        "#[cfg(any(all(feature = \"x\", unix), not(feature = \"x\"), not(unix)))]",
        "#[cfg(any(feature = \"test\", not(feature = \"test\")))]",
        r#"#[cfg(any(feature = "x", not(feature = "\x78")))]"#,
        r##"#[cfg(any(feature = r#"x"#, not(feature = "x")))]"##,
    ] {
        let source = format!(
            "{gate}\npub const A: &str = \"prod.code\";\npub const AFTER: &str = \"after.code\";\n"
        );
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            BTreeSet::from(["after.code".to_owned(), "prod.code".to_owned()]),
            "gate hằng-đúng {gate:?} phải quét như production"
        );
    }
    // Inner gate hằng-đúng cũng không bỏ file/khối.
    assert_eq!(
        extract_public_code_literals(&production_source(
            "#![cfg(any(test, not(test)))]\npub const A: &str = \"prod.code\";\n"
        )),
        BTreeSet::from(["prod.code".to_owned()])
    );

    for gate in [
        "#[cfg(all(test, not(test)))]",
        "#[cfg(all(not(test), test))]",
        "#[cfg(all(unix, not(unix)))]",
        "#[cfg(not(any(test, not(test))))]",
        "#[cfg(all(feature = \"x\", not(feature = \"x\")))]",
        "#[cfg(all(any(test, unix), not(test), not(unix)))]",
        "#[cfg(all(feature = \"test\", not(feature = \"test\")))]",
        "#[cfg(any(all(test, not(test)), all(unix, not(unix))))]",
    ] {
        let source = format!(
            "{gate}\npub const A: &str = \"orphan.code\";\npub const AFTER: &str = \"after.code\";\n"
        );
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            BTreeSet::from(["after.code".to_owned()]),
            "gate hằng-sai {gate:?} phải loại khỏi quét, production sau đó vẫn quét"
        );
    }
    // Inner gate hằng-sai bỏ cả file dù không chứa `test`.
    assert!(
        extract_public_code_literals(&production_source(
            "#![cfg(all(unix, not(unix)))]\npub const A: &str = \"orphan.code\";\n"
        ))
        .is_empty()
    );

    // Vị từ không hằng giữ policy cũ: chứa `test` dương thì gate,
    // còn lại quét. Atom `feature = "x"`/`feature = "y"` độc lập
    // nên các dạng trộn hai giá trị không phải hằng-đúng/hằng-sai.
    for (gate, scanned) in [
        ("#[cfg(any(test, unix))]", false),
        ("#[cfg(all(test, unix))]", false),
        ("#[cfg(any(test, not(unix)))]", false),
        (
            "#[cfg(any(test, feature = \"x\", not(feature = \"y\")))]",
            false,
        ),
        ("#[cfg(any(not(test), unix))]", true),
        ("#[cfg(all(not(test), unix))]", true),
        ("#[cfg(any(feature = \"x\", feature = \"y\"))]", true),
        ("#[cfg(all(feature = \"x\", not(feature = \"y\")))]", true),
        ("#[cfg(all(unix, not(test)))]", true),
    ] {
        let source = format!(
            "{gate}\npub const A: &str = \"prod.code\";\npub const AFTER: &str = \"after.code\";\n"
        );
        let expected = if scanned {
            BTreeSet::from(["after.code".to_owned(), "prod.code".to_owned()])
        } else {
            BTreeSet::from(["after.code".to_owned()])
        };
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            expected,
            "gate không hằng {gate:?} giữ policy cũ"
        );
    }

    // Khai báo `mod` dưới vị từ hằng-đúng là production, dưới vị từ
    // hằng-sai là file chết bị loại, kể cả atom `name = "value"`.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "#[cfg(any(test, not(test)))]\npub mod prod;\n#[cfg(any(feature = \"x\", not(feature = \"x\")))]\npub mod feat;\n#[cfg(all(unix, not(unix)))]\nmod dead;\n#[cfg(all(feature = \"x\", not(feature = \"x\")))]\nmod dead_feat;\n#[cfg(all(test, not(test)))]\nmod dead_test;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/feat.rs", "pub const A: &str = \"feat.code\";\n"),
            ("src/dead.rs", "pub const T: &str = \"orphan.code\";\n"),
            ("src/dead_feat.rs", "pub const T: &str = \"feat.orphan\";\n"),
            ("src/dead_test.rs", "pub const T: &str = \"test.orphan\";\n"),
        ])),
        BTreeSet::from(["feat.code".to_owned(), "prod.code".to_owned()])
    );
}

#[test]
fn gated_macro_invocation_call_or_index_continuation_is_fail_closed() {
    // BLOCK vòng 4 (F2): macro invocation bị gate mà ngay sau
    // delimiter là `(` (call) hoặc `[` (index) là một phần của biểu
    // thức lớn hơn, span item độc lập không chắc chắn nên
    // fail-closed panic thay vì bỏ thân macro rồi quét continuation
    // như production độc lập.
    for source in [
        "#[cfg(test)]\nfoo!{}(\"orphan.code\");\n",
        "#[cfg(test)]\nfoo!{}[\"orphan.code\"];\n",
        "#[cfg(test)]\nfoo!(\"x\") (\"orphan.code\");\n",
        "#[cfg(test)]\nfoo![\"x\"] [\"orphan.code\"];\n",
        "#[cfg(test)]\nfoo::bar!{} /* continuation */ (\"orphan.code\");\n",
        "#[cfg(test)]\n::foo!{}\n[\"orphan.code\"];\n",
        "#[cfg(any())]\nfoo!{}(\"orphan.code\");\n",
        "#[cfg(all(test, not(test)))]\nfoo!{}[0];\n",
        "fn f() {\n    #[cfg(test)]\n    foo!{}(\"orphan.code\");\n}\n",
        "fn f() {\n    #[cfg(test)]\n    foo!{}[0];\n}\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("continuation của gated macro phải panic fail-closed");
        assert!(
            panic_message(payload).contains("chuyển vào `mod tests`"),
            "source {source:?}"
        );
    }
    // Qua đường phân giải khai báo `mod` cũng panic, không chỉ khi
    // trích phần production của từng file.
    let result = std::panic::catch_unwind(|| {
        production_codes_from_files(&[(
            PathBuf::from("src/lib.rs"),
            "#[cfg(test)]\nfoo!{}(\"orphan.code\");\n".to_owned(),
        )])
    });
    let payload = result.expect_err("continuation của gated macro phải panic fail-closed");
    assert!(panic_message(payload).contains("chuyển vào `mod tests`"));

    // Đối chứng: gated macro invocation kết thúc bằng `;` rồi
    // production sau đó vẫn quét; sau item khối bị gate, `(`/`[`
    // mở câu biểu thức production kế tiếp vẫn quét; macro
    // invocation production có continuation vẫn quét bình thường.
    assert_eq!(
        extract_public_code_literals(&production_source(
            "#[cfg(test)]\nfoo!{};\npub const AFTER: &str = \"after.code\";\n"
        )),
        BTreeSet::from(["after.code".to_owned()])
    );
    assert_eq!(
        extract_public_code_literals(&production_source(
            "fn f() {\n    #[cfg(test)]\n    fn helper() {}\n    (\"after.code\");\n    [\"array.code\"];\n}\n"
        )),
        BTreeSet::from(["after.code".to_owned(), "array.code".to_owned()])
    );
    assert_eq!(
        extract_public_code_literals(&production_source(
            "foo!{}(\"prod.code\");\nfoo!{}[\"index.code\"];\n"
        )),
        BTreeSet::from(["index.code".to_owned(), "prod.code".to_owned()])
    );
}

#[test]
fn macro_rules_containing_mod_is_fail_closed_regardless_of_gate() {
    // BLOCK vòng 4 (F3): `macro_rules!` chứa token `mod <tên>` panic
    // bất kể gate của chính định nghĩa, không còn miễn trừ phía test
    // như vòng trước.
    for source in [
        "#[cfg(test)]\nmacro_rules! m { () => { mod helper; }; }\n",
        "#[cfg(any())]\nmacro_rules! m { () => { mod helper; }; }\n",
        "#[cfg(all(unix, not(unix)))]\nmacro_rules! m { () => { mod helper; }; }\n",
        "#[cfg(any(test, not(test)))]\nmacro_rules! m { () => { mod helper; }; }\n",
        "macro_rules! m { () => { mod helper {} }; }\n",
        "#[cfg(test)]\nmacro_rules! m { () => { pub mod helper; }; }\n",
        // Ngữ cảnh gated bao quanh cũng không miễn trừ, kể cả khi
        // chỉ trích phần production của file.
        "#[cfg(test)]\nmod tests {\n    macro_rules! m { () => { mod helper; }; }\n}\n",
        "mod outer {\n    #![cfg(test)]\n    macro_rules! m { () => { mod helper; }; }\n}\n",
        "#[cfg(test)]\nfn f() {\n    macro_rules! m { () => { mod helper; }; }\n}\n",
        "#![cfg(test)]\nmacro_rules! m { () => { mod helper; }; }\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("macro_rules chứa mod phải panic fail-closed bất kể gate");
        assert!(
            panic_message(payload).contains("token `mod` trong macro_rules!"),
            "source {source:?}"
        );
    }

    // Ngữ cảnh gated bao quanh và file test tách riêng cũng không
    // miễn trừ: đường phân giải khai báo quét mọi file.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for entries in [
        vec![(
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    macro_rules! m { () => { mod helper; }; }\n}\n",
        )],
        vec![(
            "src/lib.rs",
            "mod outer {\n    #![cfg(test)]\n    macro_rules! m { () => { mod helper; }; }\n}\n",
        )],
        vec![(
            "src/lib.rs",
            "#[cfg(test)]\nfn f() {\n    macro_rules! m { () => { mod helper; }; }\n}\n",
        )],
        vec![
            ("src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
            (
                "src/tests.rs",
                "macro_rules! m { () => { mod helper; }; }\n",
            ),
        ],
        vec![(
            "src/lib.rs",
            "#![cfg(test)]\nmacro_rules! m { () => { mod helper; }; }\n",
        )],
    ] {
        let entries = files(&entries);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("macro_rules chứa mod phải panic fail-closed bất kể gate");
        assert!(
            panic_message(payload).contains("token `mod` trong macro_rules!"),
            "entries phải panic vì macro_rules chứa mod"
        );
    }

    // Đối chứng: `macro_rules!` không chứa token `mod <tên>` (kể cả
    // `mod` trong chuỗi/comment hay định danh chứa `mod`) quét bình
    // thường, literal production trong thân vẫn tính, thân bị gate
    // vẫn bị bỏ.
    assert_eq!(
        production_codes_from_files(&files(&[(
            "src/lib.rs",
            "macro_rules! code { () => { \"macro.code\" }; }\n#[cfg(test)]\nmacro_rules! test_code { () => { \"test.macro\" }; }\nmacro_rules! words { () => { \"mod helper;\" }; }\n// macro_rules! commented { () => { mod helper; }; }\nmacro_rules! idents { () => { mod_helper; module; }; }\npub const A: &str = \"prod.code\";\n",
        )])),
        BTreeSet::from(["macro.code".to_owned(), "prod.code".to_owned()])
    );
}

#[test]
fn cfg_attr_applying_cfg_or_cfg_attr_is_fail_closed() {
    // BLOCK vòng 5 (G1): `cfg_attr` áp `cfg(...)`/`cfg_attr(...)`
    // là fail-closed panic bất kể vị từ/ngữ cảnh: gate hiệu lực phụ
    // thuộc hai lớp vị từ (`cfg_attr(not(test), cfg(any()))` và
    // `cfg_attr(all(), cfg(test))` chỉ tồn tại phía test), bỏ qua
    // sẽ quét literal phía test như production che mã mồ côi.
    for source in [
        "#[cfg_attr(all(), cfg(test))]\npub const A: &str = \"orphan.code\";\n",
        "#[cfg_attr(not(test), cfg(any()))]\npub const A: &str = \"orphan.code\";\n",
        "#[cfg_attr(test, cfg(unix))]\npub const A: &str = \"orphan.code\";\n",
        // Lồng nhau: lớp ngoài áp chính `cfg_attr`, bất kể lớp
        // trong áp `cfg` hay attribute lành.
        "#[cfg_attr(all(), cfg_attr(all(), cfg(test)))]\npub const A: &str = \"orphan.code\";\n",
        "#[cfg_attr(all(), cfg_attr(all(), allow(dead_code)))]\npub const A: &str = \"orphan.code\";\n",
        // Inner attribute ở đầu file/khối.
        "#![cfg_attr(all(), cfg(test))]\npub const A: &str = \"orphan.code\";\n",
        "mod outer {\n    #![cfg_attr(all(), cfg(test))]\n    pub const A: &str = \"orphan.code\";\n}\n",
        // Raw identifier và tiền tố `::`, khoảng trắng/comment tùy ý.
        "#[r#cfg_attr(all(), r#cfg(test))]\npub const A: &str = \"orphan.code\";\n",
        "#[cfg_attr(all(), r#cfg_attr(all(), cfg(test)))]\npub const A: &str = \"orphan.code\";\n",
        "#[cfg_attr(all(), ::cfg(test))]\npub const A: &str = \"orphan.code\";\n",
        "#[::cfg_attr(all(), cfg(test))]\npub const A: &str = \"orphan.code\";\n",
        "#[ cfg_attr ( all() , /* áp */ cfg ( test ) ) ]\npub const A: &str = \"orphan.code\";\n",
        // Nhiều attribute được áp: `cfg` không đứng đầu vẫn bắt.
        "#[cfg_attr(all(), allow(dead_code), cfg(test))]\npub const A: &str = \"orphan.code\";\n",
        // Gate bao quanh không miễn trừ.
        "#[cfg(test)]\nmod tests {\n    #[cfg_attr(all(), cfg(test))]\n    pub const A: &str = \"orphan.code\";\n}\n",
        "#[cfg(test)]\nfn f() {\n    #[cfg_attr(all(), cfg(test))]\n    pub const A: &str = \"orphan.code\";\n}\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("cfg_attr áp cfg/cfg_attr phải panic fail-closed");
        assert!(
            panic_message(payload).contains("cfg_attr(..., cfg"),
            "source {source:?}"
        );
    }

    // Qua đường phân giải khai báo `mod`/file test tách riêng cũng
    // panic, không chỉ khi trích phần production của từng file.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for entries in [
        vec![
            (
                "src/lib.rs",
                "#[cfg_attr(all(), cfg(test))]\nmod checks;\npub mod prod;\n",
            ),
            ("src/checks.rs", "pub const T: &str = \"orphan.code\";\n"),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        ],
        vec![
            ("src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
            (
                "src/tests.rs",
                "#[cfg_attr(all(), cfg(test))]\npub const A: &str = \"orphan.code\";\n",
            ),
        ],
    ] {
        let entries = files(&entries);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("cfg_attr áp cfg/cfg_attr phải panic fail-closed");
        assert!(
            panic_message(payload).contains("cfg_attr(..., cfg"),
            "entries phải panic vì cfg_attr áp cfg/cfg_attr"
        );
    }

    // Đối chứng: `cfg_attr` áp attribute khác vẫn là production và
    // bị quét, kể cả `doc(cfg(...))` (áp `doc`, không áp `cfg`),
    // token `cfg`/`path =` trong chuỗi, và vị từ chứa chuỗi "cfg".
    for source in [
        "#[cfg_attr(test, allow(dead_code))]\npub const A: &str = \"prod.code\";\n",
        "#[cfg_attr(all(), allow(dead_code), allow(unexpected_cfgs))]\npub const A: &str = \"prod.code\";\n",
        "#[cfg_attr(docsrs, doc(cfg(feature = \"x\")))]\npub const A: &str = \"prod.code\";\n",
        "#[cfg_attr(test, doc = \"cfg(test) path = \\\"x\\\"\")]\npub const A: &str = \"prod.code\";\n",
        "#[cfg_attr(feature = \"cfg\", allow(dead_code))]\npub const A: &str = \"prod.code\";\n",
    ] {
        assert_eq!(
            extract_public_code_literals(&production_source(source)),
            BTreeSet::from(["prod.code".to_owned()]),
            "source {source:?} phải quét như production"
        );
    }
}

#[test]
fn mod_metavar_in_macro_is_fail_closed() {
    // BLOCK vòng 5 (G2): `mod $metavar` trong thân macro là
    // fail-closed panic bất kể gate/ngữ cảnh: tên module sinh từ
    // metavariable không phân giải tĩnh được, không đăng ký/loại
    // file con đúng được (file con sẽ bị quét như production và
    // che mã mồ côi).
    for source in [
        "macro_rules! m { ($name:ident) => { mod $name; }; }\n",
        "#[cfg(test)]\nmacro_rules! m { ($name:ident) => { mod $name; }; }\n",
        "#[cfg(any())]\nmacro_rules! m { ($name:ident) => { pub mod $name; }; }\n",
        "macro_rules! m { ($name:ident) => { mod $($name)?; }; }\n",
        "macro_rules! m { ($name:ident) => { mod /* tên */ $name; }; }\n",
        "macro_rules! m { ($name:ident) => { r#mod $name; }; }\n",
        // Ngữ cảnh gated bao quanh cũng không miễn trừ.
        "#[cfg(test)]\nmod tests {\n    macro_rules! m { ($name:ident) => { mod $name; }; }\n}\n",
        "mod outer {\n    #![cfg(test)]\n    macro_rules! m { ($name:ident) => { mod $name; }; }\n}\n",
        "#[cfg(test)]\nfn f() {\n    macro_rules! m { ($name:ident) => { mod $name; }; }\n}\n",
        "#![cfg(test)]\nmacro_rules! m { ($name:ident) => { mod $name; }; }\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("mod $metavar trong macro_rules! phải panic fail-closed");
        assert!(
            panic_message(payload).contains("token `mod` trong macro_rules!"),
            "source {source:?}"
        );
    }

    // Macro invocation chứa `mod $metavar` panic qua đường phân
    // giải khai báo, kể cả trong inline module/inner-gate đã gated
    // (nơi `mod <tên>` còn ghi gated được) và file test tách riêng.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for entries in [
        vec![("src/lib.rs", "some_macro! { mod $name; }\n")],
        vec![("src/lib.rs", "#[cfg(test)]\nsome_macro! { mod $name; }\n")],
        vec![(
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    some_macro! { mod $name; }\n}\n",
        )],
        vec![(
            "src/lib.rs",
            "mod outer {\n    #![cfg(test)]\n    some_macro! { mod $name; }\n}\n",
        )],
        // `mod <tên>` đứng trước không che `mod $metavar` đứng sau.
        vec![(
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    some_macro! { mod helper; mod $name; }\n}\n",
        )],
        vec![
            ("src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
            ("src/tests.rs", "some_macro! { mod $name; }\n"),
        ],
    ] {
        let entries = files(&entries);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("mod $metavar trong macro invocation phải panic");
        assert!(
            panic_message(payload).contains("token `mod` trong macro invocation"),
            "entries phải panic vì mod $metavar trong macro invocation"
        );
    }

    // Đối chứng: macro dùng metavariable không kèm `mod`, `mod`
    // trong chuỗi/comment, và invocation `mod <tên>` trong
    // `mod tests` (ghi gated, file con bị loại) vẫn hoạt động.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "macro_rules! m { ($name:ident) => { $name; }; }\nmacro_rules! words { () => { \"mod $name;\" }; }\n// macro_rules! commented { ($name:ident) => { mod $name; }; }\npub mod prod;\n#[cfg(test)]\nmod tests {\n    some_macro! { mod helper; }\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/tests/helper.rs",
                "pub const T: &str = \"orphan.code\";\n"
            ),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
}

#[test]
fn pattern_whitespace_variants_are_rust_whitespace() {
    // BLOCK vòng 6 (B1): khoảng trắng Rust là đúng
    // `Pattern_White_Space` — VT/FF/NEL/LRM/RLM/LS/PS (cộng ASCII)
    // giữa các token phải được parser bỏ qua như rustc, nếu không
    // gate không nhận ra/`mod` không đăng ký và literal phía test
    // che mã mồ côi.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for ws in [
        "\t", "\u{b}", "\u{c}", "\r", "\u{85}", "\u{200e}", "\u{200f}", "\u{2028}", "\u{2029}",
    ] {
        // Gate cách nhau bằng `ws` ở mọi vị trí token của attribute.
        let source = format!(
            "#[{ws}cfg{ws}({ws}any{ws}({ws}test{ws},{ws}unix{ws}){ws}){ws}]\n\
             mod tests {{\n    const T: &str = \"orphan.code\";\n}}\n\
             pub const A: &str = \"prod.code\";\n"
        );
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            BTreeSet::from(["prod.code".to_owned()]),
            "gate cách bằng {ws:?} phải bỏ literal phía test"
        );
        // Khai báo `mod` cách nhau bằng `ws`: file test bị loại,
        // file production vẫn quét.
        let lib = format!("#[cfg(test)]\nmod{ws}tests{ws};\npub{ws}mod{ws}prod{ws};\n");
        assert_eq!(
            production_codes_from_files(&files(&[
                ("src/lib.rs", &lib),
                ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
                ("src/tests.rs", "pub const T: &str = \"orphan.code\";\n"),
            ])),
            BTreeSet::from(["prod.code".to_owned()]),
            "khai báo mod cách bằng {ws:?} phải đăng ký đúng"
        );
        // Inner gate sau `ws` ở đầu khối vẫn là đầu khối.
        let source = format!(
            "mod outer {{\n{ws}#![cfg(test)]\n    const T: &str = \"orphan.code\";\n}}\n\
             pub const A: &str = \"prod.code\";\n"
        );
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            BTreeSet::from(["prod.code".to_owned()]),
            "inner gate sau {ws:?} ở đầu khối phải bỏ phần gated"
        );
    }

    // Đối chứng: ký tự trắng Unicode ngoài `Pattern_White_Space`
    // (NBSP/EM SPACE) không phải khoảng trắng Rust — parser không
    // được bỏ qua chúng để nhận gate mà rustc không nhận.
    for not_ws in ["\u{a0}", "\u{2003}"] {
        let source = format!("#[cfg{not_ws}(test)]\npub const A: &str = \"orphan.code\";\n");
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            BTreeSet::from(["orphan.code".to_owned()]),
            "{not_ws:?} không phải khoảng trắng Rust nên không gate"
        );
    }

    // Comment dòng chỉ kết thúc tại `\n` như rustc: LS/PS/NEL/VT
    // trong comment không mở lại code phía sau trên cùng dòng.
    for ws in ["\u{b}", "\u{85}", "\u{2028}", "\u{2029}"] {
        let source = format!(
            "// #[cfg(test)]{ws}const T: &str = \"orphan.code\";\n\
             pub const A: &str = \"prod.code\";\n"
        );
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            BTreeSet::from(["prod.code".to_owned()]),
            "{ws:?} trong comment dòng không kết thúc comment"
        );
    }

    // Nối dòng chuỗi: chỉ space/tab/`\r`/`\n` đầu dòng tiếp theo bị
    // bỏ; VT/NEL/LRM/NBSP được rustc giữ nguyên trong giá trị
    // `#[path]`, nên file phân giải phải mang đúng ký tự đó.
    for kept in ["\u{b}", "\u{85}", "\u{200e}", "\u{a0}"] {
        let lib = format!(
            "#[cfg(test)]\n#[path = \"spec/{bs}\n{kept}checks.rs\"]\nmod checks;\n\
             pub mod prod;\n",
            bs = '\\'
        );
        let checks_path = format!("src/spec/{kept}checks.rs");
        assert_eq!(
            production_codes_from_files(&files(&[
                ("src/lib.rs", &lib),
                ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
                (&checks_path, "pub const T: &str = \"orphan.code\";\n"),
            ])),
            BTreeSet::from(["prod.code".to_owned()]),
            "ký tự {kept:?} sau nối dòng phải được giữ trong #[path]"
        );
    }
    // Nối dòng `\` + CRLF + space/tab vẫn bỏ đúng như rustc.
    let lib = format!(
        "#[cfg(test)]\n#[path = \"spec/{bs}\r\n \tchecks.rs\"]\nmod checks;\n         pub mod prod;\n",
        bs = '\\'
    );
    assert_eq!(
        production_codes_from_files(&files(&[
            ("src/lib.rs", &lib),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/spec/checks.rs",
                "pub const T: &str = \"orphan.code\";\n"
            ),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
    // `\` kèm space/VT/NBSP trước newline là escape không hợp lệ
    // ở rustc: fail-closed panic thay vì đoán giá trị đường dẫn.
    for invalid in [" ", "\u{b}", "\u{a0}"] {
        let lib = format!(
            "#[cfg(test)]\n#[path = \"spec/{bs}{invalid}\nchecks.rs\"]\nmod checks;\n",
            bs = '\\'
        );
        let entries = files(&[("src/lib.rs", &lib)]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("escape khoảng trắng không hợp lệ phải panic");
        assert!(
            panic_message(payload).contains("escape"),
            "escape {invalid:?} phải panic vì không hợp lệ"
        );
    }
}

#[test]
fn mod_token_in_macro_any_following_token_is_fail_closed() {
    // BLOCK vòng 6 (B2): mọi token `mod` trong thân macro đều
    // fail-closed panic bất kể token kế tiếp là gì, trừ dạng đường
    // dẫn `::mod::`. Trước đây chỉ `mod <tên>`/`mod $metavar` bị
    // bắt, `mod;`/`mod {}`/`mod ::x`/... lọt qua.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for body in [
        "mod;",
        "mod {}",
        "mod ()",
        "mod []",
        "mod ::helper;",
        "::mod;",
        "mod::helper;",
        "mod \"helper\";",
        "mod 'x';",
        "mod 123;",
        "mod =",
        "mod ,",
        "mod",
        "r#mod;",
        "pub mod;",
        "mod /* tên */;",
        "mod\u{2028};",
        "mod\u{85}$name;",
    ] {
        // Trong `macro_rules!`: panic bất kể gate/ngữ cảnh.
        for source in [
            format!("macro_rules! m {{ () => {{ {body} }}; }}\n"),
            format!("#[cfg(test)]\nmacro_rules! m {{ () => {{ {body} }}; }}\n"),
            format!(
                "#[cfg(test)]\nmod tests {{\n    macro_rules! m {{ () => {{ {body} }}; }}\n}}\n"
            ),
        ] {
            let result = std::panic::catch_unwind(|| production_source(&source));
            let payload =
                result.expect_err("token mod trong macro_rules! phải panic bất kể token kế");
            assert!(
                panic_message(payload).contains("token `mod` trong macro_rules!"),
                "source {source:?}"
            );
        }
        // Trong macro invocation: production, bị gate, và trong
        // inline module đã gated đều panic (tên không tĩnh nên
        // không ghi gated/loại file con được).
        for entries in [
            vec![("src/lib.rs", format!("some_macro! {{ {body} }}\n"))],
            vec![(
                "src/lib.rs",
                format!("#[cfg(test)]\nsome_macro! {{ {body} }}\n"),
            )],
            vec![(
                "src/lib.rs",
                format!("#[cfg(test)]\nmod tests {{\n    some_macro! {{ {body} }}\n}}\n"),
            )],
            vec![(
                "src/lib.rs",
                format!("mod outer {{\n    #![cfg(test)]\n    some_macro! {{ {body} }}\n}}\n"),
            )],
        ] {
            let entries: Vec<(PathBuf, String)> = entries
                .into_iter()
                .map(|(path, source)| (PathBuf::from(path), source))
                .collect();
            let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
            let payload =
                result.expect_err("token mod trong macro invocation phải panic bất kể token kế");
            assert!(
                panic_message(payload).contains("token `mod` trong macro invocation"),
                "body {body:?} phải panic vì token mod trong macro invocation"
            );
        }
    }

    // Đối chứng: dạng đường dẫn `::mod::` không phải khai báo
    // module nên không panic, kể cả khoảng trắng/comment quanh hai
    // `::` và raw identifier.
    for body in [
        "a::mod::b",
        "::mod::b",
        "a :: mod :: b",
        "a::r#mod::b",
        "a::/*c*/mod/*c*/::b",
        "a::\u{2028}mod\u{2028}::b",
        "\"mod;\"",
        "// mod;\n        a::b",
    ] {
        let source = format!(
            "macro_rules! m {{ () => {{ {body} }}; }}\npub const A: &str = \"prod.code\";\n"
        );
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            BTreeSet::from(["prod.code".to_owned()]),
            "body {body:?} không được panic/quét nhầm"
        );
        let lib = format!("some_macro! {{ {body} }}\npub mod prod;\n");
        assert_eq!(
            production_codes_from_files(&files(&[
                ("src/lib.rs", &lib),
                ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ])),
            BTreeSet::from(["prod.code".to_owned()]),
            "body {body:?} trong invocation không được panic"
        );
    }
    // `mod <tên>` trong `mod tests` vẫn ghi gated như cũ.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\nmod tests {\n    some_macro! { mod helper; }\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/tests/helper.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
}

#[test]
fn include_production_registers_and_unresolvable_is_fail_closed() {
    // BLOCK vòng 6 (B3): `include!` production phải đăng ký file
    // nạp vào như production (thắng khai báo phía test), `include!`
    // phía test loại file đó, còn `include!` production không tĩnh
    // hoặc trỏ ngoài tập quét là fail-closed panic.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    // Mọi dạng lời gọi dựng sẵn/đường dẫn tĩnh đều đăng ký
    // production: file cũng khai báo phía test vẫn được quét, và
    // đối số `"gen.rs"` không bị trích như literal mã.
    for invocation in [
        "include!(\"gen.rs\");",
        "std::include!(\"gen.rs\");",
        "core::include!(\"gen.rs\");",
        "::std::include!(\"gen.rs\");",
        "include![\"gen.rs\"];",
        "include!{ \"gen.rs\" }",
        "include!(r#\"gen.rs\"#);",
        "include!(\"\\u{67}en.rs\");",
        "include!(\"gen.rs\",);",
        "include\u{2028}!(\u{85}\"gen.rs\"\u{200e});",
        "include!(\"./gen.rs\");",
        "include!(\"spec/../gen.rs\");",
        "include!(/* đường dẫn */ \"gen.rs\" /* hết */);",
        "std\u{2028}::\u{85}include!(\"gen.rs\");",
    ] {
        let lib = format!("#[cfg(test)]\n#[path = \"gen.rs\"]\nmod gen_test;\n{invocation}\n");
        assert_eq!(
            production_codes_from_files(&files(&[
                ("src/lib.rs", &lib),
                ("src/gen.rs", "pub const A: &str = \"prod.code\";\n"),
            ])),
            BTreeSet::from(["prod.code".to_owned()]),
            "invocation {invocation:?} phải đăng ký gen.rs là production"
        );
    }
    // Đường dẫn tương đối với thư mục chứa file gọi, không phải
    // thư mục module inline bao quanh.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "#[cfg(test)]\n#[path = \"gen.rs\"]\nmod gen_test;\n\
                 mod inner {\n    include!(\"gen.rs\");\n}\n",
            ),
            ("src/gen.rs", "pub const A: &str = \"prod.code\";\n"),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
    // `include!` phía test loại file nạp vào, ở mọi ngữ cảnh gate.
    for lib in [
        "pub mod prod;\n#[cfg(test)]\ninclude!(\"checks.rs\");\n",
        "pub mod prod;\n#[cfg(any())]\ninclude!(\"checks.rs\");\n",
        "pub mod prod;\n#[cfg(test)]\nmod tests {\n    include!(\"checks.rs\");\n}\n",
        "pub mod prod;\nmod outer {\n    #![cfg(test)]\n    include!(\"checks.rs\");\n}\n",
        "pub mod prod;\n#[cfg(test)]\nfn f() {\n    include!(\"checks.rs\");\n}\n",
    ] {
        assert_eq!(
            production_codes_from_files(&files(&[
                ("src/lib.rs", lib),
                ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
                ("src/checks.rs", "pub const T: &str = \"orphan.code\";\n"),
            ])),
            BTreeSet::from(["prod.code".to_owned()]),
            "lib {lib:?}: include phía test phải loại checks.rs"
        );
    }
    // File test tách riêng include file con: file con là phía
    // test; include không phân giải được trong file test thì bỏ qua.
    assert_eq!(
        production_codes_from_files(&files(&[
            ("src/lib.rs", "pub mod prod;\n#[cfg(test)]\nmod tests;\n",),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/tests.rs",
                "include!(\"checks.rs\");\ninclude!(\"../outside.rs\");\n",
            ),
            ("src/checks.rs", "pub const T: &str = \"orphan.code\";\n"),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
    // `include!` gated không tĩnh/ngoài tập quét: bỏ qua, không panic.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\ninclude!(\"../outside.rs\");\n\
                 #[cfg(test)]\ninclude!(concat!(\"a\", \".rs\"));\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
    // `include_str!`/`include_bytes!` chỉ nạp dữ liệu: không đăng
    // ký/panic theo tập quét, đối số đường dẫn không phải literal mã.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "pub const S: &str = include_str!(\"notes.txt\");\n\
                 pub const B: &[u8] = include_bytes!(\"data.bin\");\n\
                 pub mod prod;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );

    // `include!` production không tĩnh hoặc ngoài tập quét: panic.
    for lib in [
        "include!(\"../outside.rs\");\n",
        "include!(\"spec/missing.rs\");\n",
        "include!(\"/tmp/outside.rs\");\n",
        "include!(\"gen.txt\");\n",
        "include!(concat!(\"gen\", \".rs\"));\n",
        "include!(env!(\"OUT_DIR\"));\n",
        "include!(PATH);\n",
        "include!();\n",
        "include!(\"gen.rs\", \"other.rs\");\n",
        "include!(b\"gen.rs\");\n",
        "fn f() {\n    include!(\"../outside.rs\");\n}\n",
        "#[cfg(test)]\nfn t() {}\ninclude!(\"../outside.rs\");\n",
        "#[cfg(not(test))]\ninclude!(\"../outside.rs\");\n",
    ] {
        let entries = files(&[("src/lib.rs", lib)]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("include production không phân giải phải panic");
        assert!(
            panic_message(payload).contains("include! production"),
            "lib {lib:?} phải panic vì include production"
        );
    }
    // Trong file mồ côi trong gốc quét cũng là production.
    let entries = files(&[
        ("src/lib.rs", "pub mod prod;\n"),
        ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        ("src/orphan.rs", "include!(\"../outside.rs\");\n"),
    ]);
    let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
    let payload = result.expect_err("include trong file mồ côi phải panic");
    assert!(panic_message(payload).contains("include! production"));

    // Token `include!` trong thân macro: `macro_rules!` panic bất
    // kể gate, invocation production/bị gate panic, invocation
    // trong inline module đã gated ghi lời gọi là gated.
    for source in [
        "macro_rules! m { () => { include!(\"gen.rs\"); }; }\n",
        "#[cfg(test)]\nmacro_rules! m { () => { include!(\"gen.rs\"); }; }\n",
        "#[cfg(test)]\nmod tests {\n    macro_rules! m { () => { include!(\"gen.rs\"); }; }\n}\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("include trong macro_rules! phải panic");
        assert!(
            panic_message(payload).contains("trong macro_rules!"),
            "source {source:?}"
        );
    }
    for lib in [
        "some_macro! { include!(\"gen.rs\"); }\n",
        "#[cfg(test)]\nsome_macro! { include!(\"gen.rs\"); }\n",
        "#[cfg(test)]\nfn f() {\n    some_macro! { include!(\"gen.rs\"); }\n}\n",
    ] {
        let entries = files(&[("src/lib.rs", lib)]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("include trong macro invocation phải panic");
        assert!(
            panic_message(payload).contains("token `include!` trong macro invocation"),
            "lib {lib:?}"
        );
    }
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\nmod tests {\n    \
                 some_macro! { include!(\"checks.rs\"); }\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/checks.rs", "pub const T: &str = \"orphan.code\";\n"),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
}

#[test]
fn production_mod_decl_unresolved_is_fail_closed() {
    // BLOCK vòng 6 (B4): khai báo `mod` production không phân giải
    // được vào tập quét (path `.txt`/ngoài gốc/thiếu file) là
    // fail-closed panic; khai báo phía test/gated thì bỏ qua.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for lib in [
        "pub mod missing;\n",
        "#[path = \"checks.txt\"]\npub mod checks;\n",
        "#[path = \"../outside.rs\"]\npub mod outside;\n",
        "#[path = \"/tmp/outside.rs\"]\npub mod outside;\n",
        "#[path = \"spec/missing.rs\"]\npub mod missing;\n",
        "#[path = \"../spec\"]\nmod outer {\n    pub mod checks;\n}\n",
        "mod outer {\n    pub mod checks;\n}\n",
        "#[cfg(test)]\nfn t() {}\npub mod missing;\n",
        "#[cfg(not(test))]\npub mod missing;\n",
        "#[cfg(any(all(), test))]\npub mod missing;\n",
    ] {
        let entries = files(&[("src/lib.rs", lib)]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("mod production không phân giải phải panic");
        assert!(
            panic_message(payload).contains("không phân giải vào tập quét"),
            "lib {lib:?} phải panic vì không phân giải vào tập quét"
        );
    }
    // Khai báo trong file mồ côi trong gốc quét, và trong file
    // được `include!` production, cũng là production.
    for entries in [
        files(&[
            ("src/lib.rs", "pub mod prod;\n"),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/orphan.rs", "pub mod missing;\n"),
        ]),
        files(&[
            ("src/lib.rs", "include!(\"gen.rs\");\n"),
            ("src/gen.rs", "pub mod missing;\n"),
        ]),
    ] {
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("mod production không phân giải phải panic");
        assert!(
            panic_message(payload).contains("không phân giải vào tập quét"),
            "entries phải panic vì không phân giải vào tập quét"
        );
    }

    // Đối chứng: khai báo phía test/gated không phân giải được thì
    // bỏ qua, kể cả trong file test tách riêng/item bị gate.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\nmod missing;\n\
                 #[cfg(any())]\n#[path = \"checks.txt\"]\nmod checks;\n\
                 #[cfg(test)]\n#[path = \"../outside.rs\"]\nmod outside;\n\
                 #[cfg(test)]\nfn f() {\n    mod inner_missing;\n}\n\
                 mod outer {\n    #![cfg(test)]\n    mod inner_missing2;\n}\n\
                 #[cfg(test)]\nmod tests;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/tests.rs",
                "mod missing;\n#[path = \"../outside.rs\"]\nmod outside;\n",
            ),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
    // Khai báo production phân giải được vẫn quét đúng, đối số
    // `#[path]` tên file trần không bị trích như literal mã.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "#[path = \"checks.rs\"]\npub mod checks;\n\
                 #[path = \"spec/../prod.rs\"]\npub mod prod;\n",
            ),
            ("src/checks.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/prod.rs", "pub const B: &str = \"other.code\";\n"),
        ])),
        BTreeSet::from(["other.code".to_owned(), "prod.code".to_owned()])
    );
}

#[test]
fn include_alias_via_use_reexport_rename_is_fail_closed() {
    // BLOCK vòng 7 (lỗ 1): alias `include`/`include_str`/
    // `include_bytes` qua `use`/re-export/rename, rename/glob
    // crate `std`/`core`, và invocation đường dẫn lạ kết thúc
    // bằng `include*` đều fail-closed panic bất kể gate/ngữ
    // cảnh/file test/thân macro: chỉ lời gọi trực tiếp dựng sẵn
    // mới được đăng ký/xoá trắng đúng.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for lib in [
        "use std::include as inc;\ninc!(\"gen.rs\");\n",
        "use core::include as inc;\ninc!(\"gen.rs\");\n",
        "pub use std::include as load;\n",
        "pub use std::include;\ncrate::include!(\"gen.rs\");\n",
        "use std::include;\nself::include!(\"gen.rs\");\n",
        "use std::{include as inc};\ninc!(\"gen.rs\");\n",
        "use std::{fmt, include as inc};\ninc!(\"gen.rs\");\n",
        "use ::std::r#include as inc;\ninc!(\"gen.rs\");\n",
        "use std::prelude::v1::include as inc;\ninc!(\"gen.rs\");\n",
        "use foo::bar as include;\ninclude!(\"gen.rs\");\n",
        "use std::include_str as s;\npub const S: &str = s!(\"prod.code\");\n",
        "use std::include_bytes as b;\npub const B: &[u8] = b!(\"prod.code\");\n",
        "pub use std::*;\ncrate::include!(\"gen.rs\");\n",
        "use std as foo;\nfoo::include!(\"gen.rs\");\n",
        "use std::{self as foo};\nfoo::include!(\"gen.rs\");\n",
        "extern crate std as foo;\nfoo::include!(\"gen.rs\");\n",
        "extern crate core as c;\nc::include!(\"gen.rs\");\n",
        "crate::include!(\"gen.rs\");\n",
        "self::include!(\"gen.rs\");\n",
        "mod inner {\n    pub fn f() {\n        super::include!(\"gen.rs\");\n    }\n}\n",
        "foo::include!(\"gen.rs\");\n",
        "a::std::include!(\"gen.rs\");\n",
        "foo::include_str!(\"prod.code\");\n",
        "crate::include_bytes!(\"prod.code\");\n",
        "#[cfg(test)]\nuse std::include as inc;\n",
        "#[cfg(any())]\npub use std::include as load;\n",
        "#[cfg(test)]\nmod tests {\n    use std::include as inc;\n    inc!(\"gen.rs\");\n}\n",
        "#[cfg(test)]\nmod tests {\n    crate::include!(\"gen.rs\");\n}\n",
        "macro_rules! m {\n    () => {\n        use std::include as inc;\n    };\n}\n",
        "some_macro! {\n    use std::include as inc;\n}\n",
        "macro_rules! m {\n    () => {\n        foo::include!(\"gen.rs\");\n    };\n}\n",
        "pub mod a {\n    pub use std::include as load;\n}\nuse a::load;\nload!(\"gen.rs\");\n",
        "fn f() {\n    use std::include as inc;\n    inc!(\"gen.rs\");\n}\n",
    ] {
        let entries = files(&[("src/lib.rs", lib)]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("alias include phải panic fail-closed");
        assert!(
            panic_message(payload).contains("alias include"),
            "lib {lib:?} phải panic vì alias include"
        );
    }
    // Alias trong file test tách riêng cũng panic (quét mọi file).
    let entries = files(&[
        ("src/lib.rs", "pub mod prod;\n#[cfg(test)]\nmod tests;\n"),
        ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        (
            "src/tests.rs",
            "use std::include as inc;\ninc!(\"checks.rs\");\n",
        ),
        ("src/checks.rs", "pub const T: &str = \"orphan.code\";\n"),
    ]);
    let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
    let payload = result.expect_err("alias include trong file test phải panic");
    assert!(panic_message(payload).contains("alias include"));

    // Đối chứng: `use` thường/rename không phải include, glob
    // module con, trường/param tên `include`, mẫu alias trong
    // comment/chuỗi/doc, và lời gọi trực tiếp dựng sẵn vẫn quét
    // đúng, không panic.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "use std::collections::HashMap as Map;\n\
                 use std::collections::*;\n\
                 use std::error::Error as _;\n\
                 use foo::bar as inc;\n\
                 extern crate std;\n\
                 pub struct S {\n    pub include: bool,\n}\n\
                 pub fn f(include: bool) -> bool {\n    include\n}\n\
                 // use std::include as inc;\n\
                 pub const DOC: &str = \"use std::include as inc;\";\n\
                 pub const S2: &str = include_str!(\"notes.txt\");\n\
                 include!(\"gen.rs\");\n\
                 pub mod prod;\n",
            ),
            ("src/gen.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/prod.rs", "pub const B: &str = \"other.code\";\n"),
        ])),
        BTreeSet::from(["other.code".to_owned(), "prod.code".to_owned()])
    );
}

#[test]
fn rename_to_std_core_attribute_include_and_macro_rules_include_str_are_fail_closed() {
    // BLOCK vòng 8: (1) rename thành `std`/`core` che đường dẫn
    // dựng sẵn, (2) invocation `include*` trong attribute (đường
    // dẫn lạ panic, dựng sẵn xoá trắng đối số), (3) token
    // `include_str!`/`include_bytes!` trong thân `macro_rules!`
    // panic bất kể gate. Cả ba đều fail-closed bất kể
    // gate/ngữ cảnh/file test như alias vòng 7.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };

    // Lỗ 1: rename thành `std`/`core` qua `use`/`extern crate`,
    // mọi dạng grouped/nested/raw/gate/thân macro.
    for lib in [
        "use foo as std;\nstd::include_str!(\"prod.code\");\n",
        "use crate::evil as core;\ncore::include!(\"gen.rs\");\n",
        "pub use foo::bar as std;\n",
        "use foo::{self as std};\n",
        "use foo::{bar as core, baz};\n",
        "use {foo as std, bar as core};\n",
        "use foo::{bar::{baz as std}};\n",
        "use foo as r#std;\n",
        "use std as std;\n",
        "use core as core;\n",
        "extern crate foo as std;\nstd::include!(\"gen.rs\");\n",
        "extern crate self as core;\n",
        "pub extern crate foo as core;\n",
        "#[cfg(test)]\nuse foo as std;\n",
        "#[cfg(any())]\nuse foo as core;\n",
        "#[cfg(test)]\nmod tests {\n    use foo as std;\n}\n",
        "fn f() {\n    use foo as std;\n}\n",
        "macro_rules! m {\n    () => {\n        use foo as std;\n    };\n}\n",
        "some_macro! {\n    use foo as core;\n}\n",
    ] {
        let entries = files(&[("src/lib.rs", lib)]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("rename thành std/core phải panic fail-closed");
        assert!(
            panic_message(payload).contains("alias include"),
            "lib {lib:?} phải panic vì alias include"
        );
    }
    // Rename thành `std` trong file test tách riêng cũng panic.
    let entries = files(&[
        ("src/lib.rs", "pub mod prod;\n#[cfg(test)]\nmod tests;\n"),
        ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        ("src/tests.rs", "use foo as std;\n"),
    ]);
    let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
    let payload = result.expect_err("rename thành std trong file test phải panic");
    assert!(panic_message(payload).contains("alias include"));

    // Lỗ 2a: invocation `include*` đường dẫn lạ trong attribute
    // panic bất kể gate/inner/`cfg_attr`/lồng nhau/file test.
    for lib in [
        "#[doc = foo::include_str!(\"prod.code\")]\npub struct S;\n",
        "#[doc = crate::include!(\"gen.rs\")]\npub struct S;\n",
        "#[doc = a::std::include_bytes!(\"prod.code\")]\npub struct S;\n",
        "mod inner {\n    #[doc = self::include_str!(\"prod.code\")]\n    pub struct S;\n}\n",
        "#[cfg_attr(all(), doc = foo::include_str!(\"prod.code\"))]\npub struct S;\n",
        "#[cfg(test)]\n#[doc = foo::include_str!(\"prod.code\")]\npub struct S;\n",
        "#[cfg(any())]\n#[doc = foo::include_bytes!(\"prod.code\")]\npub struct S;\n",
        "#[cfg(test)]\nmod tests {\n    #[doc = foo::include_str!(\"prod.code\")]\n    pub struct S;\n}\n",
        "#![doc = foo::include_str!(\"prod.code\")]\npub struct S;\n",
        "#[doc = foo::<T>::include_str!(\"prod.code\")]\npub struct S;\n",
        "#[doc = concat!(foo::include_str!(\"prod.code\"))]\npub struct S;\n",
        // Turbofish ngoài attribute cũng là đường dẫn lạ.
        "pub const S: &str = foo::<T>::include_str!(\"prod.code\");\n",
    ] {
        let entries = files(&[("src/lib.rs", lib)]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("include đường dẫn lạ trong attribute phải panic");
        assert!(
            panic_message(payload).contains("alias include"),
            "lib {lib:?} phải panic vì alias include"
        );
    }
    let entries = files(&[
        ("src/lib.rs", "pub mod prod;\n#[cfg(test)]\nmod tests;\n"),
        ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        (
            "src/tests.rs",
            "#[doc = foo::include_str!(\"orphan.code\")]\npub struct S;\n",
        ),
    ]);
    let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
    let payload = result.expect_err("include lạ trong attribute ở file test phải panic");
    assert!(panic_message(payload).contains("alias include"));

    // Lỗ 2b: invocation dựng sẵn trong attribute được xoá trắng
    // đối số: `"orphan.code"`/`"other.code"` làm đường dẫn không
    // được trích như literal mã production.
    for lib in [
        "#[doc = include_str!(\"orphan.code\")]\npub struct S;\npub mod prod;\n",
        "#[doc = std::include_str!(\"orphan.code\")]\npub struct S;\npub mod prod;\n",
        "#[doc = core::include_bytes!(\"orphan.code\")]\npub struct S;\npub mod prod;\n",
        "#[doc = ::std::include_str!(\"orphan.code\")]\npub struct S;\npub mod prod;\n",
        "#[doc = include!(\"orphan.code\")]\npub struct S;\npub mod prod;\n",
        "#[cfg_attr(test, doc = include_str!(\"orphan.code\"))]\npub struct S;\npub mod prod;\n",
        "#[cfg_attr(all(), doc = include_bytes!(\"orphan.code\"))]\npub struct S;\npub mod prod;\n",
        "#![doc = include_str!(\"orphan.code\")]\npub mod prod;\n",
        "#[doc = concat!(include_str!(\"orphan.code\"), include_bytes!(\"other.code\"))]\npub struct S;\npub mod prod;\n",
        "#[doc = include_str!(include_str!(\"orphan.code\"))]\npub struct S;\npub mod prod;\n",
        "#[doc = include_str![\"orphan.code\"]]\npub struct S;\npub mod prod;\n",
        "#[doc = include_str!{ \"orphan.code\" }]\npub struct S;\npub mod prod;\n",
        "#[doc = std /* đường dẫn */ :: r#include_str ! (\"orphan.code\")]\npub struct S;\npub mod prod;\n",
        "#[doc = include_str!(\"orphan.code\")]\n#[doc = include_bytes!(\"other.code\")]\npub struct S;\npub mod prod;\n",
    ] {
        assert_eq!(
            production_codes_from_files(&files(&[
                ("src/lib.rs", lib),
                ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ])),
            BTreeSet::from(["prod.code".to_owned()]),
            "lib {lib:?}: đối số include dựng sẵn trong attribute phải bị xoá trắng"
        );
    }

    // Lỗ 3: token `include_str!`/`include_bytes!` trong thân
    // `macro_rules!` panic bất kể gate/ngữ cảnh, kể cả đối số
    // metavariable, attribute trong thân và macro lồng nhau.
    for source in [
        "macro_rules! m { () => { include_str!(\"prod.code\") }; }\n",
        "macro_rules! m { () => { include_bytes!(\"prod.code\") }; }\n",
        "macro_rules! m { () => { std::include_str!(\"prod.code\") }; }\n",
        "macro_rules! m { () => { core::include_bytes!(\"prod.code\") }; }\n",
        "macro_rules! m { () => { ::std::include_str!(\"prod.code\") }; }\n",
        "macro_rules! m { () => { r#include_str!(\"prod.code\") }; }\n",
        "macro_rules! m { () => { include_str /* đường dẫn */ ! (\"prod.code\") }; }\n",
        "macro_rules! m { () => { include_bytes![\"prod.code\"] }; }\n",
        "macro_rules! m { () => { include_str!{ \"prod.code\" } }; }\n",
        "macro_rules! m { ($p:expr) => { include_str!($p) }; }\n",
        "#[cfg(test)]\nmacro_rules! m { () => { include_str!(\"prod.code\") }; }\n",
        "#[cfg(any())]\nmacro_rules! m { () => { include_bytes!(\"prod.code\") }; }\n",
        "#[cfg(all(unix, not(unix)))]\nmacro_rules! m { () => { include_str!(\"prod.code\") }; }\n",
        "#[cfg(any(test, not(test)))]\nmacro_rules! m { () => { include_str!(\"prod.code\") }; }\n",
        "#[cfg(test)]\nmod tests {\n    macro_rules! m { () => { include_str!(\"prod.code\") }; }\n}\n",
        "mod outer {\n    #![cfg(test)]\n    macro_rules! m { () => { include_bytes!(\"prod.code\") }; }\n}\n",
        "#[cfg(test)]\nfn f() {\n    macro_rules! m { () => { include_str!(\"prod.code\") }; }\n}\n",
        "#![cfg(test)]\nmacro_rules! m { () => { include_str!(\"prod.code\") }; }\n",
        "macro_rules! m { () => { #[doc = include_str!(\"prod.code\")] pub struct S; }; }\n",
        "macro_rules! m { () => { macro_rules! n { () => { include_bytes!(\"prod.code\") }; } }; }\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("include_str/bytes trong macro_rules! phải panic");
        assert!(
            panic_message(payload).contains("trong macro_rules!"),
            "source {source:?} phải panic vì macro_rules chứa include_str/include_bytes"
        );
    }
    // `macro_rules!` chứa `include_str!` trong file test tách
    // riêng cũng panic (quét mọi file).
    let entries = files(&[
        ("src/lib.rs", "pub mod prod;\n#[cfg(test)]\nmod tests;\n"),
        ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        (
            "src/tests.rs",
            "macro_rules! m { () => { include_str!(\"orphan.code\") }; }\n",
        ),
    ]);
    let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
    let payload = result.expect_err("macro_rules include_str trong file test phải panic");
    assert!(panic_message(payload).contains("trong macro_rules!"));

    // Đối chứng: rename không thành `std`/`core`, trường/param
    // tên `std`/`core`, mẫu trong comment/chuỗi, attribute chứa
    // chuỗi/định danh trần `include_str`, `macro_rules!` không
    // chứa invocation `include*` (chuỗi/comment/định danh trần/
    // tên gần giống), và `include_str!` trực tiếp trong macro
    // invocation (đối số bị xoá trắng như lời gọi thường) đều
    // không panic và quét đúng.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "use foo::bar as stdx;\n\
                 use foo::baz as corex;\n\
                 use std::collections::HashMap as Map;\n\
                 use foo::bar as _;\n\
                 extern crate std;\n\
                 pub struct S {\n    pub std: bool,\n    pub core: bool,\n}\n\
                 pub fn f(std: bool) -> bool {\n    std\n}\n\
                 // use foo as std;\n\
                 // #[doc = foo::include_str!(\"orphan.code\")]\n\
                 pub const DOC: &str = \"use foo as std;\";\n\
                 #[doc = \"foo::include_str!(\\\"orphan.code\\\")\"]\n\
                 #[some_attr(include_str)]\n\
                 pub struct T;\n\
                 macro_rules! code { () => { \"macro.code\" }; }\n\
                 macro_rules! words { () => { \"include_str!(\\\"orphan.code\\\")\" }; }\n\
                 macro_rules! bare { () => { include_str }; }\n\
                 macro_rules! near { () => { include_strx!(\"near.code\") }; }\n\
                 // macro_rules! commented { () => { include_bytes!(\"orphan.code\") }; }\n\
                 some_macro! { include_str!(\"orphan.code\") }\n\
                 pub mod prod;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        ])),
        BTreeSet::from([
            "macro.code".to_owned(),
            "near.code".to_owned(),
            "prod.code".to_owned(),
        ])
    );
}

#[test]
fn macro_rules_include_definition_and_std_core_shadowing_are_fail_closed() {
    // BLOCK vòng 9: (A) định nghĩa `macro_rules!` tên
    // `include`/`include_str`/`include_bytes` che macro dựng sẵn
    // cùng tên, (B) `use` nhập tên cuối `std`/`core` từ đường
    // dẫn khác và khai báo `mod std`/`mod core` che đường dẫn
    // dựng sẵn `std::include!`/`core::include_str!`. Cả hai đều
    // fail-closed panic bất kể gate/ngữ cảnh/file test/thân
    // macro; `use std;` nhập đúng crate dựng sẵn vẫn hợp lệ.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };

    // Lỗ A: định nghĩa macro_rules tên include* mọi delimiter,
    // raw identifier, comment/khoảng trắng Pattern_White_Space,
    // macro_export, gate, ngữ cảnh gated, lồng trong thân
    // macro_rules/macro invocation.
    for source in [
        "macro_rules! include { () => {} }\ninclude!(\"gen.rs\");\n",
        "macro_rules! include_str { () => { \"orphan.code\" } }\npub const S: &str = include_str!(\"prod.code\");\n",
        "macro_rules! include_bytes { () => { b\"x\" } }\n",
        "macro_rules! include ( () => {} );\n",
        "macro_rules! include_str [ () => { \"orphan.code\" } ];\n",
        "macro_rules /* tên */ ! /* tên */ r#include { () => {} }\n",
        "macro_rules!\u{b}r#include_str\u{85}{ () => { \"orphan.code\" } }\n",
        "#[macro_export]\nmacro_rules! include { () => {} }\n",
        "#[cfg(test)]\nmacro_rules! include { () => {} }\n",
        "#[cfg(any())]\nmacro_rules! include_str { () => { \"orphan.code\" } }\n",
        "#[cfg(all(unix, not(unix)))]\nmacro_rules! include_bytes { () => { b\"x\" } }\n",
        "#[cfg(any(test, not(test)))]\nmacro_rules! include { () => {} }\n",
        "#[cfg(test)]\nmod tests {\n    macro_rules! include_str { () => { \"orphan.code\" } }\n}\n",
        "mod outer {\n    #![cfg(test)]\n    macro_rules! include { () => {} }\n}\n",
        "#[cfg(test)]\nfn f() {\n    macro_rules! include_bytes { () => { b\"x\" } }\n}\n",
        "#![cfg(test)]\nmacro_rules! include { () => {} }\n",
        "macro_rules! m { () => { macro_rules! include_str { () => { \"orphan.code\" } } }; }\n",
        "some_macro! { macro_rules! include_bytes { () => { b\"x\" } } }\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("định nghĩa macro_rules! include* phải panic");
        assert!(
            panic_message(payload).contains("alias include qua định nghĩa macro_rules! tên"),
            "source {source:?} phải panic vì định nghĩa macro_rules! include*"
        );
    }
    // Định nghĩa macro_rules! include trong file test tách riêng
    // cũng panic (quét mọi file).
    let entries = files(&[
        ("src/lib.rs", "pub mod prod;\n#[cfg(test)]\nmod tests;\n"),
        ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        (
            "src/tests.rs",
            "macro_rules! include { () => {} }\ninclude!(\"checks.rs\");\n",
        ),
        ("src/checks.rs", "pub const T: &str = \"orphan.code\";\n"),
    ]);
    let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
    let payload = result.expect_err("macro_rules! include trong file test phải panic");
    assert!(panic_message(payload).contains("alias include qua định nghĩa macro_rules! tên"));

    // Lỗ B1: use nhập tên cuối std/core từ đường dẫn khác, mọi
    // dạng grouped/nested/self/attribute trên mục grouped/raw/
    // gate/thân macro; không cần rename.
    for lib in [
        "use foo::std;\nstd::include_str!(\"prod.code\");\n",
        "pub use foo::core;\ncore::include!(\"gen.rs\");\n",
        "use crate::std;\n",
        "use self::core;\n",
        "mod inner {\n    use super::std;\n}\n",
        "use ::foo::core;\n",
        "use foo::{std};\n",
        "use foo::{bar, core};\n",
        "use foo::{bar::std};\n",
        "use foo::{bar::{core}};\n",
        "use {foo::std, bar::core};\n",
        "use foo::std::{self};\n",
        "use foo::{core::{self}};\n",
        "use self::{std};\n",
        "use crate::{core};\n",
        "use foo::{#[cfg(test)] std};\n",
        "use r#foo::r#std;\n",
        "#[cfg(test)]\nuse foo::std;\n",
        "#[cfg(any())]\nuse foo::core;\n",
        "#[cfg(test)]\nmod tests {\n    use foo::std;\n}\n",
        "fn f() {\n    use foo::core;\n}\n",
        "macro_rules! m {\n    () => {\n        use foo::std;\n    };\n}\n",
        "macro_rules! m { () => { use foo::core } }\n",
        "some_macro! {\n    use foo::std;\n}\n",
    ] {
        let entries = files(&[("src/lib.rs", lib)]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = match result {
            Ok(codes) => {
                panic!("use nhập tên cuối std/core phải panic: lib {lib:?} codes {codes:?}")
            }
            Err(payload) => payload,
        };
        assert!(
            panic_message(payload).contains("alias include qua use nhập tên cuối"),
            "lib {lib:?} phải panic vì use nhập tên cuối std/core từ đường dẫn khác"
        );
    }

    // Lỗ B2: khai báo mod std/core, inline/file con, mọi
    // visibility/raw identifier/path attribute, gate, ngữ cảnh
    // gated, thân macro.
    for lib in [
        "mod std {}\nstd::include_str!(\"prod.code\");\n",
        "mod core;\n",
        "pub mod std;\n",
        "pub(crate) mod core {}\n",
        "pub(in crate) mod std {}\n",
        "mod r#std {}\n",
        "mod /* tên */ r#core;\n",
        "#[path = \"evil.rs\"]\nmod std;\n",
        "#[cfg(test)]\nmod std {}\n",
        "#[cfg(any())]\nmod core;\n",
        "#[cfg(test)]\nmod tests {\n    mod std {}\n}\n",
        "mod outer {\n    #![cfg(test)]\n    mod core {}\n}\n",
        "#[cfg(test)]\nfn f() {\n    mod std {}\n}\n",
        "#![cfg(test)]\nmod core {}\n",
        "macro_rules! m { () => { mod std {} }; }\n",
        "some_macro! { mod core {} }\n",
    ] {
        let entries = files(&[("src/lib.rs", lib)]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("khai báo mod std/core phải panic");
        assert!(
            panic_message(payload).contains("alias include qua khai báo `mod "),
            "lib {lib:?} phải panic vì khai báo mod std/core"
        );
    }
    // Use nhập std từ đường dẫn khác và mod core trong file test
    // tách riêng cũng panic (quét mọi file).
    for tests_source in ["use foo::std;\n", "mod core {}\n"] {
        let entries = files(&[
            ("src/lib.rs", "pub mod prod;\n#[cfg(test)]\nmod tests;\n"),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/tests.rs", tests_source),
        ]);
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("che std/core trong file test phải panic");
        assert!(
            panic_message(payload).contains("alias include"),
            "tests {tests_source:?} phải panic vì alias include"
        );
    }

    // Đối chứng: use std/core đúng crate dựng sẵn mọi dạng,
    // nhập tên cuối khác qua đoạn std/core, mod tên gần giống,
    // macro_rules tên gần giống, trường/param/pattern tên
    // std/core/mod, đường dẫn ::mod::std, mẫu trong
    // comment/chuỗi/doc, và lời gọi dựng sẵn trực tiếp đều
    // không panic và quét đúng.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "pub mod a {\n    use std;\n    use core;\n}\n\
                 pub mod b {\n    use ::std;\n    use ::core;\n}\n\
                 pub mod c {\n    use {std, core};\n}\n\
                 pub mod d {\n    use std::{self};\n    use core::{self, fmt};\n}\n\
                 pub mod e {\n    use std::collections;\n    use foo::std::collections;\n    use foo::{core::fmt, bar};\n}\n\
                 use std::collections::HashMap as Map;\n\
                 use foo::bar as stdx;\n\
                 mod stdx {}\n\
                 mod corex {}\n\
                 pub struct S {\n    pub std: bool,\n    pub core: bool,\n    pub r#mod: bool,\n}\n\
                 pub fn f(std: bool, core: bool) -> bool {\n    std && core\n}\n\
                 pub fn g(s: S) -> bool {\n    let S { r#mod: std, .. } = s;\n    std\n}\n\
                 pub fn h() -> bool {\n    foo::mod::std\n}\n\
                 // macro_rules! include { () => {} }\n\
                 // mod std;\n\
                 // use foo::std;\n\
                 pub const DOC: &str = \"macro_rules! include_str {} mod core; use foo::core;\";\n\
                 #[doc = \"mod std; use foo::std;\"]\n\
                 pub struct T;\n\
                 macro_rules! includex { () => { \"macro.code\" } }\n\
                 macro_rules! includes { () => { \"includes.code\" } }\n\
                 pub const S2: &str = include_str!(\"notes.txt\");\n\
                 pub const S3: &str = std::include_str!(\"notes.txt\");\n\
                 pub const B: &[u8] = core::include_bytes!(\"notes.txt\");\n\
                 pub mod prod;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
        ])),
        BTreeSet::from([
            "includes.code".to_owned(),
            "macro.code".to_owned(),
            "prod.code".to_owned(),
        ])
    );
}

#[test]
fn child_mod_resolves_by_loading_edge_context() {
    // BLOCK vòng 7 (lỗ 2): `mod` con phân giải theo ngữ cảnh
    // của từng cạnh nạp (mod thường/`#[path]`/`include!`/gốc
    // lib/main/bin/submodule lib/main), gate cũng theo từng
    // cạnh. Mỗi trường hợp đặt file thật đồng thời dưới khai
    // báo phía test và file mồi ở ứng viên của ngữ cảnh sai
    // cũng dưới khai báo phía test: phân giải sai ngữ cảnh sẽ
    // loại file thật, quét file mồi, hoặc không panic khi ứng
    // viên đúng thiếu.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    let codes = |entries: &[(&str, &str)]| production_codes_from_files(&files(entries));
    let set = |expected: &[&str]| {
        expected
            .iter()
            .map(|code| (*code).to_owned())
            .collect::<BTreeSet<String>>()
    };

    // File nạp bằng `#[path]`: `mod bar;` theo thư mục chứa
    // file đó (`sub/bar.rs`), không cộng stem `renamed`/tên
    // module `foo`.
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "#[path = \"sub/renamed.rs\"]\npub mod foo;\n\
                 #[cfg(test)]\n#[path = \"sub/bar.rs\"]\nmod bar_test;\n\
                 #[cfg(test)]\n#[path = \"sub/renamed/bar.rs\"]\nmod decoy_test;\n",
            ),
            ("src/sub/renamed.rs", "pub mod bar;\n"),
            ("src/sub/bar.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/sub/renamed/bar.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ]),
        set(&["prod.code"])
    );
    // File nạp bằng `include!`: `mod bar;` theo thư mục chứa
    // file include, không theo file/module gọi, không cộng stem.
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "include!(\"sub/inc.rs\");\n\
                 #[cfg(test)]\n#[path = \"sub/bar.rs\"]\nmod bar_test;\n\
                 #[cfg(test)]\n#[path = \"sub/inc/bar.rs\"]\nmod decoy_test;\n",
            ),
            ("src/sub/inc.rs", "pub mod bar;\n"),
            ("src/sub/bar.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/sub/inc/bar.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ]),
        set(&["prod.code"])
    );
    // Cạnh `#[path]`/`include!` phía test kéo module con của
    // file nạp vào thành phía test theo đúng ngữ cảnh đó.
    for lib in [
        "pub mod prod;\n#[cfg(test)]\n#[path = \"sub/renamed.rs\"]\nmod foo;\n",
        "pub mod prod;\n#[cfg(test)]\ninclude!(\"sub/renamed.rs\");\n",
        "pub mod prod;\n#[cfg(test)]\nmod tests;\n",
    ] {
        let mut entries = vec![
            ("src/lib.rs", lib),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/sub/renamed.rs", "pub mod bar;\n"),
            ("src/sub/bar.rs", "pub const T: &str = \"orphan.code\";\n"),
        ];
        if lib.contains("mod tests") {
            entries.push((
                "src/tests.rs",
                "#[path = \"sub/renamed.rs\"]\nmod helper;\n",
            ));
        }
        assert_eq!(codes(&entries), set(&["prod.code"]), "lib {lib:?}");
    }
    // Cùng một file nạp bằng hai cạnh khác ngữ cảnh: cả hai
    // module con của hai ngữ cảnh đều production.
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "pub mod foo;\n#[path = \"foo.rs\"]\npub mod bar;\n\
                 #[cfg(test)]\n#[path = \"foo/baz.rs\"]\nmod baz_test;\n\
                 #[cfg(test)]\n#[path = \"baz.rs\"]\nmod baz_test2;\n",
            ),
            ("src/foo.rs", "pub mod baz;\n"),
            ("src/foo/baz.rs", "pub const A: &str = \"prod.one\";\n"),
            ("src/baz.rs", "pub const B: &str = \"prod.two\";\n"),
        ]),
        set(&["prod.one", "prod.two"])
    );
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "pub mod inc;\ninclude!(\"inc.rs\");\n\
                 #[cfg(test)]\n#[path = \"inc/bar.rs\"]\nmod bar_test;\n\
                 #[cfg(test)]\n#[path = \"bar.rs\"]\nmod bar_test2;\n",
            ),
            ("src/inc.rs", "pub mod bar;\n"),
            ("src/inc/bar.rs", "pub const A: &str = \"prod.one\";\n"),
            ("src/bar.rs", "pub const B: &str = \"prod.two\";\n"),
        ]),
        set(&["prod.one", "prod.two"])
    );
    // Gate theo từng cạnh: cạnh production và cạnh test của
    // cùng một file cho hai module con khác nhau, chỉ module
    // con của cạnh production được quét (cả hai chiều).
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "pub mod foo;\n#[cfg(test)]\n#[path = \"foo.rs\"]\nmod foo_test;\n",
            ),
            ("src/foo.rs", "pub mod baz;\n"),
            ("src/foo/baz.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/baz.rs", "pub const T: &str = \"orphan.code\";\n"),
        ]),
        set(&["prod.code"])
    );
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "#[path = \"foo.rs\"]\npub mod bar;\n#[cfg(test)]\npub mod foo;\n",
            ),
            ("src/foo.rs", "pub mod baz;\n"),
            ("src/baz.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/foo/baz.rs", "pub const T: &str = \"orphan.code\";\n",),
        ]),
        set(&["prod.code"])
    );
    // `main.rs` vừa bin root vừa submodule qua `mod main;`:
    // cả `src/helper.rs` (gốc) lẫn `src/main/helper.rs`
    // (submodule) đều production.
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "pub mod main;\n\
                 #[cfg(test)]\n#[path = \"helper.rs\"]\nmod helper_test;\n\
                 #[cfg(test)]\n#[path = \"main/helper.rs\"]\nmod helper_test2;\n",
            ),
            ("src/main.rs", "pub mod helper;\nfn main() {}\n"),
            ("src/helper.rs", "pub const A: &str = \"root.code\";\n"),
            ("src/main/helper.rs", "pub const B: &str = \"sub.code\";\n",),
        ]),
        set(&["root.code", "sub.code"])
    );
    // `lib.rs` vừa lib root vừa submodule qua `mod lib;` trong
    // `main.rs`: cả hai ngữ cảnh helper đều production.
    assert_eq!(
        codes(&[
            (
                "src/main.rs",
                "pub mod lib;\nfn main() {}\n\
                 #[cfg(test)]\n#[path = \"helper.rs\"]\nmod helper_test;\n\
                 #[cfg(test)]\n#[path = \"lib/helper.rs\"]\nmod helper_test2;\n",
            ),
            ("src/lib.rs", "pub mod helper;\n"),
            ("src/helper.rs", "pub const A: &str = \"root.code\";\n"),
            ("src/lib/helper.rs", "pub const B: &str = \"sub.code\";\n",),
        ]),
        set(&["root.code", "sub.code"])
    );
    // Bin root `src/bin/tool.rs`: `mod helper;` thành
    // `src/bin/helper.rs`, không cộng stem `tool`; khai báo
    // phía test trỏ tới chính bin root không giấu được nó.
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "pub mod prod;\n\
                 #[cfg(test)]\n#[path = \"bin/tool.rs\"]\nmod tool_test;\n\
                 #[cfg(test)]\n#[path = \"bin/helper.rs\"]\nmod helper_test;\n\
                 #[cfg(test)]\n#[path = \"bin/tool/helper.rs\"]\nmod decoy_test;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/bin/tool.rs",
                "pub mod helper;\npub const T: &str = \"bin.code\";\nfn main() {}\n",
            ),
            (
                "src/bin/helper.rs",
                "pub const B: &str = \"helper.code\";\n",
            ),
            (
                "src/bin/tool/helper.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ]),
        set(&["bin.code", "helper.code", "prod.code"])
    );
    // Bin root `src/bin/tool/main.rs`: helper dưới `tool/`.
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "pub mod prod;\n\
                 #[cfg(test)]\n#[path = \"bin/tool/helper.rs\"]\nmod helper_test;\n\
                 #[cfg(test)]\n#[path = \"bin/tool/main/helper.rs\"]\nmod decoy_test;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/bin/tool/main.rs", "pub mod helper;\nfn main() {}\n",),
            (
                "src/bin/tool/helper.rs",
                "pub const B: &str = \"helper.code\";\n",
            ),
            (
                "src/bin/tool/main/helper.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ]),
        set(&["helper.code", "prod.code"])
    );
    // Submodule tên `main` dưới module thường: helper dưới
    // `foo/main/`, không phải `foo/`.
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "pub mod foo;\n\
                 #[cfg(test)]\n#[path = \"foo/main/helper.rs\"]\nmod helper_test;\n\
                 #[cfg(test)]\n#[path = \"foo/helper.rs\"]\nmod decoy_test;\n",
            ),
            ("src/foo.rs", "pub mod main;\n"),
            ("src/foo/main.rs", "pub mod helper;\n"),
            (
                "src/foo/main/helper.rs",
                "pub const A: &str = \"prod.code\";\n",
            ),
            (
                "src/foo/helper.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ]),
        set(&["prod.code"])
    );
    // Inline module/`#[path]` lồng trong file nạp bằng
    // `#[path]`/`include!` vẫn theo thư mục chứa file đó.
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "#[path = \"sub/renamed.rs\"]\npub mod foo;\n\
                 #[cfg(test)]\n#[path = \"sub/inner/bar.rs\"]\nmod bar_test;\n\
                 #[cfg(test)]\n#[path = \"sub/renamed/inner/bar.rs\"]\nmod decoy_test;\n",
            ),
            (
                "src/sub/renamed.rs",
                "pub mod inner {\n    pub mod bar;\n}\n",
            ),
            (
                "src/sub/inner/bar.rs",
                "pub const A: &str = \"prod.code\";\n",
            ),
            (
                "src/sub/renamed/inner/bar.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ]),
        set(&["prod.code"])
    );
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "include!(\"sub/inc.rs\");\n\
                 #[cfg(test)]\n#[path = \"sub/alt/bar.rs\"]\nmod bar_test;\n",
            ),
            (
                "src/sub/inc.rs",
                "#[path = \"alt\"]\npub mod inner {\n    pub mod bar;\n}\n",
            ),
            ("src/sub/alt/bar.rs", "pub const A: &str = \"prod.code\";\n",),
        ]),
        set(&["prod.code"])
    );

    // Loader mồ côi (không phải gốc crate) nạp gated bằng
    // `#[path]`/`include!`: module con của file nạp vào vẫn
    // phía test theo cạnh đó, không nhận instance mồ côi
    // production cấp trước cạnh nạp.
    for loader in [
        "pub const A: &str = \"prod.code\";\n\
         #[cfg(test)]\n#[path = \"sub/renamed.rs\"]\nmod foo;\n",
        "pub const A: &str = \"prod.code\";\n\
         #[cfg(test)]\ninclude!(\"sub/renamed.rs\");\n",
    ] {
        assert_eq!(
            codes(&[
                ("src/zzz.rs", loader),
                ("src/sub/renamed.rs", "pub mod bar;\n"),
                ("src/sub/bar.rs", "pub const T: &str = \"orphan.code\";\n"),
            ]),
            set(&["prod.code"]),
            "loader {loader:?}"
        );
    }

    // Ứng viên đúng của ngữ cảnh production thiếu thì panic,
    // file mồi ở ứng viên ngữ cảnh sai không thế thân được.
    for entries in [
        files(&[
            ("src/lib.rs", "#[path = \"sub/renamed.rs\"]\npub mod foo;\n"),
            ("src/sub/renamed.rs", "pub mod bar;\n"),
            (
                "src/sub/renamed/bar.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ]),
        files(&[
            ("src/lib.rs", "include!(\"sub/inc.rs\");\n"),
            ("src/sub/inc.rs", "pub mod bar;\n"),
            (
                "src/sub/inc/bar.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ]),
        files(&[
            ("src/lib.rs", "pub mod main;\n"),
            ("src/main.rs", "pub mod helper;\nfn main() {}\n"),
            ("src/helper.rs", "pub const A: &str = \"root.code\";\n"),
        ]),
        files(&[
            ("src/bin/tool.rs", "pub mod helper;\nfn main() {}\n"),
            (
                "src/bin/tool/helper.rs",
                "pub const T: &str = \"orphan.code\";\n",
            ),
        ]),
    ] {
        let result = std::panic::catch_unwind(move || production_codes_from_files(&entries));
        let payload = result.expect_err("mod con thiếu ứng viên đúng ngữ cảnh phải panic");
        assert!(
            panic_message(payload).contains("không phân giải vào tập quét"),
            "phải panic vì không phân giải vào tập quét"
        );
    }
    // Đối chứng: cạnh gated thiếu ứng viên thì bỏ qua.
    assert_eq!(
        codes(&[
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\n#[path = \"sub/renamed.rs\"]\nmod foo;\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/sub/renamed.rs", "pub mod bar;\n"),
        ]),
        set(&["prod.code"])
    );
}

#[test]
fn gated_macro_invocation_if_guard_is_fail_closed() {
    // BLOCK vòng 5 (G3): macro invocation bị gate làm pattern của
    // match arm mà ngay sau delimiter là guard `if` thì span arm
    // không chắc chắn: fail-closed panic thay vì bỏ thân macro rồi
    // quét guard/thân arm như production (che mã mồ côi).
    for source in [
        "fn f(x: u8) -> &'static str {\n    match x {\n        #[cfg(test)]\n        foo!{} if x == 0 => \"orphan.code\",\n        _ => \"prod.code\",\n    }\n}\n",
        "fn f(x: u8) -> &'static str {\n    match x {\n        #[cfg(test)]\n        foo!(0) if true => \"orphan.code\",\n        _ => \"prod.code\",\n    }\n}\n",
        "fn f(x: u8) -> &'static str {\n    match x {\n        #[cfg(any())]\n        foo![] /* guard */ if x == 0 => \"orphan.code\",\n        _ => \"prod.code\",\n    }\n}\n",
        "fn f(x: u8) -> &'static str {\n    match x {\n        #[cfg(all(test, not(test)))]\n        foo::bar!{}\n        if x == 0 => \"orphan.code\",\n        _ => \"prod.code\",\n    }\n}\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("guard if sau gated macro phải panic fail-closed");
        assert!(
            panic_message(payload).contains("chuyển vào `mod tests`"),
            "source {source:?}"
        );
    }
    // Qua đường phân giải khai báo `mod` cũng panic.
    let result = std::panic::catch_unwind(|| {
        production_codes_from_files(&[(
            PathBuf::from("src/lib.rs"),
            "fn f(x: u8) -> &'static str {\n    match x {\n        #[cfg(test)]\n        foo!{} if x == 0 => \"orphan.code\",\n        _ => \"prod.code\",\n    }\n}\n"
                .to_owned(),
        )])
    });
    let payload = result.expect_err("guard if sau gated macro phải panic fail-closed");
    assert!(panic_message(payload).contains("chuyển vào `mod tests`"));

    // Đối chứng: gated macro kết thúc bằng `;` rồi câu `if` độc
    // lập vẫn quét; macro production có guard vẫn quét; sau item
    // khối bị gate, câu `if` production kế tiếp vẫn quét.
    assert_eq!(
        extract_public_code_literals(&production_source(
            "fn f() {\n    #[cfg(test)]\n    foo!{};\n    if true { let _ = \"prod.code\"; }\n}\n"
        )),
        BTreeSet::from(["prod.code".to_owned()])
    );
    assert_eq!(
        extract_public_code_literals(&production_source(
            "fn f(x: u8) -> &'static str {\n    match x {\n        foo!{} if x == 0 => \"prod.code\",\n        _ => \"other.code\",\n    }\n}\n"
        )),
        BTreeSet::from(["other.code".to_owned(), "prod.code".to_owned()])
    );
    assert_eq!(
        extract_public_code_literals(&production_source(
            "fn f() {\n    #[cfg(test)]\n    fn helper() {}\n    if true { let _ = \"prod.code\"; }\n}\n"
        )),
        BTreeSet::from(["prod.code".to_owned()])
    );
}

#[test]
fn cfg_sat_budget_exhaustion_is_fail_closed_not_nonconstant() {
    // BLOCK vòng 5 (G4): xét hằng `cfg` vượt ngân sách SAT là
    // fail-closed panic, phân biệt với vị từ không-hằng thật. Vị
    // từ chế tác dưới đây là nguyên lý chuồng chim bồ câu
    // PHP(8,7) (8 chim, 7 lỗ: mỗi chim ở một lỗ, mỗi lỗ tối đa một
    // chim) — không thỏa được, và tìm kiếm quay lui của parser
    // cần hơn ngân sách 262.144 node mới chứng minh được điều đó.
    let (pigeons, holes) = (8_usize, 7_usize);
    let mut clauses = Vec::new();
    for pigeon in 0..pigeons {
        let homes: Vec<String> = (0..holes).map(|hole| format!("p{pigeon}h{hole}")).collect();
        clauses.push(format!("any({})", homes.join(", ")));
    }
    for hole in 0..holes {
        for first in 0..pigeons {
            for second in first + 1..pigeons {
                clauses.push(format!("any(not(p{first}h{hole}), not(p{second}h{hole}))"));
            }
        }
    }
    let php = format!("all({})", clauses.join(", "));

    // Hằng-sai không chứa `test` dương: coi hết ngân sách như
    // không-hằng sẽ quét như production và che mã mồ côi.
    // Hằng-đúng chứa `test` dương: coi như không-hằng sẽ gate mất
    // production và giấu mã chưa đăng ký. Cả hai đều phải panic.
    for source in [
        format!("#[cfg({php})]\npub const A: &str = \"orphan.code\";\n"),
        format!(
            "#[cfg(any(not({php}), all(test, not(test))))]\npub const A: &str = \"prod.code\";\n"
        ),
    ] {
        let result = std::panic::catch_unwind(|| production_source(&source));
        let payload = result.expect_err("SAT hết ngân sách phải panic fail-closed");
        let message = panic_message(payload);
        assert!(
            message.contains("vượt ngân sách SAT") && message.contains("không coi như không-hằng"),
            "message {message:?}"
        );
    }
    // Qua đường phân giải khai báo `mod` cũng panic.
    let source = format!("#[cfg({php})]\nmod dead;\npub mod prod;\n");
    let result = std::panic::catch_unwind(|| {
        production_codes_from_files(&[
            (PathBuf::from("src/lib.rs"), source),
            (
                PathBuf::from("src/dead.rs"),
                "pub const T: &str = \"orphan.code\";\n".to_owned(),
            ),
            (
                PathBuf::from("src/prod.rs"),
                "pub const A: &str = \"prod.code\";\n".to_owned(),
            ),
        ])
    });
    let payload = result.expect_err("SAT hết ngân sách phải panic fail-closed");
    assert!(panic_message(payload).contains("vượt ngân sách SAT"));

    // Đối chứng phân biệt không-hằng thật: nhiều atom nhưng xét
    // hằng cắt tỉa được trong ngân sách thì không panic — vị từ
    // không-hằng giữ policy cũ (`test` dương thì gate, còn lại
    // quét), hằng-đúng quét, hằng-sai gate.
    let many_atoms: Vec<String> = (0..32).map(|index| format!("a{index}")).collect();
    let many = many_atoms.join(", ");
    for (gate, scanned) in [
        (format!("#[cfg(any(test, {many}))]"), false),
        (format!("#[cfg(any(unix, {many}))]"), true),
        (format!("#[cfg(any(test, not(test), {many}))]"), true),
        (format!("#[cfg(all(unix, not(unix), {many}))]"), false),
    ] {
        let source = format!(
            "{gate}\npub const A: &str = \"prod.code\";\npub const AFTER: &str = \"after.code\";\n"
        );
        let expected = if scanned {
            BTreeSet::from(["after.code".to_owned(), "prod.code".to_owned()])
        } else {
            BTreeSet::from(["after.code".to_owned()])
        };
        assert_eq!(
            extract_public_code_literals(&production_source(&source)),
            expected,
            "gate {gate:?}"
        );
    }
}

#[test]
fn gated_fn_impl_and_inner_block_containing_mod_register_gated() {
    // BLOCK vòng 3: khai báo `mod` trong thân item bị gate
    // (`fn`/`impl`/`const` block, kể cả qualifier async/unsafe) và
    // trong khối/file bị inner-gate được ghi là gated — file con
    // bị loại khỏi quét, không đăng ký production để literal phía
    // test che mã mồ côi. Production sau gated macro invocation
    // không chứa `mod` vẫn bị quét.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "pub mod prod;\n#[cfg(test)]\nsome_macro! { \"macro.orphan\" }\npub const AFTER: &str = \"after.code\";\n#[cfg(test)]\nfn a() { mod helper; }\n#[cfg(test)]\nasync fn b() {\n    #[path = \"spec/h2.rs\"]\n    mod h2;\n}\n#[cfg(test)]\nunsafe fn c() {\n    mod inner {\n        mod sub;\n    }\n}\nstruct Thing;\n#[cfg(test)]\nimpl Thing {\n    fn m() { mod h3; }\n}\n#[cfg(test)]\nconst X: u8 = { mod h4; 1 };\nmod outer {\n    #![cfg(test)]\n    mod h5;\n}\n",
            ),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/helper.rs", "pub const T: &str = \"helper.orphan\";\n"),
            ("src/spec/h2.rs", "pub const T: &str = \"h2.orphan\";\n"),
            ("src/inner/sub.rs", "pub const T: &str = \"sub.orphan\";\n"),
            ("src/h3.rs", "pub const T: &str = \"h3.orphan\";\n"),
            ("src/h4.rs", "pub const T: &str = \"h4.orphan\";\n"),
            ("src/outer/h5.rs", "pub const T: &str = \"h5.orphan\";\n"),
        ])),
        BTreeSet::from(["after.code".to_owned(), "prod.code".to_owned()])
    );

    // File bị inner-gate ở đầu file: literal trong file và module
    // con của nó đều không phải bằng chứng production.
    assert_eq!(
        production_codes_from_files(&files(&[
            ("src/lib.rs", "pub mod prod;\npub mod outer;\n"),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            (
                "src/outer.rs",
                "#![cfg(test)]\nmod helper;\npub const O: &str = \"outer.orphan\";\n",
            ),
            (
                "src/outer/helper.rs",
                "pub const T: &str = \"helper.orphan\";\n"
            ),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
}

#[test]
#[should_panic(expected = "chuyển vào `mod tests`")]
fn gated_match_arm_tuple_pattern_is_fail_closed() {
    // Arm `(0, _) => (1, _)`: span arm mơ hồ với parser tay (dấu
    // phẩy trong tuple pattern/thân), fail-closed thay vì đoán.
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "fn f(x: (u8, u8)) -> (u8, u8) {\n    match x {\n        #[cfg(test)]\n        (0, _) => (1, _),\n        _ => (2, 3),\n    }\n}\npub const A: &str = \"prod.code\";\n"
            .to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "chuyển vào `mod tests`")]
fn gated_let_tuple_type_ascription_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "fn f() {\n    #[cfg(test)]\n    let (a, b): (u8, u8) = (1, 2);\n    let _ = (a, b);\n}\n"
            .to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "chuyển vào `mod tests`")]
fn gated_for_pattern_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "fn f() {\n    #[cfg(test)]\n    for (a, b) in [(1_u8, 2_u8)] {\n        let _ = (a, b);\n    }\n}\n"
            .to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "chuyển vào `mod tests`")]
fn gated_match_arm_guard_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "fn f(x: u8) -> &'static str {\n    match x {\n        #[cfg(test)]\n        _ if x == 0 => \"orphan.code\",\n        _ => \"prod.code\",\n    }\n}\n"
            .to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "chuyển vào `mod tests`")]
fn gated_turbofish_statement_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "fn f() {\n    #[cfg(test)]\n    foo::<(u8, u8)>();\n}\n".to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "chuyển vào `mod tests`")]
fn gated_closure_param_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "fn f() {\n    #[cfg(test)]\n    let closure = |(a, b): (u8, u8)| a + b;\n    let _ = closure((1, 2));\n}\n"
            .to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "chuyển vào `mod tests`")]
fn gated_pattern_operator_arm_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "fn f(x: u8) -> &'static str {\n    match x {\n        #[cfg(test)]\n        0 | 1 => \"orphan.code\",\n        _ => \"prod.code\",\n    }\n}\n"
            .to_owned(),
    )]);
}

#[test]
fn gated_ambiguous_constructs_are_fail_closed() {
    // Các construct bị gate ngoài whitelist còn lại đều panic với
    // yêu cầu chuyển vào `mod tests`, không đoán span.
    for source in [
        // Field/variant/param bị gate.
        "struct S {\n    #[cfg(test)]\n    x: u8,\n    y: u8,\n}\n",
        "enum E {\n    #[cfg(test)]\n    TestVariant,\n    Prod,\n}\n",
        "enum E {\n    #[cfg(test)]\n    TestTuple(u8),\n    Prod,\n}\n",
        "fn f(#[cfg(test)] x: u8, y: u8) {}\n",
        // Statement/block/biểu thức bị gate.
        "fn f() {\n    #[cfg(test)]\n    if true {}\n}\n",
        "fn f() {\n    #[cfg(test)]\n    while true {}\n}\n",
        "fn f() {\n    #[cfg(test)]\n    { let _ = \"orphan.code\"; }\n}\n",
        "fn f() {\n    #[cfg(test)]\n    foo();\n}\n",
        "fn f() {\n    #[cfg(test)]\n    unsafe {}\n}\n",
        "fn f() {\n    #[cfg(test)]\n    async {}\n}\n",
        // Item ngoài whitelist: union, extern block, fn pointer type.
        "#[cfg(test)]\nunion U {\n    x: u8,\n}\n",
        "#[cfg(test)]\nextern \"C\" {\n    fn foreign();\n}\n",
        "type F = #[cfg(test)] fn(u8) -> u8;\n",
        // Macro invocation bị gate nhưng tiếp nối như biểu thức/
        // phần tử danh sách: span mơ hồ.
        "const A: &[&str] = &[#[cfg(test)] foo!{}, \"prod.code\"];\n",
        "fn f() {\n    #[cfg(test)]\n    foo!{}.bar();\n}\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("construct bị gate mơ hồ phải panic fail-closed");
        let message = payload
            .downcast_ref::<&str>()
            .map(|message| (*message).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        assert!(
            message.contains("chuyển vào `mod tests`"),
            "source {source:?}: {message}"
        );
    }
}

#[test]
#[should_panic(expected = "token `mod` trong macro invocation")]
fn gated_macro_invocation_containing_mod_is_fail_closed() {
    // Macro invocation bị gate chứa `mod`: không đăng ký file con
    // là production, fail-closed panic yêu cầu chuyển vào
    // `mod tests` (nơi khai báo được ghi gated).
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "#[cfg(test)]\nsome_macro! { mod helper; }\npub const A: &str = \"prod.code\";\n"
            .to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "token `mod` trong macro invocation")]
fn macro_containing_mod_inside_gated_fn_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "#[cfg(test)]\nfn f() {\n    some_macro! { mod helper; }\n}\n".to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "chuyển vào `mod tests`")]
fn gated_block_containing_mod_is_fail_closed() {
    let _ = production_codes_from_files(&[(
        PathBuf::from("src/lib.rs"),
        "#[cfg(test)]\n{\n    mod helper;\n}\npub const A: &str = \"prod.code\";\n".to_owned(),
    )]);
}

#[test]
#[should_panic(expected = "chuyển vào `mod tests`")]
fn inner_cfg_gate_mid_block_is_fail_closed() {
    // Inner gate giữa khối không được giấu production phía sau
    // trong cùng khối.
    let _ = production_source(
        "mod outer {\n    pub const A: &str = \"prod.code\";\n    #![cfg(test)]\n    pub const B: &str = \"after.code\";\n}\n",
    );
}

#[test]
fn attribute_code_literal_is_fail_closed_and_shebang_line_is_whitened() {
    // BLOCK registry drift: literal dạng mã trong attribute được
    // trích như production nên che mã mồ côi khi literal thật bị
    // xoá. Mọi attribute (outer/inner, doc/cfg_attr/cfg/
    // deprecated/export_name/link/target_feature/lạ), bất kể
    // gate/ngữ cảnh/thân macro, đều panic — trừ span path/include
    // đã xoá trắng. Dòng shebang đầu file bị xoá trắng như rustc.
    let files = |entries: &[(&str, &str)]| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .map(|(path, source)| (PathBuf::from(path), (*source).to_owned()))
            .collect()
    };
    for source in [
        "#[doc = \"orphan.code\"]\npub struct S;\n",
        "#![doc = \"orphan.code\"]\npub struct S;\n",
        "mod inner {\n    #![doc = \"orphan.code\"]\n    pub struct S;\n}\n",
        "#[cfg_attr(test, doc = \"orphan.code\")]\npub struct S;\n",
        "#[cfg_attr(not(test), doc = \"orphan.code\")]\npub struct S;\n",
        "#[cfg(feature = \"orphan.code\")]\npub const A: &str = \"prod.code\";\n",
        "#[cfg(any(feature = \"orphan.code\", test))]\npub const A: &str = \"prod.code\";\n",
        "#[deprecated(note = \"orphan.code\")]\npub struct S;\n",
        "#[deprecated(since = \"1.0\", note = \"use other\")]\npub struct S;\n",
        "#[export_name = \"orphan.code\"]\npub static S: u8 = 0;\n",
        "#[link(name = \"orphan.code\")]\nextern \"C\" {}\n",
        "#[target_feature(enable = \"orphan.code\")]\nunsafe fn f() {}\n",
        "#[foo::bar(baz = \"orphan.code\")]\npub struct S;\n",
        "#[foo(\"orphan.code\")]\npub struct S;\n",
        // `path` lồng trong attribute khác không phải span
        // `#[path = "..."]` đã xoá trắng.
        "#[foo(path = \"orphan.code\")]\npub struct S;\n",
        "#[doc = concat!(\"orphan.code\")]\npub struct S;\n",
        "#[allow(dead_code)]\n#[doc = \"orphan.code\"]\npub struct S;\n",
        // Span path/include được xoá trắng không cấp phép cho
        // attribute khác trong cùng chuỗi.
        "#[path = \"checks.rs\"]\n#[doc = \"orphan.code\"]\nmod checks;\n",
        "#[doc = include_str!(\"notes.txt\")]\n#[deprecated(note = \"orphan.code\")]\npub struct S;\n",
        // Raw/byte/C string và escape giải ra đúng dạng mã.
        "#[doc = r#\"orphan.code\"#]\npub struct S;\n",
        "#[doc = b\"orphan.code\"]\npub struct S;\n",
        "#[doc = c\"orphan.code\"]\npub struct S;\n",
        "#[doc = \"orphan\\u{2e}code\"]\npub struct S;\n",
        "#[doc = \"orphan\\x2ecode\"]\npub struct S;\n",
        "#[doc = \"orphan.\\\n    code\"]\npub struct S;\n",
        // Bất kể gate/ngữ cảnh gated/thân macro.
        "#[cfg(test)]\nmod tests {\n    #[doc = \"orphan.code\"]\n    pub struct S;\n}\n",
        "#[cfg(test)]\n#[doc = \"orphan.code\"]\nfn t() {}\n",
        "#[cfg(any())]\n#[doc = \"orphan.code\"]\npub struct S;\n",
        "macro_rules! m { () => { #[doc = \"orphan.code\"] pub struct S; }; }\n",
        "foo! { #[doc = \"orphan.code\"] }\n",
        // Attribute thật ngay sau shebang vẫn bị kiểm.
        "#!/usr/bin/env x\n#![doc = \"orphan.code\"]\npub struct S;\n",
    ] {
        let result = std::panic::catch_unwind(|| production_source(source));
        let payload = result.expect_err("literal dạng mã trong attribute phải panic fail-closed");
        let message = panic_message(payload);
        assert!(
            message.contains("literal dạng mã") && message.contains("trong attribute"),
            "{source:?}: {message}"
        );
    }

    // File test tách riêng cũng panic: `file_declarations` quét
    // mọi file kể cả file mà `production_source` không tới.
    let result = std::panic::catch_unwind(|| {
        production_codes_from_files(&files(&[
            ("src/lib.rs", "pub mod prod;\n#[cfg(test)]\nmod checks;\n"),
            ("src/prod.rs", "pub const A: &str = \"prod.code\";\n"),
            ("src/checks.rs", "#[doc = \"orphan.code\"]\npub struct S;\n"),
        ]))
    });
    let payload = result.expect_err("attribute trong file test tách riêng phải panic");
    assert!(
        panic_message(payload).contains("trong attribute"),
        "entries phải panic vì literal dạng mã trong attribute"
    );

    // Đối chứng hai chiều: attribute không chứa literal dạng mã
    // (kể cả span path/include đã xoá trắng) không panic và không
    // che/thêm mã; literal production thật vẫn bị quét (chiều mã
    // chưa đăng ký), vắng literal thật thì tập rỗng (chiều mồ côi
    // bị lộ, không được attribute che).
    for source in [
        "#[doc = \"hello world\"]\npub const A: &str = \"prod.code\";\n",
        "#[cfg(feature = \"serde\")]\npub const A: &str = \"prod.code\";\n",
        "#[deprecated(note = \"use other thing\")]\npub const A: &str = \"prod.code\";\n",
        "#[doc = \"prefix orphan.code suffix\"]\npub const A: &str = \"prod.code\";\n",
        "#[doc = \"orphan.code.extra\"]\npub const A: &str = \"prod.code\";\n",
        "#[doc = \"Orphan.code\"]\npub const A: &str = \"prod.code\";\n",
        "#[doc /* \"orphan.code\" */ = \"hello\"]\npub const A: &str = \"prod.code\";\n",
        "#[foo(c = '\"')]\npub const A: &str = \"prod.code\";\n",
        "/// \"orphan.code\"\npub const A: &str = \"prod.code\";\n",
        "#[path = \"orphan.code\"]\nmod checks;\npub const A: &str = \"prod.code\";\n",
        "#[doc = include_str!(\"orphan.code\")]\npub const A: &str = \"prod.code\";\n",
        "#[doc = std::include_bytes!(\"orphan.code\")]\npub const A: &str = \"prod.code\";\n",
        "#[cfg_attr(test, doc = include_str!(\"orphan.code\"))]\npub const A: &str = \"prod.code\";\n",
    ] {
        assert_eq!(
            extract_public_code_literals(&production_source(source)),
            BTreeSet::from(["prod.code".to_owned()]),
            "{source:?}"
        );
    }
    assert!(
        extract_public_code_literals(&production_source(
            "#[doc = \"hello world\"]\npub struct S;\n"
        ))
        .is_empty(),
        "attribute lành không được tạo bằng chứng production che mã mồ côi"
    );
    // `#[path]` trỏ file tên dạng mã: file đó quét như production,
    // chính giá trị path không tính là mã.
    assert_eq!(
        production_codes_from_files(&files(&[
            ("src/lib.rs", "#[path = \"orphan.code\"]\npub mod checks;\n",),
            ("src/orphan.code", "pub const A: &str = \"prod.code\";\n"),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );

    // Shebang: token/literal/attribute giả trong dòng đầu bị xoá
    // trắng (không đăng ký, không gate, không che mồ côi, không
    // panic alias), inner attribute thật ngay sau vẫn xử lý, và
    // `#! [...]`/`#!\n[...]` là inner attribute chứ không phải
    // shebang.
    for (source, expected) in [
        (
            "#!/usr/bin/env x \"orphan.code\" #[cfg(test)] mod checks; \
             include!(\"gen.rs\") use std::include;\n\
             pub const A: &str = \"prod.code\";\n",
            ["prod.code"].as_slice(),
        ),
        (
            "#!/usr/bin/env x \"orphan.code\npub const A: &str = \"prod.code\";\n",
            ["prod.code"].as_slice(),
        ),
        (
            "\u{feff}#!/usr/bin/env x\npub const A: &str = \"prod.code\";\n",
            ["prod.code"].as_slice(),
        ),
        (
            "\u{feff}#![cfg(test)]\npub const A: &str = \"orphan.code\";\n",
            [].as_slice(),
        ),
        (
            "\u{feff}pub const A: &str = \"prod.code\";\n",
            ["prod.code"].as_slice(),
        ),
        (
            "#!/usr/bin/env x\n#![cfg(test)]\npub const A: &str = \"orphan.code\";\n",
            [].as_slice(),
        ),
        (
            "#!/usr/bin/env x\n#![allow(dead_code)]\npub const A: &str = \"prod.code\";\n",
            ["prod.code"].as_slice(),
        ),
        (
            "#! [allow(dead_code)]\npub const A: &str = \"prod.code\";\n",
            ["prod.code"].as_slice(),
        ),
        (
            "#!\n[cfg(test)]\npub const A: &str = \"orphan.code\";\n",
            [].as_slice(),
        ),
        (
            "#! /*c*/ [cfg(test)]\npub const A: &str = \"orphan.code\";\n",
            [].as_slice(),
        ),
        (
            "#! //c\n[cfg(test)]\npub const A: &str = \"orphan.code\";\n",
            [].as_slice(),
        ),
        (
            "#! /*c\n*/ [cfg(test)]\npub const A: &str = \"orphan.code\";\n",
            [].as_slice(),
        ),
        (
            "#!/usr/bin/env x\r\npub const A: &str = \"prod.code\";\n",
            ["prod.code"].as_slice(),
        ),
        ("#!/usr/bin/env x", [].as_slice()),
        ("#!/usr/bin/env x\n", [].as_slice()),
    ] {
        assert_eq!(
            extract_public_code_literals(&production_source(source)),
            expected.iter().map(|code| (*code).to_owned()).collect(),
            "{source:?}"
        );
    }
    // Shebang ở file gốc/file con/file test: khai báo giả trong
    // shebang không đăng ký cạnh, file production vẫn quét, file
    // test vẫn loại và attribute giả trong shebang của nó không
    // panic.
    assert_eq!(
        production_codes_from_files(&files(&[
            (
                "src/lib.rs",
                "#!/usr/bin/env x #[cfg(test)] mod checks;\n\
                 pub mod prod;\n#[cfg(test)]\nmod checks;\n",
            ),
            (
                "src/prod.rs",
                "#!/usr/bin/env x \"orphan.code\"\npub const A: &str = \"prod.code\";\n",
            ),
            (
                "src/checks.rs",
                "#!/usr/bin/env x #[doc = \"orphan.code\"]\n\
                 pub const T: &str = \"orphan.code\";\n",
            ),
        ])),
        BTreeSet::from(["prod.code".to_owned()])
    );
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
        duovault_app::StoreError::ScopeMismatch,
        duovault_app::StoreError::ScopeSessionMismatch,
        duovault_app::StoreError::InvalidSessionWindow,
        duovault_app::StoreError::SessionIdAlreadyUsed,
        duovault_app::StoreError::InvalidSpaceConfig,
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
