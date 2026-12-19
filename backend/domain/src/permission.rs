//! Bảng quyền trần của space hai người (spec FR-06, §9.1, AC-30,
//! AC-60).
//!
//! [`authorize`] trần (trạng thái hiệu lực + vai trò + quyền chủ cấp cho
//! thành viên + tác vụ + loại thiết bị) là điều kiện **cần, chưa đủ** để
//! cấp quyền nội dung: nó không biết pha vòng đời cụ thể (đóng băng ghi
//! khi chép chuyển chủ, deadline của pha đã qua, hết hạn chờ gia hạn,
//! chuyển chủ đang diễn ra). Đường cấp quyền nội dung là
//! [`crate::lifecycle::SpaceLifecycle::authorize_action`], hợp thành
//! [`authorize`] với các thu hẹp vòng đời đó; không gọi [`authorize`] trần
//! một mình để cấp quyền. Ma trận FR-06 ([`is_allowed`]) chỉ là một thành
//! phần nội bộ và cố ý không công khai. Server kiểm tra ở mọi thao tác
//! (security-rules §5.2); app chỉ ẩn nút theo cùng kết quả.
//!
//! Các ô mà spec chưa nêu rõ được đóng theo hướng **fail-closed** (từ chối)
//! và chờ Smith chốt; chúng không phải quyết định sản phẩm đã thống nhất.
//! Ví dụ: chủ thêm/xóa tệp khi space đang khóa, thành viên xem nội dung khi
//! space còn `DraftOrInvited` hay đang khóa. Khi Smith chốt khác, chỉ sửa
//! bảng trong [`authorize`] và test tương ứng.
//!
//! Ngược lại, lựa chọn rút tệp khi tự rời (FR-06, AC-60) **đã chốt**: thành
//! viên trong space `Active` trên thiết bị chính được chọn xóa các tệp mình
//! đã thêm khi rời, **không phụ thuộc** quyền `can_delete_own_items` do chủ
//! cấp (quyền đó chỉ chi phối xóa tệp thông thường khi còn là thành viên).

use crate::space::Role;
use crate::status::{LockReason, SpaceStatus};

/// Quyền chủ cấp riêng cho thành viên khi tạo hoặc đổi cấu hình space (FR-04).
///
/// Chủ luôn có mọi quyền trong ma trận nên không cần cấu hình này.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemberPermissions {
    /// Xem nội dung khi đáp ứng chính sách và xác thực.
    pub can_view: bool,
    /// Thêm ảnh/video vào space.
    pub can_add: bool,
    /// Xóa bản space do chính thành viên thêm.
    pub can_delete_own_items: bool,
    /// Xóa cả space (theo cơ chế xóa ngay/khôi phục 24 giờ của space, FR-14).
    pub can_delete_space: bool,
}

/// Tác vụ trong ma trận quyền FR-06.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    View,
    AddItem,
    /// Xóa bản space; `added_by_actor` cho biết người xóa có phải người đã
    /// thêm bản đó hay không, vì quyền của thành viên khác nhau ở hai trường
    /// hợp (chủ được xóa cả bản do thành viên thêm). Giá trị này phải do
    /// server suy từ bản ghi tệp theo actor, không bao giờ lấy từ request.
    DeleteItem {
        added_by_actor: bool,
    },
    /// Thu hồi thành viên hoặc thay cấu hình space.
    RevokeOrConfigure,
    /// Rời space. Chủ không rời được: phải chuyển chủ hoặc xóa space.
    Leave,
    /// Thành viên tự rời và chọn "xóa các tệp tôi đã thêm" (FR-06, AC-60):
    /// chỉ tệp do chính thành viên thêm bị xóa theo cơ chế xóa của space.
    /// Đây là tác vụ riêng, không suy ra từ `DeleteItem`/`Leave` riêng lẻ.
    /// FR-06 đã chốt lựa chọn này **không phụ thuộc** quyền
    /// `can_delete_own_items` do chủ cấp: thành viên được rút tệp của mình
    /// khi rời kể cả khi không có quyền xóa tệp thông thường. Chỉ áp dụng
    /// trong space `Active`, chỉ thành viên, chỉ thiết bị chính (xem
    /// [`authorize`]).
    WithdrawOwnItemsOnLeave,
    DeleteSpace,
    /// Khôi phục space trong thời hạn 24 giờ (FR-14). Chỉ có nghĩa trong
    /// trạng thái `RecoveryHold` và chỉ dành cho chủ.
    Recover,
    /// Khôi phục một tệp đang trong thời hạn giữ 24 giờ sau yêu cầu xóa
    /// từng tệp (xem [`crate::item_deletion`]). Tác vụ riêng, không tái
    /// dùng [`Action::Recover`] của space: chỉ chủ (thành viên không khôi
    /// phục được kể cả tệp mình thêm — điểm chờ Smith, đóng fail-closed),
    /// chỉ thiết bị chính, và bảng trạng thái chỉ cho phép ở `Active`
    /// (qua ma trận) cùng `DraftOrInvited` cho chủ; mọi trạng thái khác
    /// đều từ chối. Ô quyền này là điều kiện cần, không đủ: hạn giữ của
    /// chính tệp xét ở [`crate::item_deletion`].
    RecoverItem,
    /// Chuyển quyền chủ cho thành viên còn lại (FR-15). Chỉ chủ, chỉ
    /// thiết bị chính, và bảng trạng thái chỉ cho phép ở `Active`: mọi
    /// trạng thái khác (kể cả `DraftOrInvited` chưa có thành viên để nhận,
    /// khóa, recovery hold, chờ chuyển chủ do đóng tài khoản, chờ xóa, đã
    /// xóa) đều từ chối. Vòng đời chuyển chủ cụ thể thuộc
    /// [`crate::lifecycle`]; ô quyền này là điều kiện cần, không đủ.
    TransferOwnership,
    /// Xem nhật ký; thành viên chỉ xem khi còn là thành viên (người gọi
    /// bảo đảm điều kiện thành viên trước khi hỏi quyền này).
    ViewAuditLog,
    /// Xuất/tải nội dung từ giao diện space: không ai được, kể cả chủ, ở
    /// mọi trạng thái và mọi thiết bị.
    Export,
}

/// Thiết bị đang thực hiện tác vụ (AC-30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceContext {
    /// Thiết bị chính/tin cậy đầy đủ.
    Primary,
    /// Thiết bị tin cậy phụ: chỉ xem theo quyền, xem nhật ký và rời space.
    /// Không thêm/xóa nội dung, không đổi cấu hình/thu hồi, không xóa space,
    /// không khôi phục và không rút tệp khi rời (AC-30).
    Secondary,
}

/// Ma trận quyền FR-06 thuần theo vai trò, **chưa** xét trạng thái space hay
/// thiết bị. Cố ý `pub(crate)`: không được dùng một mình để cấp quyền; mọi
/// quyết định cấp quyền đi qua [`authorize`].
#[must_use]
pub(crate) fn is_allowed(role: Role, member: MemberPermissions, action: Action) -> bool {
    match role {
        Role::Owner => match action {
            // Chủ không rời space (phải chuyển chủ/xóa), không xuất nội
            // dung, và không có "tệp của mình khi rời" vì chủ không rời.
            Action::Leave | Action::Export | Action::WithdrawOwnItemsOnLeave => false,
            Action::View
            | Action::AddItem
            | Action::DeleteItem { .. }
            | Action::RevokeOrConfigure
            | Action::DeleteSpace
            | Action::Recover
            | Action::RecoverItem
            | Action::TransferOwnership
            | Action::ViewAuditLog => true,
        },
        Role::Member => match action {
            Action::View => member.can_view,
            Action::AddItem => member.can_add,
            Action::DeleteItem { added_by_actor } => added_by_actor && member.can_delete_own_items,
            Action::DeleteSpace => member.can_delete_space,
            Action::Leave | Action::ViewAuditLog | Action::WithdrawOwnItemsOnLeave => true,
            // Xóa bản do chủ thêm, thu hồi/đổi cấu hình, khôi phục và xuất
            // nội dung đều không thuộc quyền thành viên trong MVP.
            Action::RevokeOrConfigure
            | Action::Recover
            | Action::RecoverItem
            | Action::TransferOwnership
            | Action::Export => false,
        },
    }
}

/// Bảng quyền trần theo trạng thái: hợp thành trạng thái hiệu lực, vai
/// trò, quyền thành viên, tác vụ và thiết bị. Đây là điều kiện **cần,
/// chưa đủ** — cấp quyền nội dung phải qua
/// [`crate::lifecycle::SpaceLifecycle::authorize_action`] để thu hẹp theo
/// pha/deadline vòng đời.
///
/// `status` phải là trạng thái hiệu lực tính từ tập trạng thái gốc phía
/// server (xem [`crate::status::effective_status`]); khi phép tính đó trả
/// `None`, tầng gọi phải từ chối mọi tác vụ (fail-closed) thay vì gọi hàm
/// này với một trạng thái mặc định. `role`, `member` và `added_by_actor`
/// trong [`Action::DeleteItem`] phải suy từ CSDL/server theo actor + space
/// + `policy_version`, không bao giờ lấy từ request.
///
/// Quy tắc theo trạng thái (ngoài `Active`, ma trận FR-06 bị thu hẹp; các ô
/// spec chưa chốt đóng fail-closed, chờ Smith):
///
/// - `Active`: ma trận FR-06, trừ `Recover` (chỉ trong `RecoveryHold`).
///   `TransferOwnership` (FR-15) chỉ được phép ở đây, chỉ chủ trên thiết
///   bị chính; mọi trạng thái khác đều từ chối tác vụ này.
///   `RecoverItem` (khôi phục từng tệp) qua ma trận ở đây — chỉ chủ — và
///   thêm ô `DraftOrInvited` cho chủ bên dưới; mọi trạng thái khác từ
///   chối, thiết bị phụ luôn bị chặn.
/// - `TransferPending`: `View` theo ma trận, `ViewAuditLog`, thành viên
///   `Leave`; chặn thêm/xóa/xóa space/thu hồi-cấu hình/rút tệp.
/// - `RecoveryHold`: chỉ chủ `Recover`, cả hai bên `ViewAuditLog`, thành
///   viên `Leave`; không xem nội dung.
/// - `Locked(SecurityEvent)`: chủ `View`/quản lý/thu hồi/xóa space/audit;
///   thành viên `Leave`/audit; không thêm/xóa tệp.
/// - `Locked(CloudQuotaOrPolicy)`: chủ quản lý/xóa space/audit nhưng không
///   xem nội dung; thành viên `Leave`/audit.
/// - `DraftOrInvited`: chủ `View`/thêm/xóa tệp/khôi phục tệp/xóa
///   space/thu hồi-cấu hình/audit; thành viên `Leave`/audit.
/// - `DeletePendingProvider`: chỉ `ViewAuditLog` và thành viên `Leave`.
/// - `Deleted`/`DeletePendingLocal`: mọi tác vụ đều bị từ chối.
/// - `Export`: luôn bị từ chối ở mọi trạng thái/vai trò/thiết bị.
/// - Thiết bị phụ ([`DeviceContext::Secondary`]) chỉ có thể `View`,
///   `ViewAuditLog`, `Leave` — và vẫn bị các quy tắc trạng thái trên thu
///   hẹp thêm.
#[must_use]
pub fn authorize(
    status: SpaceStatus,
    role: Role,
    member: MemberPermissions,
    action: Action,
    device: DeviceContext,
) -> bool {
    // Xuất nội dung không bao giờ được phép (FR-06).
    if action == Action::Export {
        return false;
    }
    // Space đã xóa, hoặc máy khách chưa liên lạc được server: đóng hẳn.
    if matches!(
        status,
        SpaceStatus::Deleted | SpaceStatus::DeletePendingLocal
    ) {
        return false;
    }
    // Thiết bị phụ chỉ xem/audit/rời (AC-30); các quy tắc trạng thái dưới
    // đây vẫn thu hẹp thêm (ví dụ không xem nội dung trong RecoveryHold).
    if device == DeviceContext::Secondary
        && !matches!(action, Action::View | Action::ViewAuditLog | Action::Leave)
    {
        return false;
    }

    // Hai tác vụ không đổi theo trạng thái (sau các cổng đóng hẳn ở trên,
    // và vẫn bị cổng thiết bị phụ thu hẹp): cả hai bên luôn xem được nhật
    // ký, và thành viên luôn rời được còn chủ thì không. Nêu một lần ở đây
    // thay vì lặp trong từng nhánh trạng thái bên dưới.
    match action {
        Action::ViewAuditLog => return true,
        Action::Leave => return role == Role::Member,
        _ => {}
    }

    let is_owner = role == Role::Owner;

    match status {
        SpaceStatus::Active => {
            // Khôi phục chỉ có nghĩa trong RecoveryHold.
            action != Action::Recover && is_allowed(role, member, action)
        }
        SpaceStatus::TransferPending => match action {
            Action::View => is_allowed(role, member, action),
            _ => false,
        },
        SpaceStatus::RecoveryHold => match action {
            Action::Recover => is_owner,
            _ => false,
        },
        SpaceStatus::Locked(LockReason::SecurityEvent) => match action {
            Action::View | Action::RevokeOrConfigure | Action::DeleteSpace => is_owner,
            _ => false,
        },
        SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy) => match action {
            // Chủ quản lý/xóa để xử lý cloud/quota, không xem nội dung.
            Action::RevokeOrConfigure | Action::DeleteSpace => is_owner,
            _ => false,
        },
        SpaceStatus::DraftOrInvited => match action {
            Action::View
            | Action::AddItem
            | Action::DeleteItem { .. }
            | Action::RecoverItem
            | Action::DeleteSpace
            | Action::RevokeOrConfigure => is_owner,
            _ => false,
        },
        // Chỉ nhật ký và thành viên rời (đã xử lý ở trên).
        SpaceStatus::DeletePendingProvider => false,
        // Đã xử lý ở đầu hàm; giữ tường minh để bảng quyết định đầy đủ.
        SpaceStatus::Deleted | SpaceStatus::DeletePendingLocal => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: MemberPermissions = MemberPermissions {
        can_view: false,
        can_add: false,
        can_delete_own_items: false,
        can_delete_space: false,
    };
    const ALL: MemberPermissions = MemberPermissions {
        can_view: true,
        can_add: true,
        can_delete_own_items: true,
        can_delete_space: true,
    };

    const ACTIONS: [Action; 12] = [
        Action::View,
        Action::AddItem,
        Action::DeleteItem {
            added_by_actor: true,
        },
        Action::DeleteItem {
            added_by_actor: false,
        },
        Action::RevokeOrConfigure,
        Action::Leave,
        Action::WithdrawOwnItemsOnLeave,
        Action::DeleteSpace,
        Action::Recover,
        Action::RecoverItem,
        Action::TransferOwnership,
        Action::ViewAuditLog,
    ];

    const STATUSES: [SpaceStatus; 9] = [
        SpaceStatus::DraftOrInvited,
        SpaceStatus::Active,
        SpaceStatus::Locked(LockReason::SecurityEvent),
        SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy),
        SpaceStatus::DeletePendingLocal,
        SpaceStatus::DeletePendingProvider,
        SpaceStatus::TransferPending,
        SpaceStatus::RecoveryHold,
        SpaceStatus::Deleted,
    ];

    fn auth(status: SpaceStatus, role: Role, action: Action) -> bool {
        authorize(status, role, ALL, action, DeviceContext::Primary)
    }

    #[test]
    fn owner_can_do_everything_except_leave_and_export() {
        for action in [
            Action::View,
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: true,
            },
            Action::DeleteItem {
                added_by_actor: false,
            },
            Action::RevokeOrConfigure,
            Action::DeleteSpace,
            Action::Recover,
            Action::RecoverItem,
            Action::TransferOwnership,
            Action::ViewAuditLog,
        ] {
            assert!(is_allowed(Role::Owner, NONE, action), "{action:?}");
        }
        assert!(!is_allowed(Role::Owner, ALL, Action::Leave));
        assert!(!is_allowed(Role::Owner, ALL, Action::Export));
        assert!(!is_allowed(
            Role::Owner,
            ALL,
            Action::WithdrawOwnItemsOnLeave
        ));
    }

    #[test]
    fn member_without_grants_keeps_leave_audit_and_withdraw_on_leave() {
        assert!(!is_allowed(Role::Member, NONE, Action::View));
        assert!(!is_allowed(Role::Member, NONE, Action::AddItem));
        assert!(!is_allowed(
            Role::Member,
            NONE,
            Action::DeleteItem {
                added_by_actor: true
            }
        ));
        assert!(!is_allowed(Role::Member, NONE, Action::DeleteSpace));
        assert!(is_allowed(Role::Member, NONE, Action::Leave));
        assert!(is_allowed(Role::Member, NONE, Action::ViewAuditLog));
        // FR-06 đã chốt: rút tệp khi rời không phụ thuộc can_delete_own_items.
        assert!(is_allowed(
            Role::Member,
            NONE,
            Action::WithdrawOwnItemsOnLeave
        ));
    }

    #[test]
    fn member_grants_apply_individually() {
        let view_only = MemberPermissions {
            can_view: true,
            ..NONE
        };
        assert!(is_allowed(Role::Member, view_only, Action::View));
        assert!(!is_allowed(Role::Member, view_only, Action::AddItem));
        assert!(is_allowed(Role::Member, ALL, Action::AddItem));
        assert!(is_allowed(Role::Member, ALL, Action::DeleteSpace));
    }

    #[test]
    fn member_never_deletes_owners_items_recovers_or_exports() {
        // AC-40 là chiều ngược lại (chủ xóa tệp thành viên thêm): được phép.
        assert!(is_allowed(
            Role::Owner,
            NONE,
            Action::DeleteItem {
                added_by_actor: false
            }
        ));
        assert!(!is_allowed(
            Role::Member,
            ALL,
            Action::DeleteItem {
                added_by_actor: false
            }
        ));
        assert!(is_allowed(
            Role::Member,
            ALL,
            Action::DeleteItem {
                added_by_actor: true
            }
        ));
        for action in [
            Action::RevokeOrConfigure,
            Action::Recover,
            Action::RecoverItem,
            Action::TransferOwnership,
            Action::Export,
        ] {
            assert!(!is_allowed(Role::Member, ALL, action), "{action:?}");
        }
    }

    #[test]
    fn export_is_denied_for_every_status_role_and_device() {
        for status in STATUSES {
            for role in [Role::Owner, Role::Member] {
                for device in [DeviceContext::Primary, DeviceContext::Secondary] {
                    assert!(
                        !authorize(status, role, ALL, Action::Export, device),
                        "{status:?} {role:?} {device:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn deleted_and_delete_pending_local_deny_everything() {
        for status in [SpaceStatus::Deleted, SpaceStatus::DeletePendingLocal] {
            for role in [Role::Owner, Role::Member] {
                for device in [DeviceContext::Primary, DeviceContext::Secondary] {
                    for action in ACTIONS {
                        assert!(
                            !authorize(status, role, ALL, action, device),
                            "{status:?} {role:?} {device:?} {action:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn recover_only_in_recovery_hold_for_owner_on_primary() {
        for status in STATUSES {
            for role in [Role::Owner, Role::Member] {
                for device in [DeviceContext::Primary, DeviceContext::Secondary] {
                    let expected = status == SpaceStatus::RecoveryHold
                        && role == Role::Owner
                        && device == DeviceContext::Primary;
                    assert_eq!(
                        authorize(status, role, ALL, Action::Recover, device),
                        expected,
                        "{status:?} {role:?} {device:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn secondary_device_only_views_audits_and_leaves() {
        for status in STATUSES {
            for role in [Role::Owner, Role::Member] {
                for action in ACTIONS {
                    if authorize(status, role, ALL, action, DeviceContext::Secondary) {
                        assert!(
                            matches!(action, Action::View | Action::ViewAuditLog | Action::Leave),
                            "{status:?} {role:?} {action:?}"
                        );
                    }
                }
            }
        }
        // AC-30: thiết bị phụ xem theo quyền trong Active, nhưng không thêm
        // được nội dung; chủ trên thiết bị phụ không xóa/cấu hình được.
        assert!(authorize(
            SpaceStatus::Active,
            Role::Member,
            ALL,
            Action::View,
            DeviceContext::Secondary
        ));
        assert!(!authorize(
            SpaceStatus::Active,
            Role::Member,
            NONE,
            Action::View,
            DeviceContext::Secondary
        ));
        for action in [
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: true,
            },
            Action::RevokeOrConfigure,
            Action::DeleteSpace,
            Action::WithdrawOwnItemsOnLeave,
            Action::RecoverItem,
            Action::TransferOwnership,
        ] {
            assert!(
                !authorize(
                    SpaceStatus::Active,
                    Role::Owner,
                    ALL,
                    action,
                    DeviceContext::Secondary
                ),
                "{action:?}"
            );
            assert!(
                !authorize(
                    SpaceStatus::Active,
                    Role::Member,
                    ALL,
                    action,
                    DeviceContext::Secondary
                ),
                "{action:?}"
            );
        }
    }

    #[test]
    fn active_status_applies_fr06_matrix_except_recover() {
        for role in [Role::Owner, Role::Member] {
            for action in ACTIONS {
                let expected = action != Action::Recover && is_allowed(role, ALL, action);
                assert_eq!(
                    auth(SpaceStatus::Active, role, action),
                    expected,
                    "{role:?} {action:?}"
                );
            }
        }
        // AC-60: thành viên rút tệp của mình khi rời trong Active; chủ không.
        assert!(auth(
            SpaceStatus::Active,
            Role::Member,
            Action::WithdrawOwnItemsOnLeave
        ));
        assert!(!auth(
            SpaceStatus::Active,
            Role::Owner,
            Action::WithdrawOwnItemsOnLeave
        ));
    }

    #[test]
    fn transfer_pending_is_view_only() {
        let status = SpaceStatus::TransferPending;
        assert!(auth(status, Role::Owner, Action::View));
        assert!(auth(status, Role::Member, Action::View));
        // View của thành viên vẫn theo ma trận (quyền chủ cấp).
        assert!(!authorize(
            status,
            Role::Member,
            NONE,
            Action::View,
            DeviceContext::Primary
        ));
        for role in [Role::Owner, Role::Member] {
            assert!(auth(status, role, Action::ViewAuditLog));
            for action in [
                Action::AddItem,
                Action::DeleteItem {
                    added_by_actor: true,
                },
                Action::DeleteItem {
                    added_by_actor: false,
                },
                Action::DeleteSpace,
                Action::RevokeOrConfigure,
                Action::WithdrawOwnItemsOnLeave,
            ] {
                assert!(!auth(status, role, action), "{role:?} {action:?}");
            }
        }
        assert!(auth(status, Role::Member, Action::Leave));
        assert!(!auth(status, Role::Owner, Action::Leave));
    }

    #[test]
    fn recovery_hold_only_owner_recovers_and_nobody_views_content() {
        let status = SpaceStatus::RecoveryHold;
        assert!(auth(status, Role::Owner, Action::Recover));
        assert!(!auth(status, Role::Member, Action::Recover));
        for role in [Role::Owner, Role::Member] {
            assert!(auth(status, role, Action::ViewAuditLog));
            for action in [
                Action::View,
                Action::AddItem,
                Action::DeleteItem {
                    added_by_actor: true,
                },
                Action::DeleteSpace,
                Action::RevokeOrConfigure,
                Action::WithdrawOwnItemsOnLeave,
            ] {
                assert!(!auth(status, role, action), "{role:?} {action:?}");
            }
        }
        assert!(auth(status, Role::Member, Action::Leave));
        assert!(!auth(status, Role::Owner, Action::Leave));
    }

    #[test]
    fn locked_security_owner_manages_member_only_leaves_or_audits() {
        let status = SpaceStatus::Locked(LockReason::SecurityEvent);
        for action in [
            Action::View,
            Action::RevokeOrConfigure,
            Action::DeleteSpace,
            Action::ViewAuditLog,
        ] {
            assert!(auth(status, Role::Owner, action), "{action:?}");
        }
        for action in [
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: true,
            },
            Action::DeleteItem {
                added_by_actor: false,
            },
            Action::Leave,
            Action::WithdrawOwnItemsOnLeave,
        ] {
            assert!(!auth(status, Role::Owner, action), "{action:?}");
        }
        assert!(auth(status, Role::Member, Action::Leave));
        assert!(auth(status, Role::Member, Action::ViewAuditLog));
        for action in [
            Action::View,
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: true,
            },
            Action::DeleteSpace,
            Action::RevokeOrConfigure,
            Action::WithdrawOwnItemsOnLeave,
        ] {
            assert!(!auth(status, Role::Member, action), "{action:?}");
        }
    }

    #[test]
    fn locked_cloud_quota_owner_manages_without_viewing_content() {
        let status = SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy);
        for action in [
            Action::RevokeOrConfigure,
            Action::DeleteSpace,
            Action::ViewAuditLog,
        ] {
            assert!(auth(status, Role::Owner, action), "{action:?}");
        }
        for action in [
            Action::View,
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: true,
            },
            Action::Leave,
            Action::WithdrawOwnItemsOnLeave,
        ] {
            assert!(!auth(status, Role::Owner, action), "{action:?}");
        }
        assert!(auth(status, Role::Member, Action::Leave));
        assert!(auth(status, Role::Member, Action::ViewAuditLog));
        for action in [
            Action::View,
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: true,
            },
            Action::DeleteSpace,
            Action::RevokeOrConfigure,
            Action::WithdrawOwnItemsOnLeave,
        ] {
            assert!(!auth(status, Role::Member, action), "{action:?}");
        }
    }

    #[test]
    fn draft_or_invited_owner_prepares_member_only_leaves_or_audits() {
        let status = SpaceStatus::DraftOrInvited;
        for action in [
            Action::View,
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: true,
            },
            Action::DeleteItem {
                added_by_actor: false,
            },
            Action::DeleteSpace,
            Action::RevokeOrConfigure,
            Action::ViewAuditLog,
        ] {
            assert!(auth(status, Role::Owner, action), "{action:?}");
        }
        assert!(!auth(status, Role::Owner, Action::Leave));
        assert!(!auth(status, Role::Owner, Action::WithdrawOwnItemsOnLeave));
        assert!(auth(status, Role::Member, Action::Leave));
        assert!(auth(status, Role::Member, Action::ViewAuditLog));
        for action in [
            Action::View,
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: true,
            },
            Action::DeleteSpace,
            Action::RevokeOrConfigure,
            Action::WithdrawOwnItemsOnLeave,
        ] {
            assert!(!auth(status, Role::Member, action), "{action:?}");
        }
    }

    #[test]
    fn delete_pending_provider_only_audit_and_member_leave() {
        let status = SpaceStatus::DeletePendingProvider;
        for role in [Role::Owner, Role::Member] {
            assert!(auth(status, role, Action::ViewAuditLog));
            for action in ACTIONS {
                if action != Action::ViewAuditLog && action != Action::Leave {
                    assert!(!auth(status, role, action), "{role:?} {action:?}");
                }
            }
        }
        assert!(auth(status, Role::Member, Action::Leave));
        assert!(!auth(status, Role::Owner, Action::Leave));
    }

    #[test]
    fn transfer_ownership_only_owner_primary_in_active() {
        // FR-15: bảng trạng thái chỉ Active cho phép chuyển chủ; mọi trạng
        // thái khác, thành viên và thiết bị phụ đều bị từ chối.
        for status in STATUSES {
            for role in [Role::Owner, Role::Member] {
                for device in [DeviceContext::Primary, DeviceContext::Secondary] {
                    let expected = status == SpaceStatus::Active
                        && role == Role::Owner
                        && device == DeviceContext::Primary;
                    assert_eq!(
                        authorize(status, role, ALL, Action::TransferOwnership, device),
                        expected,
                        "{status:?} {role:?} {device:?}"
                    );
                    // Quyền thành viên cấp thêm không mở được chuyển chủ.
                    assert_eq!(
                        authorize(status, role, NONE, Action::TransferOwnership, device),
                        expected,
                        "{status:?} {role:?} {device:?} NONE"
                    );
                }
            }
        }
    }

    #[test]
    fn qa_withdraw_on_leave_does_not_depend_on_delete_own_grant() {
        // FR-06/AC-60 đã chốt: lựa chọn rút tệp khi tự rời không phụ thuộc
        // quyền can_delete_own_items chủ cấp; chỉ Active, chỉ thành viên,
        // chỉ thiết bị chính.
        for status in STATUSES {
            assert_eq!(
                authorize(
                    status,
                    Role::Member,
                    NONE,
                    Action::WithdrawOwnItemsOnLeave,
                    DeviceContext::Primary
                ),
                status == SpaceStatus::Active,
                "{status:?}"
            );
            assert!(!authorize(
                status,
                Role::Owner,
                ALL,
                Action::WithdrawOwnItemsOnLeave,
                DeviceContext::Primary
            ));
            assert!(!authorize(
                status,
                Role::Member,
                ALL,
                Action::WithdrawOwnItemsOnLeave,
                DeviceContext::Secondary
            ));
        }
        // Nhưng xóa tệp thường vẫn cần grant đó.
        assert!(!authorize(
            SpaceStatus::Active,
            Role::Member,
            NONE,
            Action::DeleteItem {
                added_by_actor: true
            },
            DeviceContext::Primary
        ));
    }

    #[test]
    fn qa_authorize_grants_individually_and_owner_ignores_member_perms() {
        let cases = [
            (
                MemberPermissions {
                    can_view: true,
                    ..NONE
                },
                Action::View,
            ),
            (
                MemberPermissions {
                    can_add: true,
                    ..NONE
                },
                Action::AddItem,
            ),
            (
                MemberPermissions {
                    can_delete_own_items: true,
                    ..NONE
                },
                Action::DeleteItem {
                    added_by_actor: true,
                },
            ),
            (
                MemberPermissions {
                    can_delete_space: true,
                    ..NONE
                },
                Action::DeleteSpace,
            ),
        ];
        for (perms, granted) in cases {
            for action in ACTIONS {
                let expected = action == granted
                    || matches!(
                        action,
                        Action::Leave | Action::ViewAuditLog | Action::WithdrawOwnItemsOnLeave
                    );
                assert_eq!(
                    authorize(
                        SpaceStatus::Active,
                        Role::Member,
                        perms,
                        action,
                        DeviceContext::Primary
                    ),
                    expected,
                    "{perms:?} {action:?}"
                );
            }
        }
        // Chủ không bị thu hẹp bởi MemberPermissions=NONE, kể cả xóa tệp
        // thành viên thêm (AC-40); chỉ Leave/Withdraw/Recover/Export bị chặn
        // trong Active.
        for action in ACTIONS {
            let expected = !matches!(
                action,
                Action::Leave | Action::WithdrawOwnItemsOnLeave | Action::Recover
            );
            // TransferOwnership thuộc nhóm được phép của chủ trong Active.
            assert_eq!(
                authorize(
                    SpaceStatus::Active,
                    Role::Owner,
                    NONE,
                    action,
                    DeviceContext::Primary
                ),
                expected,
                "{action:?}"
            );
        }
    }

    #[test]
    fn qa_secondary_device_is_narrowed_by_status_too() {
        // AC-30 hợp thành với §9.1: thiết bị phụ không xem nội dung khi
        // trạng thái cấm xem, dù vai trò/quyền đủ.
        for status in [
            SpaceStatus::RecoveryHold,
            SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy),
            SpaceStatus::DeletePendingProvider,
            SpaceStatus::Deleted,
            SpaceStatus::DeletePendingLocal,
        ] {
            for role in [Role::Owner, Role::Member] {
                assert!(
                    !authorize(status, role, ALL, Action::View, DeviceContext::Secondary),
                    "{status:?} {role:?}"
                );
            }
        }
        // Xem được ở các trạng thái cho phép xem theo vai trò/quyền.
        assert!(authorize(
            SpaceStatus::DraftOrInvited,
            Role::Owner,
            NONE,
            Action::View,
            DeviceContext::Secondary
        ));
        assert!(!authorize(
            SpaceStatus::DraftOrInvited,
            Role::Member,
            ALL,
            Action::View,
            DeviceContext::Secondary
        ));
        assert!(authorize(
            SpaceStatus::Locked(LockReason::SecurityEvent),
            Role::Owner,
            NONE,
            Action::View,
            DeviceContext::Secondary
        ));
        assert!(!authorize(
            SpaceStatus::TransferPending,
            Role::Member,
            NONE,
            Action::View,
            DeviceContext::Secondary
        ));
        // Rời/audit trên thiết bị phụ vẫn theo vai trò + trạng thái.
        for status in [
            SpaceStatus::RecoveryHold,
            SpaceStatus::DeletePendingProvider,
        ] {
            assert!(authorize(
                status,
                Role::Member,
                NONE,
                Action::Leave,
                DeviceContext::Secondary
            ));
            assert!(authorize(
                status,
                Role::Member,
                NONE,
                Action::ViewAuditLog,
                DeviceContext::Secondary
            ));
            assert!(!authorize(
                status,
                Role::Owner,
                ALL,
                Action::Leave,
                DeviceContext::Secondary
            ));
        }
        for status in [SpaceStatus::Deleted, SpaceStatus::DeletePendingLocal] {
            assert!(!authorize(
                status,
                Role::Member,
                ALL,
                Action::ViewAuditLog,
                DeviceContext::Secondary
            ));
        }
    }

    #[test]
    fn qa_export_and_secondary_never_widen_any_status_or_role() {
        // Export bị chặn tuyệt đối; thiết bị phụ không bao giờ mở thêm
        // tác vụ ngoài View/ViewAuditLog/Leave ở bất kỳ trạng thái nào.
        for status in STATUSES {
            for role in [Role::Owner, Role::Member] {
                for perms in [NONE, ALL] {
                    for device in [DeviceContext::Primary, DeviceContext::Secondary] {
                        assert!(
                            !authorize(status, role, perms, Action::Export, device),
                            "{status:?} {role:?} {device:?}"
                        );
                    }
                    for action in ACTIONS {
                        if authorize(status, role, perms, action, DeviceContext::Secondary) {
                            assert!(
                                matches!(
                                    action,
                                    Action::View | Action::ViewAuditLog | Action::Leave
                                ),
                                "{status:?} {role:?} secondary {action:?}"
                            );
                            // Thiết bị phụ được phép thì thiết bị chính cũng được.
                            assert!(authorize(
                                status,
                                role,
                                perms,
                                action,
                                DeviceContext::Primary
                            ));
                        }
                    }
                }
            }
        }
        // Thành viên có grant xóa tệp của mình vẫn không xóa tệp chủ thêm.
        assert!(!authorize(
            SpaceStatus::Active,
            Role::Member,
            ALL,
            Action::DeleteItem {
                added_by_actor: false
            },
            DeviceContext::Primary
        ));
        // Deleted/DeletePendingLocal đóng cả audit/leave.
        for status in [SpaceStatus::Deleted, SpaceStatus::DeletePendingLocal] {
            for role in [Role::Owner, Role::Member] {
                for action in ACTIONS {
                    assert!(
                        !authorize(status, role, ALL, action, DeviceContext::Primary),
                        "{status:?} {role:?} {action:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn recover_item_only_owner_primary_in_active_or_draft() {
        // Khôi phục từng tệp: chủ true/thành viên false trong ma trận,
        // authorize chỉ Active (qua ma trận) + DraftOrInvited cho chủ,
        // thiết bị phụ chặn; không tái dùng Recover của space (ô ngược:
        // Recover chỉ RecoveryHold, RecoverItem không được ở đó).
        assert!(is_allowed(Role::Owner, NONE, Action::RecoverItem));
        assert!(!is_allowed(Role::Member, ALL, Action::RecoverItem));
        for status in STATUSES {
            for role in [Role::Owner, Role::Member] {
                for device in [DeviceContext::Primary, DeviceContext::Secondary] {
                    for perms in [NONE, ALL] {
                        let expected =
                            matches!(status, SpaceStatus::Active | SpaceStatus::DraftOrInvited)
                                && role == Role::Owner
                                && device == DeviceContext::Primary;
                        assert_eq!(
                            authorize(status, role, perms, Action::RecoverItem, device),
                            expected,
                            "{status:?} {role:?} {device:?} {perms:?}"
                        );
                    }
                }
            }
        }
        assert!(!auth(
            SpaceStatus::RecoveryHold,
            Role::Owner,
            Action::RecoverItem
        ));
        assert!(!auth(SpaceStatus::Active, Role::Owner, Action::Recover));
    }
}
