//! Trạng thái space và thứ tự ưu tiên khi nhiều trạng thái cùng áp dụng
//! (spec §9.1).
//!
//! Trạng thái do server quyết định là nguồn sự thật duy nhất. Module này chỉ
//! chứa quy tắc chọn trạng thái hiệu lực từ tập trạng thái đang áp dụng;
//! chuyển trạng thái cụ thể (xóa, khôi phục, chuyển chủ…) thuộc các epic
//! FR-14/FR-15 và tăng `policy_version` ở tầng lưu trữ.
//!
//! Trạng thái một mình **không** cấp quyền, và
//! [`crate::permission::authorize`] trần cũng chỉ là điều kiện cần, chưa
//! đủ: cấp quyền nội dung đi qua
//! [`crate::lifecycle::SpaceLifecycle::authorize_action`] (hợp thành bảng
//! quyền trần với pha/deadline vòng đời). Không suy ra quyền từ trạng
//! thái bằng bất kỳ hàm tắt nào khác.

/// Lý do một space bị khóa; hai nhóm có mức ưu tiên khác nhau ở §9.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockReason {
    /// Sự kiện bảo mật (ví dụ phát hiện chụp màn hình, FR-10).
    SecurityEvent,
    /// Mất kết nối cloud, vượt gói hoặc chính sách (FR-11, FR-15).
    CloudQuotaOrPolicy,
}

/// Trạng thái của một space (spec §9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceStatus {
    /// Đã tạo nhưng chưa đủ hai người.
    DraftOrInvited,
    /// Đáp ứng các điều kiện truy cập.
    Active,
    Locked(LockReason),
    /// Máy gửi chưa liên lạc được dịch vụ; chưa tuyên bố phía kia bị khóa.
    /// Trạng thái này nằm trên máy khách, không nằm trong thứ tự ưu tiên của
    /// server, nên không có mức ưu tiên ở [`SpaceStatus::priority`]. Nếu
    /// truyền thẳng vào [`crate::permission::authorize`] thì mọi tác vụ đều
    /// bị từ chối (fail-closed phía máy khách).
    DeletePendingLocal,
    /// Dịch vụ đã chặn quyền; việc xóa ở cloud đang chờ xác nhận.
    DeletePendingProvider,
    /// Chủ cũ đã đóng tài khoản, đang chờ chuyển chủ (tối đa 7 ngày, FR-15):
    /// chỉ xem, không thêm/xóa, không đổi cấu hình.
    TransferPending,
    /// Đang trong 24 giờ khôi phục sau yêu cầu xóa (FR-14).
    RecoveryHold,
    /// Đã hoàn tất các bước xóa ứng dụng có thể xác nhận.
    Deleted,
}

impl SpaceStatus {
    /// Mức ưu tiên theo §9.1, số lớn thắng:
    /// Deleted > Delete pending provider > Recovery hold >
    /// Locked (sự kiện bảo mật) > Transfer pending >
    /// Locked (mất cloud/vượt gói/chính sách) > Active > Draft/Invited.
    ///
    /// `DeletePendingLocal` trả `None` vì đó là trạng thái phía máy khách
    /// khi chưa liên lạc được server, không tham gia chọn trạng thái hiệu
    /// lực ở server.
    #[must_use]
    pub const fn priority(self) -> Option<u8> {
        match self {
            Self::Deleted => Some(7),
            Self::DeletePendingProvider => Some(6),
            Self::RecoveryHold => Some(5),
            Self::Locked(LockReason::SecurityEvent) => Some(4),
            Self::TransferPending => Some(3),
            Self::Locked(LockReason::CloudQuotaOrPolicy) => Some(2),
            Self::Active => Some(1),
            Self::DraftOrInvited => Some(0),
            Self::DeletePendingLocal => None,
        }
    }
}

/// Chọn trạng thái hiệu lực từ các trạng thái đang cùng áp dụng, theo thứ tự
/// ưu tiên §9.1. Trả `None` khi tập rỗng hoặc chỉ gồm trạng thái phía máy
/// khách (`DeletePendingLocal`).
///
/// Bất biến phía tầng gọi:
///
/// - Phải **giữ tập trạng thái gốc** và tính lại trạng thái hiệu lực từ tập
///   đó mỗi khi một điều kiện thay đổi; không lưu riêng trạng thái hiệu lực
///   rồi suy ngược, vì trạng thái bị che bởi trạng thái ưu tiên cao hơn vẫn
///   còn áp dụng khi trạng thái kia hết.
/// - `None` là **fail-closed**: không cấp bất kỳ quyền nào và không được
///   mặc định thay bằng `Active` hay bất kỳ trạng thái nào khác.
/// - `DeletePendingLocal` bị lọc khỏi phép chọn phía server, nhưng tầng gọi
///   phía máy khách không được dùng kết quả này để "xóa" trạng thái cục bộ
///   đó rồi cấp quyền: khi `DeletePendingLocal` đang áp dụng, máy khách tự
///   chặn cục bộ (truyền thẳng vào [`crate::permission::authorize`] cho mọi
///   tác vụ đều `false`).
#[must_use]
pub fn effective_status(applicable: &[SpaceStatus]) -> Option<SpaceStatus> {
    applicable
        .iter()
        .copied()
        .filter_map(|status| status.priority().map(|priority| (priority, status)))
        .max_by_key(|&(priority, _)| priority)
        .map(|(_, status)| status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_order_matches_spec_9_1() {
        let ordered = [
            SpaceStatus::Deleted,
            SpaceStatus::DeletePendingProvider,
            SpaceStatus::RecoveryHold,
            SpaceStatus::Locked(LockReason::SecurityEvent),
            SpaceStatus::TransferPending,
            SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy),
            SpaceStatus::Active,
            SpaceStatus::DraftOrInvited,
        ];
        for pair in ordered.windows(2) {
            assert!(pair[0].priority() > pair[1].priority(), "{pair:?}");
            assert_eq!(effective_status(pair), Some(pair[0]));
            assert_eq!(effective_status(&[pair[1], pair[0]]), Some(pair[0]));
        }
        assert_eq!(effective_status(&ordered), Some(SpaceStatus::Deleted));
    }

    #[test]
    fn delete_pending_local_is_not_a_server_status() {
        assert_eq!(SpaceStatus::DeletePendingLocal.priority(), None);
        // None = fail-closed: tầng gọi không được cấp quyền và không mặc
        // định thành Active.
        assert_eq!(effective_status(&[]), None);
        assert_eq!(effective_status(&[SpaceStatus::DeletePendingLocal]), None);
        assert_eq!(
            effective_status(&[SpaceStatus::DeletePendingLocal, SpaceStatus::Active]),
            Some(SpaceStatus::Active)
        );
    }

    #[test]
    fn covered_status_resurfaces_when_higher_priority_one_clears() {
        // Giữ tập gốc và tính lại: Locked(CloudQuota) bị TransferPending che,
        // nhưng khi TransferPending hết thì Locked vẫn còn áp dụng, không
        // nhảy thẳng về Active.
        let applicable = [
            SpaceStatus::Active,
            SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy),
            SpaceStatus::TransferPending,
        ];
        assert_eq!(
            effective_status(&applicable),
            Some(SpaceStatus::TransferPending)
        );
        let after_transfer_resolves = [
            SpaceStatus::Active,
            SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy),
        ];
        assert_eq!(
            effective_status(&after_transfer_resolves),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
        );
    }

    #[test]
    fn qa_effective_status_duplicates_reversed_and_local_mix() {
        let all = [
            SpaceStatus::DraftOrInvited,
            SpaceStatus::Active,
            SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy),
            SpaceStatus::TransferPending,
            SpaceStatus::Locked(LockReason::SecurityEvent),
            SpaceStatus::RecoveryHold,
            SpaceStatus::DeletePendingProvider,
            SpaceStatus::Deleted,
        ];
        // Thứ tự đầu vào và trùng lặp không đổi kết quả; từng trạng thái
        // đơn lẻ tự thắng chính nó.
        assert_eq!(effective_status(&all), Some(SpaceStatus::Deleted));
        let mut reversed = all;
        reversed.reverse();
        assert_eq!(effective_status(&reversed), Some(SpaceStatus::Deleted));
        for status in all {
            assert_eq!(effective_status(&[status, status]), Some(status));
        }
        // DeletePendingLocal bị lọc khỏi phép chọn phía server kể cả khi đi
        // cùng trạng thái cao nhất (máy khách tự chặn cục bộ, xem doc).
        assert_eq!(
            effective_status(&[SpaceStatus::DeletePendingLocal, SpaceStatus::Deleted]),
            Some(SpaceStatus::Deleted)
        );
        assert_eq!(
            effective_status(&[
                SpaceStatus::DeletePendingLocal,
                SpaceStatus::DeletePendingLocal
            ]),
            None
        );
    }
}
