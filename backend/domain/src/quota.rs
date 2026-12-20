//! Gói và quota (spec §10, AC-12, AC-15, AC-24, AC-34).
//!
//! Phần đã chốt được mã hóa ở đây là hạn mức gói miễn phí: sở hữu 1 space
//! (gồm space tự tạo và space nhận chuyển chủ), tham gia tối đa 3 space của
//! người khác, tổng 5 GiB byte ciphertext canonical trong các space mình
//! sở hữu (gồm bản tối ưu và nội dung do thành viên thêm; số ở
//! [`crate::cto_policy::FREE_STORAGE_BYTES`], CTO-QUOTA-01; suất ở
//! CTO-SLOT-01). Quota không tính két cá nhân, sao lưu két và relay
//! chuyển két kể cả lưu tạm (FR-02a, AC-34).
//!
//! Phần spec **chưa chốt** cố ý không tự đoán trong module này:
//! - Cách tính overhead ngoài byte ciphertext canonical (§10): hạn mức
//!   lưu trữ vẫn được truyền vào theo byte bởi tầng gọi, module giữ phép
//!   so sánh theo byte.
//! - Giá, hạn mức và tính năng gói trả phí (O12, trước G6): không có hằng
//!   số gói trả phí nào ở đây; tầng gọi truyền hạn mức cụ thể vào.
//! - Vòng đời đặt chỗ quota khi upload (đặt chỗ/commit/hủy/hết hạn/dọn
//!   dẹp/giải phóng, chống tính đôi khi thao tác lặp) thuộc
//!   [`crate::upload`]: module này chỉ giữ phép xét dung lượng thuần
//!   ([`upload_admission`]) với `reserved`/`provider_reserved` làm đầu
//!   vào. TTL đặt chỗ đã chốt ở [`crate::cto_policy`] (CTO-QUOTA-01);
//!   điểm chưa chốt còn lại của vòng đời đó (trần cửa sổ bằng
//!   chứng/gia hạn/resume, trần đồng thời) ghi trong doc của
//!   [`crate::upload`].
//! - Mức tính dữ liệu trong recovery hold và bản sao di chuyển đã chốt
//!   CTO-QUOTA-01 và đã nối vào code: recovery hold tính 100% tới khi
//!   xác nhận xóa xong ([`QuotaTreatment::Counts`]); bản sao di chuyển
//!   không tính trùng có điều kiện ([`QuotaTreatment::DoesNotCount`]:
//!   cùng chủ/cùng space, một lần chạy tại một thời điểm, đóng băng ghi
//!   trong lúc di chuyển, dung lượng trống đích đã chứng minh `Known`,
//!   TTL miễn trừ 7 ngày — hết TTL tính lại quota; điều kiện + TTL +
//!   tần suất 3 lần bắt đầu/30 ngày thực thi ở sổ quota
//!   [`crate::quota_ledger`]). Quota/bảo trì space bị
//!   khóa vô thời hạn trên cloud ứng dụng
//!   (O11), quy tắc quá hạn thanh toán/downgrade ([Đề xuất]): chưa mã hóa;
//!   chỉ giữ nguyên tắc không âm thầm xóa dữ liệu và chặn thao tác vượt
//!   quota.
//! - Định nghĩa đếm chính xác (space/lần tham gia/dung lượng nào được tính
//!   vào `owned_spaces`/`joined_spaces`/`used`, ví dụ space đang chờ chuyển
//!   chủ hay đang recovery hold): chưa chốt, chờ Smith; tầng gọi không tự
//!   suy diễn từ module này.
//!
//! Hợp đồng nguyên tử phía tầng gọi: các hàm ở đây là phép xét thuần trên
//! ảnh chụp đầu vào, **không** tự đặt chỗ và không tự nguyên tử. Tầng gọi
//! phải thực hiện kiểm tra + đặt chỗ/tiêu hao/đếm trong cùng một giao dịch
//! hoặc CAS trên `policy_version`, để hai thao tác đồng thời không cùng xét
//! trên một ảnh chụp cũ rồi cùng vượt hạn mức. `reserved` truyền vào phải
//! loại trừ chính lần upload đang xét và các lần thử lại (retry) của nó,
//! nếu không lần thử lại sẽ tự chặn chính mình. Mọi giá trị thẩm quyền
//! (`used`, `reserved`, số space, loại dữ liệu, hạn mức) suy từ CSDL/server
//! theo actor + space + `policy_version`, không bao giờ lấy từ request.

//!
//! Liên aggregate chuyển cloud FR-12
//! ([`crate::space_cloud_migration::SpaceCloudStorage`]): bản sao
//! di chuyển là [`UsageCategory::MigrationCopy`] với
//! [`QuotaTreatment::DoesNotCount`] có điều kiện (xem trên); aggregate
//! chuyển xét `used + reserved <= limit` tại bắt đầu (arithmetic
//! checked, byte canonical CTO-QUOTA-01; `reserved` gồm bản sao hết
//! TTL miễn trừ còn `Held` đã tính lại, không cộng `total_bytes` của
//! lần chuyển này) và không hiệu ứng nào của lần chuyển giải phóng
//! quota.
//!
//! Đích tiêu thụ hạch toán byte là sổ quota lưu trữ
//! [`crate::quota_ledger::AccountQuotaLedger`]: tổng đã dùng/đặt chỗ/
//! bản sao giữ suy trực tiếp từ mục của sổ, admission đặt chỗ tái
//! dùng nguyên văn [`upload_admission`] trên tổng kẹp [`ByteCount`]
//! (shortfall exact khi tổng vượt `u64::MAX`); bản sao còn trong TTL
//! miễn trừ không tính vào admission đặt chỗ/giữ mới, bản sao hết TTL
//! còn `Held` tính lại, giữ bản sao mới xét
//! `used + reserved + held_hết_hạn <= limit` (không cộng
//! `total_bytes` lần này) kèm tần suất 3 lần bắt đầu/30 ngày. Sao lưu
//! két/relay/lưu tạm chuyển két giữ [`QuotaTreatment::DoesNotCount`];
//! trần chống lạm dụng relay/lưu tạm là residual docs CTO mục 16
//! #17, module này không tuyên bố AC-34 đạt.

use crate::invite::JoinEligibility;

/// Số space tối đa người dùng gói miễn phí được sở hữu: alias của
/// [`crate::cto_policy::FREE_OWNED_SPACES`] (CTO-SLOT-01, một nguồn
/// hằng số ở [`crate::cto_policy`]).
pub const FREE_MAX_OWNED_SPACES: u32 = crate::cto_policy::FREE_OWNED_SPACES;
/// Số space của người khác tối đa người dùng gói miễn phí được tham gia
/// (lời mời thứ tư bị chặn trước khi chấp nhận, AC-24): alias của
/// [`crate::cto_policy::FREE_JOINED_SPACES`] (CTO-SLOT-01).
pub const FREE_MAX_JOINED_SPACES: u32 = crate::cto_policy::FREE_JOINED_SPACES;

/// Dung lượng theo byte. Với quota space, đây là kích thước ciphertext thực
/// tế sau đệm (quota tính theo kích thước sau đệm, §4.3a/§10), gồm cả bản
/// tối ưu và nội dung thành viên thêm; tầng gọi chịu trách nhiệm truyền
/// đúng kích thước đã mã hóa, không truyền kích thước plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ByteCount(u64);

impl ByteCount {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(bytes: u64) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Cách một loại dữ liệu được xử lý đối với quota space của chủ (§10,
/// CTO-QUOTA-01). [`QuotaTreatment::DoesNotCount`] của bản sao di
/// chuyển là **có điều kiện** (cùng chủ/cùng space, một lần chạy,
/// đóng băng ghi, đích đã chứng minh dung lượng trống, TTL miễn trừ
/// 7 ngày): điều kiện thực thi ở sổ quota/aggregate chuyển, không
/// phải miễn trừ vô điều kiện cho mọi bản sao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaTreatment {
    /// Tính vào quota space của chủ.
    Counts,
    /// Không tính vào quota space của chủ (bản sao di chuyển: chỉ khi
    /// đủ điều kiện miễn tính trùng CTO-QUOTA-01, xem doc module).
    DoesNotCount,
}

/// Loại dữ liệu xét tính vào quota space của chủ (§10). Các loại rời nhau:
/// mỗi bản dữ liệu thuộc đúng một loại tại một thời điểm, do server phân
/// loại theo bản ghi, không theo khai báo của request. Đặc biệt nội dung chủ
/// thêm và nội dung thành viên thêm là hai loại riêng để audit/thu hồi/rút
/// tệp (AC-60) phân biệt được, dù cả hai cùng tính vào quota của chủ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UsageCategory {
    /// Bản mã hóa do **chủ** thêm vào space mình sở hữu, kể cả bản xem
    /// nhanh/bản tối ưu và bản gốc cùng lưu trong space (FR-07: đều tính
    /// quota).
    OwnerAddedCiphertext,
    /// Nội dung do **thành viên** thêm vào space của chủ: lưu trên cloud
    /// của space và tính vào quota của chủ (FR-06, §10), kể cả khi thành
    /// viên đã rời/bị thu hồi mà tệp được giữ lại.
    MemberAddedCiphertext,
    /// Bản cache trên thiết bị: không nằm trên cloud của space, không tính
    /// quota của chủ.
    DeviceCache,
    /// Bản mã hóa đang chờ xóa được xác nhận ở provider: vẫn tính quota cho
    /// tới khi việc xóa hoàn tất, để dung lượng chưa thật sự giải phóng
    /// không bị cấp phát hai lần.
    DeletePendingCiphertext,
    /// Dữ liệu trong recovery hold (24 giờ khôi phục, FR-14): tính
    /// 100% tới khi xác nhận xóa xong (CTO-QUOTA-01).
    RecoveryHoldCiphertext,
    /// Bản sao di chuyển (migration copy): không tính trùng có điều
    /// kiện (cùng chủ/cùng space, một lần chạy, đóng băng ghi, đích
    /// `Known` đủ trống, TTL miễn trừ 7 ngày; CTO-QUOTA-01).
    MigrationCopy,
    /// Két cá nhân: không tính quota space (§10).
    PersonalVault,
    /// Sao lưu két: không tính quota space (§10).
    VaultBackup,
    /// Relay chuyển két thời gian thực: không tính quota space
    /// (FR-02a); trần chống lạm dụng relay/lưu tạm là residual
    /// docs CTO mục 16 #17, không tuyên bố không giới hạn/AC-34.
    VaultTransferRelay,
    /// Lưu tạm khi chuyển két (người nhận offline): không tính quota
    /// space (FR-02a).
    VaultTransferTemporaryStorage,
}

impl UsageCategory {
    /// Dữ liệu loại này được xử lý thế nào đối với quota space của chủ
    /// (§10, CTO-QUOTA-01). Bản sao di chuyển
    /// [`QuotaTreatment::DoesNotCount`] chỉ trong điều kiện miễn tính
    /// trùng + TTL 7 ngày (doc module); hết TTL còn giữ thì sổ quota
    /// tính lại vào admission.
    #[must_use]
    pub const fn treatment(self) -> QuotaTreatment {
        match self {
            Self::OwnerAddedCiphertext
            | Self::MemberAddedCiphertext
            | Self::DeletePendingCiphertext
            | Self::RecoveryHoldCiphertext => QuotaTreatment::Counts,
            Self::DeviceCache
            | Self::PersonalVault
            | Self::VaultBackup
            | Self::VaultTransferRelay
            | Self::VaultTransferTemporaryStorage
            | Self::MigrationCopy => QuotaTreatment::DoesNotCount,
        }
    }
}

/// Cách một space trở thành space sở hữu, vì hậu quả vượt hạn mức khác nhau.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OwnershipSource {
    /// Chủ tự tạo space mới (FR-04).
    Created,
    /// Nhận chuyển quyền chủ (FR-15). Space nhận chuyển chủ vẫn tính vào
    /// hạn mức sở hữu (§10).
    ReceivedByTransfer,
}

/// Kết quả xét việc sở hữu thêm một space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OwnershipAdmission {
    /// Trong hạn mức.
    Allowed,
    /// Tự tạo khi đã đủ số space sở hữu: bị chặn, không tạo space mới.
    RejectedOverLimit,
    /// Nhận chuyển chủ khi vượt hạn mức: vẫn chuyển, space bị khóa và
    /// người nhận có 7 ngày xử lý; hết hạn vẫn khóa, giữ dữ liệu, không tự
    /// xóa (FR-15, AC-15). Vòng đời 7 ngày thuộc FR-15, không ở module này.
    AllowedButLockedOverLimit,
}

/// Xét sở hữu thêm một space khi đang sở hữu `owned_spaces` space và hạn
/// mức là `max_owned_spaces` (gói miễn phí: [`FREE_MAX_OWNED_SPACES`]).
/// Định nghĩa đếm `owned_spaces` chưa chốt hết (xem doc module); tầng gọi
/// đếm và tạo/nhận space trong cùng giao dịch/CAS.
#[must_use]
pub fn ownership_admission(
    owned_spaces: u32,
    max_owned_spaces: u32,
    source: OwnershipSource,
) -> OwnershipAdmission {
    if owned_spaces < max_owned_spaces {
        OwnershipAdmission::Allowed
    } else {
        match source {
            OwnershipSource::Created => OwnershipAdmission::RejectedOverLimit,
            OwnershipSource::ReceivedByTransfer => OwnershipAdmission::AllowedButLockedOverLimit,
        }
    }
}

/// Xét tham gia thêm một space của người khác khi đang tham gia
/// `joined_spaces` space và hạn mức là `max_joined_spaces` (gói miễn phí:
/// [`FREE_MAX_JOINED_SPACES`]). Kết quả dùng trực tiếp cho
/// [`crate::invite::Invite::consume`] để lời mời không bị tiêu hao khi đã
/// đủ hạn mức (AC-24). Tầng gọi phải đếm lại và tiêu hao lời mời trong cùng
/// giao dịch/CAS; định nghĩa đếm `joined_spaces` (ví dụ lần tham gia đang
/// chờ xác nhận có tính không) chưa chốt, chờ Smith.
#[must_use]
pub fn join_eligibility(joined_spaces: u32, max_joined_spaces: u32) -> JoinEligibility {
    if joined_spaces < max_joined_spaces {
        JoinEligibility::Eligible
    } else {
        JoinEligibility::JoinLimitReached
    }
}

/// Kết quả kiểm tra dung lượng cho một lần tải lên.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageAdmission {
    /// Vừa quota; `remaining_after` là dung lượng còn lại sau lần tải này
    /// (đã trừ phần đang dùng, phần đặt chỗ và phần sắp tải).
    Allowed { remaining_after: ByteCount },
    /// Vượt quota ứng dụng: không tải lên vượt quota (AC-12). `shortfall`
    /// là phần dung lượng còn thiếu để lần tải này vừa.
    Exceeded { shortfall: ByteCount },
}

/// Kiểm tra một lần tải lên `additional` byte ciphertext có vừa hạn mức
/// `limit` hay không, với `used` byte đã dùng và `reserved` byte đang đặt
/// chỗ cho các lần tải **khác** (§10). `reserved` phải loại trừ chính lần
/// upload đang xét và các lần thử lại của nó. Vừa đúng bằng hạn mức là được
/// phép. Phép tính dùng số nguyên 128 bit nội bộ nên không tràn khi các đầu
/// vào ở gần giá trị lớn nhất; kết quả thiếu/còn lại được kẹp trong miền
/// u64.
///
/// Đây là phép xét thuần: nó không tự đặt chỗ. Tầng gọi phải ghi đặt chỗ
/// trong cùng giao dịch/CAS với phép xét này (xem doc module), nếu không
/// hai lần tải đồng thời trên cùng ảnh chụp đều được phép và cùng vượt
/// quota. Vòng đời đặt chỗ (hết hạn, giải phóng, idempotency) thuộc
/// [`crate::upload`], không định nghĩa ở đây.
///
/// Khi đã vượt hạn mức sẵn (ví dụ sau downgrade), kể cả tải lên 0 byte cũng
/// bị chặn: đây là lựa chọn fail-closed hiện tại, chờ Smith chốt quy tắc
/// downgrade/quá hạn thanh toán, không phải quy tắc đã thống nhất.
#[must_use]
pub fn storage_admission(
    used: ByteCount,
    reserved: ByteCount,
    additional: ByteCount,
    limit: ByteCount,
) -> StorageAdmission {
    let total_after =
        u128::from(used.get()) + u128::from(reserved.get()) + u128::from(additional.get());
    let limit = u128::from(limit.get());
    match excess(total_after, limit) {
        None => StorageAdmission::Allowed {
            remaining_after: clamped_byte_count(limit - total_after),
        },
        Some(shortfall) => StorageAdmission::Exceeded { shortfall },
    }
}

/// Phần `needed` vượt quá `available`, hoặc `None` khi vừa (kể cả vừa đúng
/// bằng). Tính trên `u128` để không tràn, kết quả kẹp trong miền `u64`.
/// Dùng chung cho quota ứng dụng và dung lượng provider: hai giới hạn độc
/// lập nhưng cùng một phép so sánh.
fn excess(needed: u128, available: u128) -> Option<ByteCount> {
    (needed > available).then(|| clamped_byte_count(needed - available))
}

fn clamped_byte_count(value: u128) -> ByteCount {
    ByteCount::new(u64::try_from(value).unwrap_or(u64::MAX))
}

/// Giới hạn nào đang chặn một lần tải lên. Quota ứng dụng và dung lượng nhà
/// cung cấp là hai giới hạn độc lập và phải hiển thị riêng (§10); thông báo
/// lỗi phải nêu rõ giới hạn nào (§13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadBlocker {
    /// Vượt quota ứng dụng của chủ space.
    AppQuota { shortfall: ByteCount },
    /// Cloud của chủ không còn đủ dung lượng trống đã biết, sau khi trừ
    /// phần đã đặt chỗ cho các lần tải khác.
    ProviderCapacity { shortfall: ByteCount },
    /// Cả hai giới hạn cùng không đủ.
    Both {
        app_shortfall: ByteCount,
        provider_shortfall: ByteCount,
    },
}

/// Kết quả xét tải lên theo cả hai giới hạn độc lập (§10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadAdmission {
    /// Vừa quota ứng dụng và vừa dung lượng nhà cung cấp đã biết.
    Allowed { remaining_after: ByteCount },
    /// Vừa quota ứng dụng nhưng chưa biết dung lượng trống của nhà cung cấp
    /// (FR-04: hiển thị dung lượng cloud còn trống *nếu biết*). Đây **không
    /// phải bảo đảm** tải lên thành công ở phía provider: provider vẫn có
    /// thể từ chối, và tầng gọi phải xử lý thất bại đó mà không tính quota
    /// hai lần.
    AllowedProviderCapacityUnknown { remaining_after: ByteCount },
    /// Bị chặn bởi ít nhất một giới hạn; không tải lên (AC-12).
    Blocked(UploadBlocker),
}

/// Xét tải lên `additional` byte theo quota ứng dụng (`used`, `reserved`,
/// `limit` như [`storage_admission`]) và dung lượng trống của nhà cung cấp
/// nếu biết (`provider_available`), trừ `provider_reserved` byte đã đặt chỗ
/// ở provider cho các lần tải **khác** (loại trừ chính lần upload đang xét
/// và các lần thử lại của nó, như `reserved`).
///
/// Cùng hợp đồng nguyên tử như [`storage_admission`]: phép xét thuần này
/// không tự đặt chỗ ở quota ứng dụng lẫn provider; tầng gọi ghi cả hai đặt
/// chỗ trong cùng giao dịch/CAS với phép xét.
#[must_use]
pub fn upload_admission(
    used: ByteCount,
    reserved: ByteCount,
    additional: ByteCount,
    limit: ByteCount,
    provider_available: Option<ByteCount>,
    provider_reserved: ByteCount,
) -> UploadAdmission {
    let app = storage_admission(used, reserved, additional, limit);
    let provider_shortfall = provider_available.and_then(|available| {
        let needed = u128::from(additional.get()) + u128::from(provider_reserved.get());
        excess(needed, u128::from(available.get()))
    });
    match (app, provider_shortfall) {
        (StorageAdmission::Allowed { remaining_after }, None) => {
            if provider_available.is_some() {
                UploadAdmission::Allowed { remaining_after }
            } else {
                UploadAdmission::AllowedProviderCapacityUnknown { remaining_after }
            }
        }
        (StorageAdmission::Allowed { .. }, Some(shortfall)) => {
            UploadAdmission::Blocked(UploadBlocker::ProviderCapacity { shortfall })
        }
        (StorageAdmission::Exceeded { shortfall }, None) => {
            UploadAdmission::Blocked(UploadBlocker::AppQuota { shortfall })
        }
        (
            StorageAdmission::Exceeded {
                shortfall: app_shortfall,
            },
            Some(provider_shortfall),
        ) => UploadAdmission::Blocked(UploadBlocker::Both {
            app_shortfall,
            provider_shortfall,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(value: u64) -> ByteCount {
        ByteCount::new(value)
    }

    #[test]
    fn free_plan_limits_match_spec_10() {
        assert_eq!(FREE_MAX_OWNED_SPACES, 1);
        assert_eq!(FREE_MAX_JOINED_SPACES, 3);
        // Alias trỏ về một nguồn hằng số CTO (CTO-SLOT-01/QUOTA-01);
        // 5 GiB byte canonical, không còn hằng GB chưa chốt đơn vị.
        assert_eq!(FREE_MAX_OWNED_SPACES, crate::cto_policy::FREE_OWNED_SPACES);
        assert_eq!(
            FREE_MAX_JOINED_SPACES,
            crate::cto_policy::FREE_JOINED_SPACES
        );
        assert_eq!(crate::cto_policy::FREE_STORAGE_BYTES, 5_368_709_120);
    }

    #[test]
    fn usage_category_treatments_match_spec_10() {
        // Chủ thêm, thành viên thêm và bản đang chờ xóa xác nhận đều tính
        // quota của chủ; bản chờ xóa tính tới khi xóa hoàn tất.
        for category in [
            UsageCategory::OwnerAddedCiphertext,
            UsageCategory::MemberAddedCiphertext,
            UsageCategory::DeletePendingCiphertext,
            UsageCategory::RecoveryHoldCiphertext,
        ] {
            assert_eq!(category.treatment(), QuotaTreatment::Counts, "{category:?}");
        }
        // Cache thiết bị, két cá nhân, sao lưu két và relay chuyển két (kể
        // cả lưu tạm) không tính quota space (trần chống lạm dụng
        // relay/lưu tạm là residual #17).
        for category in [
            UsageCategory::DeviceCache,
            UsageCategory::PersonalVault,
            UsageCategory::VaultBackup,
            UsageCategory::VaultTransferRelay,
            UsageCategory::VaultTransferTemporaryStorage,
        ] {
            assert_eq!(
                category.treatment(),
                QuotaTreatment::DoesNotCount,
                "{category:?}"
            );
        }
        // Bản sao di chuyển không tính trùng có điều kiện + TTL 7 ngày
        // (CTO-QUOTA-01); điều kiện/TTL thực thi ở sổ quota.
        assert_eq!(
            UsageCategory::MigrationCopy.treatment(),
            QuotaTreatment::DoesNotCount
        );
    }

    #[test]
    fn free_owner_can_create_first_space_but_not_second() {
        assert_eq!(
            ownership_admission(0, FREE_MAX_OWNED_SPACES, OwnershipSource::Created),
            OwnershipAdmission::Allowed
        );
        assert_eq!(
            ownership_admission(1, FREE_MAX_OWNED_SPACES, OwnershipSource::Created),
            OwnershipAdmission::RejectedOverLimit
        );
        // Đang vượt hạn mức sẵn (ví dụ sau downgrade) cũng không tạo thêm.
        assert_eq!(
            ownership_admission(2, FREE_MAX_OWNED_SPACES, OwnershipSource::Created),
            OwnershipAdmission::RejectedOverLimit
        );
    }

    #[test]
    fn transfer_over_limit_is_allowed_but_locked_not_rejected() {
        // AC-15/FR-15: nhận chuyển chủ vượt gói thì vẫn chuyển rồi khóa,
        // không từ chối và không tự xóa dữ liệu.
        assert_eq!(
            ownership_admission(
                0,
                FREE_MAX_OWNED_SPACES,
                OwnershipSource::ReceivedByTransfer
            ),
            OwnershipAdmission::Allowed
        );
        assert_eq!(
            ownership_admission(
                1,
                FREE_MAX_OWNED_SPACES,
                OwnershipSource::ReceivedByTransfer
            ),
            OwnershipAdmission::AllowedButLockedOverLimit
        );
    }

    #[test]
    fn free_member_can_join_three_spaces_but_not_fourth() {
        // AC-24: lời mời thứ tư bị báo trước khi chấp nhận.
        for joined in 0..FREE_MAX_JOINED_SPACES {
            assert_eq!(
                join_eligibility(joined, FREE_MAX_JOINED_SPACES),
                JoinEligibility::Eligible,
                "joined={joined}"
            );
        }
        assert_eq!(
            join_eligibility(FREE_MAX_JOINED_SPACES, FREE_MAX_JOINED_SPACES),
            JoinEligibility::JoinLimitReached
        );
        assert_eq!(
            join_eligibility(FREE_MAX_JOINED_SPACES + 1, FREE_MAX_JOINED_SPACES),
            JoinEligibility::JoinLimitReached
        );
    }

    #[test]
    fn upload_fitting_exactly_at_limit_is_allowed() {
        // AC-12: tính bản mã hóa/bản tối ưu, không upload vượt quota.
        assert_eq!(
            storage_admission(bytes(900), bytes(50), bytes(50), bytes(1000)),
            StorageAdmission::Allowed {
                remaining_after: ByteCount::ZERO
            }
        );
        assert_eq!(
            storage_admission(bytes(900), bytes(50), bytes(51), bytes(1000)),
            StorageAdmission::Exceeded {
                shortfall: bytes(1)
            }
        );
        assert_eq!(
            storage_admission(bytes(0), bytes(0), bytes(0), bytes(1000)),
            StorageAdmission::Allowed {
                remaining_after: bytes(1000)
            }
        );
    }

    #[test]
    fn reserved_bytes_count_against_limit() {
        // Phần đặt chỗ cho lần tải khác làm giảm dung lượng còn dùng được,
        // để hai lần tải đồng thời không cùng vượt quota.
        assert_eq!(
            storage_admission(bytes(0), bytes(1000), bytes(1), bytes(1000)),
            StorageAdmission::Exceeded {
                shortfall: bytes(1)
            }
        );
    }

    #[test]
    fn already_over_limit_blocks_further_uploads() {
        // Ví dụ sau downgrade/quá hạn: không âm thầm xóa, nhưng chặn thao
        // tác vượt quota (§10). Kể cả 0 byte cũng bị chặn: lựa chọn
        // fail-closed hiện tại, chờ Smith chốt quy tắc downgrade.
        assert_eq!(
            storage_admission(bytes(1500), bytes(0), bytes(1), bytes(1000)),
            StorageAdmission::Exceeded {
                shortfall: bytes(501)
            }
        );
        assert_eq!(
            storage_admission(bytes(1500), bytes(0), bytes(0), bytes(1000)),
            StorageAdmission::Exceeded {
                shortfall: bytes(500)
            }
        );
    }

    #[test]
    fn storage_math_does_not_overflow() {
        assert_eq!(
            storage_admission(
                bytes(u64::MAX),
                bytes(u64::MAX),
                bytes(u64::MAX),
                bytes(u64::MAX)
            ),
            StorageAdmission::Exceeded {
                shortfall: bytes(u64::MAX)
            }
        );
        assert_eq!(
            storage_admission(bytes(u64::MAX), bytes(0), bytes(0), bytes(u64::MAX)),
            StorageAdmission::Allowed {
                remaining_after: ByteCount::ZERO
            }
        );
    }

    #[test]
    fn app_quota_and_provider_capacity_are_independent_limits() {
        // §10: hai giới hạn độc lập, lỗi phải nêu giới hạn nào chặn.
        assert_eq!(
            upload_admission(
                bytes(0),
                bytes(0),
                bytes(100),
                bytes(1000),
                Some(bytes(100)),
                ByteCount::ZERO
            ),
            UploadAdmission::Allowed {
                remaining_after: bytes(900)
            }
        );
        assert_eq!(
            upload_admission(
                bytes(950),
                bytes(0),
                bytes(100),
                bytes(1000),
                Some(bytes(500)),
                ByteCount::ZERO
            ),
            UploadAdmission::Blocked(UploadBlocker::AppQuota {
                shortfall: bytes(50)
            })
        );
        assert_eq!(
            upload_admission(
                bytes(0),
                bytes(0),
                bytes(100),
                bytes(1000),
                Some(bytes(40)),
                ByteCount::ZERO
            ),
            UploadAdmission::Blocked(UploadBlocker::ProviderCapacity {
                shortfall: bytes(60)
            })
        );
        assert_eq!(
            upload_admission(
                bytes(950),
                bytes(0),
                bytes(100),
                bytes(1000),
                Some(bytes(40)),
                ByteCount::ZERO
            ),
            UploadAdmission::Blocked(UploadBlocker::Both {
                app_shortfall: bytes(50),
                provider_shortfall: bytes(60)
            })
        );
    }

    #[test]
    fn provider_reserved_bytes_count_against_provider_capacity() {
        // Phần đã đặt chỗ ở provider cho lần tải khác làm giảm dung lượng
        // trống còn dùng được, và shortfall tính cả phần đặt chỗ đó.
        assert_eq!(
            upload_admission(
                bytes(0),
                bytes(0),
                bytes(100),
                bytes(1000),
                Some(bytes(150)),
                bytes(100)
            ),
            UploadAdmission::Blocked(UploadBlocker::ProviderCapacity {
                shortfall: bytes(50)
            })
        );
        // Vừa đúng dung lượng trống sau khi trừ đặt chỗ là được phép.
        assert_eq!(
            upload_admission(
                bytes(0),
                bytes(0),
                bytes(50),
                bytes(1000),
                Some(bytes(150)),
                bytes(100)
            ),
            UploadAdmission::Allowed {
                remaining_after: bytes(950)
            }
        );
    }

    #[test]
    fn unknown_provider_capacity_is_not_reported_as_guaranteed() {
        // AllowedProviderCapacityUnknown không phải bảo đảm tải lên thành
        // công ở provider.
        assert_eq!(
            upload_admission(
                bytes(0),
                bytes(0),
                bytes(100),
                bytes(1000),
                None,
                ByteCount::ZERO
            ),
            UploadAdmission::AllowedProviderCapacityUnknown {
                remaining_after: bytes(900)
            }
        );
        // Chưa biết dung lượng provider không che được việc vượt quota ứng
        // dụng.
        assert_eq!(
            upload_admission(
                bytes(950),
                bytes(0),
                bytes(100),
                bytes(1000),
                None,
                ByteCount::ZERO
            ),
            UploadAdmission::Blocked(UploadBlocker::AppQuota {
                shortfall: bytes(50)
            })
        );
    }

    #[test]
    fn contract_second_storage_admission_sees_first_reservation() {
        // AC-12: không upload vượt quota. Domain thuần không tự đặt chỗ hay
        // tự nguyên tử; hợp đồng phía tầng gọi là xét + ghi đặt chỗ trong
        // cùng giao dịch/CAS, nên lần xét thứ hai phải thấy reserved đã cập
        // nhật bởi lần đầu và bị chặn. Xét hai lần trên cùng ảnh chụp cũ là
        // vi phạm hợp đồng của tầng gọi, không phải điều domain tự ngăn được.
        let first = storage_admission(bytes(900), bytes(0), bytes(100), bytes(1000));
        assert_eq!(
            first,
            StorageAdmission::Allowed {
                remaining_after: ByteCount::ZERO
            }
        );
        // Giao dịch của lần đầu ghi reserved += 100; lần hai xét trên trạng
        // thái đã cập nhật.
        let second = storage_admission(bytes(900), bytes(100), bytes(100), bytes(1000));
        assert_eq!(
            second,
            StorageAdmission::Exceeded {
                shortfall: bytes(100)
            }
        );
    }

    #[test]
    fn contract_second_upload_sees_first_provider_reservation() {
        // Dung lượng provider cũng theo hợp đồng đặt chỗ: lần tải đầu đặt
        // chỗ 100 byte ở provider trong cùng giao dịch với phép xét, lần hai
        // xét với provider_reserved đã cập nhật thì bị chặn thay vì cùng
        // dùng một dung lượng trống hai lần.
        let first = upload_admission(
            bytes(0),
            bytes(0),
            bytes(100),
            bytes(1000),
            Some(bytes(100)),
            ByteCount::ZERO,
        );
        assert!(matches!(first, UploadAdmission::Allowed { .. }));
        let second = upload_admission(
            bytes(0),
            bytes(0),
            bytes(100),
            bytes(1000),
            Some(bytes(100)),
            bytes(100),
        );
        assert_eq!(
            second,
            UploadAdmission::Blocked(UploadBlocker::ProviderCapacity {
                shortfall: bytes(100)
            })
        );
    }

    #[test]
    fn qa_zero_limits_and_extreme_counts() {
        // Hạn mức 0 (gói bị thu hẹp hết): tạo bị chặn, nhận chuyển chủ vẫn
        // chuyển-rồi-khóa (AC-15), tham gia bị chặn ngay từ space đầu.
        assert_eq!(
            ownership_admission(0, 0, OwnershipSource::Created),
            OwnershipAdmission::RejectedOverLimit
        );
        assert_eq!(
            ownership_admission(0, 0, OwnershipSource::ReceivedByTransfer),
            OwnershipAdmission::AllowedButLockedOverLimit
        );
        assert_eq!(join_eligibility(0, 0), JoinEligibility::JoinLimitReached);
        assert_eq!(
            ownership_admission(u32::MAX, u32::MAX, OwnershipSource::Created),
            OwnershipAdmission::RejectedOverLimit
        );
        assert_eq!(
            join_eligibility(u32::MAX, u32::MAX),
            JoinEligibility::JoinLimitReached
        );
        assert_eq!(
            ownership_admission(u32::MAX - 1, u32::MAX, OwnershipSource::Created),
            OwnershipAdmission::Allowed
        );
    }

    #[test]
    fn qa_zero_byte_and_zero_limit_boundaries() {
        assert_eq!(
            storage_admission(bytes(0), bytes(0), bytes(0), bytes(0)),
            StorageAdmission::Allowed {
                remaining_after: ByteCount::ZERO
            }
        );
        assert_eq!(
            storage_admission(bytes(0), bytes(0), bytes(1), bytes(0)),
            StorageAdmission::Exceeded {
                shortfall: bytes(1)
            }
        );
        // Đúng hạn mức (kể cả phần reserved lấp đầy) thì tải 0 byte qua;
        // reserved vượt hạn mức thì 0 byte cũng bị chặn (fail-closed).
        assert_eq!(
            storage_admission(bytes(600), bytes(400), bytes(0), bytes(1000)),
            StorageAdmission::Allowed {
                remaining_after: ByteCount::ZERO
            }
        );
        assert_eq!(
            storage_admission(bytes(600), bytes(401), bytes(0), bytes(1000)),
            StorageAdmission::Exceeded {
                shortfall: bytes(1)
            }
        );
    }

    #[test]
    fn qa_provider_overflow_and_unknown_capacity_edges() {
        // additional + provider_reserved tràn u64: shortfall kẹp ở MAX,
        // không wrap thành số nhỏ rồi cho qua.
        assert_eq!(
            upload_admission(
                bytes(0),
                bytes(0),
                bytes(u64::MAX),
                bytes(u64::MAX),
                Some(bytes(u64::MAX)),
                bytes(u64::MAX)
            ),
            UploadAdmission::Blocked(UploadBlocker::ProviderCapacity {
                shortfall: bytes(u64::MAX)
            })
        );
        // Provider trống 0 nhưng tải 0 byte và không đặt chỗ: qua.
        assert_eq!(
            upload_admission(
                bytes(0),
                bytes(0),
                bytes(0),
                bytes(1000),
                Some(bytes(0)),
                bytes(0)
            ),
            UploadAdmission::Allowed {
                remaining_after: bytes(1000)
            }
        );
        // Chưa biết dung lượng provider: provider_reserved không tự biến
        // thành bảo đảm hay thành chặn; kết quả vẫn là Unknown.
        assert_eq!(
            upload_admission(
                bytes(0),
                bytes(0),
                bytes(100),
                bytes(1000),
                None,
                bytes(u64::MAX)
            ),
            UploadAdmission::AllowedProviderCapacityUnknown {
                remaining_after: bytes(900)
            }
        );
    }
    /// QA độc lập: bảng treatment đủ 10 category, đếm 4 Counts /
    /// 6 DoesNotCount (bản sao di chuyển DoesNotCount có điều kiện).
    #[test]
    fn qa_usage_category_treatment_table_all_ten() {
        let table = [
            (UsageCategory::OwnerAddedCiphertext, QuotaTreatment::Counts),
            (UsageCategory::MemberAddedCiphertext, QuotaTreatment::Counts),
            (UsageCategory::DeviceCache, QuotaTreatment::DoesNotCount),
            (
                UsageCategory::DeletePendingCiphertext,
                QuotaTreatment::Counts,
            ),
            (
                UsageCategory::RecoveryHoldCiphertext,
                QuotaTreatment::Counts,
            ),
            (UsageCategory::MigrationCopy, QuotaTreatment::DoesNotCount),
            (UsageCategory::PersonalVault, QuotaTreatment::DoesNotCount),
            (UsageCategory::VaultBackup, QuotaTreatment::DoesNotCount),
            (
                UsageCategory::VaultTransferRelay,
                QuotaTreatment::DoesNotCount,
            ),
            (
                UsageCategory::VaultTransferTemporaryStorage,
                QuotaTreatment::DoesNotCount,
            ),
        ];
        assert_eq!(table.len(), 10);
        assert_eq!(
            table
                .iter()
                .filter(|(_, t)| *t == QuotaTreatment::Counts)
                .count(),
            4
        );
        assert_eq!(
            table
                .iter()
                .filter(|(_, t)| *t == QuotaTreatment::DoesNotCount)
                .count(),
            6
        );
        for (category, expected) in table {
            assert_eq!(category.treatment(), expected, "{category:?}");
        }
    }
}
