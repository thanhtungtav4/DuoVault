//! Allowlist tự kiểm của broker cho từng thao tác provider
//! (TM-006, security-rules §5.2, kế hoạch §3.4).
//!
//! Broker tự kiểm chủ/space/đối tượng/thao tác/đích cho từng
//! thao tác, không tin app nghiệp vụ/client. Module này
//! **không có kiểu chứa vật liệu** dưới bất kỳ dạng nào (không
//! chuỗi/byte vật liệu), không giải mã, không làm mới, không
//! gọi provider, không phân loại lỗi provider thật — chỉ
//! quyết định thuần trên sự thật tầng gọi suy từ CSDL và
//! trạng thái chốt vật liệu. Dữ liệu trong test là dữ liệu
//! giả.
//!
//! # Ma trận chốt cứng (mặc định cấm)
//!
//! - Chủ space lệch chủ kết nối, hoặc đối tượng `Unknown`:
//!   từ chối mọi thao tác (fail-closed). Tài khoản của vé là
//!   thành viên đọc cloud của chủ nên **không** kiểm
//!   vé-account bằng chủ; kiểm `space_owner ==
//!   connection_owner`.
//! - `LockedCloud` + chế độ `Normal`: từ chối tất cả.
//!   `UsableDegraded` cho phép như `Usable` (domain: suy giảm
//!   vẫn phục vụ).
//! - Chế độ `DeleteOnly` (vật liệu chỉ-xóa là allowlist thao
//!   tác ở broker, không phải scope provider): chỉ
//!   `DeleteObject` + mục đích `BackgroundDeletion` + đối
//!   tượng đã đăng ký đúng space/kết nối (committed hoặc orphan
//!   đã đánh dấu xóa) mới được phép, kể cả
//!   khi `LockedCloud`; mọi cặp khác từ chối.
//! - `ReadRange`: chỉ vé `Read`, đối tượng đã đăng ký đúng
//!   space + kết nối. Vé đọc không thành quyền ghi/xóa.
//! - `WriteObject`: chỉ vé `Write`/`Overwrite` tới đối tượng
//!   mới đã đặt chỗ trong sổ durable, khớp space/kết nối
//!   (ADR-0016 đề xuất; ghi đè là đối tượng mới + CAS manifest, H3).
//!   Không byte nào cho ID chưa có hàng, đã commit hoặc đang dọn.
//! - `DeleteObject`: vé `Delete` + đối tượng đã đăng ký đúng
//!   space/kết nối (kiểm online/CAS phá hủy do domain tiêu
//!   thụ + tầng gọi; broker không mint khẳng định thay), hoặc
//!   nhánh `DeleteOnly` ở trên.
//! - `CopyObject`: chỉ mục đích chuyển chủ/di chuyển, nguồn
//!   đã đăng ký đúng space/kết nối, có đích, đích khác kết
//!   nối nguồn, đích `Usable`/`UsableDegraded`; vé sao chép
//!   bị từ chối.
//! - `ListForReconciliation`: chỉ mục đích đối soát, chế độ
//!   `Normal`, phục vụ `Usable`/`UsableDegraded`, đối tượng
//!   `NotApplicable` (liệt kê không gắn một đối tượng cụ thể,
//!   không mượn `UnregisteredNew` làm sentinel) và không
//!   đích chép; `LockedCloud` từ chối (đường xác nhận xóa
//!   khi mất ủy quyền là residual G1, không tự mở).
//! - Hình dạng yêu cầu chặt fail-closed, áp cả nhánh
//!   `DeleteOnly`: mọi thao tác không phải `CopyObject` mang
//!   đích chép (`destination: Some`) bị từ chối; mọi thao
//!   tác không phải `ListForReconciliation` mang đối tượng
//!   `NotApplicable` bị từ chối.
//! - Mọi cặp mục đích × thao tác còn lại: từ chối.
//! - Chốt vật liệu của đúng loại tương ứng chế độ mà đã hủy
//!   thì từ chối mọi thao tác của vật liệu đó, kể cả
//!   `DeleteOnly`; hai loại vật liệu độc lập nhau.
//!
//! [`DenyReason`] đóng chỉ dùng nội bộ/kiểm toán, cấm đưa ra
//! API/log phía client (không thành oracle); ra ngoài chỉ
//! `cloud.connection_not_available`. Permit/chốt/hiệu ứng
//! kiểm toán không `Clone`/`Copy`/`Serialize`, `Debug` che
//! toàn bộ giá trị/định danh. Mọi lần dùng khóa có nhật ký
//! kiểm toán: permit tiêu thụ đúng một lần thành
//! [`BrokerEffect::AuditKeyUse`], hiệu ứng không mang vật
//! liệu và không nhân bản/phát lại được.
//!
//! ```compile_fail
//! use duovault_token_broker::operation_guard::BrokerPermit;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<BrokerPermit>();
//! ```
//!
//! ```compile_fail
//! use duovault_token_broker::operation_guard::BrokerPermit;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<BrokerPermit>();
//! ```
//!
//! ```compile_fail
//! use duovault_token_broker::operation_guard::TokenMaterialLatch;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<TokenMaterialLatch>();
//! ```
//!
//! ```compile_fail
//! use duovault_token_broker::operation_guard::TokenMaterialLatch;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<TokenMaterialLatch>();
//! ```
//!
//! ```compile_fail
//! use duovault_token_broker::operation_guard::BrokerEffect;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<BrokerEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_token_broker::operation_guard::BrokerEffect;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<BrokerEffect>();
//! ```

use std::fmt;

use duovault_domain::access_ticket::TicketOperation;
use duovault_domain::cloud_connection::CloudServingState;
use duovault_domain::ids::{AccountId, CloudConnectionId, SpaceId};

const PUBLIC_CODE: &str = "cloud.connection_not_available";

macro_rules! redacted_debug {
    ($($name:ty),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    )+};
}

/// Getter `Copy` cùng tên trường: một định nghĩa duy nhất thay
/// vì chép từng getter giống hệt ở các kiểu liên quan (getter
/// có doc riêng vẫn viết tường minh).
macro_rules! copy_getters {
    ($name:ident; $($field:ident: $ty:ty),+ $(,)?) => {
        impl $name {
            $(
                #[must_use]
                pub const fn $field(&self) -> $ty {
                    self.$field
                }
            )+
        }
    };
}

/// Thao tác provider đóng mà broker có thể thực thi (kế hoạch
/// §3.4: đọc/ghi qua proxy FR-11, chép khi chuyển chủ, liệt
/// kê đối soát, xóa bước hai H3).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrokerOperation {
    ReadRange,
    WriteObject,
    CopyObject,
    ListForReconciliation,
    DeleteObject,
}

redacted_debug!(BrokerOperation);

/// Mục đích đóng của một thao tác broker. Vé mang thao tác vé
/// exact; vé đọc không dùng được cho ghi/xóa/sao chép.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrokerPurpose {
    Ticket(TicketOperation),
    OwnershipTransferCopy,
    MigrationCopy,
    Reconciliation,
    BackgroundDeletion,
}

redacted_debug!(BrokerPurpose);

/// Chế độ vật liệu broker dùng cho thao tác: thường, hoặc
/// chỉ-xóa (allowlist thao tác ở broker, không phải scope
/// provider).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrokerMode {
    Normal,
    DeleteOnly,
}

redacted_debug!(BrokerMode);

/// Loại vật liệu broker giữ cho một kết nối; hai loại tách
/// riêng, hủy loại này không ảnh hưởng loại kia.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaterialKind {
    ConnectionRefresh,
    DeleteOnly,
}

redacted_debug!(MaterialKind);

impl MaterialKind {
    const fn for_mode(mode: BrokerMode) -> Self {
        match mode {
            BrokerMode::Normal => Self::ConnectionRefresh,
            BrokerMode::DeleteOnly => Self::DeleteOnly,
        }
    }
}

/// Trạng thái chốt vật liệu: đang giữ hoặc đã hủy.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaterialState {
    Stored,
    Destroyed,
}

redacted_debug!(MaterialState);

/// Đăng ký đối tượng đích trong CSDL phía server, đóng:
/// đã commit gắn space/kết nối, mới đã reserve durable, orphan
/// đã claim xóa, chưa đăng ký, không tra cứu được, hoặc không áp dụng
/// (chỉ cho liệt kê đối soát — thao tác không gắn một đối
/// tượng cụ thể).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObjectRegistration {
    Registered {
        space_id: SpaceId,
        connection_id: CloudConnectionId,
    },
    /// Durable app-side reservation and single-use write authorization.
    /// Must be derived from current server facts, not caller labels.
    ReservedNew {
        space_id: SpaceId,
        connection_id: CloudConnectionId,
    },
    /// Durable app-side orphan purge claim; read/write still denied.
    OrphanPendingDelete {
        space_id: SpaceId,
        connection_id: CloudConnectionId,
    },
    /// No row means no operation including write.
    UnregisteredNew,
    Unknown,
    /// Chỉ hợp lệ cho `ListForReconciliation`; mọi thao tác
    /// khác mang biến thể này đều bị từ chối fail-closed.
    NotApplicable,
}

redacted_debug!(ObjectRegistration);

/// Đích của thao tác chép: kết nối đích và trạng thái phục vụ
/// của nó, suy từ CSDL.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CopyDestination {
    pub connection_id: CloudConnectionId,
    pub serving_state: CloudServingState,
}

redacted_debug!(CopyDestination);

/// Sự thật một yêu cầu broker, tầng gọi suy từ CSDL (không từ
/// client): kết nối + chủ kết nối, chủ space + space, trạng
/// thái phục vụ domain, chế độ/mục đích/thao tác, đăng ký đối
/// tượng, và đích chép chỉ cho `CopyObject` (thao tác khác
/// mang `destination: Some` là hình dạng sai, bị từ chối).
/// Không `Clone`/`Serialize`, `Debug` che.
pub struct BrokerRequest {
    pub connection_id: CloudConnectionId,
    pub connection_owner: AccountId,
    pub space_owner: AccountId,
    pub space_id: SpaceId,
    pub serving_state: CloudServingState,
    pub mode: BrokerMode,
    pub purpose: BrokerPurpose,
    pub operation: BrokerOperation,
    pub object: ObjectRegistration,
    pub destination: Option<CopyDestination>,
}

redacted_debug!(BrokerRequest);

/// Lý do từ chối đóng, chỉ dùng nội bộ/kiểm toán. Cấm đưa ra
/// API/log phía client (không thành oracle); ra ngoài chỉ
/// [`DenyReason::public_code`] generic duy nhất.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// Chủ space khác chủ kết nối.
    OwnerMismatch,
    /// Đối tượng không tra cứu được.
    UnknownObject,
    /// Chốt vật liệu trình vào không thuộc kết nối/loại tương
    /// ứng chế độ của yêu cầu.
    MaterialMismatch,
    /// Vật liệu tương ứng đã hủy.
    MaterialDestroyed,
    /// Kết nối đang khóa cloud ở chế độ thường, hoặc đích
    /// chép đang khóa.
    LockedCloud,
    /// Cặp mục đích × thao tác × chế độ ngoài allowlist.
    PurposeOperationMismatch,
    /// Đối tượng không khớp đăng ký yêu cầu của thao tác
    /// (sai space/kết nối, hoặc đã đăng ký khi cần đối tượng
    /// mới).
    ObjectMismatch,
    /// Chép mà không có đích.
    DestinationMissing,
    /// Thao tác không phải chép mà mang đích chép (hình dạng
    /// yêu cầu sai, fail-closed kể cả nhánh `DeleteOnly`).
    DestinationUnexpected,
    /// Đích chép trùng kết nối nguồn.
    DestinationSameConnection,
    /// Đích chép đang khóa cloud.
    DestinationLocked,
}

redacted_debug!(DenyReason);

impl DenyReason {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống
    /// nhau cho mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Lỗi chốt vật liệu nội bộ; ra ngoài chỉ
/// [`BrokerGuardError::public_code`] generic duy nhất,
/// `Display`/`Debug` che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BrokerGuardError {
    /// Đánh dấu lưu vật liệu khi đang giữ vật liệu: xung đột,
    /// không thay vật liệu âm thầm.
    MaterialConflict,
}

redacted_debug!(BrokerGuardError);

impl BrokerGuardError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

impl fmt::Display for BrokerGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cloud connection not available")
    }
}

impl std::error::Error for BrokerGuardError {}

/// Giấy phép thực thi đúng một thao tác broker đã qua
/// allowlist, gắn kết nối/space/thao tác/mục đích. Không
/// `Clone`/`Serialize`, `Debug` che; tiêu thụ đúng một lần
/// thành hiệu ứng kiểm toán.
pub struct BrokerPermit {
    connection_id: CloudConnectionId,
    space_id: SpaceId,
    operation: BrokerOperation,
    purpose: BrokerPurpose,
}

redacted_debug!(BrokerPermit);

copy_getters!(BrokerPermit;
    connection_id: CloudConnectionId,
    space_id: SpaceId,
    operation: BrokerOperation,
    purpose: BrokerPurpose
);

impl BrokerPermit {
    /// Tiêu thụ permit thành hiệu ứng kiểm toán dùng khóa
    /// đúng một lần (data-map §4); hiệu ứng không mang vật
    /// liệu.
    #[must_use]
    pub fn into_audit_effect(self) -> BrokerEffect {
        BrokerEffect::AuditKeyUse {
            connection_id: self.connection_id,
            space_id: self.space_id,
            operation: self.operation,
            purpose: self.purpose,
        }
    }
}

/// Hiệu ứng broker phát ra cho tầng gọi thực thi/ghi kiểm
/// toán; không mang vật liệu. Không `Clone`/`Copy`/
/// `Serialize`, `Debug` che: hiệu ứng kiểm toán dùng-khóa
/// là đúng-một-lần, nhân bản được là nhân bản bản ghi kiểm
/// toán/phát lại hiệu ứng.
#[derive(PartialEq, Eq)]
pub enum BrokerEffect {
    AuditKeyUse {
        connection_id: CloudConnectionId,
        space_id: SpaceId,
        operation: BrokerOperation,
        purpose: BrokerPurpose,
    },
}

redacted_debug!(BrokerEffect);

/// Quyết định broker cho một yêu cầu: permit một lần, hoặc
/// từ chối kèm lý do nội bộ.
pub enum BrokerDecision {
    Permit(BrokerPermit),
    Deny(DenyReason),
}

redacted_debug!(BrokerDecision);

/// Chốt trạng thái vật liệu của một `(connection_id,
/// MaterialKind)`: chỉ giữ trạng thái giữ/hủy, không giữ vật
/// liệu. Đầu nhận hiệu ứng domain hủy vật liệu đã lưu; hủy
/// idempotent. Không `Clone`/`Serialize`/`Default`, `Debug`
/// che.
pub struct TokenMaterialLatch {
    connection_id: CloudConnectionId,
    kind: MaterialKind,
    state: MaterialState,
}

redacted_debug!(TokenMaterialLatch);

/// Kết cục hủy vật liệu, idempotent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DestroyOutcome {
    Destroyed,
    AlreadyDestroyed,
}

redacted_debug!(DestroyOutcome);

/// Kết cục đánh dấu đã lưu vật liệu.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MarkStoredOutcome {
    Stored,
}

redacted_debug!(MarkStoredOutcome);

copy_getters!(TokenMaterialLatch;
    connection_id: CloudConnectionId,
    kind: MaterialKind,
    state: MaterialState
);

impl TokenMaterialLatch {
    /// Chốt genesis đang giữ vật liệu: chỉ dựng khi broker đã
    /// thật sự lưu vật liệu của kết nối/loại này (hợp đồng
    /// tầng gọi).
    #[must_use]
    pub const fn genesis_stored(connection_id: CloudConnectionId, kind: MaterialKind) -> Self {
        Self::new(connection_id, kind, MaterialState::Stored)
    }

    /// Chốt genesis chưa có vật liệu; vật liệu chỉ vào qua
    /// [`TokenMaterialLatch::mark_stored`] sau khi broker lưu
    /// thật và domain đã xác minh.
    #[must_use]
    pub const fn new_destroyed(connection_id: CloudConnectionId, kind: MaterialKind) -> Self {
        Self::new(connection_id, kind, MaterialState::Destroyed)
    }

    const fn new(
        connection_id: CloudConnectionId,
        kind: MaterialKind,
        state: MaterialState,
    ) -> Self {
        Self {
            connection_id,
            kind,
            state,
        }
    }

    /// Hủy vật liệu, idempotent: hủy lần đầu trả
    /// [`DestroyOutcome::Destroyed`], các lần sau
    /// [`DestroyOutcome::AlreadyDestroyed`], trạng thái giữ
    /// nguyên đã hủy.
    pub fn destroy(&mut self) -> DestroyOutcome {
        match self.state {
            MaterialState::Stored => {
                self.state = MaterialState::Destroyed;
                DestroyOutcome::Destroyed
            }
            MaterialState::Destroyed => DestroyOutcome::AlreadyDestroyed,
        }
    }

    /// Đánh dấu đã lưu vật liệu mới, chỉ từ trạng thái đã hủy
    /// (sau kết nối lại domain đã xác minh, hợp đồng tầng gọi)
    /// hoặc genesis qua constructor.
    ///
    /// # Errors
    ///
    /// [`BrokerGuardError::MaterialConflict`] khi đang giữ
    /// vật liệu: không thay vật liệu âm thầm.
    pub fn mark_stored(&mut self) -> Result<MarkStoredOutcome, BrokerGuardError> {
        match self.state {
            MaterialState::Destroyed => {
                self.state = MaterialState::Stored;
                Ok(MarkStoredOutcome::Stored)
            }
            MaterialState::Stored => Err(BrokerGuardError::MaterialConflict),
        }
    }
}

fn registered_exact(request: &BrokerRequest) -> bool {
    matches!(
        request.object,
        ObjectRegistration::Registered { space_id, connection_id }
            if space_id == request.space_id && connection_id == request.connection_id
    )
}

fn reserved_exact(request: &BrokerRequest) -> bool {
    matches!(request.object, ObjectRegistration::ReservedNew { space_id, connection_id }
        if space_id == request.space_id && connection_id == request.connection_id)
}
fn orphan_exact(request: &BrokerRequest) -> bool {
    matches!(request.object, ObjectRegistration::OrphanPendingDelete { space_id, connection_id }
        if space_id == request.space_id && connection_id == request.connection_id)
}

fn permit(request: &BrokerRequest) -> BrokerDecision {
    BrokerDecision::Permit(BrokerPermit {
        connection_id: request.connection_id,
        space_id: request.space_id,
        operation: request.operation,
        purpose: request.purpose,
    })
}

/// Quyết định một yêu cầu broker theo allowlist đóng ở doc
/// module. `latch` phải là chốt vật liệu của đúng kết nối và
/// đúng loại tương ứng chế độ yêu cầu (`Normal` →
/// `ConnectionRefresh`, `DeleteOnly` → `DeleteOnly`); chốt
/// lệch hoặc đã hủy đều từ chối fail-closed.
///
/// # Hợp đồng tầng gọi
///
/// - Mọi trường của [`BrokerRequest`] và `latch` là sự thật
///   tầng gọi suy từ CSDL/trạng thái broker tại thời điểm
///   quyết định, không từ client; snapshot phải nhất quán
///   và còn tươi. `authorize` không tự kiểm chứng được các
///   sự thật này — tầng gọi chịu trách nhiệm khóa/kiểm lại
///   chống TOCTOU trước khi thực thi provider.
/// - `authorize` không xác minh tiêu thụ vé/proof-of-
///   possession/CAS/kiểm online hay tư cách thành viên của
///   tài khoản vé (domain + tầng gọi sở hữu), và không kiểm
///   chủ của đích chép: đích thuộc chủ/space đích là sự thật
///   tầng gọi phải bảo đảm.
/// - Permit chỉ cho phép **exact** thao tác trên exact sự
///   thật đã trình; executor cấm thay đối tượng/đích/khoảng
///   byte sau khi có permit (permit hiện chưa gắn các trường
///   đó, nên ràng buộc này nằm ở hợp đồng này).
/// - Permit tiêu thụ đúng một lần thành
///   [`BrokerEffect::AuditKeyUse`] và hiệu ứng kiểm toán
///   phải được ghi nhận theo data-map §4, không phát lại.
/// - [`DenyReason`] chỉ dùng nội bộ/kiểm toán, cấm đưa ra
///   API/log phía client; ra ngoài chỉ
///   `cloud.connection_not_available`.
#[must_use]
pub fn authorize(request: &BrokerRequest, latch: &TokenMaterialLatch) -> BrokerDecision {
    if latch.connection_id != request.connection_id
        || latch.kind != MaterialKind::for_mode(request.mode)
    {
        return BrokerDecision::Deny(DenyReason::MaterialMismatch);
    }
    if latch.state == MaterialState::Destroyed {
        return BrokerDecision::Deny(DenyReason::MaterialDestroyed);
    }
    if request.space_owner != request.connection_owner {
        return BrokerDecision::Deny(DenyReason::OwnerMismatch);
    }
    if request.object == ObjectRegistration::Unknown {
        return BrokerDecision::Deny(DenyReason::UnknownObject);
    }
    // Hình dạng chặt fail-closed, áp cả nhánh DeleteOnly:
    // đích chép chỉ cho CopyObject, NotApplicable chỉ cho
    // ListForReconciliation.
    if request.operation != BrokerOperation::CopyObject && request.destination.is_some() {
        return BrokerDecision::Deny(DenyReason::DestinationUnexpected);
    }
    if request.operation != BrokerOperation::ListForReconciliation
        && request.object == ObjectRegistration::NotApplicable
    {
        return BrokerDecision::Deny(DenyReason::ObjectMismatch);
    }

    if request.mode == BrokerMode::DeleteOnly {
        let allowed = request.operation == BrokerOperation::DeleteObject
            && request.purpose == BrokerPurpose::BackgroundDeletion
            && (registered_exact(request) || orphan_exact(request));
        return if allowed {
            permit(request)
        } else if request.operation == BrokerOperation::DeleteObject
            && request.purpose == BrokerPurpose::BackgroundDeletion
        {
            BrokerDecision::Deny(DenyReason::ObjectMismatch)
        } else {
            BrokerDecision::Deny(DenyReason::PurposeOperationMismatch)
        };
    }

    if request.serving_state == CloudServingState::LockedCloud {
        return BrokerDecision::Deny(DenyReason::LockedCloud);
    }

    match (request.operation, request.purpose) {
        (BrokerOperation::ReadRange, BrokerPurpose::Ticket(TicketOperation::Read))
        | (BrokerOperation::DeleteObject, BrokerPurpose::Ticket(TicketOperation::Delete)) => {
            if registered_exact(request) {
                permit(request)
            } else {
                BrokerDecision::Deny(DenyReason::ObjectMismatch)
            }
        }
        (
            BrokerOperation::WriteObject,
            BrokerPurpose::Ticket(TicketOperation::Write | TicketOperation::Overwrite),
        ) => {
            if reserved_exact(request) {
                permit(request)
            } else {
                BrokerDecision::Deny(DenyReason::ObjectMismatch)
            }
        }
        (
            BrokerOperation::CopyObject,
            BrokerPurpose::OwnershipTransferCopy | BrokerPurpose::MigrationCopy,
        ) => {
            if !registered_exact(request) {
                return BrokerDecision::Deny(DenyReason::ObjectMismatch);
            }
            match request.destination {
                None => BrokerDecision::Deny(DenyReason::DestinationMissing),
                Some(destination) if destination.connection_id == request.connection_id => {
                    BrokerDecision::Deny(DenyReason::DestinationSameConnection)
                }
                Some(destination)
                    if destination.serving_state == CloudServingState::LockedCloud =>
                {
                    BrokerDecision::Deny(DenyReason::DestinationLocked)
                }
                Some(_) => permit(request),
            }
        }
        (BrokerOperation::ListForReconciliation, BrokerPurpose::Reconciliation) => {
            if request.object == ObjectRegistration::NotApplicable && request.destination.is_none()
            {
                permit(request)
            } else {
                BrokerDecision::Deny(DenyReason::ObjectMismatch)
            }
        }
        _ => BrokerDecision::Deny(DenyReason::PurposeOperationMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        owner: AccountId,
        connection_id: CloudConnectionId,
        space_id: SpaceId,
    }

    fn fixture() -> Fixture {
        Fixture {
            owner: AccountId::new(),
            connection_id: CloudConnectionId::new(),
            space_id: SpaceId::new(),
        }
    }

    fn request(
        fixture: &Fixture,
        mode: BrokerMode,
        purpose: BrokerPurpose,
        operation: BrokerOperation,
        serving_state: CloudServingState,
    ) -> BrokerRequest {
        // Hình dạng canonical thuận lợi nhất cho từng thao
        // tác: đích chỉ cho Copy (kết nối khác đang phục vụ
        // được), đối tượng NotApplicable chỉ cho List,
        // ReservedNew chỉ cho Write, còn lại Registered
        // đúng space/kết nối.
        let object = match operation {
            BrokerOperation::WriteObject => ObjectRegistration::ReservedNew {
                space_id: fixture.space_id,
                connection_id: fixture.connection_id,
            },
            BrokerOperation::ListForReconciliation => ObjectRegistration::NotApplicable,
            _ => ObjectRegistration::Registered {
                space_id: fixture.space_id,
                connection_id: fixture.connection_id,
            },
        };
        let destination = if operation == BrokerOperation::CopyObject {
            Some(CopyDestination {
                connection_id: CloudConnectionId::new(),
                serving_state: CloudServingState::Usable,
            })
        } else {
            None
        };
        BrokerRequest {
            connection_id: fixture.connection_id,
            connection_owner: fixture.owner,
            space_owner: fixture.owner,
            space_id: fixture.space_id,
            serving_state,
            mode,
            purpose,
            operation,
            object,
            destination,
        }
    }

    fn latch(fixture: &Fixture, mode: BrokerMode) -> TokenMaterialLatch {
        TokenMaterialLatch::genesis_stored(fixture.connection_id, MaterialKind::for_mode(mode))
    }

    fn is_permit(decision: &BrokerDecision) -> bool {
        matches!(decision, BrokerDecision::Permit(_))
    }

    fn deny_reason(decision: BrokerDecision) -> DenyReason {
        match decision {
            BrokerDecision::Deny(reason) => reason,
            BrokerDecision::Permit(_) => panic!("expected deny"),
        }
    }

    #[test]
    fn full_matrix_only_allowlisted_combinations_permit() {
        let fixture = fixture();
        let operations = [
            BrokerOperation::ReadRange,
            BrokerOperation::WriteObject,
            BrokerOperation::CopyObject,
            BrokerOperation::ListForReconciliation,
            BrokerOperation::DeleteObject,
        ];
        let purposes = [
            BrokerPurpose::Ticket(TicketOperation::Read),
            BrokerPurpose::Ticket(TicketOperation::Write),
            BrokerPurpose::Ticket(TicketOperation::Overwrite),
            BrokerPurpose::Ticket(TicketOperation::Delete),
            BrokerPurpose::OwnershipTransferCopy,
            BrokerPurpose::MigrationCopy,
            BrokerPurpose::Reconciliation,
            BrokerPurpose::BackgroundDeletion,
        ];
        let modes = [BrokerMode::Normal, BrokerMode::DeleteOnly];
        let serving_states = [
            CloudServingState::Usable,
            CloudServingState::UsableDegraded,
            CloudServingState::LockedCloud,
        ];
        // Bảng Permit duy nhất được phép (điều kiện đối
        // tượng/đích thuận lợi nhất): Normal + phục vụ được
        // có 7 cặp, DeleteOnly có 1 cặp ở mọi trạng thái phục
        // vụ kể cả LockedCloud.
        let normal_allowed = [
            (
                BrokerOperation::ReadRange,
                BrokerPurpose::Ticket(TicketOperation::Read),
            ),
            (
                BrokerOperation::WriteObject,
                BrokerPurpose::Ticket(TicketOperation::Write),
            ),
            (
                BrokerOperation::WriteObject,
                BrokerPurpose::Ticket(TicketOperation::Overwrite),
            ),
            (
                BrokerOperation::DeleteObject,
                BrokerPurpose::Ticket(TicketOperation::Delete),
            ),
            (
                BrokerOperation::CopyObject,
                BrokerPurpose::OwnershipTransferCopy,
            ),
            (BrokerOperation::CopyObject, BrokerPurpose::MigrationCopy),
            (
                BrokerOperation::ListForReconciliation,
                BrokerPurpose::Reconciliation,
            ),
        ];
        let mut permits = 0;
        let mut total = 0;
        for mode in modes {
            for serving_state in serving_states {
                for operation in operations {
                    for purpose in purposes {
                        total += 1;
                        let expected = match mode {
                            BrokerMode::Normal => {
                                serving_state != CloudServingState::LockedCloud
                                    && normal_allowed.contains(&(operation, purpose))
                            }
                            BrokerMode::DeleteOnly => {
                                operation == BrokerOperation::DeleteObject
                                    && purpose == BrokerPurpose::BackgroundDeletion
                            }
                        };
                        let decision = authorize(
                            &request(&fixture, mode, purpose, operation, serving_state),
                            &latch(&fixture, mode),
                        );
                        assert_eq!(
                            is_permit(&decision),
                            expected,
                            "mode={mode:?} serving={serving_state:?} \
                             operation={operation:?} purpose={purpose:?}"
                        );
                        if expected {
                            permits += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(total, 5 * 8 * 2 * 3);
        // 7 cặp x 2 trạng thái phục vụ được + 1 cặp x 3 trạng
        // thái DeleteOnly.
        assert_eq!(permits, 17);
    }

    #[test]
    fn owner_mismatch_and_unknown_object_deny_everything() {
        let fixture = fixture();
        let mut req = request(
            &fixture,
            BrokerMode::Normal,
            BrokerPurpose::Ticket(TicketOperation::Read),
            BrokerOperation::ReadRange,
            CloudServingState::Usable,
        );
        req.space_owner = AccountId::new();
        assert_eq!(
            deny_reason(authorize(&req, &latch(&fixture, BrokerMode::Normal))),
            DenyReason::OwnerMismatch
        );
        // Kể cả nhánh DeleteOnly khi LockedCloud.
        let mut req = request(
            &fixture,
            BrokerMode::DeleteOnly,
            BrokerPurpose::BackgroundDeletion,
            BrokerOperation::DeleteObject,
            CloudServingState::LockedCloud,
        );
        req.space_owner = AccountId::new();
        assert_eq!(
            deny_reason(authorize(&req, &latch(&fixture, BrokerMode::DeleteOnly))),
            DenyReason::OwnerMismatch
        );

        let mut req = request(
            &fixture,
            BrokerMode::DeleteOnly,
            BrokerPurpose::BackgroundDeletion,
            BrokerOperation::DeleteObject,
            CloudServingState::LockedCloud,
        );
        req.object = ObjectRegistration::Unknown;
        assert_eq!(
            deny_reason(authorize(&req, &latch(&fixture, BrokerMode::DeleteOnly))),
            DenyReason::UnknownObject
        );
    }

    #[test]
    fn object_registration_must_match_space_and_connection() {
        let fixture = fixture();
        for object in [
            ObjectRegistration::Registered {
                space_id: SpaceId::new(),
                connection_id: fixture.connection_id,
            },
            ObjectRegistration::Registered {
                space_id: fixture.space_id,
                connection_id: CloudConnectionId::new(),
            },
            ObjectRegistration::UnregisteredNew,
        ] {
            let mut req = request(
                &fixture,
                BrokerMode::Normal,
                BrokerPurpose::Ticket(TicketOperation::Read),
                BrokerOperation::ReadRange,
                CloudServingState::Usable,
            );
            req.object = object;
            assert_eq!(
                deny_reason(authorize(&req, &latch(&fixture, BrokerMode::Normal))),
                DenyReason::ObjectMismatch
            );
        }
        // Ghi đè tại chỗ vào đối tượng đã đăng ký bị từ chối.
        let mut req = request(
            &fixture,
            BrokerMode::Normal,
            BrokerPurpose::Ticket(TicketOperation::Overwrite),
            BrokerOperation::WriteObject,
            CloudServingState::Usable,
        );
        req.object = ObjectRegistration::Registered {
            space_id: fixture.space_id,
            connection_id: fixture.connection_id,
        };
        assert_eq!(
            deny_reason(authorize(&req, &latch(&fixture, BrokerMode::Normal))),
            DenyReason::ObjectMismatch
        );
    }

    #[test]
    fn read_ticket_cannot_write_or_delete_and_delete_ticket_cannot_write() {
        let fixture = fixture();
        for (purpose, operation) in [
            (
                BrokerPurpose::Ticket(TicketOperation::Read),
                BrokerOperation::WriteObject,
            ),
            (
                BrokerPurpose::Ticket(TicketOperation::Read),
                BrokerOperation::DeleteObject,
            ),
            (
                BrokerPurpose::Ticket(TicketOperation::Delete),
                BrokerOperation::WriteObject,
            ),
            (
                BrokerPurpose::Ticket(TicketOperation::Read),
                BrokerOperation::CopyObject,
            ),
        ] {
            let decision = authorize(
                &request(
                    &fixture,
                    BrokerMode::Normal,
                    purpose,
                    operation,
                    CloudServingState::Usable,
                ),
                &latch(&fixture, BrokerMode::Normal),
            );
            assert_eq!(deny_reason(decision), DenyReason::PurposeOperationMismatch);
        }
    }

    #[test]
    fn copy_destination_rules() {
        let fixture = fixture();
        let base = |destination: Option<CopyDestination>| {
            let mut req = request(
                &fixture,
                BrokerMode::Normal,
                BrokerPurpose::MigrationCopy,
                BrokerOperation::CopyObject,
                CloudServingState::Usable,
            );
            req.destination = destination;
            req
        };
        let latch = latch(&fixture, BrokerMode::Normal);
        assert_eq!(
            deny_reason(authorize(&base(None), &latch)),
            DenyReason::DestinationMissing
        );
        assert_eq!(
            deny_reason(authorize(
                &base(Some(CopyDestination {
                    connection_id: fixture.connection_id,
                    serving_state: CloudServingState::Usable,
                })),
                &latch,
            )),
            DenyReason::DestinationSameConnection
        );
        assert_eq!(
            deny_reason(authorize(
                &base(Some(CopyDestination {
                    connection_id: CloudConnectionId::new(),
                    serving_state: CloudServingState::LockedCloud,
                })),
                &latch,
            )),
            DenyReason::DestinationLocked
        );
        // Đích suy giảm vẫn chép được như đích thường.
        assert!(is_permit(&authorize(
            &base(Some(CopyDestination {
                connection_id: CloudConnectionId::new(),
                serving_state: CloudServingState::UsableDegraded,
            })),
            &latch,
        )));
    }

    #[test]
    fn list_requires_not_applicable_object_and_no_destination() {
        let fixture = fixture();
        let latch = latch(&fixture, BrokerMode::Normal);
        let canonical = |serving_state| {
            request(
                &fixture,
                BrokerMode::Normal,
                BrokerPurpose::Reconciliation,
                BrokerOperation::ListForReconciliation,
                serving_state,
            )
        };
        // Canonical List (NotApplicable + không đích): Permit
        // ở Usable/UsableDegraded, Deny ở LockedCloud.
        for serving_state in [CloudServingState::Usable, CloudServingState::UsableDegraded] {
            assert!(is_permit(&authorize(&canonical(serving_state), &latch)));
        }
        assert_eq!(
            deny_reason(authorize(
                &canonical(CloudServingState::LockedCloud),
                &latch
            )),
            DenyReason::LockedCloud
        );
        // Mọi đăng ký đối tượng khác đều Deny, kể cả Registered
        // đúng space/kết nối.
        for object in [
            ObjectRegistration::Registered {
                space_id: fixture.space_id,
                connection_id: fixture.connection_id,
            },
            ObjectRegistration::Registered {
                space_id: SpaceId::new(),
                connection_id: fixture.connection_id,
            },
            ObjectRegistration::Registered {
                space_id: fixture.space_id,
                connection_id: CloudConnectionId::new(),
            },
            ObjectRegistration::UnregisteredNew,
            ObjectRegistration::Unknown,
        ] {
            let mut req = canonical(CloudServingState::Usable);
            req.object = object;
            assert!(
                !is_permit(&authorize(&req, &latch)),
                "object={object:?} must deny"
            );
        }
        // Đích Some (trùng/khác/Locked) đều Deny
        // DestinationUnexpected, kể cả khi object canonical.
        for destination in [
            CopyDestination {
                connection_id: fixture.connection_id,
                serving_state: CloudServingState::Usable,
            },
            CopyDestination {
                connection_id: CloudConnectionId::new(),
                serving_state: CloudServingState::Usable,
            },
            CopyDestination {
                connection_id: CloudConnectionId::new(),
                serving_state: CloudServingState::LockedCloud,
            },
        ] {
            let mut req = canonical(CloudServingState::Usable);
            req.destination = Some(destination);
            assert_eq!(
                deny_reason(authorize(&req, &latch)),
                DenyReason::DestinationUnexpected
            );
        }
    }

    #[test]
    fn non_copy_destination_and_non_list_not_applicable_deny() {
        let fixture = fixture();
        // Read/Write/Delete kèm đích Some đều Deny
        // DestinationUnexpected dù còn lại canonical.
        for (purpose, operation) in [
            (
                BrokerPurpose::Ticket(TicketOperation::Read),
                BrokerOperation::ReadRange,
            ),
            (
                BrokerPurpose::Ticket(TicketOperation::Write),
                BrokerOperation::WriteObject,
            ),
            (
                BrokerPurpose::Ticket(TicketOperation::Delete),
                BrokerOperation::DeleteObject,
            ),
        ] {
            let mut req = request(
                &fixture,
                BrokerMode::Normal,
                purpose,
                operation,
                CloudServingState::Usable,
            );
            req.destination = Some(CopyDestination {
                connection_id: CloudConnectionId::new(),
                serving_state: CloudServingState::Usable,
            });
            assert_eq!(
                deny_reason(authorize(&req, &latch(&fixture, BrokerMode::Normal))),
                DenyReason::DestinationUnexpected
            );
        }
        // Kiểm hình dạng áp cả nhánh DeleteOnly: xóa nền khi
        // LockedCloud kèm đích Some vẫn Deny.
        let mut req = request(
            &fixture,
            BrokerMode::DeleteOnly,
            BrokerPurpose::BackgroundDeletion,
            BrokerOperation::DeleteObject,
            CloudServingState::LockedCloud,
        );
        req.destination = Some(CopyDestination {
            connection_id: CloudConnectionId::new(),
            serving_state: CloudServingState::Usable,
        });
        assert_eq!(
            deny_reason(authorize(&req, &latch(&fixture, BrokerMode::DeleteOnly))),
            DenyReason::DestinationUnexpected
        );
        // Mọi thao tác không phải List mang NotApplicable đều
        // Deny, kể cả Copy và DeleteOnly-delete.
        for (mode, purpose, operation, serving_state) in [
            (
                BrokerMode::Normal,
                BrokerPurpose::Ticket(TicketOperation::Read),
                BrokerOperation::ReadRange,
                CloudServingState::Usable,
            ),
            (
                BrokerMode::Normal,
                BrokerPurpose::Ticket(TicketOperation::Write),
                BrokerOperation::WriteObject,
                CloudServingState::Usable,
            ),
            (
                BrokerMode::Normal,
                BrokerPurpose::MigrationCopy,
                BrokerOperation::CopyObject,
                CloudServingState::Usable,
            ),
            (
                BrokerMode::Normal,
                BrokerPurpose::Ticket(TicketOperation::Delete),
                BrokerOperation::DeleteObject,
                CloudServingState::Usable,
            ),
            (
                BrokerMode::DeleteOnly,
                BrokerPurpose::BackgroundDeletion,
                BrokerOperation::DeleteObject,
                CloudServingState::LockedCloud,
            ),
        ] {
            let mut req = request(&fixture, mode, purpose, operation, serving_state);
            req.object = ObjectRegistration::NotApplicable;
            assert_eq!(
                deny_reason(authorize(&req, &latch(&fixture, mode))),
                DenyReason::ObjectMismatch
            );
        }
    }

    #[test]
    fn delete_only_permits_background_deletion_even_when_locked() {
        let fixture = fixture();
        let decision = authorize(
            &request(
                &fixture,
                BrokerMode::DeleteOnly,
                BrokerPurpose::BackgroundDeletion,
                BrokerOperation::DeleteObject,
                CloudServingState::LockedCloud,
            ),
            &latch(&fixture, BrokerMode::DeleteOnly),
        );
        assert!(is_permit(&decision));
        // Vé xóa ở chế độ thường khi LockedCloud thì bị chặn.
        assert_eq!(
            deny_reason(authorize(
                &request(
                    &fixture,
                    BrokerMode::Normal,
                    BrokerPurpose::Ticket(TicketOperation::Delete),
                    BrokerOperation::DeleteObject,
                    CloudServingState::LockedCloud,
                ),
                &latch(&fixture, BrokerMode::Normal),
            )),
            DenyReason::LockedCloud
        );
        // Đối soát khi LockedCloud bị chặn fail-closed.
        assert_eq!(
            deny_reason(authorize(
                &request(
                    &fixture,
                    BrokerMode::Normal,
                    BrokerPurpose::Reconciliation,
                    BrokerOperation::ListForReconciliation,
                    CloudServingState::LockedCloud,
                ),
                &latch(&fixture, BrokerMode::Normal),
            )),
            DenyReason::LockedCloud
        );
    }

    #[test]
    fn latch_destroyed_blocks_only_its_own_kind() {
        let fixture = fixture();
        let mut refresh = TokenMaterialLatch::genesis_stored(
            fixture.connection_id,
            MaterialKind::ConnectionRefresh,
        );
        let mut delete_only =
            TokenMaterialLatch::genesis_stored(fixture.connection_id, MaterialKind::DeleteOnly);
        assert_eq!(refresh.destroy(), DestroyOutcome::Destroyed);
        assert_eq!(refresh.destroy(), DestroyOutcome::AlreadyDestroyed);
        // Vật liệu thường đã hủy: đọc bị chặn.
        assert_eq!(
            deny_reason(authorize(
                &request(
                    &fixture,
                    BrokerMode::Normal,
                    BrokerPurpose::Ticket(TicketOperation::Read),
                    BrokerOperation::ReadRange,
                    CloudServingState::Usable,
                ),
                &refresh,
            )),
            DenyReason::MaterialDestroyed
        );
        // Vật liệu chỉ-xóa độc lập: xóa nền khi LockedCloud
        // vẫn được phép.
        assert!(is_permit(&authorize(
            &request(
                &fixture,
                BrokerMode::DeleteOnly,
                BrokerPurpose::BackgroundDeletion,
                BrokerOperation::DeleteObject,
                CloudServingState::LockedCloud,
            ),
            &delete_only,
        )));
        // Hủy vật liệu chỉ-xóa thì nhánh đó cũng bị chặn.
        assert_eq!(delete_only.destroy(), DestroyOutcome::Destroyed);
        assert_eq!(
            deny_reason(authorize(
                &request(
                    &fixture,
                    BrokerMode::DeleteOnly,
                    BrokerPurpose::BackgroundDeletion,
                    BrokerOperation::DeleteObject,
                    CloudServingState::LockedCloud,
                ),
                &delete_only,
            )),
            DenyReason::MaterialDestroyed
        );
        // Trình chốt sai loại/sai kết nối là từ chối
        // fail-closed, không mượn trạng thái của loại kia.
        let wrong_kind =
            TokenMaterialLatch::genesis_stored(fixture.connection_id, MaterialKind::DeleteOnly);
        assert_eq!(
            deny_reason(authorize(
                &request(
                    &fixture,
                    BrokerMode::Normal,
                    BrokerPurpose::Ticket(TicketOperation::Read),
                    BrokerOperation::ReadRange,
                    CloudServingState::Usable,
                ),
                &wrong_kind,
            )),
            DenyReason::MaterialMismatch
        );
        let wrong_connection = TokenMaterialLatch::genesis_stored(
            CloudConnectionId::new(),
            MaterialKind::ConnectionRefresh,
        );
        assert_eq!(
            deny_reason(authorize(
                &request(
                    &fixture,
                    BrokerMode::Normal,
                    BrokerPurpose::Ticket(TicketOperation::Read),
                    BrokerOperation::ReadRange,
                    CloudServingState::Usable,
                ),
                &wrong_connection,
            )),
            DenyReason::MaterialMismatch
        );
    }

    #[test]
    fn mark_stored_only_from_destroyed_or_genesis() {
        let fixture = fixture();
        let mut latch = TokenMaterialLatch::new_destroyed(
            fixture.connection_id,
            MaterialKind::ConnectionRefresh,
        );
        assert_eq!(latch.state(), MaterialState::Destroyed);
        assert_eq!(latch.mark_stored(), Ok(MarkStoredOutcome::Stored));
        assert_eq!(latch.state(), MaterialState::Stored);
        // Đang giữ mà đánh dấu lưu lại là xung đột, trạng thái
        // không đổi.
        assert_eq!(latch.mark_stored(), Err(BrokerGuardError::MaterialConflict));
        assert_eq!(latch.state(), MaterialState::Stored);
        // Sau hủy (kết nối lại đã xác minh) lưu lại được.
        assert_eq!(latch.destroy(), DestroyOutcome::Destroyed);
        assert_eq!(latch.mark_stored(), Ok(MarkStoredOutcome::Stored));
    }

    #[test]
    fn permit_consumed_once_into_audit_effect() {
        let fixture = fixture();
        let decision = authorize(
            &request(
                &fixture,
                BrokerMode::Normal,
                BrokerPurpose::Ticket(TicketOperation::Read),
                BrokerOperation::ReadRange,
                CloudServingState::UsableDegraded,
            ),
            &latch(&fixture, BrokerMode::Normal),
        );
        let BrokerDecision::Permit(permit) = decision else {
            panic!("expected permit");
        };
        assert_eq!(permit.connection_id(), fixture.connection_id);
        assert_eq!(permit.space_id(), fixture.space_id);
        assert_eq!(permit.operation(), BrokerOperation::ReadRange);
        assert_eq!(
            permit.purpose(),
            BrokerPurpose::Ticket(TicketOperation::Read)
        );
        let effect = permit.into_audit_effect();
        assert_eq!(
            effect,
            BrokerEffect::AuditKeyUse {
                connection_id: fixture.connection_id,
                space_id: fixture.space_id,
                operation: BrokerOperation::ReadRange,
                purpose: BrokerPurpose::Ticket(TicketOperation::Read),
            }
        );
    }

    #[test]
    fn debug_redacted_and_public_code_generic() {
        let fixture = fixture();
        let req = request(
            &fixture,
            BrokerMode::Normal,
            BrokerPurpose::Ticket(TicketOperation::Read),
            BrokerOperation::ReadRange,
            CloudServingState::Usable,
        );
        let connection_text = fixture.connection_id.to_string();
        assert!(!format!("{req:?}").contains(&connection_text));
        let latch = latch(&fixture, BrokerMode::Normal);
        assert!(!format!("{latch:?}").contains(&connection_text));
        let decision = authorize(&req, &latch);
        assert!(!format!("{decision:?}").contains(&connection_text));
        for reason in [
            DenyReason::OwnerMismatch,
            DenyReason::UnknownObject,
            DenyReason::MaterialMismatch,
            DenyReason::MaterialDestroyed,
            DenyReason::LockedCloud,
            DenyReason::PurposeOperationMismatch,
            DenyReason::ObjectMismatch,
            DenyReason::DestinationMissing,
            DenyReason::DestinationUnexpected,
            DenyReason::DestinationSameConnection,
            DenyReason::DestinationLocked,
        ] {
            assert_eq!(reason.public_code(), "cloud.connection_not_available");
        }
        assert_eq!(
            BrokerGuardError::MaterialConflict.public_code(),
            "cloud.connection_not_available"
        );
        assert_eq!(
            BrokerGuardError::MaterialConflict.to_string(),
            "cloud connection not available"
        );
    }

    // --- Security PoC (Security Bug Hunter): khóa invariant
    // trước dữ liệu giả đối kháng; không sửa production.

    #[test]
    fn security_poc_exhaustive_shape_matrix_matches_allowlist() {
        // Quét toàn bộ không gian hình dạng yêu cầu: chế độ x
        // trạng thái phục vụ x thao tác x mục đích x đăng ký
        // đối tượng (6 dạng) x đích chép (6 dạng) x chủ khớp/
        // lệch x chốt vật liệu (đúng/hủy/sai loại/sai kết nối).
        // Permit phải khớp đúng vị từ allowlist độc lập viết
        // từ brief, không thừa một tổ hợp nào.
        let fixture = fixture();
        let other_connection = CloudConnectionId::new();
        let other_space = SpaceId::new();
        let operations = [
            BrokerOperation::ReadRange,
            BrokerOperation::WriteObject,
            BrokerOperation::CopyObject,
            BrokerOperation::ListForReconciliation,
            BrokerOperation::DeleteObject,
        ];
        let purposes = [
            BrokerPurpose::Ticket(TicketOperation::Read),
            BrokerPurpose::Ticket(TicketOperation::Write),
            BrokerPurpose::Ticket(TicketOperation::Overwrite),
            BrokerPurpose::Ticket(TicketOperation::Delete),
            BrokerPurpose::OwnershipTransferCopy,
            BrokerPurpose::MigrationCopy,
            BrokerPurpose::Reconciliation,
            BrokerPurpose::BackgroundDeletion,
        ];
        let objects = [
            ObjectRegistration::Registered {
                space_id: fixture.space_id,
                connection_id: fixture.connection_id,
            },
            ObjectRegistration::Registered {
                space_id: other_space,
                connection_id: fixture.connection_id,
            },
            ObjectRegistration::Registered {
                space_id: fixture.space_id,
                connection_id: other_connection,
            },
            ObjectRegistration::ReservedNew {
                space_id: fixture.space_id,
                connection_id: fixture.connection_id,
            },
            ObjectRegistration::ReservedNew {
                space_id: other_space,
                connection_id: fixture.connection_id,
            },
            ObjectRegistration::ReservedNew {
                space_id: fixture.space_id,
                connection_id: other_connection,
            },
            ObjectRegistration::OrphanPendingDelete {
                space_id: fixture.space_id,
                connection_id: fixture.connection_id,
            },
            ObjectRegistration::OrphanPendingDelete {
                space_id: other_space,
                connection_id: fixture.connection_id,
            },
            ObjectRegistration::OrphanPendingDelete {
                space_id: fixture.space_id,
                connection_id: other_connection,
            },
            ObjectRegistration::UnregisteredNew,
            ObjectRegistration::Unknown,
            ObjectRegistration::NotApplicable,
        ];
        let destinations = [
            None,
            Some(CopyDestination {
                connection_id: fixture.connection_id,
                serving_state: CloudServingState::Usable,
            }),
            Some(CopyDestination {
                connection_id: fixture.connection_id,
                serving_state: CloudServingState::LockedCloud,
            }),
            Some(CopyDestination {
                connection_id: other_connection,
                serving_state: CloudServingState::Usable,
            }),
            Some(CopyDestination {
                connection_id: other_connection,
                serving_state: CloudServingState::UsableDegraded,
            }),
            Some(CopyDestination {
                connection_id: other_connection,
                serving_state: CloudServingState::LockedCloud,
            }),
        ];
        let mut total = 0_u64;
        let mut permits = 0_u64;
        for mode in [BrokerMode::Normal, BrokerMode::DeleteOnly] {
            for serving_state in [
                CloudServingState::Usable,
                CloudServingState::UsableDegraded,
                CloudServingState::LockedCloud,
            ] {
                for operation in operations {
                    for purpose in purposes {
                        for object in objects {
                            for destination in destinations {
                                for owner_matches in [true, false] {
                                    // 0 đúng loại đang giữ, 1 đúng
                                    // loại đã hủy, 2 sai loại, 3
                                    // sai kết nối.
                                    for latch_case in 0..4_u8 {
                                        total += 1;
                                        let req = BrokerRequest {
                                            connection_id: fixture.connection_id,
                                            connection_owner: fixture.owner,
                                            space_owner: if owner_matches {
                                                fixture.owner
                                            } else {
                                                AccountId::new()
                                            },
                                            space_id: fixture.space_id,
                                            serving_state,
                                            mode,
                                            purpose,
                                            operation,
                                            object,
                                            destination,
                                        };
                                        let latch = match latch_case {
                                            0 => latch(&fixture, mode),
                                            1 => {
                                                let mut latch = latch(&fixture, mode);
                                                latch.destroy();
                                                latch
                                            }
                                            2 => TokenMaterialLatch::genesis_stored(
                                                fixture.connection_id,
                                                MaterialKind::for_mode(match mode {
                                                    BrokerMode::Normal => BrokerMode::DeleteOnly,
                                                    BrokerMode::DeleteOnly => BrokerMode::Normal,
                                                }),
                                            ),
                                            _ => TokenMaterialLatch::genesis_stored(
                                                other_connection,
                                                MaterialKind::for_mode(mode),
                                            ),
                                        };
                                        let exact = object
                                            == ObjectRegistration::Registered {
                                                space_id: fixture.space_id,
                                                connection_id: fixture.connection_id,
                                            };
                                        let shape_ok = (operation == BrokerOperation::CopyObject
                                            || destination.is_none())
                                            && (operation
                                                == BrokerOperation::ListForReconciliation
                                                || object != ObjectRegistration::NotApplicable);
                                        let branch_ok = match mode {
                                            BrokerMode::DeleteOnly => {
                                                operation == BrokerOperation::DeleteObject
                                                    && purpose == BrokerPurpose::BackgroundDeletion
                                                    && (exact || object == ObjectRegistration::OrphanPendingDelete { space_id: fixture.space_id, connection_id: fixture.connection_id })
                                            }
                                            BrokerMode::Normal => {
                                                serving_state != CloudServingState::LockedCloud
                                                    && match (operation, purpose) {
                                                        (
                                                            BrokerOperation::ReadRange,
                                                            BrokerPurpose::Ticket(
                                                                TicketOperation::Read,
                                                            ),
                                                        )
                                                        | (
                                                            BrokerOperation::DeleteObject,
                                                            BrokerPurpose::Ticket(
                                                                TicketOperation::Delete,
                                                            ),
                                                        ) => exact,
                                                        (
                                                            BrokerOperation::WriteObject,
                                                            BrokerPurpose::Ticket(
                                                                TicketOperation::Write
                                                                | TicketOperation::Overwrite,
                                                            ),
                                                        ) => object
                                                            == ObjectRegistration::ReservedNew { space_id: fixture.space_id, connection_id: fixture.connection_id },
                                                        (
                                                            BrokerOperation::CopyObject,
                                                            BrokerPurpose::OwnershipTransferCopy
                                                            | BrokerPurpose::MigrationCopy,
                                                        ) => {
                                                            exact
                                                                && matches!(
                                                                    destination,
                                                                    Some(dest)
                                                                        if dest.connection_id
                                                                            != fixture
                                                                                .connection_id
                                                                            && dest.serving_state
                                                                                != CloudServingState::LockedCloud
                                                                )
                                                        }
                                                        (
                                                            BrokerOperation::ListForReconciliation,
                                                            BrokerPurpose::Reconciliation,
                                                        ) => {
                                                            object
                                                                == ObjectRegistration::NotApplicable
                                                                && destination.is_none()
                                                        }
                                                        _ => false,
                                                    }
                                            }
                                        };
                                        let expected = latch_case == 0
                                            && owner_matches
                                            && object != ObjectRegistration::Unknown
                                            && shape_ok
                                            && branch_ok;
                                        let decision = authorize(&req, &latch);
                                        assert_eq!(
                                            is_permit(&decision),
                                            expected,
                                            "mode={mode:?} serving={serving_state:?} \
                                             operation={operation:?} purpose={purpose:?} \
                                             object={object:?} destination={destination:?} \
                                             owner_matches={owner_matches} latch_case={latch_case}"
                                        );
                                        if expected {
                                            permits += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(total, 2 * 3 * 5 * 8 * 12 * 6 * 2 * 4);
        assert!(permits > 0);
    }

    #[test]
    fn security_poc_latch_cycles_destroyed_never_permits() {
        // Chu trình hủy/lưu lại/hủy: trạng thái đã hủy chặn
        // mọi thao tác canonical của cả hai chế độ, mark_stored
        // xung đột không đổi trạng thái, hủy idempotent.
        let fixture = fixture();
        for mode in [BrokerMode::Normal, BrokerMode::DeleteOnly] {
            let (purpose, operation, serving_state) = match mode {
                BrokerMode::Normal => (
                    BrokerPurpose::Ticket(TicketOperation::Read),
                    BrokerOperation::ReadRange,
                    CloudServingState::Usable,
                ),
                BrokerMode::DeleteOnly => (
                    BrokerPurpose::BackgroundDeletion,
                    BrokerOperation::DeleteObject,
                    CloudServingState::LockedCloud,
                ),
            };
            let req = request(&fixture, mode, purpose, operation, serving_state);
            let mut latch = TokenMaterialLatch::new_destroyed(
                fixture.connection_id,
                MaterialKind::for_mode(mode),
            );
            assert_eq!(
                deny_reason(authorize(&req, &latch)),
                DenyReason::MaterialDestroyed
            );
            assert_eq!(latch.destroy(), DestroyOutcome::AlreadyDestroyed);
            assert_eq!(
                deny_reason(authorize(&req, &latch)),
                DenyReason::MaterialDestroyed
            );
            assert_eq!(latch.mark_stored(), Ok(MarkStoredOutcome::Stored));
            assert!(is_permit(&authorize(&req, &latch)));
            assert_eq!(latch.mark_stored(), Err(BrokerGuardError::MaterialConflict));
            assert_eq!(latch.state(), MaterialState::Stored);
            assert!(is_permit(&authorize(&req, &latch)));
            assert_eq!(latch.destroy(), DestroyOutcome::Destroyed);
            assert_eq!(
                deny_reason(authorize(&req, &latch)),
                DenyReason::MaterialDestroyed
            );
        }
    }

    #[test]
    fn security_poc_debug_oracle_redacted_all_reasons_and_decisions() {
        // Debug của Permit và Deny giống hệt nhau, mọi lý do
        // từ chối cùng một Debug/public_code, và không kiểu
        // nào lộ định danh qua Debug: log không thành oracle.
        let fixture = fixture();
        let req = request(
            &fixture,
            BrokerMode::Normal,
            BrokerPurpose::Ticket(TicketOperation::Read),
            BrokerOperation::ReadRange,
            CloudServingState::Usable,
        );
        let permit_decision = authorize(&req, &latch(&fixture, BrokerMode::Normal));
        let mut locked = request(
            &fixture,
            BrokerMode::Normal,
            BrokerPurpose::Ticket(TicketOperation::Read),
            BrokerOperation::ReadRange,
            CloudServingState::LockedCloud,
        );
        locked.destination = Some(CopyDestination {
            connection_id: CloudConnectionId::new(),
            serving_state: CloudServingState::Usable,
        });
        let deny_decision = authorize(&locked, &latch(&fixture, BrokerMode::Normal));
        assert_eq!(format!("{permit_decision:?}"), "BrokerDecision { .. }");
        assert_eq!(format!("{deny_decision:?}"), format!("{permit_decision:?}"));
        for reason in [
            DenyReason::OwnerMismatch,
            DenyReason::UnknownObject,
            DenyReason::MaterialMismatch,
            DenyReason::MaterialDestroyed,
            DenyReason::LockedCloud,
            DenyReason::PurposeOperationMismatch,
            DenyReason::ObjectMismatch,
            DenyReason::DestinationMissing,
            DenyReason::DestinationUnexpected,
            DenyReason::DestinationSameConnection,
            DenyReason::DestinationLocked,
        ] {
            assert_eq!(format!("{reason:?}"), "DenyReason { .. }");
            assert_eq!(reason.public_code(), "cloud.connection_not_available");
        }
        let connection_text = fixture.connection_id.to_string();
        let space_text = fixture.space_id.to_string();
        for debug in [
            format!("{req:?}"),
            format!("{:?}", req.object),
            format!("{:?}", locked.destination),
            format!("{:?}", latch(&fixture, BrokerMode::Normal)),
        ] {
            assert!(!debug.contains(&connection_text));
            assert!(!debug.contains(&space_text));
        }
        // Permit/hiệu ứng kiểm toán cũng che Debug dù mang
        // định danh bên trong.
        let BrokerDecision::Permit(permit) = permit_decision else {
            panic!("expected permit");
        };
        assert_eq!(format!("{permit:?}"), "BrokerPermit { .. }");
        let effect = permit.into_audit_effect();
        assert_eq!(format!("{effect:?}"), "BrokerEffect { .. }");
        assert!(!format!("{effect:?}").contains(&connection_text));
    }

    #[test]
    fn security_poc_permit_and_effect_bind_exact_request_fields() {
        // Permit và hiệu ứng kiểm toán mang đúng kết nối/
        // space/thao tác/mục đích của yêu cầu đã qua allowlist,
        // không tráo sang giá trị khác.
        let fixture = fixture();
        let decision = authorize(
            &request(
                &fixture,
                BrokerMode::DeleteOnly,
                BrokerPurpose::BackgroundDeletion,
                BrokerOperation::DeleteObject,
                CloudServingState::LockedCloud,
            ),
            &latch(&fixture, BrokerMode::DeleteOnly),
        );
        let BrokerDecision::Permit(permit) = decision else {
            panic!("expected permit");
        };
        assert_eq!(permit.connection_id(), fixture.connection_id);
        assert_eq!(permit.space_id(), fixture.space_id);
        assert_eq!(permit.operation(), BrokerOperation::DeleteObject);
        assert_eq!(permit.purpose(), BrokerPurpose::BackgroundDeletion);
        assert_eq!(
            permit.into_audit_effect(),
            BrokerEffect::AuditKeyUse {
                connection_id: fixture.connection_id,
                space_id: fixture.space_id,
                operation: BrokerOperation::DeleteObject,
                purpose: BrokerPurpose::BackgroundDeletion,
            }
        );
    }

    // --- QA độc lập: gắn kết permit mọi cặp Normal, vòng đời
    // chốt genesis cả hai loại vật liệu.

    #[test]
    fn qa_all_normal_allowlisted_permits_bind_operation_and_purpose() {
        let fixture = fixture();
        let latch = latch(&fixture, BrokerMode::Normal);
        for (operation, purpose) in [
            (
                BrokerOperation::ReadRange,
                BrokerPurpose::Ticket(TicketOperation::Read),
            ),
            (
                BrokerOperation::WriteObject,
                BrokerPurpose::Ticket(TicketOperation::Write),
            ),
            (
                BrokerOperation::WriteObject,
                BrokerPurpose::Ticket(TicketOperation::Overwrite),
            ),
            (
                BrokerOperation::DeleteObject,
                BrokerPurpose::Ticket(TicketOperation::Delete),
            ),
            (
                BrokerOperation::CopyObject,
                BrokerPurpose::OwnershipTransferCopy,
            ),
            (BrokerOperation::CopyObject, BrokerPurpose::MigrationCopy),
            (
                BrokerOperation::ListForReconciliation,
                BrokerPurpose::Reconciliation,
            ),
        ] {
            let mut req = request(
                &fixture,
                BrokerMode::Normal,
                purpose,
                operation,
                CloudServingState::Usable,
            );
            let BrokerDecision::Permit(permit) = authorize(&req, &latch) else {
                panic!("expected permit for {operation:?}/{purpose:?}");
            };
            // Sửa yêu cầu sau khi có permit không đổi permit đã
            // cấp: permit gắn exact sự thật lúc quyết định.
            req.space_id = SpaceId::new();
            req.operation = BrokerOperation::DeleteObject;
            req.purpose = BrokerPurpose::BackgroundDeletion;
            assert_eq!(permit.connection_id(), fixture.connection_id);
            assert_eq!(permit.space_id(), fixture.space_id);
            assert_eq!(permit.operation(), operation);
            assert_eq!(permit.purpose(), purpose);
            assert_eq!(
                permit.into_audit_effect(),
                BrokerEffect::AuditKeyUse {
                    connection_id: fixture.connection_id,
                    space_id: fixture.space_id,
                    operation,
                    purpose,
                }
            );
        }
    }

    #[test]
    fn qa_latch_genesis_and_lifecycle_both_kinds() {
        let fixture = fixture();
        for kind in [MaterialKind::ConnectionRefresh, MaterialKind::DeleteOnly] {
            // Genesis đang giữ: accessor đúng, mark_stored lại
            // là xung đột và không đổi trạng thái.
            let mut latch = TokenMaterialLatch::genesis_stored(fixture.connection_id, kind);
            assert_eq!(latch.connection_id(), fixture.connection_id);
            assert_eq!(latch.kind(), kind);
            assert_eq!(latch.state(), MaterialState::Stored);
            assert_eq!(latch.mark_stored(), Err(BrokerGuardError::MaterialConflict));
            assert_eq!(latch.state(), MaterialState::Stored);

            // Genesis đã hủy: destroy idempotent ngay từ đầu,
            // mark_stored vào được đúng một lần.
            let mut latch = TokenMaterialLatch::new_destroyed(fixture.connection_id, kind);
            assert_eq!(latch.connection_id(), fixture.connection_id);
            assert_eq!(latch.kind(), kind);
            assert_eq!(latch.state(), MaterialState::Destroyed);
            assert_eq!(latch.destroy(), DestroyOutcome::AlreadyDestroyed);
            assert_eq!(latch.mark_stored(), Ok(MarkStoredOutcome::Stored));
            assert_eq!(latch.destroy(), DestroyOutcome::Destroyed);
            assert_eq!(latch.state(), MaterialState::Destroyed);
        }
    }
}
