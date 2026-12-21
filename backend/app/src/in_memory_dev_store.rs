//! Kho dev trong bộ nhớ cho đúng hai slot domain: sổ khử trùng lặp thao
//! tác cấp tài khoản ([`AccountOperationLedger`]) và ô lời mời của space
//! ([`SpaceInviteSlot`]).
//!
//! # Giới hạn (đọc trước khi dùng)
//!
//! - **Dev-only, dữ liệu giả.** Mọi dữ liệu mất khi tiến trình restart,
//!   chỉ đúng trong **một tiến trình** (một [`Mutex`] nội bộ), không
//!   persistence, không chia sẻ giữa các instance, không secret/token.
//! - **Không phải bằng chứng** G1/production/AC nào, và **chưa nối vào
//!   binary/`main`**: `build_router` vẫn rỗng route nghiệp vụ, kho này
//!   chưa được khởi tạo ở đường chạy thật.
//! - Không endpoint/DTO/xác thực thật/generic trait: API là method cụ thể
//!   theo từng slot, lỗi trả [`StoreError`] nội bộ, không ánh xạ sang
//!   `ApiError`/HTTP ở đây (tầng gọi tương lai tự ánh xạ qua
//!   [`StoreError::public_code`]). Danh tính đích của mọi thao tác suy từ
//!   [`AuthenticatedScope`] (và khẳng định sở hữu space khi tạo ô lời
//!   mời), không nhận ID trần tầng gọi tự khai, để tài khoản đã xác thực
//!   không chiếm trước slot của tài khoản khác; giới hạn/residual của
//!   kỷ luật mint scope ở doc [`crate::auth_scope`].
//! - Không delete/evict: slot và mục sổ không bao giờ bị xóa để nhường
//!   chỗ; đầy trần là [`StoreError::CapacityFull`] fail-closed. (Phát
//!   hành lại lời mời thay lời mời hiện tại theo đúng ngữ nghĩa
//!   [`SpaceInviteSlot`] của domain; kho không giữ bản ghi lời mời đã bị
//!   thay.)
//!
//! # Mô hình đồng thời và CAS
//!
//! Mỗi slot giữ một `generation` rào (fence) của kho, **tách khỏi bản
//! ghi domain** (với sổ, tách cả khỏi `generation` nội bộ của
//! [`AccountOperationLedger`], vốn được giữ riêng làm hàng rào kỳ vọng
//! khi dựng lại). Mọi thao tác chạy trọn trong một critical section của
//! [`Mutex`]: lấy bản ghi ra (`take`) → dựng lại aggregate domain
//! (`rehydrate`/`from_record`) → gọi domain → ghi lại `to_record`. API
//! đồng bộ, không nhận closure của tầng gọi và không `await` khi đang
//! giữ khóa, nên không có mã lạ chạy dưới khóa.
//!
//! Thao tác ghi nhận `expected_generation` và so sánh với fence hiện tại
//! trong cùng critical section (CAS): lệch là
//! [`StoreError::CasConflict`] và domain không được gọi. Fence chỉ tăng
//! khi có thay đổi thật: ghi sổ `Applied`, phát hành lời mời thành
//! công, tiêu hao lời mời `Consumed`. `AlreadyApplied`, `Retry`, tra
//! cứu và mọi lỗi đều không tăng fence. Giao thức thử lại exact sau
//! xung đột CAS: đọc lại fence
//! ([`InMemoryDevStore::account_operation_ledger_generation`] /
//! [`InMemoryDevStore::invite_slot_generation`]) rồi trình lại; với sổ,
//! thử lại exact ở fence mới trả `AlreadyApplied`.
//!
//! Fence kế tiếp được tính bằng `checked_add` **trước** khi gọi domain:
//! tràn fence là poison slot (dưới đây), domain không bị gọi dở.
//!
//! Kho không tự mint khẳng định ghi sổ và không băm fingerprint: tầng
//! gọi trình [`VerifiedOperationRecordAssertion`] và
//! [`OperationIntentFingerprint`] đã tính sẵn, kho chỉ ủy quyền khử
//! trùng lặp/xung đột cho domain. Khẳng định bị tiêu hao theo giá trị
//! kể cả khi CAS lệch hay domain từ chối; thử lại phải mint khẳng định
//! mới ở tầng gọi.
//!
//! # Poison fail-closed
//!
//! Bản ghi lưu trong slot không dựng lại được (rehydrate lỗi) hoặc
//! aggregate sau thao tác vi phạm bất biến fence/`generation` kỳ vọng
//! thì slot bị **poison vĩnh viễn**: mọi thao tác sau trên slot đó trả
//! [`StoreError::Poisoned`], không tự hồi phục, không ghi đè. [`Mutex`]
//! bị poison (một thread panic khi giữ khóa) thì toàn kho trả
//! [`StoreError::Poisoned`]. Slot khác không bị ảnh hưởng bởi poison
//! của một slot vì bản ghi của chúng được dựng lại kiểm tra độc lập ở
//! mỗi lần dùng.
//!
//! Không `Default` cho giới hạn hay kho: trần phải tường minh và dương.
//!
//! ```compile_fail
//! use duovault_app::DevStoreLimits;
//! let _limits = DevStoreLimits::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! let _store = InMemoryDevStore::default();
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use duovault_domain::ids::{AccountId, InviteId, JoinAttemptId, SpaceId};
use duovault_domain::invite::{
    ConsumeOutcome, InviteDeadlineMode, InviteError, InviteRecord, JoinEligibility,
    SpaceInviteSlot, SpaceJoinContext, UnixSeconds,
};
use duovault_domain::operation_ledger::{
    AccountOperationLedger, AccountOperationLedgerEffect, AccountOperationLedgerError,
    AccountOperationLedgerOutcome, AccountOperationLedgerPolicy, AccountOperationLedgerRecord,
    ExpectedAccountOperationLedgerBinding, OperationFamily, OperationIntentFingerprint,
    OperationKind, OperationLookupOutcome, OperationTarget, VerifiedOperationRecordAssertion,
};
use duovault_domain::sensitive_action::SensitiveAction;
use uuid::Uuid;

use crate::auth_scope::{AuthenticatedScope, VerifiedSpaceOwnershipAssertion};

/// Trần số slot của kho dev, tầng gọi truyền tường minh. Mọi trần phải
/// dương và trần ô lời mời theo chủ không vượt trần ô lời mời toàn cục;
/// không `Default` để không có trần ngầm nào tự xuất hiện.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevStoreLimits {
    max_account_operation_ledgers: usize,
    max_invite_slots: usize,
    max_invite_slots_per_owner: usize,
}

impl DevStoreLimits {
    /// Dựng giới hạn từ ba trần tường minh: sổ cấp tài khoản, ô lời mời
    /// toàn cục, và ô lời mời tối đa cho một chủ space (chặn một tài
    /// khoản chiếm hết trần toàn cục).
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidLimits`] nếu bất kỳ trần nào bằng 0 hoặc
    /// `max_invite_slots_per_owner > max_invite_slots`.
    pub const fn new(
        max_account_operation_ledgers: usize,
        max_invite_slots: usize,
        max_invite_slots_per_owner: usize,
    ) -> Result<Self, StoreError> {
        if max_account_operation_ledgers == 0
            || max_invite_slots == 0
            || max_invite_slots_per_owner == 0
            || max_invite_slots_per_owner > max_invite_slots
        {
            return Err(StoreError::InvalidLimits);
        }
        Ok(Self {
            max_account_operation_ledgers,
            max_invite_slots,
            max_invite_slots_per_owner,
        })
    }

    #[must_use]
    pub const fn max_account_operation_ledgers(self) -> usize {
        self.max_account_operation_ledgers
    }

    #[must_use]
    pub const fn max_invite_slots(self) -> usize {
        self.max_invite_slots
    }

    #[must_use]
    pub const fn max_invite_slots_per_owner(self) -> usize {
        self.max_invite_slots_per_owner
    }
}

/// Lỗi nội bộ của kho dev. Không chứa định danh nào; `Debug`/`Display`
/// che toàn bộ chi tiết. Chỉ hai biến thể bọc lỗi domain
/// ([`StoreError::Ledger`], [`StoreError::Invite`]) mới có
/// [`StoreError::public_code`]; các biến thể còn lại là lỗi hạ tầng kho
/// nội bộ, không có mã công khai và không được ánh xạ thẳng ra API.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// Trần kho không hợp lệ (bằng 0).
    InvalidLimits,
    /// Slot không tồn tại.
    NotFound,
    /// Slot đã tồn tại; không ghi đè.
    AlreadyExists,
    /// Đã chạm trần số slot; không evict slot cũ.
    CapacityFull,
    /// `expected_generation` lệch fence hiện tại; domain không được gọi.
    CasConflict,
    /// Khẳng định sở hữu space không thuộc tài khoản của scope trình
    /// kèm; kiểm trước mutex/tồn tại/trần nên không lộ slot có tồn tại
    /// hay không, kể cả khi kho poison (không oracle).
    ScopeMismatch,
    /// Slot (hoặc toàn kho, khi mutex poison) đã poison vĩnh viễn.
    Poisoned,
    /// Lỗi domain của sổ khử trùng lặp.
    Ledger(AccountOperationLedgerError),
    /// Lỗi domain của lời mời.
    Invite(InviteError),
}

impl StoreError {
    /// Mã lỗi công khai của lỗi domain bên trong, `None` với lỗi hạ tầng
    /// kho. Đây là bề mặt duy nhất được phép đi tiếp ra ngoài; kho không
    /// tự dựng `ApiError`/HTTP.
    #[must_use]
    pub const fn public_code(self) -> Option<&'static str> {
        match self {
            Self::Ledger(error) => Some(error.public_code()),
            Self::Invite(error) => Some(error.public_code()),
            Self::InvalidLimits
            | Self::NotFound
            | Self::AlreadyExists
            | Self::CapacityFull
            | Self::CasConflict
            | Self::ScopeMismatch
            | Self::Poisoned => None,
        }
    }
}

impl StoreError {
    /// Nhãn che toàn bộ cho `Debug`/`Display`: không định danh, không
    /// lý do domain chi tiết. Một bảng duy nhất để hai bề mặt không lệch.
    const fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::InvalidLimits => ("StoreError::InvalidLimits", "invalid dev store limits"),
            Self::NotFound => ("StoreError::NotFound", "dev store slot not found"),
            Self::AlreadyExists => ("StoreError::AlreadyExists", "dev store slot already exists"),
            Self::CapacityFull => ("StoreError::CapacityFull", "dev store capacity full"),
            Self::CasConflict => ("StoreError::CasConflict", "dev store generation conflict"),
            Self::ScopeMismatch => ("StoreError::ScopeMismatch", "dev store scope mismatch"),
            Self::Poisoned => ("StoreError::Poisoned", "dev store poisoned"),
            Self::Ledger(_) => ("StoreError::Ledger(..)", "operation ledger not available"),
            Self::Invite(_) => ("StoreError::Invite(..)", "invite not available"),
        }
    }
}

impl fmt::Debug for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.labels().0)
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.labels().1)
    }
}

impl std::error::Error for StoreError {}

/// Trạng thái bản ghi trong một slot, dùng chung cho cả hai slot.
/// Ý nghĩa `Active(None)` khác nhau theo slot: với sổ chỉ là trạng thái
/// thoáng qua khi bản ghi đã `take` ra trong critical section (quan sát
/// thấy ở đầu thao tác là vi phạm bất biến, poison slot); với ô lời mời
/// còn là ô rỗng hợp lệ chưa phát hành.
enum SlotState<T> {
    Active(Option<T>),
    Poisoned,
}

impl<T> SlotState<T> {
    /// Lỗi khi tạo slot đã tồn tại: slot đã poison trả
    /// [`StoreError::Poisoned`] trước [`StoreError::AlreadyExists`].
    const fn existing_error(&self) -> StoreError {
        match self {
            Self::Poisoned => StoreError::Poisoned,
            Self::Active(_) => StoreError::AlreadyExists,
        }
    }

    /// Fence hiện tại nếu slot còn active, lỗi poison nếu đã poison.
    const fn fence_if_active(&self, fence: u64) -> Result<u64, StoreError> {
        match self {
            Self::Active(_) => Ok(fence),
            Self::Poisoned => Err(StoreError::Poisoned),
        }
    }

    /// Lấy bản ghi ra trong critical section; slot đã poison là lỗi.
    fn take_record(&mut self) -> Result<Option<T>, StoreError> {
        match self {
            Self::Poisoned => Err(StoreError::Poisoned),
            Self::Active(record) => Ok(record.take()),
        }
    }
}

type LedgerSlotState = SlotState<AccountOperationLedgerRecord>;

struct LedgerSlot {
    /// Fence CAS của kho, tách khỏi bản ghi và `generation` domain.
    fence: u64,
    /// Hàng rào kỳ vọng độc lập khi dựng lại: chính sách và
    /// `generation` domain kỳ vọng, giữ tách khỏi bản ghi để bản ghi
    /// hỏng không tự làm hàng rào của chính nó.
    policy: AccountOperationLedgerPolicy,
    domain_generation: u64,
    state: LedgerSlotState,
}

type InviteSlotState = SlotState<InviteRecord>;

struct InviteSlot {
    /// Fence CAS của kho, tách khỏi bản ghi lời mời.
    fence: u64,
    /// Chủ space kỳ vọng, giữ tách khỏi bản ghi để dựng lại đối chiếu.
    owner_id: AccountId,
    state: InviteSlotState,
}

#[derive(Default)]
struct Inner {
    ledgers: HashMap<AccountId, LedgerSlot>,
    invites: HashMap<SpaceId, InviteSlot>,
}

/// Kho dev trong bộ nhớ: xem giới hạn ở doc module. `Debug` che toàn bộ.
pub struct InMemoryDevStore {
    limits: DevStoreLimits,
    inner: Mutex<Inner>,
}

impl fmt::Debug for InMemoryDevStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InMemoryDevStore(..)")
    }
}

impl InMemoryDevStore {
    /// Dựng kho rỗng với trần tường minh đã qua kiểm tra dương.
    #[must_use]
    pub fn new(limits: DevStoreLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(Inner::default()),
        }
    }

    #[must_use]
    pub const fn limits(&self) -> DevStoreLimits {
        self.limits
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>, StoreError> {
        // Mutex poison: fail-closed toàn kho, không lấy lại dữ liệu.
        self.inner.lock().map_err(|_| StoreError::Poisoned)
    }

    // --- Slot sổ khử trùng lặp cấp tài khoản ---

    /// Tạo slot sổ với mục genesis tạo tài khoản (ủy quyền
    /// [`AccountOperationLedger::create_genesis`]), fence khởi đầu 1,
    /// khóa slot là tài khoản của `scope` (tối đa một slot/tài khoản
    /// theo cấu trúc; không tạo được slot cho tài khoản khác). Trả
    /// `(fence, hiệu ứng genesis)` để tầng gọi tiêu thụ hiệu ứng tại
    /// chỗ như domain yêu cầu. Thứ tự kiểm: slot đã tồn tại (slot đã
    /// poison trả [`StoreError::Poisoned`] trước
    /// [`StoreError::AlreadyExists`], không ghi đè), trần kho, rồi
    /// domain; lỗi domain không tạo slot.
    ///
    /// # Errors
    ///
    /// [`StoreError::AlreadyExists`], [`StoreError::CapacityFull`],
    /// [`StoreError::Ledger`] (chính sách/UUID/fingerprint genesis hỏng),
    /// [`StoreError::Poisoned`] khi slot đã poison hoặc mutex poison.
    pub fn insert_account_operation_ledger_genesis(
        &self,
        scope: &AuthenticatedScope,
        policy: AccountOperationLedgerPolicy,
        operation_uuid: Uuid,
        fingerprint: OperationIntentFingerprint,
        now: UnixSeconds,
    ) -> Result<(u64, AccountOperationLedgerEffect), StoreError> {
        let account_id = scope.account_id();
        let mut inner = self.lock()?;
        if let Some(slot) = inner.ledgers.get(&account_id) {
            // Slot đã poison: Poisoned trước AlreadyExists, không ghi đè.
            return Err(slot.state.existing_error());
        }
        if inner.ledgers.len() >= self.limits.max_account_operation_ledgers {
            return Err(StoreError::CapacityFull);
        }
        let (ledger, effect) = AccountOperationLedger::create_genesis(
            account_id,
            policy,
            operation_uuid,
            fingerprint,
            now,
        )
        .map_err(StoreError::Ledger)?;
        let slot = LedgerSlot {
            fence: 1,
            policy: ledger.policy(),
            domain_generation: ledger.generation(),
            state: LedgerSlotState::Active(Some(ledger.to_record())),
        };
        inner.ledgers.insert(account_id, slot);
        Ok((1, effect))
    }

    /// Đọc fence hiện tại của slot sổ của tài khoản `scope` (bước đọc
    /// lại trong giao thức thử lại sau [`StoreError::CasConflict`]).
    /// Không dựng lại bản ghi; tài khoản khác không đọc được fence này.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], [`StoreError::Poisoned`].
    pub fn account_operation_ledger_generation(
        &self,
        scope: &AuthenticatedScope,
    ) -> Result<u64, StoreError> {
        let inner = self.lock()?;
        let slot = inner
            .ledgers
            .get(&scope.account_id())
            .ok_or(StoreError::NotFound)?;
        slot.state.fence_if_active(slot.fence)
    }

    /// Tra cứu thuần một thao tác trong sổ của tài khoản `scope` (ủy
    /// quyền [`AccountOperationLedger::lookup`]): không CAS, không tăng
    /// fence. Trả kèm fence hiện tại để tầng gọi ghi tiếp bằng CAS nếu
    /// `Unseen`. Chỉ gọi sau xác thực thật + `require_fresh` phía tầng
    /// gọi như doc domain/module yêu cầu; kho dev không tự xác thực.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], [`StoreError::Poisoned`] (kể cả khi bản
    /// ghi không dựng lại được: slot poison vĩnh viễn).
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_account_operation(
        &self,
        scope: &AuthenticatedScope,
        operation_uuid: Uuid,
        family: OperationFamily,
        kind: OperationKind,
        target: OperationTarget,
        fingerprint: OperationIntentFingerprint,
        sensitive_action: Option<SensitiveAction>,
    ) -> Result<(u64, OperationLookupOutcome), StoreError> {
        let account_id = scope.account_id();
        let mut inner = self.lock()?;
        let slot = inner
            .ledgers
            .get_mut(&account_id)
            .ok_or(StoreError::NotFound)?;
        let ledger = take_ledger(slot, account_id)?;
        let outcome = ledger.lookup(
            operation_uuid,
            family,
            kind,
            target,
            fingerprint,
            sensitive_action,
        );
        restore_ledger(slot, &ledger, false)?;
        Ok((slot.fence, outcome))
    }

    /// Ghi một thao tác vào sổ của tài khoản `scope` bằng CAS trên fence
    /// (ủy quyền [`AccountOperationLedger::record`], khử trùng lặp do
    /// domain quyết). Khẳng định mint cho tài khoản khác bị domain từ
    /// chối như cũ (kho không pre-check thêm). Fence chỉ tăng khi
    /// `Applied`; `AlreadyApplied` và lỗi domain giữ nguyên fence.
    /// Khẳng định bị tiêu hao kể cả khi CAS lệch. Trả `(fence sau thao
    /// tác, kết cục domain)`.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], [`StoreError::CasConflict`],
    /// [`StoreError::Ledger`], [`StoreError::Poisoned`].
    pub fn record_account_operation(
        &self,
        scope: &AuthenticatedScope,
        expected_generation: u64,
        assertion: VerifiedOperationRecordAssertion,
        now: UnixSeconds,
    ) -> Result<(u64, AccountOperationLedgerOutcome), StoreError> {
        let account_id = scope.account_id();
        let mut inner = self.lock()?;
        let slot = inner
            .ledgers
            .get_mut(&account_id)
            .ok_or(StoreError::NotFound)?;
        // checked_add trước domain: tràn fence thì poison, không gọi
        // domain dở rồi mới phát hiện không tăng fence được.
        let next_fence = cas_next_fence(slot.fence, &mut slot.state, expected_generation)?;
        let mut ledger = take_ledger(slot, account_id)?;
        let result = ledger.record(assertion, now);
        let applied = matches!(result, Ok(AccountOperationLedgerOutcome::Applied { .. }));
        restore_ledger(slot, &ledger, applied)?;
        if applied {
            slot.fence = next_fence;
        }
        match result {
            Ok(outcome) => Ok((slot.fence, outcome)),
            Err(error) => Err(StoreError::Ledger(error)),
        }
    }

    // --- Slot ô lời mời của space ---

    /// Tạo ô lời mời rỗng cho space trong `assertion`, fence khởi đầu
    /// 0; space/chủ suy từ khẳng định sở hữu phía server, không nhận ID
    /// trần. Thứ tự kiểm cố định, vô điều kiện: (a) chủ trong khẳng
    /// định khác tài khoản `scope` là [`StoreError::ScopeMismatch`],
    /// kiểm **trước khi lấy mutex** nên thắng cả mutex poison, kiểm
    /// tồn tại và trần (không oracle: lỗi giống hệt dù ô đã có hay
    /// chưa, kho có poison hay không, khẳng định vẫn bị tiêu hao);
    /// (b) ô đã có (ô đã poison trả
    /// [`StoreError::Poisoned`] trước [`StoreError::AlreadyExists`],
    /// không ghi đè); (c) trần ô theo chủ; (d) trần toàn cục. Ô poison
    /// tính vào cả hai trần, không evict khi đầy trần.
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeMismatch`], [`StoreError::AlreadyExists`],
    /// [`StoreError::CapacityFull`], [`StoreError::Poisoned`] khi ô đã
    /// poison hoặc mutex poison.
    pub fn insert_invite_slot(
        &self,
        scope: &AuthenticatedScope,
        assertion: VerifiedSpaceOwnershipAssertion,
    ) -> Result<u64, StoreError> {
        let space_id = assertion.space_id();
        let owner_id = assertion.owner_account_id();
        // ScopeMismatch trước mutex: thứ tự cố định vô điều kiện, lỗi
        // không phụ thuộc trạng thái kho (kể cả mutex poison).
        if owner_id != scope.account_id() {
            return Err(StoreError::ScopeMismatch);
        }
        let mut inner = self.lock()?;
        if let Some(slot) = inner.invites.get(&space_id) {
            // Ô đã poison: Poisoned trước AlreadyExists, không ghi đè.
            return Err(slot.state.existing_error());
        }
        let owned_slots = inner
            .invites
            .values()
            .filter(|slot| slot.owner_id == owner_id)
            .count();
        if owned_slots >= self.limits.max_invite_slots_per_owner {
            return Err(StoreError::CapacityFull);
        }
        if inner.invites.len() >= self.limits.max_invite_slots {
            return Err(StoreError::CapacityFull);
        }
        inner.invites.insert(
            space_id,
            InviteSlot {
                fence: 0,
                owner_id,
                state: InviteSlotState::Active(None),
            },
        );
        Ok(0)
    }

    /// Đọc fence hiện tại của ô lời mời của `space_id` cho một `scope`
    /// đã xác thực. Không dựng lại bản ghi, không kiểm chủ: tồn
    /// tại/fence của space lộ cho mọi scope đã xác thực là residual đã
    /// ghi ở doc [`crate::auth_scope`] (endpoint ánh xạ generic +
    /// rate-limit).
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], [`StoreError::Poisoned`].
    pub fn invite_slot_generation(
        &self,
        _scope: &AuthenticatedScope,
        space_id: SpaceId,
    ) -> Result<u64, StoreError> {
        let inner = self.lock()?;
        let slot = inner.invites.get(&space_id).ok_or(StoreError::NotFound)?;
        slot.state.fence_if_active(slot.fence)
    }

    /// Phát hành lời mời mới trong ô bằng CAS trên fence, actor là tài
    /// khoản `scope` (ủy quyền [`SpaceInviteSlot::issue_new`], domain
    /// từ chối actor không phải chủ; lời mời cũ còn hiệu lực bị thay
    /// theo ngữ nghĩa domain, trả ID của nó nếu vừa bị thay). Thành
    /// công là thay đổi thật nên fence tăng 1; lỗi giữ nguyên fence.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], [`StoreError::CasConflict`],
    /// [`StoreError::Invite`], [`StoreError::Poisoned`].
    #[allow(clippy::too_many_arguments)]
    pub fn issue_invite(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        expected_generation: u64,
        invite_id: InviteId,
        created_at: UnixSeconds,
        deadline_mode: InviteDeadlineMode,
        context: SpaceJoinContext,
        now: UnixSeconds,
    ) -> Result<(u64, Option<InviteId>), StoreError> {
        let mut inner = self.lock()?;
        let slot = inner
            .invites
            .get_mut(&space_id)
            .ok_or(StoreError::NotFound)?;
        let next_fence = cas_next_fence(slot.fence, &mut slot.state, expected_generation)?;
        let mut invite_slot = take_invite_slot(slot, space_id)?;
        let result = invite_slot.issue_new(
            scope.account_id(),
            invite_id,
            created_at,
            deadline_mode,
            context,
            now,
        );
        restore_invite_slot(slot, &invite_slot);
        match result {
            Ok(superseded) => {
                slot.fence = next_fence;
                Ok((slot.fence, superseded))
            }
            Err(error) => Err(StoreError::Invite(error)),
        }
    }

    /// Tiêu hao lời mời hiện tại bằng CAS trên fence, người nhận là tài
    /// khoản `scope`, nguyên tử trong cùng critical section với việc
    /// dựng lại/ghi lại bản ghi (ủy quyền
    /// [`SpaceInviteSlot::consume_current`]). Fence chỉ tăng khi
    /// `Consumed` thật; `Retry` và lỗi (kể cả `JoinLimitReached`,
    /// không tiêu hao lời mời) giữ nguyên fence. Bind token lời mời +
    /// eligibility thật là residual phía endpoint (doc
    /// [`crate::auth_scope`]).
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], [`StoreError::CasConflict`],
    /// [`StoreError::Invite`], [`StoreError::Poisoned`].
    #[allow(clippy::too_many_arguments)]
    pub fn consume_invite(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        expected_generation: u64,
        attempt: JoinAttemptId,
        eligibility: JoinEligibility,
        context: SpaceJoinContext,
        now: UnixSeconds,
    ) -> Result<(u64, ConsumeOutcome), StoreError> {
        let mut inner = self.lock()?;
        let slot = inner
            .invites
            .get_mut(&space_id)
            .ok_or(StoreError::NotFound)?;
        let next_fence = cas_next_fence(slot.fence, &mut slot.state, expected_generation)?;
        let mut invite_slot = take_invite_slot(slot, space_id)?;
        let result =
            invite_slot.consume_current(scope.account_id(), attempt, eligibility, context, now);
        restore_invite_slot(slot, &invite_slot);
        match result {
            Ok(outcome @ ConsumeOutcome::Consumed) => {
                slot.fence = next_fence;
                Ok((slot.fence, outcome))
            }
            Ok(outcome @ ConsumeOutcome::Retry { .. }) => Ok((slot.fence, outcome)),
            Err(error) => Err(StoreError::Invite(error)),
        }
    }
}

/// Lấy bản ghi sổ ra khỏi slot và dựng lại aggregate đối chiếu hàng rào
/// kỳ vọng giữ tách trong slot. Bản ghi hỏng/không dựng lại được thì
/// poison slot vĩnh viễn và trả [`StoreError::Poisoned`] (hỏng toàn vẹn
/// kho, không phải lỗi domain của tầng gọi nên không có `public_code`).
fn take_ledger(
    slot: &mut LedgerSlot,
    account_id: AccountId,
) -> Result<AccountOperationLedger, StoreError> {
    let record = slot.state.take_record()?;
    let Some(record) = record else {
        // Active(None) ngoài critical section là vi phạm bất biến.
        slot.state = LedgerSlotState::Poisoned;
        return Err(StoreError::Poisoned);
    };
    let expected = ExpectedAccountOperationLedgerBinding {
        account_id,
        policy: slot.policy,
        generation: slot.domain_generation,
    };
    match AccountOperationLedger::rehydrate(record, expected) {
        Ok(ledger) => Ok(ledger),
        Err(_) => {
            slot.state = LedgerSlotState::Poisoned;
            Err(StoreError::Poisoned)
        }
    }
}

/// Ghi lại bản ghi sổ sau thao tác và kiểm bất biến `generation` domain:
/// `Applied` phải tăng đúng 1, còn lại giữ nguyên. Lệch là vi phạm bất
/// biến nội bộ: poison slot, không tin bản ghi nữa.
fn restore_ledger(
    slot: &mut LedgerSlot,
    ledger: &AccountOperationLedger,
    applied: bool,
) -> Result<(), StoreError> {
    let expected_generation = if applied {
        slot.domain_generation.checked_add(1)
    } else {
        Some(slot.domain_generation)
    };
    if expected_generation != Some(ledger.generation()) || ledger.policy() != slot.policy {
        slot.state = LedgerSlotState::Poisoned;
        return Err(StoreError::Poisoned);
    }
    slot.domain_generation = ledger.generation();
    slot.state = LedgerSlotState::Active(Some(ledger.to_record()));
    Ok(())
}

/// Kiểm CAS + `checked_add` fence trước khi gọi domain, dùng chung cho
/// cả hai slot. Thứ tự: đã poison, lệch fence, rồi tràn fence (poison
/// slot, domain không được gọi).
fn cas_next_fence<T>(
    fence: u64,
    state: &mut SlotState<T>,
    expected_generation: u64,
) -> Result<u64, StoreError> {
    if matches!(state, SlotState::Poisoned) {
        return Err(StoreError::Poisoned);
    }
    if fence != expected_generation {
        return Err(StoreError::CasConflict);
    }
    match fence.checked_add(1) {
        Some(next) => Ok(next),
        None => {
            *state = SlotState::Poisoned;
            Err(StoreError::Poisoned)
        }
    }
}

/// Lấy bản ghi lời mời ra khỏi slot và dựng lại ô đối chiếu space/chủ
/// giữ tách trong slot. Hỏng thì poison slot vĩnh viễn.
fn take_invite_slot(
    slot: &mut InviteSlot,
    space_id: SpaceId,
) -> Result<SpaceInviteSlot, StoreError> {
    let record = slot.state.take_record()?;
    match SpaceInviteSlot::from_record(space_id, slot.owner_id, record) {
        Ok(invite_slot) => Ok(invite_slot),
        Err(_) => {
            slot.state = InviteSlotState::Poisoned;
            Err(StoreError::Poisoned)
        }
    }
}

/// Ghi lại bản ghi lời mời hiện tại (nếu có) sau thao tác.
fn restore_invite_slot(slot: &mut InviteSlot, invite_slot: &SpaceInviteSlot) {
    slot.state = InviteSlotState::Active(invite_slot.current().map(|invite| invite.to_record()));
}

#[cfg(test)]
impl InMemoryDevStore {
    /// Chỉ cho test: làm lệch `generation` trong bản ghi sổ để lần dựng
    /// lại kế tiếp thất bại đối chiếu hàng rào kỳ vọng.
    fn corrupt_ledger_record_for_test(&self, account_id: AccountId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.ledgers.get_mut(&account_id).unwrap();
        if let LedgerSlotState::Active(Some(record)) = &mut slot.state {
            record.generation += 1;
        } else {
            panic!("expected active ledger record");
        }
    }

    /// Chỉ cho test: làm hỏng hạn lời mời trong bản ghi để dựng lại
    /// thất bại.
    fn corrupt_invite_record_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.invites.get_mut(&space_id).unwrap();
        if let InviteSlotState::Active(Some(record)) = &mut slot.state {
            record.expires_at = record.created_at;
        } else {
            panic!("expected active invite record");
        }
    }

    /// Chỉ cho test: đặt fence sổ tới giá trị biên.
    fn set_ledger_fence_for_test(&self, account_id: AccountId, fence: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.ledgers.get_mut(&account_id).unwrap().fence = fence;
    }

    /// Chỉ cho test: đặt fence ô lời mời tới giá trị biên.
    fn set_invite_fence_for_test(&self, space_id: SpaceId, fence: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.invites.get_mut(&space_id).unwrap().fence = fence;
    }

    /// Chỉ cho test: panic khi đang giữ mutex để poison toàn kho.
    fn poison_mutex_for_test(&self) {
        let _guard = self.inner.lock().unwrap();
        panic!("poison mutex for test");
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::{Arc, Barrier};

    use duovault_domain::ids::DeviceId;
    use duovault_domain::invite::JoinOutcome;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerEffect, OperationLookupOutcome, OperationRecordedOutcome,
        SpaceCreationOperationKind, SpaceCreationRecordedOutcome,
    };
    use duovault_domain::status::SpaceStatus;

    use super::*;
    use crate::auth_scope::AuthSessionId;

    const T0: UnixSeconds = UnixSeconds::new(1_700_000_000);

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0.get() + offset_secs)
    }

    fn store() -> InMemoryDevStore {
        InMemoryDevStore::new(DevStoreLimits::new(4, 4, 4).unwrap())
    }

    /// Mint scope fixture cho một tài khoản (test đóng vai endpoint đã
    /// xác thực thật; thiết bị/phiên giả, mốc xác thực `T0`).
    fn scope(account_id: AccountId) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            account_id,
            DeviceId::new(),
            AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap(),
            T0,
        )
    }

    /// Mint khẳng định sở hữu fixture (test đóng vai giao dịch tạo
    /// space/xác minh chủ phía server).
    fn ownership(
        space_id: SpaceId,
        owner_account_id: AccountId,
    ) -> VerifiedSpaceOwnershipAssertion {
        VerifiedSpaceOwnershipAssertion::from_server_verification(space_id, owner_account_id)
    }

    /// Tạo ô lời mời với scope + khẳng định cùng một chủ, cho các test
    /// cũ dùng chủ tươi không cần giữ lại ID.
    fn insert_invite_slot_as_owner(
        store: &InMemoryDevStore,
        space_id: SpaceId,
        owner_id: AccountId,
    ) -> Result<u64, StoreError> {
        store.insert_invite_slot(&scope(owner_id), ownership(space_id, owner_id))
    }

    fn fingerprint(byte: u8) -> OperationIntentFingerprint {
        OperationIntentFingerprint::from_bytes([byte; 32])
    }

    fn policy(max_tracked_entries: u64) -> AccountOperationLedgerPolicy {
        AccountOperationLedgerPolicy {
            max_tracked_entries,
        }
    }

    /// Genesis một sổ, trả fence khởi đầu.
    fn genesis(
        store: &InMemoryDevStore,
        account_id: AccountId,
        max_tracked_entries: u64,
    ) -> (u64, Uuid) {
        let genesis_uuid = Uuid::new_v4();
        let (fence, effect) = store
            .insert_account_operation_ledger_genesis(
                &scope(account_id),
                policy(max_tracked_entries),
                genesis_uuid,
                fingerprint(1),
                T0,
            )
            .unwrap();
        assert_eq!(
            effect,
            AccountOperationLedgerEffect::OperationRecorded { sequence: 1 }
        );
        (fence, genesis_uuid)
    }

    /// Khẳng định ghi một thao tác tạo space (fixture giả phía tầng gọi
    /// test; kho không tự mint khẳng định/băm fingerprint).
    fn space_creation_assertion(
        account_id: AccountId,
        operation_uuid: Uuid,
        space_id: SpaceId,
        fingerprint_byte: u8,
    ) -> VerifiedOperationRecordAssertion {
        VerifiedOperationRecordAssertion::from_server_verification(
            account_id,
            operation_uuid,
            OperationFamily::SpaceCreation,
            OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
            OperationTarget::Space(space_id),
            None,
            fingerprint(fingerprint_byte),
            OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created),
            None,
        )
    }

    fn lookup_space_creation(
        store: &InMemoryDevStore,
        account_id: AccountId,
        operation_uuid: Uuid,
        space_id: SpaceId,
        fingerprint_byte: u8,
    ) -> (u64, OperationLookupOutcome) {
        store
            .lookup_account_operation(
                &scope(account_id),
                operation_uuid,
                OperationFamily::SpaceCreation,
                OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                OperationTarget::Space(space_id),
                fingerprint(fingerprint_byte),
                None,
            )
            .unwrap()
    }

    fn applied_sequence(outcome: &AccountOperationLedgerOutcome) -> u64 {
        match outcome {
            AccountOperationLedgerOutcome::Applied { effects } => match effects.as_slice() {
                [AccountOperationLedgerEffect::OperationRecorded { sequence }] => *sequence,
                other => panic!("expected one OperationRecorded effect, got {other:?}"),
            },
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    fn invitable() -> SpaceJoinContext {
        SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        }
    }

    /// Tạo ô + phát hành lời mời, trả fence sau phát hành.
    fn issued_invite(store: &InMemoryDevStore, space_id: SpaceId, owner_id: AccountId) -> u64 {
        assert_eq!(
            store
                .insert_invite_slot(&scope(owner_id), ownership(space_id, owner_id))
                .unwrap(),
            0
        );
        let (fence, superseded) = store
            .issue_invite(
                &scope(owner_id),
                space_id,
                0,
                InviteId::new(),
                T0,
                InviteDeadlineMode::FromJoin,
                invitable(),
                T0,
            )
            .unwrap();
        assert_eq!(superseded, None);
        fence
    }

    // Nhóm 1: genesis + trùng slot.
    #[test]
    fn genesis_and_duplicate_insert() {
        let store = store();
        let account_id = AccountId::new();
        let (fence, genesis_uuid) = genesis(&store, account_id, 10);
        assert_eq!(fence, 1);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            1
        );

        // Trùng slot: AlreadyExists, không ghi đè, fence giữ nguyên.
        let duplicate = store.insert_account_operation_ledger_genesis(
            &scope(account_id),
            policy(10),
            Uuid::new_v4(),
            fingerprint(2),
            T0,
        );
        assert_eq!(duplicate.unwrap_err(), StoreError::AlreadyExists);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            1
        );

        // Genesis tra cứu exact là ExactRetry sequence 1.
        let (fence, outcome) = store
            .lookup_account_operation(
                &scope(account_id),
                genesis_uuid,
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(
                    duovault_domain::operation_ledger::AccountCreationOperationKind::Create,
                ),
                OperationTarget::Account(account_id),
                fingerprint(1),
                None,
            )
            .unwrap();
        assert_eq!(fence, 1);
        match outcome {
            OperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.sequence(), 1);
                assert_eq!(summary.operation_uuid(), genesis_uuid);
            }
            other => panic!("expected ExactRetry, got {other:?}"),
        }

        // Genesis hỏng phía domain không tạo slot; sửa rồi tạo lại được.
        let other_account = AccountId::new();
        let bad = store.insert_account_operation_ledger_genesis(
            &scope(other_account),
            policy(10),
            Uuid::new_v4(),
            fingerprint(0),
            T0,
        );
        assert_eq!(
            bad.unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::InvalidFingerprint)
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(other_account))
                .unwrap_err(),
            StoreError::NotFound
        );
        genesis(&store, other_account, 10);
    }

    // Nhóm 2: ghi + tra cứu.
    #[test]
    fn record_and_lookup() {
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();

        // Chưa ghi: Unseen, fence không đổi vì tra cứu.
        let (lookup_fence, outcome) =
            lookup_space_creation(&store, account_id, operation_uuid, space_id, 7);
        assert_eq!(lookup_fence, fence);
        assert_eq!(outcome, OperationLookupOutcome::Unseen);

        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(fence, 2);
        assert_eq!(applied_sequence(&outcome), 2);

        // Đã ghi exact: ExactRetry kèm tóm tắt, fence vẫn 2.
        let (lookup_fence, outcome) =
            lookup_space_creation(&store, account_id, operation_uuid, space_id, 7);
        assert_eq!(lookup_fence, 2);
        match outcome {
            OperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.sequence(), 2);
                assert_eq!(summary.operation_uuid(), operation_uuid);
                assert_eq!(summary.recorded_at(), at(1));
            }
            other => panic!("expected ExactRetry, got {other:?}"),
        }
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            2
        );
    }

    // Nhóm 3: AlreadyApplied exact không tăng fence.
    #[test]
    fn already_applied_exact_retry_keeps_fence() {
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();

        // Ghi lại exact ở fence hiện tại: AlreadyApplied, fence nguyên.
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert_eq!(outcome, AccountOperationLedgerOutcome::AlreadyApplied);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            fence
        );
    }

    // Nhóm 4: A-B-A xung đột (UUID cũ trình lại cho đích khác).
    #[test]
    fn aba_reuse_conflicts_and_keeps_fence() {
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let uuid_a = Uuid::new_v4();
        let space_a = SpaceId::new();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, uuid_a, space_a, 7),
                at(1),
            )
            .unwrap();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
                at(2),
            )
            .unwrap();

        // A lại với đích/fingerprint khác: xung đột domain, fence nguyên.
        let conflict = store.record_account_operation(
            &scope(account_id),
            fence,
            space_creation_assertion(account_id, uuid_a, SpaceId::new(), 9),
            at(3),
        );
        assert_eq!(
            conflict.unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::OperationConflict)
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            fence
        );
        let (_, outcome) = lookup_space_creation(&store, account_id, uuid_a, SpaceId::new(), 9);
        assert_eq!(outcome, OperationLookupOutcome::Conflict);
        // Exact A vẫn ExactRetry: xung đột không phá mục đã ghi.
        let (_, outcome) = lookup_space_creation(&store, account_id, uuid_a, space_a, 7);
        assert!(matches!(outcome, OperationLookupOutcome::ExactRetry(_)));
    }

    // Nhóm 5: CAS lệch + giao thức thử lại exact.
    #[test]
    fn cas_mismatch_and_exact_retry_protocol() {
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(fence, 2);

        // Thử lại exact với fence cũ (1): CasConflict, domain không gọi.
        let stale = store.record_account_operation(
            &scope(account_id),
            1,
            space_creation_assertion(account_id, operation_uuid, space_id, 7),
            at(2),
        );
        assert_eq!(stale.unwrap_err(), StoreError::CasConflict);
        // Fence tương lai cũng lệch.
        let future = store.record_account_operation(
            &scope(account_id),
            99,
            space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
            at(2),
        );
        assert_eq!(future.unwrap_err(), StoreError::CasConflict);

        // Đọc lại fence rồi thử lại exact: AlreadyApplied, không tăng.
        let current = store
            .account_operation_ledger_generation(&scope(account_id))
            .unwrap();
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                current,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, current);
        assert_eq!(outcome, AccountOperationLedgerOutcome::AlreadyApplied);
    }

    // Nhóm 6: LedgerFull với fixture trần nhỏ.
    #[test]
    fn ledger_full_small_fixture() {
        let store = store();
        let account_id = AccountId::new();
        // Trần 2 mục: genesis + đúng một ghi nữa là đầy.
        let (fence, _) = genesis(&store, account_id, 2);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();

        let full = store.record_account_operation(
            &scope(account_id),
            fence,
            space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
            at(2),
        );
        assert_eq!(
            full.unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::LedgerFull)
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            fence
        );

        // Đầy vẫn thử lại exact được: AlreadyApplied, không tăng fence.
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert_eq!(outcome, AccountOperationLedgerOutcome::AlreadyApplied);
    }

    // Nhóm 7a: đồng thời cùng UUID, cùng fence: đúng một Applied.
    #[test]
    fn concurrent_same_uuid_one_applied_rest_cas_conflict() {
        let store = Arc::new(store());
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 100);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();
        let barrier = Arc::new(Barrier::new(8));

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    store.record_account_operation(
                        &scope(account_id),
                        fence,
                        space_creation_assertion(account_id, operation_uuid, space_id, 7),
                        at(1),
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let applied = results
            .iter()
            .filter(|r| matches!(r, Ok((_, AccountOperationLedgerOutcome::Applied { .. }))))
            .count();
        let conflicts = results
            .iter()
            .filter(|r| matches!(r, Err(StoreError::CasConflict)))
            .count();
        assert_eq!(applied, 1);
        assert_eq!(conflicts, 7);

        // Sau đó thử lại exact ở fence mới: AlreadyApplied.
        let current = store
            .account_operation_ledger_generation(&scope(account_id))
            .unwrap();
        assert_eq!(current, fence + 1);
        let (_, outcome) = store
            .record_account_operation(
                &scope(account_id),
                current,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(outcome, AccountOperationLedgerOutcome::AlreadyApplied);
    }

    // Nhóm 7b: đồng thời UUID khác nhau: một Applied, còn lại thử lại
    // theo giao thức đọc fence, sequence không trùng.
    #[test]
    fn concurrent_distinct_uuids_retry_without_duplicate_sequences() {
        let store = Arc::new(store());
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 100);
        let barrier = Arc::new(Barrier::new(8));
        let operations: Vec<(Uuid, SpaceId)> =
            (0..8).map(|_| (Uuid::new_v4(), SpaceId::new())).collect();

        let handles: Vec<_> = operations
            .iter()
            .map(|&(operation_uuid, space_id)| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    (
                        operation_uuid,
                        space_id,
                        store.record_account_operation(
                            &scope(account_id),
                            fence,
                            space_creation_assertion(account_id, operation_uuid, space_id, 7),
                            at(1),
                        ),
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let mut sequences = BTreeSet::new();
        let mut pending = Vec::new();
        for (operation_uuid, space_id, result) in results {
            match result {
                Ok((_, outcome)) => {
                    assert!(sequences.insert(applied_sequence(&outcome)));
                }
                Err(StoreError::CasConflict) => pending.push((operation_uuid, space_id)),
                Err(other) => panic!("unexpected error {other:?}"),
            }
        }
        assert_eq!(sequences.len(), 1);
        assert_eq!(pending.len(), 7);

        // Giao thức thử lại: đọc fence mới nhất rồi ghi lại từng UUID.
        for (operation_uuid, space_id) in pending {
            let current = store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap();
            let (_, outcome) = store
                .record_account_operation(
                    &scope(account_id),
                    current,
                    space_creation_assertion(account_id, operation_uuid, space_id, 7),
                    at(1),
                )
                .unwrap();
            assert!(
                sequences.insert(applied_sequence(&outcome)),
                "sequence trùng"
            );
        }
        assert_eq!(sequences.len(), 8);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            fence + 8
        );
        // Mọi UUID tra cứu exact đều thấy mục của mình.
        for (operation_uuid, space_id) in operations {
            let (_, outcome) =
                lookup_space_creation(&store, account_id, operation_uuid, space_id, 7);
            assert!(matches!(outcome, OperationLookupOutcome::ExactRetry(_)));
        }
    }

    // Nhóm 8: lời mời phát hành/tiêu hao/Retry/lần thử khác.
    #[test]
    fn invite_issue_consume_retry_and_other_attempt() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        assert_eq!(fence, 1);

        // Phát hành lại trùng ô không qua insert: AlreadyExists.
        assert_eq!(
            store
                .insert_invite_slot(&scope(owner_id), ownership(space_id, owner_id))
                .unwrap_err(),
            StoreError::AlreadyExists
        );
        // CAS lệch khi tiêu hao: CasConflict, fence nguyên.
        let stale = store.consume_invite(
            &scope(recipient),
            space_id,
            0,
            attempt,
            JoinEligibility::Eligible,
            invitable(),
            at(1),
        );
        assert_eq!(stale.unwrap_err(), StoreError::CasConflict);
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            1
        );

        let (fence, outcome) = store
            .consume_invite(
                &scope(recipient),
                space_id,
                fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
        assert_eq!(fence, 2);

        // Cùng người + cùng lần thử: Retry, fence không tăng.
        let (retry_fence, outcome) = store
            .consume_invite(
                &scope(recipient),
                space_id,
                fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert_eq!(
            outcome,
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Pending
            }
        );

        // Lần thử khác (dù cùng người) và người khác: AlreadyUsed, fence nguyên.
        for (who, which_attempt) in [
            (recipient, JoinAttemptId::new()),
            (AccountId::new(), attempt),
        ] {
            let used = store.consume_invite(
                &scope(who),
                space_id,
                fence,
                which_attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(2),
            );
            assert_eq!(
                used.unwrap_err(),
                StoreError::Invite(InviteError::AlreadyUsed)
            );
            assert_eq!(
                store
                    .invite_slot_generation(&scope(AccountId::new()), space_id)
                    .unwrap(),
                fence
            );
        }
    }

    // Nhóm 8b: đồng thời tiêu hao một lời mời: đúng một Consumed.
    #[test]
    fn concurrent_consume_one_consumed_rest_cas_conflict() {
        let store = Arc::new(store());
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        let barrier = Arc::new(Barrier::new(8));

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                let recipient = AccountId::new();
                let attempt = JoinAttemptId::new();
                std::thread::spawn(move || {
                    barrier.wait();
                    (
                        recipient,
                        attempt,
                        store.consume_invite(
                            &scope(recipient),
                            space_id,
                            fence,
                            attempt,
                            JoinEligibility::Eligible,
                            invitable(),
                            at(1),
                        ),
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let consumed: Vec<_> = results
            .iter()
            .filter(|(_, _, r)| matches!(r, Ok((_, ConsumeOutcome::Consumed))))
            .collect();
        let conflicts = results
            .iter()
            .filter(|(_, _, r)| matches!(r, Err(StoreError::CasConflict)))
            .count();
        assert_eq!(consumed.len(), 1);
        assert_eq!(conflicts, 7);
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            fence + 1
        );

        // Người thắng thử lại exact ở fence mới: Retry, không tăng fence.
        let (winner, winner_attempt, _) = consumed[0];
        let current = store
            .invite_slot_generation(&scope(AccountId::new()), space_id)
            .unwrap();
        let (retry_fence, outcome) = store
            .consume_invite(
                &scope(*winner),
                space_id,
                current,
                *winner_attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, current);
        assert!(matches!(outcome, ConsumeOutcome::Retry { .. }));
    }

    // Nhóm 9: JoinLimitReached không tiêu hao lời mời.
    #[test]
    fn join_limit_reached_does_not_consume() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        let fence = issued_invite(&store, space_id, owner_id);

        let limited = store.consume_invite(
            &scope(recipient),
            space_id,
            fence,
            attempt,
            JoinEligibility::JoinLimitReached,
            invitable(),
            at(1),
        );
        let error = limited.unwrap_err();
        assert_eq!(error, StoreError::Invite(InviteError::JoinLimitReached));
        assert_eq!(error.public_code(), Some("invite.join_limit_reached"));
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            fence
        );

        // Lời mời còn nguyên: đủ điều kiện thì tiêu hao được ngay sau đó.
        let (fence, outcome) = store
            .consume_invite(
                &scope(recipient),
                space_id,
                fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
        assert_eq!(fence, 2);
    }

    // Nhóm 10: trần kho + giới hạn 0.
    #[test]
    fn capacity_and_zero_limits() {
        assert_eq!(
            DevStoreLimits::new(0, 1, 1).unwrap_err(),
            StoreError::InvalidLimits
        );
        assert_eq!(
            DevStoreLimits::new(1, 0, 0).unwrap_err(),
            StoreError::InvalidLimits
        );
        assert_eq!(
            DevStoreLimits::new(0, 0, 0).unwrap_err(),
            StoreError::InvalidLimits
        );
        // Trần theo chủ bằng 0 hoặc vượt trần toàn cục đều không hợp lệ.
        assert_eq!(
            DevStoreLimits::new(1, 1, 0).unwrap_err(),
            StoreError::InvalidLimits
        );
        assert_eq!(
            DevStoreLimits::new(1, 1, 2).unwrap_err(),
            StoreError::InvalidLimits
        );

        let store = InMemoryDevStore::new(DevStoreLimits::new(1, 1, 1).unwrap());
        let account_id = AccountId::new();
        genesis(&store, account_id, 10);
        // Đầy trần sổ: tài khoản mới CapacityFull; trùng vẫn AlreadyExists.
        let full = store.insert_account_operation_ledger_genesis(
            &scope(AccountId::new()),
            policy(10),
            Uuid::new_v4(),
            fingerprint(1),
            T0,
        );
        assert_eq!(full.unwrap_err(), StoreError::CapacityFull);
        let duplicate = store.insert_account_operation_ledger_genesis(
            &scope(account_id),
            policy(10),
            Uuid::new_v4(),
            fingerprint(1),
            T0,
        );
        assert_eq!(duplicate.unwrap_err(), StoreError::AlreadyExists);
        // Slot cũ vẫn dùng được khi kho đầy (không evict).
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            1
        );

        let space_id = SpaceId::new();
        insert_invite_slot_as_owner(&store, space_id, AccountId::new()).unwrap();
        assert_eq!(
            insert_invite_slot_as_owner(&store, SpaceId::new(), AccountId::new()).unwrap_err(),
            StoreError::CapacityFull
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            0
        );
    }

    // Nhóm 11: poison (test-only) + Debug che định danh.
    #[test]
    fn poison_is_permanent_and_debug_redacted() {
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        issued_invite(&store, space_id, owner_id);

        // Làm hỏng bản ghi sổ: lần dùng kế tiếp poison slot vĩnh viễn.
        store.corrupt_ledger_record_for_test(account_id);
        let operation_uuid = Uuid::new_v4();
        let poisoned = store.record_account_operation(
            &scope(account_id),
            fence,
            space_creation_assertion(account_id, operation_uuid, SpaceId::new(), 7),
            at(1),
        );
        assert_eq!(poisoned.unwrap_err(), StoreError::Poisoned);
        // Vĩnh viễn: đọc fence, tra cứu, ghi lại đều Poisoned.
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .lookup_account_operation(
                    &scope(account_id),
                    operation_uuid,
                    OperationFamily::SpaceCreation,
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                    OperationTarget::Space(SpaceId::new()),
                    fingerprint(7),
                    None,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        // Slot khác không bị ảnh hưởng.
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            1
        );

        // Làm hỏng bản ghi lời mời: tiêu hao poison ô vĩnh viễn.
        store.corrupt_invite_record_for_test(space_id);
        let poisoned = store.consume_invite(
            &scope(AccountId::new()),
            space_id,
            1,
            JoinAttemptId::new(),
            JoinEligibility::Eligible,
            invitable(),
            at(1),
        );
        assert_eq!(poisoned.unwrap_err(), StoreError::Poisoned);
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap_err(),
            StoreError::Poisoned
        );

        // Debug của kho và lỗi không lộ định danh.
        let store_debug = format!("{store:?}");
        assert_eq!(store_debug, "InMemoryDevStore(..)");
        assert!(!store_debug.contains(&account_id.to_string()));
        for error in [
            StoreError::Poisoned,
            StoreError::Ledger(AccountOperationLedgerError::OperationConflict),
            StoreError::Invite(InviteError::AlreadyUsed),
        ] {
            let debug = format!("{error:?}");
            assert!(!debug.contains(&account_id.to_string()), "{debug}");
            assert!(!debug.contains(&space_id.to_string()), "{debug}");
        }
        assert_eq!(
            format!(
                "{:?}",
                StoreError::Ledger(AccountOperationLedgerError::LedgerFull)
            ),
            "StoreError::Ledger(..)"
        );
    }

    #[test]
    fn mutex_poison_fails_closed_whole_store() {
        let store = Arc::new(store());
        let account_id = AccountId::new();
        genesis(&store, account_id, 10);
        let poisoner = {
            let store = Arc::clone(&store);
            std::thread::spawn(move || store.poison_mutex_for_test())
        };
        assert!(poisoner.join().is_err());
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            insert_invite_slot_as_owner(&store, SpaceId::new(), AccountId::new()).unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn fence_overflow_poisons_before_domain() {
        let store = store();
        let account_id = AccountId::new();
        genesis(&store, account_id, 10);
        store.set_ledger_fence_for_test(account_id, u64::MAX);
        let result = store.record_account_operation(
            &scope(account_id),
            u64::MAX,
            space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
            at(1),
        );
        assert_eq!(result.unwrap_err(), StoreError::Poisoned);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn insert_into_poisoned_slot_returns_poisoned_not_already_exists() {
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let invite_fence = issued_invite(&store, space_id, owner_id);

        // Poison cả hai slot qua bản ghi hỏng + lần dùng kế tiếp.
        store.corrupt_ledger_record_for_test(account_id);
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        store.corrupt_invite_record_for_test(space_id);
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    invite_fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );

        // Insert lại vào slot đã poison: Poisoned trước AlreadyExists,
        // không ghi đè/hồi phục slot.
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &scope(account_id),
                    policy(10),
                    Uuid::new_v4(),
                    fingerprint(1),
                    T0,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            insert_invite_slot_as_owner(&store, space_id, AccountId::new()).unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn invite_fence_overflow_poisons_before_domain() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        issued_invite(&store, space_id, owner_id);
        store.set_invite_fence_for_test(space_id, u64::MAX);

        // Fence tràn: poison trước khi gọi domain, không phát hành mới.
        let result = store.issue_invite(
            &scope(owner_id),
            space_id,
            u64::MAX,
            InviteId::new(),
            at(1),
            InviteDeadlineMode::FromJoin,
            invitable(),
            at(1),
        );
        assert_eq!(result.unwrap_err(), StoreError::Poisoned);
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap_err(),
            StoreError::Poisoned
        );
        // Tiêu hao sau poison cũng Poisoned, không hồi phục.
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    u64::MAX,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(2),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn not_found_and_public_code_surface() {
        let store = store();
        let account_id = AccountId::new();
        let space_id = SpaceId::new();
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    0,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    T0,
                )
                .unwrap_err(),
            StoreError::NotFound
        );

        // Chỉ biến thể domain có public_code.
        assert_eq!(
            StoreError::Ledger(AccountOperationLedgerError::LedgerFull).public_code(),
            Some("operation.ledger_not_available")
        );
        assert_eq!(
            StoreError::Invite(InviteError::AlreadyUsed).public_code(),
            Some("invite.invalid")
        );
        for error in [
            StoreError::InvalidLimits,
            StoreError::NotFound,
            StoreError::AlreadyExists,
            StoreError::CapacityFull,
            StoreError::CasConflict,
            StoreError::Poisoned,
        ] {
            assert_eq!(error.public_code(), None, "{error:?}");
        }
    }

    #[test]
    fn invite_issue_error_keeps_fence_and_reissue_supersedes() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_id);

        // Người không phải chủ phát hành: lỗi domain, fence nguyên.
        let not_owner = store.issue_invite(
            &scope(AccountId::new()),
            space_id,
            fence,
            InviteId::new(),
            at(1),
            InviteDeadlineMode::FromJoin,
            invitable(),
            at(1),
        );
        assert_eq!(
            not_owner.unwrap_err(),
            StoreError::Invite(InviteError::NotOwner)
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            fence
        );

        // Chủ phát hành lại: lời mời cũ bị thay, fence tăng.
        let (fence, superseded) = store
            .issue_invite(
                &scope(owner_id),
                space_id,
                fence,
                InviteId::new(),
                at(1),
                InviteDeadlineMode::FromJoin,
                invitable(),
                at(1),
            )
            .unwrap();
        assert!(superseded.is_some());
        assert_eq!(fence, 2);
    }

    // --- Security PoC (dữ liệu giả): khóa hành vi fail-closed ---

    #[test]
    fn security_poc_concurrent_capacity_and_same_slot_insert() {
        // Race capacity: trần 4, 16 thread insert slot phân biệt cho cả
        // hai loại slot: đúng 4 thắng, 12 CapacityFull, không evict.
        let store = Arc::new(InMemoryDevStore::new(DevStoreLimits::new(4, 4, 4).unwrap()));
        let barrier = Arc::new(Barrier::new(16));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                let account_id = AccountId::new();
                std::thread::spawn(move || {
                    barrier.wait();
                    (
                        account_id,
                        store.insert_account_operation_ledger_genesis(
                            &scope(account_id),
                            policy(10),
                            Uuid::new_v4(),
                            fingerprint(1),
                            T0,
                        ),
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results
            .iter()
            .filter(|(_, r)| r.is_ok())
            .map(|(account_id, _)| *account_id)
            .collect();
        assert_eq!(winners.len(), 4);
        assert_eq!(
            results
                .iter()
                .filter(|(_, r)| matches!(r, Err(StoreError::CapacityFull)))
                .count(),
            12
        );
        for account_id in winners {
            assert_eq!(
                store
                    .account_operation_ledger_generation(&scope(account_id))
                    .unwrap(),
                1,
                "slot thắng không bị evict khi kho đầy"
            );
        }

        let barrier = Arc::new(Barrier::new(16));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                let space_id = SpaceId::new();
                std::thread::spawn(move || {
                    barrier.wait();
                    (
                        space_id,
                        insert_invite_slot_as_owner(&store, space_id, AccountId::new()),
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|(_, r)| r.is_ok()).count(), 4);
        assert_eq!(
            results
                .iter()
                .filter(|(_, r)| matches!(r, Err(StoreError::CapacityFull)))
                .count(),
            12
        );

        // Race cùng một slot: đúng một thắng, còn lại AlreadyExists,
        // không ghi đè chủ/fence của người thắng.
        let store = Arc::new(InMemoryDevStore::new(DevStoreLimits::new(4, 4, 4).unwrap()));
        let account_id = AccountId::new();
        let space_id = SpaceId::new();
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    store.insert_account_operation_ledger_genesis(
                        &scope(account_id),
                        policy(10),
                        Uuid::new_v4(),
                        fingerprint(1),
                        T0,
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(StoreError::AlreadyExists)))
                .count(),
            7
        );
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    insert_invite_slot_as_owner(&store, space_id, AccountId::new())
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(StoreError::AlreadyExists)))
                .count(),
            7
        );
    }

    #[test]
    fn security_poc_dedupe_retry_race_one_applied_rest_already_applied() {
        // Mọi thread theo giao thức thử lại (đọc fence, mint khẳng định
        // mới, ghi lại) với cùng UUID exact: đúng một Applied, còn lại
        // AlreadyApplied, không sequence trùng, fence tăng đúng 1.
        let store = Arc::new(store());
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 100);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..64 {
                        let current = store
                            .account_operation_ledger_generation(&scope(account_id))
                            .unwrap();
                        match store.record_account_operation(
                            &scope(account_id),
                            current,
                            space_creation_assertion(account_id, operation_uuid, space_id, 7),
                            at(1),
                        ) {
                            Ok((_, outcome)) => return outcome,
                            Err(StoreError::CasConflict) => {}
                            Err(other) => panic!("unexpected error {other:?}"),
                        }
                    }
                    panic!("retry protocol did not converge");
                })
            })
            .collect();
        let outcomes: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            outcomes
                .iter()
                .filter(|o| matches!(o, AccountOperationLedgerOutcome::Applied { .. }))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|o| matches!(o, AccountOperationLedgerOutcome::AlreadyApplied))
                .count(),
            7
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            fence + 1
        );
        let (_, outcome) = lookup_space_creation(&store, account_id, operation_uuid, space_id, 7);
        match outcome {
            OperationLookupOutcome::ExactRetry(summary) => assert_eq!(summary.sequence(), 2),
            other => panic!("expected ExactRetry, got {other:?}"),
        }
    }

    #[test]
    fn security_poc_consume_retry_race_one_consumed_rest_already_used() {
        // Mọi thread thử lại sau CasConflict với người/lần thử phân
        // biệt: đúng một Consumed, còn lại AlreadyUsed ở fence mới,
        // không ai tiêu hao lần hai.
        let store = Arc::new(store());
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                let recipient = AccountId::new();
                let attempt = JoinAttemptId::new();
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..64 {
                        let current = store
                            .invite_slot_generation(&scope(AccountId::new()), space_id)
                            .unwrap();
                        match store.consume_invite(
                            &scope(recipient),
                            space_id,
                            current,
                            attempt,
                            JoinEligibility::Eligible,
                            invitable(),
                            at(1),
                        ) {
                            Ok((_, outcome)) => return (recipient, attempt, Ok(outcome)),
                            Err(StoreError::CasConflict) => {}
                            Err(error) => return (recipient, attempt, Err(error)),
                        }
                    }
                    panic!("retry protocol did not converge");
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results
            .iter()
            .filter(|(_, _, r)| matches!(r, Ok(ConsumeOutcome::Consumed)))
            .collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|(_, _, r)| matches!(r, Err(StoreError::Invite(InviteError::AlreadyUsed))))
                .count(),
            7
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            fence + 1
        );
        // Người thắng thử lại exact vẫn Retry, fence không tăng.
        let (winner, winner_attempt, _) = winners[0];
        let current = store
            .invite_slot_generation(&scope(AccountId::new()), space_id)
            .unwrap();
        let (retry_fence, outcome) = store
            .consume_invite(
                &scope(*winner),
                space_id,
                current,
                *winner_attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, current);
        assert!(matches!(outcome, ConsumeOutcome::Retry { .. }));
    }

    #[test]
    fn security_poc_stale_fence_aba_never_revalidates() {
        // Fence đơn điệu: fence cũ (A) không bao giờ hợp lệ lại sau hai
        // lần tăng (B), fence 0/tương lai/MAX lệch đều CasConflict và
        // không poison slot (overflow chỉ khi fence thật bằng MAX).
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                at(1),
            )
            .unwrap();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
                at(2),
            )
            .unwrap();
        assert_eq!(fence, 3);
        for stale in [0, 1, 2, 4, u64::MAX] {
            assert_eq!(
                store
                    .record_account_operation(
                        &scope(account_id),
                        stale,
                        space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 9),
                        at(3),
                    )
                    .unwrap_err(),
                StoreError::CasConflict,
                "stale fence {stale}"
            );
        }
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            3,
            "CasConflict không poison slot"
        );

        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        let (fence, outcome) = store
            .consume_invite(
                &scope(recipient),
                space_id,
                fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
        let (fence, _) = store
            .issue_invite(
                &scope(owner_id),
                space_id,
                fence,
                InviteId::new(),
                at(2),
                InviteDeadlineMode::FromJoin,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(fence, 3);
        for stale in [0, 1, 2, 4, u64::MAX] {
            assert_eq!(
                store
                    .consume_invite(
                        &scope(AccountId::new()),
                        space_id,
                        stale,
                        JoinAttemptId::new(),
                        JoinEligibility::Eligible,
                        invitable(),
                        at(3),
                    )
                    .unwrap_err(),
                StoreError::CasConflict,
                "stale fence {stale}"
            );
        }
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            3
        );
        // Fence hiện tại vẫn tiêu hao được: các lần lệch không phá ô.
        let (_, outcome) = store
            .consume_invite(
                &scope(AccountId::new()),
                space_id,
                3,
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                invitable(),
                at(3),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
    }

    #[test]
    fn security_poc_cross_account_assertion_and_lookup_isolation() {
        // Khẳng định mint cho tài khoản B trình vào slot A bị domain
        // từ chối, fence A nguyên, không mục nào xuất hiện ở A hay B;
        // cùng UUID sau đó ghi hợp lệ vào B vẫn được. Tra cứu ở A cho
        // UUID đã ghi ở B là Unseen, không rò ExactRetry xuyên tài khoản.
        let store = store();
        let account_a = AccountId::new();
        let account_b = AccountId::new();
        let (fence_a, _) = genesis(&store, account_a, 10);
        let (fence_b, _) = genesis(&store, account_b, 10);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();

        let cross = store.record_account_operation(
            &scope(account_a),
            fence_a,
            space_creation_assertion(account_b, operation_uuid, space_id, 7),
            at(1),
        );
        let error = cross.unwrap_err();
        assert!(matches!(error, StoreError::Ledger(_)), "{error:?}");
        assert_eq!(error.public_code(), Some("operation.ledger_not_available"));
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_a))
                .unwrap(),
            fence_a
        );
        let (_, outcome) = lookup_space_creation(&store, account_a, operation_uuid, space_id, 7);
        assert_eq!(outcome, OperationLookupOutcome::Unseen);
        let (_, outcome) = lookup_space_creation(&store, account_b, operation_uuid, space_id, 7);
        assert_eq!(outcome, OperationLookupOutcome::Unseen);

        // UUID nil / fingerprint 0 trong khẳng định tự mint cũng bị
        // từ chối, fence nguyên.
        for assertion in [
            space_creation_assertion(account_a, Uuid::nil(), SpaceId::new(), 7),
            space_creation_assertion(account_a, Uuid::new_v4(), SpaceId::new(), 0),
        ] {
            let rejected =
                store.record_account_operation(&scope(account_a), fence_a, assertion, at(1));
            assert!(
                matches!(rejected.unwrap_err(), StoreError::Ledger(_)),
                "khẳng định cấu trúc hỏng phải bị từ chối"
            );
        }
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_a))
                .unwrap(),
            fence_a
        );

        let (_, outcome) = store
            .record_account_operation(
                &scope(account_b),
                fence_b,
                space_creation_assertion(account_b, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(applied_sequence(&outcome), 2);
        let (_, outcome) = lookup_space_creation(&store, account_a, operation_uuid, space_id, 7);
        assert_eq!(
            outcome,
            OperationLookupOutcome::Unseen,
            "tra cứu xuyên tài khoản không được rò mục của B"
        );
    }

    #[test]
    fn security_poc_poison_no_recovery_and_capacity_not_reclaimed() {
        // Slot poison không hồi phục qua bất kỳ đường nào và vẫn chiếm
        // trần: insert slot mới khi trần đã đầy bởi slot poison là
        // CapacityFull, không evict/thu hồi slot poison.
        let store = InMemoryDevStore::new(DevStoreLimits::new(1, 1, 1).unwrap());
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let invite_fence = issued_invite(&store, space_id, owner_id);

        store.corrupt_ledger_record_for_test(account_id);
        assert_eq!(
            store
                .lookup_account_operation(
                    &scope(account_id),
                    Uuid::new_v4(),
                    OperationFamily::SpaceCreation,
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                    OperationTarget::Space(SpaceId::new()),
                    fingerprint(7),
                    None,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &scope(account_id),
                    policy(10),
                    Uuid::new_v4(),
                    fingerprint(1),
                    T0,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &scope(AccountId::new()),
                    policy(10),
                    Uuid::new_v4(),
                    fingerprint(1),
                    T0,
                )
                .unwrap_err(),
            StoreError::CapacityFull,
            "slot poison vẫn chiếm trần, không bị thu hồi"
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        // Ô lời mời không bị ảnh hưởng bởi poison của sổ.
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            invite_fence
        );

        store.corrupt_invite_record_for_test(space_id);
        assert_eq!(
            store
                .issue_invite(
                    &scope(owner_id),
                    space_id,
                    invite_fence,
                    InviteId::new(),
                    at(1),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .insert_invite_slot(&scope(owner_id), ownership(space_id, owner_id))
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            insert_invite_slot_as_owner(&store, SpaceId::new(), AccountId::new()).unwrap_err(),
            StoreError::CapacityFull
        );
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    invite_fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn security_poc_fence_overflow_consume_and_lookup_at_max() {
        // Tiêu hao ở fence MAX: poison trước domain, không Consumed.
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        issued_invite(&store, space_id, owner_id);
        store.set_invite_fence_for_test(space_id, u64::MAX);
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    u64::MAX,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap_err(),
            StoreError::Poisoned
        );

        // Tra cứu thuần ở fence MAX là đọc: thành công, không poison;
        // ghi ở fence MAX mới poison trước domain.
        let account_id = AccountId::new();
        let (_, genesis_uuid) = genesis(&store, account_id, 10);
        store.set_ledger_fence_for_test(account_id, u64::MAX);
        let (fence, outcome) = store
            .lookup_account_operation(
                &scope(account_id),
                genesis_uuid,
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(
                    duovault_domain::operation_ledger::AccountCreationOperationKind::Create,
                ),
                OperationTarget::Account(account_id),
                fingerprint(1),
                None,
            )
            .unwrap();
        assert_eq!(fence, u64::MAX);
        assert!(matches!(outcome, OperationLookupOutcome::ExactRetry(_)));
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            u64::MAX
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    u64::MAX,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn security_poc_debug_display_public_code_no_oracle() {
        // Debug/Display che mọi chi tiết domain; public_code gộp mọi
        // lỗi sổ về một mã và mọi lỗi lời mời (trừ join-limit có chủ
        // đích) về một mã; lỗi hạ tầng kho không có mã công khai.
        let ledger_errors = [
            AccountOperationLedgerError::OperationConflict,
            AccountOperationLedgerError::LedgerFull,
            AccountOperationLedgerError::InvalidFingerprint,
            AccountOperationLedgerError::ClockRollback,
        ];
        for error in ledger_errors {
            let store_error = StoreError::Ledger(error);
            assert_eq!(format!("{store_error:?}"), "StoreError::Ledger(..)");
            assert_eq!(store_error.to_string(), "operation ledger not available");
            assert_eq!(
                store_error.public_code(),
                Some("operation.ledger_not_available")
            );
        }
        for error in [
            InviteError::AlreadyUsed,
            InviteError::Expired,
            InviteError::NotOwner,
            InviteError::NoCurrentInvite,
        ] {
            let store_error = StoreError::Invite(error);
            assert_eq!(format!("{store_error:?}"), "StoreError::Invite(..)");
            assert_eq!(store_error.to_string(), "invite not available");
            assert_eq!(store_error.public_code(), Some("invite.invalid"));
        }
        assert_eq!(
            StoreError::Invite(InviteError::JoinLimitReached).public_code(),
            Some("invite.join_limit_reached")
        );
        for (error, debug, display) in [
            (
                StoreError::InvalidLimits,
                "StoreError::InvalidLimits",
                "invalid dev store limits",
            ),
            (
                StoreError::NotFound,
                "StoreError::NotFound",
                "dev store slot not found",
            ),
            (
                StoreError::AlreadyExists,
                "StoreError::AlreadyExists",
                "dev store slot already exists",
            ),
            (
                StoreError::CapacityFull,
                "StoreError::CapacityFull",
                "dev store capacity full",
            ),
            (
                StoreError::CasConflict,
                "StoreError::CasConflict",
                "dev store generation conflict",
            ),
            (
                StoreError::ScopeMismatch,
                "StoreError::ScopeMismatch",
                "dev store scope mismatch",
            ),
            (
                StoreError::Poisoned,
                "StoreError::Poisoned",
                "dev store poisoned",
            ),
        ] {
            assert_eq!(format!("{error:?}"), debug);
            assert_eq!(error.to_string(), display);
            assert_eq!(error.public_code(), None);
            assert!(
                std::error::Error::source(&error).is_none(),
                "không rò lỗi nguồn qua Error::source"
            );
        }
    }

    #[test]
    fn security_poc_consume_binds_current_slot_not_invite_token() {
        // Khóa giới hạn đã biết của kho dev: consume không nhận
        // invite_id/token, chỉ space + fence + recipient/attempt/
        // eligibility/context do tầng gọi trình. Sau khi phát hành
        // lại, một recipient bất kỳ (chưa từng thấy lời mời mới) vẫn
        // tiêu hao được lời mời hiện tại nếu tầng gọi trình
        // Eligible. Tầng endpoint tương lai PHẢI bind token lời mời
        // đã xác thực + eligibility thật trước khi gọi; kho dev
        // không tự xác thực và chưa nối vào binary.
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        let (fence, superseded) = store
            .issue_invite(
                &scope(owner_id),
                space_id,
                fence,
                InviteId::new(),
                at(1),
                InviteDeadlineMode::FromJoin,
                invitable(),
                at(1),
            )
            .unwrap();
        assert!(superseded.is_some());

        // Chủ space tự tiêu hao bị domain từ chối, fence nguyên.
        assert_eq!(
            store
                .consume_invite(
                    &scope(owner_id),
                    space_id,
                    fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(2),
                )
                .unwrap_err(),
            StoreError::Invite(InviteError::OwnerCannotJoin)
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            fence
        );

        let (_, outcome) = store
            .consume_invite(
                &scope(AccountId::new()),
                space_id,
                fence,
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
    }

    // --- QA độc lập: biên/precedence chưa được khóa ở trên ---

    #[test]
    fn qa_limits_boundary_getters_and_asymmetric_capacity() {
        // Biên trần: 1 và usize::MAX đều hợp lệ, getter/limits() trả
        // đúng giá trị đã truyền (không trần ngầm, không hoán đổi hai
        // trần cho nhau).
        let limits = DevStoreLimits::new(1, usize::MAX, usize::MAX).unwrap();
        assert_eq!(limits.max_account_operation_ledgers(), 1);
        assert_eq!(limits.max_invite_slots(), usize::MAX);
        assert_eq!(limits.max_invite_slots_per_owner(), usize::MAX);
        let limits = DevStoreLimits::new(usize::MAX, 1, 1).unwrap();
        assert_eq!(limits.max_account_operation_ledgers(), usize::MAX);
        assert_eq!(limits.max_invite_slots(), 1);
        assert_eq!(limits.max_invite_slots_per_owner(), 1);

        // Hai trần độc lập: sổ đầy không chặn ô lời mời và ngược lại.
        let store = InMemoryDevStore::new(DevStoreLimits::new(1, 2, 2).unwrap());
        assert_eq!(store.limits(), DevStoreLimits::new(1, 2, 2).unwrap());

        // Genesis hỏng phía domain không tiêu trần: trần 1 vẫn tạo
        // được slot hợp lệ ngay sau đó, rồi mới đầy thật.
        let account_id = AccountId::new();
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &scope(account_id),
                    policy(10),
                    Uuid::new_v4(),
                    fingerprint(0),
                    T0,
                )
                .unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::InvalidFingerprint)
        );
        genesis(&store, account_id, 10);
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &scope(AccountId::new()),
                    policy(10),
                    Uuid::new_v4(),
                    fingerprint(1),
                    T0,
                )
                .unwrap_err(),
            StoreError::CapacityFull
        );

        // Sổ đã đầy nhưng vẫn mở đủ 2 ô lời mời; ô thứ ba mới đầy.
        let space_a = SpaceId::new();
        let space_b = SpaceId::new();
        assert_eq!(
            insert_invite_slot_as_owner(&store, space_a, AccountId::new()),
            Ok(0)
        );
        assert_eq!(
            insert_invite_slot_as_owner(&store, space_b, AccountId::new()),
            Ok(0)
        );
        assert_eq!(
            insert_invite_slot_as_owner(&store, SpaceId::new(), AccountId::new()).unwrap_err(),
            StoreError::CapacityFull
        );
        // Slot cũ của cả hai loại vẫn đọc được khi kho đầy.
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_a)
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_b)
                .unwrap(),
            0
        );
    }

    #[test]
    fn qa_fence_max_minus_one_increments_then_overflow_poisons() {
        // Biên ngay dưới tràn: fence MAX-1 tăng hợp lệ lên MAX cho cả
        // hai slot; thao tác ghi tiếp theo ở MAX mới poison.
        let store = store();
        let account_id = AccountId::new();
        let (_, genesis_uuid) = genesis(&store, account_id, 10);
        store.set_ledger_fence_for_test(account_id, u64::MAX - 1);
        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                u64::MAX - 1,
                space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                at(1),
            )
            .unwrap();
        assert_eq!(fence, u64::MAX);
        assert_eq!(applied_sequence(&outcome), 2);
        // Tra cứu thuần ở MAX vẫn đọc được, không poison.
        let (fence, outcome) = store
            .lookup_account_operation(
                &scope(account_id),
                genesis_uuid,
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(
                    duovault_domain::operation_ledger::AccountCreationOperationKind::Create,
                ),
                OperationTarget::Account(account_id),
                fingerprint(1),
                None,
            )
            .unwrap();
        assert_eq!(fence, u64::MAX);
        assert!(matches!(outcome, OperationLookupOutcome::ExactRetry(_)));
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    u64::MAX,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
                    at(2),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );

        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        issued_invite(&store, space_id, owner_id);
        store.set_invite_fence_for_test(space_id, u64::MAX - 1);
        let (fence, superseded) = store
            .issue_invite(
                &scope(owner_id),
                space_id,
                u64::MAX - 1,
                InviteId::new(),
                at(1),
                InviteDeadlineMode::FromJoin,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!(fence, u64::MAX);
        assert!(superseded.is_some());
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    u64::MAX,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(2),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn qa_error_precedence_notfound_cas_then_poisoned() {
        let store = store();
        let missing_account = AccountId::new();
        let missing_space = SpaceId::new();

        // Slot không tồn tại: NotFound bất kể fence trình (0 hay MAX),
        // không lộ thành CasConflict/Poisoned.
        for fence in [0, u64::MAX] {
            assert_eq!(
                store
                    .record_account_operation(
                        &scope(missing_account),
                        fence,
                        space_creation_assertion(
                            missing_account,
                            Uuid::new_v4(),
                            SpaceId::new(),
                            7,
                        ),
                        at(1),
                    )
                    .unwrap_err(),
                StoreError::NotFound
            );
            assert_eq!(
                store
                    .issue_invite(
                        &scope(AccountId::new()),
                        missing_space,
                        fence,
                        InviteId::new(),
                        T0,
                        InviteDeadlineMode::FromJoin,
                        invitable(),
                        T0,
                    )
                    .unwrap_err(),
                StoreError::NotFound
            );
            assert_eq!(
                store
                    .consume_invite(
                        &scope(AccountId::new()),
                        missing_space,
                        fence,
                        JoinAttemptId::new(),
                        JoinEligibility::Eligible,
                        invitable(),
                        T0,
                    )
                    .unwrap_err(),
                StoreError::NotFound
            );
        }
        assert_eq!(
            store
                .lookup_account_operation(
                    &scope(missing_account),
                    Uuid::new_v4(),
                    OperationFamily::SpaceCreation,
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                    OperationTarget::Space(SpaceId::new()),
                    fingerprint(7),
                    None,
                )
                .unwrap_err(),
            StoreError::NotFound
        );

        // Phát hành với fence lệch (cũ và tương lai): CasConflict,
        // lời mời hiện tại nguyên vẹn và vẫn tiêu hao được ở fence đúng.
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        for stale in [fence - 1, fence + 1] {
            assert_eq!(
                store
                    .issue_invite(
                        &scope(owner_id),
                        space_id,
                        stale,
                        InviteId::new(),
                        at(1),
                        InviteDeadlineMode::FromJoin,
                        invitable(),
                        at(1),
                    )
                    .unwrap_err(),
                StoreError::CasConflict
            );
        }
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            fence
        );

        // Bản ghi hỏng nhưng fence lệch: CasConflict trước (domain và
        // dựng lại chưa chạy, slot chưa poison); fence đúng mới lộ
        // poison; sau khi đã poison, mọi fence đều Poisoned.
        let account_id = AccountId::new();
        let (ledger_fence, _) = genesis(&store, account_id, 10);
        store.corrupt_ledger_record_for_test(account_id);
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    ledger_fence + 1,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::CasConflict
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    ledger_fence,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    ledger_fence + 1,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned,
            "đã poison thì Poisoned trước CasConflict"
        );

        store.corrupt_invite_record_for_test(space_id);
        assert_eq!(
            store
                .issue_invite(
                    &scope(owner_id),
                    space_id,
                    fence + 1,
                    InviteId::new(),
                    at(1),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::CasConflict
        );
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .issue_invite(
                    &scope(owner_id),
                    space_id,
                    fence + 1,
                    InviteId::new(),
                    at(1),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn qa_dedupe_single_axis_variants_and_clock_boundary() {
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();
        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(10),
            )
            .unwrap();
        assert_eq!(applied_sequence(&outcome), 2);

        // Lệch đúng một trục (fingerprint hoặc đích) đã là xung đột ở
        // cả tra cứu lẫn ghi; fence không đổi, mục exact còn nguyên.
        for (target, fingerprint_byte) in [(space_id, 8), (SpaceId::new(), 7)] {
            let (_, outcome) =
                lookup_space_creation(&store, account_id, operation_uuid, target, fingerprint_byte);
            assert_eq!(outcome, OperationLookupOutcome::Conflict);
            assert_eq!(
                store
                    .record_account_operation(
                        &scope(account_id),
                        fence,
                        space_creation_assertion(
                            account_id,
                            operation_uuid,
                            target,
                            fingerprint_byte,
                        ),
                        at(11),
                    )
                    .unwrap_err(),
                StoreError::Ledger(AccountOperationLedgerError::OperationConflict)
            );
        }
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            fence
        );

        // Thử lại exact nhưng đồng hồ lùi dưới mục cuối: ClockRollback
        // (không AlreadyApplied); đúng mốc mục cuối thì AlreadyApplied.
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence,
                    space_creation_assertion(account_id, operation_uuid, space_id, 7),
                    at(9),
                )
                .unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::ClockRollback)
        );
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(10),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert_eq!(outcome, AccountOperationLedgerOutcome::AlreadyApplied);

        // UUID mới bị ClockRollback không bị ghi: trình lại ở mốc hợp
        // lệ vẫn Applied với sequence kế tiếp, không nhảy số.
        let fresh_uuid = Uuid::new_v4();
        let fresh_space = SpaceId::new();
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence,
                    space_creation_assertion(account_id, fresh_uuid, fresh_space, 9),
                    at(9),
                )
                .unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::ClockRollback)
        );
        let (_, outcome) = lookup_space_creation(&store, account_id, fresh_uuid, fresh_space, 9);
        assert_eq!(outcome, OperationLookupOutcome::Unseen);
        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, fresh_uuid, fresh_space, 9),
                at(10),
            )
            .unwrap();
        assert_eq!(applied_sequence(&outcome), 3);
        assert_eq!(fence, 3);
    }

    #[test]
    fn qa_invite_empty_duplicate_stale_future_expired_and_reissue_states() {
        const TTL_SECS: i64 = duovault_domain::invite::INVITE_TTL_SECS;
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        assert_eq!(
            store
                .insert_invite_slot(&scope(owner_id), ownership(space_id, owner_id))
                .unwrap(),
            0
        );

        // Ô trống: tiêu hao là NoCurrentInvite, fence 0 giữ nguyên,
        // ô vẫn phát hành được ngay sau đó.
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    0,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    T0,
                )
                .unwrap_err(),
            StoreError::Invite(InviteError::NoCurrentInvite)
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            0
        );

        let invite_id = InviteId::new();
        let (fence, superseded) = store
            .issue_invite(
                &scope(owner_id),
                space_id,
                0,
                invite_id,
                T0,
                InviteDeadlineMode::FromJoin,
                invitable(),
                T0,
            )
            .unwrap();
        assert_eq!((fence, superseded), (1, None));

        // Trùng ID / created_at cũ hơn hiện tại / created_at tương lai:
        // lỗi domain riêng, fence nguyên, lời mời hiện tại không bị thay.
        for (id, created_at, now, expected) in [
            (invite_id, at(1), at(1), InviteError::DuplicateInviteId),
            (InviteId::new(), at(-1), at(1), InviteError::StaleInvite),
            (InviteId::new(), at(10), at(1), InviteError::NotYetValid),
        ] {
            assert_eq!(
                store
                    .issue_invite(
                        &scope(owner_id),
                        space_id,
                        fence,
                        id,
                        created_at,
                        InviteDeadlineMode::FromJoin,
                        invitable(),
                        now,
                    )
                    .unwrap_err(),
                StoreError::Invite(expected)
            );
            assert_eq!(
                store
                    .invite_slot_generation(&scope(AccountId::new()), space_id)
                    .unwrap(),
                fence
            );
        }

        // Một giây trước hạn lời mời còn hiệu lực (JoinLimitReached
        // xét sau hạn); đúng mốc hết hạn đã là Expired. Cả hai đều
        // không tăng fence và không tiêu hao.
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
                    space_id,
                    fence,
                    attempt,
                    JoinEligibility::JoinLimitReached,
                    invitable(),
                    at(TTL_SECS - 1),
                )
                .unwrap_err(),
            StoreError::Invite(InviteError::JoinLimitReached)
        );
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
                    space_id,
                    fence,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(TTL_SECS),
                )
                .unwrap_err(),
            StoreError::Invite(InviteError::Expired)
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap(),
            fence
        );

        // Phát hành lại sau hết hạn: lời mời cũ đã hết hạn nên không
        // tính là bị thay (superseded None), lời mời mới tiêu hao được.
        let (fence, superseded) = store
            .issue_invite(
                &scope(owner_id),
                space_id,
                fence,
                InviteId::new(),
                at(TTL_SECS),
                InviteDeadlineMode::FromJoin,
                invitable(),
                at(TTL_SECS),
            )
            .unwrap();
        assert_eq!(superseded, None);
        let (fence, outcome) = store
            .consume_invite(
                &scope(recipient),
                space_id,
                fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(TTL_SECS + 1),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);

        // Phát hành lại sau khi đã tiêu hao: cũng superseded None
        // (trạng thái cuối không bị ghi đè thành Superseded), fence
        // tăng đúng 1 và người mới tiêu hao được lời mời mới.
        let (fence, superseded) = store
            .issue_invite(
                &scope(owner_id),
                space_id,
                fence,
                InviteId::new(),
                at(TTL_SECS + 2),
                InviteDeadlineMode::FromJoin,
                invitable(),
                at(TTL_SECS + 2),
            )
            .unwrap();
        assert_eq!(superseded, None);
        let (fence, outcome) = store
            .consume_invite(
                &scope(AccountId::new()),
                space_id,
                fence,
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                invitable(),
                at(TTL_SECS + 3),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
        assert_eq!(fence, 5);
    }

    #[test]
    fn qa_mutex_poison_all_entry_points_fail_closed() {
        // Mutex poison: mọi entry point của kho đều Poisoned, không
        // đường nào lấy lại dữ liệu hay tạo slot mới; limits() là
        // hằng số cấu hình nên vẫn đọc được.
        let store = Arc::new(store());
        let account_id = AccountId::new();
        let (ledger_fence, _) = genesis(&store, account_id, 10);
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let invite_fence = issued_invite(&store, space_id, owner_id);
        let poisoner = {
            let store = Arc::clone(&store);
            std::thread::spawn(move || store.poison_mutex_for_test())
        };
        assert!(poisoner.join().is_err());

        assert_eq!(store.limits(), DevStoreLimits::new(4, 4, 4).unwrap());
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &scope(AccountId::new()),
                    policy(10),
                    Uuid::new_v4(),
                    fingerprint(1),
                    T0,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .lookup_account_operation(
                    &scope(account_id),
                    Uuid::new_v4(),
                    OperationFamily::SpaceCreation,
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                    OperationTarget::Space(SpaceId::new()),
                    fingerprint(7),
                    None,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    ledger_fence,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            insert_invite_slot_as_owner(&store, SpaceId::new(), AccountId::new()).unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(AccountId::new()), space_id)
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .issue_invite(
                    &scope(owner_id),
                    space_id,
                    invite_fence,
                    InviteId::new(),
                    at(1),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    invite_fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    // --- Auth scope: chống chiếm slot (slot-squatting) ---

    #[test]
    fn auth_scope_ledger_slot_keyed_by_scope_no_squat() {
        // Khóa slot sổ luôn là tài khoản của scope: B genesis chỉ tạo
        // slot của B, không chiếm/ghi đè slot của A; A (và B) genesis
        // lại đều AlreadyExists, fence hai slot nguyên vẹn.
        let store = store();
        let account_a = AccountId::new();
        let account_b = AccountId::new();
        let (fence_a, _) = genesis(&store, account_a, 10);
        let (fence_b, _) = genesis(&store, account_b, 10);
        assert_eq!((fence_a, fence_b), (1, 1));

        for account_id in [account_a, account_b] {
            assert_eq!(
                store
                    .insert_account_operation_ledger_genesis(
                        &scope(account_id),
                        policy(10),
                        Uuid::new_v4(),
                        fingerprint(1),
                        T0,
                    )
                    .unwrap_err(),
                StoreError::AlreadyExists
            );
            assert_eq!(
                store
                    .account_operation_ledger_generation(&scope(account_id))
                    .unwrap(),
                1
            );
        }
    }

    #[test]
    fn auth_scope_ledger_lookup_and_generation_isolated_per_account() {
        // Chỉ A có slot: scope B tra cứu/đọc fence nhận NotFound của
        // chính B, không lộ slot/fence của A.
        let store = store();
        let account_a = AccountId::new();
        let account_b = AccountId::new();
        genesis(&store, account_a, 10);

        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_b))
                .unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store
                .lookup_account_operation(
                    &scope(account_b),
                    Uuid::new_v4(),
                    OperationFamily::SpaceCreation,
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                    OperationTarget::Space(SpaceId::new()),
                    fingerprint(7),
                    None,
                )
                .unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_a))
                .unwrap(),
            1
        );
    }

    #[test]
    fn auth_scope_invite_slot_squat_scope_mismatch_no_oracle() {
        // Khẳng định sở hữu của B trình kèm scope A: ScopeMismatch và
        // không tạo slot, lỗi giống hệt khi ô chưa tồn tại, đã tồn tại
        // của B, hay đã poison (kiểm lệch scope trước tồn tại/trần).
        let store = store();
        let account_a = AccountId::new();
        let account_b = AccountId::new();

        let missing_space = SpaceId::new();
        let mismatch_missing = store
            .insert_invite_slot(&scope(account_a), ownership(missing_space, account_b))
            .unwrap_err();
        assert_eq!(mismatch_missing, StoreError::ScopeMismatch);
        assert_eq!(mismatch_missing.public_code(), None);
        // Không slot nào bị tạo: chủ thật B tạo ô cùng space vẫn được.
        assert_eq!(
            store
                .insert_invite_slot(&scope(account_b), ownership(missing_space, account_b))
                .unwrap(),
            0
        );

        let mismatch_existing = store
            .insert_invite_slot(&scope(account_a), ownership(missing_space, account_b))
            .unwrap_err();
        assert_eq!(mismatch_existing, mismatch_missing);
        assert_eq!(
            format!("{mismatch_existing:?}"),
            format!("{mismatch_missing:?}")
        );
        assert_eq!(mismatch_existing.to_string(), mismatch_missing.to_string());

        // Ô đã poison cũng không lộ qua lỗi lệch scope.
        let poisoned_space = SpaceId::new();
        let fence = issued_invite(&store, poisoned_space, account_b);
        store.corrupt_invite_record_for_test(poisoned_space);
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    poisoned_space,
                    fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .insert_invite_slot(&scope(account_a), ownership(poisoned_space, account_b))
                .unwrap_err(),
            StoreError::ScopeMismatch
        );
    }

    #[test]
    fn auth_scope_invite_slots_per_owner_cap_and_poison_counts() {
        // Trần theo chủ chạm trước trần toàn cục: A đầy 2/2 ô theo chủ
        // thì CapacityFull dù toàn cục còn chỗ, B vẫn tạo được.
        let store = InMemoryDevStore::new(DevStoreLimits::new(4, 4, 2).unwrap());
        let account_a = AccountId::new();
        let account_b = AccountId::new();
        for _ in 0..2 {
            insert_invite_slot_as_owner(&store, SpaceId::new(), account_a).unwrap();
        }
        assert_eq!(
            insert_invite_slot_as_owner(&store, SpaceId::new(), account_a).unwrap_err(),
            StoreError::CapacityFull
        );
        insert_invite_slot_as_owner(&store, SpaceId::new(), account_b).unwrap();

        // Ô poison vẫn chiếm trần theo chủ (không evict/thu hồi): A có
        // trần 1 ô đã poison thì không tạo thêm được, B vẫn tạo được.
        let store = InMemoryDevStore::new(DevStoreLimits::new(4, 4, 1).unwrap());
        let space_id = SpaceId::new();
        let fence = issued_invite(&store, space_id, account_a);
        store.corrupt_invite_record_for_test(space_id);
        assert_eq!(
            store
                .consume_invite(
                    &scope(account_b),
                    space_id,
                    fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            insert_invite_slot_as_owner(&store, SpaceId::new(), account_a).unwrap_err(),
            StoreError::CapacityFull
        );
        insert_invite_slot_as_owner(&store, SpaceId::new(), account_b).unwrap();
    }

    #[test]
    fn auth_scope_issue_and_consume_actor_from_scope() {
        // Actor phát hành/người nhận tiêu hao là tài khoản của scope:
        // scope không phải chủ phát hành bị domain từ chối NotOwner,
        // chủ tự tiêu hao bị OwnerCannotJoin, cả hai giữ nguyên fence;
        // người nhận thật tiêu hao được.
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_id);

        assert_eq!(
            store
                .issue_invite(
                    &scope(AccountId::new()),
                    space_id,
                    fence,
                    InviteId::new(),
                    at(1),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Invite(InviteError::NotOwner)
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id)
                .unwrap(),
            fence
        );

        assert_eq!(
            store
                .consume_invite(
                    &scope(owner_id),
                    space_id,
                    fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Invite(InviteError::OwnerCannotJoin)
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id)
                .unwrap(),
            fence
        );

        let (_, outcome) = store
            .consume_invite(
                &scope(AccountId::new()),
                space_id,
                fence,
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
    }

    // --- QA độc lập phần auth-scope: biên chưa được khóa ở trên ---

    #[test]
    fn qa_scope_mismatch_precedes_capacity_and_consumes_no_capacity() {
        // Trần toàn cục + trần theo chủ đều đã đầy: khẳng định lệch
        // scope vẫn là ScopeMismatch (không lộ trạng thái đầy qua lỗi
        // khác), giống hệt cho space mới và space đã tồn tại. Chủ thật
        // insert trùng khi đầy là AlreadyExists trước CapacityFull.
        let store = InMemoryDevStore::new(DevStoreLimits::new(1, 1, 1).unwrap());
        let account_a = AccountId::new();
        let account_b = AccountId::new();
        let space_b = SpaceId::new();
        insert_invite_slot_as_owner(&store, space_b, account_b).unwrap();
        for space_id in [SpaceId::new(), space_b] {
            assert_eq!(
                store
                    .insert_invite_slot(&scope(account_a), ownership(space_id, account_b))
                    .unwrap_err(),
                StoreError::ScopeMismatch
            );
        }
        assert_eq!(
            store
                .insert_invite_slot(&scope(account_b), ownership(space_b, account_b))
                .unwrap_err(),
            StoreError::AlreadyExists
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_a), space_b)
                .unwrap(),
            0
        );

        // Lệch scope lặp lại không tiêu trần theo chủ của người bị
        // khẳng định lẫn trần toàn cục: B vẫn mở đủ trần theo chủ 1,
        // A mở ô còn lại của trần toàn cục 2, người thứ ba mới đầy.
        let store = InMemoryDevStore::new(DevStoreLimits::new(4, 2, 1).unwrap());
        for _ in 0..3 {
            assert_eq!(
                store
                    .insert_invite_slot(&scope(account_a), ownership(SpaceId::new(), account_b),)
                    .unwrap_err(),
                StoreError::ScopeMismatch
            );
        }
        insert_invite_slot_as_owner(&store, SpaceId::new(), account_b).unwrap();
        assert_eq!(
            insert_invite_slot_as_owner(&store, SpaceId::new(), account_b).unwrap_err(),
            StoreError::CapacityFull
        );
        insert_invite_slot_as_owner(&store, SpaceId::new(), account_a).unwrap();
        assert_eq!(
            insert_invite_slot_as_owner(&store, SpaceId::new(), AccountId::new()).unwrap_err(),
            StoreError::CapacityFull
        );
    }

    #[test]
    fn qa_invite_squat_with_other_owner_assertion_does_not_reset_or_transfer() {
        // B trình khẳng định tự nhận là chủ của space đã có ô + lời
        // mời của A: AlreadyExists, không reset ô, không chuyển chủ.
        // Lời mời gốc của A vẫn tiêu hao được và A vẫn phát hành lại
        // được sau đó; B phát hành vẫn NotOwner.
        let store = store();
        let space_id = SpaceId::new();
        let owner_a = AccountId::new();
        let squatter_b = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_a);

        assert_eq!(
            store
                .insert_invite_slot(&scope(squatter_b), ownership(space_id, squatter_b))
                .unwrap_err(),
            StoreError::AlreadyExists
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(squatter_b), space_id)
                .unwrap(),
            fence
        );
        assert_eq!(
            store
                .issue_invite(
                    &scope(squatter_b),
                    space_id,
                    fence,
                    InviteId::new(),
                    at(1),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Invite(InviteError::NotOwner)
        );

        let (fence, outcome) = store
            .consume_invite(
                &scope(AccountId::new()),
                space_id,
                fence,
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
        let (fence, superseded) = store
            .issue_invite(
                &scope(owner_a),
                space_id,
                fence,
                InviteId::new(),
                at(2),
                InviteDeadlineMode::FromJoin,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(superseded, None);
        let (_, outcome) = store
            .consume_invite(
                &scope(AccountId::new()),
                space_id,
                fence,
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
    }

    #[test]
    fn qa_genesis_exact_retry_and_reminted_scope_exact_retry() {
        // Genesis thử lại exact (cùng UUID/fingerprint/chính sách):
        // AlreadyExists, fence nguyên, mục genesis vẫn ExactRetry.
        let store = store();
        let account_id = AccountId::new();
        let (fence, genesis_uuid) = genesis(&store, account_id, 10);
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &scope(account_id),
                    policy(10),
                    genesis_uuid,
                    fingerprint(1),
                    T0,
                )
                .unwrap_err(),
            StoreError::AlreadyExists
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap(),
            fence
        );

        // Exact-retry qua scope mint lại cùng tài khoản nhưng khác
        // thiết bị/phiên/mốc xác thực: khóa danh tính là tài khoản,
        // thiết bị/phiên chỉ mang theo (doc auth_scope). Tra cứu
        // ExactRetry, ghi lại AlreadyApplied, fence không tăng.
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        let reminted = AuthenticatedScope::from_server_verification(
            account_id,
            DeviceId::new(),
            AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap(),
            at(10_000),
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&reminted)
                .unwrap(),
            fence
        );
        let (lookup_fence, outcome) = store
            .lookup_account_operation(
                &reminted,
                operation_uuid,
                OperationFamily::SpaceCreation,
                OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                OperationTarget::Space(space_id),
                fingerprint(7),
                None,
            )
            .unwrap();
        assert_eq!(lookup_fence, fence);
        assert!(matches!(outcome, OperationLookupOutcome::ExactRetry(_)));
        let (retry_fence, outcome) = store
            .record_account_operation(
                &reminted,
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert_eq!(outcome, AccountOperationLedgerOutcome::AlreadyApplied);

        // Tiêu hao thử lại exact qua scope mint lại của cùng người
        // nhận: Retry, fence không tăng.
        let invite_space = SpaceId::new();
        let owner_id = AccountId::new();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        let fence = issued_invite(&store, invite_space, owner_id);
        let (fence, outcome) = store
            .consume_invite(
                &scope(recipient),
                invite_space,
                fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
        let reminted_recipient = AuthenticatedScope::from_server_verification(
            recipient,
            DeviceId::new(),
            AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap(),
            at(10_000),
        );
        let (retry_fence, outcome) = store
            .consume_invite(
                &reminted_recipient,
                invite_space,
                fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert_eq!(
            outcome,
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Pending
            }
        );
    }

    #[test]
    fn qa_poison_one_slot_type_other_type_fully_usable() {
        // Ô lời mời poison: sổ vẫn genesis + ghi Applied bình thường.
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let invite_fence = issued_invite(&store, space_id, owner_id);
        store.corrupt_invite_record_for_test(space_id);
        assert_eq!(
            store
                .consume_invite(
                    &scope(AccountId::new()),
                    space_id,
                    invite_fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let (_, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                at(1),
            )
            .unwrap();
        assert_eq!(applied_sequence(&outcome), 2);
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_id), space_id)
                .unwrap_err(),
            StoreError::Poisoned
        );

        // Ngược lại: sổ poison, ô lời mời vẫn tạo/phát hành/tiêu hao
        // trọn vẹn.
        let store2 = InMemoryDevStore::new(DevStoreLimits::new(4, 4, 4).unwrap());
        let account_id = AccountId::new();
        genesis(&store2, account_id, 10);
        store2.corrupt_ledger_record_for_test(account_id);
        assert_eq!(
            store2
                .lookup_account_operation(
                    &scope(account_id),
                    Uuid::new_v4(),
                    OperationFamily::SpaceCreation,
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                    OperationTarget::Space(SpaceId::new()),
                    fingerprint(7),
                    None,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store2, space_id, owner_id);
        let (_, outcome) = store2
            .consume_invite(
                &scope(AccountId::new()),
                space_id,
                fence,
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
        assert_eq!(
            store2
                .account_operation_ledger_generation(&scope(account_id))
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn qa_documented_residuals_stale_scope_and_invite_generation_oracle() {
        use crate::auth_scope::AuthScopeError;

        // Residual đã ghi ở doc auth_scope, khóa hành vi hiện tại để
        // thay đổi phải có chủ đích: kho KHÔNG tự kiểm require_fresh
        // (endpoint phải gọi trước lần gọi kho đầu tiên), nên scope
        // đã hết tươi vẫn genesis/tạo ô/phát hành được ở tầng kho.
        let store = store();
        let account_id = AccountId::new();
        let stale_scope = AuthenticatedScope::from_server_verification(
            account_id,
            DeviceId::new(),
            AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap(),
            at(-100_000),
        );
        assert_eq!(
            stale_scope.require_fresh(T0, 60),
            Err(AuthScopeError::ScopeNotFresh)
        );
        let (fence, _) = store
            .insert_account_operation_ledger_genesis(
                &stale_scope,
                policy(10),
                Uuid::new_v4(),
                fingerprint(1),
                T0,
            )
            .unwrap();
        assert_eq!(fence, 1);
        let space_id = SpaceId::new();
        assert_eq!(
            store
                .insert_invite_slot(&stale_scope, ownership(space_id, account_id))
                .unwrap(),
            0
        );
        let (fence, _) = store
            .issue_invite(
                &stale_scope,
                space_id,
                0,
                InviteId::new(),
                T0,
                InviteDeadlineMode::FromJoin,
                invitable(),
                T0,
            )
            .unwrap();
        assert_eq!(fence, 1);

        // Residual thứ hai: mọi scope đã xác thực đọc được fence/tồn
        // tại của ô theo SpaceId (endpoint ánh xạ generic +
        // rate-limit); space không tồn tại là NotFound phân biệt được
        // ở tầng kho.
        let stranger = scope(AccountId::new());
        assert_eq!(
            store.invite_slot_generation(&stranger, space_id).unwrap(),
            1
        );
        assert_eq!(
            store
                .invite_slot_generation(&stranger, SpaceId::new())
                .unwrap_err(),
            StoreError::NotFound
        );
    }

    #[test]
    fn qa_scope_mismatch_precedes_mutex_poison_matching_owner_still_poisoned() {
        // ScopeMismatch kiểm trước mutex nên thắng cả mutex poison:
        // insert lệch scope vẫn ScopeMismatch (không lộ trạng thái
        // kho), còn chủ khớp thì chạm mutex poison và trả Poisoned,
        // như genesis trùng.
        let store = Arc::new(store());
        let account_id = AccountId::new();
        genesis(&store, account_id, 10);
        let poisoner = {
            let store = Arc::clone(&store);
            std::thread::spawn(move || store.poison_mutex_for_test())
        };
        assert!(poisoner.join().is_err());

        assert_eq!(
            store
                .insert_invite_slot(
                    &scope(AccountId::new()),
                    ownership(SpaceId::new(), AccountId::new()),
                )
                .unwrap_err(),
            StoreError::ScopeMismatch
        );
        let matching_owner = AccountId::new();
        assert_eq!(
            store
                .insert_invite_slot(
                    &scope(matching_owner),
                    ownership(SpaceId::new(), matching_owner),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &scope(account_id),
                    policy(10),
                    Uuid::new_v4(),
                    fingerprint(1),
                    T0,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn qa_debug_pretty_format_still_redacted() {
        // Pretty Debug ({:#?}) của kho và lỗi không mở thêm chi tiết
        // nào so với Debug thường, kể cả biến thể ScopeMismatch mới.
        let store = store();
        assert_eq!(format!("{store:#?}"), "InMemoryDevStore(..)");
        for (error, expected) in [
            (StoreError::ScopeMismatch, "StoreError::ScopeMismatch"),
            (
                StoreError::Ledger(AccountOperationLedgerError::OperationConflict),
                "StoreError::Ledger(..)",
            ),
            (
                StoreError::Invite(InviteError::NotOwner),
                "StoreError::Invite(..)",
            ),
            (StoreError::Poisoned, "StoreError::Poisoned"),
        ] {
            assert_eq!(format!("{error:#?}"), expected);
            assert_eq!(format!("{error:?}"), expected);
        }
    }
}
