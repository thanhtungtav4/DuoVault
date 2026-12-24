//! Sổ phiên đăng nhập fake/in-memory ở tầng app: **một sổ duy
//! nhất** [`SessionLedger`] dùng chung cho cả
//! [`crate::device_registry_bundle::DeviceRegistryBundleStore`]
//! và [`crate::in_memory_dev_store::InMemoryDevStore`]. Hai store
//! bắt buộc nhận clone của cùng một handle lúc dựng (không
//! `Default`, store không tự tạo sổ nội bộ — tự tạo là hai sổ trá
//! hình); caller tạo hai ledger riêng cho hai store là miswiring
//! quay lại hai sổ, type system không chặn được, kỷ luật
//! constructor + doc này là hàng rào (cùng tiền lệ sổ grant).
//! Kiểu bản ghi + hàm thuần register/revoke/check chạy trên
//! `Vec` của một tài khoản trong ledger; khóa là
//! (`account_id`, `session_id`) theo cấu trúc — `session_id`
//! không bao giờ là khóa map trần, cùng `session_id` dưới hai
//! tài khoản là hai bản ghi độc lập, thu hồi một phía không chạm
//! phía kia. Register/revoke/check ở bất kỳ facade store nào đều
//! thấy cùng một bản ghi: thu hồi một phía là chết ở cả hai.
//!
//! # Hợp đồng
//!
//! - Thứ tự khóa toàn cục duy nhất: mutex của store đang thao tác
//!   → sổ phiên → sổ grant. Hai ngoại lệ giữ cả hai store, cùng
//!   chiều bundle → dev inner: facade genesis
//!   ([`crate::account_creation_endpoint`], không chạm sổ
//!   phiên/grant) và `complete_join` của endpoint lời mời
//!   ([`crate::invite_endpoint`], guard probe `bundles` giữ qua
//!   composite kho dev: `bundles` → dev `inner` → sổ phiên).
//!   Cùng chiều nên không vòng khóa với mọi thao tác còn lại
//!   (tối đa một store); cấm đường ngược dev → bundle.
//!   Guard sổ phiên ([`SessionLedgerGuard`], `pub(crate)`) được
//!   giữ suốt critical section của mọi thao tác có kiểm phiên
//!   (sáu thao tác bundle, `with_live_presenter_session`, mười
//!   thao tác kho dev) để thu hồi từ phía kia không chen giữa
//!   kiểm phiên và domain/swap/closure. Hiệu ứng thu hồi phiên
//!   theo thiết bị (revoke-device/cancel pending) chỉ áp lên sổ
//!   sống tại điểm commit sau grant commit/self-check thành
//!   công, không áp sớm: mọi lỗi giữ phiên nguyên vẹn.
//! - Cổng tồn tại giữ nguyên từng phía và kiểm trước khi khóa
//!   sổ: register/revoke cũ qua bundle đòi tài khoản đã genesis
//!   ở bundle, qua kho dev đòi slot sổ; ngoại lệ duy nhất
//!   logout presenter bind bộ ba không cổng genesis (tài khoản
//!   vắng vẫn `Ok` idempotent, giết được phiên register phía
//!   kho dev); genesis/seed không chạm
//!   sổ, entry tạo lười ở register đầu tiên, vắng entry là sổ
//!   rỗng, genesis phía thứ hai không xóa phiên đã register
//!   phía đầu. Bất đối xứng còn lại: register qua kho dev không
//!   kiểm thiết bị `Revoked` (chỉ facade bundle kiểm) — login
//!   thật sau này bắt buộc qua facade bundle.
//! - Bản ghi bind `session_id` với đúng một `device_id` trong
//!   phạm vi một tài khoản: đối chiếu bộ ba (tài khoản khóa map,
//!   `session_id`, thiết bị trình diện), không quét toàn cục
//!   chéo tài khoản. Trường private, `Debug` che toàn bộ, không
//!   getter/lookup công khai (oracle tồn tại phiên); thao tác
//!   trên ledger/guard là `pub(crate)`, handle công khai chỉ để
//!   clone/inject vào hai store.
//! - `expires_at` theo từng bản ghi do server cấp lúc register
//!   (chính sách tuổi phiên là quyết định của tầng cấp phiên,
//!   module này không đặt hằng policy nào); `issued_at` là mốc
//!   server tin cậy tương đương `server_now`, cấm future-date.
//!   Register thuần theo thứ tự duy nhất: (a)
//!   `expires_at <= issued_at` → `InvalidWindow`, không chạm
//!   sổ; (b) prune mọi bản ghi `expires_at <= issued_at` (so
//!   sánh trực tiếp, không cộng/trừ, không phân biệt đã thu
//!   hồi, giữ thứ tự bản ghi còn lại, không `swap_remove`);
//!   (c) trùng định danh trên sổ đã prune; (d) trần trên sổ đã
//!   prune; (e) append. Không API prune tường minh cho worker:
//!   retention chỉ chạy kèm register cửa sổ hợp lệ, và từ chối
//!   trùng/đầy trần vẫn đã prune bản ghi hết hạn khác (chỉ
//!   `InvalidWindow` giữ sổ nguyên vẹn). Invariant định danh
//!   hạ tường minh: `session_id` không tái dùng khi còn bản
//!   ghi (chưa hết hạn tại mốc register mới, kể cả đã thu hồi
//!   và chưa tới `issued_at`); sau prune tái dùng được nếu
//!   caller cấp lại — hàng rào là mint UUID tươi phía server,
//!   rủi ro mint lỗi cấp lại đúng UUID + thiết bị thì
//!   credential cũ sống trong cửa sổ mới (khác thiết bị thì
//!   scope cũ mismatch). Một trần phiên duy nhất cho một tài
//!   khoản do [`SessionLedger`] sở hữu (chối 0 lúc dựng), đếm
//!   bản ghi còn giữ sau prune: bản ghi sống/đã thu hồi chưa
//!   hết hạn chiếm trần tới `expires_at` (tombstone), đầy là
//!   chối, không evict bản ghi chưa hết hạn. Bound toàn cục
//!   suy được từ trần tài khoản của hai store nhân trần phiên
//!   vì register bị cổng tồn tại của một trong hai store chặn.
//! - Check hợp lệ đúng khi bản ghi tồn tại, đúng thiết bị,
//!   `issued_at <= now < expires_at` và chưa thu hồi; so sánh
//!   mốc trực tiếp, không phép trừ (không tràn số ở cực trị).
//!   Không đối chiếu `verified_at` của scope: tươi scope là cổng
//!   riêng của endpoint.
//! - Quét tuyến tính theo `session_id`, cố ý không `Hash` cho
//!   [`AuthSessionId`] (xem doc kiểu đó: `Hash` là kênh trích
//!   byte). Residual timing: `register` nay quét prune
//!   `retain` O(trần) trên toàn sổ trước quét trùng dừng sớm;
//!   `check`/`revoke` và quét trùng của `register` dừng sớm ở
//!   bản ghi trùng `session_id`, nên thời gian chạy phụ thuộc
//!   độ dài sổ, số bản ghi hết hạn bị prune, vị trí bản ghi và
//!   tồn tại hay không — không constant-time, và ánh xạ lỗi
//!   generic ở endpoint không xóa kênh này; trần mỗi tài khoản
//!   chỉ chặn độ lớn của kênh. Khi nối thật phải đo/đánh giá kênh timing này (trần
//!   nhỏ, cấu trúc tra cứu không qua `Hash` trích byte, hoặc
//!   quét không dừng sớm) thay vì tuyên bố đã kín.
//! - Revoke idempotent: thu hồi phiên không tồn tại/đã thu hồi
//!   là no-op ở tầng hàm thuần này; store quyết lỗi tài khoản
//!   không tồn tại. Mutex sổ poison là fail-closed
//!   [`SessionLedgerError::Poisoned`] cho cả hai store, không hồi
//!   phục; panic khi giữ guard (domain/closure) giết phiên cả
//!   hai phía — đúng hướng fail-closed của một sổ. Ngược lại
//!   poison slot kho dev vẫn không chặn register/revoke/kiểm
//!   phiên vì sổ tách khỏi trạng thái poison của bản ghi sổ.
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Fake/in-memory một tiến trình: chưa xác thực thật (đã có
//!   facade login fake qua bundle + logout presenter fake
//!   bind bộ ba, vẫn chưa auth/login/logout thật), chưa
//!   persistence; mất khi restart. Session được kiểm ở sáu
//!   thao tác sổ thiết bị, chín thao tác đơn pub + một composite chuyển két và mười thao
//!   tác kho dev (genesis bootstrap miễn kiểm qua facade fake
//!   [`crate::account_creation_endpoint`], BLOCK expose HTTP
//!   genesis khi chưa có luồng xác thực thật + rate-limit) —
//!   nay trên một sổ duy nhất, BLOCK hai sổ phiên đã gỡ; các
//!   BLOCK còn lại (HTTP genesis expose,
//!   auth/login/logout thật, nối endpoint thật, timing) nguyên
//!   vẹn. Brick vĩnh viễn do bản ghi hết hạn đã gỡ nhờ prune
//!   kèm register, nhưng không tuyên bố hết brick tuyệt đối:
//!   residual là bản ghi sống/đã thu hồi chưa hết hạn vẫn chiếm
//!   trần tới `expires_at` nên churn login/logout trong TTL
//!   vẫn brick register mới tới `expires_at` xa nhất, bound
//!   theo cấu hình TTL của tầng cấp phiên; retention ngắn hơn
//!   theo `revoked_at` hoãn tường minh. Đồng hồ nhảy tới rồi
//!   lùi: register mốc tương lai prune phiên chưa hết hạn theo
//!   đồng hồ thật (mass-logout fail-closed), bản ghi đã prune
//!   không hồi sinh khi đồng hồ lùi, còn bản ghi hết hạn chưa
//!   prune vẫn hồi sinh khi đồng hồ lùi vào cửa sổ — residual
//!   nguyên vẹn. Chưa persistence/worker dọn nền (tài khoản
//!   không register nữa giữ bản ghi tới register kế hoặc
//!   restart mất sổ). Không phải bằng chứng G1/production/AC,
//!   không khóa crypto.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use duovault_domain::ids::{AccountId, DeviceId};
use duovault_domain::invite::UnixSeconds;

use crate::auth_scope::AuthSessionId;

/// Một bản ghi phiên đăng nhập của một tài khoản: bind phiên với
/// thiết bị, cửa sổ hiệu lực `[issued_at, expires_at)` do server
/// cấp lúc register, cờ thu hồi. Trường private, `Debug` che
/// toàn bộ định danh/mốc.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoredAuthSession {
    session_id: AuthSessionId,
    device_id: DeviceId,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    revoked: bool,
}

impl fmt::Debug for StoredAuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredAuthSession(..)")
    }
}

/// Lý do register bị chối ở tầng hàm thuần; store ánh xạ sang lỗi
/// nội bộ của nó, ra ngoài chỉ mã generic. `Debug` chỉ nhãn.
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // qua API store chưa có call-site thật, xem doc module
pub(crate) enum RegisterSessionError {
    /// `expires_at <= issued_at`: cửa sổ hiệu lực rỗng/âm;
    /// không chạm sổ, không prune.
    InvalidWindow,
    /// `session_id` còn bản ghi sau prune (chưa hết hạn tại
    /// `issued_at`, sống/đã thu hồi/chưa tới `issued_at`):
    /// không tái dùng khi bản ghi còn được giữ.
    DuplicateSessionId,
    /// Đã chạm trần số bản ghi còn giữ sau prune của tài
    /// khoản: không evict bản ghi chưa hết hạn.
    CapacityFull,
}

impl fmt::Debug for RegisterSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidWindow => "InvalidWindow",
            Self::DuplicateSessionId => "DuplicateSessionId",
            Self::CapacityFull => "CapacityFull",
        })
    }
}

/// Đăng ký một phiên mới vào sổ của một tài khoản. Thứ tự duy
/// nhất: (a) `expires_at <= issued_at` →
/// [`RegisterSessionError::InvalidWindow`], không chạm sổ;
/// (b) prune mọi bản ghi `expires_at <= issued_at` (so sánh
/// trực tiếp, không cộng/trừ, không phân biệt đã thu hồi, giữ
/// thứ tự bản ghi còn lại); (c) trùng định danh trên sổ đã
/// prune; (d) trần trên sổ đã prune; (e) append. Từ chối
/// trùng/đầy trần vẫn đã prune bản ghi hết hạn khác; chỉ
/// `InvalidWindow` giữ `sessions` nguyên vẹn.
///
/// `issued_at` là mốc server tin cậy tương đương `server_now`,
/// cấm future-date: mốc tương lai prune cả phiên chưa hết hạn
/// theo đồng hồ thật (mass-logout fail-closed, residual ở doc
/// module). `session_id` không tái dùng khi còn bản ghi; sau
/// prune caller cấp lại được — hàng rào là mint UUID tươi phía
/// server, mint lỗi cấp lại đúng UUID + thiết bị thì credential
/// cũ sống trong cửa sổ mới.
///
/// # Errors
/// [`RegisterSessionError`] theo thứ tự trên.
#[allow(dead_code)] // qua API store chưa có call-site thật, xem doc module
pub(crate) fn register(
    sessions: &mut Vec<StoredAuthSession>,
    session_id: AuthSessionId,
    device_id: DeviceId,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    max_sessions: usize,
) -> Result<(), RegisterSessionError> {
    if expires_at <= issued_at {
        return Err(RegisterSessionError::InvalidWindow);
    }
    sessions.retain(|session| session.expires_at > issued_at);
    if sessions
        .iter()
        .any(|session| session.session_id == session_id)
    {
        return Err(RegisterSessionError::DuplicateSessionId);
    }
    if sessions.len() >= max_sessions {
        return Err(RegisterSessionError::CapacityFull);
    }
    sessions.push(StoredAuthSession {
        session_id,
        device_id,
        issued_at,
        expires_at,
        revoked: false,
    });
    Ok(())
}

/// Đối chiếu phiên trình diện trong sổ của một tài khoản: hợp lệ
/// đúng khi bản ghi tồn tại, bind đúng `device_id`, chưa thu hồi
/// và `issued_at <= now < expires_at`. Quét tuyến tính, dừng ở
/// bản ghi trùng định danh (định danh duy nhất nên không quét
/// tiếp khi lệch thiết bị).
#[must_use]
pub(crate) fn check(
    sessions: &[StoredAuthSession],
    session_id: AuthSessionId,
    device_id: DeviceId,
    now: UnixSeconds,
) -> bool {
    sessions
        .iter()
        .find(|session| session.session_id == session_id)
        .is_some_and(|session| {
            session.device_id == device_id
                && !session.revoked
                && session.issued_at <= now
                && now < session.expires_at
        })
}

/// Thu hồi một phiên theo định danh, idempotent: không tồn tại
/// hoặc đã thu hồi là no-op.
#[allow(dead_code)] // qua API store chưa có call-site thật, xem doc module
pub(crate) fn revoke(sessions: &mut [StoredAuthSession], session_id: AuthSessionId) {
    if let Some(session) = sessions
        .iter_mut()
        .find(|session| session.session_id == session_id)
    {
        session.revoked = true;
    }
}

/// Thu hồi một phiên chỉ khi bản ghi bind đúng thiết bị
/// trình diện (logout presenter): sai thiết bị/không tồn tại/
/// đã thu hồi đều no-op không phân biệt, bản ghi máy khác
/// không bị giết.
pub(crate) fn revoke_bound(
    sessions: &mut [StoredAuthSession],
    session_id: AuthSessionId,
    device_id: DeviceId,
) {
    // Dừng ở bản ghi trùng session_id như `check` (duy nhất
    // trong tài khoản), rồi mới so thiết bị: không quét tiếp
    // qua bản ghi sai thiết bị (kênh timing).
    if let Some(session) = sessions
        .iter_mut()
        .find(|session| session.session_id == session_id)
        && session.device_id == device_id
    {
        session.revoked = true;
    }
}

/// Thu hồi mọi phiên của tài khoản, idempotent.
#[allow(dead_code)] // qua API store chưa có call-site thật, xem doc module
pub(crate) fn revoke_all(sessions: &mut [StoredAuthSession]) {
    for session in sessions {
        session.revoked = true;
    }
}

/// Thu hồi mọi phiên bind với một thiết bị, idempotent; phiên
/// của thiết bị khác không đổi.
pub(crate) fn revoke_for_device(sessions: &mut [StoredAuthSession], device_id: DeviceId) {
    for session in sessions
        .iter_mut()
        .filter(|session| session.device_id == device_id)
    {
        session.revoked = true;
    }
}

/// Lỗi của sổ phiên dùng chung: trần không hợp lệ lúc dựng, hoặc
/// mutex poison fail-closed. `Debug` chỉ nhãn, không mã công khai.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SessionLedgerError {
    /// Trần phiên bằng 0.
    InvalidLimits,
    /// Mutex sổ đã poison; không hồi phục dữ liệu.
    Poisoned,
}

impl fmt::Debug for SessionLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLimits => "SessionLedgerError::InvalidLimits",
            Self::Poisoned => "SessionLedgerError::Poisoned",
        })
    }
}

impl fmt::Display for SessionLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLimits => "invalid session ledger limits",
            Self::Poisoned => "session ledger poisoned",
        })
    }
}

impl std::error::Error for SessionLedgerError {}

/// Sổ phiên đăng nhập duy nhất dùng chung cho bundle thiết bị và
/// kho dev (hợp đồng ở doc module). Handle clone được: hai store
/// phải nhận clone của **cùng** một handle. Không `Default`, không
/// getter/lookup/thao tác phiên công khai — bề mặt công khai chỉ
/// dựng + clone để inject; `Debug` che toàn bộ.
#[derive(Clone)]
pub struct SessionLedger {
    inner: Arc<Mutex<HashMap<AccountId, Vec<StoredAuthSession>>>>,
    max_sessions_per_account: usize,
}

impl fmt::Debug for SessionLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionLedger(..)")
    }
}

impl SessionLedger {
    /// Dựng sổ rỗng với trần bản ghi phiên còn giữ cho một tài
    /// khoản (sống/đã thu hồi chưa hết hạn tại mốc register
    /// mới; bản ghi hết hạn bị prune kèm register, đầy trên sổ
    /// đã prune là chối, không evict bản ghi chưa hết hạn).
    ///
    /// # Errors
    /// [`SessionLedgerError::InvalidLimits`] khi trần bằng 0.
    pub fn new(max_sessions_per_account: usize) -> Result<Self, SessionLedgerError> {
        if max_sessions_per_account == 0 {
            return Err(SessionLedgerError::InvalidLimits);
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            max_sessions_per_account,
        })
    }

    /// Khóa sổ, trả guard giữ suốt critical section của thao tác
    /// gọi. Thứ tự khóa: mutex store → sổ này → sổ grant; cấm
    /// đường ngược sổ → store. Poison là fail-closed.
    pub(crate) fn lock(&self) -> Result<SessionLedgerGuard<'_>, SessionLedgerError> {
        self.inner
            .lock()
            .map(|guard| SessionLedgerGuard {
                accounts: guard,
                max_sessions_per_account: self.max_sessions_per_account,
            })
            .map_err(|_| SessionLedgerError::Poisoned)
    }
}

/// Guard sổ phiên đang khóa: mọi thao tác phiên của hai store đi
/// qua đây, khóa theo (`account_id`, `session_id`). Giữ guard
/// suốt thao tác có kiểm phiên (doc module); thả guard giữa kiểm
/// và domain/swap là vi phạm hợp đồng một sổ.
pub(crate) struct SessionLedgerGuard<'a> {
    accounts: MutexGuard<'a, HashMap<AccountId, Vec<StoredAuthSession>>>,
    max_sessions_per_account: usize,
}

impl fmt::Debug for SessionLedgerGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionLedgerGuard(..)")
    }
}

impl SessionLedgerGuard<'_> {
    /// Đối chiếu bộ ba (tài khoản, `session_id`, thiết bị) theo
    /// `now`; vắng entry là sổ rỗng, lệch mọi nguyên nhân là
    /// `false` gộp.
    pub(crate) fn check(
        &self,
        account_id: AccountId,
        session_id: AuthSessionId,
        device_id: DeviceId,
        now: UnixSeconds,
    ) -> bool {
        self.accounts
            .get(&account_id)
            .is_some_and(|sessions| check(sessions, session_id, device_id, now))
    }

    /// Register phiên mới; entry tài khoản tạo lười tại đây.
    /// Thứ tự của hàm thuần: cửa sổ → prune hết hạn theo
    /// `issued_at` → trùng → trần → append; `InvalidWindow`
    /// không prune, từ chối trùng/đầy trần vẫn đã prune bản
    /// ghi hết hạn khác (entry rỗng vừa tạo không phải bản ghi
    /// phiên, check vẫn `false` như vắng entry).
    ///
    /// # Errors
    /// [`RegisterSessionError`] theo thứ tự trên.
    pub(crate) fn register(
        &mut self,
        account_id: AccountId,
        session_id: AuthSessionId,
        device_id: DeviceId,
        issued_at: UnixSeconds,
        expires_at: UnixSeconds,
    ) -> Result<(), RegisterSessionError> {
        let sessions = self.accounts.entry(account_id).or_default();
        register(
            sessions,
            session_id,
            device_id,
            issued_at,
            expires_at,
            self.max_sessions_per_account,
        )
    }

    /// Thu hồi một phiên của tài khoản, idempotent.
    pub(crate) fn revoke(&mut self, account_id: AccountId, session_id: AuthSessionId) {
        if let Some(sessions) = self.accounts.get_mut(&account_id) {
            revoke(sessions, session_id);
        }
    }

    /// Thu hồi phiên presenter bind đúng thiết bị, idempotent
    /// (logout; vắng entry/sai thiết bị đều no-op).
    pub(crate) fn revoke_if_bound(
        &mut self,
        account_id: AccountId,
        session_id: AuthSessionId,
        device_id: DeviceId,
    ) {
        if let Some(sessions) = self.accounts.get_mut(&account_id) {
            revoke_bound(sessions, session_id, device_id);
        }
    }

    /// Thu hồi mọi phiên của tài khoản, idempotent.
    pub(crate) fn revoke_all(&mut self, account_id: AccountId) {
        if let Some(sessions) = self.accounts.get_mut(&account_id) {
            revoke_all(sessions);
        }
    }

    /// Thu hồi mọi phiên bind với một thiết bị của tài khoản,
    /// idempotent; phiên thiết bị khác/tài khoản khác không đổi.
    pub(crate) fn revoke_for_device(&mut self, account_id: AccountId, device_id: DeviceId) {
        if let Some(sessions) = self.accounts.get_mut(&account_id) {
            revoke_for_device(sessions, device_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn session_id() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
    }

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(1_700_000_000 + offset)
    }

    #[test]
    fn register_check_window_boundaries_and_device_binding() {
        let device = DeviceId::new();
        let other = DeviceId::new();
        let id = session_id();
        let mut sessions = Vec::new();
        register(&mut sessions, id, device, at(100), at(200), 4).unwrap();
        // Biên nửa mở [issued_at, expires_at): issued qua,
        // expires - 1 qua, expires chối, trước issued chối.
        assert!(check(&sessions, id, device, at(100)));
        assert!(check(&sessions, id, device, at(199)));
        assert!(!check(&sessions, id, device, at(200)));
        assert!(!check(&sessions, id, device, at(99)));
        // Đúng phiên sai thiết bị và phiên chưa register đều chối.
        assert!(!check(&sessions, id, other, at(150)));
        assert!(!check(&sessions, session_id(), device, at(150)));
        // Cực trị mốc: so sánh trực tiếp, không tràn/panic.
        let edge = session_id();
        register(
            &mut sessions,
            edge,
            device,
            UnixSeconds::new(i64::MIN),
            UnixSeconds::new(i64::MAX),
            4,
        )
        .unwrap();
        assert!(check(&sessions, edge, device, UnixSeconds::new(i64::MIN)));
        assert!(!check(&sessions, edge, device, UnixSeconds::new(i64::MAX)));
    }

    #[test]
    fn register_rejects_invalid_window_duplicate_while_retained_and_capacity() {
        let device = DeviceId::new();
        let id = session_id();
        let mut sessions = Vec::new();
        // expires == issued và expires < issued đều chối, sổ rỗng.
        assert_eq!(
            register(&mut sessions, id, device, at(100), at(100), 4),
            Err(RegisterSessionError::InvalidWindow)
        );
        assert_eq!(
            register(&mut sessions, id, device, at(100), at(99), 4),
            Err(RegisterSessionError::InvalidWindow)
        );
        assert!(sessions.is_empty());

        register(&mut sessions, id, device, at(0), at(100), 2).unwrap();
        // Trùng định danh khi đang sống và khi đã thu hồi nhưng
        // chưa hết hạn đều chối, kể cả bind thiết bị khác.
        assert_eq!(
            register(&mut sessions, id, DeviceId::new(), at(0), at(100), 2),
            Err(RegisterSessionError::DuplicateSessionId)
        );
        revoke(&mut sessions, id);
        assert_eq!(
            register(&mut sessions, id, device, at(50), at(300), 2),
            Err(RegisterSessionError::DuplicateSessionId)
        );
        assert_eq!(sessions.len(), 1);
        // Sau expires_at bản ghi bị prune kèm register: cùng
        // định danh cấp lại được trong cửa sổ mới.
        register(&mut sessions, id, device, at(200), at(300), 2).unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(check(&sessions, id, device, at(250)));

        // Đầy trần trên sổ đã prune: CapacityFull, phiên cũ
        // nguyên vẹn không evict.
        let second = session_id();
        register(&mut sessions, second, device, at(200), at(300), 2).unwrap();
        assert_eq!(
            register(&mut sessions, session_id(), device, at(200), at(300), 2),
            Err(RegisterSessionError::CapacityFull)
        );
        assert_eq!(sessions.len(), 2);
        assert!(check(&sessions, second, device, at(250)));
    }

    #[test]
    fn prune_boundary_expires_equal_issued_reuse_other_device() {
        let device = DeviceId::new();
        let other = DeviceId::new();
        let id = session_id();
        let mut sessions = Vec::new();
        register(&mut sessions, id, device, at(0), at(100), 4).unwrap();
        // expires == issued của register mới: bản ghi cũ bị
        // prune, định danh tái dùng được kể cả bind thiết bị
        // khác; scope thiết bị cũ mismatch với bản ghi mới.
        register(&mut sessions, id, other, at(100), at(200), 4).unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(check(&sessions, id, other, at(100)));
        assert!(!check(&sessions, id, device, at(100)));
        assert!(!check(&sessions, id, device, at(150)));

        // expires == issued + 1: bản ghi còn nguyên, trùng chối.
        let retained = session_id();
        register(&mut sessions, retained, device, at(0), at(101), 4).unwrap();
        assert_eq!(
            register(&mut sessions, retained, other, at(100), at(200), 4),
            Err(RegisterSessionError::DuplicateSessionId)
        );
        assert!(check(&sessions, retained, device, at(100)));
    }

    #[test]
    fn full_cap_expired_pruned_revoked_unexpired_tombstone_until_expires() {
        let device = DeviceId::new();
        // Trần đầy toàn bản ghi hết hạn: register tại mốc
        // >= expires thành công, không brick.
        let mut sessions = Vec::new();
        for _ in 0..2 {
            register(&mut sessions, session_id(), device, at(0), at(100), 2).unwrap();
        }
        let fresh = session_id();
        register(&mut sessions, fresh, device, at(100), at(200), 2).unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(check(&sessions, fresh, device, at(150)));

        // Trần đầy bản ghi đã thu hồi chưa hết hạn: tombstone
        // chiếm trần tới expires_at, check chết, trùng chối;
        // register tại mốc >= expires của chúng thành công.
        let mut sessions = Vec::new();
        let (a, b) = (session_id(), session_id());
        register(&mut sessions, a, device, at(0), at(1_000), 2).unwrap();
        register(&mut sessions, b, device, at(0), at(1_000), 2).unwrap();
        revoke(&mut sessions, a);
        revoke(&mut sessions, b);
        assert!(!check(&sessions, a, device, at(500)));
        assert_eq!(
            register(&mut sessions, a, device, at(500), at(2_000), 2),
            Err(RegisterSessionError::DuplicateSessionId)
        );
        assert_eq!(
            register(&mut sessions, session_id(), device, at(500), at(2_000), 2),
            Err(RegisterSessionError::CapacityFull)
        );
        assert_eq!(sessions.len(), 2);
        let after = session_id();
        register(&mut sessions, after, device, at(1_000), at(2_000), 2).unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(check(&sessions, after, device, at(1_500)));
    }

    #[test]
    fn invalid_window_future_no_prune_duplicate_fail_still_prunes() {
        let device = DeviceId::new();
        let live = session_id();
        let mut sessions = Vec::new();
        register(&mut sessions, live, device, at(0), at(1_000), 4).unwrap();
        // InvalidWindow với issued tương lai xa không chạm sổ:
        // phiên cũ vẫn sống và trùng vẫn chối.
        assert_eq!(
            register(
                &mut sessions,
                session_id(),
                device,
                at(10_000),
                at(9_999),
                4
            ),
            Err(RegisterSessionError::InvalidWindow)
        );
        assert_eq!(sessions.len(), 1);
        assert!(check(&sessions, live, device, at(500)));
        assert_eq!(
            register(&mut sessions, live, device, at(500), at(2_000), 4),
            Err(RegisterSessionError::DuplicateSessionId)
        );

        // Duplicate-fail vẫn prune bản ghi hết hạn khác (giữ
        // thứ tự hai bản ghi còn lại xen kẽ bản ghi hết hạn):
        // len giảm và register tiếp vào chỗ đã dọn thành công.
        let expired = session_id();
        let second_live = session_id();
        let mut sessions = Vec::new();
        register(&mut sessions, expired, device, at(0), at(100), 4).unwrap();
        register(&mut sessions, live, device, at(0), at(1_000), 4).unwrap();
        register(&mut sessions, session_id(), device, at(0), at(100), 4).unwrap();
        register(&mut sessions, second_live, device, at(0), at(1_000), 4).unwrap();
        assert_eq!(
            register(&mut sessions, live, device, at(200), at(2_000), 4),
            Err(RegisterSessionError::DuplicateSessionId)
        );
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].session_id, live);
        assert_eq!(sessions[1].session_id, second_live);
        let next = session_id();
        register(&mut sessions, next, device, at(200), at(2_000), 4).unwrap();
        assert_eq!(sessions.len(), 3);
        assert_eq!(sessions[2].session_id, next);
        assert!(check(&sessions, next, device, at(250)));
    }

    #[test]
    fn future_issued_retained_and_pruned_record_never_resurrects() {
        let device = DeviceId::new();
        // Phiên future-issued chưa hết hạn không bị prune bởi
        // register mốc sớm hơn, trùng vẫn chối.
        let future = session_id();
        let mut sessions = Vec::new();
        register(&mut sessions, future, device, at(1_000), at(2_000), 4).unwrap();
        register(&mut sessions, session_id(), device, at(0), at(500), 4).unwrap();
        assert_eq!(sessions.len(), 2);
        assert!(check(&sessions, future, device, at(1_500)));
        assert_eq!(
            register(&mut sessions, future, device, at(0), at(500), 4),
            Err(RegisterSessionError::DuplicateSessionId)
        );

        // Rollback: bản ghi hết hạn chưa prune vẫn sống khi
        // đồng hồ lùi vào cửa sổ (residual); một khi đã prune
        // kèm register thì check mốc trước expires không hồi
        // sinh.
        let old = session_id();
        let mut sessions = Vec::new();
        register(&mut sessions, old, device, at(0), at(100), 4).unwrap();
        assert!(check(&sessions, old, device, at(50)));
        // Qua expires_at thì chết, đồng hồ lùi vào cửa sổ khi
        // chưa prune thì hồi sinh (residual).
        assert!(!check(&sessions, old, device, at(100)));
        assert!(!check(&sessions, old, device, at(150)));
        assert!(check(&sessions, old, device, at(50)));
        register(&mut sessions, session_id(), device, at(100), at(200), 4).unwrap();
        assert!(!check(&sessions, old, device, at(50)));
    }

    #[test]
    fn prune_extremes_min_and_max_no_panic() {
        let device = DeviceId::new();
        let other = DeviceId::new();
        let id = session_id();
        let mut sessions = Vec::new();
        // [i64::MIN, i64::MIN + 1): prune tại issued = MIN + 1,
        // định danh tái dùng được với cửa sổ tới i64::MAX.
        register(
            &mut sessions,
            id,
            device,
            UnixSeconds::new(i64::MIN),
            UnixSeconds::new(i64::MIN + 1),
            2,
        )
        .unwrap();
        register(
            &mut sessions,
            id,
            other,
            UnixSeconds::new(i64::MIN + 1),
            UnixSeconds::new(i64::MAX),
            2,
        )
        .unwrap();
        assert_eq!(sessions.len(), 1);
        // expires = i64::MAX không bao giờ bị prune: register
        // mốc MAX - 1 giữ nguyên bản ghi (trùng chối, đầy trần
        // khi thêm bản ghi thứ hai), InvalidWindow tại MAX
        // không prune, không panic.
        let second = session_id();
        register(
            &mut sessions,
            second,
            device,
            UnixSeconds::new(i64::MAX - 1),
            UnixSeconds::new(i64::MAX),
            2,
        )
        .unwrap();
        assert_eq!(
            register(
                &mut sessions,
                id,
                device,
                UnixSeconds::new(i64::MAX - 1),
                UnixSeconds::new(i64::MAX),
                2,
            ),
            Err(RegisterSessionError::DuplicateSessionId)
        );
        assert_eq!(
            register(
                &mut sessions,
                session_id(),
                device,
                UnixSeconds::new(i64::MAX - 1),
                UnixSeconds::new(i64::MAX),
                2,
            ),
            Err(RegisterSessionError::CapacityFull)
        );
        assert_eq!(
            register(
                &mut sessions,
                session_id(),
                device,
                UnixSeconds::new(i64::MAX),
                UnixSeconds::new(i64::MAX),
                2,
            ),
            Err(RegisterSessionError::InvalidWindow)
        );
        assert_eq!(sessions.len(), 2);
        assert!(check(&sessions, id, other, UnixSeconds::new(i64::MAX - 1)));
    }

    #[test]
    fn revoke_variants_idempotent_and_debug_redacted() {
        let device = DeviceId::new();
        let other = DeviceId::new();
        let (a, b, c) = (session_id(), session_id(), session_id());
        let mut sessions = Vec::new();
        for (id, owner) in [(a, device), (b, device), (c, other)] {
            register(&mut sessions, id, owner, at(0), at(1_000), 8).unwrap();
        }
        // Revoke một phiên: lặp lại và phiên không tồn tại no-op.
        revoke(&mut sessions, a);
        revoke(&mut sessions, a);
        revoke(&mut sessions, session_id());
        assert!(!check(&sessions, a, device, at(10)));
        assert!(check(&sessions, b, device, at(10)));
        // Revoke theo thiết bị: chỉ phiên của thiết bị đó chết.
        revoke_for_device(&mut sessions, device);
        revoke_for_device(&mut sessions, device);
        assert!(!check(&sessions, b, device, at(10)));
        assert!(check(&sessions, c, other, at(10)));
        // Revoke tất cả: lặp lại vẫn no-op.
        revoke_all(&mut sessions);
        revoke_all(&mut sessions);
        assert!(!check(&sessions, c, other, at(10)));

        // Debug che toàn bộ: không định danh/mốc nào lộ.
        for rendered in [format!("{:?}", sessions[0]), format!("{:#?}", sessions[0])] {
            assert_eq!(rendered, "StoredAuthSession(..)");
            assert!(!rendered.contains(&device.to_string()));
            assert!(!rendered.contains("1700000000"));
        }
        assert_eq!(
            format!("{:?}", RegisterSessionError::DuplicateSessionId),
            "DuplicateSessionId"
        );
    }
}
