//! Endpoint đổi cấu hình space fake một thao tác:
//! [`SpaceConfigurationEndpoint::change_configuration`] phía
//! chủ trên máy chính, nối composite domain năm aggregate
//! trong kho dev (cấu hình + vòng đời + audit + sổ space +
//! sổ tài khoản) với journal hiệu ứng cấu hình fake, hủy lời
//! mời đang chờ thật và tiêu thụ grant §4.4 hai pha trong
//! một critical section kho, sau admission rate-limit một
//! trục account-chủ và probe máy chính phía bundle thiết bị.
//! Chưa nối binary/router/`main`/HTTP; dữ liệu giả/in-memory
//! một tiến trình, không phải bằng chứng G1/production/AC
//! nào, không tick gate/nâng AC/khóa crypto.
//!
//! # Hợp đồng
//!
//! - Endpoint mượn tường minh đúng bốn trục lúc dựng
//!   ([`SpaceConfigurationEndpoint::new`] arity 4): kho dev,
//!   bundle thiết bị, limiter đổi cấu hình kiểu riêng
//!   ([`crate::space_configuration_change_rate_limiter`]) và
//!   trần tuổi scope (giây) do cấu hình server chốt. Cấm
//!   `Default`/`Option` store/bundle/limiter, cấm limiter tự
//!   tạo trong endpoint: thiếu bất kỳ trục nào là không dựng
//!   được endpoint, không có đường đổi cấu hình không probe
//!   máy chính/không gác tần suất. Hai store phải dùng chung
//!   **một sổ phiên + một sổ grant duy nhất** (inject clone
//!   cùng handle lúc dựng cả hai store): hai sổ phiên riêng
//!   là phiên phía này không thấy phía kia, hai sổ grant
//!   riêng là split-brain replay (burn/applied phía bundle
//!   không nhìn thấy phía kho dev và ngược lại) — type system
//!   không chặn được miswiring đó, kỷ luật wiring + test chéo
//!   một handle là hàng rào duy nhất ở tầng fake.
//! - Assertion server-resolved sealed trục
//!   ([`ServerResolvedSpaceConfigurationChangeAssertion`])
//!   tiêu hao theo giá trị trên **mọi** đường kể cả bị từ
//!   chối: `space_id`, chủ space, `operation_id`, cấu hình đề
//!   xuất [`SpaceConfig`], grant §4.4
//!   [`SensitiveActionGrant`], binding grant kỳ vọng server
//!   tính độc lập ([`ServerExpectedGrantBinding`], cấm chép
//!   từ grant/request — chép thì đối chiếu tự khớp và vô
//!   nghĩa), và mượn `&` aggregate khóa tài khoản
//!   [`AccountAccountLock`] + `&` aggregate đổi email
//!   [`AccountEmailChange`] của chính chủ. Constructor
//!   `pub(crate)` sealed ngoài crate, trường private, không
//!   `Clone`/`Default`/`From`/getter phơi trục nhạy cảm,
//!   `Debug` che. Thiếu record khóa là **từ chối theo kiểu**:
//!   tham chiếu khóa bắt buộc, cấm `Option`/suy `Unlocked`
//!   mặc định khi tài khoản cũ thiếu bản ghi (migration
//!   tường minh fail-closed phía tầng gọi, genesis
//!   `account_lock` trong bundle tạo tài khoản là nguồn trục
//!   `Locked`). Caller không trình snapshot/restriction/
//!   evidence/fingerprint/eligibility: restriction suy tại
//!   endpoint duy nhất bằng
//!   `lock.restriction(pending_initiator)` với initiator từ
//!   `email_change.restriction()`, snapshot/evidence/
//!   fingerprint suy/mint trong bound của kho.
//! - Thứ tự cổng cố định: (1) `require_fresh` theo
//!   `server_now` duy nhất; (2) cổng khớp scope — chủ
//!   assertion, `account_id` aggregate khóa và `account_id`
//!   aggregate đổi email đều bằng `scope.account_id()` — lệch
//!   là lỗi generic **không chạm bundle/kho dev, không đốt
//!   quota**; (3) admission rate-limit đúng **một lần** trên
//!   trục `scope.account_id()` (khóa limiter nhả trước khóa
//!   bundle/store; tiêu hao không hoàn/reset kể cả
//!   probe/store từ chối, chối admission không ghi mốc,
//!   exact-retry đốt quota không bypass — cấm retry mù, doc
//!   limiter); (4) probe bundle đòi thiết bị scope là
//!   `TrustedPrimary` hiện tại của chủ (derivation đầy đủ;
//!   vắng/corrupt/grandfather/secondary/`Revoked`/unknown
//!   đều generic, kho dev không chạm, quota đã đốt — residual
//!   dưới; guard probe bind tên giữ qua lần gọi bound, cấm
//!   `let _ =`, thứ tự khóa `bundles` → dev `inner` → sổ
//!   phiên → sổ grant); (5) đúng **một** lần gọi kho bound
//!   trong lúc giữ guard probe (kho kiểm phiên presenter
//!   trước take bundle, claim chủ slot, tiền-kiểm
//!   fence/journal/ô lời mời, snapshot/evidence/fingerprint
//!   suy-mint trong khóa, grant prepare/commit hai pha cùng
//!   critical section, composite domain năm aggregate,
//!   journal hiệu ứng + hủy lời mời thật — thứ tự chi tiết ở
//!   doc bound của kho). Không auto-retry/refresh: thử lại
//!   mint assertion/grant tươi cùng trục intent.
//! - Hạn chế hai trục xét lại lúc tiêu thụ trong domain kể
//!   cả `NoChange` và exact-retry: tài khoản `Locked` (kể cả
//!   `UnlockPending`) chối mọi presenter; chờ đổi email mất
//!   email cũ chỉ chặn phía thiết bị khởi tạo (presenter là
//!   thiết bị scope đã gắn exact với bằng chứng), presenter
//!   khác thiết bị khởi tạo qua được trục chờ; `Unlocked` +
//!   `Idle` không hạn chế. Grant mint trước khi hạn chế xuất
//!   hiện không lách được: restriction suy từ aggregate tại
//!   chính lần gọi này, domain xét lại trên snapshot.
//! - Grant cùng critical section kho: `prepare` trước
//!   domain; lệch tuple/binding/operation/space/proposed
//!   hoặc ngoài cửa sổ là cháy grant + generic, domain không
//!   chạy; domain chối thì grant **không cháy** (token drop,
//!   dùng lại được bằng grant tươi cùng trục); đổi thật/
//!   `NoChange` tươi mới `commit_applied` sau composite;
//!   exact-retry chỉ ack khi bản ghi grant `Applied` khớp
//!   mọi trục (ack-candidate) + verify token thuộc sổ của
//!   kho + domain nhận diện exact-retry — cấm commit hai
//!   lần, replay lệch trục không ack và không áp dụng tươi.
//! - Ô lời mời phân loại tại `now` trong bound **trước**
//!   grant `prepare`/domain: `Consumed { Pending }` (ứng
//!   viên đã tiêu hao, đang chờ chủ xác nhận) chặn mọi lần
//!   gọi này — abort generic `space.configuration_not_available`
//!   nguyên trạng (grant không cháy, cấu hình/audit/hai sổ/
//!   journal/lời mời không đổi; quota admission đã đốt như
//!   mọi abort tiền-kiểm), chủ phải `reject_join` riêng
//!   trước khi đổi cấu hình; lần thử đang chờ không sống qua
//!   điều khoản cấu hình mới. Chặn cả `NoChange`/exact-retry
//!   ack fail-closed (ack-loss dưới).
//! - Hiệu ứng: thông báo thành viên/xóa cache chỉ ghi
//!   journal cấu hình fake riêng trong bundle kho (trần
//!   fail-closed tiền-kiểm, dedup `operation_id`,
//!   exact-retry/`NoChange` không ghi thêm, không trả ra
//!   caller); hủy lời mời chỉ thực thi thật
//!   `invite_slot.cancel_current(owner, now)` cùng critical
//!   section khi tiền-kiểm ô là `Active` (chưa thành viên,
//!   hiệu ứng domain `InvalidatePendingInvite`) và kết cục
//!   đuôi phải exact `Cancelled` — khác là bất nhất nội bộ
//!   poison fail-closed, tiền-kiểm bảo đảm không xảy ra sau
//!   domain commit. Ô vắng/trạng thái cuối
//!   (`Cancelled`/`Superseded`/`Expired`/`Consumed` kết cục
//!   cuối): effect đã xử lý no-op, vẫn ghi bản ghi journal
//!   `InvalidatePendingInvite` theo hình đóng domain
//!   "(nếu có)" nhưng không gọi cancel và bản ghi **không**
//!   chứng minh đã hủy lời mời nào. Audit + cả hai sổ khử trùng lặp
//!   ghi trong domain composite, advance `policy_version`
//!   vòng đời thực thi trong domain.
//! - Outcome đúng ba phân loại
//!   [`SpaceConfigurationChangeOutcome::Applied`]/
//!   [`SpaceConfigurationChangeOutcome::AlreadyApplied`]/
//!   [`SpaceConfigurationChangeOutcome::NoChange`], không
//!   phơi hiệu ứng/sequence/generation/`policy_version`,
//!   không `Clone`, `Debug` che. Mọi nguyên nhân từ chối gộp
//!   một [`SpaceConfigurationEndpointError`] generic duy
//!   nhất, `public_code` `space.configuration_not_available`
//!   từ contracts, không pass-through mã kho/domain/grant/
//!   bundle, không `retry_after`, không `source()`.
//!
//! # Giới hạn trung thực / residual
//!
//! - Aggregate khóa/email do caller giữ và trình theo tham
//!   chiếu từng lần gọi: caller swap aggregate của tài khoản
//!   khác bị cổng khớp scope chặn, nhưng swap bản cũ cùng tài
//!   khoản (vd bản `Unlocked` trước khi khóa) hay drop
//!   aggregate là kỷ luật caller — endpoint không có slot
//!   account trong store để đối chiếu generation, và cố ý
//!   không thêm slot đó ở slice fake này. G1 thật đọc record
//!   khóa/email trong cùng một transaction CAS với năm
//!   aggregate đích + grant + outbox.
//! - Journal hiệu ứng cấu hình là journal fake trong kho:
//!   không phải outbox, mất khi restart như mọi dữ liệu kho,
//!   không dispatch thông báo/xóa cache thật, không resolve
//!   người nhận thật, wiring thật không được dedup theo
//!   journal này thay outbox/audit domain. Trần 64 bản ghi là
//!   trần fake fail-closed generic (đầy là abort nguyên
//!   trạng trước mutation, không mã lỗi riêng).
//! - Fingerprint ý định phía app deterministic nhưng mờ:
//!   trộn không mật mã ràng buộc siêu tập trục ý định, domain
//!   chỉ so bằng/khác 0; chuẩn hóa digest + thuật toán khóa ở
//!   G2, kỷ luật call-site trình đúng cấu hình đề xuất của
//!   thao tác đã qua cổng §4.4 (binding grant mờ cũng vậy:
//!   server tính độc lập, fake không chứng minh được tính độc
//!   lập của binding kỳ vọng trong assertion).
//! - Ack-loss: probe máy chính + kiểm phiên + hạn chế +
//!   phân loại ô lời mời xét trước phân loại exact-retry nên
//!   máy bị revoke/bundle hỏng/phiên chết/tài khoản bị khóa/
//!   ô lời mời thành `Consumed { Pending }` sau khi thao tác
//!   đã ghi là generic mất ack, cấm nới probe/hạn chế/chặn
//!   pending cho exact-retry (ack không bằng chứng presenter
//!   hiện tại là đường lách). Ack exact-retry còn đòi grant
//!   trình kèm còn trong cửa sổ bằng chứng của nó **và cùng
//!   phương thức xác thực lại (reauth method) với bản ghi
//!   grant `Applied` đã tiêu thụ** — ack-candidate của sổ
//!   grant so exact `method` của grant tươi với bản ghi cũ,
//!   đổi phương thức (vd mật khẩu két → sinh trắc) là generic
//!   mất ack dù mọi trục intent khác khớp: grant hết cửa sổ
//!   hay lệch reauth method đều generic và mất ack của
//!   operation đó (không suy ack từ sổ ngoài cửa sổ grant/
//!   khác phương thức). Sửa trạng thái (gồm `reject_join`
//!   lần thử pending) rồi thử lại exact cùng trục intent,
//!   cùng reauth method, với grant còn cửa sổ nhận ack,
//!   không ghi thêm.
//! - Contention guard bundles: probe derivation đầy đủ +
//!   giữ guard qua bound serialize thao tác lời mời/đổi cấu
//!   hình trên cùng bundle store fake; spam đổi cấu hình bị
//!   limiter 10/giờ account-chủ gác nhưng chi phí probe mỗi
//!   lần thử vẫn là khuếch đại, timing oracle probe (chặn
//!   limiter/probe nhanh hơn gọi store lộ trạng thái máy/
//!   bundle) không bị lỗi generic xóa. Sybil nhiều tài
//!   khoản-chủ, nhỏ giọt 10/giờ không trần ngày, limiter
//!   tươi mỗi request/đa instance chia quota: residual doc
//!   limiter.
//! - Snapshot tài khoản `Active`/membership `Active(Owner)`/
//!   thiết bị `Active(Primary)` suy trong bound từ genesis +
//!   phiên sống + claim chủ slot + guard probe máy chính,
//!   không đọc hàng tài khoản/đóng tài khoản riêng: fake
//!   không có trục trạng thái tài khoản trong store, G1 đọc
//!   trong transaction. Pha vòng đời xét tại mint bằng chứng
//!   ủy quyền trong cùng critical section, không re-check
//!   riêng tại consume ngoài hàng rào epoch/`policy_version`.
//! - **BLOCK HTTP** nguyên: chưa DTO/xác thực thật/resolver
//!   mint assertion/router/`main`, constructor assertion
//!   `pub(crate)` sealed ngoài crate nhưng kỷ luật mint phía
//!   server trong crate vẫn là hàng rào; cấm facade `pub`
//!   nhận ID/cấu hình/binding trần rồi mint hộ.
//!
//! Tripwire `compile_fail` dưới đây chỉ gác đúng các hình
//! dạng đã xét với crate ngoài (constructor assertion đúng
//! arity hiện tại, `Clone`/`Default`/struct-literal/`From`
//! của assertion, `Default` endpoint/outcome). Disclaimer
//! blindness, gồm **arity-blindness tường minh**: mỗi block
//! chỉ đỏ khi đúng tên + arity + hình dạng đó tái xuất hiện
//! gọi/dựng được từ ngoài crate; chúng không chặn
//! rename/tên khác, arity khác, vị trí/kiểu tham số khác,
//! free function, trait method/impl hay wrapper ở nơi khác —
//! chữ ký đổi arity thì lời gọi trong block vẫn không biên
//! dịch nên block vẫn xanh, tức tripwire không pin chữ ký
//! hiện tại. Doctest từ crate ngoài cũng không phân biệt
//! vắng mặt/private/`pub(crate)`/`cfg(test)`: mọi dạng đều
//! không gọi được từ ngoài nên xanh như nhau, không pin
//! visibility nội bộ; mức sealed dựa vào visibility +
//! review + grep inventory, không dựa riêng doctest. Chúng
//! cũng **không** chứng minh kỷ luật mint assertion/binding
//! trong crate, aggregate khóa/email là bản hiện tại, hai
//! store dùng chung một sổ phiên/grant, hay HTTP tương lai
//! an toàn.
//!
//! ```compile_fail
//! use duovault_app::space_configuration_endpoint::ServerResolvedSpaceConfigurationChangeAssertion;
//! let _minted = ServerResolvedSpaceConfigurationChangeAssertion::from_server_resolved_space_configuration_change(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::space_configuration_endpoint::ServerResolvedSpaceConfigurationChangeAssertion;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<ServerResolvedSpaceConfigurationChangeAssertion<'_>>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::space_configuration_endpoint::ServerResolvedSpaceConfigurationChangeAssertion;
//! let _assertion = ServerResolvedSpaceConfigurationChangeAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::space_configuration_endpoint::ServerResolvedSpaceConfigurationChangeAssertion;
//! let _assertion = ServerResolvedSpaceConfigurationChangeAssertion {
//!     space_id: todo!(),
//!     owner_account_id: todo!(),
//!     operation_id: todo!(),
//!     proposed: todo!(),
//!     grant: todo!(),
//!     expected_grant_binding: todo!(),
//!     account_lock: todo!(),
//!     email_change: todo!(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::space_configuration_endpoint::{
//!     ServerResolvedSpaceConfigurationChangeAssertion, SpaceConfigurationEndpoint,
//!     SpaceConfigurationChangeOutcome,
//! };
//! fn defaults() {
//!     let _ = SpaceConfigurationEndpoint::default();
//!     let _ = SpaceConfigurationChangeOutcome::default();
//! }
//! fn from_tuple(
//!     value: (
//!         duovault_domain::ids::SpaceId,
//!         duovault_domain::ids::AccountId,
//!     ),
//! ) -> ServerResolvedSpaceConfigurationChangeAssertion<'static> {
//!     ServerResolvedSpaceConfigurationChangeAssertion::from(value)
//! }
//! ```

use std::fmt;

use duovault_domain::account_lock::AccountAccountLock;
use duovault_domain::email_change::AccountEmailChange;
use duovault_domain::ids::{AccountId, SpaceConfigOperationId, SpaceId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::sensitive_action::{AccountRestriction, SensitiveActionGrant};
use duovault_domain::space_config::SpaceConfig;

use crate::atomic_grant::ServerExpectedGrantBinding;
use crate::auth_scope::AuthenticatedScope;
use crate::device_registry_bundle::DeviceRegistryBundleStore;
use crate::in_memory_dev_store::{
    InMemoryDevStore, SpaceConfigurationChangeOutcome as StoreChangeOutcome,
};
use crate::space_configuration_change_rate_limiter::SpaceConfigurationChangeRateLimiter;

/// Lỗi endpoint đổi cấu hình duy nhất, generic không chi
/// tiết: mọi nguyên nhân từ chối (doc module) đều là lỗi
/// unit này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SpaceConfigurationEndpointError;

impl SpaceConfigurationEndpointError {
    /// Mã công khai generic duy nhất, đúng hằng contracts
    /// `SPACE_CONFIGURATION_NOT_AVAILABLE`; không
    /// pass-through mã kho/domain/grant/bundle/limiter.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        duovault_contracts::SPACE_CONFIGURATION_NOT_AVAILABLE
    }
}

impl fmt::Debug for SpaceConfigurationEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceConfigurationEndpointError")
    }
}

impl fmt::Display for SpaceConfigurationEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("space configuration not available")
    }
}

impl std::error::Error for SpaceConfigurationEndpointError {}

/// Assertion server-resolved cho một lần đổi cấu hình: bind
/// exact space/chủ/operation/cấu hình đề xuất, kèm grant
/// §4.4, binding grant kỳ vọng server tính độc lập và mượn
/// aggregate khóa + đổi email hiện tại của chính chủ để suy
/// restriction hai trục. Trường private, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`, không getter phơi
/// trục nhạy cảm, tiêu hao theo giá trị trên **mọi** đường
/// của
/// [`SpaceConfigurationEndpoint::change_configuration`] kể
/// cả bị từ chối (thử lại phải resolve assertion/grant tươi
/// cùng trục intent). Constructor `pub(crate)` sealed ngoài
/// crate, kỷ luật mint call-site phía server trong crate
/// (doc module); không mang snapshot/restriction/evidence/
/// fingerprint/eligibility — các trục đó suy/mint trong
/// endpoint/bound. Tham chiếu khóa bắt buộc: thiếu record
/// khóa là assertion không dựng được, cấm `Option`/suy
/// `Unlocked`.
pub struct ServerResolvedSpaceConfigurationChangeAssertion<'a> {
    space_id: SpaceId,
    owner_account_id: AccountId,
    operation_id: SpaceConfigOperationId,
    proposed: SpaceConfig,
    grant: SensitiveActionGrant,
    expected_grant_binding: ServerExpectedGrantBinding,
    account_lock: &'a AccountAccountLock,
    email_change: &'a AccountEmailChange,
}

impl<'a> ServerResolvedSpaceConfigurationChangeAssertion<'a> {
    /// Dựng từ kết quả server đã resolve space này thuộc đúng
    /// chủ này, kèm operation/cấu hình đề xuất của đúng thao
    /// tác đã qua cổng §4.4, grant của thao tác đó, binding kỳ
    /// vọng server tự tính độc lập (cấm chép từ grant/request)
    /// và aggregate khóa/email hiện tại của chủ; kỷ luật
    /// call-site, không phải bằng chứng mật mã (doc module).
    /// Chỉ mint sát lúc gọi, không cache qua request.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    // Chỉ fixture test mint hôm nay; resolver đổi cấu hình tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_resolved_space_configuration_change(
        space_id: SpaceId,
        owner_account_id: AccountId,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        grant: SensitiveActionGrant,
        expected_grant_binding: ServerExpectedGrantBinding,
        account_lock: &'a AccountAccountLock,
        email_change: &'a AccountEmailChange,
    ) -> Self {
        Self {
            space_id,
            owner_account_id,
            operation_id,
            proposed,
            grant,
            expected_grant_binding,
            account_lock,
            email_change,
        }
    }
}

impl fmt::Debug for ServerResolvedSpaceConfigurationChangeAssertion<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerResolvedSpaceConfigurationChangeAssertion(..)")
    }
}

/// Kết cục đổi cấu hình thành công, nội bộ phía server: đúng
/// ba phân loại, không hiệu ứng/sequence/generation/
/// `policy_version`, không `Clone`/`Copy`/`Default`/
/// `Serialize`, `Debug` che; cấm serialize/log outcome (doc
/// module). `Ok` chứa `NoChange`/`AlreadyApplied` không
/// đồng nghĩa cấu hình vừa đổi lần này: caller match biến
/// thể.
#[must_use]
#[derive(PartialEq, Eq)]
pub enum SpaceConfigurationChangeOutcome {
    /// Đổi thật tươi lần này: audit + hai sổ + advance
    /// `policy_version` + journal hiệu ứng/hủy lời mời đã ghi
    /// trong cùng critical section kho.
    Applied,
    /// Exact-retry thao tác `Applied` đã ghi: ack sau probe
    /// máy chính + grant ack + domain nhận diện exact, không
    /// ghi thêm gì.
    AlreadyApplied,
    /// Đề xuất bằng cấu hình hiện tại (tươi ghi cả hai sổ +
    /// commit grant, hoặc exact-retry của lần `NoChange` đã
    /// ghi ack không ghi thêm): không audit/journal/hiệu ứng,
    /// `policy_version` không đổi.
    NoChange,
}

impl fmt::Debug for SpaceConfigurationChangeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceConfigurationChangeOutcome(..)")
    }
}

/// Suy restriction hai trục duy nhất từ aggregate khóa +
/// đổi email: initiator chờ từ `email_change.restriction()`
/// giao vào `lock.restriction(pending_initiator)` qua phép
/// hợp thuần [`compose_restriction`]. Trục chờ lạ
/// (`Locked`/`Unknown` từ aggregate email, không tới được
/// theo construction của nó) là `None` fail-closed để
/// caller chối generic trước admission, cấm suy thấp hơn.
fn derive_restriction(
    account_lock: &AccountAccountLock,
    email_change: &AccountEmailChange,
) -> Option<AccountRestriction> {
    compose_restriction(email_change.restriction(), account_lock)
}

/// Phép hợp thuần hai trục restriction: trục email
/// `email_restriction` (từ `email_change.restriction()`)
/// giao vào aggregate khóa. `Pending...` phải giữ nguyên
/// initiator khi giao vào `account_lock.restriction(...)`
/// — bỏ initiator (`restriction(None)`) là nới trục chờ
/// thành không hạn chế phía thiết bị khởi tạo, test
/// `compose_restriction_pending_initiator_axis_pinned` pin
/// đúng dòng hợp này. Trục email lạ (`Locked`/`Unknown`)
/// là `None` fail-closed, cấm suy thấp hơn.
fn compose_restriction(
    email_restriction: AccountRestriction,
    account_lock: &AccountAccountLock,
) -> Option<AccountRestriction> {
    let pending_initiator = match email_restriction {
        AccountRestriction::None => None,
        AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator } => Some(initiator),
        AccountRestriction::Locked { .. } | AccountRestriction::Unknown => return None,
    };
    Some(account_lock.restriction(pending_initiator))
}

/// Endpoint đổi cấu hình space fake một thao tác phía chủ
/// trên máy chính; hợp đồng ở doc module. Mượn kho dev +
/// bundle thiết bị (probe máy chính presenter) + limiter đổi
/// cấu hình kiểu riêng, trần tuổi scope là cấu hình server.
pub struct SpaceConfigurationEndpoint<'a> {
    store: &'a InMemoryDevStore,
    bundle_store: &'a DeviceRegistryBundleStore,
    limiter: &'a SpaceConfigurationChangeRateLimiter,
    max_scope_age_secs: u64,
}

impl fmt::Debug for SpaceConfigurationEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceConfigurationEndpoint(..)")
    }
}

impl<'a> SpaceConfigurationEndpoint<'a> {
    /// Dựng endpoint arity 4 với kho dev + bundle thiết bị +
    /// limiter đổi cấu hình mượn tường minh (cấm
    /// `Default`/`Option`/limiter tự tạo: không có đường đổi
    /// cấu hình không probe máy chính/không gác) và trần tuổi
    /// scope (giây) do cấu hình server chốt; không `Default`,
    /// không hằng trong module. `bundle_store` và `store`
    /// phải dùng chung một sổ phiên + một sổ grant duy nhất
    /// (doc module).
    #[must_use]
    pub const fn new(
        store: &'a InMemoryDevStore,
        bundle_store: &'a DeviceRegistryBundleStore,
        limiter: &'a SpaceConfigurationChangeRateLimiter,
        max_scope_age_secs: u64,
    ) -> Self {
        Self {
            store,
            bundle_store,
            limiter,
            max_scope_age_secs,
        }
    }

    /// Chủ đổi cấu hình space exact trong assertion, chủ là
    /// tài khoản của `scope` trên máy chính hiện tại. Thứ tự
    /// cổng cố định ở doc module: scope tươi → cổng khớp
    /// chủ/khóa/email bằng scope (lệch không đốt quota/không
    /// chạm bundle/store) → admission rate-limit đúng một lần
    /// trục account-chủ (tiêu hao không hoàn/reset, exact-
    /// retry đốt quota, chối không ghi mốc) → probe máy chính
    /// phía bundle (chối generic, kho dev không chạm, quota
    /// đã đốt) → đúng một lần gọi kho bound trong lúc giữ
    /// guard probe (kho kiểm phiên presenter, claim chủ,
    /// phân loại ô lời mời tại `now` — `Consumed { Pending }`
    /// abort generic nguyên trạng trước grant, chủ
    /// `reject_join` riêng trước — tiền-kiểm fence/journal,
    /// snapshot/evidence/
    /// fingerprint suy-mint trong khóa, grant prepare/commit
    /// cùng critical section, composite domain năm aggregate,
    /// journal hiệu ứng + hủy lời mời thật). Assertion/grant
    /// tiêu hao theo giá trị trên mọi đường kể cả bị từ chối;
    /// cấm auto-retry/retry mù.
    ///
    /// # Errors
    /// [`SpaceConfigurationEndpointError`] generic duy nhất
    /// cho mọi nguyên nhân, gồm chạm trần rate-limit (doc
    /// module).
    pub fn change_configuration(
        &self,
        scope: &AuthenticatedScope,
        assertion: ServerResolvedSpaceConfigurationChangeAssertion<'_>,
        server_now: UnixSeconds,
    ) -> Result<SpaceConfigurationChangeOutcome, SpaceConfigurationEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| SpaceConfigurationEndpointError)?;
        // Cổng khớp scope trước admission: chủ assertion +
        // account_id hai aggregate khóa/email đều bằng scope,
        // lệch generic không chạm bundle/store, không đốt
        // quota. Restriction suy tại đây từ chính hai aggregate
        // đó, caller không trình giá trị restriction nào.
        if assertion.owner_account_id != scope.account_id()
            || assertion.account_lock.account_id() != scope.account_id()
            || assertion.email_change.account_id() != scope.account_id()
        {
            return Err(SpaceConfigurationEndpointError);
        }
        let Some(restriction) = derive_restriction(assertion.account_lock, assertion.email_change)
        else {
            return Err(SpaceConfigurationEndpointError);
        };
        self.limiter
            .admit_space_configuration_change(scope.account_id(), server_now)?;
        // Probe máy chính sau admission, trước kho dev: mọi
        // lỗi bundle gộp generic, kho dev không chạm, quota
        // admission đã đốt (residual doc module). Guard bind
        // tên giữ qua lần gọi bound duy nhất (cấm `let _ =`),
        // drop sau outcome; thứ tự khóa bundles -> dev inner
        // -> sổ phiên -> sổ grant.
        let primary_probe = self
            .bundle_store
            .probe_owner_primary_device(scope.account_id(), scope.device_id(), server_now)
            .map_err(|_| SpaceConfigurationEndpointError)?;
        // The borrowed facts are only a consistency claim; use the
        // restriction derived from the actual bundle while its guard is held.
        let canonical_restriction = primary_probe.restriction();
        if restriction != canonical_restriction {
            return Err(SpaceConfigurationEndpointError);
        }
        let result = self.store.change_configuration_bound(
            scope,
            assertion.space_id,
            assertion.operation_id,
            assertion.proposed,
            assertion.grant,
            assertion.expected_grant_binding,
            canonical_restriction,
            server_now,
        );
        drop(primary_probe);
        match result {
            Ok(StoreChangeOutcome::Applied) => Ok(SpaceConfigurationChangeOutcome::Applied),
            Ok(StoreChangeOutcome::AlreadyApplied) => {
                Ok(SpaceConfigurationChangeOutcome::AlreadyApplied)
            }
            Ok(StoreChangeOutcome::NoChange) => Ok(SpaceConfigurationChangeOutcome::NoChange),
            Err(_) => Err(SpaceConfigurationEndpointError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic_grant::{AtomicGrantLedger, GrantConsumptionOutcome};
    use crate::auth_scope::{AuthSessionId, VerifiedSpaceOwnershipAssertion};
    use crate::device_registry_bundle::{
        DeviceEntryRow, DeviceRegistryBundle, DeviceRegistryBundleStore,
        DeviceRegistryBundleStoreLimits, DeviceRegistryHeadRow, DeviceStatusRow,
        EnrollmentMethodRow, LastOperationKindRow, LastOperationRow, PendingSlotRow,
    };
    use crate::in_memory_dev_store::{
        DevStoreLimits, SpaceConfigurationEffectKind, fake_space_config_for_test,
    };
    use crate::invite_endpoint::{
        InviteEndpoint, ServerResolvedInviteConsumeAssertion,
        ServerResolvedInviteRejectJoinAssertion,
    };
    use crate::invite_generation_rate_limiter::{
        InviteGenerationRateLimiter, InviteGenerationRateLimiterLimits,
    };
    use crate::invite_issue_rate_limiter::{InviteIssueRateLimiter, InviteIssueRateLimiterLimits};
    use crate::session_registry::SessionLedger;
    use crate::space_configuration_change_rate_limiter::SpaceConfigurationChangeRateLimiterLimits;
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{
        AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
        VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion, plan_account_creation,
    };
    use duovault_domain::account_lock::{
        AccountLockAuthority, AccountLockPasskeyState, AccountLockReason, AccountLockSnapshot,
    };
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::{
        AccountCreationOperationId, AccountLockId, AccountLockOperationId, DeviceId,
        DeviceOperationId, EmailIdentityId, InviteId, JoinAttemptId, SensitiveOperationId,
        VaultBackupOperationId,
    };
    use duovault_domain::invite::{
        ConsumeOutcome, InviteState, JoinEligibility, JoinOutcome, SpaceJoinContext,
    };
    use duovault_domain::lease::{AccessMode, AccountState, DeviceState};
    use duovault_domain::lifecycle::DeleteMode;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, OperationIntentFingerprint,
    };
    use duovault_domain::permission::{DeviceContext, MemberPermissions};
    use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
    use duovault_domain::sensitive_action::{
        AccountRestriction, DeviceTrustState, ReauthenticationMethod, RestrictionInitiator,
        SensitiveAction, SensitiveActionContext, SensitiveActionPolicy, SensitiveGrantBinding,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
    };
    use duovault_domain::space::Role;
    use duovault_domain::space_config::{SpaceConfig, UnknownDevicePolicy};
    use duovault_domain::status::SpaceStatus;
    use duovault_domain::vault_backup::VaultBackupPolicy;
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const MAX_AGE: u64 = 3600;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    #[derive(Clone, Copy)]
    struct Fx {
        owner: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        space: SpaceId,
        email: EmailIdentityId,
    }

    fn fx() -> Fx {
        Fx {
            owner: AccountId::new(),
            device: DeviceId::new(),
            session: AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap(),
            space: SpaceId::new(),
            email: EmailIdentityId::new(),
        }
    }

    fn stores(grant_limit: usize) -> (InMemoryDevStore, DeviceRegistryBundleStore) {
        let sessions = SessionLedger::new(64).unwrap();
        let grants = AtomicGrantLedger::new(grant_limit).unwrap();
        let bundle_store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 32,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            sessions.clone(),
            grants.clone(),
        )
        .unwrap();
        let store =
            InMemoryDevStore::new(DevStoreLimits::new(32, 32, 32).unwrap(), sessions, grants);
        (store, bundle_store)
    }

    fn limiter() -> SpaceConfigurationChangeRateLimiter {
        SpaceConfigurationChangeRateLimiter::new(
            SpaceConfigurationChangeRateLimiterLimits::new(4096).unwrap(),
        )
    }

    fn creation_request(f: Fx) -> (AccountCreationRequest, AccountCreationOperationId) {
        let operation = AccountCreationOperationId::new();
        (
            AccountCreationRequest {
                operation_id: operation,
                account_id: f.owner,
                email_identity: f.email,
                device_id: f.device,
                backup_operation_id: VaultBackupOperationId::new(),
                availability: EmailIdentityAvailability::Available,
                policy: AccountCreationPolicy {
                    max_assertion_window_seconds: 600,
                },
                backup_policy: VaultBackupPolicy {
                    max_assertion_window_seconds: 300,
                    min_retained_complete: 2,
                    max_tracked_snapshots: 6,
                    restore_pin_ttl_seconds: 3600,
                },
                audit_policy: AccountAuditLogPolicy {
                    max_tracked_entries: 100,
                    retention_seconds: 90 * 24 * 60 * 60,
                },
                quota_policy: AccountQuotaLedgerPolicy {
                    max_tracked_entries: 1000,
                    terminal_retention_seconds: 90 * 24 * 60 * 60,
                },
                operation_ledger_policy: AccountOperationLedgerPolicy {
                    max_tracked_entries: 10_000,
                },
                operation_ledger_fingerprint: OperationIntentFingerprint::from_bytes([0x5A; 32]),
                directive_policy: DeviceDirectivePolicy {
                    max_tracked_entries: 100,
                    terminal_retention_seconds: 90 * 24 * 60 * 60,
                    max_assertion_window_seconds: 600,
                },
                now: at(0),
            },
            operation,
        )
    }

    fn genesis_bundle(bundle_store: &DeviceRegistryBundleStore, f: Fx) {
        let (request, operation) = creation_request(f);
        let otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
            f.owner,
            operation,
            f.email,
            at(-60),
            at(240),
        );
        let vault = VerifiedVaultGenesisAssertion::from_server_verification(
            f.owner,
            operation,
            f.device,
            RecoverySetup::File,
            at(-60),
            at(240),
        );
        bundle_store
            .create_genesis_registry(request, otp, vault)
            .unwrap();
    }

    /// Bundle hai máy `Active`: `primary` chính, `secondary`
    /// phụ enroll ở at(100), generation 2 (hình legacy hai
    /// máy của fixture bundle, mẫu `invite_endpoint`).
    fn two_active_bundle(
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
    ) -> DeviceRegistryBundle {
        let entry = |device: DeviceId, enrolled_offset: i64| DeviceEntryRow {
            account_id: account,
            device_id: device,
            status: DeviceStatusRow::Active,
            enrolled_at: at(enrolled_offset),
            revoked_at: None,
        };
        let mut entries = vec![entry(primary, 0), entry(secondary, 100)];
        entries.sort_by_key(|row| row.device_id);
        DeviceRegistryBundle {
            head: DeviceRegistryHeadRow {
                account_id: account,
                primary_device_id: primary,
                generation: 2,
                created_at: at(0),
                last_event_at: at(100),
                last_operation: LastOperationRow {
                    id: Some(DeviceOperationId::new()),
                    kind: Some(LastOperationKindRow::Enroll),
                    recorded_at: Some(at(100)),
                    resulting_primary_device_id: Some(primary),
                    target_device_id: Some(secondary),
                    actor_device_id: Some(primary),
                    enrollment_method: Some(EnrollmentMethodRow::TrustedDeviceApproval),
                    ..LastOperationRow::empty()
                },
                pending_slot: PendingSlotRow::empty(),
            },
            entries,
            refs: Vec::new(),
        }
    }

    fn account_aggregates(f: Fx) -> (AccountAccountLock, AccountEmailChange) {
        let (request, operation) = creation_request(f);
        let otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
            f.owner,
            operation,
            f.email,
            at(-60),
            at(240),
        );
        let vault = VerifiedVaultGenesisAssertion::from_server_verification(
            f.owner,
            operation,
            f.device,
            RecoverySetup::File,
            at(-60),
            at(240),
        );
        let parts = plan_account_creation(request, otp, vault)
            .unwrap()
            .into_parts();
        (parts.account_lock, parts.email_change)
    }

    fn scope(f: Fx, verified_offset: i64) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            f.owner,
            f.device,
            f.session,
            at(verified_offset),
        )
    }

    fn ensure_presenter(
        store: &InMemoryDevStore,
        f: Fx,
        policy_entries: u64,
        session_until_offset: i64,
    ) {
        store
            .insert_account_operation_ledger_genesis(
                &scope(f, 0),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: policy_entries,
                },
                Uuid::new_v4(),
                OperationIntentFingerprint::from_bytes([0x11; 32]),
                at(0),
            )
            .unwrap();
        store
            .register_session(
                f.owner,
                f.device,
                f.session,
                at(-1000),
                at(session_until_offset),
            )
            .unwrap();
    }

    fn insert_slot(store: &InMemoryDevStore, f: Fx, space: SpaceId) {
        store
            .insert_space_slot(
                &scope(f, 0),
                VerifiedSpaceOwnershipAssertion::from_server_verification(space, f.owner),
                fake_space_config_for_test(),
                DeleteMode::Recovery24h,
                at(0),
            )
            .unwrap();
    }

    fn setup(
        grant_limit: usize,
        policy_entries: u64,
    ) -> (
        InMemoryDevStore,
        DeviceRegistryBundleStore,
        SpaceConfigurationChangeRateLimiter,
        Fx,
        AccountAccountLock,
        AccountEmailChange,
    ) {
        let f = fx();
        let (store, bundle_store) = stores(grant_limit);
        genesis_bundle(&bundle_store, f);
        ensure_presenter(&store, f, policy_entries, 1_000_000);
        insert_slot(&store, f, f.space);
        let (lock, email_change) = account_aggregates(f);
        (store, bundle_store, limiter(), f, lock, email_change)
    }

    fn binding_with(digest: u8) -> SensitiveGrantBinding {
        SensitiveGrantBinding {
            param_digest: [digest; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        }
    }

    fn mint_grant(
        f: Fx,
        action: SensitiveAction,
        uuid: Uuid,
        observed_offset: i64,
        valid_offset: i64,
        mint_offset: i64,
    ) -> SensitiveActionGrant {
        authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.owner,
                account_state: AccountState::Active,
                device_id: Some(f.device),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            action,
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.owner,
                    Some(f.device),
                    SensitiveOperationId::from_uuid(uuid).unwrap(),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    at(observed_offset),
                    at(valid_offset),
                    binding_with(1),
                    f.session.session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(mint_offset),
        )
        .unwrap()
    }

    fn grant_for(
        f: Fx,
        space: SpaceId,
        uuid: Uuid,
        observed_offset: i64,
        valid_offset: i64,
        mint_offset: i64,
    ) -> SensitiveActionGrant {
        mint_grant(
            f,
            SensitiveAction::ChangeSpaceConfiguration { space },
            uuid,
            observed_offset,
            valid_offset,
            mint_offset,
        )
    }

    fn lock_account(lock: &mut AccountAccountLock, f: Fx, now_offset: i64) {
        let uuid = Uuid::new_v4();
        let grant = mint_grant(
            f,
            SensitiveAction::LockAccount,
            uuid,
            now_offset - 10,
            now_offset + 290,
            now_offset,
        );
        let snapshot = AccountLockSnapshot {
            account_id: f.owner,
            account_state: AccountState::Active,
            device_id: Some(f.device),
            device_trust: DeviceTrustState::TrustedPrimary,
            restriction: AccountRestriction::None,
            current_email_identity: f.email,
            current_recovery_key_version: 7,
            defensive_passkey_state: AccountLockPasskeyState::Active,
        };
        lock.lock_account(
            AccountLockOperationId::from_uuid(uuid).unwrap(),
            AccountLockId::new(),
            AccountLockReason::Precautionary,
            AccountLockAuthority::TrustedDevice(grant),
            &snapshot,
            at(now_offset),
        )
        .unwrap();
    }

    fn config_with(watermark: bool, cache: bool) -> SpaceConfig {
        SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: false,
            },
            AccessMode::Free,
            None,
            watermark,
            cache,
            UnknownDevicePolicy::Block,
        )
        .unwrap()
    }

    fn expected_binding() -> ServerExpectedGrantBinding {
        ServerExpectedGrantBinding::from_server_computation(binding_with(1))
    }

    fn wrong_binding() -> ServerExpectedGrantBinding {
        ServerExpectedGrantBinding::from_server_computation(binding_with(9))
    }

    #[allow(clippy::too_many_arguments)]
    fn assertion<'a>(
        f: Fx,
        space: SpaceId,
        operation: SpaceConfigOperationId,
        proposed: SpaceConfig,
        grant: SensitiveActionGrant,
        binding: ServerExpectedGrantBinding,
        lock: &'a AccountAccountLock,
        email_change: &'a AccountEmailChange,
    ) -> ServerResolvedSpaceConfigurationChangeAssertion<'a> {
        ServerResolvedSpaceConfigurationChangeAssertion::from_server_resolved_space_configuration_change(
            space,
            f.owner,
            operation,
            proposed,
            grant,
            binding,
            lock,
            email_change,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn try_change(
        store: &InMemoryDevStore,
        bundle_store: &DeviceRegistryBundleStore,
        limiter: &SpaceConfigurationChangeRateLimiter,
        f: Fx,
        uuid: Uuid,
        proposed: SpaceConfig,
        lock: &AccountAccountLock,
        email_change: &AccountEmailChange,
        now_offset: i64,
    ) -> Result<SpaceConfigurationChangeOutcome, SpaceConfigurationEndpointError> {
        let endpoint = SpaceConfigurationEndpoint::new(store, bundle_store, limiter, MAX_AGE);
        endpoint.change_configuration(
            &scope(f, now_offset - 10),
            assertion(
                f,
                f.space,
                SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                proposed,
                grant_for(
                    f,
                    f.space,
                    uuid,
                    now_offset - 10,
                    now_offset + 290,
                    now_offset,
                ),
                expected_binding(),
                lock,
                email_change,
            ),
            at(now_offset),
        )
    }

    fn grant_len(store: &InMemoryDevStore) -> usize {
        store.grant_ledger_for_test().len().unwrap()
    }

    #[allow(clippy::type_complexity)]
    fn inspect(
        store: &InMemoryDevStore,
        f: Fx,
        now_offset: i64,
    ) -> Option<(
        u64,
        SpaceConfig,
        u64,
        u64,
        u64,
        u64,
        u64,
        Vec<crate::in_memory_dev_store::SpaceConfigurationEffectRecord>,
        Option<InviteState>,
    )> {
        store.inspect_space_configuration_for_test(f.space, at(now_offset))
    }

    /// Ứng viên giả tiêu hao lời mời đã seed thành
    /// `Consumed { Pending }` qua `InviteEndpoint` thật trên
    /// cùng handle store/bundle. Limiter issue/generation
    /// tươi chỉ để dựng endpoint: consume/reject không
    /// admission qua hai limiter đó.
    fn consume_seeded_invite_to_pending(
        store: &InMemoryDevStore,
        bundle_store: &DeviceRegistryBundleStore,
        space: SpaceId,
        invite_id: InviteId,
        now_offset: i64,
    ) -> (Fx, JoinAttemptId) {
        let candidate = fx();
        genesis_bundle(bundle_store, candidate);
        ensure_presenter(store, candidate, 10, 1_000_000);
        let issue_limiter =
            InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(4096).unwrap());
        let generation_limiter =
            InviteGenerationRateLimiter::new(InviteGenerationRateLimiterLimits::new(4096).unwrap());
        let invite_endpoint = InviteEndpoint::new(
            store,
            bundle_store,
            &issue_limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let attempt = JoinAttemptId::new();
        let consumed = invite_endpoint
            .consume_invite(
                &scope(candidate, now_offset - 10),
                ServerResolvedInviteConsumeAssertion::from_server_resolved_invite_consume(
                    space,
                    invite_id,
                    candidate.owner,
                    attempt,
                    JoinEligibility::Eligible,
                    SpaceJoinContext {
                        status: SpaceStatus::DraftOrInvited,
                        participant_count: 1,
                    },
                ),
                at(now_offset),
            )
            .unwrap();
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
        (candidate, attempt)
    }

    /// Chủ `reject_join` lần thử đang `Pending` qua
    /// `InviteEndpoint` thật, kết cục phải `Recorded`.
    fn reject_pending_join(
        store: &InMemoryDevStore,
        bundle_store: &DeviceRegistryBundleStore,
        f: Fx,
        invite_id: InviteId,
        candidate: Fx,
        attempt: JoinAttemptId,
        now_offset: i64,
    ) {
        let issue_limiter =
            InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(4096).unwrap());
        let generation_limiter =
            InviteGenerationRateLimiter::new(InviteGenerationRateLimiterLimits::new(4096).unwrap());
        let invite_endpoint = InviteEndpoint::new(
            store,
            bundle_store,
            &issue_limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let rejected = invite_endpoint
            .reject_join(
                &scope(f, now_offset - 10),
                ServerResolvedInviteRejectJoinAssertion::from_server_resolved_invite_reject_join(
                    f.space,
                    invite_id,
                    f.owner,
                    candidate.owner,
                    attempt,
                ),
                at(now_offset),
            )
            .unwrap();
        assert_eq!(
            rejected.outcome(),
            crate::in_memory_dev_store::RejectJoinOutcome::Recorded
        );
    }

    #[test]
    fn applied_fresh_with_member_cache_off_journal_notify_clear_all_advance() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let member = AccountId::new();
        store.seed_space_member_for_test(f.space, member, at(10));
        let before = inspect(&store, f, 1000).unwrap();
        let uuid = Uuid::new_v4();
        let proposed = config_with(true, false);
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            proposed,
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::Applied);
        let after = inspect(&store, f, 1000).unwrap();
        assert_eq!(after.0, before.0 + 1, "fence +1");
        assert_eq!(after.1, proposed);
        assert_eq!(after.2, before.2 + 1, "config generation +1");
        assert_eq!(after.3, before.3 + 1, "policy version +1");
        assert_eq!(after.4, before.4 + 1, "audit sequence +1");
        assert_eq!(after.5, before.5 + 1, "space ledger generation +1");
        assert_eq!(after.6, before.6 + 1, "space ledger sequence +1");
        assert_eq!(after.7.len(), 2);
        assert_eq!(
            after.7[0].kind(),
            SpaceConfigurationEffectKind::NotifyMemberBeforeNextView
        );
        assert_eq!(
            after.7[1].kind(),
            SpaceConfigurationEffectKind::ClearMemberCacheOnNextConnect
        );
        assert_eq!(after.7[0].target_account(), Some(member));
        assert_eq!(after.7[1].target_account(), Some(member));
        assert_eq!(
            after.7[0].operation_id(),
            SpaceConfigOperationId::from_uuid(uuid).unwrap()
        );
        assert_eq!(after.7[0].occurred_at(), at(1000));
        assert_eq!(after.7[1].occurred_at(), at(1000));
        let ledger = store.inspect_account_ledger_for_test(f.owner).unwrap();
        assert_eq!(
            ledger,
            (2, 3, 2, 2),
            "account ledger fence/gen/entries/seq +1"
        );
        assert_eq!(grant_len(&store), 1);
        assert_eq!(limiter.stamp_count_for_test(f.owner), 1);
    }

    #[test]
    fn applied_fresh_member_cache_stays_on_journal_notify_only() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let member = AccountId::new();
        store.seed_space_member_for_test(f.space, member, at(10));
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            Uuid::new_v4(),
            config_with(false, true),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::Applied);
        let after = inspect(&store, f, 1000).unwrap();
        assert_eq!(after.7.len(), 1);
        assert_eq!(
            after.7[0].kind(),
            SpaceConfigurationEffectKind::NotifyMemberBeforeNextView
        );
        assert_eq!(after.7[0].target_account(), Some(member));
    }

    #[test]
    fn applied_fresh_no_member_cancels_active_invite_for_real() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        store.seed_active_invite_for_test(f.space, InviteId::new(), at(10));
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            Uuid::new_v4(),
            config_with(false, true),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::Applied);
        let after = inspect(&store, f, 1000).unwrap();
        assert_eq!(after.7.len(), 1);
        assert_eq!(
            after.7[0].kind(),
            SpaceConfigurationEffectKind::InvalidatePendingInvite
        );
        assert_eq!(after.7[0].target_account(), None);
        assert_eq!(
            after.8,
            Some(InviteState::Cancelled),
            "invite cancelled for real"
        );
    }

    #[test]
    fn applied_fresh_no_member_no_invite_journal_noop_record() {
        // Ô vắng: effect Invalidate đã xử lý no-op vẫn ghi bản
        // ghi journal theo hình đóng "(nếu có)"; bản ghi không
        // chứng minh đã hủy lời mời nào (doc module).
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            Uuid::new_v4(),
            config_with(false, false),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::Applied);
        let after = inspect(&store, f, 1000).unwrap();
        assert_eq!(after.7.len(), 1);
        assert_eq!(
            after.7[0].kind(),
            SpaceConfigurationEffectKind::InvalidatePendingInvite
        );
        assert_eq!(after.8, None);
    }

    #[test]
    fn consumed_pending_invite_blocks_change_unchanged_grant_reusable_after_reject() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let invite_id = InviteId::new();
        store.seed_active_invite_for_test(f.space, invite_id, at(10));
        // Ứng viên tiêu hao thật qua InviteEndpoint thành
        // Consumed { Pending }.
        let (candidate, attempt) =
            consume_seeded_invite_to_pending(&store, &bundle_store, f.space, invite_id, 100);
        let pending = InviteState::Consumed {
            by: candidate.owner,
            attempt,
            outcome: JoinOutcome::Pending,
        };
        let before = inspect(&store, f, 1000).unwrap();
        assert_eq!(before.8, Some(pending));
        let account_ledger_before = store.inspect_account_ledger_for_test(f.owner).unwrap();
        assert_eq!(grant_len(&store), 0);
        // Đổi cấu hình thật khi Pending: generic nguyên trạng,
        // grant không cháy, quota admission đã đốt.
        let uuid = Uuid::new_v4();
        let proposed = config_with(false, true);
        let blocked = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            proposed,
            &lock,
            &email_change,
            1000,
        )
        .unwrap_err();
        assert_eq!(blocked.public_code(), "space.configuration_not_available");
        assert_eq!(
            inspect(&store, f, 1000).unwrap(),
            before,
            "config/audit/space ledger/journal/invite unchanged"
        );
        assert_eq!(
            store.inspect_account_ledger_for_test(f.owner).unwrap(),
            account_ledger_before,
            "account ledger unchanged"
        );
        assert_eq!(grant_len(&store), 0, "grant not burned");
        assert_eq!(limiter.stamp_count_for_test(f.owner), 1, "quota burned");
        // Chặn cả NoChange fail-closed (doc module).
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                fake_space_config_for_test(),
                &lock,
                &email_change,
                1500,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 1500).unwrap(), before);
        assert_eq!(grant_len(&store), 0);
        assert_eq!(limiter.stamp_count_for_test(f.owner), 2);
        // Chủ reject_join riêng qua InviteEndpoint, rồi cùng
        // operation/grant trục đổi thành công (grant dùng lại
        // được vì chưa cháy).
        reject_pending_join(
            &store,
            &bundle_store,
            f,
            invite_id,
            candidate,
            attempt,
            2000,
        );
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            proposed,
            &lock,
            &email_change,
            3000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::Applied);
        let after = inspect(&store, f, 3000).unwrap();
        assert_eq!(after.1, proposed);
        // Trạng thái cuối Consumed { Rejected }: bản ghi
        // Invalidate là effect no-op đã xử lý, lời mời giữ
        // nguyên kết cục cuối, không hủy gì thêm.
        assert_eq!(after.7.len(), 1);
        assert_eq!(
            after.7[0].kind(),
            SpaceConfigurationEffectKind::InvalidatePendingInvite
        );
        assert_eq!(
            after.8,
            Some(InviteState::Consumed {
                by: candidate.owner,
                attempt,
                outcome: JoinOutcome::Rejected,
            })
        );
        assert_eq!(grant_len(&store), 1);
        assert_eq!(limiter.stamp_count_for_test(f.owner), 3);
    }

    #[test]
    fn exact_retry_blocked_while_join_pending_acks_after_reject() {
        // Pin ack-loss fail-closed (doc module): thao tác đã
        // ghi, ô lời mời thành Consumed { Pending } sau đó
        // thì exact-retry không ack — generic nguyên trạng,
        // quota đốt, grant không commit hai lần. Chủ
        // reject_join xong, exact-retry cùng trục intent +
        // cùng reauth method + grant còn cửa sổ nhận ack
        // AlreadyApplied, không ghi thêm.
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let uuid = Uuid::new_v4();
        let proposed = config_with(false, true);
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            proposed,
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::Applied);
        assert_eq!(grant_len(&store), 1);
        // Lời mời mới phát hành sau thao tác, ứng viên tiêu
        // hao thành Consumed { Pending }.
        let invite_id = InviteId::new();
        store.seed_active_invite_for_test(f.space, invite_id, at(1100));
        let (candidate, attempt) =
            consume_seeded_invite_to_pending(&store, &bundle_store, f.space, invite_id, 1200);
        let before = inspect(&store, f, 2000).unwrap();
        assert_eq!(
            before.8,
            Some(InviteState::Consumed {
                by: candidate.owner,
                attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        let account_ledger_before = store.inspect_account_ledger_for_test(f.owner).unwrap();
        // Exact-retry khi Pending: chặn trước grant/domain,
        // không ack AlreadyApplied.
        let blocked = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            proposed,
            &lock,
            &email_change,
            2000,
        )
        .unwrap_err();
        assert_eq!(blocked.public_code(), "space.configuration_not_available");
        assert_eq!(
            inspect(&store, f, 2000).unwrap(),
            before,
            "config/audit/space ledger/journal/invite unchanged"
        );
        assert_eq!(
            store.inspect_account_ledger_for_test(f.owner).unwrap(),
            account_ledger_before,
            "account ledger unchanged"
        );
        assert_eq!(grant_len(&store), 1, "no double commit");
        assert_eq!(limiter.stamp_count_for_test(f.owner), 2, "quota burned");
        // Reject riêng, rồi exact-retry nhận ack, không ghi
        // thêm ngoài kết cục lời mời đã Reject.
        reject_pending_join(
            &store,
            &bundle_store,
            f,
            invite_id,
            candidate,
            attempt,
            3000,
        );
        let after_reject = inspect(&store, f, 4000).unwrap();
        assert_eq!(
            after_reject.8,
            Some(InviteState::Consumed {
                by: candidate.owner,
                attempt,
                outcome: JoinOutcome::Rejected,
            })
        );
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            proposed,
            &lock,
            &email_change,
            4000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::AlreadyApplied);
        assert_eq!(
            inspect(&store, f, 4000).unwrap(),
            after_reject,
            "ack writes nothing"
        );
        assert_eq!(grant_len(&store), 1, "no double commit");
        assert_eq!(limiter.stamp_count_for_test(f.owner), 3);
    }

    #[test]
    fn applied_fresh_expired_invite_journal_noop_record_invite_unchanged() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        store.seed_active_invite_for_test(f.space, InviteId::new(), at(10));
        // Quá 72 giờ: trạng thái cuối Expired tại now.
        let now_offset = 10 + 72 * 60 * 60;
        let before = inspect(&store, f, now_offset).unwrap();
        assert_eq!(before.8, Some(InviteState::Expired));
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            Uuid::new_v4(),
            config_with(false, true),
            &lock,
            &email_change,
            now_offset,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::Applied);
        let after = inspect(&store, f, now_offset).unwrap();
        assert_eq!(after.7.len(), 1);
        assert_eq!(
            after.7[0].kind(),
            SpaceConfigurationEffectKind::InvalidatePendingInvite,
            "terminal no-op processed record, not a real cancel"
        );
        assert_eq!(after.8, Some(InviteState::Expired), "invite unchanged");
    }

    #[test]
    fn no_change_fresh_records_both_ledgers_no_audit_no_journal() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let before = inspect(&store, f, 1000).unwrap();
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            Uuid::new_v4(),
            fake_space_config_for_test(),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::NoChange);
        let after = inspect(&store, f, 1000).unwrap();
        assert_eq!(after.0, before.0 + 1);
        assert_eq!(after.1, before.1);
        assert_eq!(after.2, before.2 + 1, "config generation +1");
        assert_eq!(after.3, before.3, "policy version unchanged");
        assert_eq!(after.4, before.4, "audit unchanged");
        assert_eq!(after.5, before.5 + 1);
        assert_eq!(after.6, before.6 + 1);
        assert!(after.7.is_empty(), "no journal");
        assert_eq!(
            store.inspect_account_ledger_for_test(f.owner).unwrap(),
            (2, 3, 2, 2)
        );
        assert_eq!(grant_len(&store), 1);
    }

    #[test]
    fn exact_retry_applied_acks_no_new_writes_burns_quota() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let uuid = Uuid::new_v4();
        let proposed = config_with(false, true);
        let _ = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            proposed,
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        let before = inspect(&store, f, 2000).unwrap();
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            proposed,
            &lock,
            &email_change,
            2000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::AlreadyApplied);
        assert_eq!(inspect(&store, f, 2000).unwrap(), before, "no new writes");
        assert_eq!(grant_len(&store), 1, "no double commit");
        assert_eq!(
            limiter.stamp_count_for_test(f.owner),
            2,
            "retry burns quota"
        );
    }

    #[test]
    fn exact_retry_no_change_acks_no_new_writes() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let uuid = Uuid::new_v4();
        let _ = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            fake_space_config_for_test(),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        let before = inspect(&store, f, 2000).unwrap();
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            fake_space_config_for_test(),
            &lock,
            &email_change,
            2000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::NoChange);
        assert_eq!(inspect(&store, f, 2000).unwrap(), before);
        assert_eq!(limiter.stamp_count_for_test(f.owner), 2);
    }

    #[test]
    fn a_b_a_retry_and_divergence_generic_unchanged() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let _ = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            a,
            config_with(false, true),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        let _ = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            b,
            fake_space_config_for_test(),
            &lock,
            &email_change,
            2000,
        )
        .unwrap();
        let before = inspect(&store, f, 3000).unwrap();
        // A-B-A: retry thao tác cũ không còn là last operation.
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                a,
                config_with(false, true),
                &lock,
                &email_change,
                3000,
            )
            .is_err()
        );
        // Divergence: cùng operation cuối, proposed khác.
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                b,
                config_with(true, false),
                &lock,
                &email_change,
                4000,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 4000).unwrap(), before);
    }

    #[test]
    fn stale_scope_and_owner_lock_email_mismatch_burn_no_quota() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let before = inspect(&store, f, 1000).unwrap();
        let endpoint = SpaceConfigurationEndpoint::new(&store, &bundle_store, &limiter, MAX_AGE);
        let uuid = Uuid::new_v4();
        // Stale: verified quá trần tuổi.
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 1000 - 3601),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid, 990, 1290, 1000),
                        expected_binding(),
                        &lock,
                        &email_change
                    ),
                    at(1000),
                )
                .is_err()
        );
        assert_eq!(
            limiter.stamp_count_for_test(f.owner),
            0,
            "stale burns nothing"
        );
        // Chủ assertion lệch scope.
        let other = AccountId::new();
        let mut wrong_owner = f;
        wrong_owner.owner = other;
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 990),
                    assertion(
                        wrong_owner,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid, 990, 1290, 1000),
                        expected_binding(),
                        &lock,
                        &email_change
                    ),
                    at(1000),
                )
                .is_err()
        );
        assert_eq!(
            limiter.stamp_count_for_test(f.owner),
            0,
            "owner mismatch burns nothing"
        );
        // Aggregate khóa của tài khoản khác.
        let mut other_fx = f;
        other_fx.owner = other;
        let (other_lock, _other_email) = account_aggregates(other_fx);
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 990),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid, 990, 1290, 1000),
                        expected_binding(),
                        &other_lock,
                        &email_change
                    ),
                    at(1000),
                )
                .is_err()
        );
        assert_eq!(
            limiter.stamp_count_for_test(f.owner),
            0,
            "lock mismatch burns nothing"
        );
        // Aggregate email của tài khoản khác.
        let other_email = AccountEmailChange::create(other, EmailIdentityId::new(), at(0));
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 990),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid, 990, 1290, 1000),
                        expected_binding(),
                        &lock,
                        &other_email
                    ),
                    at(1000),
                )
                .is_err()
        );
        assert_eq!(
            limiter.stamp_count_for_test(f.owner),
            0,
            "email mismatch burns nothing"
        );
        assert_eq!(inspect(&store, f, 1000).unwrap(), before, "store untouched");
        assert_eq!(grant_len(&store), 0);
    }

    #[test]
    fn admission_before_probe_burns_one_stamp_store_untouched() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let before = inspect(&store, f, 1000).unwrap();
        // Scope thiết bị lạ: probe máy chính chối sau admission.
        let stranger = AuthenticatedScope::from_server_verification(
            f.owner,
            DeviceId::new(),
            f.session,
            at(990),
        );
        let uuid = Uuid::new_v4();
        let endpoint = SpaceConfigurationEndpoint::new(&store, &bundle_store, &limiter, MAX_AGE);
        assert!(
            endpoint
                .change_configuration(
                    &stranger,
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid, 990, 1290, 1000),
                        expected_binding(),
                        &lock,
                        &email_change
                    ),
                    at(1000),
                )
                .is_err()
        );
        assert_eq!(
            limiter.stamp_count_for_test(f.owner),
            1,
            "admission burned before probe"
        );
        assert_eq!(inspect(&store, f, 1000).unwrap(), before);
        assert_eq!(grant_len(&store), 0);
    }

    #[test]
    fn secondary_presenter_valid_session_generic_one_stamp_unchanged() {
        // Pin probe primary-only ở endpoint: presenter là
        // secondary Active với phiên hợp lệ + grant đúng trục
        // vẫn generic; hạ probe xuống
        // `probe_active_presenter_device` là đổi thật qua
        // bound nên test này phải đỏ.
        let f = fx();
        let (store, bundle_store) = stores(4096);
        // Máy chính là máy khác; f.device chỉ là secondary.
        bundle_store
            .seed_bundle_for_test(two_active_bundle(f.owner, DeviceId::new(), f.device))
            .unwrap();
        ensure_presenter(&store, f, 10, 1_000_000);
        insert_slot(&store, f, f.space);
        let (lock, email_change) = account_aggregates(f);
        let limiter = limiter();
        let before = inspect(&store, f, 1000).unwrap();
        let err = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            Uuid::new_v4(),
            config_with(false, true),
            &lock,
            &email_change,
            1000,
        )
        .unwrap_err();
        assert_eq!(err.public_code(), "space.configuration_not_available");
        assert_eq!(
            limiter.stamp_count_for_test(f.owner),
            1,
            "admission burned exactly one stamp before probe"
        );
        assert_eq!(inspect(&store, f, 1000).unwrap(), before, "store unchanged");
        assert_eq!(grant_len(&store), 0, "grant ledger unchanged");
    }

    #[test]
    fn limiter_exhausted_generic_no_new_stamp() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        for _ in 0..10 {
            limiter
                .admit_space_configuration_change(f.owner, at(1000))
                .unwrap();
        }
        let before = inspect(&store, f, 1000).unwrap();
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                config_with(false, true),
                &lock,
                &email_change,
                1000,
            )
            .is_err()
        );
        assert_eq!(
            limiter.stamp_count_for_test(f.owner),
            10,
            "rejected admission records nothing"
        );
        assert_eq!(inspect(&store, f, 1000).unwrap(), before);
    }

    #[test]
    fn locked_account_rejected_including_exact_retry_grant_unburned() {
        let (store, bundle_store, limiter, f, mut lock, email_change) = setup(4096, 10);
        let uuid = Uuid::new_v4();
        let _ = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            config_with(false, true),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        lock_account(&mut lock, f, 1500);
        let before = inspect(&store, f, 2000).unwrap();
        // Exact-retry khi khóa: mất ack generic, không ghi thêm.
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                uuid,
                config_with(false, true),
                &lock,
                &email_change,
                2000,
            )
            .is_err()
        );
        // Đổi tươi khi khóa: chối, grant không cháy.
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                fake_space_config_for_test(),
                &lock,
                &email_change,
                3000,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 3000).unwrap(), before);
        assert_eq!(grant_len(&store), 1, "domain rejection does not burn");
    }

    #[test]
    fn compose_restriction_pending_initiator_axis_pinned() {
        // Pin dòng hợp hai trục ở endpoint: bỏ initiator khi
        // giao vào aggregate khóa (`restriction(None)`) phải
        // đỏ ở đây, vì aggregate email chờ không dựng được
        // từ app để pin qua endpoint đầy đủ.
        let f = fx();
        let (mut lock, _email_change) = account_aggregates(f);
        let initiator = RestrictionInitiator::Known(Some(DeviceId::new()));
        let pending = AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        // Unlocked + Pending: giữ nguyên initiator.
        assert_eq!(
            compose_restriction(pending, &lock),
            Some(AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator })
        );
        // Initiator Unknown cũng giữ nguyên, không mặc định.
        assert_eq!(
            compose_restriction(
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                &lock,
            ),
            Some(AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            })
        );
        // Unlocked + Idle: không hạn chế.
        assert_eq!(
            compose_restriction(AccountRestriction::None, &lock),
            Some(AccountRestriction::None)
        );
        // Trục email lạ: fail-closed None, cấm suy thấp hơn.
        for alien in [
            AccountRestriction::Locked {
                pending_email_change_initiator: None,
            },
            AccountRestriction::Locked {
                pending_email_change_initiator: Some(initiator),
            },
            AccountRestriction::Unknown,
        ] {
            assert_eq!(compose_restriction(alien, &lock), None);
        }
        lock_account(&mut lock, f, 1000);
        // Locked + Pending: Locked kèm đúng initiator chờ.
        assert_eq!(
            compose_restriction(pending, &lock),
            Some(AccountRestriction::Locked {
                pending_email_change_initiator: Some(initiator),
            })
        );
        // Locked + Idle: chỉ khóa, không initiator.
        assert_eq!(
            compose_restriction(AccountRestriction::None, &lock),
            Some(AccountRestriction::Locked {
                pending_email_change_initiator: None,
            })
        );
        // Trục lạ khi khóa cũng fail-closed.
        assert_eq!(
            compose_restriction(AccountRestriction::Unknown, &lock),
            None
        );
    }

    #[test]
    fn pending_initiator_device_axis_via_bound() {
        // Aggregate chờ đổi email không dựng được từ app
        // (assertion OTP domain sealed): pin trục initiator
        // trực tiếp tại bound, endpoint suy restriction từ
        // aggregate thật ở test khóa/idle.
        let (store, _bundle_store, _limiter, f, _lock, _email) = setup(4096, 10);
        let uuid = Uuid::new_v4();
        let bound = |restriction: AccountRestriction, now_offset: i64| {
            store.change_configuration_bound(
                &scope(f, now_offset - 10),
                f.space,
                SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                config_with(false, true),
                grant_for(
                    f,
                    f.space,
                    uuid,
                    now_offset - 10,
                    now_offset + 290,
                    now_offset,
                ),
                expected_binding(),
                restriction,
                at(now_offset),
            )
        };
        // Initiator đúng thiết bị presenter: chối nguyên trạng.
        assert!(
            bound(
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Known(Some(f.device)),
                },
                1000,
            )
            .is_err()
        );
        assert_eq!(grant_len(&store), 0);
        // Initiator thiết bị khác: qua.
        let outcome = bound(
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(DeviceId::new())),
            },
            2000,
        )
        .unwrap();
        assert_eq!(
            outcome,
            crate::in_memory_dev_store::SpaceConfigurationChangeOutcome::Applied
        );
        // Locked kèm initiator chờ: chối exact-retry.
        assert!(
            bound(
                AccountRestriction::Locked {
                    pending_email_change_initiator: Some(RestrictionInitiator::Known(Some(
                        DeviceId::new(),
                    ))),
                },
                3000,
            )
            .is_err()
        );
    }

    #[test]
    fn burn_mismatch_and_outside_window_and_binding_axes() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let endpoint = SpaceConfigurationEndpoint::new(&store, &bundle_store, &limiter, MAX_AGE);
        let before = inspect(&store, f, 1000).unwrap();
        // Binding kỳ vọng lệch: burn mismatch, domain không chạy.
        let uuid = Uuid::new_v4();
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 990),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid, 990, 1290, 1000),
                        wrong_binding(),
                        &lock,
                        &email_change
                    ),
                    at(1000),
                )
                .is_err()
        );
        // Cùng grant-axis đúng binding vẫn chối vì khóa đã cháy.
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                uuid,
                config_with(false, true),
                &lock,
                &email_change,
                2000,
            )
            .is_err()
        );
        // Grant ngoài cửa sổ: burn outside-window.
        let uuid2 = Uuid::new_v4();
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 2990),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid2).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid2, 1000, 1290, 1100),
                        expected_binding(),
                        &lock,
                        &email_change
                    ),
                    at(3000),
                )
                .is_err()
        );
        // Operation assertion lệch UUID grant: burn.
        let uuid3 = Uuid::new_v4();
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 3990),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(Uuid::new_v4()).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid3, 3990, 4290, 4000),
                        expected_binding(),
                        &lock,
                        &email_change
                    ),
                    at(4000),
                )
                .is_err()
        );
        // Grant action space khác: burn.
        let uuid4 = Uuid::new_v4();
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 4990),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid4).unwrap(),
                        config_with(false, true),
                        grant_for(f, SpaceId::new(), uuid4, 4990, 5290, 5000),
                        expected_binding(),
                        &lock,
                        &email_change
                    ),
                    at(5000),
                )
                .is_err()
        );
        assert_eq!(
            inspect(&store, f, 5000).unwrap(),
            before,
            "config unchanged through burns"
        );
        let snapshot = store.grant_ledger_for_test().export_snapshot().unwrap().0;
        assert_eq!(snapshot.len(), 4);
        assert!(
            snapshot
                .iter()
                .all(|record| record.outcome != GrantConsumptionOutcome::Applied)
        );
    }

    #[test]
    fn replay_wrong_binding_or_other_space_no_ack() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let uuid = Uuid::new_v4();
        let _ = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            config_with(false, true),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        let before = inspect(&store, f, 2000).unwrap();
        let endpoint = SpaceConfigurationEndpoint::new(&store, &bundle_store, &limiter, MAX_AGE);
        // Replay binding kỳ vọng lệch: không ack.
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 1990),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid, 1990, 2290, 2000),
                        wrong_binding(),
                        &lock,
                        &email_change
                    ),
                    at(2000),
                )
                .is_err()
        );
        // Replay grant space khác: không ack.
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 2990),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, SpaceId::new(), uuid, 2990, 3290, 3000),
                        expected_binding(),
                        &lock,
                        &email_change
                    ),
                    at(3000),
                )
                .is_err()
        );
        assert_eq!(inspect(&store, f, 3000).unwrap(), before);
        // Exact đúng trục vẫn ack sau hai replay lệch.
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            config_with(false, true),
            &lock,
            &email_change,
            4000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::AlreadyApplied);
    }

    #[test]
    fn domain_rejection_grant_reusable_fresh_same_axes() {
        let (store, bundle_store, limiter, f, mut lock, email_change) = setup(4096, 10);
        let uuid = Uuid::new_v4();
        lock_account(&mut lock, f, 500);
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                uuid,
                config_with(false, true),
                &lock,
                &email_change,
                1000,
            )
            .is_err()
        );
        assert_eq!(grant_len(&store), 0, "grant unburned");
        // Aggregate khóa bản genesis chưa khóa cùng tài khoản
        // (kỷ luật caller, residual doc): cùng operation áp dụng.
        let (fresh_lock, fresh_email) = account_aggregates(f);
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            config_with(false, true),
            &fresh_lock,
            &fresh_email,
            2000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::Applied);
        assert_eq!(grant_len(&store), 1);
    }

    #[test]
    fn grant_ledger_full_generic_unchanged() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(1, 10);
        let endpoint = SpaceConfigurationEndpoint::new(&store, &bundle_store, &limiter, MAX_AGE);
        let uuid = Uuid::new_v4();
        // Burn đầu lấp sổ trần 1.
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 990),
                    assertion(
                        f,
                        f.space,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, f.space, uuid, 990, 1290, 1000),
                        wrong_binding(),
                        &lock,
                        &email_change
                    ),
                    at(1000),
                )
                .is_err()
        );
        let before = inspect(&store, f, 2000).unwrap();
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                config_with(false, true),
                &lock,
                &email_change,
                2000,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 2000).unwrap(), before);
    }

    #[test]
    fn journal_full_fresh_aborts_retry_still_acks() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let member = AccountId::new();
        store.seed_space_member_for_test(f.space, member, at(10));
        let uuid = Uuid::new_v4();
        let _ = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            config_with(true, false),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        store.fill_space_configuration_journal_to_capacity_for_test(f.space, member, at(1000));
        let before = inspect(&store, f, 2000).unwrap();
        assert_eq!(before.7.len(), 64);
        // Đổi tươi journal đầy: abort nguyên trạng, grant không cháy.
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                fake_space_config_for_test(),
                &lock,
                &email_change,
                2000,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 2000).unwrap(), before);
        assert_eq!(grant_len(&store), 1);
        // Exact-retry journal đầy vẫn ack.
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            config_with(true, false),
            &lock,
            &email_change,
            3000,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::AlreadyApplied);
    }

    #[test]
    fn fence_overflow_fresh_aborts_no_poison_retry_at_max_acks() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let uuid = Uuid::new_v4();
        let _ = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            config_with(false, true),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        store.set_invite_fence_for_test(f.space, u64::MAX);
        let outcome = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            uuid,
            config_with(false, true),
            &lock,
            &email_change,
            2000,
        )
        .unwrap();
        assert_eq!(
            outcome,
            SpaceConfigurationChangeOutcome::AlreadyApplied,
            "retry at fence MAX acks"
        );
        let before = inspect(&store, f, 3000).unwrap();
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                fake_space_config_for_test(),
                &lock,
                &email_change,
                3000,
            )
            .is_err()
        );
        let after = inspect(&store, f, 3000).unwrap();
        assert_eq!(after, before, "overflow abort unchanged, no poison");
        assert_eq!(after.0, u64::MAX);
    }

    #[test]
    fn invariant_mismatch_poisons_healthy_space_unblocked() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let member = AccountId::new();
        store.seed_space_member_for_test(f.space, member, at(10));
        let _ = try_change(
            &store,
            &bundle_store,
            &limiter,
            f,
            Uuid::new_v4(),
            config_with(true, false),
            &lock,
            &email_change,
            1000,
        )
        .unwrap();
        store.tamper_space_configuration_journal_for_test(f.space);
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                fake_space_config_for_test(),
                &lock,
                &email_change,
                2000,
            )
            .is_err()
        );
        assert!(inspect(&store, f, 2000).is_none(), "poisoned slot");
        // Space lành cùng chủ không bị chặn.
        let healthy = SpaceId::new();
        insert_slot(&store, f, healthy);
        let endpoint = SpaceConfigurationEndpoint::new(&store, &bundle_store, &limiter, MAX_AGE);
        let uuid = Uuid::new_v4();
        let outcome = endpoint
            .change_configuration(
                &scope(f, 2990),
                assertion(
                    f,
                    healthy,
                    SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                    config_with(false, true),
                    grant_for(f, healthy, uuid, 2990, 3290, 3000),
                    expected_binding(),
                    &lock,
                    &email_change,
                ),
                at(3000),
            )
            .unwrap();
        assert_eq!(outcome, SpaceConfigurationChangeOutcome::Applied);
    }

    #[test]
    fn claim_owner_mismatch_generic_no_poison() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        // Slot thuộc chủ khác nhưng assertion/scope khớp nhau:
        // claim trong bound chối, restore không poison.
        let foreign = SpaceId::new();
        let mut foreign_fx = f;
        foreign_fx.owner = AccountId::new();
        ensure_presenter(&store, foreign_fx, 10, 1_000_000);
        insert_slot(&store, foreign_fx, foreign);
        let endpoint = SpaceConfigurationEndpoint::new(&store, &bundle_store, &limiter, MAX_AGE);
        let uuid = Uuid::new_v4();
        assert!(
            endpoint
                .change_configuration(
                    &scope(f, 990),
                    assertion(
                        f,
                        foreign,
                        SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                        config_with(false, true),
                        grant_for(f, foreign, uuid, 990, 1290, 1000),
                        expected_binding(),
                        &lock,
                        &email_change
                    ),
                    at(1000),
                )
                .is_err()
        );
        assert!(
            store
                .inspect_space_configuration_for_test(foreign, at(1000))
                .is_some(),
            "claim mismatch restores without poison"
        );
        assert_eq!(
            limiter.stamp_count_for_test(f.owner),
            1,
            "quota burned past gate"
        );
        assert_eq!(grant_len(&store), 0);
    }

    #[test]
    fn account_ledger_absent_or_corrupt_restores_no_heal() {
        // Vắng sổ: cổng presenter chối, bundle nguyên trạng.
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let before = inspect(&store, f, 1000).unwrap();
        store.remove_ledger_for_test(f.owner);
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                config_with(false, true),
                &lock,
                &email_change,
                1000,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 1000).unwrap(), before);
        // Hỏng sổ: chối + restore bundle, không heal khi thử lại.
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let before = inspect(&store, f, 1000).unwrap();
        store.corrupt_ledger_record_for_test(f.owner);
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                config_with(false, true),
                &lock,
                &email_change,
                1000,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 1000).unwrap(), before, "bundle restored");
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                config_with(false, true),
                &lock,
                &email_change,
                2000,
            )
            .is_err(),
            "no healing"
        );
        assert_eq!(inspect(&store, f, 2000).unwrap(), before);
    }

    #[test]
    fn account_ledger_full_domain_rejects_grant_unburned() {
        // Sổ tài khoản trần 1 mục, genesis đã 1 mục: composite
        // chối đầy trần nguyên trạng.
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 1);
        let before = inspect(&store, f, 1000).unwrap();
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                config_with(false, true),
                &lock,
                &email_change,
                1000,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 1000).unwrap(), before);
        assert_eq!(grant_len(&store), 0);
    }

    #[test]
    fn dead_session_generic_unchanged_quota_burned() {
        let f = fx();
        let (store, bundle_store) = stores(4096);
        genesis_bundle(&bundle_store, f);
        // Phiên chết trước now: cửa sổ kết thúc at(500).
        ensure_presenter(&store, f, 10, 500);
        insert_slot(&store, f, f.space);
        let (lock, email_change) = account_aggregates(f);
        let limiter = limiter();
        let before = inspect(&store, f, 1000).unwrap();
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                config_with(false, true),
                &lock,
                &email_change,
                1000,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 1000).unwrap(), before);
        assert_eq!(limiter.stamp_count_for_test(f.owner), 1);
    }

    #[test]
    fn limiter_poison_through_endpoint_generic_unchanged() {
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let before = inspect(&store, f, 1000).unwrap();
        let limiter_ref = &limiter;
        let _ = std::thread::scope(|scope| {
            scope
                .spawn(move || limiter_ref.poison_mutex_for_test())
                .join()
        });
        assert!(
            try_change(
                &store,
                &bundle_store,
                &limiter,
                f,
                Uuid::new_v4(),
                config_with(false, true),
                &lock,
                &email_change,
                1000,
            )
            .is_err()
        );
        assert_eq!(inspect(&store, f, 1000).unwrap(), before);
    }

    #[test]
    fn surface_error_outcome_assertion_endpoint_redacted() {
        let error = SpaceConfigurationEndpointError;
        assert_eq!(error.public_code(), "space.configuration_not_available");
        assert_eq!(
            error.public_code(),
            duovault_contracts::SPACE_CONFIGURATION_NOT_AVAILABLE
        );
        assert_eq!(format!("{error:?}"), "SpaceConfigurationEndpointError");
        assert_eq!(format!("{error}"), "space configuration not available");
        assert!(std::error::Error::source(&error).is_none());
        for outcome in [
            SpaceConfigurationChangeOutcome::Applied,
            SpaceConfigurationChangeOutcome::AlreadyApplied,
            SpaceConfigurationChangeOutcome::NoChange,
        ] {
            assert_eq!(
                format!("{outcome:?}"),
                "SpaceConfigurationChangeOutcome(..)"
            );
        }
        let (store, bundle_store, limiter, f, lock, email_change) = setup(4096, 10);
        let endpoint = SpaceConfigurationEndpoint::new(&store, &bundle_store, &limiter, MAX_AGE);
        assert_eq!(format!("{endpoint:?}"), "SpaceConfigurationEndpoint(..)");
        let uuid = Uuid::new_v4();
        let assertion = assertion(
            f,
            f.space,
            SpaceConfigOperationId::from_uuid(uuid).unwrap(),
            config_with(false, true),
            grant_for(f, f.space, uuid, 990, 1290, 1000),
            expected_binding(),
            &lock,
            &email_change,
        );
        assert_eq!(
            format!("{assertion:?}"),
            "ServerResolvedSpaceConfigurationChangeAssertion(..)"
        );
        // Trục derivation không dùng: giữ import thật.
        let _ = (
            Role::Owner,
            DeviceState::Active(DeviceContext::Primary),
            SpaceStatus::DraftOrInvited,
        );
    }
}
