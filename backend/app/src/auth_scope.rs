//! Phạm vi đã xác thực (authenticated scope) cho tầng app: danh tính đích
//! của mọi thao tác kho dev được **suy từ scope**, không nhận ID trần do
//! tầng gọi tự khai, để một tài khoản đã xác thực không chiếm trước
//! (slot-squatting) slot sổ/ô lời mời của tài khoản khác.
//!
//! # Giới hạn trung thực (đọc trước khi dùng)
//!
//! - Module này là **kỷ luật call-site ở mức kiểu**, không phải bằng chứng
//!   mật mã: constructor mint scope và khẳng định sở hữu
//!   (`from_server_verification` của cả hai kiểu và `from_otp_only`
//!   riêng scope) là các đường dựng sealed
//!   (trường riêng tư, không `Clone`/`Copy`/`Default`/`Serialize`,
//!   `Debug` che) và đã thu xuống `pub(crate)`: crate phụ thuộc không
//!   mint/remint **trực tiếp** được nữa. Nhưng mã **trong crate này** vẫn
//!   gọi được chúng. Khẳng định login và
//!   `AuthSessionId::from_server_issued` nay cũng `pub(crate)` nên
//!   ngoài crate không mint trực tiếp để nuôi facade login fake
//!   được nữa (facade `register_login_session` vẫn `pub` nhận
//!   khẳng định, register phía bundle/kho dev vẫn `pub(crate)`;
//!   mã trong crate mint sai vẫn qua được — kỷ luật call-site,
//!   xem residual dưới). Chỉ mint **sau xác
//!   thực thật ở endpoint**, theo từng request, không cache scope qua
//!   request, không mint từ ID máy khách tự khai; Security kiểm call-site
//!   mint khi nối endpoint thật. Đường mint scope production duy nhất
//!   hôm nay là facade login fake trong crate; khẳng định sở hữu chưa có
//!   caller production (chỉ fixture test), thành kiểu sealed ngoài crate
//!   — facade tạo space tương lai phải mint trong crate, cấm nới lại
//!   `pub` chỉ để nối wiring.
//! - `device_id` được đối chiếu với device registry tại endpoint sổ
//!   thiết bị ([`crate::device_registry_endpoint`]: trình diện đúng
//!   actor/approver/chủ thể, máy `Revoked` bị chối) và cả sáu
//!   thao tác lời mời (năm thao tác ngoài `complete_join` probe
//!   bundle đòi máy presenter `Active` primary/secondary,
//!   `complete_join` đòi `TrustedPrimary` hiện tại của chủ,
//!   guard giữ qua lần gọi kho dev); kho dev tự thân chỉ bind
//!   `device_id` với bản ghi phiên của nó, chưa đối chiếu
//!   device registry — máy `Revoked` phiên còn sống bị probe
//!   endpoint chặn ở cả sáu thao tác (residual ack-loss/
//!   bundle hỏng/quota/timing ở doc
//!   [`crate::invite_endpoint`]).
//!   `session_id` được đối chiếu với sổ phiên fake **ở sáu thao tác sổ thiết
//!   bị, chín thao tác đơn pub + một composite chuyển két**
//!   ([`crate::vault_transfer_endpoint`]) **và các thao tác kho dev scope-bound
//!   liệt kê tường minh** (production `pub(crate)`:
//!   `probe_space_creation_exact_retry`, `create_space_genesis_bound`,
//!   `invite_slot_generation`, `issue_invite`, `consume_invite_bound`,
//!   `cancel_invite_bound`, `reject_join_bound`, `complete_join_bound`;
//!   `cfg(test)`: `account_operation_ledger_generation`,
//!   `lookup_account_operation`, `record_account_operation`,
//!   `insert_space_slot`, `consume_invite`; ngoại lệ không kiểm presenter:
//!   genesis tài khoản là bootstrap miễn kiểm (production `pub(crate)`
//!   `prepare_account_operation_ledger_genesis` +
//!   `PreparedLedgerGenesis::commit` không nhận scope;
//!   `#[cfg(test)] pub(crate)`
//!   `insert_account_operation_ledger_genesis` nhận
//!   `&AuthenticatedScope` chỉ lấy `account_id`),
//!   `lookup_genesis_exact_retry`, register/revoke phiên; seed sổ
//!   phiên rỗng) theo bộ ba tài
//!   khoản/`session_id`/thiết bị, cửa sổ hiệu
//!   lực theo bản ghi, thu hồi từng phiên. Bundle thiết bị và kho
//!   dev dùng chung **một sổ phiên duy nhất**
//!   ([`crate::session_registry::SessionLedger`], inject clone
//!   cùng handle): thu hồi một phía là chết ở cả hai. Phần enforce
//!   thật hôm nay là
//!   tài khoản của scope (slot sổ, actor phát hành, người nhận tiêu
//!   hao), trình diện thiết bị/phiên ở endpoint sổ thiết bị/chuyển
//!   két/kho dev và chủ space trong khẳng định sở hữu. Riêng lời mời,
//!   bề mặt ngoài crate chỉ còn endpoint fake hẹp sáu thao tác
//!   ([`crate::invite_endpoint`]: `generation`/`issue_invite` phía
//!   chủ, cổng tươi → bundle chủ bằng scope → (chỉ issue:
//!   admission rate-limit) → probe presenter `Active` → một
//!   lần gọi kho trong lúc giữ guard probe, lỗi gộp
//!   `invite.invalid`; `consume_invite` phía người nhận bind
//!   exact invite qua assertion server-resolved, cổng tươi →
//!   recipient bằng scope → probe máy người nhận `Active`
//!   (không kiểm máy chủ) → một lần gọi kho bound, chỉ
//!   `JoinLimitReached` của domain được phân biệt, probe chối
//!   `Invalid`; `cancel_invite` phía chủ bind exact invite
//!   qua assertion server-resolved, cổng tươi → chủ bằng
//!   scope → probe presenter `Active` fail-closed kể cả
//!   bundle hỏng → một lần gọi kho bound, lỗi gộp
//!   `invite.invalid`, kết cục domain chỉ lộ sau kiểm chủ;
//!   `reject_join` phía chủ từ chối lần thử đang chờ bind exact
//!   invite/người nhận/attempt qua assertion server-resolved,
//!   cổng tươi → chủ bằng scope → probe presenter `Active`
//!   fail-closed → một lần gọi kho bound, kết cục hard-code
//!   `Rejected` bởi chủ trong kho, lỗi gộp `invite.invalid`;
//!   `complete_join` phía chủ hoàn tất tham
//!   gia composite bind exact space/invite/ứng viên/attempt qua
//!   assertion server-resolved kèm khẳng định cấp khóa tươi,
//!   cổng tươi → chủ/claim bằng scope → probe bundle primary
//!   chủ (mọi lỗi bundle gộp `invite.invalid`, kho dev không
//!   chạm khi probe chối) → một lần gọi kho dev composite
//!   trong lúc giữ guard probe, eligibility suy trong khóa,
//!   kết cục hard-code
//!   `Accepted` kèm membership/vòng đời/mốc cấu hình/sổ ứng
//!   viên một critical section, lỗi gộp `invite.invalid` kể cả
//!   chạm trần ứng viên); sáu method lời mời production của kho dev +
//!   `create_space_genesis_bound` + `probe_space_creation_exact_retry` là
//!   `pub(crate)`; wrapper consume CAS + seed insert slot và ba hàm sổ
//!   `lookup_account_operation`/`record_account_operation`/`account_operation_ledger_generation`
//!   chỉ `#[cfg(test)] pub(crate)` (ba hàm sổ không caller production, BLOCK
//!   `pub`/`pub(crate)` trần), genesis
//!   space qua facade fake riêng
//!   ([`crate::space_creation_endpoint`], scope tươi + phiên
//!   presenter + assertion thẩm quyền server-resolved).
//! - [`AuthSessionId`] là định danh bản ghi phiên đăng nhập phía server,
//!   **không phải token** và tự nó không cấp quyền gì. Cấm tái dùng
//!   `SessionId` của domain (phiên xem lease, FR-08/FR-09) cho phiên đăng
//!   nhập: hai vòng đời khác nhau.
//! - Chưa nối vào binary/router/HTTP thật (chỉ endpoint fake trong
//!   crate); không phải bằng chứng G1/production/AC.
//!
//! # Residual khi nối endpoint thật
//!
//! - Xác thực thật (passkey/token) + review mọi call-site mint scope,
//!   khẳng định sở hữu và call-site register phiên (login cấp phiên;
//!   hiện đã có facade login fake qua bundle
//!   ([`crate::login_session_endpoint`]) nhưng mint khẳng định
//!   `pub(crate)` sealed ngoài crate, trong crate vẫn kỷ luật
//!   call-site, chưa auth/login thật,
//!   đã có logout presenter fake bind bộ ba (carve-out freshness: scope stale vẫn giết phiên), chưa nối revoke-all vào đóng tài khoản/đổi
//!   email, chưa persistence phiên/worker dọn nền; prune hết
//!   hạn kèm register đã gỡ brick vĩnh viễn do bản ghi hết
//!   hạn, residual bản ghi sống/đã thu hồi chưa hết hạn chiếm
//!   trần tới `expires_at` + retention theo `revoked_at` hoãn
//!   tường minh); đối chiếu
//!   `session_id`/`device_id` trong cùng transaction thật (fake đã
//!   có ở sáu thao tác sổ thiết bị + chín thao tác đơn pub + một composite
//!   chuyển két + các thao tác kho dev scope-bound liệt kê tường minh
//!   (production `pub(crate)`: `probe_space_creation_exact_retry`,
//!   `create_space_genesis_bound`, `invite_slot_generation`, `issue_invite`,
//!   `consume_invite_bound`, `cancel_invite_bound`, `reject_join_bound`,
//!   `complete_join_bound`; `cfg(test)`: `account_operation_ledger_generation`,
//!   `lookup_account_operation`, `record_account_operation`,
//!   `insert_space_slot`, `consume_invite`; ngoại lệ không kiểm presenter:
//!   genesis tài khoản (production `pub(crate)`
//!   `prepare_account_operation_ledger_genesis` +
//!   `PreparedLedgerGenesis::commit` không nhận scope;
//!   `#[cfg(test)] pub(crate)`
//!   `insert_account_operation_ledger_genesis` nhận
//!   `&AuthenticatedScope` chỉ lấy `account_id`),
//!   `lookup_genesis_exact_retry`, register/revoke phiên),
//!   trên một sổ phiên duy nhất dùng chung).
//!   Genesis bootstrap miễn kiểm phiên chỉ expose qua facade
//!   fake [`crate::account_creation_endpoint`] (lỗi generic,
//!   chỉ `plan_account_creation` mint); **BLOCK expose HTTP
//!   genesis** khi chưa có luồng xác thực thật + rate-limit
//!   đứng trước facade đó.
//! - Mọi facade nghiệp vụ legacy dùng [`AuthenticatedScope::require_fresh`]
//!   để chặn mức OTP-only trước khi kiểm freshness; fake logout chặn
//!   mức OTP-only riêng, vẫn không kiểm freshness cho legacy.
//!   Endpoint đặc quyền phải gọi [`AuthenticatedScope::require_fresh`]
//!   **trước lần gọi kho đầu tiên** của request, với trần tuổi do chính
//!   sách endpoint truyền vào (module này không đặt hằng chính sách
//!   nào; endpoint lời mời fake đã làm đúng thứ tự này: tươi →
//!   claim bundle/assertion chủ/recipient → admission rate-limit
//!   (chỉ `issue_invite`) → probe presenter `Active` ở năm thao
//!   tác ngoài `complete_join` (probe primary khi hoàn tất) →
//!   lần gọi kho dev duy nhất). Ngoại lệ duy nhất: logout
//!   presenter fake không freshness
//!   (chỉ hủy chính phiên presenter, scope stale vẫn giết được).
//! - Tiêu hao fake đã bind exact invite: endpoint
//!   `consume_invite` nhận assertion server-resolved (space +
//!   `invite_id` exact + người nhận + attempt + eligibility +
//!   context, tiêu hao theo giá trị), cổng recipient bằng scope
//!   trước kho, kho bound kiểm exact-id trước domain, không
//!   `expected_generation`, assertion của lời mời đã supersede
//!   không ăn lời mời mới. Nhưng constructor assertion **không
//!   xác thực mã/link mời**: mint vẫn là kỷ luật call-site phía
//!   server (constructor `pub(crate)`: crate phụ thuộc không
//!   mint trực tiếp được, resolver tương lai phải mint trong
//!   lib crate này), `InviteId` không phải secret (cấm trả/log như mã
//!   mời). **BLOCK HTTP/router/DTO/token thật/hash mã
//!   mời/rate-limit/`Accepted` trần/`VerificationFailed`/
//!   `System`/record outcome tổng quát/replace/insert
//!   endpoint** vẫn nguyên (ngoại lệ duy nhất của `Accepted`:
//!   kết cục hard-code `Accepted` bởi chủ **trong composite**
//!   `complete_join` bind exact space/invite/ứng viên/attempt
//!   kèm membership/vòng đời/sổ ứng viên cùng critical
//!   section; ghi `Accepted` trần/tổng quát ngoài composite
//!   vẫn BLOCK): **không expose tiêu hao theo
//!   `space_id` trần**, nếu không bất kỳ presenter có phiên sống
//!   nào cũng dò/tiêu hao được ô của space người khác. Resolver
//!   tương lai phải xác thực mã/link bằng hash constant-time +
//!   rate-limit **trước khi mint** assertion, đọc
//!   eligibility/context + tiêu hao trong cùng một giao dịch
//!   thật (fake snapshot có thể stale; mint sát lúc gọi, không
//!   cache), giữ `attempt` ổn định theo join intent và resolve
//!   được lời mời đã consumed cho exact-retry; assertion bind
//!   tài khoản, không bind session/device. Mã
//!   `JoinLimitReached` chỉ được phân biệt qua endpoint sau các
//!   cổng recipient/phiên/exact-id và thứ tự precedence domain
//!   (chạm trần kèm hết hạn/context đầy/chủ tự join/phiên
//!   chết/recipient lệch vẫn `invite.invalid`), không trả thẳng
//!   `StoreError::public_code` ra API; endpoint phát hành/đọc
//!   fence/hủy/từ chối/hoàn tất vẫn chỉ một `invite.invalid`
//!   generic (chạm trần ứng viên khi hoàn tất cũng generic,
//!   không phân biệt cho chủ).
//! - Dò (probing) qua phát hành/tiêu hao/hủy/từ chối/hoàn tất và đọc fence theo `SpaceId`:
//!   oracle đã **thu hẹp** xuống presenter có phiên sống (phiên
//!   chết/chưa có slot sổ là `ScopeSessionMismatch` gộp, kiểm trước
//!   tồn tại/CAS/domain) nhưng **chưa hết**: câu gộp đó chỉ đúng
//!   trong ngữ cảnh thao tác lời mời. Thao tác sổ (đọc fence/tra cứu/ghi; nay
//!   chỉ fixture `#[cfg(test)] pub(crate)` —
//!   `account_operation_ledger_generation`/`lookup_account_operation`/`record_account_operation`,
//!   không caller production) kiểm slot sổ của chính tài khoản `scope`
//!   **trước**
//!   phiên, nên presenter phiên chết mà chưa có slot sổ nhận
//!   `NotFound`, còn đã có slot sổ thì nhận `ScopeSessionMismatch`:
//!   phân biệt được, nhưng đó là thông tin về chính tài khoản của
//!   scope (slot khóa theo `scope.account_id`), không phải oracle
//!   chéo tài khoản/space; endpoint vẫn ánh xạ generic như dưới.
//!   Với presenter sống, ở tầng kho `NotFound` (space không có ô),
//!   `CasConflict` (ô có tồn tại nhưng fence/exact-id lệch) và lỗi
//!   domain `NotOwner` (ô tồn tại, actor không phải chủ) vẫn phân
//!   biệt được nội bộ. Endpoint `generation`/`issue_invite` đã ánh
//!   xạ **mọi** nguyên nhân (kể cả `StoreError` có `public_code`;
//!   có mã công khai không phải giấy phép trả thẳng) thành một
//!   `invite.invalid` duy nhất và chặn bundle chủ lệch scope trước
//!   kho; cả năm thao tác ngoài `complete_join` probe bundle
//!   đòi presenter scope là máy `Active` (primary/secondary;
//!   `Revoked`/unknown/bundle vắng-corrupt-grandfather generic,
//!   kho dev không chạm, riêng quota issue đã đốt);
//!   `consume_invite` chặn recipient lệch scope trước kho,
//!   bind exact-id và ánh xạ mọi nguyên nhân thành
//!   `invite.invalid` trừ `JoinLimitReached` của domain
//!   (probe chối không bao giờ mã trần);
//!   `cancel_invite` chặn chủ lệch scope trước kho, bind
//!   exact-id, ánh xạ mọi nguyên nhân thành `invite.invalid`
//!   và assertion mint sai không hủy được lời mời người khác
//!   (domain từ chối không phải chủ ô); `reject_join` chặn chủ
//!   lệch scope trước kho, bind exact-id + người nhận/attempt,
//!   ánh xạ mọi nguyên nhân thành `invite.invalid` và
//!   assertion mint sai không từ chối được lần thử của người
//!   khác (kho chặn scope khác chủ ô trước phân loại);
//!   `complete_join` chặn chủ/claim lệch scope trước bundle/kho,
//!   probe bundle đòi thiết bị scope là `TrustedPrimary` hiện
//!   tại của chủ (vắng/corrupt/grandfather/secondary/`Revoked`/
//!   unknown generic, kho dev không chạm), bind
//!   exact-id + ứng viên/attempt, ánh xạ mọi nguyên nhân (kể
//!   cả chạm trần ứng viên + mọi lỗi bundle) thành
//!   `invite.invalid` và
//!   assertion mint sai không hoàn tất được lần thử của người
//!   khác (kho đối chiếu scope đúng chủ ô + claim vòng đời
//!   lưu trước mutation). Nhưng
//!   bundle/assertion mint sai (khai chủ/người nhận là scope,
//!   `space_id`/exact-id của người khác) vẫn đọc được fence qua
//!   `generation` (kho không đối chiếu chủ ô khi đọc fence) /
//!   tiêu hao được lời mời đó — chỉ kỷ luật mint trong crate
//!   chặn (ngoài crate constructor `pub(crate)` chặn trực
//!   tiếp), cả sáu thao tác lời mời đã probe thiết bị
//!   presenter scope (năm thao tác đòi máy `Active`,
//!   `complete_join` đòi primary; bốn ack exact-retry
//!   `Retry`/`AlreadyCancelled`/`AlreadyRejected`/
//!   `AlreadyJoined` bị chặn khi presenter không còn đạt probe
//!   — `generation`/`issue_invite` không có ack exact-retry —
//!   residual mất ack, cancel/reject bundle hỏng fail-closed,
//!   presenter `Revoked` đốt quota issue ở doc
//!   [`crate::invite_endpoint`]) và timing quét phiên
//!   inherited vẫn còn. Chưa mã/link thật + hash + rate-limit
//!   thật (không bịa) nên **BLOCK HTTP** sáu thao tác này tới khi
//!   xác thực thật + hash + rate-limit đứng trước.
//! - `SpaceJoinContext` (trạng thái space, số người tham gia), mốc
//!   `now` và mọi policy (chính sách sổ, trần tươi của scope, deadline
//!   mode của lời mời) do **server tự cấp** từ trạng thái/đồng hồ/chính
//!   sách phía server, không nhận từ máy khách: nhận từ máy khách là
//!   cho phép khai man trạng thái space, thời gian và trần để qua mặt
//!   kiểm tra domain.
//! - Không `Clone` chỉ ngăn sao chép tình cờ, không phải không thể
//!   nhân bản trong tiến trình: getter của [`AuthenticatedScope`] là
//!   công khai nên mã **trong crate** đọc được mọi trường rồi mint lại
//!   (remint) một scope tương đương, và khẳng định sở hữu cũng remint
//!   được từ ID gốc nơi mint hoặc qua getter `pub(crate)` trong crate.
//!   Ngoài crate đọc được getter nhưng constructor `pub(crate)` chặn
//!   remint trực tiếp; đường vòng facade login fake chỉ còn mở
//!   cho mã trong crate mint khẳng định login sai (kỷ luật
//!   call-site, chưa auth thật), ngoài crate không mint khẳng
//!   định/phiên trực tiếp để nuôi facade nữa. Đó là clone
//!   chức năng trong tiến trình; hàng rào thật
//!   vẫn là kỷ luật call-site mint ở trên, không phải việc thiếu
//!   `Clone` hay visibility.
//! - Trần toàn cục của kho dev vẫn là điểm DoS nếu tạo tài khoản không bị
//!   rate-limit; persistence/đa instance chưa có (kho trong bộ nhớ một
//!   tiến trình).
//!
//! ```compile_fail
//! use duovault_app::AuthenticatedScope;
//! let _scope = AuthenticatedScope::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::{AuthSessionLevel, AuthenticatedScope};
//! use duovault_domain::ids::{AccountId, DeviceId};
//! use duovault_domain::invite::UnixSeconds;
//! let _scope = AuthenticatedScope {
//!     account_id: AccountId::new(),
//!     device_id: DeviceId::new(),
//!     session_id: todo!(),
//!     verified_at: UnixSeconds::new(0),
//!     level: AuthSessionLevel::LegacyVerified,
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::{AuthSessionId, AuthenticatedScope};
//! use duovault_domain::ids::{AccountId, DeviceId};
//! use duovault_domain::invite::UnixSeconds;
//! let session_id: AuthSessionId = todo!();
//! let _scope = AuthenticatedScope::from_server_verification(
//!     AccountId::new(),
//!     DeviceId::new(),
//!     session_id,
//!     UnixSeconds::new(0),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::{AuthSessionId, AuthenticatedScope};
//! use duovault_domain::ids::{AccountId, DeviceId};
//! use duovault_domain::invite::UnixSeconds;
//! let session_id: AuthSessionId = todo!();
//! let _scope = AuthenticatedScope::from_otp_only(
//!     AccountId::new(), DeviceId::new(), session_id, UnixSeconds::new(0),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::AuthenticatedScope;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<AuthenticatedScope>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::VerifiedSpaceOwnershipAssertion;
//! use duovault_domain::ids::{AccountId, SpaceId};
//! let _assertion =
//!     VerifiedSpaceOwnershipAssertion::from_server_verification(SpaceId::new(), AccountId::new());
//! ```
//!
//! ```compile_fail
//! use duovault_app::VerifiedSpaceOwnershipAssertion;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<VerifiedSpaceOwnershipAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::VerifiedSpaceOwnershipAssertion;
//! use duovault_domain::ids::{AccountId, SpaceId};
//! let _assertion = VerifiedSpaceOwnershipAssertion {
//!     space_id: SpaceId::new(),
//!     owner_account_id: AccountId::new(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::VerifiedSpaceOwnershipAssertion;
//! let _assertion = VerifiedSpaceOwnershipAssertion::default();
//! ```
//!
//! Tripwire mint `compile_fail` dưới đây: mỗi type một block
//! riêng gọi đúng constructor mint với đối số hợp lệ về kiểu
//! (`todo!()` cho kiểu phức tạp) từ crate ngoài, để chỉ
//! privacy chặn — không gộp mint với clone. Disclaimer
//! blindness: block xanh chỉ chứng minh ngoài crate không
//! mint **trực tiếp** được hôm nay; không chứng minh kỷ luật
//! call-site trong crate, facade tương lai không mint hộ từ
//! ID/digest trần, không remint qua getter, và không chặn
//! bypass qua endpoint/store/bundle-field `pub` hay
//! constructor mint domain `pub`. `todo!()` cũng mù kiểu đối
//! số: đổi kiểu tham số mà vẫn `pub(crate)` thì block vẫn
//! xanh, chỉ pin tên + arity + privacy hôm nay. Wiring tương
//! lai (router/facade/resolver/worker/suy digest HMAC/cấp
//! phiên) phải nằm trong lib crate này, `main.rs` chỉ
//! `build_router`; cấm nới lại `pub`, cấm shim/wrapper/
//! `pub use` lách, cấm facade `pub` nhận ID/digest trần rồi
//! mint hộ.
//!
//! ```compile_fail
//! use duovault_app::auth_scope::AuthSessionId;
//! let _minted = AuthSessionId::from_server_issued(todo!());
//! ```

use std::fmt;

use duovault_domain::ids::{AccountId, DeviceId, SpaceId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::sensitive_action::GrantSessionBinding;
use uuid::Uuid;

/// Định danh bản ghi phiên đăng nhập phía server (app-layer), bọc `Uuid`.
/// Không phải token, không cấp quyền; đường dựng duy nhất
/// constructor `from_server_issued` `pub(crate)` từ UUID
/// server đã cấp, UUID nil bị từ chối. `Debug` che, không `Display`/`Serialize` để định danh
/// không rò ra log/API. Cố ý không `Hash`: `Hash` với một `Hasher` tùy
/// biến là kênh trích từng byte của UUID qua các lần băm, và không nơi
/// nào cần băm định danh phiên.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthSessionId(Uuid);

impl AuthSessionId {
    /// Bọc UUID phiên do server cấp sau xác thực thật. UUID nil là giá trị
    /// rỗng/chưa khởi tạo, không phải một phiên hợp lệ.
    ///
    /// # Errors
    ///
    /// [`AuthScopeError::InvalidAuthSessionId`] nếu `id` là UUID nil.
    // Chỉ fixture test mint hôm nay; cấp phiên (session issuance) tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_issued(id: Uuid) -> Result<Self, AuthScopeError> {
        if id.is_nil() {
            return Err(AuthScopeError::InvalidAuthSessionId);
        }
        Ok(Self(id))
    }
}

impl AuthSessionId {
    /// Gắn kết phiên cho grant/bằng chứng mint trong phiên này:
    /// endpoint bắt buộc bind đối chiếu grant/assertion với phiên
    /// của scope.
    /// `pub(crate)` để UUID phiên không lộ ra ngoài crate qua
    /// binding; bản thân binding opaque, `Debug` che.
    pub(crate) fn session_binding(self) -> GrantSessionBinding {
        // UUID đã kiểm khác nil lúc dựng nên luôn có binding.
        GrantSessionBinding::from_server_session(self.0)
            .expect("AuthSessionId khác nil theo constructor")
    }
}

impl fmt::Debug for AuthSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthSessionId(..)")
    }
}

/// Closed session level. LegacyVerified preserves only the existing fake
/// facade's behavior; it is not proof of a trusted device. The new OTP
/// path can mint only OtpOnly and cannot use legacy business endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthSessionLevel {
    LegacyVerified,
    OtpOnly,
}

/// Phạm vi một request đã xác thực gồm tài khoản, thiết bị, phiên đăng
/// nhập và mốc xác thực. Trường riêng tư, không có
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che; kho nhận
/// `&AuthenticatedScope` và suy danh tính đích từ đây. Đường dựng duy
/// nhất là hai constructor sealed `from_server_verification` (legacy)
/// và `from_otp_only` (lát login).
pub struct AuthenticatedScope {
    account_id: AccountId,
    device_id: DeviceId,
    session_id: AuthSessionId,
    verified_at: UnixSeconds,
    level: AuthSessionLevel,
}

impl AuthenticatedScope {
    /// Mint scope legacy (chỉ facade fake hiện có), không dùng cho OTP.
    /// Mint scope sau khi endpoint đã xác thực thật request này (theo
    /// từng request, không cache, không mint từ ID máy khách tự khai).
    /// Hàm này tự thân không chứng minh việc xác thực đã xảy ra: kỷ luật
    /// call-site, Security kiểm khi nối endpoint (doc module).
    #[must_use]
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        device_id: DeviceId,
        session_id: AuthSessionId,
        verified_at: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            session_id,
            verified_at,
            level: AuthSessionLevel::LegacyVerified,
        }
    }

    /// Mint only after a live OTP-only session is verified from the database.
    /// The IDs/time come from server lookup, never a request body.
    #[allow(dead_code)] // Wired by the later login route slice.
    #[must_use]
    pub(crate) const fn from_otp_only(
        account_id: AccountId,
        device_id: DeviceId,
        session_id: AuthSessionId,
        verified_at: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            session_id,
            verified_at,
            level: AuthSessionLevel::OtpOnly,
        }
    }

    #[cfg(test)]
    pub(crate) fn otp_only_for_test(&self) -> Self {
        Self::from_otp_only(
            self.account_id,
            self.device_id,
            self.session_id,
            self.verified_at,
        )
    }

    #[must_use]
    pub const fn level(&self) -> AuthSessionLevel {
        self.level
    }

    pub(crate) fn require_legacy_level(&self) -> Result<(), AuthScopeError> {
        match self.level {
            AuthSessionLevel::LegacyVerified => Ok(()),
            AuthSessionLevel::OtpOnly => Err(AuthScopeError::InsufficientSessionLevel),
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    #[must_use]
    pub const fn session_id(&self) -> AuthSessionId {
        self.session_id
    }

    #[must_use]
    pub const fn verified_at(&self) -> UnixSeconds {
        self.verified_at
    }

    /// Cổng của mọi facade nghiệp vụ hiện có: legacy-level trước,
    /// sau đó kiểm scope đủ tươi. OTP-only không qua cổng này dù tươi.
    /// Kiểm scope còn đủ tươi cho thao tác sắp gọi: tuổi
    /// `now - verified_at` không vượt `max_age_secs` (trần do tầng gọi
    /// truyền theo chính sách của nó; không hằng chính sách, không
    /// `Default` ở đây). Fail-closed: `now` trước `verified_at`, tuổi
    /// vượt trần, hay tràn số khi trừ đều là lỗi.
    ///
    /// # Errors
    ///
    /// [`AuthScopeError::ScopeNotFresh`] khi scope không còn tươi theo
    /// các trường hợp trên; [`AuthScopeError::InsufficientSessionLevel`] cho OTP-only.
    pub fn require_fresh(&self, now: UnixSeconds, max_age_secs: u64) -> Result<(), AuthScopeError> {
        self.require_legacy_level()?;
        let age_secs = now
            .get()
            .checked_sub(self.verified_at.get())
            .ok_or(AuthScopeError::ScopeNotFresh)?;
        // Tuổi âm là đồng hồ lùi / mốc xác thực ở tương lai: fail-closed.
        let age_secs = u64::try_from(age_secs).map_err(|_| AuthScopeError::ScopeNotFresh)?;
        if age_secs > max_age_secs {
            return Err(AuthScopeError::ScopeNotFresh);
        }
        Ok(())
    }
}

impl fmt::Debug for AuthenticatedScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthenticatedScope(..)")
    }
}

/// Khẳng định phía server rằng `owner_account_id` là chủ của `space_id`,
/// để tạo ô lời mời cho đúng space/chủ đó thay vì ID trần tầng gọi tự
/// khai. Trường riêng tư, không `Clone`/`Copy`/`Default`/`Serialize`,
/// `Debug` che, tiêu hao theo giá trị kể cả khi bị từ chối; đường dựng
/// duy nhất là constructor `from_server_verification` `pub(crate)`,
/// chỉ mint từ giao dịch tạo space / xác minh chủ phía server. Khẳng định
/// tự thân không chứng minh quyền sở hữu thật tồn tại: kỷ luật call-site,
/// Security kiểm khi nối endpoint (doc module).
#[allow(dead_code)] // getter chỉ fixture cfg(test) đọc sau khi seed insert hạ cfg(test)
pub struct VerifiedSpaceOwnershipAssertion {
    space_id: SpaceId,
    owner_account_id: AccountId,
}

impl VerifiedSpaceOwnershipAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác minh chủ space phía server
    /// (giao dịch tạo space hoặc xác minh chủ tương đương).
    // Chỉ fixture test mint hôm nay; facade tạo space tương lai mint
    // trong crate. Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    #[must_use]
    pub(crate) const fn from_server_verification(
        space_id: SpaceId,
        owner_account_id: AccountId,
    ) -> Self {
        Self {
            space_id,
            owner_account_id,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn owner_account_id(&self) -> AccountId {
        self.owner_account_id
    }
}

impl fmt::Debug for VerifiedSpaceOwnershipAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedSpaceOwnershipAssertion(..)")
    }
}

/// Lỗi phạm vi xác thực. Không chứa định danh nào; `Debug`/`Display` che
/// chi tiết theo một bảng nhãn duy nhất như lỗi kho dev.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuthScopeError {
    /// UUID phiên đăng nhập không hợp lệ (nil).
    InvalidAuthSessionId,
    /// Scope không còn đủ tươi theo trần tuổi tầng gọi truyền.
    ScopeNotFresh,
    /// Mức phiên không cho phép facade legacy.
    InsufficientSessionLevel,
}

impl AuthScopeError {
    /// Nhãn che toàn bộ cho `Debug`/`Display`: không định danh, không
    /// mốc thời gian. Một bảng duy nhất để hai bề mặt không lệch.
    const fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::InvalidAuthSessionId => (
                "AuthScopeError::InvalidAuthSessionId",
                "invalid auth session",
            ),
            Self::ScopeNotFresh => ("AuthScopeError::ScopeNotFresh", "auth scope not fresh"),
            Self::InsufficientSessionLevel => (
                "AuthScopeError::InsufficientSessionLevel",
                "insufficient session level",
            ),
        }
    }
}

impl fmt::Debug for AuthScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.labels().0)
    }
}

impl fmt::Display for AuthScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.labels().1)
    }
}

impl std::error::Error for AuthScopeError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope_verified_at(verified_at: UnixSeconds) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            AccountId::new(),
            DeviceId::new(),
            AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap(),
            verified_at,
        )
    }

    #[test]
    fn auth_session_id_rejects_nil_and_debug_redacted() {
        assert_eq!(
            AuthSessionId::from_server_issued(Uuid::nil()).unwrap_err(),
            AuthScopeError::InvalidAuthSessionId
        );
        let session_id = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        assert_eq!(format!("{session_id:?}"), "AuthSessionId(..)");
    }

    #[test]
    fn otp_only_is_not_legacy_even_when_fresh() {
        let now = UnixSeconds::new(1_000);
        let legacy = scope_verified_at(now);
        assert_eq!(legacy.level(), AuthSessionLevel::LegacyVerified);
        let otp = legacy.otp_only_for_test();
        assert_eq!(otp.level(), AuthSessionLevel::OtpOnly);
        assert_eq!(
            otp.require_fresh(now, 0),
            Err(AuthScopeError::InsufficientSessionLevel)
        );
        assert_eq!(format!("{otp:?}"), "AuthenticatedScope(..)");
    }

    #[test]
    fn require_fresh_boundary_future_and_extremes() {
        let scope = scope_verified_at(UnixSeconds::new(1_000));
        // Đúng trần thì đạt, vượt trần một giây là lỗi; trần 0 chỉ đạt
        // khi now đúng mốc xác thực.
        assert_eq!(scope.require_fresh(UnixSeconds::new(1_060), 60), Ok(()));
        assert_eq!(
            scope.require_fresh(UnixSeconds::new(1_061), 60),
            Err(AuthScopeError::ScopeNotFresh)
        );
        assert_eq!(scope.require_fresh(UnixSeconds::new(1_000), 0), Ok(()));
        // now trước verified_at: fail-closed, không tuổi âm vòng qua.
        assert_eq!(
            scope.require_fresh(UnixSeconds::new(999), u64::MAX),
            Err(AuthScopeError::ScopeNotFresh)
        );

        // Cực trị i64: không panic, tràn số khi trừ là fail-closed;
        // cùng mốc cực trị thì tuổi 0 đạt.
        let scope_min = scope_verified_at(UnixSeconds::new(i64::MIN));
        assert_eq!(
            scope_min.require_fresh(UnixSeconds::new(i64::MIN), 0),
            Ok(())
        );
        assert_eq!(
            scope_min.require_fresh(UnixSeconds::new(i64::MAX), u64::MAX),
            Err(AuthScopeError::ScopeNotFresh),
            "tuổi tràn i64 phải fail-closed, không vòng thành tuổi nhỏ"
        );
        let scope_max = scope_verified_at(UnixSeconds::new(i64::MAX));
        assert_eq!(
            scope_max.require_fresh(UnixSeconds::new(i64::MAX), 0),
            Ok(())
        );
        assert_eq!(
            scope_max.require_fresh(UnixSeconds::new(i64::MIN), u64::MAX),
            Err(AuthScopeError::ScopeNotFresh)
        );
    }

    #[test]
    fn scope_and_assertion_debug_redacted_getters_read() {
        let account_id = AccountId::new();
        let device_id = DeviceId::new();
        let session_id = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        let scope = AuthenticatedScope::from_server_verification(
            account_id,
            device_id,
            session_id,
            UnixSeconds::new(1_700_000_000),
        );
        assert_eq!(scope.account_id(), account_id);
        assert_eq!(scope.device_id(), device_id);
        assert_eq!(scope.session_id(), session_id);
        assert_eq!(scope.verified_at(), UnixSeconds::new(1_700_000_000));
        assert_eq!(format!("{scope:?}"), "AuthenticatedScope(..)");

        let space_id = SpaceId::new();
        let assertion =
            VerifiedSpaceOwnershipAssertion::from_server_verification(space_id, account_id);
        assert_eq!(assertion.space_id(), space_id);
        assert_eq!(assertion.owner_account_id(), account_id);
        assert_eq!(
            format!("{assertion:?}"),
            "VerifiedSpaceOwnershipAssertion(..)"
        );

        for (error, debug, display) in [
            (
                AuthScopeError::InvalidAuthSessionId,
                "AuthScopeError::InvalidAuthSessionId",
                "invalid auth session",
            ),
            (
                AuthScopeError::ScopeNotFresh,
                "AuthScopeError::ScopeNotFresh",
                "auth scope not fresh",
            ),
        ] {
            assert_eq!(format!("{error:?}"), debug);
            assert_eq!(error.to_string(), display);
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    #[test]
    fn qa_require_fresh_negative_ages_and_near_overflow_boundary() {
        // Mốc xác thực âm (đồng hồ trước epoch): tuổi vẫn tính đúng
        // qua mốc 0, đúng trần đạt, dưới trần một giây lỗi, và kiểm
        // thất bại không làm hỏng scope cho lần kiểm sau.
        let scope = scope_verified_at(UnixSeconds::new(-1_000));
        assert_eq!(
            scope.require_fresh(UnixSeconds::new(1_000), 1_999),
            Err(AuthScopeError::ScopeNotFresh)
        );
        assert_eq!(scope.require_fresh(UnixSeconds::new(1_000), 2_000), Ok(()));

        // Sát biên tràn: MIN -> -1 cho tuổi đúng i64::MAX (vừa i64),
        // trần bằng tuổi đạt, trần kém một lỗi. MIN -> 0 tràn phép
        // trừ i64 nên fail-closed kể cả trần u64::MAX, dù tuổi thật
        // 2^63 vẫn vừa u64 (hành vi đã ghi ở doc require_fresh).
        let scope_min = scope_verified_at(UnixSeconds::new(i64::MIN));
        let max_age = u64::try_from(i64::MAX).unwrap();
        assert_eq!(
            scope_min.require_fresh(UnixSeconds::new(-1), max_age),
            Ok(())
        );
        assert_eq!(
            scope_min.require_fresh(UnixSeconds::new(-1), max_age - 1),
            Err(AuthScopeError::ScopeNotFresh)
        );
        assert_eq!(
            scope_min.require_fresh(UnixSeconds::new(0), u64::MAX),
            Err(AuthScopeError::ScopeNotFresh)
        );

        // Trần u64::MAX với tuổi thường nhỏ: đạt, không tràn so sánh.
        let scope = scope_verified_at(UnixSeconds::new(1_000));
        assert_eq!(
            scope.require_fresh(UnixSeconds::new(1_001), u64::MAX),
            Ok(())
        );
    }

    #[test]
    fn qa_auth_session_id_extremes_equality_and_pretty_debug_redacted() {
        // UUID không-nil ở hai cực trị đều hợp lệ; cùng UUID thì bằng
        // nhau, khác UUID thì khác nhau. (Không `Hash`: xem doc
        // AuthSessionId.)
        let smallest = AuthSessionId::from_server_issued(Uuid::from_u128(1)).unwrap();
        let smallest_again = AuthSessionId::from_server_issued(Uuid::from_u128(1)).unwrap();
        let largest = AuthSessionId::from_server_issued(Uuid::from_u128(u128::MAX)).unwrap();
        assert_eq!(smallest, smallest_again);
        assert_ne!(smallest, largest);

        // Debug thường và pretty ({:#?}) đều che: không lộ chuỗi UUID
        // đã biết của phiên, tài khoản, thiết bị, space hay mốc xác
        // thực.
        let account_id = AccountId::new();
        let device_id = DeviceId::new();
        let space_id = SpaceId::new();
        let scope = AuthenticatedScope::from_server_verification(
            account_id,
            device_id,
            smallest,
            UnixSeconds::new(1_700_000_000),
        );
        let assertion =
            VerifiedSpaceOwnershipAssertion::from_server_verification(space_id, account_id);
        for (rendered, expected) in [
            (format!("{smallest:?}"), "AuthSessionId(..)"),
            (format!("{smallest:#?}"), "AuthSessionId(..)"),
            (format!("{scope:?}"), "AuthenticatedScope(..)"),
            (format!("{scope:#?}"), "AuthenticatedScope(..)"),
            (
                format!("{assertion:?}"),
                "VerifiedSpaceOwnershipAssertion(..)",
            ),
            (
                format!("{assertion:#?}"),
                "VerifiedSpaceOwnershipAssertion(..)",
            ),
            (
                format!("{:#?}", AuthScopeError::ScopeNotFresh),
                "AuthScopeError::ScopeNotFresh",
            ),
            (
                format!("{:#?}", AuthScopeError::InvalidAuthSessionId),
                "AuthScopeError::InvalidAuthSessionId",
            ),
        ] {
            assert_eq!(rendered, expected);
            for secret in [
                Uuid::from_u128(1).to_string(),
                account_id.to_string(),
                device_id.to_string(),
                space_id.to_string(),
                "1700000000".to_owned(),
            ] {
                assert!(!rendered.contains(&secret), "{rendered} lộ {secret}");
            }
        }
    }
}
