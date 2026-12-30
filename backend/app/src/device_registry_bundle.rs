//! Adapter bundle sổ thiết bị ở tầng app (fake/in-memory): khóa hợp
//! đồng derivation legacy pending provenance + ghi
//! genesis/begin/cancel/enroll/revoke/promote nguyên tử trước khi
//! nối PostgreSQL thật ở G1.
//!
//! # Hợp đồng
//!
//! - Bundle gương đúng hàng DB slice 0002/0026/0032: đầu sổ (24
//!   trục thao tác cuối + 10 trục slot pending), mục thiết bị,
//!   begin refs
//!   append-only. Kiểu hàng chỉ đến từ hàng DB/seed giả, không bao
//!   giờ từ request/API/log; `Debug` che toàn bộ định danh/digest.
//! - [`DeviceRegistryBundleStore::load_registry`] derivation trong
//!   một critical section (mô phỏng một transaction đọc
//!   head+entries+refs, không ghép snapshot hai lần đọc): slot 10
//!   trục `NULL` đúng khi refs rỗng (lệch hai chiều là reject, không
//!   tự suy/sửa); refs có thì `t` là `begun_at` của ref
//!   `resulting_generation` nhỏ nhất, `t >= created_at` (ngược
//!   lại `InvalidBundle`, kể cả ref ngoài cửa sổ lịch sử) và
//!   `E_L = max(0, số mục đăng ký trước `t` trừ genesis)`
//!   (saturating chỉ ca begin cùng giây genesis `t == created_at`:
//!   không mục nào trước `t` nên `E_L = 0`); `E_L = 0` dùng
//!   `rehydrate` thường,
//!   `E_L >= 1` trình [`LegacyPendingProvenance`] suy exact từ
//!   bundle. Lịch sử begin trình domain là exact các `begun_at`
//!   trong `(slot.created_at - 86_400, slot.created_at]`, không cắt
//!   ở 10. Provenance không nằm trong bản ghi, suy lại mỗi load và
//!   không bao giờ là bằng chứng đầu sổ thật sự legacy.
//! - Map fingerprint thao tác cuối kiểm ma trận slice 0032 exact
//!   trước khi dựng: trục partial/thừa/sai bound là
//!   `InvalidBundle` mọi nhánh. Đăng ký legacy-provable (refs rỗng
//!   hoặc ứng viên đăng ký trước `t`) dựng `LegacyEnroll` và đủ
//!   trục ở đó là `InvalidBundle`; đăng ký thường grandfather
//!   (mọi trục `NULL`, reauth `NULL`) không bao giờ hạ cấp xuống
//!   `LegacyEnroll` hay suy trục từ slot `consumed` còn nguyên nên
//!   fail-closed
//!   [`DeviceRegistryBundleError::UnsupportedLastOperationAxes`],
//!   cấm điền reauth mặc định; đủ 4 trục pending dựng `Enroll`
//!   exact từ đầu sổ sau khi kiểm begin ref tồn tại và mốc ghi
//!   trong `[begun, begun + 900)`, reauth máy chính là mật khẩu
//!   két/sinh trắc, khóa khôi phục là `None`. Promote
//!   `backup_restore` grandfather (mọi trục `NULL`, khóa khôi
//!   phục) cũng unsupported, trục `NULL` kèm reauth khác là
//!   `InvalidBundle`; đủ 8 trục chuỗi khôi phục/freshness dựng
//!   `Promote` exact từ đầu sổ, reauth mật khẩu két/khóa khôi
//!   phục, cấm bịa `None`.
//! - Pha chuẩn bị genesis của store này (prepare/commit
//!   `pub(crate)`, chỉ facade
//!   [`crate::account_creation_endpoint`] gọi trong production;
//!   seed một phía `create_genesis_registry` chỉ còn trong
//!   build test) là đường genesis duy nhất phía bundle: nhận
//!   [`AccountCreationRequest`] + hai khẳng định genesis theo giá
//!   trị (cháy trên mọi đường, kể cả lỗi), tự gọi
//!   [`plan_account_creation`] trong critical section chuẩn bị
//!   (guard giữ qua cả hai insert ở facade) — không nhận `account_id`/`device_id`/`now` rời,
//!   không nhận bundle đã plan sẵn (cửa sổ khẳng định/khả dụng
//!   email cũ, transplant aggregate), không bool/scope thay kế
//!   hoạch. Thứ tự cố định: lock → plan → kiểm effects exact
//!   `[AuditEntryRecorded{1}, OperationRecorded{1}]` →
//!   `AlreadySeeded` → `CapacityFull` → dựng bundle từ chính
//!   aggregate sổ thiết bị trong bundle đã plan + self-check,
//!   chưa insert (facade chuẩn bị phía kho dev xong mới insert
//!   cả hai infallible, drop prepared là rollback sạch). Cấm
//!   pre-check tồn tại/capacity trước plan (oracle
//!   tồn tại tài khoản/capacity cho khẳng định rác). Đã có bundle
//!   kể cả trùng exact mọi trục là `AlreadySeeded`, không
//!   `AlreadyApplied`: store không lưu fingerprint/intent nên
//!   không tự phân loại exact-retry ở đường tạo; thử lại exact
//!   thuộc facade tra cả hai phía trong phiên nghi thức
//!   genesis đã xác thực, phía bundle chỉ đóng góp bind
//!   operation genesis + entry thiết bị ceremony qua probe. Pha chuẩn bị trả prepared + remainder tách
//!   phần gồm năm aggregate còn lại và fingerprint (email change, closure,
//!   account lock nằm trong chính slot bundle; facade
//!   move `operation_ledger` — sealed wrapper
//!   `PlannedOperationLedgerGenesis` bind `operation_id` chép
//!   từ fingerprint, chỉ dựng ở bước lắp `Ok` cuối của pha
//!   chuẩn bị này — vào kho dev, trả bốn aggregate +
//!   fingerprint; không bản sao sổ thiết bị, không effects —
//!   đã tiêu thụ tại chỗ trong bundle). Wrapper là bằng chứng
//!   kiểu ledger đã qua lắp ráp prepare bundle, không phải
//!   provenance mật mã: trường private giam construction vào
//!   module bundle này, và module bundle vẫn trusted (mã trong
//!   module sửa được call-site dựng). Mọi lỗi drop
//!   remainder/effects, không trả phần nào. Lỗi genesis bọc
//!   `GenesisRegistryError` nội bộ, `public_code` generic duy nhất
//!   `account.creation_not_available` mọi biến thể. `seed_bundle`
//!   chỉ tồn tại trong build test (`#[cfg(test)]`), bề mặt
//!   production không có đường insert bundle dựng tay:
//!
//! ```compile_fail
//! use duovault_app::device_registry_bundle::{
//!     DeviceRegistryBundle, DeviceRegistryBundleStore,
//!     DeviceRegistryBundleStoreLimits,
//! };
//! use duovault_app::SessionLedger;
//! let store = DeviceRegistryBundleStore::new(
//!     DeviceRegistryBundleStoreLimits {
//!         max_bundles: 1,
//!         max_entries_per_bundle: 1,
//!         max_refs_per_bundle: 1,
//!         max_operation_refs_per_bundle: 1,
//!     },
//!     SessionLedger::new(1).unwrap(),
//!     duovault_app::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
//! )
//! .unwrap();
//! let _ = store.seed_bundle(DeviceRegistryBundle {
//!     head: todo!(),
//!     entries: Vec::new(),
//!     refs: Vec::new(),
//! });
//! ```
//!
//! ```compile_fail
//! use duovault_app::device_registry_bundle::{
//!     DeviceRegistryBundleStore, DeviceRegistryBundleStoreLimits,
//! };
//! use duovault_app::SessionLedger;
//! use duovault_domain::ids::{AccountId, DeviceId};
//! use duovault_domain::invite::UnixSeconds;
//! let store = DeviceRegistryBundleStore::new(
//!     DeviceRegistryBundleStoreLimits {
//!         max_bundles: 1,
//!         max_entries_per_bundle: 1,
//!         max_refs_per_bundle: 1,
//!         max_operation_refs_per_bundle: 1,
//!     },
//!     SessionLedger::new(1).unwrap(),
//!     duovault_app::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
//! )
//! .unwrap();
//! let _ = store.create_genesis_registry(
//!     AccountId::new(),
//!     DeviceId::new(),
//!     UnixSeconds::new(0),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::device_registry_bundle::DeviceRegistryBundleStore;
//! use duovault_domain::account_creation::{
//!     AccountCreationRequest, VerifiedAccountEmailOtpAssertion,
//!     VerifiedVaultGenesisAssertion,
//! };
//! fn reuse(
//!     store: &DeviceRegistryBundleStore,
//!     request: AccountCreationRequest,
//!     otp: VerifiedAccountEmailOtpAssertion,
//!     vault: VerifiedVaultGenesisAssertion,
//! ) {
//!     let _ = store.create_genesis_registry(request, otp, vault);
//!     let _ = store.create_genesis_registry(request, otp, vault);
//! }
//! ```
//!
//! - [`DeviceRegistryBundleStore::begin_pending_device`] một
//!   critical section trọn vẹn: CAS `generation`, derivation +
//!   rehydrate, khử trùng lặp `pending_id` vĩnh viễn trên refs
//!   (gương PK refs; chỉ slot `pending` hiện tại khớp định danh
//!   mới để domain quyết exact-retry/xung đột, slot terminal tái
//!   dùng định danh bị chối trước domain), gọi domain begin, rồi
//!   chỉ swap bundle
//!   mới (slot + ref + `generation + 1` cùng lúc) sau khi tự kiểm
//!   derivation lại bundle mới xanh; mọi lỗi giữ bundle lưu trữ
//!   nguyên vẹn. Begin thay slot `consumed` load/begin được khi
//!   trục pending đã nằm trên đầu sổ (đủ trục enroll); đầu sổ
//!   grandfather thiếu trục vẫn bị chặn unsupported thay vì tạo
//!   đầu sổ không load lại được — hy sinh khả dụng để giữ
//!   fail-closed. CAS lệch thì
//!   domain không được gọi và assertion trình lên cháy theo giá trị.
//! - [`DeviceRegistryBundleStore::cancel_pending_device`],
//!   [`DeviceRegistryBundleStore::enroll_device`],
//!   [`DeviceRegistryBundleStore::revoke_device`] và
//!   [`DeviceRegistryBundleStore::promote_primary`] ghi nguyên tử
//!   dưới CAS `generation` cùng critical section: derivation
//!   (grandfather thiếu trục là unsupported chặn cả bốn trước
//!   domain, cấm bypass/ghi đè chữa lành), domain đúng một lần,
//!   bundle mới dựng hoàn toàn từ record (head/entries/slot/24
//!   trục last-op exact, refs nguyên vẹn; cancel không đổi
//!   entries/last-op — last-op rỗng thành hàng rỗng — revoke giữ
//!   con trỏ primary kể cả khi trỏ máy đã thu hồi), tự kiểm
//!   derivation + equality aggregate trước swap; `AlreadyApplied`
//!   không swap/tăng generation/effects và chỉ nhận khi
//!   `expected_generation` đúng generation hiện tại sau thao tác
//!   (generation cũ là `CasConflict` trước domain),
//!   assertion/grant/evidence cháy theo giá trị trên mọi từ chối
//!   adapter, effects chỉ trả sau swap và discard khi lỗi trước
//!   swap, cancel không `CapacityFull` (không thêm entry/ref
//!   nào). Không API `save(record)` generic, không export
//!   bundle. Không đường backfill/heal đầu grandfather
//!   (`backfill_*`/`heal_*`), không tham số axes/provenance,
//!   không getter phân loại là quy tắc thiết kế, không phải
//!   điều doctest dưới đây chứng minh. Doctest chỉ là
//!   tripwire hẹp: nó chỉ đỏ khi thêm inherent method `pub`
//!   non-generic đúng tên `backfill_last_operation_axes`
//!   trên store (tham chiếu tên đó khi ấy biên dịch được);
//!   nó không pin method `pub(crate)`/generic, tên khác,
//!   free function, trait method/impl hay đường `cfg(test)`.
//!   Vắng mặt thật của đường backfill/heal dựa vào test hành
//!   vi grandfather-unsupported (đầu grandfather bị
//!   `UnsupportedLastOperationAxes`, không ack, không swap)
//!   cộng BLOCK trigger ngay dưới, không dựa doctest:
//!
//! ```compile_fail
//! use duovault_app::device_registry_bundle::DeviceRegistryBundleStore;
//! let _ = DeviceRegistryBundleStore::backfill_last_operation_axes;
//! ```
//! - Promote hai pha `pub(crate)` (khôi phục sao lưu/
//!   exact-retry, presenter máy đích) + composite chuyển két
//!   hai pha `pub(crate)` (chín thao tác đơn pub + một
//!   composite ở [`crate::vault_transfer_endpoint`]): pha
//!   chuẩn bị promote chạy toàn bộ kiểm fallible (phiên sống,
//!   evidence bind exact phiên, snapshot, CAS nguyên caller,
//!   derivation, presenter `Active`, reuse, burned-grant
//!   peek, domain trên aggregate derive-clone,
//!   capacity/bundle/self-check/append ref trên clone) chưa
//!   swap; pha chuẩn bị composite nhận staged transfer theo
//!   giá trị, trong lock đúng thứ tự phiên sống →
//!   account/destination khớp transfer → snapshot account →
//!   CAS nguyên caller → derivation → scope device `Active`
//!   → reuse A-B-A → burned-grant peek → capacity pre-check
//!   → composite domain (token nội bộ không escape, binding
//!   suy scope session, không binding/token/evidence/policy
//!   param) → bundle/self-check/append ref, chưa swap —
//!   reuse/burned/capacity trước effectuate là đổi thứ tự
//!   quan sát duy nhất được phép, abort không đốt ba id.
//!   Guard bundles → sessions giữ trong prepared tới commit
//!   infallible (trích effects → swap registry → gán
//!   transfer ở endpoint → drop committed guard); drop prepared trước commit là
//!   abort sạch. Đường promote đơn là prepare + commit ngay.
//!   Prepared/commit không expose ngoài crate; composite
//!   bundle là đường token duy nhất trong crate. Tripwire
//!   dưới đây hẹp, trung thực: chỉ đỏ khi kiểu prepared
//!   import được ngoài crate hoặc inherent method chuẩn bị
//!   promote gọi được ngoài crate đúng tên/arity đã xét;
//!   không chặn tên khác, arity khác, free function, trait
//!   method/impl hay đường `cfg(test)`.
//!
//! ```compile_fail
//! use duovault_app::device_registry_bundle::PreparedPromotePrimary;
//! fn needs_prepared(_prepared: PreparedPromotePrimary<'_>) {}
//! ```
//!
//! ```compile_fail
//! use duovault_app::device_registry_bundle::PreparedEffectuatePromoteComplete;
//! fn needs_prepared_composite(_prepared: PreparedEffectuatePromoteComplete<'_>) {}
//! ```
//!
//! ```compile_fail
//! use duovault_app::device_registry_bundle::DeviceRegistryBundleStore;
//! fn prepare_outside(store: &DeviceRegistryBundleStore) {
//!     let _ = store.prepare_promote_primary(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!         todo!(),
//!     );
//! }
//! ```
//! - BLOCK trigger grandfather (canonical tại header này;
//!   README/design-note chỉ trỏ tới đây): diff chạm bất kỳ
//!   điều nào sau đây bắt buộc cross-review Tech Lead +
//!   Security với quyền BLOCK và quyết định của Smith theo
//!   nhánh (c) ở residual dưới, không được merge bằng review
//!   thường — (i) thêm method/free function/trait impl, tham
//!   số axes/provenance hay getter phân loại trên
//!   store/bundle/head; (ii) sửa nhánh grandfather của
//!   `map_last_operation` hoặc hạ/bỏ
//!   `UnsupportedLastOperationAxes`; (iii) sửa/xoá/nới test
//!   grandfather-unsupported; (iv) thêm đường ghi trục
//!   last-op ngoài enroll/promote exact hiện có. Trigger này
//!   thực thi bằng quy trình cross-review, không phải bằng
//!   máy/checker.
//! - Sổ tham chiếu thao tác thiết bị đã áp dụng (append-only,
//!   cạnh bundle trong cùng giá trị lưu trữ/`Mutex`/lần swap,
//!   khóa `(account_id, operation_id)`, trần tường minh
//!   `max_operation_refs_per_bundle`): enroll/revoke/promote
//!   thành công append đúng một ref cùng swap; begin/cancel giữ
//!   refs nguyên vẹn; genesis refs rỗng; seed nạp một ref từ
//!   last-op seed nếu có id. Thứ tự cố định: lock → `NotFound` →
//!   đối chiếu phiên trình diện (bullet dưới) → bind phiên của
//!   grant/assertion (hợp đồng ở
//!   [`crate::device_registry_endpoint`]; token hoàn tất
//!   không nộp qua bundle, chỉ nội bộ composite domain) →
//!   snapshot tài
//!   khoản → CAS → derivation → đối chiếu thiết bị
//!   trình diện của scope (`scope_device_id`, hợp đồng ở
//!   [`crate::device_registry_endpoint`]) → bất biến refs +
//!   kiểm tái dùng → ma trận/prepare sổ grant (revoke/enroll
//!   phê duyệt; peek sổ ở enroll recovery/promote) → domain
//!   đúng một lần → capacity → dựng bundle/self-check/khớp ref
//!   → commit `Applied` → một swap duy nhất. Id đã có
//!   trong refs mà không phải last-op hiện tại là
//!   [`DeviceRegistryBundleError::OperationIdAlreadyUsed`]
//!   fail-closed trước domain, không phân biệt exact/khác
//!   trục/khác kind (A-B-A exact không nhận `AlreadyApplied` tại
//!   adapter: phân loại exact thuộc caller tra sổ thao tác tài
//!   khoản trước khi gọi/mint grant); id đúng last-op để domain
//!   quyết exact-retry/xung đột sau mọi cổng bằng chứng tươi;
//!   domain từ chối không append, id không bị tiêu hao; refs đầy
//!   là `CapacityFull` cho thao tác mới (exact-retry last-op vẫn
//!   `AlreadyApplied`, tái dùng vẫn `OperationIdAlreadyUsed`),
//!   không evict/TTL/ghi đè. Không getter/lookup refs công khai,
//!   `Debug` che toàn bộ.
//! - Sổ tiêu thụ grant nguyên tử ([`crate::atomic_grant`], một
//!   sổ duy nhất dùng chung với kho dev, inject clone cùng
//!   handle lúc dựng — cấm tự tạo/sổ riêng mỗi store, trần bản
//!   ghi do chính sổ sở hữu, lock ordering
//!   store → ledger): revoke + enroll phê duyệt máy chính qua
//!   hai pha prepare/commit trong cùng critical section store,
//!   sau mọi cổng phiên/bind/snapshot/CAS/derivation/presenter/
//!   tái dùng. Binding kỳ vọng là
//!   [`crate::atomic_grant::ServerExpectedGrantBinding`] server
//!   tính độc lập (cấm chép từ grant/request/hằng; ma trận
//!   enroll: phê duyệt bắt buộc `Some`, recovery bắt buộc
//!   `None`, lệch là generic không cháy khóa). Tuple lệch/
//!   ngoài cửa sổ commit bản ghi cháy, domain không chạy; khóa
//!   đã cháy chéo-kind bị chối; domain/prep từ chối sau prepare
//!   exact không ghi sổ (operation_id dùng lại được); commit
//!   `Applied` là bước fallible cuối cùng trước swap infallible.
//!   Ack `AlreadyApplied` đường grant chỉ khi bản ghi `Applied`
//!   khớp account/device/action/method + tuple tươi exact +
//!   trong cửa sổ + fingerprint domain exact; seed last-op
//!   không bản ghi không ack. Enroll recovery/promote/begin/
//!   cancel không qua sổ; trần đầy fail-closed (ack vẫn qua),
//!   brick chéo tài khoản + retention là residual G1/G6;
//!   restart mất sổ cùng store, không lookup công khai.
//! - Sổ phiên đăng nhập **duy nhất dùng chung** với kho dev
//!   ([`crate::session_registry::SessionLedger`], inject clone
//!   cùng handle lúc dựng, một trần phiên duy nhất do sổ sở hữu,
//!   thứ tự khóa `bundles` → sổ phiên → sổ grant, guard giữ suốt
//!   thao tác có kiểm phiên): sáu thao tác thiết bị
//!   (`generation`/begin/cancel/enroll/revoke/promote) đối
//!   chiếu bộ ba (tài khoản khóa map, `session_id` của scope,
//!   thiết bị trình diện) trong cùng critical section, ngay sau
//!   khi lấy giá trị lưu trữ và trước snapshot/CAS/derivation/
//!   đối chiếu thiết bị trình diện/kiểm tái dùng/domain; hợp lệ
//!   đúng khi bản ghi tồn tại, đúng thiết bị, chưa thu hồi và
//!   `issued_at <= now < expires_at` (mốc theo từng bản ghi do
//!   server cấp lúc register, không hằng policy, không đối
//!   chiếu `verified_at`). Lệch là
//!   [`DeviceRegistryBundleError::ScopeSessionMismatch`] nội bộ,
//!   ra ngoài generic như mọi lỗi bundle: không đốt
//!   `operation_id`/`pending_id`, exact-retry bằng phiên đã thu
//!   hồi/hết hạn không nhận ack. Register
//!   ([`DeviceRegistryBundleStore::register_session`],
//!   `pub(crate)`): tài khoản chưa genesis là `NotFound`, thiết
//!   bị `Revoked` bị chối, `Active`/ứng viên pending/chưa có
//!   trong sổ được nhận (phiên tiền-enroll), `session_id` đã
//!   tồn tại còn bản ghi chưa hết hạn tại mốc register mới bị
//!   chối trùng (kể cả đã thu hồi; sau prune kèm register tại
//!   mốc >= `expires_at` của bản ghi cũ thì cấp lại được —
//!   hàng rào mint UUID tươi phía server, hợp đồng ở
//!   [`crate::session_registry`]), `expires_at <= issued_at`
//!   bị chối không prune, đầy trần trên sổ đã prune là
//!   `CapacityFull` không evict bản ghi chưa hết hạn; từ chối
//!   trùng/đầy trần vẫn đã prune bản ghi hết hạn khác, còn
//!   `NotFound`/thiết bị `Revoked` chối trước khi chạm sổ nên
//!   không prune. `issued_at` là mốc server tin cậy tương
//!   đương `server_now`, cấm future-date. Revoke một phiên/tất
//!   cả/theo thiết bị (ba hàm cũ) idempotent (tài khoản không
//!   tồn tại là `NotFound` nội bộ); ngoại lệ logout presenter
//!   bind bộ ba không cổng genesis, tài khoản vắng vẫn `Ok`. Hiệu ứng tại điểm commit: revoke thiết
//!   bị thành công thu hồi mọi phiên của máy đích trên sổ dùng
//!   chung sau grant commit, cùng critical section với swap
//!   (phiên actor sống; mọi lỗi trước commit giữ phiên đích
//!   nguyên vẹn); cancel pending thành công thu hồi phiên ứng
//!   viên nếu ứng viên không phải mục `Active`; enroll thành
//!   công giữ phiên ứng viên sống tiếp; genesis/seed không chạm
//!   sổ (entry tạo lười ở register đầu, phiên register phía kho
//!   dev trước sống tiếp), mọi lần insert giữ sổ nguyên vẹn
//!   ngoài hai hiệu ứng trên. Không
//!   getter/lookup phiên công khai, `Debug` che toàn bộ, quét
//!   tuyến tính (không `Hash` cho `AuthSessionId`).
//! - Probe thiết bị presenter (hai method `pub(crate)`):
//!   `probe_owner_primary_device` đòi `TrustedPrimary` hiện
//!   tại cho `complete_join` phía [`crate::invite_endpoint`]
//!   **và** `change_configuration` phía
//!   [`crate::space_configuration_endpoint`] (hai consumer,
//!   cùng khuôn guard giữ qua đúng một lần gọi kho dev bound,
//!   thứ tự khóa `bundles` → dev `inner` → sổ phiên → sổ
//!   grant ở consumer đổi cấu hình); `probe_active_presenter_device`
//!   cho năm thao tác còn lại
//!   (`generation`/`issue_invite`/`consume_invite`/
//!   `cancel_invite`/`reject_join`) đòi trust ∈
//!   {`TrustedPrimary`, `TrustedSecondary`} (máy `Active`,
//!   không đòi primary). Cả hai derivation đầy đủ từ đầu sổ
//!   đã lưu trong khóa `bundles`, guard dùng chung giữ trong
//!   probe qua đúng một lần gọi kho dev của endpoint (thứ tự
//!   khóa `bundles` → dev `inner` → sổ phiên; cấm đường ngược
//!   dev → bundle và cấm bọc `with_live_presenter_session`
//!   quanh kho dev — deadlock sổ phiên). Method không kiểm
//!   phiên (kho dev kiểm presenter trong lần gọi bound),
//!   không mutation/getter; bundle vắng/corrupt/grandfather/
//!   `Revoked`/`Unknown`/`Untrusted`/poison fail-closed
//!   (secondary chỉ chối ở probe primary), endpoint gộp
//!   `invite.invalid`. Sáu thao tác lời mời đều đối chiếu
//!   thiết bị presenter scope: residual máy `Revoked` phiên
//!   còn sống ở năm thao tác ngoài `complete_join` đã đóng ở
//!   endpoint này (kho dev tự thân vẫn không kiểm sổ thiết
//!   bị, residual ack-loss/cancel-reject bundle hỏng/đốt
//!   quota issue/timing ở doc [`crate::invite_endpoint`]).
//!   Contention residual: guard `bundles` giữ suốt lần gọi
//!   kho dev nên mọi thao tác bundle/phiên qua store này chờ
//!   tới khi thao tác lời mời xong (và ngược lại) — serialize
//!   toàn store fake, chưa phải transaction/row lock G1.
//! - Lỗi phân biệt lý do chỉ cho nội bộ; ra ngoài chỉ
//!   [`DeviceRegistryBundleError::public_code`] generic duy nhất,
//!   không phân biệt được legacy/thiếu trục/không tồn tại/CAS.
//!
//! # Giới hạn trung thực / residual G1
//!
//! - `Mutex` một tiến trình không phải bằng chứng transaction
//!   isolation, row lock, FK, guard/validator deferred hay CAS
//!   `UPDATE ... WHERE generation = ?` của PostgreSQL 17 thật; seed
//!   giả dựng được đầu sổ legacy tùy ý nên provenance vẫn không là
//!   bằng chứng legacy. G1 thật phải đọc head+entries+refs trong
//!   một transaction và ghi slot+ref cùng transaction dưới CAS
//!   `generation`.
//! - Residual fingerprint còn lại — quyết định hướng đóng
//!   bằng ràng buộc thứ tự G1, không backfill adapter;
//!   residual còn mở tới G1, commit khóa quyết định này chỉ
//!   khóa quyết định + fail-closed hiện tại, không tick
//!   gate, không nâng AC: đầu sổ grandfather enroll thường
//!   (non-legacy) và promote `backup_restore` (ghi trước
//!   slice 0032, mọi trục `NULL`) vẫn không load được, kể
//!   cả để begin/cancel/enroll/revoke/promote, vì trục
//!   fingerprint của chúng không tồn tại để dựng exact và cấm hạ
//!   cấp/bịa/suy từ slot; exact-retry đúng `operation_id`
//!   last-op grandfather cũng không `AlreadyApplied`/ack.
//!   Không dựng backfill/heal mọi biến thể: không nguồn
//!   provenance exact (sổ thao tác chỉ digest mờ, slot
//!   `consumed` không phải provenance, vault-backup không giữ
//!   trục freshness lịch sử), sealed wrapper hoặc vòng tròn
//!   hoặc cửa heal; không có grandfather classifier nào
//!   dùng để duyệt; preflight SQL/evaluator thuần ở (b)
//!   chưa có executor nối dây nên không phải đường
//!   duyệt/heal. (a) Quần thể grandfather hiện rỗng theo
//!   cấu trúc: seed chỉ `cfg(test)`, store in-memory, chưa
//!   user thật.
//!   (b) Preflight G1 (canonical tại đây và
//!   `backend/db/README.md`; design-note chỉ trỏ tới) đếm
//!   hai nhánh grandfather-unsupported, tổng > 0 là
//!   fail-closed, không backfill tại chỗ. SQL đếm exact là
//!   hằng `GRANDFATHER_PREFLIGHT_COUNT_SQL` trong
//!   `backend/db/migration_runner.py` (một SELECT trả hai
//!   count, không định danh) cùng evaluator thuần
//!   `evaluate_grandfather_preflight_counts`; hợp đồng
//!   executor canonical ở comment/docstring tại đó. Enroll
//!   grandfather khi `last_operation_kind = 'enroll'` VÀ
//!   non-legacy-provable (có begin ref trong
//!   `account_pending_device_begin_refs` VÀ
//!   `candidate.enrolled_at >= min(begun_at)` của các ref
//!   đó; legacy-provable là không begin ref hoặc
//!   `candidate.enrolled_at < min(begun_at)`, candidate là
//!   mục `account_devices` cùng `account_id` với đầu sổ
//!   (`candidate.account_id = head.account_id`) và là
//!   `last_operation_target_device_id`
//!   (`candidate.device_id =
//!   head.last_operation_target_device_id`); không có
//!   candidate hoặc mục của `account_id` khác thì không
//!   đếm) VÀ 4 trục pending
//!   NULL (`last_operation_pending_id`,
//!   `last_operation_pending_fingerprint_digest`,
//!   `last_operation_pending_platform_digest`,
//!   `last_operation_pending_digest_version`) VÀ 8 trục
//!   promote NULL cross-axis (danh sách ở nhánh backup; trục
//!   promote non-`NULL` là partial/invalid, không đếm) VÀ
//!   `last_operation_reauth_method IS NULL`. Backup-restore
//!   grandfather khi `last_operation_kind = 'promote'` VÀ
//!   `last_operation_transfer_path = 'backup_restore'` VÀ 8
//!   trục promote NULL (`last_operation_snapshot_sequence`,
//!   `last_operation_begin_operation_id`,
//!   `last_operation_complete_operation_id`,
//!   `last_operation_manifest_digest`,
//!   `last_operation_restore_completed_at`,
//!   `last_operation_latest_complete_sequence`,
//!   `last_operation_writing_present`,
//!   `last_operation_newer_complete_all_unusable`) VÀ 4 trục
//!   pending NULL cross-axis (danh sách ở nhánh enroll; trục
//!   pending non-`NULL` là partial/invalid, không đếm) VÀ
//!   `last_operation_reauth_method = 'recovery_key'` bắt
//!   buộc. Cấm dùng `last_operation_reauth_method IS NULL`
//!   chung cho hai nhánh: nhánh backup sẽ đếm 0 vĩnh viễn
//!   (fail-open). Reauth khác/`NULL` ở backup axes-null hoặc
//!   reauth non-`NULL` ở enroll axes-null là `InvalidBundle`,
//!   không phải grandfather, không đếm vào preflight này.
//!   Preflight = 0 chỉ chứng minh không còn đầu
//!   grandfather-unsupported, không chứng minh mọi đầu sổ
//!   load được; partial/invalid vẫn fail-closed riêng qua
//!   validator/derivation. Áp 0032 trước
//!   enroll/backup-promote thật đầu tiên thì guard/matrix
//!   0032 nhằm ngăn grandfather sinh thêm (khẳng định chưa
//!   chứng minh tới khi có bằng chứng PostgreSQL thật).
//!   Residual chỉ đóng khi G1 đã implement
//!   preflight này và chứng minh được trên PostgreSQL
//!   thật/quần thể thật, hoặc chứng minh quần thể rỗng lúc
//!   áp 0032 trước enroll/backup-promote thật đầu tiên; tới
//!   lúc đó residual còn mở. (c) Rollout giai đoạn tạo
//!   quần thể > 0 là quyết định của Smith + slice migration
//!   riêng thiết kế nguồn provenance; adapter không dựng
//!   trước. (d) Lệch chủ ý hai tầng: ma trận/validator DB
//!   0032 nhận đầu grandfather, adapter chặn
//!   `UnsupportedLastOperationAxes` — không phải bug. Tài
//!   khoản grandfather nếu tồn tại kẹt cả revoke (không thu
//!   hồi được máy nghi compromise) nên preflight rỗng ở G1
//!   là bắt buộc, không phải kiểm tra tùy chọn. Cancel giữ
//!   last-op nên đầu sổ
//!   `LegacyEnroll` không map record→hàng exact được và bị
//!   `InvalidBundle` fail-closed không swap (enroll/revoke/
//!   promote ghi đè last-op vẫn qua). Pending tiêu hao/hủy được,
//!   genesis/cancel/revoke ghi được nên end-to-end fake đầy đủ.
//!   Dedupe A-B-A chỉ họ Device, chỉ thao tác đã áp dụng qua
//!   store này cộng last-op của seed (lịch sử seed trước last-op
//!   không được bảo vệ), mất khi restart; chéo họ (UUID tạo tài
//!   khoản/`backup_operation_id`/email/membership/sensitive tái
//!   dùng làm device operation và ngược lại) thuộc tra/ghi sổ
//!   thao tác tài khoản của caller trong cùng giao dịch, adapter
//!   không tuyên bố dedupe toàn tài khoản hay bằng chứng PK/guard
//!   PostgreSQL thật. Trần refs đầy là brick ghi thao tác thiết
//!   bị mới vĩnh viễn trong store. Effects trả ra chưa
//!   được thực thi (caller/G1 thực thi đúng một lần cùng
//!   transaction); token direct-transfer chỉ sống nội bộ
//!   composite domain (không construct/obtain/nộp ngoài
//!   domain, kiểu token vẫn pub nameable), bundle composite
//!   kiểm phiên/CAS/reuse/burned/capacity trước effectuate
//!   trong lock và abort không đốt ba id, G1 thật phải giữ
//!   effectuate -> promote -> complete cùng transaction và
//!   promote/complete reject thì rollback effectuate, cấm
//!   re-mint token qua request; residual composite domain
//!   pub với snapshot/binding tự khai là least-privilege
//!   không phải ranh giới chống code độc
//!   (`complete_promotion` private chỉ composite gọi, actor
//!   `None` của singles effectuate/complete chỉ còn ở
//!   private/`pub(crate)` nội bộ domain, composite enforce
//!   actor máy đích;
//!   `rehydrate`/`from_storage` còn 6 hàm pub theo tên
//!   trong mẫu số inventory 49 (43/49 giữ nguyên); residual
//!   thứ 7 ngoài mẫu số `SpaceInviteSlot::from_record` đã
//!   thu `pub(crate)` (kho dev giữ trực tiếp aggregate,
//!   không còn caller ngoài crate), mint domain
//!   `from_server*` còn `pub` 19 (9 plain bind phiên đã seal
//!   `pub(crate)`, residual ở doc lib domain; mint app đã
//!   `pub(crate)` sealed ngoài crate) — danh sách/lý do/re-widen
//!   protocol ở residual doc lib domain/app),
//!   fake/in-memory composite G1 thật chưa có).
//!   Effectuate
//!   presenter-transaction-only máy đích theo thiết kế, không
//!   có đường scheduler sessionless cho effectuate
//!   (scheduler chỉ observe/expire/fail/invalidate/cleanup).
//! - Genesis fake không atomic toàn tài khoản: sổ thiết bị đã
//!   insert trong store này trước khi caller persist remainder;
//!   caller drop/lỗi giữa chừng là genesis nửa vời. API không
//!   enforce duy nhất toàn cục `device_id`/`email_identity`/
//!   `operation_id` (store khóa theo `account_id`, khả dụng
//!   email là snapshot caller đưa, không email index), không
//!   chứng minh OTP/két thật (khẳng định là khẳng định tầng gọi
//!   sau xác minh server). G1 thật ghi chín bản ghi + đặt chỗ
//!   email trong một transaction.
//! - Cột text DB dùng enum hàng đóng riêng (bảng map ở từng enum);
//!   text lạ không biểu diễn được ở fake, parser
//!   text/uuid/timestamptz giây nguyên là residual tầng DB. Chưa suy
//!   snapshot từ hàng tài khoản thật; endpoint fake bind scope ở
//!   [`crate::device_registry_endpoint`] (store methods ngoài
//!   genesis là `pub(crate)`), chưa xác thực thật/rate-limit; dữ
//!   liệu mất khi restart, không nối binary/router, không phải
//!   bằng chứng G1/production/AC, không khóa crypto. Session
//!   được kiểm ở sáu thao tác sổ thiết bị trên và chín thao
//!   tác đơn + một composite chuyển két (endpoint chuyển két giữ khóa store suốt
//!   thao tác domain qua `with_live_presenter_session`, composite
//!   giữ guard bundles → sessions trong prepared composite tới
//!   commit): chưa
//!   xác thực thật (đã có facade login fake qua bundle cấp
//!   phiên, vẫn chưa auth/login thật), kho dev đã kiểm session ở các thao tác
//!   kho dev scope-bound liệt kê tường minh (production `pub(crate)`:
//!   `probe_space_creation_exact_retry`, `create_space_genesis_bound`,
//!   `invite_slot_generation`, `issue_invite`, `consume_invite_bound`,
//!   `cancel_invite_bound`, `reject_join_bound`, `complete_join_bound`;
//!   `cfg(test)`: `account_operation_ledger_generation`,
//!   `lookup_account_operation`, `record_account_operation`,
//!   `insert_space_slot`, `consume_invite`; ngoại lệ không kiểm presenter:
//!   genesis tài khoản (production `pub(crate)`
//!   `prepare_account_operation_ledger_genesis` +
//!   `PreparedLedgerGenesis::commit` không nhận scope;
//!   `#[cfg(test)] pub(crate)`
//!   `insert_account_operation_ledger_genesis` nhận
//!   `&AuthenticatedScope` chỉ lấy `account_id`),
//!   `lookup_genesis_exact_retry`, register/revoke phiên)
//!   trên cùng một sổ phiên duy nhất dùng chung (BLOCK hai sổ phiên đã gỡ, các
//!   BLOCK nối endpoint
//!   thật còn lại nguyên vẹn), đã có logout presenter fake bind bộ ba, chưa nối
//!   revoke-all vào flow đóng tài khoản/đổi email, chưa
//!   persistence phiên; brick vĩnh viễn do bản ghi hết hạn đã
//!   gỡ nhờ prune kèm register, residual là bản ghi sống/đã
//!   thu hồi chưa hết hạn vẫn chiếm trần và giữ định danh tới
//!   `expires_at` nên churn login/logout trong TTL vẫn brick
//!   tới `expires_at` xa nhất (bound theo cấu hình TTL,
//!   retention theo `revoked_at` hoãn tường minh), rollback
//!   bản ghi hết hạn chưa prune vẫn hồi sinh (đã prune thì
//!   không), chưa persistence/worker dọn nền, timing quét
//!   tuyến tính (prune `retain` O(trần) trước quét trùng dừng
//!   sớm) chưa xử lý. Cấm diễn đạt quá: mint scope/khẳng định
//!   login/cấp phiên `pub(crate)` sealed ngoài crate, trong
//!   crate mint/register vẫn là kỷ luật call-site.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use duovault_domain::account_audit_log::AccountAuditLog;
use duovault_domain::account_closure::{AccountClosure, AccountClosureState};
use duovault_domain::account_creation::{
    AccountCreationEffect, AccountCreationError, AccountCreationFingerprint,
    AccountCreationRequest, VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion,
    plan_account_creation,
};
use duovault_domain::account_lock::AccountAccountLock;
use duovault_domain::device_directive::DeviceDirectiveLedger;
use duovault_domain::device_registry::{
    AccountDeviceRegistry, AccountDeviceRegistryRecord, DeviceEntry, DeviceLastOperation,
    DeviceOperationFingerprint, DeviceRecordedOutcome, DeviceRegistryError, DeviceRegistryOutcome,
    DeviceRegistryPolicy, DeviceRegistrySnapshot, DeviceStatus, EnrollmentEvidence,
    EnrollmentMethod, ExpectedDeviceBinding, LegacyPendingProvenance, PendingDeviceBinding,
    PendingDeviceEnrollment, PendingDeviceOutcome, PendingDeviceStatus, PrimaryTransferPath,
    PromotionEvidence, VerifiedPendingDeviceCancellationAssertion,
    VerifiedPendingDeviceRequestAssertion,
};
use duovault_domain::email_change::AccountEmailChange;
use duovault_domain::ids::{
    AccountCreationOperationId, AccountId, DeviceId, DeviceOperationId, PendingDeviceEnrollmentId,
    SensitiveOperationId, VaultBackupOperationId, VaultSnapshotId, VaultTransferOperationId,
};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::lease::AccountState;
use duovault_domain::operation_ledger::AccountOperationLedger;
use duovault_domain::quota_ledger::AccountQuotaLedger;
use duovault_domain::sensitive_action::{
    AccountRestriction, DeviceTrustState, ReauthenticationMethod, SensitiveAction,
    SensitiveActionGrant,
};
use duovault_domain::vault_backup::AccountVaultBackup;
use duovault_domain::vault_transfer::{
    EffectuatePromoteCompleteError, EffectuatePromoteCompleteOutcome, VaultTransfer,
    VaultTransferSnapshot,
};

use crate::atomic_grant::{
    AtomicGrantError, AtomicGrantLedger, ExpectedGrantUse, PreparedGrantConsumption,
    PreparedGrantKind, ServerExpectedGrantBinding,
};
use crate::auth_scope::AuthSessionId;
use crate::session_registry::{RegisterSessionError, SessionLedger};

/// Trần `generation` đầu sổ theo CHECK DB (`1..=1_000_000_000`).
const MAX_GENERATION: i64 = 1_000_000_000;
/// Cửa sổ lịch sử begin trình domain: một ngày trước mốc tạo slot.
const HISTORY_WINDOW_SECS: i128 = 86_400;

/// Lỗi adapter bundle, phân biệt lý do cho nội bộ server. Ra ngoài
/// chỉ [`Self::public_code`] generic; `Debug` che, cấm đưa ra
/// API/log (oracle trạng thái legacy/thiết bị).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DeviceRegistryBundleError {
    InvalidBundle,
    SnapshotMismatch,
    CasConflict,
    NotFound,
    AlreadySeeded,
    CapacityFull,
    InvalidLimits,
    PendingIdAlreadyUsed,
    OperationIdAlreadyUsed,
    UnsupportedLastOperationAxes,
    ScopeDeviceMismatch,
    ScopeSessionMismatch,
    InvalidSessionWindow,
    SessionIdAlreadyUsed,
    SessionDeviceRevoked,
    Poisoned,
    Domain(DeviceRegistryError),
    /// Sổ tiêu thụ grant nguyên tử từ chối (cháy khóa, đã tiêu
    /// thụ, đầy, poison): lý do nội bộ, ra ngoài generic.
    GrantConsumption(AtomicGrantError),
    /// Composite domain effectuate → promote → complete từ
    /// chối (phân biệt pha cho nội bộ, không chứa token); ra
    /// ngoài generic như mọi lỗi bundle.
    Composite(EffectuatePromoteCompleteError),
}

impl DeviceRegistryBundleError {
    /// Mã công khai generic duy nhất cho mọi biến thể.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "device_registry.not_available"
    }
}

impl fmt::Debug for DeviceRegistryBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InvalidBundle => "InvalidBundle",
            Self::SnapshotMismatch => "SnapshotMismatch",
            Self::CasConflict => "CasConflict",
            Self::NotFound => "NotFound",
            Self::AlreadySeeded => "AlreadySeeded",
            Self::CapacityFull => "CapacityFull",
            Self::InvalidLimits => "InvalidLimits",
            Self::PendingIdAlreadyUsed => "PendingIdAlreadyUsed",
            Self::OperationIdAlreadyUsed => "OperationIdAlreadyUsed",
            Self::UnsupportedLastOperationAxes => "UnsupportedLastOperationAxes",
            Self::ScopeDeviceMismatch => "ScopeDeviceMismatch",
            Self::ScopeSessionMismatch => "ScopeSessionMismatch",
            Self::InvalidSessionWindow => "InvalidSessionWindow",
            Self::SessionIdAlreadyUsed => "SessionIdAlreadyUsed",
            Self::SessionDeviceRevoked => "SessionDeviceRevoked",
            Self::Poisoned => "Poisoned",
            Self::Domain(_) => "Domain(..)",
            Self::GrantConsumption(_) => "GrantConsumption(..)",
            Self::Composite(_) => "Composite(..)",
        };
        f.write_str(name)
    }
}

impl From<EffectuatePromoteCompleteError> for DeviceRegistryBundleError {
    fn from(error: EffectuatePromoteCompleteError) -> Self {
        Self::Composite(error)
    }
}

impl From<DeviceRegistryError> for DeviceRegistryBundleError {
    fn from(error: DeviceRegistryError) -> Self {
        Self::Domain(error)
    }
}

impl From<AtomicGrantError> for DeviceRegistryBundleError {
    fn from(error: AtomicGrantError) -> Self {
        Self::GrantConsumption(error)
    }
}

/// Lỗi đường genesis đã bind kế hoạch: phân biệt lý do nội bộ
/// (plan domain vs bundle store), ra ngoài chỉ
/// [`Self::public_code`] generic duy nhất của tạo tài khoản,
/// không phân biệt plan/`AlreadySeeded`/`CapacityFull`/`Poisoned`
/// (oracle tồn tại tài khoản/email). `Debug` che toàn bộ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum GenesisRegistryError {
    Plan(AccountCreationError),
    Bundle(DeviceRegistryBundleError),
}

impl GenesisRegistryError {
    /// Mã công khai generic duy nhất cho mọi biến thể genesis.
    #[cfg(test)]
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "account.creation_not_available"
    }
}

impl fmt::Debug for GenesisRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Plan(_) => "Plan(..)",
            Self::Bundle(_) => "Bundle(..)",
        })
    }
}

impl From<AccountCreationError> for GenesisRegistryError {
    fn from(error: AccountCreationError) -> Self {
        Self::Plan(error)
    }
}

impl From<DeviceRegistryBundleError> for GenesisRegistryError {
    fn from(error: DeviceRegistryBundleError) -> Self {
        Self::Bundle(error)
    }
}

/// Năm aggregate genesis còn lại + fingerprint, chỉ cho seed
/// một phía trong build test: production facade tách phần qua
/// `AccountCreationRemainderParts`, không trả remainder này.
/// Trường private, getter tham chiếu, không `Clone`.
#[cfg(test)]
pub(crate) struct AccountCreationRemainder {
    vault_backup: AccountVaultBackup,
    audit_log: AccountAuditLog,
    quota_ledger: AccountQuotaLedger,
    operation_ledger: AccountOperationLedger,
    device_directive_ledger: DeviceDirectiveLedger,
    fingerprint: AccountCreationFingerprint,
}

#[cfg(test)]
impl fmt::Debug for AccountCreationRemainder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationRemainder(..)")
    }
}

#[cfg(test)]
macro_rules! remainder_getters {
    ($($field:ident: $ty:ty),+ $(,)?) => {$(
        #[must_use]
        pub const fn $field(&self) -> &$ty {
            &self.$field
        }
    )+};
}

/// Sealed wrapper của sổ khử trùng lặp genesis đã plan: mang
/// chính [`AccountOperationLedger`] từ bundle genesis kèm
/// `operation_id` chép từ fingerprint lúc construct, bind
/// chống transplant cùng `account_id` nhưng khác operation.
/// Trường private nên chỉ module bundle này dựng được, và
/// construction site production duy nhất là bước lắp `Ok`
/// cuối của `prepare_genesis_registry` (sau plan + effects
/// exact + `AlreadySeeded` + capacity + self-check): bằng
/// chứng kiểu ledger đã qua lắp ráp prepare bundle, **không
/// phải provenance mật mã** — module bundle vẫn trusted, mã
/// trong module này sửa/thêm được call-site dựng. Không
/// `Clone`/`Copy`/`Default`/`Serialize`/`Deref`/`From`,
/// `Debug` che, không accessor tham chiếu tới ledger trong,
/// không mang effect. Wrap/unwrap infallible, không khóa/
/// I/O/kiểm sớm (kiểm hình genesis vẫn ở prepare kho dev);
/// production chỉ kho dev gọi [`Self::into_ledger`], cộng
/// unwrap `#[cfg(test)]` của seed một phía phía bundle.
#[must_use]
pub(crate) struct PlannedOperationLedgerGenesis {
    ledger: AccountOperationLedger,
    operation_id: AccountCreationOperationId,
}

impl fmt::Debug for PlannedOperationLedgerGenesis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PlannedOperationLedgerGenesis(..)")
    }
}

impl PlannedOperationLedgerGenesis {
    /// `account_id` của chính ledger đã plan, cho facade đối
    /// chiếu với fingerprint.
    #[must_use]
    pub(crate) const fn account_id(&self) -> AccountId {
        self.ledger.account_id()
    }

    /// `operation_id` chép từ fingerprint lúc construct, cho
    /// facade đối chiếu trục thứ hai với fingerprint.
    #[must_use]
    pub(crate) const fn operation_id(&self) -> AccountCreationOperationId {
        self.operation_id
    }

    /// Tháo wrapper lấy ledger trần: infallible, không kiểm
    /// gì thêm. Production chỉ kho dev gọi (delegate vào sink
    /// private giam trong module kho dev); seed một phía
    /// `#[cfg(test)]` phía bundle là unwrap site test duy nhất.
    #[must_use]
    pub(crate) fn into_ledger(self) -> AccountOperationLedger {
        self.ledger
    }
}

/// Các phần remainder tách theo giá trị cho facade genesis:
/// `operation_ledger` (sealed wrapper đã plan) move vào kho
/// dev; email change/closure/lock nằm trong bundle cùng mutex,
/// bốn aggregate còn lại + fingerprint trả caller. Chỉ trong crate.
pub(crate) struct AccountCreationRemainderParts {
    pub(crate) vault_backup: AccountVaultBackup,
    pub(crate) audit_log: AccountAuditLog,
    pub(crate) quota_ledger: AccountQuotaLedger,
    pub(crate) operation_ledger: PlannedOperationLedgerGenesis,
    pub(crate) device_directive_ledger: DeviceDirectiveLedger,
    pub(crate) fingerprint: AccountCreationFingerprint,
}

#[cfg(test)]
impl AccountCreationRemainder {
    remainder_getters!(
        vault_backup: AccountVaultBackup,
        audit_log: AccountAuditLog,
        quota_ledger: AccountQuotaLedger,
        operation_ledger: AccountOperationLedger,
        device_directive_ledger: DeviceDirectiveLedger,
        fingerprint: AccountCreationFingerprint
    );
}

/// Kết quả seed genesis một phía trong build test:
/// `generation` sổ thiết bị đã insert (luôn 1) + remainder.
/// Production dùng outcome của facade genesis. `Debug` che.
#[cfg(test)]
pub(crate) struct GenesisRegistryOutcome {
    generation: i64,
    remainder: AccountCreationRemainder,
}

#[cfg(test)]
impl fmt::Debug for GenesisRegistryOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GenesisRegistryOutcome(..)")
    }
}

#[cfg(test)]
impl GenesisRegistryOutcome {
    #[must_use]
    pub const fn generation(&self) -> i64 {
        self.generation
    }

    #[must_use]
    pub const fn remainder(&self) -> &AccountCreationRemainder {
        &self.remainder
    }
}

/// `last_operation_kind` DB: `enroll`/`revoke`/`promote`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LastOperationKindRow {
    Enroll,
    Revoke,
    Promote,
}

/// `last_operation_enrollment_method` DB:
/// `trusted_device_approval`/`recovery_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnrollmentMethodRow {
    TrustedDeviceApproval,
    RecoveryKey,
}

/// `last_operation_reauth_method` DB:
/// `vault_password`/`biometric_current_set`/`recovery_key`. Không
/// có biến thể `Unknown`: text lạ không biểu diễn được ở fake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReauthMethodRow {
    VaultPassword,
    BiometricCurrentSet,
    RecoveryKey,
}

/// `last_operation_transfer_path` DB: `direct_transfer`/`backup_restore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferPathRow {
    DirectTransfer,
    BackupRestore,
}

/// Trạng thái slot pending DB: `pending`/`consumed`/`cancelled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PendingStatusRow {
    Pending,
    Consumed,
    Cancelled,
}

/// Trạng thái mục thiết bị DB: `active`/`revoked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceStatusRow {
    Active,
    Revoked,
}

/// 24 trục thao tác cuối trên đầu sổ (slice 0002 + 12 trục
/// fingerprint slice 0032). Trường công khai để seed hàng giả;
/// tính nhất quán kiểm ở derivation, không ở đây.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LastOperationRow {
    pub id: Option<DeviceOperationId>,
    pub kind: Option<LastOperationKindRow>,
    pub recorded_at: Option<UnixSeconds>,
    pub resulting_primary_device_id: Option<DeviceId>,
    pub target_device_id: Option<DeviceId>,
    pub from_device_id: Option<DeviceId>,
    pub actor_device_id: Option<DeviceId>,
    pub enrollment_method: Option<EnrollmentMethodRow>,
    pub reauth_method: Option<ReauthMethodRow>,
    pub transfer_path: Option<TransferPathRow>,
    pub was_primary: Option<bool>,
    pub vault_snapshot_id: Option<VaultSnapshotId>,
    pub pending_id: Option<PendingDeviceEnrollmentId>,
    pub pending_fingerprint_digest: Option<[u8; 32]>,
    pub pending_platform_digest: Option<[u8; 32]>,
    pub pending_digest_version: Option<i64>,
    pub snapshot_sequence: Option<i64>,
    pub begin_operation_id: Option<VaultBackupOperationId>,
    pub complete_operation_id: Option<VaultBackupOperationId>,
    pub manifest_digest: Option<[u8; 32]>,
    pub restore_completed_at: Option<UnixSeconds>,
    pub latest_complete_sequence: Option<i64>,
    pub writing_present: Option<bool>,
    pub newer_complete_all_unusable: Option<bool>,
}

impl LastOperationRow {
    /// Mọi trục `NULL` (genesis/chưa thao tác).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            id: None,
            kind: None,
            recorded_at: None,
            resulting_primary_device_id: None,
            target_device_id: None,
            from_device_id: None,
            actor_device_id: None,
            enrollment_method: None,
            reauth_method: None,
            transfer_path: None,
            was_primary: None,
            vault_snapshot_id: None,
            pending_id: None,
            pending_fingerprint_digest: None,
            pending_platform_digest: None,
            pending_digest_version: None,
            snapshot_sequence: None,
            begin_operation_id: None,
            complete_operation_id: None,
            manifest_digest: None,
            restore_completed_at: None,
            latest_complete_sequence: None,
            writing_present: None,
            newer_complete_all_unusable: None,
        }
    }

    const fn is_empty(self) -> bool {
        self.id.is_none()
            && self.kind.is_none()
            && self.recorded_at.is_none()
            && self.resulting_primary_device_id.is_none()
            && self.target_device_id.is_none()
            && self.from_device_id.is_none()
            && self.actor_device_id.is_none()
            && self.enrollment_method.is_none()
            && self.reauth_method.is_none()
            && self.transfer_path.is_none()
            && self.was_primary.is_none()
            && self.vault_snapshot_id.is_none()
            && self.pending_id.is_none()
            && self.pending_fingerprint_digest.is_none()
            && self.pending_platform_digest.is_none()
            && self.pending_digest_version.is_none()
            && self.snapshot_sequence.is_none()
            && self.begin_operation_id.is_none()
            && self.complete_operation_id.is_none()
            && self.manifest_digest.is_none()
            && self.restore_completed_at.is_none()
            && self.latest_complete_sequence.is_none()
            && self.writing_present.is_none()
            && self.newer_complete_all_unusable.is_none()
    }

    const fn enroll_axes_all_null(self) -> bool {
        self.pending_id.is_none()
            && self.pending_fingerprint_digest.is_none()
            && self.pending_platform_digest.is_none()
            && self.pending_digest_version.is_none()
    }

    const fn promote_axes_all_null(self) -> bool {
        self.snapshot_sequence.is_none()
            && self.begin_operation_id.is_none()
            && self.complete_operation_id.is_none()
            && self.manifest_digest.is_none()
            && self.restore_completed_at.is_none()
            && self.latest_complete_sequence.is_none()
            && self.writing_present.is_none()
            && self.newer_complete_all_unusable.is_none()
    }
}

impl fmt::Debug for LastOperationRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LastOperationRow(..)")
    }
}

/// 10 trục slot pending trên đầu sổ (slice 0026): cả mười `NULL`
/// đúng khi chưa từng begin (refs rỗng).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PendingSlotRow {
    pub pending_id: Option<PendingDeviceEnrollmentId>,
    pub candidate_device_id: Option<DeviceId>,
    pub fingerprint_digest: Option<[u8; 32]>,
    pub platform_digest: Option<[u8; 32]>,
    pub digest_version: Option<i64>,
    pub status: Option<PendingStatusRow>,
    pub created_at: Option<UnixSeconds>,
    pub expires_at: Option<UnixSeconds>,
    pub terminal_at: Option<UnixSeconds>,
    pub cancelled_by_device_id: Option<DeviceId>,
}

impl PendingSlotRow {
    /// Mọi trục `NULL` (chưa từng begin).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            pending_id: None,
            candidate_device_id: None,
            fingerprint_digest: None,
            platform_digest: None,
            digest_version: None,
            status: None,
            created_at: None,
            expires_at: None,
            terminal_at: None,
            cancelled_by_device_id: None,
        }
    }

    const fn is_empty(self) -> bool {
        self.pending_id.is_none()
            && self.candidate_device_id.is_none()
            && self.fingerprint_digest.is_none()
            && self.platform_digest.is_none()
            && self.digest_version.is_none()
            && self.status.is_none()
            && self.created_at.is_none()
            && self.expires_at.is_none()
            && self.terminal_at.is_none()
            && self.cancelled_by_device_id.is_none()
    }
}

impl fmt::Debug for PendingSlotRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingSlotRow(..)")
    }
}

/// Hàng đầu sổ `account_device_registries`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceRegistryHeadRow {
    pub account_id: AccountId,
    pub primary_device_id: DeviceId,
    /// Cột `bigint` DB; hợp lệ `1..=1_000_000_000`.
    pub generation: i64,
    pub created_at: UnixSeconds,
    pub last_event_at: UnixSeconds,
    pub last_operation: LastOperationRow,
    pub pending_slot: PendingSlotRow,
}

impl fmt::Debug for DeviceRegistryHeadRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRegistryHeadRow")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Hàng mục thiết bị `account_devices`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceEntryRow {
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub status: DeviceStatusRow,
    pub enrolled_at: UnixSeconds,
    pub revoked_at: Option<UnixSeconds>,
}

impl fmt::Debug for DeviceEntryRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceEntryRow(..)")
    }
}

/// Hàng begin ref `account_pending_device_begin_refs`, append-only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PendingBeginRefRow {
    pub account_id: AccountId,
    pub pending_id: PendingDeviceEnrollmentId,
    pub begun_at: UnixSeconds,
    /// `generation` đầu sổ ngay sau begin này.
    pub resulting_generation: i64,
}

impl fmt::Debug for PendingBeginRefRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingBeginRefRow")
            .field("resulting_generation", &self.resulting_generation)
            .finish_non_exhaustive()
    }
}

/// Bundle một tài khoản: đầu sổ + mục thiết bị + begin refs, như
/// đọc trong một transaction. Chỉ seed vào store; không export ra.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceRegistryBundle {
    pub head: DeviceRegistryHeadRow,
    pub entries: Vec<DeviceEntryRow>,
    pub refs: Vec<PendingBeginRefRow>,
}

impl fmt::Debug for DeviceRegistryBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRegistryBundle")
            .field("generation", &self.head.generation)
            .field("entries", &self.entries.len())
            .field("refs", &self.refs.len())
            .finish_non_exhaustive()
    }
}

/// Trần store tường minh, mọi trần phải dương; đầy là fail-closed,
/// không delete/evict/overwrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceRegistryBundleStoreLimits {
    pub max_bundles: usize,
    pub max_entries_per_bundle: usize,
    pub max_refs_per_bundle: usize,
    /// Trần sổ tham chiếu thao tác thiết bị đã áp dụng (khử trùng
    /// lặp A-B-A) cho một tài khoản. Đầy là brick ghi thao tác
    /// thiết bị mới trong store (không evict/TTL/ghi đè); cấu
    /// hình phải đủ lớn cho vòng đời tài khoản.
    pub max_operation_refs_per_bundle: usize,
}

/// Một mục sổ tham chiếu thao tác thiết bị đã áp dụng qua store
/// này (append-only, không evict/TTL/ghi đè): hàng rào khử trùng
/// lặp A-B-A họ Device, khóa `(account_id, operation_id)` với
/// `account_id` là khóa map của store. Không lưu fingerprint/
/// digest: phân loại exact-retry thuộc tra cứu sổ thao tác tài
/// khoản của caller, adapter chỉ chặn tái dùng fail-closed.
/// Trường private, `Debug` che toàn bộ, không getter/lookup
/// công khai (oracle tồn tại thao tác).
#[derive(Clone, Copy, PartialEq, Eq)]
struct StoredDeviceOperationRef {
    operation_id: DeviceOperationId,
    /// Thao tác áp dụng qua store: luôn `Some`. Ref nạp từ
    /// last-op của bundle seed: chép nguyên hàng seed, có thể
    /// `None` khi hàng hỏng (derivation vẫn fail-closed).
    kind: Option<LastOperationKindRow>,
    target_device_id: Option<DeviceId>,
    recorded_at: Option<UnixSeconds>,
    /// `generation` đầu sổ ngay sau thao tác; `None` đúng ở ref
    /// seed (không biết generation kết quả thật của last-op seed).
    resulting_generation: Option<i64>,
}

impl fmt::Debug for StoredDeviceOperationRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredDeviceOperationRef(..)")
    }
}

/// Giá trị lưu trữ một tài khoản: bundle gương hàng DB + sổ
/// tham chiếu thao tác thiết bị, cùng một `Mutex`, cùng một lần
/// swap nguyên tử. Refs không nằm trong bundle (bundle là đầu
/// vào seed/gương hàng DB, seed không bịa được lịch sử refs);
/// sổ phiên nằm ngoài, dùng chung với kho dev
/// ([`SessionLedger`]). `genesis_operation_id` là provenance
/// phía adapter nằm ngoài hàng bundle (như `operation_refs`):
/// bind bundle với operation genesis đã plan để probe
/// exact-retry không ack transplant khác operation; `None`
/// chỉ ở seed test/grandfather không rõ provenance và probe
/// fail-closed không ack. G1 phải persist cùng transaction
/// genesis; hàng cũ `NULL` không ack, cấm backfill từ
/// operation trình lên/ledger lúc retry.
#[derive(Clone)]
struct StoredRegistryRows {
    bundle: DeviceRegistryBundle,
    operation_refs: Vec<StoredDeviceOperationRef>,
    genesis_operation_id: Option<AccountCreationOperationId>,
}

/// Authority is owned by the same account slot as the registry rows. It is
/// not cloned into staged rows and is never returned to a caller at genesis.
// Whole-item cfg is deliberate: registry_contract's fail-closed scanner
// does not support cfg-gated fields or expression statements.
#[cfg(not(test))]
struct AccountAuthority {
    email_change: AccountEmailChange,
    account_closure: AccountClosure,
    account_lock: AccountAccountLock,
}

#[cfg(test)]
struct AccountAuthority {
    email_change: AccountEmailChange,
    account_closure: AccountClosure,
    account_lock: AccountAccountLock,
    pending_email_test_seam: Option<duovault_domain::sensitive_action::RestrictionInitiator>,
}

impl AccountAuthority {
    #[cfg(not(test))]
    fn new(
        email_change: AccountEmailChange,
        account_closure: AccountClosure,
        account_lock: AccountAccountLock,
    ) -> Self {
        Self {
            email_change,
            account_closure,
            account_lock,
        }
    }

    #[cfg(test)]
    fn new(
        email_change: AccountEmailChange,
        account_closure: AccountClosure,
        account_lock: AccountAccountLock,
    ) -> Self {
        Self {
            email_change,
            account_closure,
            account_lock,
            pending_email_test_seam: None,
        }
    }

    #[cfg(not(test))]
    fn email_restriction(&self) -> AccountRestriction {
        self.email_change.restriction()
    }

    #[cfg(test)]
    fn email_restriction(&self) -> AccountRestriction {
        match self.pending_email_test_seam {
            Some(initiator) => AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator },
            None => self.email_change.restriction(),
        }
    }
}

struct StoredDeviceRegistry {
    rows: StoredRegistryRows,
    authority: AccountAuthority,
}

impl std::ops::Deref for StoredDeviceRegistry {
    type Target = StoredRegistryRows;

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

/// Compose both restriction axes from the saved account aggregate. Unknown or
/// alien email axis fails closed, preserving the pending initiator exactly.
pub(crate) fn compose_account_restriction(
    email: AccountRestriction,
    lock: &AccountAccountLock,
) -> Option<AccountRestriction> {
    let pending = match email {
        AccountRestriction::None => None,
        AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator } => Some(initiator),
        _ => return None,
    };
    Some(lock.restriction(pending))
}

/// Derive current authority under the owning bundle lock. The row mirror is
/// validated before any use; caller claims cannot supply any authority axis.
fn resolve_authority(
    stored: &StoredDeviceRegistry,
    account_id: AccountId,
    now: UnixSeconds,
) -> Result<(AccountDeviceRegistry, DeviceRegistrySnapshot), DeviceRegistryBundleError> {
    let head = &stored.bundle.head;
    let authority = &stored.authority;
    if authority.email_change.account_id() != account_id
        || authority.account_lock.account_id() != account_id
        || authority.account_closure.account_id() != account_id
    {
        return Err(DeviceRegistryBundleError::InvalidBundle);
    }
    let registry = derive_registry(
        &stored.bundle,
        &ExpectedDeviceBinding {
            account_id,
            generation: u64::try_from(head.generation)
                .map_err(|_| DeviceRegistryBundleError::InvalidBundle)?,
            primary_device_id: head.primary_device_id,
        },
        now,
    )?;
    let account_state = match authority.account_closure.state() {
        AccountClosureState::Active => AccountState::Active,
        AccountClosureState::Closed { .. } => AccountState::Inactive,
    };
    let snapshot = DeviceRegistrySnapshot {
        account_id,
        account_state,
        restriction: compose_account_restriction(
            authority.email_restriction(),
            &authority.account_lock,
        )
        .ok_or(DeviceRegistryBundleError::InvalidBundle)?,
        primary_device_id: registry.primary_device_id(),
    };
    Ok((registry, snapshot))
}

/// Verify every claimed account/device authority axis against the one
/// canonical resolution. The remaining active-transfer discriminator belongs
/// to the transfer aggregate store boundary, not the device registry.
pub(crate) fn resolve_transfer_snapshot(
    registry: &AccountDeviceRegistry,
    authority: &DeviceRegistrySnapshot,
    source: DeviceId,
    destination: DeviceId,
    claim: &VaultTransferSnapshot,
) -> Result<VaultTransferSnapshot, DeviceRegistryBundleError> {
    let source_trust = registry.trust_state(Some(source));
    let destination_trust = registry.trust_state(Some(destination));
    let actor = claim.actor_device_id();
    let actor_trust = registry.trust_state(actor);
    if claim.account_id() != authority.account_id
        || claim.account_state() != authority.account_state
        || claim.restriction() != authority.restriction
        || claim.primary_device_id() != authority.primary_device_id
        || claim.source_trust() != source_trust
        || claim.destination_trust() != destination_trust
        || claim.actor_trust() != actor_trust
    {
        return Err(DeviceRegistryBundleError::SnapshotMismatch);
    }
    Ok(VaultTransferSnapshot::new(
        authority.account_id,
        authority.account_state,
        authority.restriction,
        authority.primary_device_id,
        source_trust,
        destination_trust,
        actor,
        actor_trust,
        claim.other_active_transfer(),
    ))
}

impl fmt::Debug for StoredDeviceRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredDeviceRegistry(..)")
    }
}

/// Store bundle dev trong bộ nhớ một tiến trình. Chưa nối
/// binary/router/endpoint, không phải bằng chứng G1/production/AC.
pub struct DeviceRegistryBundleStore {
    limits: DeviceRegistryBundleStoreLimits,
    bundles: Mutex<HashMap<AccountId, StoredDeviceRegistry>>,
    /// Sổ tiêu thụ grant nguyên tử duy nhất dùng chung với kho
    /// dev (inject clone cùng handle lúc dựng, cấm tự tạo nội
    /// bộ/sổ thứ hai/per-endpoint: split-brain replay; trần bản
    /// ghi do chính sổ sở hữu, không nằm ở limits của store).
    /// Lock ordering duy nhất store → ledger, mọi thao tác grant
    /// trong một critical section store.
    grant_ledger: AtomicGrantLedger,
    /// Sổ phiên đăng nhập duy nhất dùng chung với kho dev
    /// (inject clone cùng handle lúc dựng, cấm tự tạo nội bộ:
    /// hai sổ trá hình). Thứ tự khóa: `bundles` → sổ phiên →
    /// sổ grant; guard giữ suốt thao tác có kiểm phiên.
    sessions: SessionLedger,
}

impl fmt::Debug for DeviceRegistryBundleStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceRegistryBundleStore(..)")
    }
}

/// Genesis phía bundle đã chuẩn bị xong mọi kiểm fallible,
/// guard khóa còn giữ, chưa insert: [`Self::commit`] là insert
/// infallible duy nhất còn lại, drop là rollback sạch. Chỉ
/// facade genesis giữ qua pha chuẩn bị phía kho dev (thứ tự
/// khóa bundle → dev inner, không chạm sổ phiên/grant).
pub(crate) struct PreparedGenesisRegistry<'a> {
    bundles: MutexGuard<'a, HashMap<AccountId, StoredDeviceRegistry>>,
    account_id: AccountId,
    genesis_operation_id: AccountCreationOperationId,
    bundle: DeviceRegistryBundle,
    authority: AccountAuthority,
}

/// Post-commit guard preserves the two-store genesis transaction.
#[must_use]
pub(crate) struct CommittedGenesisRegistry<'a> {
    _bundles: MutexGuard<'a, HashMap<AccountId, StoredDeviceRegistry>>,
}

impl CommittedGenesisRegistry<'_> {
    pub(crate) const fn generation(&self) -> i64 {
        1
    }
}

impl<'a> PreparedGenesisRegistry<'a> {
    /// Consume the single-use token, insert infallibly, retain the guard in
    /// the committed handle until both genesis inserts are complete.
    pub(crate) fn commit(mut self) -> CommittedGenesisRegistry<'a> {
        self.bundles.insert(
            self.account_id,
            StoredDeviceRegistry {
                rows: StoredRegistryRows {
                    bundle: self.bundle,
                    operation_refs: Vec::new(),
                    genesis_operation_id: Some(self.genesis_operation_id),
                },
                authority: self.authority,
            },
        );
        CommittedGenesisRegistry {
            _bundles: self.bundles,
        }
    }
}

/// Promote phía bundle đã chuẩn bị xong mọi kiểm fallible,
/// guard khóa bundle + sổ phiên còn giữ (thứ tự khóa
/// bundles → sessions), chưa swap: [`Self::commit`] chỉ gán
/// slot đã tồn tại, drop là abort sạch (không swap, không
/// đốt `operation_id`). Chỉ khôi phục sao lưu/exact-retry
/// presenter máy đích; đường promote đơn là prepare + commit
/// ngay, đường token duy nhất trong crate là prepared
/// composite riêng. Trường private, không expose
/// prepare/commit ngoài crate.
pub(crate) struct PreparedPromotePrimary<'a> {
    bundles: MutexGuard<'a, HashMap<AccountId, StoredDeviceRegistry>>,
    // Guard sổ phiên giữ tới commit như genesis giữ guard
    // bundle: phiên presenter không bị thu hồi chen ngang
    // giữa prepare và commit.
    _sessions: crate::session_registry::SessionLedgerGuard<'a>,
    account_id: AccountId,
    /// Giá trị lưu trữ kế tiếp đã dựng xong (bundle từ record
    /// sau promote + ref thao tác đã append trên clone);
    /// `None` đúng ở `AlreadyApplied` (không swap).
    next: Option<StoredRegistryRows>,
    /// Aggregate sau promote (hoặc nguyên trạng ở
    /// `AlreadyApplied`) cho getter trust sau promote ở test;
    /// production không đọc (composite dựng trust nội bộ
    /// domain).
    _aggregate: AccountDeviceRegistry,
    outcome: DeviceRegistryOutcome,
}

impl PreparedPromotePrimary<'_> {
    /// Kết cục đã chuẩn bị là `AlreadyApplied` (không swap)
    /// hay `Promoted` chờ commit (getter test).
    #[cfg(test)]
    pub(crate) const fn is_already_applied(&self) -> bool {
        matches!(self.outcome, DeviceRegistryOutcome::AlreadyApplied)
    }

    /// Độ tin cậy sau promote suy từ chính aggregate đã
    /// chuẩn bị (delegation
    /// [`AccountDeviceRegistry::trust_state`], nguồn duy
    /// nhất; getter test — composite dựng ảnh chụp complete
    /// nội bộ domain từ trust state sau promote).
    #[cfg(test)]
    pub(crate) fn trust_state(
        &self,
        device_id: Option<DeviceId>,
    ) -> duovault_domain::sensitive_action::DeviceTrustState {
        self._aggregate.trust_state(device_id)
    }

    /// Consume once. Exact retry has no next rows, so does not swap.
    pub(crate) fn commit(mut self) -> DeviceRegistryOutcome {
        if let Some(next) = self.next {
            replace_prepared_registry_rows(&mut self.bundles, self.account_id, next);
        }
        self.outcome
    }
}

/// A prepared mutation checked the account slot while acquiring this same
/// mutex guard; there is no removal/re-entry before commit. Fail loudly if
/// that invariant is broken, before changing any destination.
fn replace_prepared_registry_rows(
    bundles: &mut HashMap<AccountId, StoredDeviceRegistry>,
    account_id: AccountId,
    next: StoredRegistryRows,
) {
    let slot = bundles
        .get_mut(&account_id)
        .expect("prepared registry slot invariant: same locked account must exist");
    slot.rows = next;
}

/// Composite effectuate → promote → complete phía bundle đã
/// chuẩn bị xong mọi kiểm fallible, guard khóa bundle + sổ
/// phiên còn giữ (thứ tự khóa bundles → sessions), chưa swap:
/// giữ completed staged transfer + effects ba pha tách riêng.
/// [`Self::commit_promoted`] trích effects + transfer trước
/// swap rồi swap registry infallible; endpoint gán transfer
/// ngay sau và drop committed guard — commit point infallible duy
/// nhất, không điểm panic tường minh giữa swap và gán. Drop
/// prepared là abort sạch (không swap, ba operation id không
/// cháy ở bundle; bản staged bị hủy cùng prepared). Trường
/// private, không expose ngoài crate; token hoàn tất không
/// tồn tại ở tầng này (chỉ sống nội bộ composite domain).
pub(crate) struct PreparedEffectuatePromoteComplete<'a> {
    bundles: MutexGuard<'a, HashMap<AccountId, StoredDeviceRegistry>>,
    _sessions: crate::session_registry::SessionLedgerGuard<'a>,
    account_id: AccountId,
    next: StoredRegistryRows,
    transfer: VaultTransfer,
    outcome: EffectuatePromoteCompleteOutcome,
}

impl fmt::Debug for PreparedEffectuatePromoteComplete<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedEffectuatePromoteComplete(..)")
    }
}

/// After replacement the caller must assign the staged transfer before
/// dropping this guard. It contains no commit method or prepared data.
#[must_use]
pub(crate) struct CommittedVaultPromotion<'a> {
    _bundles: MutexGuard<'a, HashMap<AccountId, StoredDeviceRegistry>>,
    _sessions: crate::session_registry::SessionLedgerGuard<'a>,
}

impl<'a> PreparedEffectuatePromoteComplete<'a> {
    #[cfg(test)]
    pub(crate) const fn transfer(&self) -> &VaultTransfer {
        &self.transfer
    }

    /// Move rows/transfer/outcome once. The committed guard retains both
    /// locks until the caller's adjacent transfer assignment.
    pub(crate) fn commit_promoted(
        mut self,
    ) -> (
        EffectuatePromoteCompleteOutcome,
        VaultTransfer,
        CommittedVaultPromotion<'a>,
    ) {
        replace_prepared_registry_rows(&mut self.bundles, self.account_id, self.next);
        (
            self.outcome,
            self.transfer,
            CommittedVaultPromotion {
                _bundles: self.bundles,
                _sessions: self._sessions,
            },
        )
    }
}

/// Probe exact-retry phía bundle: guard khóa còn giữ suốt
/// lúc facade tra phía kho dev; chỉ cờ bundle bind đúng
/// operation genesis + entry thiết bị ceremony, không
/// generation/nội dung bundle/operation đã lưu.
pub(crate) struct GenesisBundleProbe<'a> {
    _bundles: MutexGuard<'a, HashMap<AccountId, StoredDeviceRegistry>>,
    present: bool,
}

impl GenesisBundleProbe<'_> {
    pub(crate) const fn present(&self) -> bool {
        self.present
    }
}

/// Guard probe thiết bị presenter (dùng chung probe primary
/// của `complete_join`/`change_configuration` và probe
/// `Active` của năm thao tác lời mời còn lại): guard khóa
/// `bundles` còn giữ suốt
/// lúc endpoint gọi kho dev, để trạng thái trust/`Revoked`
/// đã đối chiếu không đổi chen ngang giữa probe và lần gọi
/// bound. Không getter/nội dung bundle: tồn tại của probe là
/// bằng chứng duy nhất, trường private, `Debug` che. Caller
/// bắt buộc bind tên và giữ tới sau outcome kho dev rồi mới
/// drop (cấm `let _ =` thả guard ngay); thứ tự khóa
/// `bundles` → dev `inner` → sổ phiên, contention với mọi
/// thao tác bundle khác là residual (doc module + doc
/// [`crate::invite_endpoint`]).
#[must_use]
pub(crate) struct PresenterDeviceProbe<'a> {
    _bundles: MutexGuard<'a, HashMap<AccountId, StoredDeviceRegistry>>,
    authority: DeviceRegistrySnapshot,
    generation: u64,
}

/// Sealed read-only join facts tied to the live primary probe guard.
pub(crate) struct ResolvedJoinAuthority<'a> {
    owner: AccountId,
    candidate: AccountId,
    owner_restriction: AccountRestriction,
    // None denotes an unavailable or invalid candidate, never Active.
    candidate_facts: Option<(AccountState, AccountRestriction)>,
    _guard_lifetime: std::marker::PhantomData<&'a ()>,
}

impl ResolvedJoinAuthority<'_> {
    pub(crate) const fn owner(&self) -> AccountId {
        self.owner
    }
    pub(crate) const fn candidate(&self) -> AccountId {
        self.candidate
    }
    pub(crate) const fn owner_restriction(&self) -> AccountRestriction {
        self.owner_restriction
    }
    pub(crate) const fn candidate_facts(&self) -> Option<(AccountState, AccountRestriction)> {
        self.candidate_facts
    }
}

impl PresenterDeviceProbe<'_> {
    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) const fn restriction(&self) -> AccountRestriction {
        self.authority.restriction
    }

    /// Resolve the candidate with the same already-held mutex; never lock
    /// bundles a second time. The capability cannot outlive this guard.
    /// Preserve the sealed owner/candidate binding even if candidate facts
    /// are unavailable, so the store can classify a presented grant before
    /// rejecting an invalid candidate. None never grants candidate authority.
    pub(crate) fn resolve_join_candidate(
        &self,
        candidate: AccountId,
        now: UnixSeconds,
    ) -> ResolvedJoinAuthority<'_> {
        let candidate_facts = self._bundles.get(&candidate).and_then(|stored| {
            resolve_authority(stored, candidate, now)
                .ok()
                .map(|(_, authority)| (authority.account_state, authority.restriction))
        });
        ResolvedJoinAuthority {
            owner: self.authority.account_id,
            candidate,
            owner_restriction: self.authority.restriction,
            candidate_facts,
            _guard_lifetime: std::marker::PhantomData,
        }
    }
}

impl fmt::Debug for PresenterDeviceProbe<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresenterDeviceProbe(..)")
    }
}

/// Scoped authority for the space-creation domain plan. Fields are private;
/// only the canonical resolver constructs it while the bundle lock is held.
pub(crate) struct ResolvedSpaceCreationAuthority<'a> {
    registry: &'a AccountDeviceRegistry,
    closure: &'a AccountClosure,
    email: &'a AccountEmailChange,
}

impl ResolvedSpaceCreationAuthority<'_> {
    pub(crate) fn for_plan<'a>(
        &'a self,
        cloud: &'a duovault_domain::cloud_connection::AccountCloudConnection,
    ) -> duovault_domain::space_creation::SpaceCreationAuthority<'a> {
        duovault_domain::space_creation::SpaceCreationAuthority {
            device_registry: self.registry,
            account_closure: self.closure,
            email_change: self.email,
            cloud_connection: cloud,
        }
    }
}

impl DeviceRegistryBundleStore {
    /// Dựng store với trần tường minh + sổ phiên + sổ grant dùng
    /// chung: `sessions` và `grant_ledger` đều phải là clone của
    /// cùng handle inject vào kho dev, cấm sổ riêng cho mỗi store
    /// (hai sổ trá hình, doc [`crate::session_registry`]/
    /// [`crate::atomic_grant`]); store không tự tạo/`Default`
    /// sổ nào và không có getter sổ công khai.
    ///
    /// # Errors
    /// [`DeviceRegistryBundleError::InvalidLimits`] khi bất kỳ trần
    /// nào bằng 0 (trần sổ grant do `AtomicGrantLedger::new` chối
    /// lúc dựng sổ, trước khi inject).
    pub fn new(
        limits: DeviceRegistryBundleStoreLimits,
        sessions: SessionLedger,
        grant_ledger: AtomicGrantLedger,
    ) -> Result<Self, DeviceRegistryBundleError> {
        if limits.max_bundles == 0
            || limits.max_entries_per_bundle == 0
            || limits.max_refs_per_bundle == 0
            || limits.max_operation_refs_per_bundle == 0
        {
            return Err(DeviceRegistryBundleError::InvalidLimits);
        }
        Ok(Self {
            limits,
            bundles: Mutex::new(HashMap::new()),
            grant_ledger,
            sessions,
        })
    }

    fn lock(
        &self,
    ) -> Result<MutexGuard<'_, HashMap<AccountId, StoredDeviceRegistry>>, DeviceRegistryBundleError>
    {
        self.bundles
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)
    }

    /// Pha chuẩn bị tiêu thụ grant trong critical section store
    /// (revoke/enroll phê duyệt): dựng kỳ vọng exact từ scope +
    /// đích thao tác + binding server tính độc lập, phân loại
    /// qua sổ. Burn mismatch/outside-window commit bản ghi cháy
    /// ngay tại đây rồi lỗi generic nội bộ, domain không chạy;
    /// khóa đã có mà không đủ điều kiện ack là
    /// `AlreadyConsumed`, domain không chạy. Chỉ `WouldApply`
    /// và ack-candidate mới trả token cho caller chạy domain
    /// trên clone; commit `Applied` là bước fallible cuối cùng
    /// trước swap (xem [`Self::commit_grant_applied`]).
    #[allow(clippy::too_many_arguments)]
    fn prepare_grant(
        &self,
        grant: &SensitiveActionGrant,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        action: SensitiveAction,
        expected_binding: ServerExpectedGrantBinding,
        now: UnixSeconds,
    ) -> Result<PreparedGrantConsumption, DeviceRegistryBundleError> {
        let expected = ExpectedGrantUse {
            account_id,
            device_id: Some(scope_device_id),
            session_id: scope_session_id,
            action,
            binding: expected_binding.binding(),
            pending_email_change_retry: false,
        };
        let prepared = self.grant_ledger.prepare(grant, expected, now)?;
        match prepared.kind() {
            PreparedGrantKind::WouldApply
            | PreparedGrantKind::AlreadyConsumed {
                ack_candidate: true,
            } => Ok(prepared),
            PreparedGrantKind::AlreadyConsumed {
                ack_candidate: false,
            } => Err(AtomicGrantError::AlreadyConsumed.into()),
            PreparedGrantKind::BurnMismatch => {
                self.grant_ledger.commit_burn(prepared)?;
                Err(AtomicGrantError::Mismatch.into())
            }
            PreparedGrantKind::BurnOutsideWindow => {
                self.grant_ledger.commit_burn(prepared)?;
                Err(AtomicGrantError::OutsideWindow.into())
            }
        }
    }

    /// Commit `Applied` + đối chiếu biên nhận exact
    /// account/device/phiên/action trước swap infallible của
    /// caller. Lệch biên nhận là bất khả thi nội bộ: fail-closed
    /// `InvalidBundle`, không swap (bản ghi đã commit, khóa
    /// cháy — không hiệu ứng).
    fn commit_grant_applied(
        &self,
        prepared: PreparedGrantConsumption,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        action: SensitiveAction,
    ) -> Result<(), DeviceRegistryBundleError> {
        let receipt = self.grant_ledger.commit_applied(prepared)?;
        if receipt.account_id() != account_id
            || receipt.device_id() != Some(scope_device_id)
            || !receipt.is_bound_to_session(scope_session_id)
            || receipt.action() != action
        {
            return Err(DeviceRegistryBundleError::InvalidBundle);
        }
        Ok(())
    }

    /// Peek sổ grant cho đường không grant (enroll recovery/
    /// promote): operation đã cháy/áp dụng qua grant là
    /// `AlreadyConsumed`, không ghi sổ.
    fn reject_burned_grant_operation(
        &self,
        account_id: AccountId,
        operation_id: DeviceOperationId,
    ) -> Result<(), DeviceRegistryBundleError> {
        if self.grant_ledger.contains(
            account_id,
            SensitiveOperationId::from_uuid(operation_id.as_uuid())
                .ok_or(DeviceRegistryBundleError::InvalidBundle)?,
        )? {
            return Err(AtomicGrantError::AlreadyConsumed.into());
        }
        Ok(())
    }

    /// Seed bundle giả. Chỉ kiểm nhất quán `account_id` + limits;
    /// cố ý không validate derivation để test được đường load chối
    /// (load/begin chối fail-closed mỗi lần). Tài khoản đã có bundle
    /// là [`DeviceRegistryBundleError::AlreadySeeded`], không ghi đè
    /// (ghi đè là oracle rollback).
    ///
    /// # Errors
    /// `InvalidBundle` khi `account_id` entries/refs lệch đầu sổ,
    /// `CapacityFull` khi vượt trần, `AlreadySeeded`, `Poisoned`.
    #[cfg(test)]
    fn seed_bundle(&self, bundle: DeviceRegistryBundle) -> Result<(), DeviceRegistryBundleError> {
        if bundle.entries.len() > self.limits.max_entries_per_bundle
            || bundle.refs.len() > self.limits.max_refs_per_bundle
        {
            return Err(DeviceRegistryBundleError::CapacityFull);
        }
        if bundle
            .entries
            .iter()
            .any(|entry| entry.account_id != bundle.head.account_id)
            || bundle
                .refs
                .iter()
                .any(|begin_ref| begin_ref.account_id != bundle.head.account_id)
        {
            return Err(DeviceRegistryBundleError::InvalidBundle);
        }
        let mut bundles = self.lock()?;
        if bundles.contains_key(&bundle.head.account_id) {
            return Err(DeviceRegistryBundleError::AlreadySeeded);
        }
        if bundles.len() >= self.limits.max_bundles {
            return Err(DeviceRegistryBundleError::CapacityFull);
        }
        // Nạp đúng một ref từ last-op seed (nếu có) để A-B-A qua
        // seed không qua mặt được; lịch sử trước last-op seed là
        // không biết (residual doc module). Ref seed tính vào
        // trần (trần dương nên một ref luôn vừa).
        let operation_refs = match bundle.head.last_operation.id {
            Some(operation_id) => vec![StoredDeviceOperationRef {
                operation_id,
                kind: bundle.head.last_operation.kind,
                target_device_id: bundle.head.last_operation.target_device_id,
                recorded_at: bundle.head.last_operation.recorded_at,
                resulting_generation: None,
            }],
            None => Vec::new(),
        };
        bundles.insert(
            bundle.head.account_id,
            StoredDeviceRegistry {
                authority: tests::seed_authority(&bundle),
                rows: StoredRegistryRows {
                    bundle,
                    operation_refs,
                    // Seed không rõ provenance genesis: probe
                    // exact-retry fail-closed không ack.
                    genesis_operation_id: None,
                },
            },
        );
        Ok(())
    }

    /// Seed bundle giả cho fixture test module khác trong
    /// crate (endpoint lời mời dựng trạng thái
    /// secondary/`Revoked`/corrupt/grandfather): chỉ
    /// `cfg(test)`, production visibility không đổi, delegate
    /// nguyên [`Self::seed_bundle`].
    ///
    /// # Errors
    /// Như [`Self::seed_bundle`].
    #[cfg(test)]
    pub(crate) fn seed_bundle_for_test(
        &self,
        bundle: DeviceRegistryBundle,
    ) -> Result<(), DeviceRegistryBundleError> {
        self.seed_bundle(bundle)
    }

    /// Pha chuẩn bị genesis đã bind kế hoạch (hợp đồng ở doc
    /// module): plan trong cùng critical section, thứ tự lock →
    /// plan → effects exact → `AlreadySeeded` → `CapacityFull` →
    /// bundle từ aggregate sổ thiết bị của bundle đã plan +
    /// self-check, **chưa insert**. Guard khóa giữ trong
    /// [`PreparedGenesisRegistry`]; drop prepared là rollback
    /// sạch. Chỉ facade genesis
    /// ([`crate::account_creation_endpoint`]) gọi trong
    /// production; yêu cầu + hai khẳng định cháy theo giá trị
    /// trên mọi đường, mọi lỗi drop remainder/effects.
    ///
    /// # Errors
    /// [`GenesisRegistryError::Plan`] khi kế hoạch từ chối,
    /// [`GenesisRegistryError::Bundle`] với `AlreadySeeded`,
    /// `CapacityFull`, `InvalidBundle` (effects lệch/self-check)
    /// hoặc `Poisoned`. Ra ngoài chỉ `public_code` generic.
    pub(crate) fn prepare_genesis_registry(
        &self,
        request: AccountCreationRequest,
        otp: VerifiedAccountEmailOtpAssertion,
        vault: VerifiedVaultGenesisAssertion,
    ) -> Result<(PreparedGenesisRegistry<'_>, AccountCreationRemainderParts), GenesisRegistryError>
    {
        let bundles = self.lock()?;
        let bundle = plan_account_creation(request, otp, vault)?;
        if bundle.effects()
            != [
                AccountCreationEffect::AuditEntryRecorded { sequence: 1 },
                AccountCreationEffect::OperationRecorded { sequence: 1 },
            ]
        {
            return Err(DeviceRegistryBundleError::InvalidBundle.into());
        }
        let parts = bundle.into_parts();
        let account_id = parts.device_registry.account_id();
        if bundles.contains_key(&account_id) {
            return Err(DeviceRegistryBundleError::AlreadySeeded.into());
        }
        if bundles.len() >= self.limits.max_bundles {
            return Err(DeviceRegistryBundleError::CapacityFull.into());
        }
        let now = parts.device_registry.created_at();
        let next = bundle_from_record(&parts.device_registry, None, false)?;
        self_check(&next, &parts.device_registry, now)?;
        Ok((
            PreparedGenesisRegistry {
                bundles,
                account_id,
                // Cùng nguồn fingerprint với sealed wrapper
                // ledger: hai phía bind cùng operation từ
                // cùng một plan.
                genesis_operation_id: parts.fingerprint.operation_id(),
                bundle: next,
                authority: AccountAuthority::new(
                    parts.email_change,
                    parts.account_closure,
                    parts.account_lock,
                ),
            },
            AccountCreationRemainderParts {
                vault_backup: parts.vault_backup,
                audit_log: parts.audit_log,
                quota_ledger: parts.quota_ledger,
                // Construction site production duy nhất của
                // sealed wrapper: lắp `Ok` cuối, sau mọi kiểm
                // fallible phía bundle; `operation_id` chép
                // thẳng từ fingerprint của chính bundle đã plan.
                operation_ledger: PlannedOperationLedgerGenesis {
                    ledger: parts.operation_ledger,
                    operation_id: parts.fingerprint.operation_id(),
                },
                device_directive_ledger: parts.device_directive_ledger,
                fingerprint: parts.fingerprint,
            },
        ))
    }

    /// Probe exact-retry genesis phía bundle (chỉ facade
    /// genesis gọi, sau kiểm ceremony, trước khóa kho dev):
    /// giữ guard khóa bundle trong probe trả về để facade tra
    /// phía kho dev dưới cả hai khóa (thứ tự bundle → dev
    /// inner), tránh ack nửa vời khi đua `create_account`.
    /// `present` đúng khi bundle của `account_id` tồn tại,
    /// bind đúng `operation_id` genesis đã plan (seed/
    /// grandfather `None` không ack, transplant khác
    /// operation không ack) và có entry `device_id` (bất kỳ
    /// trạng thái: primary/Active có thể đã đổi do
    /// promote/revoke sau genesis). Ack chỉ chứng minh bundle
    /// genesis cùng operation với mục sổ sequence 1 phía kho
    /// dev + thiết bị ceremony là entry trong sổ — không
    /// chứng minh thiết bị ceremony là thiết bị genesis.
    /// Không mutation, không capacity check, không lộ
    /// generation/operation đã lưu.
    ///
    /// # Errors
    /// `Poisoned` khi mutex poison.
    pub(crate) fn probe_genesis_bundle(
        &self,
        account_id: AccountId,
        operation_id: AccountCreationOperationId,
        device_id: DeviceId,
    ) -> Result<GenesisBundleProbe<'_>, DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        let present = bundles.get(&account_id).is_some_and(|stored| {
            stored.genesis_operation_id == Some(operation_id)
                && stored
                    .bundle
                    .entries
                    .iter()
                    .any(|entry| entry.device_id == device_id)
        });
        Ok(GenesisBundleProbe {
            _bundles: bundles,
            present,
        })
    }

    /// Probe thiết bị trình diện là thiết bị chính `Active`
    /// hiện tại của `account_id`, cho hai consumer phía app:
    /// `complete_join` phía lời mời
    /// ([`crate::invite_endpoint`]) và `change_configuration`
    /// phía đổi cấu hình
    /// ([`crate::space_configuration_endpoint`]), cả hai gọi
    /// sau cổng tươi + khớp scope/claim (consumer đổi cấu
    /// hình còn sau admission rate-limit của nó), trước đúng
    /// một lần gọi kho dev bound trong lúc giữ guard probe trả
    /// về. Derivation đầy đủ + đòi `TrustedPrimary` qua helper
    /// dùng chung `probe_presenter_device` (hợp đồng đầy đủ ở
    /// đó); secondary/`Revoked` kể cả head còn trỏ máy đã thu
    /// hồi/unknown đều chối. Cấm nới probe này xuống máy
    /// `Active` bất kỳ: hoàn tất tham gia và đổi cấu hình đều
    /// đòi primary hiện tại.
    ///
    /// # Errors
    /// `NotFound` khi bundle vắng, `ScopeDeviceMismatch` khi
    /// thiết bị không phải `TrustedPrimary` hiện tại, lỗi
    /// derivation (`InvalidBundle`/`SnapshotMismatch`/
    /// `UnsupportedLastOperationAxes`/`Domain(..)`) khi bundle
    /// corrupt/grandfather, `Poisoned`. Endpoint lời mời gộp
    /// mọi lỗi thành `invite.invalid`, endpoint đổi cấu hình
    /// gộp thành `space.configuration_not_available`, cấm
    /// pass-through.
    pub(crate) fn probe_owner_primary_device(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
        now: UnixSeconds,
    ) -> Result<PresenterDeviceProbe<'_>, DeviceRegistryBundleError> {
        self.probe_presenter_device(account_id, device_id, now, true)
    }

    /// Probe thiết bị trình diện là máy `Active` hiện tại của
    /// `account_id` (trust ∈ {`TrustedPrimary`,
    /// `TrustedSecondary`}, **không** đòi primary), chỉ cho năm
    /// thao tác lời mời ngoài `complete_join`
    /// (`generation`/`issue_invite`/`consume_invite`/
    /// `cancel_invite`/`reject_join` phía
    /// [`crate::invite_endpoint`]) gọi sau cổng tươi + claim
    /// khớp (riêng `issue_invite` sau admission rate-limit),
    /// trước đúng một lần gọi kho dev trong lúc giữ guard probe
    /// trả về. Derivation đầy đủ qua helper dùng chung
    /// `probe_presenter_device` (hợp đồng đầy đủ ở đó):
    /// secondary qua kể cả khi primary đã `Revoked`, còn
    /// presenter `Revoked` (kể cả là head) /`Unknown`/
    /// `Untrusted`/bundle vắng/corrupt/grandfather/poison đều
    /// fail-closed. Probe chối thì kho dev không bị chạm
    /// (không poison/fence, trạng thái lời mời nguyên; riêng
    /// quota admission `issue_invite` đã đốt trước probe là
    /// residual ở doc endpoint), sửa trạng thái rồi retry bằng
    /// máy `Active` được.
    ///
    /// # Errors
    /// `NotFound` khi bundle vắng, `ScopeDeviceMismatch` khi
    /// trust không thuộc {`TrustedPrimary`,
    /// `TrustedSecondary`}, lỗi derivation
    /// (`InvalidBundle`/`SnapshotMismatch`/
    /// `UnsupportedLastOperationAxes`/`Domain(..)`) khi bundle
    /// corrupt/grandfather, `Poisoned`. Endpoint lời mời gộp
    /// mọi lỗi thành `invite.invalid`/`Invalid`, cấm
    /// pass-through mã bundle/mã mới/`retry_after`.
    pub(crate) fn probe_active_presenter_device(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
        now: UnixSeconds,
    ) -> Result<PresenterDeviceProbe<'_>, DeviceRegistryBundleError> {
        self.probe_presenter_device(account_id, device_id, now, false)
    }

    /// Helper probe dùng chung hai probe presenter trên (probe
    /// primary còn consumer đổi cấu hình, doc
    /// [`Self::probe_owner_primary_device`]), private:
    /// trong một critical section `bundles`: bundle vắng là
    /// lỗi; binding kỳ vọng suy từ chính đầu sổ đã lưu (tài
    /// khoản trình lên, `generation` qua
    /// `u64::try_from(head.generation)`, primary là
    /// `head.primary_device_id` — caller không trình
    /// binding/snapshot nào để tự khai primary), rồi derivation
    /// đầy đủ và đòi aggregate `trust_state(Some(device_id))`
    /// là `TrustedPrimary` (`primary_only`, cho
    /// `complete_join`) hoặc thuộc {`TrustedPrimary`,
    /// `TrustedSecondary`} (năm thao tác còn lại). Cấm đường
    /// tắt đọc head thô + kiểm `Revoked` trên entries thô:
    /// bundle corrupt (entry trùng, head lệch tài khoản trình)
    /// và đầu grandfather thiếu trục đều fail-closed qua
    /// derivation dù raw trông đúng. Method **không kiểm
    /// phiên** (phiên presenter do kho dev kiểm trong lần gọi
    /// bound dưới guard này); BLOCK bọc
    /// [`Self::with_live_presenter_session`] quanh kho dev:
    /// guard sổ phiên giữ suốt closure + kho dev khóa sổ phiên
    /// là deadlock `Mutex` không reentrant. Không mutation,
    /// không capacity check, không lộ generation/primary đã
    /// lưu. Thứ tự khóa khi caller giữ probe qua lần gọi kho
    /// dev: `bundles` → dev `inner` → sổ phiên; mọi đường
    /// ngược (dev → bundle) bị cấm, guard giữ suốt lần gọi nên
    /// thao tác bundle khác chờ — contention residual, không
    /// phải transaction thật.
    fn probe_presenter_device(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
        now: UnixSeconds,
        primary_only: bool,
    ) -> Result<PresenterDeviceProbe<'_>, DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?;
        let (aggregate, authority) = resolve_authority(stored, account_id, now)?;
        if authority.account_state != AccountState::Active {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        let trust = aggregate.trust_state(Some(device_id));
        let accepted = if primary_only {
            trust == DeviceTrustState::TrustedPrimary
        } else {
            matches!(
                trust,
                DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary
            )
        };
        if !accepted {
            return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
        }
        Ok(PresenterDeviceProbe {
            _bundles: bundles,
            authority,
            generation: aggregate.generation(),
        })
    }

    /// Test seam only: app does not yet own the sealed email-change mint.
    /// Domain tests exercise actual initiate/cancel. G1 facade must cover the
    /// real Pending -> cancel -> complete_join transaction before routes.
    #[cfg(test)]
    pub(crate) fn set_pending_email_test_seam(
        &self,
        account_id: AccountId,
        pending: Option<duovault_domain::sensitive_action::RestrictionInitiator>,
    ) {
        let mut bundles = self.lock().unwrap();
        bundles
            .get_mut(&account_id)
            .unwrap()
            .authority
            .pending_email_test_seam = pending;
    }

    #[cfg(test)]
    pub(crate) fn mutate_account_lock_for_test(
        &self,
        account_id: AccountId,
        mutate: impl FnOnce(&mut AccountAccountLock, &AccountEmailChange),
    ) {
        let mut bundles = self.lock().unwrap();
        let authority = &mut bundles.get_mut(&account_id).unwrap().authority;
        mutate(&mut authority.account_lock, &authority.email_change);
    }

    #[cfg(test)]
    pub(crate) fn inspect_account_lock_for_test(
        &self,
        account_id: AccountId,
        inspect: impl FnOnce(&AccountAccountLock),
    ) {
        let bundles = self.lock().unwrap();
        inspect(&bundles.get(&account_id).unwrap().authority.account_lock);
    }

    /// Resolve account creation authority under the same bundle lock. Never
    /// call back into bundles/sessions inside the closure; dev store acquires
    /// its own inner and session locks in the established forward order.
    pub(crate) fn with_space_creation_authority<T>(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
        expected_generation: u64,
        now: UnixSeconds,
        use_authority: impl FnOnce(ResolvedSpaceCreationAuthority<'_>) -> T,
    ) -> Result<T, DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?;
        let (registry, authority) = resolve_authority(stored, account_id, now)?;
        if registry.generation() != expected_generation
            || registry.trust_state(Some(device_id)) != DeviceTrustState::TrustedPrimary
            || authority.account_state != AccountState::Active
            || authority.restriction != AccountRestriction::None
        {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        Ok(use_authority(ResolvedSpaceCreationAuthority {
            registry: &registry,
            closure: &stored.authority.account_closure,
            email: &stored.authority.email_change,
        }))
    }

    /// Seed genesis một phía cho fixture test trong crate: qua
    /// đúng prepare/commit ở trên nhưng **không** tạo slot kho
    /// dev — nửa vời có chủ đích của fixture, không phải đường
    /// production (facade genesis là đường duy nhất ngoài crate).
    ///
    /// # Errors
    /// Như [`Self::prepare_genesis_registry`].
    #[cfg(test)]
    pub(crate) fn create_genesis_registry(
        &self,
        request: AccountCreationRequest,
        otp: VerifiedAccountEmailOtpAssertion,
        vault: VerifiedVaultGenesisAssertion,
    ) -> Result<GenesisRegistryOutcome, GenesisRegistryError> {
        let (prepared, parts) = self.prepare_genesis_registry(request, otp, vault)?;
        let committed = prepared.commit();
        let generation = committed.generation();
        drop(committed);
        Ok(GenesisRegistryOutcome {
            generation,
            remainder: AccountCreationRemainder {
                vault_backup: parts.vault_backup,
                audit_log: parts.audit_log,
                quota_ledger: parts.quota_ledger,
                // Unwrap site `#[cfg(test)]` duy nhất phía
                // bundle: nạp remainder trần cho fixture như cũ.
                operation_ledger: parts.operation_ledger.into_ledger(),
                device_directive_ledger: parts.device_directive_ledger,
                fingerprint: parts.fingerprint,
            },
        })
    }

    /// Đăng ký một phiên đăng nhập cho tài khoản đã genesis,
    /// bind với `device_id` (hợp đồng ở doc module + doc
    /// [`crate::session_registry`]). Chỉ tầng server sau xác
    /// thực thật mới gọi (đường ngoài crate duy nhất là facade
    /// login fake [`crate::login_session_endpoint`], vẫn chưa
    /// auth/login thật); `issued_at`/`expires_at` do
    /// server cấp theo từng bản ghi, không hằng policy ở đây.
    /// Thiết bị `Active`/ứng viên pending/chưa có trong sổ đều
    /// đăng ký được (phiên tiền-enroll cho ứng viên
    /// begin/enroll-recovery); thiết bị đã `Revoked` bị chối.
    /// `issued_at` là mốc server tin cậy tương đương
    /// `server_now`, cấm future-date. Register prune bản ghi
    /// `expires_at <= issued_at` trước kiểm trùng/trần (thứ tự
    /// ở [`crate::session_registry`]): `session_id` còn bản
    /// ghi chưa hết hạn tại mốc register mới bị chối trùng kể
    /// cả đã thu hồi, sau prune cấp lại được nếu caller cấp
    /// lại (hàng rào mint UUID tươi phía server). Cửa sổ rỗng
    /// không prune; từ chối trùng/đầy trần vẫn đã prune bản
    /// ghi hết hạn khác; `NotFound`/thiết bị `Revoked` chối
    /// trước khi chạm sổ nên không prune.
    ///
    /// # Errors
    /// `NotFound` khi tài khoản chưa genesis,
    /// `SessionDeviceRevoked` khi thiết bị đã `Revoked`,
    /// `InvalidSessionWindow` khi `expires_at <= issued_at`,
    /// `SessionIdAlreadyUsed` khi trùng `session_id`,
    /// `CapacityFull` khi đầy trần phiên, `Poisoned`. Ra ngoài
    /// chỉ `public_code` generic.
    pub(crate) fn register_session(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
        session_id: AuthSessionId,
        issued_at: UnixSeconds,
        expires_at: UnixSeconds,
    ) -> Result<(), DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?;
        if device_is_revoked(&stored.bundle.entries, device_id) {
            return Err(DeviceRegistryBundleError::SessionDeviceRevoked);
        }
        self.sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?
            .register(account_id, session_id, device_id, issued_at, expires_at)
            .map_err(|error| match error {
                RegisterSessionError::InvalidWindow => {
                    DeviceRegistryBundleError::InvalidSessionWindow
                }
                RegisterSessionError::DuplicateSessionId => {
                    DeviceRegistryBundleError::SessionIdAlreadyUsed
                }
                RegisterSessionError::CapacityFull => DeviceRegistryBundleError::CapacityFull,
            })
    }

    /// Thu hồi một phiên theo định danh, idempotent: đã thu hồi
    /// hoặc không tồn tại trong tài khoản đều `Ok` (không oracle
    /// tồn tại phiên cho tầng gọi nội bộ). Logout presenter
    /// fake không qua hàm này (bind bộ ba, hàm riêng).
    ///
    /// # Errors
    /// `NotFound` nội bộ khi tài khoản không tồn tại, `Poisoned`.
    // Chưa có call-site login/logout thật (residual doc
    // module): chỉ test trong crate gọi tới khi nối endpoint.
    #[allow(dead_code)]
    pub(crate) fn revoke_session(
        &self,
        account_id: AccountId,
        session_id: AuthSessionId,
    ) -> Result<(), DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        if !bundles.contains_key(&account_id) {
            return Err(DeviceRegistryBundleError::NotFound);
        }
        self.sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?
            .revoke(account_id, session_id);
        Ok(())
    }

    /// Thu hồi đúng phiên presenter bind bộ ba tài khoản/
    /// thiết bị/phiên trong một critical section (logout fake
    /// [`crate::logout_session_endpoint`]): không cổng genesis,
    /// không kiểm live/`Revoked`/freshness — phiên chưa tới
    /// `issued_at`/đã hết hạn/đã thu hồi/không tồn tại/sai thiết
    /// bị đều `Ok` idempotent không phân biệt, bản ghi máy khác
    /// không bị giết. Chỉ khóa sổ phiên (mọi đường chạm bản ghi
    /// phiên đều giữ mutex sổ suốt critical section nên sổ một
    /// mình serialize với register/revoke-device/with_live/dev;
    /// khóa bundle thừa và bundle poison sẽ giết kill-switch
    /// trong khi phiên vẫn sống phía kho dev — mượn bundle store
    /// chỉ để bảo đảm cùng sổ với login).
    ///
    /// # Errors
    /// Chỉ `Poisoned` (sổ phiên); không trả `Ok` dối khi revoke
    /// có thể chưa xảy ra.
    pub(crate) fn revoke_presenter_session(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
        session_id: AuthSessionId,
    ) -> Result<(), DeviceRegistryBundleError> {
        self.sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?
            .revoke_if_bound(account_id, session_id, device_id);
        Ok(())
    }

    /// Thu hồi mọi phiên của tài khoản, idempotent. Chưa nối
    /// flow đóng tài khoản/đổi email (residual doc module):
    /// hàm này tự thân không được flow nào gọi. Thu hồi trên sổ
    /// dùng chung nên phiên chết cả phía kho dev.
    ///
    /// # Errors
    /// `NotFound` nội bộ khi tài khoản không tồn tại, `Poisoned`.
    // Chưa có call-site login/logout thật (residual doc
    // module): chỉ test trong crate gọi tới khi nối endpoint.
    #[allow(dead_code)]
    pub(crate) fn revoke_all_sessions(
        &self,
        account_id: AccountId,
    ) -> Result<(), DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        if !bundles.contains_key(&account_id) {
            return Err(DeviceRegistryBundleError::NotFound);
        }
        self.sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?
            .revoke_all(account_id);
        Ok(())
    }

    /// Thu hồi mọi phiên bind với một thiết bị của tài khoản,
    /// idempotent. Đường thu hồi thiết bị qua
    /// [`Self::revoke_device`] tự áp hiệu ứng này trong cùng lần
    /// swap; hàm riêng này cho tầng server khi cần thu hồi phiên
    /// của một máy mà không đổi sổ thiết bị.
    ///
    /// # Errors
    /// `NotFound` nội bộ khi tài khoản không tồn tại, `Poisoned`.
    // Chưa có call-site login/logout thật (residual doc
    // module): chỉ test trong crate gọi tới khi nối endpoint.
    #[allow(dead_code)]
    pub(crate) fn revoke_sessions_for_device(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
    ) -> Result<(), DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        if !bundles.contains_key(&account_id) {
            return Err(DeviceRegistryBundleError::NotFound);
        }
        self.sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?
            .revoke_for_device(account_id, device_id);
        Ok(())
    }

    /// Chạy `operation` trong critical section phiên trình diện
    /// còn sống: giữ `Mutex` suốt thao tác để thu hồi phiên/
    /// thiết bị không chen ngang giữa kiểm phiên và thao tác
    /// (endpoint chuyển két fake; aggregate chuyển két không nằm
    /// trong store này). Phiên lệch/hết hạn/đã thu hồi là
    /// `ScopeSessionMismatch`, thiết bị trình diện đã `Revoked`
    /// trong sổ là `ScopeDeviceMismatch` sau derivation đầy đủ; `operation` không chạy khi kiểm thất bại.
    /// `operation` cấm gọi lại cả hai store lẫn sổ phiên dùng
    /// chung (deadlock `Mutex` không reentrant; guard sổ phiên
    /// giữ suốt closure nên thu hồi phía kho dev không chen
    /// ngang) — chỉ thao tác domain thuần.
    ///
    /// # Errors
    /// `NotFound`, `ScopeSessionMismatch`, `ScopeDeviceMismatch`,
    /// `Poisoned`, hoặc bundle invalid/unsupported.
    pub(crate) fn with_live_presenter_session<T>(
        &self,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        now: UnixSeconds,
        operation: impl FnOnce(&AccountDeviceRegistry, &DeviceRegistrySnapshot) -> T,
    ) -> Result<T, DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?;
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?;
        check_scope_session(
            &sessions,
            account_id,
            scope_session_id,
            scope_device_id,
            now,
        )?;
        let (registry, authority) = resolve_authority(stored, account_id, now)?;
        if registry.trust_state(Some(scope_device_id)) == DeviceTrustState::Revoked {
            return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
        }
        let outcome = operation(&registry, &authority);
        drop(sessions);
        drop(bundles);
        Ok(outcome)
    }

    /// `generation` hiện tại cho giao thức thử lại sau CAS conflict.
    /// Phiên trình diện được đối chiếu trước (bộ ba tài khoản/
    /// `session_id`/thiết bị, cửa sổ hiệu lực, chưa thu hồi):
    /// lệch là `ScopeSessionMismatch`. Thiết bị trình diện đã
    /// `Revoked` trong sổ là `ScopeDeviceMismatch` (kiểm trên
    /// entries thô trong cùng lock, không derivation: op này
    /// không validate bundle); `Active`/ứng viên pending/chưa
    /// có trong sổ đều đọc được khi phiên hợp lệ (ứng viên cần
    /// CAS generation trước begin đầu tiên).
    ///
    /// # Errors
    /// `NotFound`, `ScopeSessionMismatch`, `ScopeDeviceMismatch`,
    /// `Poisoned`.
    pub(crate) fn generation(
        &self,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        now: UnixSeconds,
    ) -> Result<i64, DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?;
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?;
        check_scope_session(
            &sessions,
            account_id,
            scope_session_id,
            scope_device_id,
            now,
        )?;
        if device_is_revoked(&stored.bundle.entries, scope_device_id) {
            return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
        }
        Ok(stored.bundle.head.generation)
    }

    /// Derivation + rehydrate aggregate từ bundle lưu trữ, toàn bộ
    /// trong critical section. Aggregate trả ra chỉ là snapshot
    /// đọc; mutation trên nó không được persist.
    ///
    /// # Errors
    /// `NotFound`, `SnapshotMismatch`, `InvalidBundle`,
    /// `UnsupportedLastOperationAxes`, `Domain(..)`, `Poisoned`.
    // Chỉ test trong crate dùng: endpoint fake cố ý không expose
    // aggregate (chưa có DTO danh sách thiết bị).
    #[allow(dead_code)]
    pub(crate) fn load_registry(
        &self,
        account_id: AccountId,
        expected: &ExpectedDeviceBinding,
        now: UnixSeconds,
    ) -> Result<AccountDeviceRegistry, DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?;
        derive_registry(&stored.bundle, expected, now)
    }

    /// Begin pending nguyên tử slot+ref dưới CAS `generation` (hợp
    /// đồng ở doc module). CAS lệch: domain không được gọi,
    /// assertion cháy theo giá trị, bundle không đổi.
    ///
    /// # Errors
    /// `NotFound`, `ScopeSessionMismatch`, `CasConflict`,
    /// `SnapshotMismatch`,
    /// `PendingIdAlreadyUsed`, `InvalidBundle`,
    /// `UnsupportedLastOperationAxes`, `CapacityFull`,
    /// `Domain(..)`, `Poisoned`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_pending_device(
        &self,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        expected_generation: i64,
        snapshot: &DeviceRegistrySnapshot,
        assertion: VerifiedPendingDeviceRequestAssertion,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<PendingDeviceOutcome, DeviceRegistryBundleError> {
        let mut bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?
            .rows
            .clone();
        let bundle = stored.bundle;
        let operation_refs = stored.operation_refs;
        let genesis_operation_id = stored.genesis_operation_id;
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?;
        check_scope_session(
            &sessions,
            account_id,
            scope_session_id,
            scope_device_id,
            now,
        )?;
        if !assertion.is_bound_to_session(scope_session_id.session_binding()) {
            return Err(DeviceRegistryBundleError::ScopeSessionMismatch);
        }
        if snapshot.account_id != account_id {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        if bundle.head.generation != expected_generation {
            return Err(DeviceRegistryBundleError::CasConflict);
        }
        let (mut aggregate, authority) = resolve_authority(
            bundles
                .get(&account_id)
                .ok_or(DeviceRegistryBundleError::NotFound)?,
            account_id,
            now,
        )?;
        if *snapshot != authority {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        let snapshot = &authority;
        let expected = ExpectedDeviceBinding {
            account_id,
            generation: aggregate.generation(),
            primary_device_id: aggregate.primary_device_id(),
        };
        check_scope_device(
            &aggregate,
            scope_device_id,
            &[assertion.candidate_device_id()],
            false,
        )?;
        // Khử trùng lặp pending_id vĩnh viễn trên refs (PK DB):
        // định danh của slot hiện tại để domain quyết exact-retry/
        // xung đột, định danh cũ đã bị thay chối trước domain.
        if bundle
            .refs
            .iter()
            .any(|begin_ref| begin_ref.pending_id == assertion.pending_id())
            && (bundle.head.pending_slot.pending_id != Some(assertion.pending_id())
                || bundle.head.pending_slot.status != Some(PendingStatusRow::Pending))
        {
            return Err(DeviceRegistryBundleError::PendingIdAlreadyUsed);
        }
        let outcome = aggregate.begin_pending_device(
            snapshot,
            assertion,
            scope_session_id.session_binding(),
            policy,
            now,
        )?;
        if matches!(outcome, PendingDeviceOutcome::AlreadyPending) {
            return Ok(outcome);
        }
        if bundle.refs.len() >= self.limits.max_refs_per_bundle {
            return Err(DeviceRegistryBundleError::CapacityFull);
        }
        let new_generation = expected_generation
            .checked_add(1)
            .filter(|generation| *generation <= MAX_GENERATION)
            .ok_or(DeviceRegistryBundleError::InvalidBundle)?;
        let slot = aggregate
            .pending_device()
            .ok_or(DeviceRegistryBundleError::InvalidBundle)?;
        let mut next = bundle;
        next.head.generation = new_generation;
        next.head.last_event_at = now;
        next.head.pending_slot = PendingSlotRow {
            pending_id: Some(slot.pending_id),
            candidate_device_id: Some(slot.candidate_device_id),
            fingerprint_digest: Some(slot.binding.fingerprint_digest),
            platform_digest: Some(slot.binding.platform_digest),
            digest_version: Some(i64::from(slot.binding.digest_version)),
            status: Some(PendingStatusRow::Pending),
            created_at: Some(slot.created_at),
            expires_at: Some(slot.expires_at),
            terminal_at: None,
            cancelled_by_device_id: None,
        };
        next.refs.push(PendingBeginRefRow {
            account_id,
            pending_id: slot.pending_id,
            begun_at: now,
            resulting_generation: new_generation,
        });
        // Tự kiểm derivation bundle mới trước khi swap: begin thay
        // slot consumed chỉ qua khi trục pending đã nằm trên đầu
        // sổ; đầu sổ grandfather bị chặn ở đây, bundle cũ nguyên
        // vẹn.
        let next_expected = ExpectedDeviceBinding {
            generation: u64::try_from(new_generation)
                .map_err(|_| DeviceRegistryBundleError::InvalidBundle)?,
            ..expected
        };
        derive_registry(&next, &next_expected, now)?;
        bundles
            .get_mut(&account_id)
            .expect("validated slot present")
            .rows = StoredRegistryRows {
            bundle: next,
            operation_refs,
            genesis_operation_id,
        };
        Ok(outcome)
    }

    /// Hủy pending nguyên tử dưới CAS `generation`, gương
    /// [`Self::enroll_device`]: derivation (grandfather thiếu trục
    /// là `UnsupportedLastOperationAxes` chặn trước domain, cấm
    /// bypass/heal) + domain cancel đúng một lần + bundle mới dựng
    /// hoàn toàn từ record (entries/last-op/refs không đổi, cấm
    /// hand-patch slot) + tự kiểm derivation/equality trước swap.
    /// Assertion cháy theo giá trị trên mọi từ chối adapter kể cả
    /// CAS lệch/unsupported; `AlreadyApplied` không swap/không
    /// tăng generation/không effects và chỉ nhận khi
    /// `expected_generation` đúng generation hiện tại sau hủy
    /// (generation cũ là `CasConflict`, domain không được gọi).
    /// Không `CapacityFull` (không thêm entry/ref); outcome lạ từ
    /// domain là `InvalidBundle` không swap. Mọi lỗi giữ bundle
    /// nguyên vẹn và discard effects.
    ///
    /// # Errors
    /// `NotFound`, `ScopeSessionMismatch`, `CasConflict`,
    /// `SnapshotMismatch`, `InvalidBundle`,
    /// `UnsupportedLastOperationAxes`, `Domain(..)`, `Poisoned`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn cancel_pending_device(
        &self,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        expected_generation: i64,
        snapshot: &DeviceRegistrySnapshot,
        assertion: VerifiedPendingDeviceCancellationAssertion,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<PendingDeviceOutcome, DeviceRegistryBundleError> {
        let mut bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?
            .rows
            .clone();
        let bundle = stored.bundle;
        let operation_refs = stored.operation_refs;
        let genesis_operation_id = stored.genesis_operation_id;
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?;
        check_scope_session(
            &sessions,
            account_id,
            scope_session_id,
            scope_device_id,
            now,
        )?;
        if !assertion.is_bound_to_session(scope_session_id.session_binding()) {
            return Err(DeviceRegistryBundleError::ScopeSessionMismatch);
        }
        if snapshot.account_id != account_id {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        if bundle.head.generation != expected_generation {
            return Err(DeviceRegistryBundleError::CasConflict);
        }
        let (mut aggregate, authority) = resolve_authority(
            bundles
                .get(&account_id)
                .ok_or(DeviceRegistryBundleError::NotFound)?,
            account_id,
            now,
        )?;
        if *snapshot != authority {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        let snapshot = &authority;
        check_scope_device(
            &aggregate,
            scope_device_id,
            &[assertion.actor_device_id()],
            false,
        )?;
        let candidate_device_id = aggregate
            .pending_device()
            .map(|slot| slot.candidate_device_id);
        let outcome = aggregate.cancel_pending_device(
            snapshot,
            assertion,
            scope_session_id.session_binding(),
            policy,
            now,
        )?;
        if matches!(outcome, PendingDeviceOutcome::AlreadyApplied) {
            return Ok(outcome);
        }
        if !matches!(outcome, PendingDeviceOutcome::PendingCancelled { .. }) {
            return Err(DeviceRegistryBundleError::InvalidBundle);
        }
        let next = bundle_from_record(&aggregate, Some(&bundle), false)?;
        self_check(&next, &aggregate, now)?;
        // Hiệu ứng cùng swap: hủy pending thành công thu hồi
        // phiên tiền-enroll của ứng viên, trừ khi ứng viên đã là
        // mục `Active` trong sổ (phiên máy đang dùng không chết
        // theo một lần hủy slot).
        if let Some(candidate_device_id) = candidate_device_id
            && !matches!(
                aggregate.device(candidate_device_id),
                Some(entry) if entry.status == DeviceStatus::Active
            )
        {
            sessions.revoke_for_device(account_id, candidate_device_id);
        }
        bundles
            .get_mut(&account_id)
            .expect("validated slot present")
            .rows = StoredRegistryRows {
            bundle: next,
            operation_refs,
            genesis_operation_id,
        };
        Ok(outcome)
    }

    /// Enroll nguyên tử dưới CAS `generation`: derivation (grandfather
    /// thiếu trục là `UnsupportedLastOperationAxes`, cấm ghi đè chữa
    /// lành) + domain enroll + ghi bundle exact từ record + tự kiểm
    /// derivation/equality trước swap. Evidence cháy theo giá trị kể
    /// cả khi CAS lệch/unsupported/capacity; `AlreadyApplied` không
    /// swap/không tăng generation. Mọi lỗi giữ bundle nguyên vẹn và
    /// discard effects.
    ///
    /// # Errors
    /// `NotFound`, `ScopeSessionMismatch`, `CasConflict`,
    /// `SnapshotMismatch`, `InvalidBundle`,
    /// `UnsupportedLastOperationAxes`, `OperationIdAlreadyUsed`,
    /// `CapacityFull`, `GrantConsumption(..)`, `Domain(..)`,
    /// `Poisoned`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn enroll_device(
        &self,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        expected_generation: i64,
        operation_id: DeviceOperationId,
        candidate_device_id: DeviceId,
        snapshot: &DeviceRegistrySnapshot,
        evidence: EnrollmentEvidence,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
        expected_grant_binding: Option<ServerExpectedGrantBinding>,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryBundleError> {
        let mut bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?
            .rows
            .clone();
        let bundle = stored.bundle;
        let operation_refs = stored.operation_refs;
        let genesis_operation_id = stored.genesis_operation_id;
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?;
        check_scope_session(
            &sessions,
            account_id,
            scope_session_id,
            scope_device_id,
            now,
        )?;
        // Ma trận binding kỳ vọng fail-closed: phê duyệt máy
        // chính bắt buộc có binding server tính, khóa khôi phục
        // bắt buộc không có; lệch ma trận là lỗi generic trước
        // domain, không cháy khóa, sổ không chạm.
        let matrix_ok = matches!(
            (&evidence, expected_grant_binding),
            (EnrollmentEvidence::PrimaryDeviceApproval { .. }, Some(_))
                | (EnrollmentEvidence::RecoveryKey(_), None)
        );
        if !matrix_ok {
            return Err(AtomicGrantError::Mismatch.into());
        }
        let evidence_bound = match &evidence {
            EnrollmentEvidence::PrimaryDeviceApproval { assertion, grant } => {
                let assertion_bound =
                    assertion.is_bound_to_session(scope_session_id.session_binding());
                let grant_bound = grant.is_bound_to_session(scope_session_id.session_binding());
                assertion_bound && grant_bound
            }
            EnrollmentEvidence::RecoveryKey(assertion) => {
                assertion.is_bound_to_session(scope_session_id.session_binding())
            }
        };
        if !evidence_bound {
            return Err(DeviceRegistryBundleError::ScopeSessionMismatch);
        }
        if snapshot.account_id != account_id {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        if bundle.head.generation != expected_generation {
            return Err(DeviceRegistryBundleError::CasConflict);
        }
        let (mut aggregate, authority) = resolve_authority(
            bundles
                .get(&account_id)
                .ok_or(DeviceRegistryBundleError::NotFound)?,
            account_id,
            now,
        )?;
        if *snapshot != authority {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        let snapshot = &authority;
        match &evidence {
            EnrollmentEvidence::PrimaryDeviceApproval { assertion, grant } => {
                // Trục identity: grant lệch tài khoản chối trước
                // prepare, không cháy khóa của tài khoản khác.
                if grant.account_id() != account_id || grant.device_id() != Some(scope_device_id) {
                    return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
                }
                check_scope_device(
                    &aggregate,
                    scope_device_id,
                    &[assertion.approver_device_id()],
                    true,
                )?;
            }
            EnrollmentEvidence::RecoveryKey(assertion) => {
                if assertion.candidate_device_id() != candidate_device_id {
                    return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
                }
                check_scope_device(&aggregate, scope_device_id, &[candidate_device_id], false)?;
            }
        }
        check_operation_reuse(
            &operation_refs,
            &aggregate,
            operation_id,
            self.limits.max_operation_refs_per_bundle,
        )?;
        // Sổ grant hai pha: prepare sau mọi cổng store (cổng
        // trước prepare từ chối không cháy khóa); domain reject
        // sau prepare exact không ghi sổ, operation_id dùng lại
        // được với grant tươi. RecoveryKey không qua sổ.
        // Đường recovery không ghi sổ nhưng peek khóa: operation
        // đã cháy/áp dụng qua grant không dùng lại được.
        if matches!(evidence, EnrollmentEvidence::RecoveryKey(_)) {
            self.reject_burned_grant_operation(account_id, operation_id)?;
        }
        let prepared = match (&evidence, expected_grant_binding) {
            (EnrollmentEvidence::PrimaryDeviceApproval { grant, .. }, Some(binding)) => {
                Some(self.prepare_grant(
                    grant,
                    account_id,
                    scope_device_id,
                    scope_session_id,
                    SensitiveAction::AddDevice {
                        new_device: candidate_device_id,
                    },
                    binding,
                    now,
                )?)
            }
            _ => None,
        };
        let outcome = aggregate.enroll_device(
            operation_id,
            candidate_device_id,
            snapshot,
            evidence,
            scope_session_id.session_binding(),
            policy,
            now,
        )?;
        if matches!(outcome, DeviceRegistryOutcome::AlreadyApplied) {
            // Ack chỉ khi sổ chứng minh: token ack-candidate
            // (bản ghi Applied khớp + tuple tươi exact + trong
            // cửa sổ) hoặc đường recovery không grant. Seed
            // last-op không bản ghi Applied là generic
            // fail-closed, không ack.
            return match &prepared {
                None => Ok(outcome),
                Some(token)
                    if matches!(
                        token.kind(),
                        PreparedGrantKind::AlreadyConsumed {
                            ack_candidate: true
                        }
                    ) =>
                {
                    // F1: ack theo token phải verify token thuộc
                    // sổ grant của store này, không chỉ kind.
                    self.grant_ledger.verify_prepared(token)?;
                    Ok(outcome)
                }
                Some(_) => Err(AtomicGrantError::AlreadyConsumed.into()),
            };
        }
        if !matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }) {
            return Err(DeviceRegistryBundleError::InvalidBundle);
        }
        if bundle.entries.len() >= self.limits.max_entries_per_bundle
            || operation_refs.len() >= self.limits.max_operation_refs_per_bundle
        {
            return Err(DeviceRegistryBundleError::CapacityFull);
        }
        let next = bundle_from_record(&aggregate, Some(&bundle), true)?;
        self_check(&next, &aggregate, now)?;
        let operation_refs = append_operation_ref(
            operation_refs,
            &next,
            operation_id,
            LastOperationKindRow::Enroll,
            candidate_device_id,
            now,
        )?;
        if let Some(token) = prepared {
            if token.kind() != PreparedGrantKind::WouldApply {
                return Err(DeviceRegistryBundleError::InvalidBundle);
            }
            self.commit_grant_applied(
                token,
                account_id,
                scope_device_id,
                scope_session_id,
                SensitiveAction::AddDevice {
                    new_device: candidate_device_id,
                },
            )?;
        }
        bundles
            .get_mut(&account_id)
            .expect("validated slot present")
            .rows = StoredRegistryRows {
            bundle: next,
            operation_refs,
            genesis_operation_id,
        };
        Ok(outcome)
    }

    /// Thu hồi thiết bị nguyên tử dưới CAS `generation`, gương
    /// [`Self::enroll_device`]: derivation (grandfather thiếu trục
    /// là `UnsupportedLastOperationAxes` chặn trước domain, cấm
    /// bypass/heal) + domain revoke đúng một lần + bundle mới dựng
    /// hoàn toàn từ record (last-op `Revoke` exact, refs nguyên
    /// vẹn, con trỏ primary giữ nguyên kể cả khi trỏ máy đã thu
    /// hồi) + tự kiểm derivation/equality trước swap. Grant cháy
    /// theo giá trị trên mọi từ chối adapter kể cả CAS
    /// lệch/unsupported; `AlreadyApplied` không swap/không tăng
    /// generation/không effects và chỉ nhận khi
    /// `expected_generation` đúng generation hiện tại sau thu hồi
    /// (generation cũ là `CasConflict`, domain không được gọi).
    /// Operation-id đã áp dụng ngoài last-op là
    /// `OperationIdAlreadyUsed` trước domain (A-B-A, doc module);
    /// refs đầy là `CapacityFull` sau domain. Outcome lạ từ
    /// domain là `InvalidBundle` không swap. Mọi lỗi giữ bundle
    /// nguyên vẹn và discard effects.
    ///
    /// # Errors
    /// `NotFound`, `ScopeSessionMismatch`, `CasConflict`,
    /// `SnapshotMismatch`, `InvalidBundle`,
    /// `UnsupportedLastOperationAxes`, `OperationIdAlreadyUsed`,
    /// `CapacityFull`, `GrantConsumption(..)`, `Domain(..)`,
    /// `Poisoned`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn revoke_device(
        &self,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        expected_generation: i64,
        operation_id: DeviceOperationId,
        target_device_id: DeviceId,
        snapshot: &DeviceRegistrySnapshot,
        grant: SensitiveActionGrant,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
        expected_grant_binding: ServerExpectedGrantBinding,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryBundleError> {
        let mut bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?
            .rows
            .clone();
        let bundle = stored.bundle;
        let operation_refs = stored.operation_refs;
        let genesis_operation_id = stored.genesis_operation_id;
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?;
        check_scope_session(
            &sessions,
            account_id,
            scope_session_id,
            scope_device_id,
            now,
        )?;
        if !grant.is_bound_to_session(scope_session_id.session_binding()) {
            return Err(DeviceRegistryBundleError::ScopeSessionMismatch);
        }
        if snapshot.account_id != account_id {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        if bundle.head.generation != expected_generation {
            return Err(DeviceRegistryBundleError::CasConflict);
        }
        let (mut aggregate, authority) = resolve_authority(
            bundles
                .get(&account_id)
                .ok_or(DeviceRegistryBundleError::NotFound)?,
            account_id,
            now,
        )?;
        if *snapshot != authority {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        let snapshot = &authority;
        if grant.account_id() != account_id
            || grant.device_id() != Some(scope_device_id)
            || scope_device_id == target_device_id
        {
            return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
        }
        check_scope_device(&aggregate, scope_device_id, &[scope_device_id], true)?;
        check_operation_reuse(
            &operation_refs,
            &aggregate,
            operation_id,
            self.limits.max_operation_refs_per_bundle,
        )?;
        // Sổ grant hai pha như enroll phê duyệt: prepare sau
        // mọi cổng store, domain reject không ghi sổ, commit
        // Applied là bước fallible cuối cùng trước swap.
        let prepared = self.prepare_grant(
            &grant,
            account_id,
            scope_device_id,
            scope_session_id,
            SensitiveAction::RevokeDevice {
                target_device: target_device_id,
            },
            expected_grant_binding,
            now,
        )?;
        let outcome = aggregate.revoke_device(
            operation_id,
            target_device_id,
            snapshot,
            grant,
            scope_session_id.session_binding(),
            policy,
            now,
        )?;
        if matches!(outcome, DeviceRegistryOutcome::AlreadyApplied) {
            // Ack chỉ khi sổ chứng minh (bản ghi Applied khớp +
            // tuple tươi exact + trong cửa sổ + fingerprint
            // domain exact); seed không bản ghi là generic.
            return if matches!(
                prepared.kind(),
                PreparedGrantKind::AlreadyConsumed {
                    ack_candidate: true
                }
            ) {
                // F1: ack theo token phải verify token thuộc sổ
                // grant của store này, không chỉ kind.
                self.grant_ledger.verify_prepared(&prepared)?;
                Ok(outcome)
            } else {
                Err(AtomicGrantError::AlreadyConsumed.into())
            };
        }
        if !matches!(outcome, DeviceRegistryOutcome::Revoked { .. }) {
            return Err(DeviceRegistryBundleError::InvalidBundle);
        }
        if operation_refs.len() >= self.limits.max_operation_refs_per_bundle {
            return Err(DeviceRegistryBundleError::CapacityFull);
        }
        let next = bundle_from_record(&aggregate, Some(&bundle), true)?;
        self_check(&next, &aggregate, now)?;
        let operation_refs = append_operation_ref(
            operation_refs,
            &next,
            operation_id,
            LastOperationKindRow::Revoke,
            target_device_id,
            now,
        )?;
        if prepared.kind() != PreparedGrantKind::WouldApply {
            return Err(DeviceRegistryBundleError::InvalidBundle);
        }
        self.commit_grant_applied(
            prepared,
            account_id,
            scope_device_id,
            scope_session_id,
            SensitiveAction::RevokeDevice {
                target_device: target_device_id,
            },
        )?;
        // Hiệu ứng tại điểm commit: grant đã commit thành công
        // mới thu hồi mọi phiên của máy đích trên sổ dùng chung
        // (infallible, cùng critical section với swap ngay sau);
        // phiên của actor/thiết bị khác không đổi, mọi lỗi trước
        // đây giữ phiên đích nguyên vẹn.
        sessions.revoke_for_device(account_id, target_device_id);
        bundles
            .get_mut(&account_id)
            .expect("validated slot present")
            .rows = StoredRegistryRows {
            bundle: next,
            operation_refs,
            genesis_operation_id,
        };
        Ok(outcome)
    }

    /// Promote nguyên tử dưới CAS `generation`, cùng hợp đồng
    /// [`Self::enroll_device`], chỉ khôi phục sao lưu/
    /// exact-retry presenter máy đích (evidence domain hai
    /// đường, không biến thể mang token): grandfather
    /// `backup_restore` là `UnsupportedLastOperationAxes` cấm
    /// ghi đè, evidence cháy theo giá trị trên mọi từ chối,
    /// `AlreadyApplied` không swap. Bind phiên của mọi
    /// evidence kiểm ngay sau đối chiếu phiên trình diện,
    /// trước snapshot/CAS/derivation/presenter/reuse/domain:
    /// lệch là `ScopeSessionMismatch`, không đốt
    /// `operation_id`, trạng thái không đổi. Self-check dùng
    /// primary mới từ record. Đường đơn này là prepare +
    /// commit ngay của [`Self::prepare_promote_primary`],
    /// không drift logic; đường token duy nhất trong crate là
    /// [`Self::prepare_effectuate_promote_complete`].
    ///
    /// # Errors
    /// Như [`Self::enroll_device`] (gồm `OperationIdAlreadyUsed`
    /// A-B-A trước domain và `CapacityFull` khi refs đầy).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn promote_primary(
        &self,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        expected_generation: i64,
        operation_id: DeviceOperationId,
        destination_device_id: DeviceId,
        snapshot: &DeviceRegistrySnapshot,
        evidence: PromotionEvidence,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryBundleError> {
        let prepared = self.prepare_promote_primary(
            account_id,
            scope_device_id,
            scope_session_id,
            expected_generation,
            operation_id,
            destination_device_id,
            snapshot,
            evidence,
            policy,
            now,
        )?;
        Ok(prepared.commit())
    }

    /// Pha chuẩn bị promote khôi phục sao lưu/exact-retry
    /// presenter máy đích: toàn bộ kiểm fallible của
    /// [`Self::promote_primary`] theo đúng thứ tự cũ (phiên
    /// sống + evidence bind exact phiên → snapshot → CAS
    /// `expected_generation` nguyên caller, cấm tự đọc
    /// generation điền → derivation → presenter `Active` →
    /// reuse A-B-A → burned-grant peek → domain promote trên
    /// aggregate derive-clone → capacity → bundle từ record →
    /// self-check → append operation ref trên clone), **chưa
    /// swap**. Guard bundles → sessions giữ trong
    /// [`PreparedPromotePrimary`] tới commit; drop prepared
    /// là abort sạch, `operation_id` không cháy;
    /// `AlreadyApplied` chuẩn bị không swap, không heal/ack.
    ///
    /// # Errors
    /// Như [`Self::promote_primary`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_promote_primary(
        &self,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        expected_generation: i64,
        operation_id: DeviceOperationId,
        destination_device_id: DeviceId,
        snapshot: &DeviceRegistrySnapshot,
        evidence: PromotionEvidence,
        policy: DeviceRegistryPolicy,
        now: UnixSeconds,
    ) -> Result<PreparedPromotePrimary<'_>, DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?
            .rows
            .clone();
        let bundle = stored.bundle;
        let operation_refs = stored.operation_refs;
        let genesis_operation_id = stored.genesis_operation_id;
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?;
        check_scope_session(
            &sessions,
            account_id,
            scope_session_id,
            scope_device_id,
            now,
        )?;
        let evidence_bound = match &evidence {
            PromotionEvidence::BackupRestore { assertion, receipt } => {
                let assertion_bound =
                    assertion.is_bound_to_session(scope_session_id.session_binding());
                let receipt_bound = receipt.is_bound_to_session(scope_session_id.session_binding());
                assertion_bound && receipt_bound
            }
            PromotionEvidence::ExactRetry { receipt } => {
                receipt.is_bound_to_session(scope_session_id.session_binding())
            }
        };
        if !evidence_bound {
            return Err(DeviceRegistryBundleError::ScopeSessionMismatch);
        }
        if snapshot.account_id != account_id {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        if bundle.head.generation != expected_generation {
            return Err(DeviceRegistryBundleError::CasConflict);
        }
        let (mut aggregate, authority) = resolve_authority(
            bundles
                .get(&account_id)
                .ok_or(DeviceRegistryBundleError::NotFound)?,
            account_id,
            now,
        )?;
        if *snapshot != authority {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        let snapshot = &authority;
        match &evidence {
            PromotionEvidence::BackupRestore { assertion, receipt } => {
                if assertion.destination_device_id() != destination_device_id
                    || receipt.destination_device_id() != destination_device_id
                {
                    return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
                }
                check_scope_device(&aggregate, scope_device_id, &[destination_device_id], true)?;
            }
            PromotionEvidence::ExactRetry { receipt } => {
                if receipt.destination_device_id() != destination_device_id {
                    return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
                }
                check_scope_device(&aggregate, scope_device_id, &[destination_device_id], true)?;
            }
        }
        check_operation_reuse(
            &operation_refs,
            &aggregate,
            operation_id,
            self.limits.max_operation_refs_per_bundle,
        )?;
        // Promote không grant: peek sổ, operation đã cháy/áp
        // dụng qua grant không dùng lại được.
        self.reject_burned_grant_operation(account_id, operation_id)?;
        let outcome = aggregate.promote_primary(
            operation_id,
            destination_device_id,
            snapshot,
            evidence,
            scope_session_id.session_binding(),
            policy,
            now,
        )?;
        if matches!(outcome, DeviceRegistryOutcome::AlreadyApplied) {
            return Ok(PreparedPromotePrimary {
                bundles,
                _sessions: sessions,
                account_id,
                next: None,
                _aggregate: aggregate,
                outcome,
            });
        }
        if !matches!(outcome, DeviceRegistryOutcome::Promoted { .. }) {
            return Err(DeviceRegistryBundleError::InvalidBundle);
        }
        if operation_refs.len() >= self.limits.max_operation_refs_per_bundle {
            return Err(DeviceRegistryBundleError::CapacityFull);
        }
        let next = bundle_from_record(&aggregate, Some(&bundle), true)?;
        self_check(&next, &aggregate, now)?;
        let operation_refs = append_operation_ref(
            operation_refs,
            &next,
            operation_id,
            LastOperationKindRow::Promote,
            destination_device_id,
            now,
        )?;
        Ok(PreparedPromotePrimary {
            bundles,
            _sessions: sessions,
            account_id,
            next: Some(StoredRegistryRows {
                bundle: next,
                operation_refs,
                genesis_operation_id,
            }),
            _aggregate: aggregate,
            outcome,
        })
    }
    /// Pha chuẩn bị composite effectuate → promote → complete
    /// (`pub(crate)`, đường token duy nhất trong crate):
    /// nhận staged transfer theo giá trị (bản derived của
    /// caller, bị hủy cùng prepared khi abort/drop) + scope
    /// account/device/session + `expected_generation` nguyên
    /// caller (cấm tự đọc generation điền/auto-retry) + ba
    /// operation id + hai ảnh chụp + `now`. Không tham số
    /// binding/token/evidence/policy: binding suy từ
    /// `scope_session_id`, policy CTO cố định nội bộ composite
    /// domain, presenter chỉ máy đích.
    ///
    /// Thứ tự trong lock cố định: phiên sống → account/
    /// destination khớp transfer (`scope_device_id` đúng máy
    /// đích) → tài khoản hai ảnh chụp → CAS
    /// `expected_generation` → derive registry → scope device
    /// `Active` → reuse A-B-A (promote id) → burned-grant peek
    /// → capacity pre-check → composite domain (effectuate →
    /// promote token nội bộ → complete) → bundle từ record →
    /// self-check → append operation ref trên clone, **chưa
    /// swap**. Đổi thứ tự quan sát duy nhất so với composite
    /// cũ: reuse/burned/capacity xét trước effectuate, nên
    /// abort ở các cổng đó (và mọi abort khác) không đốt ba
    /// operation id — retry cùng ba id trên bản staged tươi
    /// qua được. `AlreadyApplied` bất kỳ pha là lỗi composite
    /// (`Composite(..)`), không heal/ack. Trả
    /// [`PreparedEffectuatePromoteComplete`] giữ lock +
    /// completed staged transfer + effects ba pha; commit
    /// infallible ở prepared, drop là abort sạch.
    ///
    /// Residual LOW: ba operation id chỉ pairwise khác nhau
    /// trong composite (bundle chỉ kiểm reuse A-B-A/burned cho
    /// promote id), chưa kiểm reuse của effectuate/complete id
    /// so với lịch sử hay chéo họ định danh ngoài ba id đó; trục
    /// policy đã lưu trong staged transfer không revalidate
    /// theo CTO ở đây — create qua endpoint dùng CTO, nhưng
    /// aggregate dựng domain-direct bằng policy khác trộn vào
    /// vẫn giữ trục đã lưu (composite chỉ áp CTO cho thao tác
    /// của chính nó).
    ///
    /// # Errors
    /// Như [`Self::promote_primary`], cộng `Composite(..)` khi
    /// composite domain từ chối.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_effectuate_promote_complete(
        &self,
        mut staged_transfer: VaultTransfer,
        account_id: AccountId,
        scope_device_id: DeviceId,
        scope_session_id: AuthSessionId,
        expected_generation: i64,
        effectuate_operation_id: VaultTransferOperationId,
        promote_operation_id: DeviceOperationId,
        complete_operation_id: VaultTransferOperationId,
        transfer_snapshot: &VaultTransferSnapshot,
        registry_snapshot: &DeviceRegistrySnapshot,
        now: UnixSeconds,
    ) -> Result<PreparedEffectuatePromoteComplete<'_>, DeviceRegistryBundleError> {
        let bundles = self.lock()?;
        let stored = bundles
            .get(&account_id)
            .ok_or(DeviceRegistryBundleError::NotFound)?
            .rows
            .clone();
        let bundle = stored.bundle;
        let operation_refs = stored.operation_refs;
        let genesis_operation_id = stored.genesis_operation_id;
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| DeviceRegistryBundleError::Poisoned)?;
        check_scope_session(
            &sessions,
            account_id,
            scope_session_id,
            scope_device_id,
            now,
        )?;
        if staged_transfer.account_id() != account_id {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        if scope_device_id != staged_transfer.destination_device_id() {
            return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
        }
        if transfer_snapshot.account_id() != account_id
            || registry_snapshot.account_id != account_id
        {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        if bundle.head.generation != expected_generation {
            return Err(DeviceRegistryBundleError::CasConflict);
        }
        let (mut aggregate, authority) = resolve_authority(
            bundles
                .get(&account_id)
                .ok_or(DeviceRegistryBundleError::NotFound)?,
            account_id,
            now,
        )?;
        if *registry_snapshot != authority {
            return Err(DeviceRegistryBundleError::SnapshotMismatch);
        }
        let registry_snapshot = &authority;
        let resolved_transfer_snapshot = resolve_transfer_snapshot(
            &aggregate,
            registry_snapshot,
            staged_transfer.source_device_id(),
            staged_transfer.destination_device_id(),
            transfer_snapshot,
        )?;
        let transfer_snapshot = &resolved_transfer_snapshot;
        check_scope_device(&aggregate, scope_device_id, &[scope_device_id], true)?;
        check_operation_reuse(
            &operation_refs,
            &aggregate,
            promote_operation_id,
            self.limits.max_operation_refs_per_bundle,
        )?;
        self.reject_burned_grant_operation(account_id, promote_operation_id)?;
        if operation_refs.len() >= self.limits.max_operation_refs_per_bundle {
            return Err(DeviceRegistryBundleError::CapacityFull);
        }
        let outcome = staged_transfer.effectuate_promote_complete(
            &mut aggregate,
            effectuate_operation_id,
            promote_operation_id,
            complete_operation_id,
            transfer_snapshot,
            registry_snapshot,
            scope_session_id.session_binding(),
            now,
        )?;
        let destination_device_id = staged_transfer.destination_device_id();
        let next = bundle_from_record(&aggregate, Some(&bundle), true)?;
        self_check(&next, &aggregate, now)?;
        let operation_refs = append_operation_ref(
            operation_refs,
            &next,
            promote_operation_id,
            LastOperationKindRow::Promote,
            destination_device_id,
            now,
        )?;
        Ok(PreparedEffectuatePromoteComplete {
            bundles,
            _sessions: sessions,
            account_id,
            next: StoredRegistryRows {
                bundle: next,
                operation_refs,
                genesis_operation_id,
            },
            transfer: staged_transfer,
            outcome,
        })
    }
}

/// Đối chiếu phiên trình diện của scope với sổ phiên của chính
/// tài khoản, trong cùng critical section, ngay sau khi lấy giá
/// trị lưu trữ và trước snapshot/CAS/derivation/đối chiếu thiết
/// bị trình diện/kiểm tái dùng/domain: bộ ba (tài khoản là khóa
/// map, `session_id`, thiết bị trình diện) phải khớp một bản
/// ghi chưa thu hồi trong cửa sổ `[issued_at, expires_at)`.
/// Lệch là `ScopeSessionMismatch` fail-closed: không đốt
/// `operation_id`/`pending_id`, không ack exact-retry cho phiên
/// đã thu hồi/hết hạn, trạng thái không đổi.
fn check_scope_session(
    sessions: &crate::session_registry::SessionLedgerGuard<'_>,
    account_id: AccountId,
    scope_session_id: AuthSessionId,
    scope_device_id: DeviceId,
    now: UnixSeconds,
) -> Result<(), DeviceRegistryBundleError> {
    if sessions.check(account_id, scope_session_id, scope_device_id, now) {
        Ok(())
    } else {
        Err(DeviceRegistryBundleError::ScopeSessionMismatch)
    }
}

/// Thiết bị có mục `Revoked` trong entries thô của bundle hay
/// không, kiểm trong cùng critical section không derivation:
/// register phiên ánh xạ sang `SessionDeviceRevoked`, thiết bị
/// trình diện ở `generation` sang `ScopeDeviceMismatch`.
fn device_is_revoked(entries: &[DeviceEntryRow], device_id: DeviceId) -> bool {
    entries
        .iter()
        .any(|entry| entry.device_id == device_id && entry.status == DeviceStatusRow::Revoked)
}

/// Đối chiếu thiết bị trình diện của scope với sổ đã derive,
/// trong cùng critical section, sau CAS + derivation và trước
/// kiểm tái dùng/domain: trình diện phải đúng thiết bị kỳ vọng
/// của thao tác (actor/approver của bằng chứng, hoặc chủ thể
/// ứng viên/đích khi bằng chứng không có actor), không bao giờ
/// là mục `Revoked`; `require_active` đòi mục `Active` trong sổ
/// (approver/actor thu hồi/presenter promote, kể cả exact-retry
/// mà domain trả `AlreadyApplied` trước kiểm trạng thái).
/// Lệch là `ScopeDeviceMismatch` fail-closed, không đốt
/// `operation_id`/`pending_id`, không ack idempotent.
fn check_scope_device(
    aggregate: &AccountDeviceRegistry,
    scope_device_id: DeviceId,
    expected: &[DeviceId],
    require_active: bool,
) -> Result<(), DeviceRegistryBundleError> {
    if !expected.contains(&scope_device_id) {
        return Err(DeviceRegistryBundleError::ScopeDeviceMismatch);
    }
    match aggregate.device(scope_device_id) {
        Some(entry) if entry.status == DeviceStatus::Revoked => {
            Err(DeviceRegistryBundleError::ScopeDeviceMismatch)
        }
        Some(_) => Ok(()),
        None if require_active => Err(DeviceRegistryBundleError::ScopeDeviceMismatch),
        None => Ok(()),
    }
}

/// Hàng rào khử trùng lặp A-B-A họ Device, kiểm sau CAS +
/// derivation, trước domain (thứ tự cố định doc module): bất
/// biến nội bộ sổ refs (không trùng id, không vượt trần,
/// last-op đã derive có mặt trong refs, refs rỗng đúng khi chưa
/// có last-op) lệch là `InvalidBundle` fail-closed; id đã có
/// trong refs mà không phải last-op hiện tại là
/// `OperationIdAlreadyUsed` — không phân biệt exact/khác trục,
/// domain không được gọi, bằng chứng/grant cháy theo giá trị.
/// Id đúng last-op để domain quyết exact-retry/xung đột sau mọi
/// cổng bằng chứng tươi như cũ.
fn check_operation_reuse(
    operation_refs: &[StoredDeviceOperationRef],
    aggregate: &AccountDeviceRegistry,
    operation_id: DeviceOperationId,
    max_operation_refs: usize,
) -> Result<(), DeviceRegistryBundleError> {
    let invalid = || DeviceRegistryBundleError::InvalidBundle;
    if operation_refs.len() > max_operation_refs {
        return Err(invalid());
    }
    let mut seen = HashSet::with_capacity(operation_refs.len());
    if operation_refs
        .iter()
        .any(|operation_ref| !seen.insert(operation_ref.operation_id))
    {
        return Err(invalid());
    }
    let last_operation_id = aggregate.last_operation().map(|last| last.id);
    match last_operation_id {
        Some(last_id) => {
            if !seen.contains(&last_id) {
                return Err(invalid());
            }
        }
        None => {
            if !operation_refs.is_empty() {
                return Err(invalid());
            }
        }
    }
    if seen.contains(&operation_id) && last_operation_id != Some(operation_id) {
        return Err(DeviceRegistryBundleError::OperationIdAlreadyUsed);
    }
    Ok(())
}

/// Append đúng một ref cho thao tác vừa áp dụng, sau
/// `bundle_from_record` + `self_check`, trước swap duy nhất:
/// ref phải khớp đầu sổ mới exact (id/kind/target/recorded_at)
/// và id chưa từng có trong refs, lệch là `InvalidBundle`
/// không swap. Capacity đã xét trước đó (sau domain, trước
/// dựng bundle) nên append ở đây không bao giờ evict/ghi đè.
fn append_operation_ref(
    mut operation_refs: Vec<StoredDeviceOperationRef>,
    next: &DeviceRegistryBundle,
    operation_id: DeviceOperationId,
    kind: LastOperationKindRow,
    target_device_id: DeviceId,
    now: UnixSeconds,
) -> Result<Vec<StoredDeviceOperationRef>, DeviceRegistryBundleError> {
    let invalid = || DeviceRegistryBundleError::InvalidBundle;
    let last = next.head.last_operation;
    if last.id != Some(operation_id)
        || last.kind != Some(kind)
        || last.target_device_id != Some(target_device_id)
        || last.recorded_at != Some(now)
        || operation_refs
            .iter()
            .any(|operation_ref| operation_ref.operation_id == operation_id)
    {
        return Err(invalid());
    }
    operation_refs.push(StoredDeviceOperationRef {
        operation_id,
        kind: Some(kind),
        target_device_id: Some(target_device_id),
        recorded_at: Some(now),
        resulting_generation: Some(next.head.generation),
    });
    Ok(operation_refs)
}

/// Dựng bundle mới hoàn toàn từ record aggregate + refs cũ (cấm
/// patch từng trường lên bundle cũ, kể cả hand-patch slot kiểu
/// begin): head/entries/slot/24 trục last-op exact, entries tăng
/// nghiêm ngặt không tự sort. `old = None` là genesis:
/// generation đúng 1, refs rỗng. `old = Some(..)` là ghi CAS:
/// generation đúng `old + 1` checked trong trần DB (CAS đã khớp
/// `old` với `expected_generation` trước domain), tài khoản/mốc
/// tạo không đổi, refs nguyên vẹn. `require_last_operation` là cờ
/// tường minh: enroll/promote/revoke bắt last-op `Some`;
/// genesis/cancel nhận `None` thành hàng rỗng (cancel có last-op
/// cũ thì map exact giữ nguyên).
fn bundle_from_record(
    aggregate: &AccountDeviceRegistry,
    old: Option<&DeviceRegistryBundle>,
    require_last_operation: bool,
) -> Result<DeviceRegistryBundle, DeviceRegistryBundleError> {
    let invalid = || DeviceRegistryBundleError::InvalidBundle;
    let record = aggregate.to_record();
    let new_generation = match old {
        None => 1,
        Some(old) => old
            .head
            .generation
            .checked_add(1)
            .filter(|generation| *generation <= MAX_GENERATION)
            .ok_or_else(invalid)?,
    };
    if i64::try_from(record.generation()).ok() != Some(new_generation)
        || old.is_some_and(|old| {
            record.account_id() != old.head.account_id || record.created_at() != old.head.created_at
        })
    {
        return Err(invalid());
    }
    if record
        .devices()
        .windows(2)
        .any(|pair| pair[0].device_id >= pair[1].device_id)
    {
        return Err(invalid());
    }
    let entries = record
        .devices()
        .iter()
        .map(|entry| DeviceEntryRow {
            account_id: record.account_id(),
            device_id: entry.device_id,
            status: match entry.status {
                DeviceStatus::Active => DeviceStatusRow::Active,
                DeviceStatus::Revoked => DeviceStatusRow::Revoked,
            },
            enrolled_at: entry.enrolled_at,
            revoked_at: entry.revoked_at,
        })
        .collect();
    let pending_slot = match record.pending_device() {
        None => PendingSlotRow::empty(),
        Some(slot) if slot.cancelled_by_account_lock_operation_id.is_some() => {
            return Err(invalid());
        }
        Some(slot) => PendingSlotRow {
            pending_id: Some(slot.pending_id),
            candidate_device_id: Some(slot.candidate_device_id),
            fingerprint_digest: Some(slot.binding.fingerprint_digest),
            platform_digest: Some(slot.binding.platform_digest),
            digest_version: Some(i64::from(slot.binding.digest_version)),
            status: Some(match slot.status {
                PendingDeviceStatus::Pending => PendingStatusRow::Pending,
                PendingDeviceStatus::Consumed => PendingStatusRow::Consumed,
                PendingDeviceStatus::Cancelled => PendingStatusRow::Cancelled,
            }),
            created_at: Some(slot.created_at),
            expires_at: Some(slot.expires_at),
            terminal_at: slot.terminal_at,
            cancelled_by_device_id: slot.cancelled_by_device_id,
        },
    };
    let last_operation = match record.last_operation() {
        Some(last) => last_operation_row(last)?,
        None if require_last_operation => return Err(invalid()),
        None => LastOperationRow::empty(),
    };
    Ok(DeviceRegistryBundle {
        head: DeviceRegistryHeadRow {
            account_id: record.account_id(),
            primary_device_id: record.primary_device_id(),
            generation: new_generation,
            created_at: record.created_at(),
            last_event_at: record.last_event_at(),
            last_operation,
            pending_slot,
        },
        entries,
        refs: old.map_or_else(Vec::new, |old| old.refs.clone()),
    })
}

/// Map fingerprint enroll/revoke/promote → 24 trục hàng exact,
/// exhaustive. `LegacyEnroll`/outcome lệch/reauth lạ là
/// `InvalidBundle` (ghi mới không sinh ra; cancel giữ last-op
/// legacy cũng fail-closed ở đây, thấy là lỗi adapter). Nhánh
/// revoke gương ma trận load: actor bắt buộc `Some` khác đích,
/// `was_primary` đúng khi đích là primary kết quả, khóa khôi
/// phục chỉ khi `was_primary`, trục enroll/promote rỗng.
fn last_operation_row(
    last: DeviceLastOperation,
) -> Result<LastOperationRow, DeviceRegistryBundleError> {
    let invalid = || DeviceRegistryBundleError::InvalidBundle;
    let mut row = LastOperationRow {
        id: Some(last.id),
        recorded_at: Some(last.recorded_at),
        resulting_primary_device_id: Some(last.resulting_primary_device_id),
        ..LastOperationRow::empty()
    };
    match last.fingerprint {
        DeviceOperationFingerprint::Enroll {
            candidate_device_id,
            pending_id,
            binding,
            method,
            approver_device_id,
            reauth_method,
        } => {
            if last.outcome != DeviceRecordedOutcome::Enrolled {
                return Err(invalid());
            }
            row.kind = Some(LastOperationKindRow::Enroll);
            row.target_device_id = Some(candidate_device_id);
            row.actor_device_id = approver_device_id;
            row.enrollment_method = Some(match method {
                EnrollmentMethod::PrimaryDeviceApproval => {
                    EnrollmentMethodRow::TrustedDeviceApproval
                }
                EnrollmentMethod::RecoveryKey => EnrollmentMethodRow::RecoveryKey,
            });
            row.reauth_method = match reauth_method {
                None => None,
                Some(method) => Some(reauth_row(method)?),
            };
            row.pending_id = Some(pending_id);
            row.pending_fingerprint_digest = Some(binding.fingerprint_digest);
            row.pending_platform_digest = Some(binding.platform_digest);
            row.pending_digest_version = Some(i64::from(binding.digest_version));
        }
        DeviceOperationFingerprint::Promote {
            from_device_id,
            to_device_id,
            path,
            vault_snapshot_id,
            actor_device_id,
            method,
            snapshot_sequence,
            begin_operation_id,
            complete_operation_id,
            manifest_digest,
            restore_completed_at,
            latest_complete_sequence,
            writing_present,
            newer_complete_all_unusable,
        } => {
            if last.outcome != DeviceRecordedOutcome::Promoted {
                return Err(invalid());
            }
            row.kind = Some(LastOperationKindRow::Promote);
            row.target_device_id = Some(to_device_id);
            row.from_device_id = Some(from_device_id);
            row.actor_device_id = actor_device_id;
            row.reauth_method = Some(reauth_row(method)?);
            row.transfer_path = Some(match path {
                PrimaryTransferPath::DirectTransfer => TransferPathRow::DirectTransfer,
                PrimaryTransferPath::BackupRestore => TransferPathRow::BackupRestore,
            });
            row.vault_snapshot_id = Some(vault_snapshot_id);
            row.snapshot_sequence = snapshot_sequence
                .map(i64::try_from)
                .transpose()
                .map_err(|_| invalid())?;
            row.begin_operation_id = begin_operation_id;
            row.complete_operation_id = complete_operation_id;
            row.manifest_digest = manifest_digest;
            row.restore_completed_at = restore_completed_at;
            row.latest_complete_sequence = latest_complete_sequence
                .map(i64::try_from)
                .transpose()
                .map_err(|_| invalid())?;
            row.writing_present = writing_present;
            row.newer_complete_all_unusable = newer_complete_all_unusable;
        }
        DeviceOperationFingerprint::Revoke {
            target_device_id,
            actor_device_id,
            method,
            was_primary,
        } => {
            if last.outcome != DeviceRecordedOutcome::Revoked {
                return Err(invalid());
            }
            let actor = actor_device_id.ok_or_else(invalid)?;
            if actor == target_device_id
                || was_primary != (target_device_id == last.resulting_primary_device_id)
                || (method == ReauthenticationMethod::RecoveryKey && !was_primary)
            {
                return Err(invalid());
            }
            row.kind = Some(LastOperationKindRow::Revoke);
            row.target_device_id = Some(target_device_id);
            row.actor_device_id = Some(actor);
            row.reauth_method = Some(reauth_row(method)?);
            row.was_primary = Some(was_primary);
        }
        DeviceOperationFingerprint::LegacyEnroll { .. } => return Err(invalid()),
    }
    Ok(row)
}

fn reauth_row(
    method: ReauthenticationMethod,
) -> Result<ReauthMethodRow, DeviceRegistryBundleError> {
    Ok(match method {
        ReauthenticationMethod::VaultPassword => ReauthMethodRow::VaultPassword,
        ReauthenticationMethod::BiometricCurrentSet => ReauthMethodRow::BiometricCurrentSet,
        ReauthenticationMethod::RecoveryKey => ReauthMethodRow::RecoveryKey,
        _ => return Err(DeviceRegistryBundleError::InvalidBundle),
    })
}

/// Tự kiểm bundle mới trước swap: derivation xanh với primary từ
/// record (promote đổi primary) và aggregate suy lại bằng exact
/// aggregate gốc (generation/primary/last-op/pending/devices).
fn self_check(
    next: &DeviceRegistryBundle,
    aggregate: &AccountDeviceRegistry,
    now: UnixSeconds,
) -> Result<(), DeviceRegistryBundleError> {
    let expected = ExpectedDeviceBinding {
        account_id: next.head.account_id,
        generation: aggregate.generation(),
        primary_device_id: aggregate.primary_device_id(),
    };
    let derived = derive_registry(next, &expected, now)?;
    if derived.generation() != aggregate.generation()
        || derived.primary_device_id() != aggregate.primary_device_id()
        || derived.last_operation() != aggregate.last_operation()
        || derived.pending_device() != aggregate.pending_device()
        || derived.devices() != aggregate.devices()
        || derived.last_event_at() != aggregate.last_event_at()
    {
        return Err(DeviceRegistryBundleError::InvalidBundle);
    }
    Ok(())
}

/// Derivation bundle → aggregate, fail-closed, không sửa dữ liệu.
fn derive_registry(
    bundle: &DeviceRegistryBundle,
    expected: &ExpectedDeviceBinding,
    now: UnixSeconds,
) -> Result<AccountDeviceRegistry, DeviceRegistryBundleError> {
    let head = &bundle.head;
    if !(1..=MAX_GENERATION).contains(&head.generation) {
        return Err(DeviceRegistryBundleError::InvalidBundle);
    }
    if head.account_id != expected.account_id
        || u64::try_from(head.generation).ok() != Some(expected.generation)
        || head.primary_device_id != expected.primary_device_id
    {
        return Err(DeviceRegistryBundleError::SnapshotMismatch);
    }
    // Entries: đúng tài khoản, sắp xếp tăng duy nhất theo device_id
    // (thứ tự là trách nhiệm query của adapter).
    if bundle
        .entries
        .iter()
        .any(|entry| entry.account_id != head.account_id)
        || bundle
            .entries
            .windows(2)
            .any(|pair| pair[0].device_id >= pair[1].device_id)
    {
        return Err(DeviceRegistryBundleError::InvalidBundle);
    }
    // Refs: đúng tài khoản, duy nhất pending_id/generation, trong
    // trần generation, begun_at đơn điệu theo resulting_generation.
    let mut refs: Vec<&PendingBeginRefRow> = bundle.refs.iter().collect();
    refs.sort_by_key(|begin_ref| begin_ref.resulting_generation);
    let mut pending_ids = HashSet::new();
    if refs.iter().any(|begin_ref| {
        begin_ref.account_id != head.account_id
            || !(2..=head.generation).contains(&begin_ref.resulting_generation)
            || !pending_ids.insert(begin_ref.pending_id)
    }) || refs.windows(2).any(|pair| {
        pair[0].resulting_generation >= pair[1].resulting_generation
            || pair[0].begun_at > pair[1].begun_at
    }) || i64::try_from(refs.len()).map_or(true, |count| count > head.generation - 1)
    {
        return Err(DeviceRegistryBundleError::InvalidBundle);
    }
    // Slot 10 trục NULL đúng khi refs rỗng, lệch hai chiều reject.
    let slot = if refs.is_empty() {
        if !head.pending_slot.is_empty() {
            return Err(DeviceRegistryBundleError::InvalidBundle);
        }
        None
    } else {
        Some(parse_slot(&head.pending_slot)?)
    };
    if let (Some(slot), Some(latest)) = (slot, refs.last())
        && (latest.pending_id != slot.pending_id || latest.begun_at != slot.created_at)
    {
        return Err(DeviceRegistryBundleError::InvalidBundle);
    }
    // t/E_L exact từ refs + entries.
    let (first_begin_at, legacy_enroll_count) = match refs.first() {
        None => {
            let count = u64::try_from(bundle.entries.len())
                .map_err(|_| DeviceRegistryBundleError::InvalidBundle)?;
            (None, count.saturating_sub(1))
        }
        Some(first) => {
            // Begin không thể xảy ra trước genesis: `t` trước
            // `created_at` là bundle hỏng, kể cả khi ref nằm ngoài
            // cửa sổ lịch sử 86_400s (bị lọc khỏi history) và
            // `before = 0` sẽ saturating E_L về 0. Saturating dưới
            // đây chỉ dành cho ca `t == created_at`.
            if first.begun_at < head.created_at {
                return Err(DeviceRegistryBundleError::InvalidBundle);
            }
            let before = bundle
                .entries
                .iter()
                .filter(|entry| entry.enrolled_at < first.begun_at)
                .count();
            // Begin cùng giây genesis: `before = 0` (mục genesis
            // đăng ký đúng `t`, không trước `t`) cho `E_L = 0`,
            // không phải bundle hỏng; thiết bị thừa cùng mốc vẫn
            // bị accounting domain/trục thao tác cuối chối.
            let legacy = before.saturating_sub(1);
            (
                Some(first.begun_at),
                u64::try_from(legacy).map_err(|_| DeviceRegistryBundleError::InvalidBundle)?,
            )
        }
    };
    // Lịch sử exact trong (slot.created - 86_400, slot.created],
    // không cắt ở 10: quá trần trình nguyên cho domain chối.
    let history: Vec<UnixSeconds> = match slot {
        None => Vec::new(),
        Some(slot) => {
            let floor = i128::from(slot.created_at.get()) - HISTORY_WINDOW_SECS;
            refs.iter()
                .map(|begin_ref| begin_ref.begun_at)
                .filter(|begun_at| {
                    i128::from(begun_at.get()) > floor && *begun_at <= slot.created_at
                })
                .collect()
        }
    };
    let last_operation = map_last_operation(bundle, first_begin_at)?;
    let record = AccountDeviceRegistryRecord::from_storage(
        head.account_id,
        head.primary_device_id,
        bundle
            .entries
            .iter()
            .map(|entry| DeviceEntry {
                device_id: entry.device_id,
                status: match entry.status {
                    DeviceStatusRow::Active => DeviceStatus::Active,
                    DeviceStatusRow::Revoked => DeviceStatus::Revoked,
                },
                enrolled_at: entry.enrolled_at,
                revoked_at: entry.revoked_at,
            })
            .collect(),
        expected.generation,
        head.created_at,
        head.last_event_at,
        last_operation,
        slot,
        history,
    );
    if legacy_enroll_count == 0 {
        Ok(AccountDeviceRegistry::rehydrate(record, expected, now)?)
    } else {
        Ok(AccountDeviceRegistry::rehydrate_with_legacy_provenance(
            record,
            expected,
            now,
            LegacyPendingProvenance::from_persistence_bundle(first_begin_at, legacy_enroll_count),
        )?)
    }
}

/// Parse 10 trục slot khi refs có: 8 trục bắt buộc `Some`,
/// terminal/cancelled theo ma trận trạng thái, digest hợp lệ.
fn parse_slot(row: &PendingSlotRow) -> Result<PendingDeviceEnrollment, DeviceRegistryBundleError> {
    let invalid = || DeviceRegistryBundleError::InvalidBundle;
    let status = match row.status.ok_or_else(invalid)? {
        PendingStatusRow::Pending => {
            if row.terminal_at.is_some() || row.cancelled_by_device_id.is_some() {
                return Err(invalid());
            }
            PendingDeviceStatus::Pending
        }
        PendingStatusRow::Consumed => {
            if row.terminal_at.is_none() || row.cancelled_by_device_id.is_some() {
                return Err(invalid());
            }
            PendingDeviceStatus::Consumed
        }
        PendingStatusRow::Cancelled => {
            if row.terminal_at.is_none() || row.cancelled_by_device_id.is_none() {
                return Err(invalid());
            }
            PendingDeviceStatus::Cancelled
        }
    };
    let fingerprint_digest = row.fingerprint_digest.ok_or_else(invalid)?;
    let platform_digest = row.platform_digest.ok_or_else(invalid)?;
    if row.digest_version != Some(i64::from(PendingDeviceBinding::SUPPORTED_DIGEST_VERSION))
        || fingerprint_digest == [0; 32]
        || platform_digest == [0; 32]
    {
        return Err(invalid());
    }
    Ok(PendingDeviceEnrollment {
        pending_id: row.pending_id.ok_or_else(invalid)?,
        candidate_device_id: row.candidate_device_id.ok_or_else(invalid)?,
        binding: PendingDeviceBinding {
            fingerprint_digest,
            platform_digest,
            digest_version: PendingDeviceBinding::SUPPORTED_DIGEST_VERSION,
        },
        status,
        created_at: row.created_at.ok_or_else(invalid)?,
        expires_at: row.expires_at.ok_or_else(invalid)?,
        terminal_at: row.terminal_at,
        cancelled_by_device_id: row.cancelled_by_device_id,
        cancelled_by_account_lock_operation_id: None,
    })
}

/// Map 24 trục thao tác cuối → fingerprint domain, kiểm ma trận
/// slice 0032 exact (grandfather/legacy/full-axis theo nhánh);
/// trục partial/thừa/sai bound bất kỳ nhánh nào là
/// `InvalidBundle`, grandfather thường thiếu trục là
/// `UnsupportedLastOperationAxes` (không bịa/hạ cấp), đủ trục
/// dựng exact từ đầu sổ không suy từ slot.
fn map_last_operation(
    bundle: &DeviceRegistryBundle,
    first_begin_at: Option<UnixSeconds>,
) -> Result<Option<DeviceLastOperation>, DeviceRegistryBundleError> {
    let row = bundle.head.last_operation;
    let invalid = || DeviceRegistryBundleError::InvalidBundle;
    let Some(kind) = row.kind else {
        if row.is_empty() {
            return Ok(None);
        }
        return Err(invalid());
    };
    let id = row.id.ok_or_else(invalid)?;
    let recorded_at = row.recorded_at.ok_or_else(invalid)?;
    let resulting_primary = row.resulting_primary_device_id.ok_or_else(invalid)?;
    let target = row.target_device_id.ok_or_else(invalid)?;
    // Trạng thái trục enroll: đủ 4 trục hợp lệ, cả 4 NULL, hay
    // partial/sai bound (digest 0, version lạ) là InvalidBundle.
    let enroll_axes_full = match (
        row.pending_id,
        row.pending_fingerprint_digest,
        row.pending_platform_digest,
        row.pending_digest_version,
    ) {
        (None, None, None, None) => false,
        (Some(_), Some(fingerprint), Some(platform), Some(version)) => {
            if fingerprint == [0; 32]
                || platform == [0; 32]
                || version != i64::from(PendingDeviceBinding::SUPPORTED_DIGEST_VERSION)
            {
                return Err(invalid());
            }
            true
        }
        _ => return Err(invalid()),
    };
    // Trạng thái trục promote: đủ 8 trục, cả 8 NULL, hay partial
    // là InvalidBundle; bound sequence/manifest kiểm ở nhánh
    // backup-restore đầy đủ.
    let promote_axes_full = match (
        row.snapshot_sequence,
        row.begin_operation_id,
        row.complete_operation_id,
        row.manifest_digest,
        row.restore_completed_at,
        row.latest_complete_sequence,
        row.writing_present,
        row.newer_complete_all_unusable,
    ) {
        (None, None, None, None, None, None, None, None) => false,
        (Some(_), Some(_), Some(_), Some(_), Some(_), Some(_), Some(_), Some(_)) => true,
        _ => return Err(invalid()),
    };
    let fingerprint = match kind {
        LastOperationKindRow::Enroll => {
            let method_row = row.enrollment_method.ok_or_else(invalid)?;
            if row.from_device_id.is_some()
                || row.transfer_path.is_some()
                || row.was_primary.is_some()
                || row.vault_snapshot_id.is_some()
                || promote_axes_full
                || !row.promote_axes_all_null()
                || target == resulting_primary
            {
                return Err(invalid());
            }
            let method = match method_row {
                EnrollmentMethodRow::TrustedDeviceApproval => {
                    if row.actor_device_id.is_none() || row.actor_device_id == Some(target) {
                        return Err(invalid());
                    }
                    EnrollmentMethod::PrimaryDeviceApproval
                }
                EnrollmentMethodRow::RecoveryKey => {
                    if row.actor_device_id.is_some() {
                        return Err(invalid());
                    }
                    EnrollmentMethod::RecoveryKey
                }
            };
            let candidate = bundle
                .entries
                .iter()
                .find(|entry| entry.device_id == target)
                .ok_or_else(invalid)?;
            let legacy = first_begin_at.is_none_or(|t| candidate.enrolled_at < t);
            if legacy {
                // Legacy-provable: đủ trục hay reauth là nâng cấp
                // không chứng minh được, chối InvalidBundle.
                if enroll_axes_full || row.reauth_method.is_some() {
                    return Err(invalid());
                }
                DeviceOperationFingerprint::LegacyEnroll {
                    candidate_device_id: target,
                    method,
                    approver_device_id: row.actor_device_id,
                }
            } else if !enroll_axes_full {
                // Grandfather thường: reauth phải NULL đúng ma
                // trận; thiếu trục fingerprint nên unsupported,
                // không hạ cấp LegacyEnroll, không suy từ slot.
                if row.reauth_method.is_some() {
                    return Err(invalid());
                }
                return Err(DeviceRegistryBundleError::UnsupportedLastOperationAxes);
            } else {
                let reauth_method = match (method_row, row.reauth_method) {
                    (
                        EnrollmentMethodRow::TrustedDeviceApproval,
                        Some(
                            reauth @ (ReauthMethodRow::VaultPassword
                            | ReauthMethodRow::BiometricCurrentSet),
                        ),
                    ) => Some(map_reauth(reauth)),
                    (EnrollmentMethodRow::RecoveryKey, None) => None,
                    _ => return Err(invalid()),
                };
                let pending_id = row.pending_id.ok_or_else(invalid)?;
                // Begin ref của trục phải tồn tại và mốc ghi nằm
                // trong cửa sổ nửa mở [begun, begun + 900).
                let begin_ref = bundle
                    .refs
                    .iter()
                    .find(|begin_ref| begin_ref.pending_id == pending_id)
                    .ok_or_else(invalid)?;
                let elapsed = i128::from(recorded_at.get()) - i128::from(begin_ref.begun_at.get());
                if !(0..900).contains(&elapsed) {
                    return Err(invalid());
                }
                DeviceOperationFingerprint::Enroll {
                    candidate_device_id: target,
                    pending_id,
                    binding: PendingDeviceBinding {
                        fingerprint_digest: row.pending_fingerprint_digest.ok_or_else(invalid)?,
                        platform_digest: row.pending_platform_digest.ok_or_else(invalid)?,
                        digest_version: PendingDeviceBinding::SUPPORTED_DIGEST_VERSION,
                    },
                    method,
                    approver_device_id: row.actor_device_id,
                    reauth_method,
                }
            }
        }
        LastOperationKindRow::Revoke => {
            let actor = row.actor_device_id.ok_or_else(invalid)?;
            let reauth = row.reauth_method.ok_or_else(invalid)?;
            let was_primary = row.was_primary.ok_or_else(invalid)?;
            if row.from_device_id.is_some()
                || row.enrollment_method.is_some()
                || row.transfer_path.is_some()
                || row.vault_snapshot_id.is_some()
                || enroll_axes_full
                || !row.enroll_axes_all_null()
                || promote_axes_full
                || !row.promote_axes_all_null()
                || actor == target
                || was_primary != (target == resulting_primary)
                || (reauth == ReauthMethodRow::RecoveryKey
                    && !(was_primary && target == resulting_primary))
            {
                return Err(invalid());
            }
            DeviceOperationFingerprint::Revoke {
                target_device_id: target,
                actor_device_id: Some(actor),
                method: map_reauth(reauth),
                was_primary,
            }
        }
        LastOperationKindRow::Promote => {
            let from = row.from_device_id.ok_or_else(invalid)?;
            let transfer = row.transfer_path.ok_or_else(invalid)?;
            let snapshot_id = row.vault_snapshot_id.ok_or_else(invalid)?;
            let reauth = row.reauth_method.ok_or_else(invalid)?;
            if row.enrollment_method.is_some()
                || row.was_primary.is_some()
                || enroll_axes_full
                || !row.enroll_axes_all_null()
                || from == target
                || target != resulting_primary
            {
                return Err(invalid());
            }
            match transfer {
                TransferPathRow::DirectTransfer => {
                    if row.actor_device_id != Some(from)
                        || reauth == ReauthMethodRow::RecoveryKey
                        || promote_axes_full
                        || !row.promote_axes_all_null()
                    {
                        return Err(invalid());
                    }
                    DeviceOperationFingerprint::Promote {
                        from_device_id: from,
                        to_device_id: target,
                        path: PrimaryTransferPath::DirectTransfer,
                        vault_snapshot_id: snapshot_id,
                        actor_device_id: row.actor_device_id,
                        method: map_reauth(reauth),
                        snapshot_sequence: None,
                        begin_operation_id: None,
                        complete_operation_id: None,
                        manifest_digest: None,
                        restore_completed_at: None,
                        latest_complete_sequence: None,
                        writing_present: None,
                        newer_complete_all_unusable: None,
                    }
                }
                TransferPathRow::BackupRestore => {
                    if row.actor_device_id.is_some() {
                        return Err(invalid());
                    }
                    if !promote_axes_full {
                        // Grandfather backup: chỉ khóa khôi phục
                        // là unsupported; vault/biometric kèm trục
                        // NULL là partial shape InvalidBundle.
                        if reauth != ReauthMethodRow::RecoveryKey {
                            return Err(invalid());
                        }
                        return Err(DeviceRegistryBundleError::UnsupportedLastOperationAxes);
                    }
                    if reauth == ReauthMethodRow::BiometricCurrentSet {
                        return Err(invalid());
                    }
                    let sequence = row.snapshot_sequence.ok_or_else(invalid)?;
                    let latest = row.latest_complete_sequence.ok_or_else(invalid)?;
                    let begin_operation = row.begin_operation_id.ok_or_else(invalid)?;
                    let complete_operation = row.complete_operation_id.ok_or_else(invalid)?;
                    let manifest_digest = row.manifest_digest.ok_or_else(invalid)?;
                    let restore_completed_at = row.restore_completed_at.ok_or_else(invalid)?;
                    let writing_present = row.writing_present.ok_or_else(invalid)?;
                    let newer_unusable = row.newer_complete_all_unusable.ok_or_else(invalid)?;
                    let restore_elapsed =
                        i128::from(recorded_at.get()) - i128::from(restore_completed_at.get());
                    if !(1..=1_000_000_000).contains(&sequence)
                        || !(1..=1_000_000_000).contains(&latest)
                        || manifest_digest == [0; 32]
                        || writing_present
                        || latest < sequence
                        || (sequence != latest && !newer_unusable)
                        || begin_operation == complete_operation
                        || begin_operation.as_uuid() == id.as_uuid()
                        || complete_operation.as_uuid() == id.as_uuid()
                        || !(0..2_592_000).contains(&restore_elapsed)
                    {
                        return Err(invalid());
                    }
                    DeviceOperationFingerprint::Promote {
                        from_device_id: from,
                        to_device_id: target,
                        path: PrimaryTransferPath::BackupRestore,
                        vault_snapshot_id: snapshot_id,
                        actor_device_id: None,
                        method: map_reauth(reauth),
                        snapshot_sequence: Some(u64::try_from(sequence).map_err(|_| invalid())?),
                        begin_operation_id: Some(begin_operation),
                        complete_operation_id: Some(complete_operation),
                        manifest_digest: Some(manifest_digest),
                        restore_completed_at: Some(restore_completed_at),
                        latest_complete_sequence: Some(
                            u64::try_from(latest).map_err(|_| invalid())?,
                        ),
                        writing_present: Some(writing_present),
                        newer_complete_all_unusable: Some(newer_unusable),
                    }
                }
            }
        }
    };
    Ok(Some(DeviceLastOperation {
        id,
        fingerprint,
        outcome: match kind {
            LastOperationKindRow::Enroll => DeviceRecordedOutcome::Enrolled,
            LastOperationKindRow::Revoke => DeviceRecordedOutcome::Revoked,
            LastOperationKindRow::Promote => DeviceRecordedOutcome::Promoted,
        },
        recorded_at,
        resulting_primary_device_id: resulting_primary,
    }))
}

const fn map_reauth(row: ReauthMethodRow) -> ReauthenticationMethod {
    match row {
        ReauthMethodRow::VaultPassword => ReauthenticationMethod::VaultPassword,
        ReauthMethodRow::BiometricCurrentSet => ReauthenticationMethod::BiometricCurrentSet,
        ReauthMethodRow::RecoveryKey => ReauthenticationMethod::RecoveryKey,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{AccountCreationPolicy, RecoverySetup};
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::device_registry::{
        DeviceRegistryEffect, PendingDeviceCanceller, VerifiedBackupRestorePromotionAssertion,
        VerifiedPrimaryDeviceApprovalAssertion, VerifiedRecoveryKeyEnrollmentAssertion,
        VerifiedVaultReceiptAssertion,
    };
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::{
        AccountCreationOperationId, EmailIdentityId, SensitiveOperationId, VaultTransferId,
        VaultTransferOperationId,
    };
    use duovault_domain::lease::AccountState;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, OperationIntentFingerprint,
    };
    use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
    use duovault_domain::sensitive_action::DeviceTrustState;
    use duovault_domain::sensitive_action::{
        AccountRestriction, SensitiveAction, SensitiveActionContext, SensitiveActionPolicy,
        SensitiveGrantBinding, SessionAuthentication, VerifiedReauthentication,
        authorize_sensitive_action,
    };
    use duovault_domain::vault_backup::VaultBackupPolicy;
    use duovault_domain::vault_transfer::{
        OtherActiveVaultTransfer, VaultTransfer, VaultTransferChannel, VaultTransferPolicy,
        VaultTransferSnapshot, VerifiedVaultPairingAssertion,
        VerifiedVaultReceiptIntegrityAssertion,
    };
    use std::sync::Arc;
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    #[derive(Clone, Copy)]
    struct Fx {
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
        third: DeviceId,
        operation: AccountCreationOperationId,
        email: EmailIdentityId,
        backup_operation: VaultBackupOperationId,
    }

    fn fx() -> Fx {
        Fx {
            account: AccountId::new(),
            primary: DeviceId::new(),
            secondary: DeviceId::new(),
            third: DeviceId::new(),
            operation: AccountCreationOperationId::new(),
            email: EmailIdentityId::new(),
            backup_operation: VaultBackupOperationId::new(),
        }
    }

    /// Yêu cầu + hai khẳng định genesis hợp lệ exact cho `f`,
    /// thiết bị đầu `device`, mốc `now_offset` (cửa sổ khẳng định
    /// bao quanh mốc). Mỗi lời gọi dựng khẳng định tươi.
    fn genesis_args(
        f: &Fx,
        device: DeviceId,
        now_offset: i64,
    ) -> (
        AccountCreationRequest,
        VerifiedAccountEmailOtpAssertion,
        VerifiedVaultGenesisAssertion,
    ) {
        genesis_args_with(f, device, now_offset, EmailIdentityAvailability::Available)
    }

    fn genesis_args_with(
        f: &Fx,
        device: DeviceId,
        now_offset: i64,
        availability: EmailIdentityAvailability,
    ) -> (
        AccountCreationRequest,
        VerifiedAccountEmailOtpAssertion,
        VerifiedVaultGenesisAssertion,
    ) {
        let request = AccountCreationRequest {
            operation_id: f.operation,
            account_id: f.account,
            email_identity: f.email,
            device_id: device,
            backup_operation_id: f.backup_operation,
            availability,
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
            now: at(now_offset),
        };
        let otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
            f.account,
            f.operation,
            f.email,
            at(now_offset - 60),
            at(now_offset + 240),
        );
        let vault = VerifiedVaultGenesisAssertion::from_server_verification(
            f.account,
            f.operation,
            device,
            RecoverySetup::File,
            at(now_offset - 60),
            at(now_offset + 240),
        );
        (request, otp, vault)
    }

    /// Phiên tươi cho một lần gọi store trong test bundle cũ:
    /// register một phiên mới bind đúng (account, device) với
    /// cửa sổ rộng rồi trả định danh. Lỗi register bị bỏ qua có
    /// chủ đích (tài khoản chưa genesis/thiết bị đã `Revoked`):
    /// phiên chưa register sẽ bị store chối generic như hành vi
    /// test cũ kỳ vọng. Hành vi phiên ổn định qua nhiều thao
    /// tác được khóa ở test endpoint/session riêng.
    fn test_session(
        store: &DeviceRegistryBundleStore,
        account: AccountId,
        device: DeviceId,
    ) -> AuthSessionId {
        // Phiên ổn định theo (account, device) để grant fixture
        // bind đúng phiên trình diện (store enforce bind). Register
        // lại cùng phiên bị chối SessionIdAlreadyUsed và bị bỏ qua;
        // tài khoản chưa genesis/thiết bị Revoked thì phiên chưa
        // register, store chối generic như kỳ vọng cũ.
        let session_id = fixture_session_id(account, device);
        let _ = store.register_session(
            account,
            device,
            session_id,
            at(-1_000_000),
            at(1_000_000_000),
        );
        session_id
    }

    thread_local! {
        static FIXTURE_SESSIONS: std::cell::RefCell<
            std::collections::HashMap<(AccountId, DeviceId), AuthSessionId>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }

    fn fixture_session_id(account: AccountId, device: DeviceId) -> AuthSessionId {
        FIXTURE_SESSIONS.with(|sessions| {
            *sessions
                .borrow_mut()
                .entry((account, device))
                .or_insert_with(|| AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap())
        })
    }

    /// Đăng nhập lại: phiên tươi thay phiên ổn định đã bị thu
    /// hồi (cancel ứng viên/revoke máy đích), register ngay và
    /// thành phiên ổn định mới cho grant fixture bind theo.
    fn fresh_test_session(
        store: &DeviceRegistryBundleStore,
        account: AccountId,
        device: DeviceId,
    ) -> AuthSessionId {
        let session_id = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        FIXTURE_SESSIONS.with(|sessions| {
            sessions.borrow_mut().insert((account, device), session_id);
        });
        let _ = store.register_session(
            account,
            device,
            session_id,
            at(-1_000_000),
            at(1_000_000_000),
        );
        session_id
    }

    pub(super) fn seed_authority(bundle: &DeviceRegistryBundle) -> AccountAuthority {
        let f = Fx {
            account: bundle.head.account_id,
            primary: bundle.head.primary_device_id,
            ..fx()
        };
        let (request, otp, vault) = genesis_args(&f, f.primary, 0);
        let parts = plan_account_creation(request, otp, vault)
            .unwrap()
            .into_parts();
        AccountAuthority::new(
            parts.email_change,
            parts.account_closure,
            parts.account_lock,
        )
    }

    fn genesis_ok(store: &DeviceRegistryBundleStore, f: &Fx) -> GenesisRegistryOutcome {
        let (request, otp, vault) = genesis_args(f, f.primary, 0);
        store.create_genesis_registry(request, otp, vault).unwrap()
    }

    fn genesis_err(
        store: &DeviceRegistryBundleStore,
        f: &Fx,
        device: DeviceId,
        now_offset: i64,
    ) -> GenesisRegistryError {
        let (request, otp, vault) = genesis_args(f, device, now_offset);
        store
            .create_genesis_registry(request, otp, vault)
            .unwrap_err()
    }

    fn new_store() -> DeviceRegistryBundleStore {
        DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap()
    }

    fn entry(f: &Fx, device_id: DeviceId, enrolled_offset: i64) -> DeviceEntryRow {
        DeviceEntryRow {
            account_id: f.account,
            device_id,
            status: DeviceStatusRow::Active,
            enrolled_at: at(enrolled_offset),
            revoked_at: None,
        }
    }

    fn sorted_entries(mut entries: Vec<DeviceEntryRow>) -> Vec<DeviceEntryRow> {
        entries.sort_by_key(|entry| entry.device_id);
        entries
    }

    fn head(f: &Fx, generation: i64, last_event_offset: i64) -> DeviceRegistryHeadRow {
        DeviceRegistryHeadRow {
            account_id: f.account,
            primary_device_id: f.primary,
            generation,
            created_at: at(0),
            last_event_at: at(last_event_offset),
            last_operation: LastOperationRow::empty(),
            pending_slot: PendingSlotRow::empty(),
        }
    }

    fn enroll_op(
        candidate: DeviceId,
        actor: Option<DeviceId>,
        method: EnrollmentMethodRow,
        recorded_offset: i64,
        resulting_primary: DeviceId,
    ) -> LastOperationRow {
        LastOperationRow {
            id: Some(DeviceOperationId::new()),
            kind: Some(LastOperationKindRow::Enroll),
            recorded_at: Some(at(recorded_offset)),
            resulting_primary_device_id: Some(resulting_primary),
            target_device_id: Some(candidate),
            actor_device_id: actor,
            enrollment_method: Some(method),
            ..LastOperationRow::empty()
        }
    }

    /// Đầu sổ legacy hai máy chưa từng begin, generation 2.
    fn legacy_two_bundle(f: &Fx) -> DeviceRegistryBundle {
        let mut head = head(f, 2, 100);
        head.last_operation = enroll_op(
            f.secondary,
            Some(f.primary),
            EnrollmentMethodRow::TrustedDeviceApproval,
            100,
            f.primary,
        );
        DeviceRegistryBundle {
            head,
            entries: sorted_entries(vec![entry(f, f.primary, 0), entry(f, f.secondary, 100)]),
            refs: Vec::new(),
        }
    }

    fn expected(f: &Fx, generation: u64) -> ExpectedDeviceBinding {
        ExpectedDeviceBinding {
            account_id: f.account,
            generation,
            primary_device_id: f.primary,
        }
    }

    fn binding() -> PendingDeviceBinding {
        PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [9; 32],
            digest_version: 1,
        }
    }

    fn slot_row(
        pending_id: PendingDeviceEnrollmentId,
        candidate: DeviceId,
        status: PendingStatusRow,
        created_offset: i64,
        terminal_offset: Option<i64>,
        cancelled_by: Option<DeviceId>,
    ) -> PendingSlotRow {
        PendingSlotRow {
            pending_id: Some(pending_id),
            candidate_device_id: Some(candidate),
            fingerprint_digest: Some([7; 32]),
            platform_digest: Some([9; 32]),
            digest_version: Some(1),
            status: Some(status),
            created_at: Some(at(created_offset)),
            expires_at: Some(at(created_offset + 900)),
            terminal_at: terminal_offset.map(at),
            cancelled_by_device_id: cancelled_by,
        }
    }

    fn begin_ref(
        f: &Fx,
        pending_id: PendingDeviceEnrollmentId,
        begun_offset: i64,
        resulting_generation: i64,
    ) -> PendingBeginRefRow {
        PendingBeginRefRow {
            account_id: f.account,
            pending_id,
            begun_at: at(begun_offset),
            resulting_generation,
        }
    }

    fn snapshot(f: &Fx) -> DeviceRegistrySnapshot {
        DeviceRegistrySnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: f.primary,
        }
    }

    fn assertion(
        f: &Fx,
        pending_id: PendingDeviceEnrollmentId,
        candidate: DeviceId,
        now_offset: i64,
    ) -> VerifiedPendingDeviceRequestAssertion {
        assertion_observed(f, pending_id, candidate, now_offset - 10, now_offset + 100)
    }

    /// Như [`assertion`] nhưng mốc quan sát tường minh: begin
    /// cùng giây genesis đòi `observed_at >= last_event_at` nên
    /// cửa sổ phải bắt đầu đúng at(0), không lùi 10 giây.
    fn assertion_observed(
        f: &Fx,
        pending_id: PendingDeviceEnrollmentId,
        candidate: DeviceId,
        observed_offset: i64,
        valid_until_offset: i64,
    ) -> VerifiedPendingDeviceRequestAssertion {
        VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
            f.account,
            pending_id,
            candidate,
            binding(),
            at(observed_offset),
            at(valid_until_offset),
            fixture_session_id(f.account, candidate).session_binding(),
        )
    }

    /// Binding kỳ vọng server tính cho fixture grant [1]/[2]/[3]
    /// (mô phỏng orchestrator tính độc lập, không chép từ grant).
    fn expected_grant_binding() -> ServerExpectedGrantBinding {
        ServerExpectedGrantBinding::from_server_computation(SensitiveGrantBinding {
            param_digest: [1; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        })
    }

    fn policy() -> DeviceRegistryPolicy {
        DeviceRegistryPolicy {
            max_assertion_window_secs: 300,
        }
    }

    #[test]
    fn legacy_never_begun_two_and_three_devices_derive_provenance() {
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let aggregate = store
            .load_registry(f.account, &expected(&f, 2), at(100))
            .unwrap();
        assert_eq!(
            aggregate.legacy_pending_provenance(),
            Some(LegacyPendingProvenance::from_persistence_bundle(None, 1))
        );

        // Ba máy legacy: E_L = 2, thao tác cuối là enroll máy thứ ba.
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.generation = 3;
        bundle.head.last_event_at = at(200);
        bundle.head.last_operation = enroll_op(
            f.third,
            Some(f.primary),
            EnrollmentMethodRow::TrustedDeviceApproval,
            200,
            f.primary,
        );
        bundle.entries = sorted_entries(vec![
            entry(&f, f.primary, 0),
            entry(&f, f.secondary, 100),
            entry(&f, f.third, 200),
        ]);
        store.seed_bundle(bundle).unwrap();
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(200))
            .unwrap();
        assert_eq!(
            aggregate.legacy_pending_provenance(),
            Some(LegacyPendingProvenance::from_persistence_bundle(None, 2))
        );
    }

    #[test]
    fn first_begin_on_legacy_is_atomic_and_reloads_with_provenance() {
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let pending_id = PendingDeviceEnrollmentId::new();
        let outcome = store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                2,
                &snapshot(&f),
                assertion(&f, pending_id, f.third, 200),
                policy(),
                at(200),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(200))
            .unwrap();
        assert_eq!(
            aggregate.legacy_pending_provenance(),
            Some(LegacyPendingProvenance::from_persistence_bundle(
                Some(at(200)),
                1
            ))
        );
        assert_eq!(aggregate.pending_begin_history(), &[at(200)]);
        assert_eq!(aggregate.last_event_at(), at(200));

        // Exact-retry: AlreadyPending, không ref/generation mới.
        let outcome = store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                3,
                &snapshot(&f),
                assertion(&f, pending_id, f.third, 300),
                policy(),
                at(300),
            )
            .unwrap();
        assert!(matches!(outcome, PendingDeviceOutcome::AlreadyPending));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
    }

    #[test]
    fn first_begin_at_last_event_is_domain_error_and_bundle_unchanged() {
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let error = store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                2,
                &snapshot(&f),
                assertion(&f, PendingDeviceEnrollmentId::new(), f.third, 100),
                policy(),
                at(100),
            )
            .unwrap_err();
        assert!(matches!(error, DeviceRegistryBundleError::Domain(_)));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );
    }

    #[test]
    fn cas_conflict_and_seed_overwrite_fail_closed() {
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        assert_eq!(
            store.seed_bundle(legacy_two_bundle(&f)).unwrap_err(),
            DeviceRegistryBundleError::AlreadySeeded
        );
        let error = store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                99,
                &snapshot(&f),
                assertion(&f, PendingDeviceEnrollmentId::new(), f.third, 200),
                policy(),
                at(200),
            )
            .unwrap_err();
        assert_eq!(error, DeviceRegistryBundleError::CasConflict);
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );
    }

    #[test]
    fn slot_refs_mismatch_both_directions_rejected() {
        // Slot có trục nhưng refs rỗng.
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.pending_slot = slot_row(
            PendingDeviceEnrollmentId::new(),
            f.third,
            PendingStatusRow::Pending,
            200,
            None,
            None,
        );
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 2), at(200))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );

        // Refs có nhưng slot NULL.
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle
            .refs
            .push(begin_ref(&f, PendingDeviceEnrollmentId::new(), 200, 2));
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 2), at(200))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
    }

    #[test]
    fn structural_fail_closed_cases() {
        // generation ngoài CHECK DB.
        for generation in [0, -1, MAX_GENERATION + 1] {
            let f = fx();
            let store = new_store();
            let mut bundle = legacy_two_bundle(&f);
            bundle.head.generation = generation;
            store.seed_bundle(bundle).unwrap();
            assert_eq!(
                store
                    .load_registry(f.account, &expected(&f, 2), at(100))
                    .unwrap_err(),
                DeviceRegistryBundleError::InvalidBundle
            );
        }
        // Lệch expected generation/primary.
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 3), at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::SnapshotMismatch
        );
        let mut wrong_primary = expected(&f, 2);
        wrong_primary.primary_device_id = f.secondary;
        assert_eq!(
            store
                .load_registry(f.account, &wrong_primary, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::SnapshotMismatch
        );
        // Trùng entry.
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.entries.push(entry(&f, f.secondary, 100));
        bundle.entries = sorted_entries(bundle.entries);
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 2), at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        // kind None kèm trục thừa.
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.last_operation = LastOperationRow {
            was_primary: Some(true),
            ..LastOperationRow::empty()
        };
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 2), at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
    }

    /// Sổ thường E_L = 0: genesis + begin pending, chưa enroll.
    fn plain_pending_bundle(f: &Fx) -> (DeviceRegistryBundle, PendingDeviceEnrollmentId) {
        let pending_id = PendingDeviceEnrollmentId::new();
        let mut head = head(f, 2, 100);
        head.pending_slot = slot_row(
            pending_id,
            f.secondary,
            PendingStatusRow::Pending,
            100,
            None,
            None,
        );
        (
            DeviceRegistryBundle {
                head,
                entries: vec![entry(f, f.primary, 0)],
                refs: vec![begin_ref(f, pending_id, 100, 2)],
            },
            pending_id,
        )
    }

    #[test]
    fn plain_bundle_has_no_provenance_and_slot_matrix_enforced() {
        let f = fx();
        let store = new_store();
        let (bundle, _) = plain_pending_bundle(&f);
        store.seed_bundle(bundle).unwrap();
        let aggregate = store
            .load_registry(f.account, &expected(&f, 2), at(100))
            .unwrap();
        assert_eq!(aggregate.legacy_pending_provenance(), None);

        // Pending kèm terminal_at: ma trận sai.
        let f = fx();
        let store = new_store();
        let (mut bundle, _) = plain_pending_bundle(&f);
        bundle.head.pending_slot.terminal_at = Some(at(150));
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 2), at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );

        // Digest 0 / version lạ.
        for mutate in [
            (|b: &mut DeviceRegistryBundle| b.head.pending_slot.fingerprint_digest = Some([0; 32]))
                as fn(&mut DeviceRegistryBundle),
            |b: &mut DeviceRegistryBundle| b.head.pending_slot.digest_version = Some(2),
            |b: &mut DeviceRegistryBundle| b.head.pending_slot.candidate_device_id = None,
        ] {
            let f = fx();
            let store = new_store();
            let (mut bundle, _) = plain_pending_bundle(&f);
            mutate(&mut bundle);
            store.seed_bundle(bundle).unwrap();
            assert_eq!(
                store
                    .load_registry(f.account, &expected(&f, 2), at(100))
                    .unwrap_err(),
                DeviceRegistryBundleError::InvalidBundle
            );
        }

        // Ref mới nhất lệch slot.
        let f = fx();
        let store = new_store();
        let (mut bundle, _) = plain_pending_bundle(&f);
        bundle.refs[0].pending_id = PendingDeviceEnrollmentId::new();
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 2), at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
    }

    #[test]
    fn genesis_and_first_begin_same_second_loads_gen2() {
        // Genesis tại at(0) rồi begin ngay cùng giây: mục genesis
        // đăng ký đúng t (không trước t) nên E_L = max(0, 0 - 1)
        // = 0, derivation bundle mới trong begin và load lại đều
        // xanh, không provenance legacy.
        let f = fx();
        let store = new_store();
        assert_eq!(genesis_ok(&store, &f).generation(), 1);
        let pending_id = PendingDeviceEnrollmentId::new();
        let outcome = store
            .begin_pending_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                1,
                &snapshot(&f),
                assertion_observed(&f, pending_id, f.secondary, 0, 100),
                policy(),
                at(0),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, 2), at(0))
            .unwrap();
        assert_eq!(aggregate.legacy_pending_provenance(), None);
        assert_eq!(aggregate.pending_begin_history(), &[at(0)]);
        assert_eq!(aggregate.last_event_at(), at(0));
        assert_eq!(aggregate.devices().len(), 1);
        assert_eq!(
            aggregate
                .pending_device()
                .map(|slot| slot.candidate_device_id),
            Some(f.secondary)
        );
    }

    #[test]
    fn begin_and_enroll_same_second_as_genesis_derives() {
        // Genesis + begin + enroll trọn trong cùng giây at(0):
        // cả hai mục đăng ký đúng t nên E_L = 0, last-op enroll đủ
        // trục thường (không hạ LegacyEnroll), load lại xanh.
        let f = fx();
        let store = new_store();
        assert_eq!(genesis_ok(&store, &f).generation(), 1);
        let pending_id = PendingDeviceEnrollmentId::new();
        let outcome = store
            .begin_pending_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                1,
                &snapshot(&f),
                assertion_observed(&f, pending_id, f.secondary, 0, 100),
                policy(),
                at(0),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        let operation = DeviceOperationId::new();
        let outcome = store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                operation,
                f.secondary,
                &snapshot(&f),
                trusted_evidence_observed(&f, operation, f.secondary, pending_id, 0, 0),
                policy(),
                at(0),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(0))
            .unwrap();
        assert_eq!(aggregate.legacy_pending_provenance(), None);
        assert_eq!(aggregate.pending_begin_history(), &[at(0)]);
        assert_eq!(aggregate.last_event_at(), at(0));
        assert_eq!(aggregate.devices().len(), 2);
        assert!(
            aggregate
                .devices()
                .iter()
                .all(|entry| entry.enrolled_at == at(0))
        );
    }

    #[test]
    fn forged_extra_device_at_created_at_without_accounting_rejected() {
        // Âm tính: t == created_at và thiết bị thừa đăng ký đúng
        // created_at không được E_L saturating hợp thức hoá.
        // (a) Không last-op accounting nào cho thiết bị thừa:
        // accounting domain chối InvalidRecord.
        let f = fx();
        let store = new_store();
        let pending_id = PendingDeviceEnrollmentId::new();
        let mut head_row = head(&f, 2, 0);
        head_row.pending_slot = slot_row(
            pending_id,
            f.third,
            PendingStatusRow::Pending,
            0,
            None,
            None,
        );
        store
            .seed_bundle(DeviceRegistryBundle {
                head: head_row,
                entries: sorted_entries(vec![entry(&f, f.primary, 0), entry(&f, f.secondary, 0)]),
                refs: vec![begin_ref(&f, pending_id, 0, 2)],
            })
            .unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 2), at(0))
                .unwrap_err(),
            DeviceRegistryBundleError::Domain(DeviceRegistryError::InvalidRecord)
        );

        // (b) Last-op enroll đủ trục nhưng pending_id trên trục
        // không có begin ref accounting tương ứng: InvalidBundle.
        let f = fx();
        let store = new_store();
        let pending_id = PendingDeviceEnrollmentId::new();
        let mut head_row = head(&f, 3, 0);
        head_row.last_operation = enroll_op(
            f.secondary,
            Some(f.primary),
            EnrollmentMethodRow::TrustedDeviceApproval,
            0,
            f.primary,
        );
        head_row.last_operation.pending_id = Some(PendingDeviceEnrollmentId::new());
        head_row.last_operation.pending_fingerprint_digest = Some([7; 32]);
        head_row.last_operation.pending_platform_digest = Some([9; 32]);
        head_row.last_operation.pending_digest_version = Some(1);
        head_row.last_operation.reauth_method = Some(ReauthMethodRow::VaultPassword);
        head_row.pending_slot = slot_row(
            pending_id,
            f.secondary,
            PendingStatusRow::Consumed,
            0,
            Some(0),
            None,
        );
        store
            .seed_bundle(DeviceRegistryBundle {
                head: head_row,
                entries: sorted_entries(vec![entry(&f, f.primary, 0), entry(&f, f.secondary, 0)]),
                refs: vec![begin_ref(&f, pending_id, 0, 2)],
            })
            .unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 3), at(0))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
    }

    #[test]
    fn first_begin_ref_before_created_at_outside_history_window_rejected() {
        // Âm tính: ref đầu tiên trước `created_at` (at(0)) và
        // ngoài cửa sổ lịch sử 86_400s nên bị lọc khỏi history,
        // đồng thời `before = 0` làm E_L saturating về 0 — cả hai
        // không được hợp thức hoá bundle: begin không thể xảy ra
        // trước genesis. Saturating chỉ dành cho t == created_at.
        let f = fx();
        let store = new_store();
        let pending_id = PendingDeviceEnrollmentId::new();
        let mut head_row = head(&f, 4, 0);
        head_row.pending_slot = slot_row(
            pending_id,
            f.secondary,
            PendingStatusRow::Pending,
            0,
            None,
            None,
        );
        store
            .seed_bundle(DeviceRegistryBundle {
                head: head_row,
                entries: vec![entry(&f, f.primary, 0)],
                refs: vec![
                    begin_ref(&f, PendingDeviceEnrollmentId::new(), -100_000, 2),
                    begin_ref(&f, PendingDeviceEnrollmentId::new(), 0, 3),
                    begin_ref(&f, pending_id, 0, 4),
                ],
            })
            .unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 4), at(0))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
    }

    /// Enroll thường khóa khôi phục, slot consumed còn nguyên.
    fn recovery_enroll_bundle(f: &Fx) -> DeviceRegistryBundle {
        let pending_id = PendingDeviceEnrollmentId::new();
        let mut head = head(f, 3, 200);
        head.last_operation = enroll_op(
            f.secondary,
            None,
            EnrollmentMethodRow::RecoveryKey,
            200,
            f.primary,
        );
        head.pending_slot = slot_row(
            pending_id,
            f.secondary,
            PendingStatusRow::Consumed,
            100,
            Some(200),
            None,
        );
        DeviceRegistryBundle {
            head,
            entries: sorted_entries(vec![entry(f, f.primary, 0), entry(f, f.secondary, 200)]),
            refs: vec![begin_ref(f, pending_id, 100, 2)],
        }
    }

    /// Gắn đủ 4 trục pending slice 0032 khớp slot consumed.
    fn with_enroll_axes(
        bundle: &mut DeviceRegistryBundle,
        reauth: Option<ReauthMethodRow>,
    ) -> PendingDeviceEnrollmentId {
        let pending_id = bundle.head.pending_slot.pending_id.unwrap();
        bundle.head.last_operation.pending_id = Some(pending_id);
        bundle.head.last_operation.pending_fingerprint_digest = Some([7; 32]);
        bundle.head.last_operation.pending_platform_digest = Some([9; 32]);
        bundle.head.last_operation.pending_digest_version = Some(1);
        bundle.head.last_operation.reauth_method = reauth;
        pending_id
    }

    #[test]
    fn grandfather_recovery_enroll_unsupported_even_with_consumed_slot() {
        let f = fx();
        let store = new_store();
        store.seed_bundle(recovery_enroll_bundle(&f)).unwrap();
        // Grandfather: mọi trục NULL, không suy từ slot consumed.
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 3), at(200))
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        // Begin thay slot consumed cũng unsupported, bundle không đổi.
        let error = store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                3,
                &snapshot(&f),
                assertion(&f, PendingDeviceEnrollmentId::new(), f.third, 300),
                policy(),
                at(300),
            )
            .unwrap_err();
        assert_eq!(
            error,
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
    }

    #[test]
    fn grandfather_trusted_enroll_and_backup_promote_unsupported() {
        // Enroll thường máy chính sau t, slot consumed exact: vẫn
        // unsupported vì thiếu trục fingerprint/reauth.
        let f = fx();
        let store = new_store();
        let mut bundle = recovery_enroll_bundle(&f);
        bundle.head.last_operation = enroll_op(
            f.secondary,
            Some(f.primary),
            EnrollmentMethodRow::TrustedDeviceApproval,
            200,
            f.primary,
        );
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 3), at(200))
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );

        // Promote backup_restore: thiếu trục chuỗi khôi phục.
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.generation = 3;
        bundle.head.primary_device_id = f.secondary;
        bundle.head.last_event_at = at(200);
        bundle.head.last_operation = LastOperationRow {
            id: Some(DeviceOperationId::new()),
            kind: Some(LastOperationKindRow::Promote),
            recorded_at: Some(at(200)),
            resulting_primary_device_id: Some(f.secondary),
            target_device_id: Some(f.secondary),
            from_device_id: Some(f.primary),
            reauth_method: Some(ReauthMethodRow::RecoveryKey),
            transfer_path: Some(TransferPathRow::BackupRestore),
            vault_snapshot_id: Some(VaultSnapshotId::new()),
            ..LastOperationRow::empty()
        };
        store.seed_bundle(bundle).unwrap();
        let mut expected = expected(&f, 3);
        expected.primary_device_id = f.secondary;
        assert_eq!(
            store
                .load_registry(f.account, &expected, at(200))
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
    }

    #[test]
    fn grandfather_exact_retry_last_operation_not_acknowledged() {
        // Exact-retry đúng operation_id last-op grandfather:
        // derivation unsupported chặn trước domain/kiểm tái
        // dùng nên không AlreadyApplied/ack, không swap, không
        // tăng generation, bundle và operation_refs nguyên vẹn.
        let f = fx();
        let store = new_store();
        let bundle = recovery_enroll_bundle(&f);
        let operation = bundle.head.last_operation.id.unwrap();
        let pending_id = bundle.head.pending_slot.pending_id.unwrap();
        store.seed_bundle(bundle).unwrap();
        let before = stored_bundle(&store, f.account);
        let before_refs = stored_operation_refs(&store, f.account);
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    recovery_evidence(&f, operation, f.secondary, pending_id, 300),
                    policy(),
                    at(300),
                    None,
                )
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        assert_eq!(stored_bundle(&store, f.account), before);
        assert_eq!(stored_operation_refs(&store, f.account), before_refs);
    }

    #[test]
    fn grandfather_enroll_with_pending_slot_still_unsupported() {
        // Đầu grandfather enroll kèm slot pending mới (begin
        // sau enroll grandfather): slot pending không phải
        // provenance chữa lành last-op thiếu trục — load và
        // enroll ứng viên pending đều unsupported, bundle,
        // operation_refs và generation nguyên vẹn.
        let f = fx();
        let store = new_store();
        let mut bundle = recovery_enroll_bundle(&f);
        let pending_id = PendingDeviceEnrollmentId::new();
        bundle.head.generation = 4;
        bundle.head.last_event_at = at(250);
        bundle.head.pending_slot = slot_row(
            pending_id,
            f.third,
            PendingStatusRow::Pending,
            250,
            None,
            None,
        );
        bundle.refs.push(begin_ref(&f, pending_id, 250, 4));
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 4), at(250))
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        let before = stored_bundle(&store, f.account);
        let before_refs = stored_operation_refs(&store, f.account);
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.third,
                    test_session(&store, f.account, f.third),
                    4,
                    operation,
                    f.third,
                    &snapshot(&f),
                    recovery_evidence(&f, operation, f.third, pending_id, 300),
                    policy(),
                    at(300),
                    None,
                )
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        assert_eq!(stored_bundle(&store, f.account), before);
        assert_eq!(stored_operation_refs(&store, f.account), before_refs);
    }

    #[test]
    fn full_axes_enroll_loads_exact_and_begin_replacing_consumed_slot_works() {
        // Khóa khôi phục đủ trục: dựng Enroll exact từ đầu sổ.
        let f = fx();
        let store = new_store();
        let mut bundle = recovery_enroll_bundle(&f);
        let pending_id = with_enroll_axes(&mut bundle, None);
        store.seed_bundle(bundle).unwrap();
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(200))
            .unwrap();
        assert_eq!(aggregate.legacy_pending_provenance(), None);
        assert!(matches!(
            aggregate.last_operation().map(|op| op.fingerprint),
            Some(DeviceOperationFingerprint::Enroll {
                pending_id: got,
                binding: got_binding,
                method: EnrollmentMethod::RecoveryKey,
                approver_device_id: None,
                reauth_method: None,
                ..
            }) if got == pending_id && got_binding == binding()
        ));
        // Begin thay slot consumed: trục đã trên đầu sổ nên qua,
        // bundle mới load lại được.
        let outcome = store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                3,
                &snapshot(&f),
                assertion(&f, PendingDeviceEnrollmentId::new(), f.third, 300),
                policy(),
                at(300),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        store
            .load_registry(f.account, &expected(&f, 4), at(300))
            .unwrap();

        // Máy chính đủ trục + reauth mật khẩu két/sinh trắc.
        for reauth in [
            ReauthMethodRow::VaultPassword,
            ReauthMethodRow::BiometricCurrentSet,
        ] {
            let f = fx();
            let store = new_store();
            let mut bundle = recovery_enroll_bundle(&f);
            bundle.head.last_operation = enroll_op(
                f.secondary,
                Some(f.primary),
                EnrollmentMethodRow::TrustedDeviceApproval,
                200,
                f.primary,
            );
            let pending_id = with_enroll_axes(&mut bundle, Some(reauth));
            store.seed_bundle(bundle).unwrap();
            let aggregate = store
                .load_registry(f.account, &expected(&f, 3), at(200))
                .unwrap();
            assert!(matches!(
                aggregate.last_operation().map(|op| op.fingerprint),
                Some(DeviceOperationFingerprint::Enroll {
                    pending_id: got,
                    method: EnrollmentMethod::PrimaryDeviceApproval,
                    approver_device_id: Some(approver),
                    reauth_method: Some(_),
                    ..
                }) if got == pending_id && approver == f.primary
            ));
        }
    }

    /// Promote backup-restore đủ 8 trục trên đầu sổ legacy hai máy:
    /// máy chính cũ đã thu hồi, máy phụ là con trỏ kết quả.
    fn backup_promote_bundle(f: &Fx, reauth: ReauthMethodRow) -> DeviceRegistryBundle {
        let mut bundle = legacy_two_bundle(f);
        bundle.head.generation = 4;
        bundle.head.primary_device_id = f.secondary;
        bundle.head.last_event_at = at(200);
        bundle.head.last_operation = LastOperationRow {
            id: Some(DeviceOperationId::new()),
            kind: Some(LastOperationKindRow::Promote),
            recorded_at: Some(at(200)),
            resulting_primary_device_id: Some(f.secondary),
            target_device_id: Some(f.secondary),
            from_device_id: Some(f.primary),
            reauth_method: Some(reauth),
            transfer_path: Some(TransferPathRow::BackupRestore),
            vault_snapshot_id: Some(VaultSnapshotId::new()),
            snapshot_sequence: Some(5),
            begin_operation_id: Some(VaultBackupOperationId::new()),
            complete_operation_id: Some(VaultBackupOperationId::new()),
            manifest_digest: Some([3; 32]),
            restore_completed_at: Some(at(190)),
            latest_complete_sequence: Some(5),
            writing_present: Some(false),
            newer_complete_all_unusable: Some(false),
            ..LastOperationRow::empty()
        };
        for entry in &mut bundle.entries {
            if entry.device_id == f.primary {
                entry.status = DeviceStatusRow::Revoked;
                entry.revoked_at = Some(at(150));
            }
        }
        bundle
    }

    fn backup_expected(f: &Fx) -> ExpectedDeviceBinding {
        let mut expected = expected(f, 4);
        expected.primary_device_id = f.secondary;
        expected
    }

    #[test]
    fn full_axes_backup_promote_loads_exact() {
        for reauth in [ReauthMethodRow::VaultPassword, ReauthMethodRow::RecoveryKey] {
            let f = fx();
            let store = new_store();
            let bundle = backup_promote_bundle(&f, reauth);
            let begin_operation = bundle.head.last_operation.begin_operation_id;
            store.seed_bundle(bundle).unwrap();
            let aggregate = store
                .load_registry(f.account, &backup_expected(&f), at(200))
                .unwrap();
            assert_eq!(aggregate.primary_device_id(), f.secondary);
            assert!(matches!(
                aggregate.last_operation().map(|op| op.fingerprint),
                Some(DeviceOperationFingerprint::Promote {
                    path: PrimaryTransferPath::BackupRestore,
                    actor_device_id: None,
                    snapshot_sequence: Some(5),
                    begin_operation_id: got,
                    manifest_digest: Some(manifest),
                    restore_completed_at: Some(restore),
                    latest_complete_sequence: Some(5),
                    writing_present: Some(false),
                    newer_complete_all_unusable: Some(false),
                    ..
                }) if got == begin_operation && restore == at(190) && manifest == [3; 32]
            ));
        }
        // Grandfather backup kèm reauth mật khẩu két: InvalidBundle,
        // không phải unsupported.
        let f = fx();
        let mut bundle = backup_promote_bundle(&f, ReauthMethodRow::VaultPassword);
        bundle.head.last_operation.snapshot_sequence = None;
        bundle.head.last_operation.begin_operation_id = None;
        bundle.head.last_operation.complete_operation_id = None;
        bundle.head.last_operation.manifest_digest = None;
        bundle.head.last_operation.restore_completed_at = None;
        bundle.head.last_operation.latest_complete_sequence = None;
        bundle.head.last_operation.writing_present = None;
        bundle.head.last_operation.newer_complete_all_unusable = None;
        assert_eq!(
            derive_registry(&bundle, &backup_expected(&f), at(200)).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
    }

    #[test]
    fn axes_matrix_invalid_cases() {
        // Enroll đủ trục: partial, digest 0, version lạ, reauth sai
        // nhánh, ref thiếu, mốc ghi ngoài cửa sổ 900 giây.
        let enroll_mutations: [fn(&mut DeviceRegistryBundle); 6] = [
            |b| b.head.last_operation.pending_id = None,
            |b| b.head.last_operation.pending_fingerprint_digest = Some([0; 32]),
            |b| b.head.last_operation.pending_digest_version = Some(2),
            |b| b.head.last_operation.reauth_method = Some(ReauthMethodRow::VaultPassword),
            |b| b.head.last_operation.pending_id = Some(PendingDeviceEnrollmentId::new()),
            |b| {
                b.head.pending_slot.created_at = Some(at(-700));
                b.head.pending_slot.expires_at = Some(at(200));
                b.refs[0].begun_at = at(-700);
            },
        ];
        for mutate in enroll_mutations {
            let f = fx();
            let mut bundle = recovery_enroll_bundle(&f);
            with_enroll_axes(&mut bundle, None);
            mutate(&mut bundle);
            assert_eq!(
                derive_registry(&bundle, &expected(&f, 3), at(200)).unwrap_err(),
                DeviceRegistryBundleError::InvalidBundle
            );
        }
        // Trusted đủ trục kèm reauth khóa khôi phục.
        let f = fx();
        let mut bundle = recovery_enroll_bundle(&f);
        bundle.head.last_operation = enroll_op(
            f.secondary,
            Some(f.primary),
            EnrollmentMethodRow::TrustedDeviceApproval,
            200,
            f.primary,
        );
        with_enroll_axes(&mut bundle, Some(ReauthMethodRow::RecoveryKey));
        assert_eq!(
            derive_registry(&bundle, &expected(&f, 3), at(200)).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        // Legacy-provable đủ trục: nâng cấp không chứng minh được.
        let f = fx();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.last_operation.pending_id = Some(PendingDeviceEnrollmentId::new());
        bundle.head.last_operation.pending_fingerprint_digest = Some([7; 32]);
        bundle.head.last_operation.pending_platform_digest = Some([9; 32]);
        bundle.head.last_operation.pending_digest_version = Some(1);
        assert_eq!(
            derive_registry(&bundle, &expected(&f, 2), at(100)).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        // Backup đủ trục: sinh trắc, sequence ngoài range, freshness
        // sai, manifest 0, begin = complete, restore quá cũ/sau mốc ghi.
        let backup_mutations: [fn(&mut DeviceRegistryBundle); 9] = [
            |b| b.head.last_operation.reauth_method = Some(ReauthMethodRow::BiometricCurrentSet),
            |b| b.head.last_operation.snapshot_sequence = Some(0),
            |b| b.head.last_operation.snapshot_sequence = Some(1_000_000_001),
            |b| b.head.last_operation.latest_complete_sequence = Some(4),
            |b| b.head.last_operation.writing_present = Some(true),
            |b| {
                b.head.last_operation.snapshot_sequence = Some(4);
                b.head.last_operation.newer_complete_all_unusable = Some(false);
            },
            |b| b.head.last_operation.manifest_digest = Some([0; 32]),
            |b| {
                b.head.last_operation.complete_operation_id =
                    b.head.last_operation.begin_operation_id;
            },
            |b| {
                b.head.last_operation.restore_completed_at = Some(at(200 - 2_592_000));
            },
        ];
        for mutate in backup_mutations {
            let f = fx();
            let mut bundle = backup_promote_bundle(&f, ReauthMethodRow::VaultPassword);
            mutate(&mut bundle);
            assert_eq!(
                derive_registry(&bundle, &backup_expected(&f), at(200)).unwrap_err(),
                DeviceRegistryBundleError::InvalidBundle
            );
        }
        let f = fx();
        let mut bundle = backup_promote_bundle(&f, ReauthMethodRow::VaultPassword);
        bundle.head.last_operation.restore_completed_at = Some(at(201));
        assert_eq!(
            derive_registry(&bundle, &backup_expected(&f), at(200)).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
    }

    #[test]
    fn revoke_recovery_secondary_rejected() {
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.generation = 3;
        bundle.head.last_event_at = at(200);
        bundle.head.last_operation = LastOperationRow {
            id: Some(DeviceOperationId::new()),
            kind: Some(LastOperationKindRow::Revoke),
            recorded_at: Some(at(200)),
            resulting_primary_device_id: Some(f.primary),
            target_device_id: Some(f.secondary),
            actor_device_id: Some(f.primary),
            reauth_method: Some(ReauthMethodRow::RecoveryKey),
            was_primary: Some(false),
            ..LastOperationRow::empty()
        };
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .load_registry(f.account, &expected(&f, 3), at(200))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
    }

    #[test]
    fn pending_id_reuse_from_old_ref_rejected() {
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let first_pending = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                2,
                &snapshot(&f),
                assertion(&f, first_pending, f.third, 200),
                policy(),
                at(200),
            )
            .unwrap();
        // Slot hết hạn, begin định danh mới thay thế.
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                3,
                &snapshot(&f),
                assertion(&f, PendingDeviceEnrollmentId::new(), f.third, 1_200),
                policy(),
                at(1_200),
            )
            .unwrap();
        // Tái dùng pending_id cũ trong refs: chối trước domain.
        let error = store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                4,
                &snapshot(&f),
                assertion(&f, first_pending, f.third, 1_300),
                policy(),
                at(1_300),
            )
            .unwrap_err();
        assert_eq!(error, DeviceRegistryBundleError::PendingIdAlreadyUsed);
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
    }

    #[test]
    fn limits_zero_and_capacity_fail_closed() {
        assert_eq!(
            DeviceRegistryBundleStore::new(
                DeviceRegistryBundleStoreLimits {
                    max_bundles: 0,
                    max_entries_per_bundle: 1,
                    max_refs_per_bundle: 1,
                    max_operation_refs_per_bundle: 64,
                },
                crate::session_registry::SessionLedger::new(4096).unwrap(),
                crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
            )
            .unwrap_err(),
            DeviceRegistryBundleError::InvalidLimits
        );
        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 1,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let other = fx();
        assert_eq!(
            store.seed_bundle(legacy_two_bundle(&other)).unwrap_err(),
            DeviceRegistryBundleError::CapacityFull
        );
    }

    #[test]
    fn concurrent_begin_same_generation_exactly_one_wins() {
        let f = Arc::new(fx());
        let store = Arc::new(new_store());
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let mut handles = Vec::new();
        for _ in 0..2 {
            let f = Arc::clone(&f);
            let store = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                store.begin_pending_device(
                    f.account,
                    f.third,
                    test_session(&store, f.account, f.third),
                    2,
                    &snapshot(&f),
                    assertion(&f, PendingDeviceEnrollmentId::new(), f.third, 200),
                    policy(),
                    at(200),
                )
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
    }

    #[test]
    fn history_window_boundary_exact() {
        // t = 200 đúng sàn cửa sổ slot.created - 86_400: bị loại;
        // t+1 và slot.created được nhận, không cắt/phồng.
        let f = fx();
        let slot_created = 200 + 86_400;
        let current = PendingDeviceEnrollmentId::new();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.generation = 5;
        bundle.head.last_event_at = at(slot_created);
        bundle.head.pending_slot = slot_row(
            current,
            f.third,
            PendingStatusRow::Pending,
            slot_created,
            None,
            None,
        );
        bundle.refs = vec![
            begin_ref(&f, PendingDeviceEnrollmentId::new(), 200, 3),
            begin_ref(&f, PendingDeviceEnrollmentId::new(), 201, 4),
            begin_ref(&f, current, slot_created, 5),
        ];
        let aggregate = derive_registry(&bundle, &expected(&f, 5), at(slot_created)).unwrap();
        assert_eq!(
            aggregate.pending_begin_history(),
            &[at(201), at(slot_created)]
        );
        assert_eq!(
            aggregate.legacy_pending_provenance(),
            Some(LegacyPendingProvenance::from_persistence_bundle(
                Some(at(200)),
                1
            ))
        );
    }

    #[test]
    fn refs_structural_duplicates_and_range_rejected() {
        // Trùng pending_id.
        let f = fx();
        let (mut bundle, pending_id) = plain_pending_bundle(&f);
        bundle.head.generation = 3;
        bundle.refs.push(begin_ref(&f, pending_id, 200, 3));
        assert_eq!(
            derive_registry(&bundle, &expected(&f, 3), at(200)).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        // Trùng resulting_generation.
        let f = fx();
        let (mut bundle, _) = plain_pending_bundle(&f);
        bundle.head.generation = 3;
        bundle
            .refs
            .push(begin_ref(&f, PendingDeviceEnrollmentId::new(), 200, 2));
        assert_eq!(
            derive_registry(&bundle, &expected(&f, 3), at(200)).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        // resulting_generation vượt head.
        let f = fx();
        let (mut bundle, _) = plain_pending_bundle(&f);
        bundle.refs[0].resulting_generation = 3;
        assert_eq!(
            derive_registry(&bundle, &expected(&f, 2), at(100)).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        // begun_at không đơn điệu theo resulting_generation.
        let f = fx();
        let (mut bundle, _) = plain_pending_bundle(&f);
        bundle.head.generation = 3;
        bundle.head.last_event_at = at(50);
        bundle.head.pending_slot = slot_row(
            PendingDeviceEnrollmentId::new(),
            f.secondary,
            PendingStatusRow::Pending,
            50,
            None,
            None,
        );
        let current = bundle.head.pending_slot.pending_id.unwrap();
        bundle.refs.push(begin_ref(&f, current, 50, 3));
        assert_eq!(
            derive_registry(&bundle, &expected(&f, 3), at(100)).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
    }

    #[test]
    fn direct_promote_and_revoke_recovery_primary_load() {
        // Promote direct trên đầu sổ legacy chưa begin.
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.generation = 3;
        bundle.head.primary_device_id = f.secondary;
        bundle.head.last_event_at = at(200);
        bundle.head.last_operation = LastOperationRow {
            id: Some(DeviceOperationId::new()),
            kind: Some(LastOperationKindRow::Promote),
            recorded_at: Some(at(200)),
            resulting_primary_device_id: Some(f.secondary),
            target_device_id: Some(f.secondary),
            from_device_id: Some(f.primary),
            actor_device_id: Some(f.primary),
            reauth_method: Some(ReauthMethodRow::VaultPassword),
            transfer_path: Some(TransferPathRow::DirectTransfer),
            vault_snapshot_id: Some(VaultSnapshotId::new()),
            ..LastOperationRow::empty()
        };
        store.seed_bundle(bundle).unwrap();
        let mut binding = expected(&f, 3);
        binding.primary_device_id = f.secondary;
        let aggregate = store.load_registry(f.account, &binding, at(200)).unwrap();
        assert_eq!(aggregate.primary_device_id(), f.secondary);

        // Revoke máy chính bằng khóa khôi phục (nhánh 0031).
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.generation = 3;
        bundle.head.last_event_at = at(200);
        bundle.head.last_operation = LastOperationRow {
            id: Some(DeviceOperationId::new()),
            kind: Some(LastOperationKindRow::Revoke),
            recorded_at: Some(at(200)),
            resulting_primary_device_id: Some(f.primary),
            target_device_id: Some(f.primary),
            actor_device_id: Some(f.secondary),
            reauth_method: Some(ReauthMethodRow::RecoveryKey),
            was_primary: Some(true),
            ..LastOperationRow::empty()
        };
        for entry in &mut bundle.entries {
            if entry.device_id == f.primary {
                entry.status = DeviceStatusRow::Revoked;
                entry.revoked_at = Some(at(200));
            }
        }
        store.seed_bundle(bundle).unwrap();
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(200))
            .unwrap();
        assert_eq!(aggregate.active_primary_device_id(), None);
    }

    #[test]
    fn public_code_generic_and_debug_masked() {
        let f = fx();
        let bundle = legacy_two_bundle(&f);
        for error in [
            DeviceRegistryBundleError::InvalidBundle,
            DeviceRegistryBundleError::SnapshotMismatch,
            DeviceRegistryBundleError::CasConflict,
            DeviceRegistryBundleError::NotFound,
            DeviceRegistryBundleError::UnsupportedLastOperationAxes,
            DeviceRegistryBundleError::ScopeDeviceMismatch,
            DeviceRegistryBundleError::ScopeSessionMismatch,
        ] {
            assert_eq!(error.public_code(), "device_registry.not_available");
        }
        assert_eq!(
            format!("{:?}", DeviceRegistryBundleError::ScopeSessionMismatch),
            "ScopeSessionMismatch"
        );
        let debug = format!("{bundle:?} {:?} {:?}", bundle.head, bundle.entries[0]);
        assert!(!debug.contains(&f.account.to_string()));
        assert!(!debug.contains(&f.primary.to_string()));
    }

    #[test]
    fn session_store_poisoned_generic_fail_closed() {
        // Mutex poison (thread panic khi giữ khóa): register/
        // revoke/generation đều Poisoned nội bộ, public_code
        // generic duy nhất, không lấy lại dữ liệu.
        let f = fx();
        let store = Arc::new(new_store());
        genesis_ok(&store, &f);
        let live_session = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        store
            .register_session(f.account, f.primary, live_session, at(0), at(10_000))
            .unwrap();
        let poisoner = Arc::clone(&store);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.lock().unwrap();
            panic!("poison fixture");
        })
        .join();
        let session_id = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        // Logout presenter không khóa bundle: bundle poison vẫn
        // thu hồi được trên sổ (kill-switch không chết theo).
        store
            .revoke_presenter_session(f.account, f.primary, live_session)
            .unwrap();
        assert!(
            !store
                .sessions
                .lock()
                .unwrap()
                .check(f.account, live_session, f.primary, at(10)),
            "phiên sống phải chết trên sổ dù bundle poison"
        );
        for error in [
            store
                .register_session(f.account, f.primary, session_id, at(0), at(100))
                .unwrap_err(),
            store.revoke_session(f.account, session_id).unwrap_err(),
            store.revoke_all_sessions(f.account).unwrap_err(),
            store
                .generation(f.account, f.primary, session_id, at(0))
                .unwrap_err(),
        ] {
            assert_eq!(error, DeviceRegistryBundleError::Poisoned);
            assert_eq!(error.public_code(), "device_registry.not_available");
        }
    }

    fn trusted_evidence(
        f: &Fx,
        operation: DeviceOperationId,
        candidate: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        now_offset: i64,
    ) -> EnrollmentEvidence {
        trusted_evidence_observed(
            f,
            operation,
            candidate,
            pending_id,
            now_offset,
            now_offset - 10,
        )
    }

    /// Như [`trusted_evidence`] nhưng mốc quan sát grant/assertion
    /// tường minh cho enroll cùng giây genesis/begin.
    fn trusted_evidence_observed(
        f: &Fx,
        operation: DeviceOperationId,
        candidate: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        now_offset: i64,
        observed_offset: i64,
    ) -> EnrollmentEvidence {
        let grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.primary),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            SensitiveAction::AddDevice {
                new_device: candidate,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.account,
                    Some(f.primary),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    SensitiveAction::AddDevice {
                        new_device: candidate,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at(observed_offset),
                    at(now_offset + 100),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    fixture_session_id(f.account, f.primary).session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now_offset),
        )
        .unwrap();
        EnrollmentEvidence::PrimaryDeviceApproval {
            assertion:
                VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                    f.account,
                    operation,
                    f.primary,
                    candidate,
                    pending_id,
                    binding(),
                    at(observed_offset),
                    at(now_offset + 100),
                    fixture_session_id(f.account, f.primary).session_binding(),
                ),
            grant,
        }
    }

    fn recovery_evidence(
        f: &Fx,
        operation: DeviceOperationId,
        candidate: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        now_offset: i64,
    ) -> EnrollmentEvidence {
        EnrollmentEvidence::RecoveryKey(
            VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification_with_session(
                f.account,
                operation,
                candidate,
                pending_id,
                binding(),
                at(now_offset - 10),
                at(now_offset + 100),
                fixture_session_id(f.account, candidate).session_binding(),
            ),
        )
    }

    /// Transfer `PromotePending` primary -> secondary qua
    /// aggregate vault_transfer thật (fake): grant khởi tạo
    /// bind phiên nguồn, grant initiate bind phiên đích tại
    /// `now_offset`, hiệu lực promote `now_offset + 60`.
    /// Token hoàn tất không mint ở fixture nữa: composite
    /// bundle/domain mint + tiêu hao nội bộ tại
    /// `now_offset + 60`.
    fn direct_promote_pending_transfer(f: &Fx, now_offset: i64) -> VaultTransfer {
        let transfer_id = VaultTransferId::new();
        let create_operation = VaultTransferOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let transfer_policy = VaultTransferPolicy {
            max_evidence_window_secs: 300,
            pairing_ttl_secs: 900,
            relay_session_ttl_secs: 900,
            store_forward_retention_secs: 3_600,
            received_verified_ttl_secs: 3_600,
            promote_cancellation_window_secs: 60,
        };
        let snapshot = |actor: Option<DeviceId>, other: OtherActiveVaultTransfer| {
            VaultTransferSnapshot::new(
                f.account,
                AccountState::Active,
                AccountRestriction::None,
                f.primary,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                actor,
                match actor {
                    Some(device) if device == f.primary => DeviceTrustState::TrustedPrimary,
                    Some(_) => DeviceTrustState::TrustedSecondary,
                    None => DeviceTrustState::Untrusted,
                },
                other,
            )
        };
        let grant =
            |actor: DeviceId, action: SensitiveAction, operation: VaultTransferOperationId| {
                authorize_sensitive_action(
                    SensitiveActionContext {
                        account_id: f.account,
                        account_state: AccountState::Active,
                        device_id: Some(actor),
                        device_trust: if actor == f.primary {
                            DeviceTrustState::TrustedPrimary
                        } else {
                            DeviceTrustState::TrustedSecondary
                        },
                        session_authentication: SessionAuthentication::TrustedDevice,
                        restriction: AccountRestriction::None,
                    },
                    action,
                    Some(
                        VerifiedReauthentication::from_server_verification_with_binding_and_session(
                            f.account,
                            Some(actor),
                            SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                            action,
                            ReauthenticationMethod::VaultPassword,
                            at(now_offset),
                            at(now_offset + 300),
                            SensitiveGrantBinding {
                                param_digest: [1; 32],
                                fence_digest: [2; 32],
                                audience_digest: [3; 32],
                                digest_version: 1,
                            },
                            // Grant bind phiên của actor trình grant:
                            // nguồn khi khởi tạo, đích khi initiate.
                            fixture_session_id(f.account, actor).session_binding(),
                        ),
                    ),
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: 300,
                    },
                    at(now_offset),
                )
                .unwrap()
            };
        let mut transfer = VaultTransfer::create(
            transfer_id,
            create_operation,
            grant(
                f.primary,
                SensitiveAction::TransferVault {
                    destination_device: f.secondary,
                },
                create_operation,
            ),
            VerifiedVaultPairingAssertion::from_server_verification_with_session(
                f.account,
                transfer_id,
                create_operation,
                f.primary,
                f.secondary,
                VaultTransferChannel::Local,
                vault_snapshot,
                100,
                100,
                [9; 32],
                false,
                false,
                at(now_offset),
                at(now_offset + 300),
                fixture_session_id(f.account, f.primary).session_binding(),
            ),
            &snapshot(Some(f.primary), OtherActiveVaultTransfer::None),
            fixture_session_id(f.account, f.primary).session_binding(),
            transfer_policy,
            at(now_offset),
        )
        .unwrap()
        .transfer;
        let snap = snapshot(Some(f.primary), OtherActiveVaultTransfer::ThisTransfer);
        transfer
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap,
                transfer_policy,
                at(now_offset),
            )
            .unwrap();
        transfer
            .report_progress(
                VaultTransferOperationId::new(),
                &snap,
                100,
                transfer_policy,
                at(now_offset),
            )
            .unwrap();
        let confirm_operation = VaultTransferOperationId::new();
        let snap = snapshot(Some(f.secondary), OtherActiveVaultTransfer::ThisTransfer);
        transfer
            .confirm_receipt(
                confirm_operation,
                VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                    f.account,
                    transfer_id,
                    confirm_operation,
                    f.secondary,
                    vault_snapshot,
                    100,
                    at(now_offset),
                    at(now_offset + 300),
                    fixture_session_id(f.account, f.secondary).session_binding(),
                ),
                &snap,
                fixture_session_id(f.account, f.secondary).session_binding(),
                transfer_policy,
                at(now_offset),
            )
            .unwrap();
        let initiate_operation = VaultTransferOperationId::new();
        transfer
            .initiate_promotion(
                initiate_operation,
                grant(
                    f.secondary,
                    SensitiveAction::PromoteVaultTransfer {
                        destination_device: f.secondary,
                    },
                    initiate_operation,
                ),
                &snap,
                fixture_session_id(f.account, f.secondary).session_binding(),
                transfer_policy,
                at(now_offset),
            )
            .unwrap();
        transfer
    }

    /// Một lần gọi bundle prepare composite với staged
    /// transfer fixture tươi (khởi tạo promote tại
    /// `now_offset`, composite tại `now_offset + 60`), ba id
    /// tường minh để test id không cháy sau abort.
    #[allow(clippy::too_many_arguments)]
    fn prepare_direct_composite<'a>(
        store: &'a DeviceRegistryBundleStore,
        f: &Fx,
        presenter: DeviceId,
        presenter_session: AuthSessionId,
        expected_generation: i64,
        effectuate_id: VaultTransferOperationId,
        promote_id: DeviceOperationId,
        complete_id: VaultTransferOperationId,
        now_offset: i64,
    ) -> Result<PreparedEffectuatePromoteComplete<'a>, DeviceRegistryBundleError> {
        let transfer_snapshot = VaultTransferSnapshot::new(
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            f.primary,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.secondary),
            DeviceTrustState::TrustedSecondary,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        store.prepare_effectuate_promote_complete(
            direct_promote_pending_transfer(f, now_offset),
            f.account,
            presenter,
            presenter_session,
            expected_generation,
            effectuate_id,
            promote_id,
            complete_id,
            &transfer_snapshot,
            &snapshot(f),
            at(now_offset + 60),
        )
    }

    #[test]
    fn enroll_trusted_and_recovery_write_exact_and_retry() {
        for trusted in [true, false] {
            let f = fx();
            let store = new_store();
            let (bundle, pending_id) = plain_pending_bundle(&f);
            store.seed_bundle(bundle).unwrap();
            let operation = DeviceOperationId::new();
            // Trình diện: approver máy chính (trusted) hoặc chính
            // ứng viên (recovery).
            let presenter = if trusted { f.primary } else { f.secondary };
            let evidence = if trusted {
                trusted_evidence(&f, operation, f.secondary, pending_id, 200)
            } else {
                recovery_evidence(&f, operation, f.secondary, pending_id, 200)
            };
            let outcome = store
                .enroll_device(
                    f.account,
                    presenter,
                    test_session(&store, f.account, presenter),
                    2,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    evidence,
                    policy(),
                    at(200),
                    if trusted {
                        Some(expected_grant_binding())
                    } else {
                        None
                    },
                )
                .unwrap();
            assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
            assert_eq!(
                store
                    .generation(
                        f.account,
                        f.primary,
                        test_session(&store, f.account, f.primary),
                        at(0)
                    )
                    .unwrap(),
                3
            );
            let aggregate = store
                .load_registry(f.account, &expected(&f, 3), at(200))
                .unwrap();
            assert_eq!(aggregate.devices().len(), 2);
            assert_eq!(
                aggregate.pending_device().unwrap().status,
                PendingDeviceStatus::Consumed
            );
            assert_eq!(aggregate.last_operation().unwrap().id, operation);
            // Exact-retry evidence tươi, generation hiện tại.
            let evidence = if trusted {
                trusted_evidence(&f, operation, f.secondary, pending_id, 250)
            } else {
                recovery_evidence(&f, operation, f.secondary, pending_id, 250)
            };
            let outcome = store
                .enroll_device(
                    f.account,
                    presenter,
                    test_session(&store, f.account, presenter),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    evidence,
                    policy(),
                    at(250),
                    if trusted {
                        Some(expected_grant_binding())
                    } else {
                        None
                    },
                )
                .unwrap();
            assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
            assert_eq!(
                store
                    .generation(
                        f.account,
                        f.primary,
                        test_session(&store, f.account, f.primary),
                        at(0)
                    )
                    .unwrap(),
                3
            );
            // CAS lệch: domain không chạy, bundle nguyên.
            let error = store
                .enroll_device(
                    f.account,
                    f.third,
                    test_session(&store, f.account, f.third),
                    2,
                    DeviceOperationId::new(),
                    f.third,
                    &snapshot(&f),
                    recovery_evidence(&f, DeviceOperationId::new(), f.third, pending_id, 260),
                    policy(),
                    at(260),
                    None,
                )
                .unwrap_err();
            assert_eq!(error, DeviceRegistryBundleError::CasConflict);
            assert_eq!(
                store
                    .generation(
                        f.account,
                        f.primary,
                        test_session(&store, f.account, f.primary),
                        at(0)
                    )
                    .unwrap(),
                3
            );
        }
    }

    /// Sổ máy chính đã thu hồi, phụ Active, slot consumed: sẵn sàng
    /// promote backup-restore. begin 100 gen2, enroll 200 gen3,
    /// revoke máy chính 300 gen4.
    fn revoked_primary_bundle(f: &Fx) -> DeviceRegistryBundle {
        let pending_id = PendingDeviceEnrollmentId::new();
        let mut head = head(f, 4, 300);
        head.last_operation = LastOperationRow {
            id: Some(DeviceOperationId::new()),
            kind: Some(LastOperationKindRow::Revoke),
            recorded_at: Some(at(300)),
            resulting_primary_device_id: Some(f.primary),
            target_device_id: Some(f.primary),
            actor_device_id: Some(f.secondary),
            reauth_method: Some(ReauthMethodRow::VaultPassword),
            was_primary: Some(true),
            ..LastOperationRow::empty()
        };
        head.pending_slot = slot_row(
            pending_id,
            f.secondary,
            PendingStatusRow::Consumed,
            100,
            Some(200),
            None,
        );
        let mut primary_entry = entry(f, f.primary, 0);
        primary_entry.status = DeviceStatusRow::Revoked;
        primary_entry.revoked_at = Some(at(300));
        DeviceRegistryBundle {
            head,
            entries: sorted_entries(vec![primary_entry, entry(f, f.secondary, 200)]),
            refs: vec![begin_ref(f, pending_id, 100, 2)],
        }
    }

    fn backup_receipt(
        f: &Fx,
        operation: DeviceOperationId,
        snapshot_id: VaultSnapshotId,
        now_offset: i64,
    ) -> VerifiedVaultReceiptAssertion {
        VerifiedVaultReceiptAssertion::from_server_verification_with_session(
            f.account,
            operation,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            snapshot_id,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(VaultBackupOperationId::new()),
            Some(VaultBackupOperationId::new()),
            Some([5; 32]),
            Some(at(350)),
            Some(1),
            Some(false),
            Some(false),
            at(now_offset - 10),
            at(now_offset + 100),
            fixture_session_id(f.account, f.secondary).session_binding(),
        )
    }

    #[test]
    fn promote_backup_write_exact_and_retry() {
        let f = fx();
        let store = new_store();
        store.seed_bundle(revoked_primary_bundle(&f)).unwrap();
        let operation = DeviceOperationId::new();
        let snapshot_id = VaultSnapshotId::new();
        // Receipt/assertion phải cùng trục begin/complete: dựng
        // receipt trước rồi assertion khớp trục của nó qua hằng số
        // dùng chung ở dưới thay vì id ngẫu nhiên của helper.
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification_with_session(
            f.account,
            operation,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            snapshot_id,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(begin_op),
            Some(complete_op),
            Some([5; 32]),
            Some(at(350)),
            Some(1),
            Some(false),
            Some(false),
            at(390),
            at(500),
            fixture_session_id(f.account, f.secondary).session_binding(),
        );
        let assertion =
            VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
                f.account,
                operation,
                f.secondary,
                snapshot_id,
                1,
                ReauthenticationMethod::RecoveryKey,
                begin_op,
                complete_op,
                [5; 32],
                1,
                false,
                false,
                at(390),
                at(500),
                fixture_session_id(f.account, f.secondary).session_binding(),
            );
        let outcome = store
            .promote_primary(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                4,
                operation,
                f.secondary,
                &snapshot(&f),
                PromotionEvidence::BackupRestore { assertion, receipt },
                policy(),
                at(400),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    at(0)
                )
                .unwrap(),
            5
        );
        let mut expected = expected(&f, 5);
        expected.primary_device_id = f.secondary;
        let aggregate = store.load_registry(f.account, &expected, at(400)).unwrap();
        assert_eq!(aggregate.primary_device_id(), f.secondary);
        assert_eq!(aggregate.last_operation().unwrap().id, operation);
        // Exact-retry: receipt tươi cùng trục, snapshot primary mới.
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification_with_session(
            f.account,
            operation,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            snapshot_id,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(begin_op),
            Some(complete_op),
            Some([5; 32]),
            Some(at(350)),
            Some(1),
            Some(false),
            Some(false),
            at(440),
            at(550),
            fixture_session_id(f.account, f.secondary).session_binding(),
        );
        let mut snap = snapshot(&f);
        snap.primary_device_id = f.secondary;
        let outcome = store
            .promote_primary(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                5,
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry { receipt },
                policy(),
                at(450),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    at(0)
                )
                .unwrap(),
            5
        );
    }

    /// Seed fake historical authority through real domain operations. Earlier
    /// genesis (distinct email) plus a completed lock/unlock episode leaves
    /// no active restriction but retains non-default epoch/history. No
    /// production seam and no cloning of AccountAuthority.
    fn m5_seed_historical_authority(
        store: &DeviceRegistryBundleStore,
        f: &Fx,
    ) -> (
        EmailIdentityId,
        duovault_domain::account_lock::AccountAccountLockRecord,
    ) {
        use duovault_domain::account_lock::{
            AccountLockAuthority, AccountLockPasskeyState, AccountLockReason, AccountLockSnapshot,
            AccountUnlockAuthority,
        };
        use duovault_domain::ids::{AccountLockId, AccountLockOperationId};
        let historical = Fx {
            email: EmailIdentityId::new(),
            operation: AccountCreationOperationId::new(),
            ..*f
        };
        let (request, otp, vault) = genesis_args(&historical, f.primary, -100_000);
        let parts = plan_account_creation(request, otp, vault)
            .unwrap()
            .into_parts();
        let mut authority = AccountAuthority::new(
            parts.email_change,
            parts.account_closure,
            parts.account_lock,
        );
        let lock_id = AccountLockId::new();
        let operation = AccountLockOperationId::new();
        let unlock_operation = AccountLockOperationId::new();
        let mut snapshot = AccountLockSnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            device_id: Some(f.primary),
            device_trust: DeviceTrustState::TrustedPrimary,
            restriction: AccountRestriction::None,
            current_email_identity: historical.email,
            current_recovery_key_version: 1,
            defensive_passkey_state: AccountLockPasskeyState::Active,
        };
        let mint = |operation: AccountLockOperationId, action, restriction, now: i64| {
            authorize_sensitive_action(
                SensitiveActionContext {
                    account_id: f.account,
                    account_state: AccountState::Active,
                    device_id: Some(f.primary),
                    device_trust: DeviceTrustState::TrustedPrimary,
                    session_authentication: SessionAuthentication::TrustedDevice,
                    restriction,
                },
                action,
                Some(
                    VerifiedReauthentication::from_server_verification_with_binding_and_session(
                        f.account,
                        Some(f.primary),
                        SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                        action,
                        ReauthenticationMethod::VaultPassword,
                        at(now),
                        at(now + 300),
                        SensitiveGrantBinding {
                            param_digest: [1; 32],
                            fence_digest: [2; 32],
                            audience_digest: [3; 32],
                            digest_version: 1,
                        },
                        fixture_session_id(f.account, f.primary).session_binding(),
                    ),
                ),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 300,
                },
                at(now),
            )
            .unwrap()
        };
        authority
            .account_lock
            .lock_account(
                operation,
                lock_id,
                AccountLockReason::Precautionary,
                AccountLockAuthority::TrustedDevice(mint(
                    operation,
                    SensitiveAction::LockAccount,
                    AccountRestriction::None,
                    -99_990,
                )),
                &snapshot,
                at(-99_990),
            )
            .unwrap();
        snapshot.restriction = authority.account_lock.restriction(None);
        authority
            .account_lock
            .initiate_unlock(
                unlock_operation,
                lock_id,
                AccountUnlockAuthority::TrustedPrimary(mint(
                    unlock_operation,
                    SensitiveAction::UnlockAccount { lock: lock_id },
                    snapshot.restriction,
                    -99_980,
                )),
                &snapshot,
                at(-99_980),
            )
            .unwrap();
        authority
            .account_lock
            .effectuate_unlock(AccountLockOperationId::new(), lock_id, at(-99_980 + 86_400))
            .unwrap();
        assert_eq!(
            authority.account_lock.restriction(None),
            AccountRestriction::None
        );
        assert_eq!(authority.account_lock.lock_epoch(), 2);
        assert_eq!(authority.account_lock.generation(), 4);
        let lock_record = authority.account_lock.to_record();
        store.lock().unwrap().get_mut(&f.account).unwrap().authority = authority;
        (historical.email, lock_record)
    }

    fn m5_assert_historical_authority(
        store: &DeviceRegistryBundleStore,
        f: &Fx,
        expected: &(
            EmailIdentityId,
            duovault_domain::account_lock::AccountAccountLockRecord,
        ),
    ) {
        let bundles = store.lock().unwrap();
        let a = &bundles.get(&f.account).unwrap().authority;
        let e = &a.email_change;
        assert_eq!(e.account_id(), f.account);
        assert_eq!(e.current_email_identity(), expected.0);
        assert_eq!(e.generation(), 1);
        assert_eq!(e.created_at(), at(-100_000));
        assert_eq!(e.last_event_at(), at(-100_000));
        assert_eq!(e.restriction(), AccountRestriction::None);
        assert!(e.pending_change().is_none());
        assert!(e.last_operation().is_none());
        assert!(e.initiation_history().is_empty());
        assert!(e.last_cancelled_at().is_none());
        let c = &a.account_closure;
        assert_eq!(c.account_id(), f.account);
        assert!(c.state() == AccountClosureState::Active);
        assert_eq!(c.generation(), 1);
        assert_eq!(c.created_at(), at(-100_000));
        assert_eq!(c.last_event_at(), at(-100_000));
        assert!(c.last_operation().is_none());
        assert!(c.obligations().is_empty());
        assert!(c.connections().is_empty());
        assert!(c.retained_connections().is_empty());
        assert_eq!(a.account_lock.to_record(), expected.1);
    }

    #[test]
    fn prepare_promote_drop_aborts_commit_swaps_already_applied_no_swap() {
        prepare_promote_with_authority(false);
    }

    #[test]
    fn m5_nondefault_authority_survives_promote() {
        prepare_promote_with_authority(true);
    }

    fn prepare_promote_with_authority(historical: bool) {
        let f = fx();
        let store = new_store();
        store.seed_bundle(revoked_primary_bundle(&f)).unwrap();
        let authority = historical.then(|| m5_seed_historical_authority(&store, &f));
        let operation = DeviceOperationId::new();
        let snapshot_id = VaultSnapshotId::new();
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        let evidence = |observed: i64, valid_until: i64| PromotionEvidence::BackupRestore {
            assertion:
                VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
                    f.account,
                    operation,
                    f.secondary,
                    snapshot_id,
                    1,
                    ReauthenticationMethod::RecoveryKey,
                    begin_op,
                    complete_op,
                    [5; 32],
                    1,
                    false,
                    false,
                    at(observed),
                    at(valid_until),
                    fixture_session_id(f.account, f.secondary).session_binding(),
                ),
            receipt: VerifiedVaultReceiptAssertion::from_server_verification_with_session(
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                snapshot_id,
                Some(1),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(begin_op),
                Some(complete_op),
                Some([5; 32]),
                Some(at(350)),
                Some(1),
                Some(false),
                Some(false),
                at(observed),
                at(valid_until),
                fixture_session_id(f.account, f.secondary).session_binding(),
            ),
        };

        // Prepare rồi drop: abort sạch, không swap, operation
        // không cháy; trust sau promote đọc từ prepared.
        let prepared = store
            .prepare_promote_primary(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                4,
                operation,
                f.secondary,
                &snapshot(&f),
                evidence(390, 500),
                policy(),
                at(400),
            )
            .unwrap();
        assert!(!prepared.is_already_applied());
        assert_eq!(
            prepared.trust_state(Some(f.secondary)),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(
            prepared.trust_state(Some(f.primary)),
            DeviceTrustState::Revoked
        );
        drop(prepared);
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    at(0)
                )
                .unwrap(),
            4
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, 4), at(400))
            .unwrap();
        assert_eq!(aggregate.primary_device_id(), f.primary);

        // Prepare lại cùng operation + commit: swap đúng một
        // generation, primary mới.
        let prepared = store
            .prepare_promote_primary(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                4,
                operation,
                f.secondary,
                &snapshot(&f),
                evidence(390, 500),
                policy(),
                at(400),
            )
            .unwrap();
        let outcome = prepared.commit();
        if let Some(expected) = &authority {
            m5_assert_historical_authority(&store, &f, expected);
        }
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    at(0)
                )
                .unwrap(),
            5
        );

        // Prepared AlreadyApplied (exact-retry receipt tươi):
        // commit trả AlreadyApplied, không swap/tăng generation.
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification_with_session(
            f.account,
            operation,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            snapshot_id,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(begin_op),
            Some(complete_op),
            Some([5; 32]),
            Some(at(350)),
            Some(1),
            Some(false),
            Some(false),
            at(440),
            at(550),
            fixture_session_id(f.account, f.secondary).session_binding(),
        );
        let mut snap = snapshot(&f);
        snap.primary_device_id = f.secondary;
        let prepared = store
            .prepare_promote_primary(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                5,
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry { receipt },
                policy(),
                at(450),
            )
            .unwrap();
        assert!(prepared.is_already_applied());
        assert_eq!(
            prepared.trust_state(Some(f.secondary)),
            DeviceTrustState::TrustedPrimary
        );
        let outcome = prepared.commit();
        if let Some(expected) = &authority {
            m5_assert_historical_authority(&store, &f, expected);
        }
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    at(0)
                )
                .unwrap(),
            5
        );
    }

    #[test]
    fn grandfather_blocks_enroll_and_promote_writes() {
        let f = fx();
        let store = new_store();
        store.seed_bundle(recovery_enroll_bundle(&f)).unwrap();
        let operation = DeviceOperationId::new();
        let error = store
            .enroll_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                3,
                operation,
                f.third,
                &snapshot(&f),
                recovery_evidence(
                    &f,
                    operation,
                    f.third,
                    PendingDeviceEnrollmentId::new(),
                    300,
                ),
                policy(),
                at(300),
                None,
            )
            .unwrap_err();
        assert_eq!(
            error,
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        let operation = DeviceOperationId::new();
        let error = store
            .promote_primary(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                3,
                operation,
                f.secondary,
                &snapshot(&f),
                PromotionEvidence::ExactRetry {
                    receipt: backup_receipt(&f, operation, VaultSnapshotId::new(), 300),
                },
                policy(),
                at(300),
            )
            .unwrap_err();
        assert_eq!(
            error,
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
    }

    #[test]
    fn enroll_capacity_full_discards_and_retry_when_full_ok() {
        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 1,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        let (bundle, pending_id) = plain_pending_bundle(&f);
        store.seed_bundle(bundle).unwrap();
        let operation = DeviceOperationId::new();
        let error = store
            .enroll_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                2,
                operation,
                f.secondary,
                &snapshot(&f),
                recovery_evidence(&f, operation, f.secondary, pending_id, 200),
                policy(),
                at(200),
                None,
            )
            .unwrap_err();
        assert_eq!(error, DeviceRegistryBundleError::CapacityFull);
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );
    }

    #[test]
    fn enroll_retry_when_entries_full_and_promote_cas() {
        // Retry exact khi entries đầy vẫn AlreadyApplied (capacity
        // kiểm sau retry).
        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 2,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        let (bundle, pending_id) = plain_pending_bundle(&f);
        store.seed_bundle(bundle).unwrap();
        let operation = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                2,
                operation,
                f.secondary,
                &snapshot(&f),
                recovery_evidence(&f, operation, f.secondary, pending_id, 200),
                policy(),
                at(200),
                None,
            )
            .unwrap();
        let outcome = store
            .enroll_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                3,
                operation,
                f.secondary,
                &snapshot(&f),
                recovery_evidence(&f, operation, f.secondary, pending_id, 250),
                policy(),
                at(250),
                None,
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );

        // Promote CAS lệch: domain không chạy, bundle nguyên.
        let f = fx();
        let store = new_store();
        store.seed_bundle(revoked_primary_bundle(&f)).unwrap();
        let operation = DeviceOperationId::new();
        let error = store
            .promote_primary(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                99,
                operation,
                f.secondary,
                &snapshot(&f),
                PromotionEvidence::ExactRetry {
                    receipt: backup_receipt(&f, operation, VaultSnapshotId::new(), 400),
                },
                policy(),
                at(400),
            )
            .unwrap_err();
        assert_eq!(error, DeviceRegistryBundleError::CasConflict);
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    at(0)
                )
                .unwrap(),
            4
        );
    }

    #[test]
    fn grandfather_backup_promote_blocks_writes() {
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.generation = 3;
        bundle.head.primary_device_id = f.secondary;
        bundle.head.last_event_at = at(200);
        bundle.head.last_operation = LastOperationRow {
            id: Some(DeviceOperationId::new()),
            kind: Some(LastOperationKindRow::Promote),
            recorded_at: Some(at(200)),
            resulting_primary_device_id: Some(f.secondary),
            target_device_id: Some(f.secondary),
            from_device_id: Some(f.primary),
            reauth_method: Some(ReauthMethodRow::RecoveryKey),
            transfer_path: Some(TransferPathRow::BackupRestore),
            vault_snapshot_id: Some(VaultSnapshotId::new()),
            ..LastOperationRow::empty()
        };
        store.seed_bundle(bundle).unwrap();
        let mut snap = snapshot(&f);
        snap.primary_device_id = f.secondary;
        let operation = DeviceOperationId::new();
        let error = store
            .promote_primary(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                3,
                operation,
                f.secondary,
                &snap,
                PromotionEvidence::ExactRetry {
                    receipt: backup_receipt(&f, operation, VaultSnapshotId::new(), 300),
                },
                policy(),
                at(300),
            )
            .unwrap_err();
        assert_eq!(
            error,
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
    }
    fn stored_bundle(
        store: &DeviceRegistryBundleStore,
        account_id: AccountId,
    ) -> DeviceRegistryBundle {
        store
            .lock()
            .unwrap()
            .get(&account_id)
            .unwrap()
            .bundle
            .clone()
    }

    fn stored_operation_refs(
        store: &DeviceRegistryBundleStore,
        account_id: AccountId,
    ) -> Vec<StoredDeviceOperationRef> {
        store
            .lock()
            .unwrap()
            .get(&account_id)
            .unwrap()
            .operation_refs
            .clone()
    }

    fn cancel_assertion(
        f: &Fx,
        pending_id: PendingDeviceEnrollmentId,
        actor: DeviceId,
        now_offset: i64,
    ) -> VerifiedPendingDeviceCancellationAssertion {
        VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
            f.account,
            pending_id,
            actor,
            at(now_offset - 10),
            at(now_offset + 100),
            fixture_session_id(f.account, actor).session_binding(),
        )
    }

    fn revoke_grant(
        f: &Fx,
        operation: DeviceOperationId,
        actor: DeviceId,
        target: DeviceId,
        method: ReauthenticationMethod,
        now_offset: i64,
    ) -> SensitiveActionGrant {
        authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(actor),
                device_trust: if actor == f.primary {
                    DeviceTrustState::TrustedPrimary
                } else {
                    DeviceTrustState::TrustedSecondary
                },
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            SensitiveAction::RevokeDevice {
                target_device: target,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.account,
                    Some(actor),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    SensitiveAction::RevokeDevice {
                        target_device: target,
                    },
                    method,
                    at(now_offset - 10),
                    at(now_offset + 100),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    fixture_session_id(f.account, actor).session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now_offset),
        )
        .unwrap()
    }

    /// Genesis tại 0 (gen 1) + begin ứng viên tại 100 (gen 2).
    fn genesis_and_begin(
        store: &DeviceRegistryBundleStore,
        f: &Fx,
        candidate: DeviceId,
    ) -> PendingDeviceEnrollmentId {
        assert_eq!(genesis_ok(store, f).generation(), 1);
        let pending_id = PendingDeviceEnrollmentId::new();
        let outcome = store
            .begin_pending_device(
                f.account,
                candidate,
                test_session(store, f.account, candidate),
                1,
                &snapshot(f),
                assertion(f, pending_id, candidate, 100),
                policy(),
                at(100),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );
        pending_id
    }

    /// Genesis + begin + enroll máy phụ tại 200 (gen 3, last-op
    /// enroll đủ trục); trả định danh thao tác enroll.
    fn genesis_begin_enroll_secondary(
        store: &DeviceRegistryBundleStore,
        f: &Fx,
    ) -> DeviceOperationId {
        let pending_id = genesis_and_begin(store, f, f.secondary);
        let operation = DeviceOperationId::new();
        let outcome = store
            .enroll_device(
                f.account,
                f.primary,
                test_session(store, f.account, f.primary),
                2,
                operation,
                f.secondary,
                &snapshot(f),
                trusted_evidence(f, operation, f.secondary, pending_id, 200),
                policy(),
                at(200),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        operation
    }

    #[test]
    fn evidence_session_binding_enforced_at_store_direct() {
        let f = fx();
        let store = new_store();
        genesis_ok(&store, &f);
        let pending_id = PendingDeviceEnrollmentId::new();
        // Begin bind phiên khác hẳn scope gọi thẳng store:
        // ScopeSessionMismatch,
        // pending_id không bị đốt.
        assert_eq!(
            store
                .begin_pending_device(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    1,
                    &snapshot(&f),
                    VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                        f.account,
                        pending_id,
                        f.secondary,
                        binding(),
                        at(90),
                        at(200),
                        AuthSessionId::from_server_issued(Uuid::new_v4())
                            .unwrap()
                            .session_binding(),
                    ),
                    policy(),
                    at(100),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeSessionMismatch
        );
        store
            .begin_pending_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                1,
                &snapshot(&f),
                assertion(&f, pending_id, f.secondary, 110),
                policy(),
                at(110),
            )
            .unwrap();
        // Cancel bind phiên khác: mismatch; bound actor: qua.
        assert_eq!(
            store
                .cancel_pending_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    2,
                    &snapshot(&f),
                    VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                        f.account,
                        pending_id,
                        f.primary,
                        at(140),
                        at(250),
                        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap().session_binding(),
                    ),
                    policy(),
                    at(150),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeSessionMismatch
        );
        store
            .cancel_pending_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                &snapshot(&f),
                cancel_assertion(&f, pending_id, f.primary, 160),
                policy(),
                at(160),
            )
            .unwrap();
        // Recovery enroll bind phiên khác: mismatch, operation không
        // bị đốt; bound ứng viên cùng operation: qua. Phiên ứng
        // viên đã chết theo cancel nên đăng nhập lại trước.
        fresh_test_session(&store, f.account, f.secondary);
        let pending_id = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                3,
                &snapshot(&f),
                assertion(&f, pending_id, f.secondary, 200),
                policy(),
                at(200),
            )
            .unwrap();
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    4,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    EnrollmentEvidence::RecoveryKey(
                        VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification_with_session(
                            f.account,
                            operation,
                            f.secondary,
                            pending_id,
                            binding(),
                            at(240),
                            at(350),
                            AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap().session_binding(),
                        ),
                    ),
                    policy(),
                    at(250),
                    None,
                )
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeSessionMismatch
        );
        let outcome = store
            .enroll_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                4,
                operation,
                f.secondary,
                &snapshot(&f),
                recovery_evidence(&f, operation, f.secondary, pending_id, 260),
                policy(),
                at(260),
                None,
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
    }

    #[test]
    fn direct_promote_composite_presenter_destination_only_session_and_cas_ids_reusable() {
        direct_promote_composite_with_authority(false);
    }

    #[test]
    fn m5_nondefault_authority_survives_composite() {
        direct_promote_composite_with_authority(true);
    }

    fn direct_promote_composite_with_authority(historical: bool) {
        // Convert từ test token-binding cũ sang composite-level:
        // token không còn nộp qua bundle được, binding suy từ
        // scope session. Presenter máy nguồn bị chối
        // ScopeDeviceMismatch kể cả generation sai (kiểm
        // destination khớp transfer trước CAS), phiên chết bị
        // chối ScopeSessionMismatch, CAS sai bị chối
        // CasConflict — cả ba abort không đốt ba operation id,
        // trạng thái không đổi; presenter máy đích + phiên sống
        // + CAS đúng cùng ba id qua, commit swap registry +
        // completed staged transfer.
        let f = fx();
        let store = new_store();
        genesis_ok(&store, &f);
        let authority = historical.then(|| m5_seed_historical_authority(&store, &f));
        let pending_id = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                1,
                &snapshot(&f),
                assertion(&f, pending_id, f.secondary, 100),
                policy(),
                at(100),
            )
            .unwrap();
        let enroll_op = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                2,
                enroll_op,
                f.secondary,
                &snapshot(&f),
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 150),
                policy(),
                at(150),
                None,
            )
            .unwrap();
        let effectuate_id = VaultTransferOperationId::new();
        let promote_op = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        for expected_generation in [999, 3] {
            assert_eq!(
                prepare_direct_composite(
                    &store,
                    &f,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    expected_generation,
                    effectuate_id,
                    promote_op,
                    complete_id,
                    300,
                )
                .unwrap_err(),
                DeviceRegistryBundleError::ScopeDeviceMismatch,
                "expected_generation={expected_generation}"
            );
        }
        // Phiên chết (chưa register) của máy đích.
        assert_eq!(
            prepare_direct_composite(
                &store,
                &f,
                f.secondary,
                AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap(),
                3,
                effectuate_id,
                promote_op,
                complete_id,
                300,
            )
            .unwrap_err(),
            DeviceRegistryBundleError::ScopeSessionMismatch
        );
        // CAS sai, presenter/phiên đúng.
        assert_eq!(
            prepare_direct_composite(
                &store,
                &f,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                999,
                effectuate_id,
                promote_op,
                complete_id,
                300,
            )
            .unwrap_err(),
            DeviceRegistryBundleError::CasConflict
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(360),
                )
                .unwrap(),
            3
        );
        // Cùng ba id qua được: abort không đốt id. Prepared giữ
        // completed staged transfer + effects ba pha, registry
        // chưa swap tới commit.
        let prepared = prepare_direct_composite(
            &store,
            &f,
            f.secondary,
            test_session(&store, f.account, f.secondary),
            3,
            effectuate_id,
            promote_op,
            complete_id,
            300,
        )
        .unwrap();
        assert_eq!(
            prepared.transfer().phase(),
            duovault_domain::vault_transfer::VaultTransferPhase::Completed
        );
        let (outcome, transfer, committed) = prepared.commit_promoted();
        assert!(store.bundles.try_lock().is_err());
        drop(committed);
        if let Some(expected) = &authority {
            m5_assert_historical_authority(&store, &f, expected);
        }
        assert_eq!(outcome.effectuate_effects.len(), 1);
        assert_eq!(outcome.promote_effects.len(), 3);
        assert_eq!(outcome.complete_effects.len(), 2);
        assert_eq!(transfer.last_operation().id, complete_id);
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    at(360),
                )
                .unwrap(),
            4
        );
        let aggregate = store
            .load_registry(
                f.account,
                &ExpectedDeviceBinding {
                    account_id: f.account,
                    generation: 4,
                    primary_device_id: f.secondary,
                },
                at(360),
            )
            .unwrap();
        assert_eq!(aggregate.primary_device_id(), f.secondary);
        assert_eq!(aggregate.last_operation().unwrap().id, promote_op);
    }

    #[test]
    fn m5_genesis_commit_is_single_use_and_retains_guard() {
        let f = fx();
        let store = new_store();
        let (request, otp, vault) = genesis_args(&f, f.primary, 0);
        let (prepared, _) = store.prepare_genesis_registry(request, otp, vault).unwrap();
        let committed = prepared.commit();
        assert_eq!(committed.generation(), 1);
        assert!(store.bundles.try_lock().is_err());
        drop(committed);
        assert!(store.bundles.try_lock().is_ok());
        // Type-level pins: the function pointer must consume the token.
        let _: fn(PreparedGenesisRegistry<'static>) -> CommittedGenesisRegistry<'static> =
            PreparedGenesisRegistry::commit;
        let _: fn(PreparedPromotePrimary<'static>) -> DeviceRegistryOutcome =
            PreparedPromotePrimary::commit;
        let _: fn(
            PreparedEffectuatePromoteComplete<'static>,
        ) -> (
            EffectuatePromoteCompleteOutcome,
            VaultTransfer,
            CommittedVaultPromotion<'static>,
        ) = PreparedEffectuatePromoteComplete::commit_promoted;
    }

    #[test]
    fn genesis_prepare_wrapper_binds_account_and_operation_to_fingerprint() {
        // Wrapper từ prepare bundle: cả hai trục đối chiếu
        // khớp fingerprint của chính bundle đã plan, `Debug`
        // che. Cùng `account_id` nhưng operation khác (store
        // riêng) cho wrapper operation khác — trục bind chống
        // transplant mà đối chiếu account đơn độc không thấy.
        let f = fx();
        let store = new_store();
        let (request, otp, vault) = genesis_args(&f, f.primary, 0);
        let (prepared, parts) = store.prepare_genesis_registry(request, otp, vault).unwrap();
        assert_eq!(parts.operation_ledger.account_id(), f.account);
        assert_eq!(
            parts.operation_ledger.account_id(),
            parts.fingerprint.account_id()
        );
        assert_eq!(parts.operation_ledger.operation_id(), f.operation);
        assert_eq!(
            parts.operation_ledger.operation_id(),
            parts.fingerprint.operation_id()
        );
        assert_eq!(
            format!("{:?}", parts.operation_ledger),
            "PlannedOperationLedgerGenesis(..)"
        );
        // Drop prepared + parts là rollback sạch: genesis thật
        // sau đó vẫn thành công trên cùng store.
        drop(parts);
        drop(prepared);
        assert_eq!(genesis_ok(&store, &f).generation(), 1);

        let other_operation = Fx {
            operation: AccountCreationOperationId::new(),
            ..f
        };
        let other_store = new_store();
        let (request, otp, vault) = genesis_args(&other_operation, f.primary, 0);
        let (_prepared, other_parts) = other_store
            .prepare_genesis_registry(request, otp, vault)
            .unwrap();
        assert_eq!(other_parts.operation_ledger.account_id(), f.account);
        assert_eq!(
            other_parts.operation_ledger.operation_id(),
            other_operation.operation
        );
        assert_ne!(other_parts.operation_ledger.operation_id(), f.operation);
    }

    #[test]
    fn genesis_create_exact_load_and_begin_next() {
        let f = fx();
        let store = new_store();
        let outcome = genesis_ok(&store, &f);
        assert_eq!(outcome.generation(), 1);
        // Genesis: ba aggregate authority trong bundle, năm remainder,
        // generation 6x1 + audit/operation 2, fingerprint exact.
        let remainder = outcome.remainder();
        {
            let bundles = store.lock().unwrap();
            let authority = &bundles.get(&f.account).unwrap().authority;
            assert_eq!(authority.email_change.account_id(), f.account);
            assert_eq!(authority.email_change.generation(), 1);
            assert_eq!(authority.email_change.created_at(), at(0));
            assert_eq!(authority.account_closure.account_id(), f.account);
            assert_eq!(authority.account_closure.generation(), 1);
            assert_eq!(authority.account_closure.created_at(), at(0));
            assert_eq!(authority.account_lock.account_id(), f.account);
            assert_eq!(
                authority.account_lock.state(),
                duovault_domain::account_lock::AccountLockState::Unlocked
            );
            assert_eq!(authority.account_lock.lock_epoch(), 0);
            assert_eq!(authority.account_lock.generation(), 1);
        }
        assert_eq!(remainder.vault_backup().account_id(), f.account);
        assert_eq!(remainder.vault_backup().generation(), 1);
        assert_eq!(remainder.vault_backup().created_at(), at(0));
        assert_eq!(remainder.audit_log().account_id(), f.account);
        assert_eq!(remainder.audit_log().generation(), 2);
        assert_eq!(remainder.audit_log().tracked_count(), 1);
        assert_eq!(remainder.quota_ledger().account_id(), f.account);
        assert_eq!(remainder.quota_ledger().generation(), 1);
        assert_eq!(remainder.quota_ledger().created_at(), at(0));
        assert_eq!(remainder.operation_ledger().account_id(), f.account);
        assert_eq!(remainder.operation_ledger().generation(), 2);
        assert_eq!(remainder.device_directive_ledger().account_id(), f.account);
        assert_eq!(remainder.device_directive_ledger().generation(), 1);
        let fingerprint = remainder.fingerprint();
        assert_eq!(fingerprint.operation_id(), f.operation);
        assert_eq!(fingerprint.account_id(), f.account);
        assert_eq!(fingerprint.email_identity(), f.email);
        assert_eq!(fingerprint.device_id(), f.primary);
        assert_eq!(fingerprint.backup_operation_id(), f.backup_operation);
        assert_eq!(fingerprint.recovery_setup(), RecoverySetup::File);
        let bundle = stored_bundle(&store, f.account);
        assert_eq!(bundle.head.account_id, f.account);
        assert_eq!(bundle.head.primary_device_id, f.primary);
        assert_eq!(bundle.head.generation, 1);
        assert_eq!(bundle.head.created_at, at(0));
        assert_eq!(bundle.head.last_event_at, at(0));
        assert_eq!(bundle.head.last_operation, LastOperationRow::empty());
        assert_eq!(bundle.head.pending_slot, PendingSlotRow::empty());
        assert_eq!(bundle.entries.len(), 1);
        assert_eq!(bundle.entries[0].device_id, f.primary);
        assert_eq!(bundle.entries[0].status, DeviceStatusRow::Active);
        assert_eq!(bundle.entries[0].enrolled_at, at(0));
        assert_eq!(bundle.entries[0].revoked_at, None);
        assert!(bundle.refs.is_empty());
        let aggregate = store
            .load_registry(f.account, &expected(&f, 1), at(0))
            .unwrap();
        assert_eq!(aggregate.generation(), 1);
        assert_eq!(aggregate.active_primary_device_id(), Some(f.primary));
        assert_eq!(aggregate.devices().len(), 1);
        assert_eq!(aggregate.last_operation(), None);
        assert_eq!(aggregate.pending_device(), None);
        // Begin tiếp được ngay sau genesis.
        let pending_id = PendingDeviceEnrollmentId::new();
        let outcome = store
            .begin_pending_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                1,
                &snapshot(&f),
                assertion(&f, pending_id, f.secondary, 100),
                policy(),
                at(100),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, 2), at(100))
            .unwrap();
        assert_eq!(aggregate.pending_device().unwrap().pending_id, pending_id);
    }

    #[test]
    fn genesis_plan_errors_leave_store_empty_no_reservation() {
        // Từng lớp lỗi plan: gắn kết OTP lệch, cửa sổ hết hạn,
        // availability Unavailable/Unknown, va UUID, policy hỏng.
        // Store rỗng sau mỗi lỗi, genesis hợp lệ sau đó thành
        // công ngay cả max_bundles = 1.
        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 1,
                max_entries_per_bundle: 1,
                max_refs_per_bundle: 1,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        let (request, _otp, vault) = genesis_args(&f, f.primary, 0);
        let bad_otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
            f.account,
            f.operation,
            EmailIdentityId::new(),
            at(-60),
            at(240),
        );
        assert_eq!(
            store
                .create_genesis_registry(request, bad_otp, vault)
                .unwrap_err(),
            GenesisRegistryError::Plan(AccountCreationError::EmailOtpAssertionMismatch)
        );
        let (request, otp, vault) = genesis_args(&f, f.primary, 0);
        let expired_otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
            f.account,
            f.operation,
            f.email,
            at(-600),
            at(-1),
        );
        let _ = otp;
        assert!(matches!(
            store
                .create_genesis_registry(request, expired_otp, vault)
                .unwrap_err(),
            GenesisRegistryError::Plan(_)
        ));
        let (request, otp, _vault) = genesis_args(&f, f.primary, 0);
        let bad_vault = VerifiedVaultGenesisAssertion::from_server_verification(
            f.account,
            f.operation,
            f.secondary,
            RecoverySetup::File,
            at(-60),
            at(240),
        );
        assert_eq!(
            store
                .create_genesis_registry(request, otp, bad_vault)
                .unwrap_err(),
            GenesisRegistryError::Plan(AccountCreationError::VaultGenesisAssertionMismatch)
        );
        for availability in [
            EmailIdentityAvailability::Unavailable,
            EmailIdentityAvailability::Unknown,
        ] {
            let (request, otp, vault) = genesis_args_with(&f, f.primary, 0, availability);
            assert!(matches!(
                store
                    .create_genesis_registry(request, otp, vault)
                    .unwrap_err(),
                GenesisRegistryError::Plan(_)
            ));
        }
        let (mut request, otp, vault) = genesis_args(&f, f.primary, 0);
        request.email_identity = EmailIdentityId::from_uuid(f.account.as_uuid()).unwrap();
        assert!(matches!(
            store
                .create_genesis_registry(request, otp, vault)
                .unwrap_err(),
            GenesisRegistryError::Plan(_)
        ));
        let (mut request, otp, vault) = genesis_args(&f, f.primary, 0);
        request.policy.max_assertion_window_seconds = 0;
        assert_eq!(
            store
                .create_genesis_registry(request, otp, vault)
                .unwrap_err(),
            GenesisRegistryError::Plan(AccountCreationError::InvalidPolicy)
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );
        // Không rò reservation: genesis hợp lệ qua với trần 1/1/1.
        assert_eq!(genesis_ok(&store, &f).generation(), 1);
    }

    #[test]
    fn genesis_duplicate_exact_and_different_already_seeded_no_overwrite() {
        let f = fx();
        let store = new_store();
        genesis_ok(&store, &f);
        let before = stored_bundle(&store, f.account);
        // Trùng exact intent (khẳng định tươi), khác thiết bị
        // đầu, khác mốc: đều AlreadySeeded, không AlreadyApplied,
        // không ghi đè, không phân biệt.
        for (initial, now_offset) in [(f.primary, 0), (f.third, 0), (f.primary, 50)] {
            assert_eq!(
                genesis_err(&store, &f, initial, now_offset),
                GenesisRegistryError::Bundle(DeviceRegistryBundleError::AlreadySeeded)
            );
            assert_eq!(stored_bundle(&store, f.account), before);
        }
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            1
        );
        // Bundle seed sẵn (chỉ test) cũng chặn genesis.
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let before = stored_bundle(&store, f.account);
        assert_eq!(
            genesis_err(&store, &f, f.primary, 0),
            GenesisRegistryError::Bundle(DeviceRegistryBundleError::AlreadySeeded)
        );
        assert_eq!(stored_bundle(&store, f.account), before);
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );
    }

    #[test]
    fn genesis_plan_first_precedence_no_oracle() {
        // Tài khoản đã tồn tại + khẳng định hỏng -> lỗi plan,
        // không AlreadySeeded; store đầy + khẳng định hỏng ->
        // lỗi plan, không CapacityFull.
        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 1,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        genesis_ok(&store, &f);
        for target in [f, fx()] {
            let (request, _otp, vault) = genesis_args(&target, target.primary, 0);
            let bad_otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
                target.account,
                target.operation,
                EmailIdentityId::new(),
                at(-60),
                at(240),
            );
            assert_eq!(
                store
                    .create_genesis_registry(request, bad_otp, vault)
                    .unwrap_err(),
                GenesisRegistryError::Plan(AccountCreationError::EmailOtpAssertionMismatch)
            );
        }
        // public_code generic duy nhất mọi biến thể genesis.
        for error in [
            GenesisRegistryError::Plan(AccountCreationError::InvalidPolicy),
            GenesisRegistryError::Bundle(DeviceRegistryBundleError::AlreadySeeded),
            GenesisRegistryError::Bundle(DeviceRegistryBundleError::CapacityFull),
            GenesisRegistryError::Bundle(DeviceRegistryBundleError::Poisoned),
        ] {
            assert_eq!(error.public_code(), "account.creation_not_available");
        }
    }

    #[test]
    fn genesis_capacity_full_but_existing_already_seeded() {
        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 1,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        genesis_ok(&store, &f);
        let other = fx();
        assert_eq!(
            genesis_err(&store, &other, other.primary, 0),
            GenesisRegistryError::Bundle(DeviceRegistryBundleError::CapacityFull)
        );
        // Tồn tại kiểm trước capacity: tài khoản cũ vẫn
        // AlreadySeeded khi store đã đầy.
        assert_eq!(
            genesis_err(&store, &f, f.primary, 0),
            GenesisRegistryError::Bundle(DeviceRegistryBundleError::AlreadySeeded)
        );
        assert_eq!(
            store
                .generation(
                    other.account,
                    other.primary,
                    test_session(&store, other.account, other.primary),
                    at(0)
                )
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );
    }

    #[test]
    fn genesis_concurrent_exactly_one_wins() {
        // Cùng tài khoản exact intent: một Ok, một AlreadySeeded.
        let f = fx();
        let store = Arc::new(new_store());
        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                let (request, otp, vault) = genesis_args(&f, f.primary, 0);
                store
                    .create_genesis_registry(request, otp, vault)
                    .map(|outcome| outcome.generation())
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| **r == Ok(1)).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| {
                    **r == Err(GenesisRegistryError::Bundle(
                        DeviceRegistryBundleError::AlreadySeeded,
                    ))
                })
                .count(),
            1
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            1
        );
        // Khác tài khoản, max_bundles = 1: một Ok, một CapacityFull.
        let store = Arc::new(
            DeviceRegistryBundleStore::new(
                DeviceRegistryBundleStoreLimits {
                    max_bundles: 1,
                    max_entries_per_bundle: 32,
                    max_refs_per_bundle: 64,
                    max_operation_refs_per_bundle: 64,
                },
                crate::session_registry::SessionLedger::new(4096).unwrap(),
                crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
            )
            .unwrap(),
        );
        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = Arc::clone(&store);
            let target = fx();
            handles.push(std::thread::spawn(move || {
                let (request, otp, vault) = genesis_args(&target, target.primary, 0);
                store
                    .create_genesis_registry(request, otp, vault)
                    .map(|outcome| outcome.generation())
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| **r == Ok(1)).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| {
                    **r == Err(GenesisRegistryError::Bundle(
                        DeviceRegistryBundleError::CapacityFull,
                    ))
                })
                .count(),
            1
        );
    }

    #[test]
    fn cancel_primary_and_candidate_exact_reload() {
        for (actor_is_primary, expected_canceller) in [
            (true, PendingDeviceCanceller::Primary),
            (false, PendingDeviceCanceller::Candidate),
        ] {
            let f = fx();
            // Entries/refs đầy đúng trần: cancel không
            // CapacityFull vì không thêm entry/ref.
            let store = DeviceRegistryBundleStore::new(
                DeviceRegistryBundleStoreLimits {
                    max_bundles: 8,
                    max_entries_per_bundle: 1,
                    max_refs_per_bundle: 1,
                    max_operation_refs_per_bundle: 64,
                },
                crate::session_registry::SessionLedger::new(4096).unwrap(),
                crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
            )
            .unwrap();
            let pending_id = genesis_and_begin(&store, &f, f.secondary);
            let actor = if actor_is_primary {
                f.primary
            } else {
                f.secondary
            };
            let before = stored_bundle(&store, f.account);
            let outcome = store
                .cancel_pending_device(
                    f.account,
                    actor,
                    test_session(&store, f.account, actor),
                    2,
                    &snapshot(&f),
                    cancel_assertion(&f, pending_id, actor, 200),
                    policy(),
                    at(200),
                )
                .unwrap();
            match outcome {
                PendingDeviceOutcome::PendingCancelled { effects } => {
                    assert_eq!(effects.len(), 1);
                    assert!(matches!(
                        effects[0],
                        DeviceRegistryEffect::NotifyPendingDeviceCancelled {
                            pending_id: effect_pending,
                            candidate_device_id,
                            cancelled_by,
                        } if effect_pending == pending_id
                            && candidate_device_id == f.secondary
                            && cancelled_by == expected_canceller
                    ));
                }
                _ => panic!("cancel phải PendingCancelled"),
            }
            assert_eq!(
                store
                    .generation(
                        f.account,
                        f.primary,
                        test_session(&store, f.account, f.primary),
                        at(0)
                    )
                    .unwrap(),
                3
            );
            let bundle = stored_bundle(&store, f.account);
            assert_eq!(bundle.entries, before.entries);
            assert_eq!(bundle.refs, before.refs);
            assert_eq!(bundle.head.last_operation, LastOperationRow::empty());
            assert_eq!(bundle.head.pending_slot.pending_id, Some(pending_id));
            assert_eq!(
                bundle.head.pending_slot.candidate_device_id,
                Some(f.secondary)
            );
            assert_eq!(bundle.head.pending_slot.fingerprint_digest, Some([7; 32]));
            assert_eq!(bundle.head.pending_slot.platform_digest, Some([9; 32]));
            assert_eq!(bundle.head.pending_slot.digest_version, Some(1));
            assert_eq!(
                bundle.head.pending_slot.status,
                Some(PendingStatusRow::Cancelled)
            );
            assert_eq!(bundle.head.pending_slot.created_at, Some(at(100)));
            assert_eq!(bundle.head.pending_slot.expires_at, Some(at(1_000)));
            assert_eq!(bundle.head.pending_slot.terminal_at, Some(at(200)));
            assert_eq!(bundle.head.pending_slot.cancelled_by_device_id, Some(actor));
            let aggregate = store
                .load_registry(f.account, &expected(&f, 3), at(200))
                .unwrap();
            let slot = aggregate.pending_device().unwrap();
            assert_eq!(slot.pending_id, pending_id);
            assert_eq!(slot.candidate_device_id, f.secondary);
            assert_eq!(slot.binding, binding());
            assert_eq!(slot.status, PendingDeviceStatus::Cancelled);
            assert_eq!(slot.created_at, at(100));
            assert_eq!(slot.expires_at, at(1_000));
            assert_eq!(slot.terminal_at, Some(at(200)));
            assert_eq!(slot.cancelled_by_device_id, Some(actor));
            assert_eq!(aggregate.last_operation(), None);
            assert_eq!(aggregate.devices().len(), 1);
            assert_eq!(aggregate.active_primary_device_id(), Some(f.primary));
        }
    }

    #[test]
    fn cancel_after_enroll_keeps_last_operation_and_refs() {
        let f = fx();
        let store = new_store();
        let enroll_operation = genesis_begin_enroll_secondary(&store, &f);
        let pending_id = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                3,
                &snapshot(&f),
                assertion(&f, pending_id, f.third, 300),
                policy(),
                at(300),
            )
            .unwrap();
        let before = stored_bundle(&store, f.account);
        let outcome = store
            .cancel_pending_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                4,
                &snapshot(&f),
                cancel_assertion(&f, pending_id, f.primary, 400),
                policy(),
                at(400),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCancelled { .. }
        ));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            5
        );
        let bundle = stored_bundle(&store, f.account);
        assert_eq!(bundle.entries, before.entries);
        assert_eq!(bundle.refs, before.refs);
        assert_eq!(bundle.head.last_operation, before.head.last_operation);
        let aggregate = store
            .load_registry(f.account, &expected(&f, 5), at(400))
            .unwrap();
        assert_eq!(aggregate.last_operation().unwrap().id, enroll_operation);
        assert_eq!(aggregate.devices().len(), 2);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Cancelled
        );
    }

    #[test]
    fn cancel_retry_already_applied_cas_and_other_actor_domain() {
        let f = fx();
        let store = new_store();
        let pending_id = genesis_and_begin(&store, &f, f.secondary);
        store
            .cancel_pending_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                &snapshot(&f),
                cancel_assertion(&f, pending_id, f.primary, 200),
                policy(),
                at(200),
            )
            .unwrap();
        let after = stored_bundle(&store, f.account);
        // Retry exact cùng actor, generation hiện tại sau hủy.
        let outcome = store
            .cancel_pending_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                &snapshot(&f),
                cancel_assertion(&f, pending_id, f.primary, 250),
                policy(),
                at(250),
            )
            .unwrap();
        assert!(matches!(outcome, PendingDeviceOutcome::AlreadyApplied));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        assert_eq!(stored_bundle(&store, f.account), after);
        // Generation cũ: CasConflict trước domain.
        assert_eq!(
            store
                .cancel_pending_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    2,
                    &snapshot(&f),
                    cancel_assertion(&f, pending_id, f.primary, 260),
                    policy(),
                    at(260),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::CasConflict
        );
        assert_eq!(stored_bundle(&store, f.account), after);
        // Actor khác (ứng viên, đăng nhập lại sau khi phiên ứng
        // viên bị thu hồi theo cancel) sau hủy bởi máy chính:
        // domain chối.
        assert_eq!(
            store
                .cancel_pending_device(
                    f.account,
                    f.secondary,
                    fresh_test_session(&store, f.account, f.secondary),
                    3,
                    &snapshot(&f),
                    cancel_assertion(&f, pending_id, f.secondary, 270),
                    policy(),
                    at(270),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::Domain(DeviceRegistryError::PendingAlreadyCancelled)
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        assert_eq!(stored_bundle(&store, f.account), after);
    }

    #[test]
    fn cancel_rejects_leave_bundle_unchanged() {
        let f = fx();
        let store = new_store();
        let pending_id = genesis_and_begin(&store, &f, f.secondary);
        let before = stored_bundle(&store, f.account);
        let other = fx();
        // NotFound trước snapshot/CAS/domain.
        assert_eq!(
            store
                .cancel_pending_device(
                    other.account,
                    f.primary,
                    test_session(&store, other.account, f.primary),
                    2,
                    &snapshot(&f),
                    cancel_assertion(&f, pending_id, f.primary, 200),
                    policy(),
                    at(200),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );
        // SnapshotMismatch trước CAS/domain.
        let mut wrong_snapshot = snapshot(&f);
        wrong_snapshot.account_id = other.account;
        assert_eq!(
            store
                .cancel_pending_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    99,
                    &wrong_snapshot,
                    cancel_assertion(&f, pending_id, f.primary, 200),
                    policy(),
                    at(200),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::SnapshotMismatch
        );
        // CasConflict: domain không gọi.
        assert_eq!(
            store
                .cancel_pending_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    1,
                    &snapshot(&f),
                    cancel_assertion(&f, pending_id, f.primary, 200),
                    policy(),
                    at(200),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::CasConflict
        );
        // Domain chối actor lạ: passthrough, bundle nguyên vẹn.
        assert_eq!(
            store
                .cancel_pending_device(
                    f.account,
                    f.third,
                    test_session(&store, f.account, f.third),
                    2,
                    &snapshot(&f),
                    cancel_assertion(&f, pending_id, f.third, 200),
                    policy(),
                    at(200),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::Domain(DeviceRegistryError::PendingCancelNotAllowed)
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );
        assert_eq!(stored_bundle(&store, f.account), before);
        let aggregate = store
            .load_registry(f.account, &expected(&f, 2), at(200))
            .unwrap();
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
    }

    #[test]
    fn cancel_concurrent_one_wins_other_cas_conflict() {
        let f = Arc::new(fx());
        let store = Arc::new(new_store());
        let pending_id = genesis_and_begin(&store, &f, f.secondary);
        let mut handles = Vec::new();
        for _ in 0..2 {
            let f = Arc::clone(&f);
            let store = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                store.cancel_pending_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    2,
                    &snapshot(&f),
                    cancel_assertion(&f, pending_id, f.primary, 200),
                    policy(),
                    at(200),
                )
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Ok(PendingDeviceOutcome::PendingCancelled { .. })))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(DeviceRegistryBundleError::CasConflict)))
                .count(),
            1
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
    }
    #[test]
    fn revoke_secondary_vault_password_exact_reload() {
        let f = fx();
        // Entries/refs đầy đúng trần: revoke không CapacityFull.
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 2,
                max_refs_per_bundle: 1,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        genesis_begin_enroll_secondary(&store, &f);
        let before = stored_bundle(&store, f.account);
        let operation = DeviceOperationId::new();
        let outcome = store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    300,
                ),
                policy(),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        match outcome {
            DeviceRegistryOutcome::Revoked { effects } => {
                assert!(effects.iter().any(|effect| matches!(
                    effect,
                    DeviceRegistryEffect::NotifyDeviceRevoked { device_id }
                        if *device_id == f.secondary
                )));
                assert!(!effects.iter().any(|effect| matches!(
                    effect,
                    DeviceRegistryEffect::RequireVaultWipeOnNextConnect { .. }
                )));
            }
            _ => panic!("revoke phải Revoked"),
        }
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        let bundle = stored_bundle(&store, f.account);
        assert_eq!(bundle.refs, before.refs);
        assert_eq!(bundle.head.pending_slot, before.head.pending_slot);
        assert_eq!(bundle.head.primary_device_id, f.primary);
        let row = bundle.head.last_operation;
        assert_eq!(row.id, Some(operation));
        assert_eq!(row.kind, Some(LastOperationKindRow::Revoke));
        assert_eq!(row.recorded_at, Some(at(300)));
        assert_eq!(row.resulting_primary_device_id, Some(f.primary));
        assert_eq!(row.target_device_id, Some(f.secondary));
        assert_eq!(row.actor_device_id, Some(f.primary));
        assert_eq!(row.reauth_method, Some(ReauthMethodRow::VaultPassword));
        assert_eq!(row.was_primary, Some(false));
        // Trục enroll/promote rỗng exact.
        assert_eq!(row.from_device_id, None);
        assert_eq!(row.enrollment_method, None);
        assert_eq!(row.transfer_path, None);
        assert_eq!(row.vault_snapshot_id, None);
        assert!(row.enroll_axes_all_null());
        assert!(row.promote_axes_all_null());
        let aggregate = store
            .load_registry(f.account, &expected(&f, 4), at(300))
            .unwrap();
        assert_eq!(aggregate.primary_device_id(), f.primary);
        assert_eq!(aggregate.active_primary_device_id(), Some(f.primary));
        let secondary = aggregate.device(f.secondary).unwrap();
        assert_eq!(secondary.status, DeviceStatus::Revoked);
        assert_eq!(secondary.revoked_at, Some(at(300)));
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
        let last = aggregate.last_operation().unwrap();
        assert_eq!(last.id, operation);
        assert_eq!(last.recorded_at, at(300));
        assert_eq!(last.resulting_primary_device_id, f.primary);
        assert_eq!(last.outcome, DeviceRecordedOutcome::Revoked);
        assert_eq!(
            last.fingerprint,
            DeviceOperationFingerprint::Revoke {
                target_device_id: f.secondary,
                actor_device_id: Some(f.primary),
                method: ReauthenticationMethod::VaultPassword,
                was_primary: false,
            }
        );
    }

    #[test]
    fn revoke_primary_by_secondary_vault_and_recovery() {
        for (method, method_row) in [
            (
                ReauthenticationMethod::VaultPassword,
                ReauthMethodRow::VaultPassword,
            ),
            (
                ReauthenticationMethod::RecoveryKey,
                ReauthMethodRow::RecoveryKey,
            ),
        ] {
            let f = fx();
            let store = new_store();
            genesis_begin_enroll_secondary(&store, &f);
            let operation = DeviceOperationId::new();
            let outcome = store
                .revoke_device(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    3,
                    operation,
                    f.primary,
                    &snapshot(&f),
                    revoke_grant(&f, operation, f.secondary, f.primary, method, 300),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap();
            match outcome {
                DeviceRegistryOutcome::Revoked { effects } => {
                    assert!(effects.iter().any(|effect| matches!(
                        effect,
                        DeviceRegistryEffect::RequireVaultWipeOnNextConnect { device_id }
                            if *device_id == f.primary
                    )));
                    assert!(effects.iter().any(|effect| matches!(
                        effect,
                        DeviceRegistryEffect::NotifyDeviceRevoked { device_id }
                            if *device_id == f.primary
                    )));
                }
                _ => panic!("revoke phải Revoked"),
            }
            assert_eq!(
                store
                    .generation(
                        f.account,
                        f.secondary,
                        test_session(&store, f.account, f.secondary),
                        at(0)
                    )
                    .unwrap(),
                4
            );
            let bundle = stored_bundle(&store, f.account);
            // Con trỏ primary giữ nguyên, trỏ máy đã thu hồi.
            assert_eq!(bundle.head.primary_device_id, f.primary);
            assert_eq!(
                bundle.head.last_operation.kind,
                Some(LastOperationKindRow::Revoke)
            );
            assert_eq!(bundle.head.last_operation.target_device_id, Some(f.primary));
            assert_eq!(
                bundle.head.last_operation.actor_device_id,
                Some(f.secondary)
            );
            assert_eq!(bundle.head.last_operation.reauth_method, Some(method_row));
            assert_eq!(bundle.head.last_operation.was_primary, Some(true));
            assert_eq!(
                bundle.head.last_operation.resulting_primary_device_id,
                Some(f.primary)
            );
            let aggregate = store
                .load_registry(f.account, &expected(&f, 4), at(300))
                .unwrap();
            assert_eq!(aggregate.primary_device_id(), f.primary);
            assert_eq!(aggregate.active_primary_device_id(), None);
            assert_eq!(
                aggregate.device(f.primary).unwrap().status,
                DeviceStatus::Revoked
            );
            assert_eq!(
                aggregate.device(f.secondary).unwrap().status,
                DeviceStatus::Active
            );
            assert_eq!(
                aggregate.last_operation().unwrap().fingerprint,
                DeviceOperationFingerprint::Revoke {
                    target_device_id: f.primary,
                    actor_device_id: Some(f.secondary),
                    method,
                    was_primary: true,
                }
            );
        }
    }

    #[test]
    fn revoke_recovery_secondary_and_adapter_rejects_leave_bundle_unchanged() {
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        let before = stored_bundle(&store, f.account);
        let other = fx();
        // NotFound trước snapshot/CAS/domain.
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    other.account,
                    f.primary,
                    test_session(&store, other.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );
        // SnapshotMismatch trước CAS/domain.
        let mut wrong_snapshot = snapshot(&f);
        wrong_snapshot.account_id = other.account;
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    99,
                    operation,
                    f.secondary,
                    &wrong_snapshot,
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::SnapshotMismatch
        );
        // CasConflict: domain không gọi, grant cháy.
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    2,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::CasConflict
        );
        // Khóa khôi phục thu máy phụ: domain chối passthrough.
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::RecoveryKey,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::Domain(DeviceRegistryError::GrantMethodNotAllowed)
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        assert_eq!(stored_bundle(&store, f.account), before);
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(300))
            .unwrap();
        assert_eq!(
            aggregate.device(f.secondary).unwrap().status,
            DeviceStatus::Active
        );
    }

    #[test]
    fn revoke_retry_already_applied_cas_and_operation_conflict() {
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        let operation = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    300,
                ),
                policy(),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        let after = stored_bundle(&store, f.account);
        // Retry exact grant tươi, generation hiện tại sau thu hồi.
        let outcome = store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                4,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    350,
                ),
                policy(),
                at(350),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        assert_eq!(stored_bundle(&store, f.account), after);
        // Generation cũ: CasConflict trước domain.
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        360,
                    ),
                    policy(),
                    at(360),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::CasConflict
        );
        assert_eq!(stored_bundle(&store, f.account), after);
        // Cùng operation-id khác phương thức: bản ghi sổ Applied
        // không khớp method nên không ack-candidate, sổ chối
        // AlreadyConsumed trước domain, không swap.
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    4,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::BiometricCurrentSet,
                        370,
                    ),
                    policy(),
                    at(370),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::AlreadyConsumed)
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        assert_eq!(stored_bundle(&store, f.account), after);
    }

    #[test]
    fn revoke_concurrent_one_wins_other_cas_conflict() {
        let f = Arc::new(fx());
        let store = Arc::new(new_store());
        genesis_begin_enroll_secondary(&store, &f);
        let mut handles = Vec::new();
        for _ in 0..2 {
            let f = Arc::clone(&f);
            let store = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                let operation = DeviceOperationId::new();
                store.revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Ok(DeviceRegistryOutcome::Revoked { .. })))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(DeviceRegistryBundleError::CasConflict)))
                .count(),
            1
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, 4), at(300))
            .unwrap();
        assert_eq!(
            aggregate.device(f.secondary).unwrap().status,
            DeviceStatus::Revoked
        );
    }
    #[test]
    fn grandfather_blocks_cancel_and_revoke() {
        // Grandfather enroll thường: derivation unsupported chặn
        // cancel/revoke trước domain, cấm bypass/heal.
        let f = fx();
        let store = new_store();
        let bundle = recovery_enroll_bundle(&f);
        let pending_id = bundle.head.pending_slot.pending_id.unwrap();
        store.seed_bundle(bundle).unwrap();
        let before = stored_bundle(&store, f.account);
        assert_eq!(
            store
                .cancel_pending_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    &snapshot(&f),
                    cancel_assertion(&f, pending_id, f.primary, 300),
                    policy(),
                    at(300),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        assert_eq!(stored_bundle(&store, f.account), before);

        // Grandfather promote backup_restore cũng chặn cả hai.
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.head.generation = 3;
        bundle.head.primary_device_id = f.secondary;
        bundle.head.last_event_at = at(200);
        bundle.head.last_operation = LastOperationRow {
            id: Some(DeviceOperationId::new()),
            kind: Some(LastOperationKindRow::Promote),
            recorded_at: Some(at(200)),
            resulting_primary_device_id: Some(f.secondary),
            target_device_id: Some(f.secondary),
            from_device_id: Some(f.primary),
            reauth_method: Some(ReauthMethodRow::RecoveryKey),
            transfer_path: Some(TransferPathRow::BackupRestore),
            vault_snapshot_id: Some(VaultSnapshotId::new()),
            ..LastOperationRow::empty()
        };
        store.seed_bundle(bundle).unwrap();
        let before = stored_bundle(&store, f.account);
        let mut snap = snapshot(&f);
        snap.primary_device_id = f.secondary;
        assert_eq!(
            store
                .cancel_pending_device(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    3,
                    &snap,
                    cancel_assertion(&f, PendingDeviceEnrollmentId::new(), f.secondary, 300),
                    policy(),
                    at(300),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    3,
                    operation,
                    f.primary,
                    &snap,
                    revoke_grant(
                        &f,
                        operation,
                        f.secondary,
                        f.primary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        assert_eq!(stored_bundle(&store, f.account), before);
    }

    #[test]
    fn cancel_legacy_enroll_last_operation_fails_closed_without_swap() {
        // Đầu sổ LegacyEnroll (legacy-provable, trục fingerprint
        // rỗng) begin được, nhưng cancel giữ nguyên last-op nên
        // record→hàng không map exact được: adapter phải chối
        // InvalidBundle fail-closed, không swap/heal, slot vẫn
        // Pending và generation không tăng. Khóa ở tầng adapter,
        // không chỉ unit last_operation_row.
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let pending_id = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                2,
                &snapshot(&f),
                assertion(&f, pending_id, f.third, 200),
                policy(),
                at(200),
            )
            .unwrap();
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        // Tiền đề: last-op derivation đúng là LegacyEnroll.
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(200))
            .unwrap();
        assert!(matches!(
            aggregate.last_operation().unwrap().fingerprint,
            DeviceOperationFingerprint::LegacyEnroll {
                candidate_device_id,
                ..
            } if candidate_device_id == f.secondary
        ));
        let before = stored_bundle(&store, f.account);
        // Thử hai lần: lần nào cũng InvalidBundle, bundle nguyên
        // vẹn từng trục, không lần nào swap một phần.
        for now_offset in [300, 400] {
            assert_eq!(
                store
                    .cancel_pending_device(
                        f.account,
                        f.primary,
                        test_session(&store, f.account, f.primary),
                        3,
                        &snapshot(&f),
                        cancel_assertion(&f, pending_id, f.primary, now_offset),
                        policy(),
                        at(now_offset),
                    )
                    .unwrap_err(),
                DeviceRegistryBundleError::InvalidBundle
            );
            assert_eq!(
                store
                    .generation(
                        f.account,
                        f.primary,
                        test_session(&store, f.account, f.primary),
                        at(0)
                    )
                    .unwrap(),
                3
            );
            assert_eq!(stored_bundle(&store, f.account), before);
        }
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(400))
            .unwrap();
        assert_eq!(aggregate.devices().len(), 2);
        let pending = aggregate.pending_device().unwrap();
        assert_eq!(pending.pending_id, pending_id);
        assert_eq!(pending.status, PendingDeviceStatus::Pending);
        assert!(matches!(
            aggregate.last_operation().unwrap().fingerprint,
            DeviceOperationFingerprint::LegacyEnroll { .. }
        ));
    }

    #[test]
    fn revoke_secondary_biometric_current_set_exact_reload() {
        // Sinh trắc current-set là phương thức revoke hợp lệ cho
        // máy phụ: ghi exact trục reauth, reload dựng lại đúng
        // fingerprint, retry exact cùng phương thức là
        // AlreadyApplied không swap.
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        let before = stored_bundle(&store, f.account);
        let operation = DeviceOperationId::new();
        let outcome = store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::BiometricCurrentSet,
                    300,
                ),
                policy(),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        match outcome {
            DeviceRegistryOutcome::Revoked { effects } => {
                assert!(effects.iter().any(|effect| matches!(
                    effect,
                    DeviceRegistryEffect::NotifyDeviceRevoked { device_id }
                        if *device_id == f.secondary
                )));
                assert!(!effects.iter().any(|effect| matches!(
                    effect,
                    DeviceRegistryEffect::RequireVaultWipeOnNextConnect { .. }
                )));
            }
            _ => panic!("revoke phải Revoked"),
        }
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        let bundle = stored_bundle(&store, f.account);
        assert_eq!(bundle.refs, before.refs);
        assert_eq!(bundle.head.pending_slot, before.head.pending_slot);
        assert_eq!(bundle.head.primary_device_id, f.primary);
        let row = bundle.head.last_operation;
        assert_eq!(row.id, Some(operation));
        assert_eq!(row.kind, Some(LastOperationKindRow::Revoke));
        assert_eq!(row.recorded_at, Some(at(300)));
        assert_eq!(row.resulting_primary_device_id, Some(f.primary));
        assert_eq!(row.target_device_id, Some(f.secondary));
        assert_eq!(row.actor_device_id, Some(f.primary));
        assert_eq!(
            row.reauth_method,
            Some(ReauthMethodRow::BiometricCurrentSet)
        );
        assert_eq!(row.was_primary, Some(false));
        assert!(row.enroll_axes_all_null());
        assert!(row.promote_axes_all_null());
        let aggregate = store
            .load_registry(f.account, &expected(&f, 4), at(300))
            .unwrap();
        assert_eq!(aggregate.active_primary_device_id(), Some(f.primary));
        let secondary = aggregate.device(f.secondary).unwrap();
        assert_eq!(secondary.status, DeviceStatus::Revoked);
        assert_eq!(secondary.revoked_at, Some(at(300)));
        let last = aggregate.last_operation().unwrap();
        assert_eq!(last.id, operation);
        assert_eq!(last.outcome, DeviceRecordedOutcome::Revoked);
        assert_eq!(
            last.fingerprint,
            DeviceOperationFingerprint::Revoke {
                target_device_id: f.secondary,
                actor_device_id: Some(f.primary),
                method: ReauthenticationMethod::BiometricCurrentSet,
                was_primary: false,
            }
        );
        // Retry exact grant tươi cùng phương thức sinh trắc,
        // generation hiện tại sau thu hồi: AlreadyApplied.
        let after = stored_bundle(&store, f.account);
        let outcome = store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                4,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::BiometricCurrentSet,
                    350,
                ),
                policy(),
                at(350),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        assert_eq!(stored_bundle(&store, f.account), after);
    }

    #[test]
    fn generation_ceiling_writes_fail_closed_below_ceiling_succeeds() {
        // Trần generation theo CHECK DB: ghi tại MAX_GENERATION
        // phải chối InvalidBundle không swap (begin qua nhánh
        // checked riêng, cancel/revoke qua bundle_from_record),
        // còn ghi từ MAX_GENERATION - 1 phải thành công và chạm
        // đúng trần, reload exact. Seed giả nâng generation của
        // bundle dựng thật để chạm trần mà không chạy 1e9 thao
        // tác. Hình bundle chọn ba thiết bị + last-op enroll để
        // accounting rehydrate domain khả thi ở cả hai nấc
        // (chuyển máy chính qua lại hấp thụ surplus, slot
        // pending tạo cách enroll cuối quá TTL hấp thụ surplus
        // lẻ), nên nhánh trần của adapter là thứ chối chứ không
        // phải Domain InvalidRecord che mất nhánh cần khóa.
        let max_generation = u64::try_from(MAX_GENERATION).unwrap();
        let seeded_at = |mut bundle: DeviceRegistryBundle, generation: i64| {
            bundle.head.generation = generation;
            let store = new_store();
            store.seed_bundle(bundle).unwrap();
            store
        };
        let f = fx();
        let fourth = DeviceId::new();
        let source = new_store();
        genesis_begin_enroll_secondary(&source, &f);
        let third_pending = PendingDeviceEnrollmentId::new();
        source
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&source, f.account, f.third),
                3,
                &snapshot(&f),
                assertion(&f, third_pending, f.third, 300),
                policy(),
                at(300),
            )
            .unwrap();
        let enroll_operation = DeviceOperationId::new();
        source
            .enroll_device(
                f.account,
                f.primary,
                test_session(&source, f.account, f.primary),
                4,
                enroll_operation,
                f.third,
                &snapshot(&f),
                trusted_evidence(&f, enroll_operation, f.third, third_pending, 400),
                policy(),
                at(400),
                Some(expected_grant_binding()),
            )
            .unwrap();
        let pending_id = PendingDeviceEnrollmentId::new();
        source
            .begin_pending_device(
                f.account,
                fourth,
                test_session(&source, f.account, fourth),
                5,
                &snapshot(&f),
                assertion(&f, pending_id, fourth, 2_000),
                policy(),
                at(2_000),
            )
            .unwrap();
        assert_eq!(
            source
                .generation(
                    f.account,
                    f.primary,
                    test_session(&source, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            6
        );
        let pending_bundle = stored_bundle(&source, f.account);

        // Cancel dưới trần một nấc: thành công, chạm đúng trần.
        let store = seeded_at(pending_bundle.clone(), MAX_GENERATION - 1);
        let outcome = store
            .cancel_pending_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                MAX_GENERATION - 1,
                &snapshot(&f),
                cancel_assertion(&f, pending_id, f.primary, 2_100),
                policy(),
                at(2_100),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCancelled { .. }
        ));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            MAX_GENERATION
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, max_generation), at(2_100))
            .unwrap();
        assert_eq!(aggregate.generation(), max_generation);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Cancelled
        );
        assert_eq!(aggregate.last_operation().unwrap().id, enroll_operation);

        // Cancel tại trần: InvalidBundle, slot vẫn Pending.
        let store = seeded_at(pending_bundle.clone(), MAX_GENERATION);
        let before = stored_bundle(&store, f.account);
        assert_eq!(
            store
                .cancel_pending_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    MAX_GENERATION,
                    &snapshot(&f),
                    cancel_assertion(&f, pending_id, f.primary, 2_100),
                    policy(),
                    at(2_100),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            MAX_GENERATION
        );
        assert_eq!(stored_bundle(&store, f.account), before);
        let aggregate = store
            .load_registry(f.account, &expected(&f, max_generation), at(2_100))
            .unwrap();
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );

        // Revoke dưới trần một nấc: thành công, chạm đúng trần.
        let store = seeded_at(pending_bundle.clone(), MAX_GENERATION - 1);
        let operation = DeviceOperationId::new();
        let outcome = store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                MAX_GENERATION - 1,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    2_100,
                ),
                policy(),
                at(2_100),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            MAX_GENERATION
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, max_generation), at(2_100))
            .unwrap();
        assert_eq!(aggregate.generation(), max_generation);
        assert_eq!(
            aggregate.device(f.secondary).unwrap().status,
            DeviceStatus::Revoked
        );
        assert_eq!(aggregate.last_operation().unwrap().id, operation);

        // Revoke tại trần: InvalidBundle, máy phụ vẫn Active và
        // last-op enroll cũ nguyên vẹn.
        let store = seeded_at(pending_bundle, MAX_GENERATION);
        let before = stored_bundle(&store, f.account);
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    MAX_GENERATION,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        2_100,
                    ),
                    policy(),
                    at(2_100),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            MAX_GENERATION
        );
        assert_eq!(stored_bundle(&store, f.account), before);
        let aggregate = store
            .load_registry(f.account, &expected(&f, max_generation), at(2_100))
            .unwrap();
        assert_eq!(
            aggregate.device(f.secondary).unwrap().status,
            DeviceStatus::Active
        );
        assert_eq!(aggregate.last_operation().unwrap().id, enroll_operation);

        // Begin thay slot Cancelled: dưới trần chạm đúng trần,
        // tại trần InvalidBundle không swap.
        source
            .cancel_pending_device(
                f.account,
                f.primary,
                test_session(&source, f.account, f.primary),
                6,
                &snapshot(&f),
                cancel_assertion(&f, pending_id, f.primary, 2_100),
                policy(),
                at(2_100),
            )
            .unwrap();
        let cancelled_bundle = stored_bundle(&source, f.account);
        let fifth = DeviceId::new();
        let store = seeded_at(cancelled_bundle.clone(), MAX_GENERATION - 1);
        let new_pending_id = PendingDeviceEnrollmentId::new();
        let outcome = store
            .begin_pending_device(
                f.account,
                fifth,
                test_session(&store, f.account, fifth),
                MAX_GENERATION - 1,
                &snapshot(&f),
                assertion(&f, new_pending_id, fifth, 2_200),
                policy(),
                at(2_200),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            MAX_GENERATION
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, max_generation), at(2_200))
            .unwrap();
        assert_eq!(aggregate.generation(), max_generation);
        assert_eq!(
            aggregate.pending_device().unwrap().pending_id,
            new_pending_id
        );
        let store = seeded_at(cancelled_bundle, MAX_GENERATION);
        let before = stored_bundle(&store, f.account);
        assert_eq!(
            store
                .begin_pending_device(
                    f.account,
                    fifth,
                    test_session(&store, f.account, fifth),
                    MAX_GENERATION,
                    &snapshot(&f),
                    assertion(&f, PendingDeviceEnrollmentId::new(), fifth, 2_200),
                    policy(),
                    at(2_200),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            MAX_GENERATION
        );
        assert_eq!(stored_bundle(&store, f.account), before);
        let aggregate = store
            .load_registry(f.account, &expected(&f, max_generation), at(2_200))
            .unwrap();
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Cancelled
        );
    }

    #[test]
    fn probe_owner_primary_device_active_secondary_revoked_unknown_absent() {
        // Primary Active qua; secondary/unknown/vắng bundle
        // chối; head còn trỏ máy Revoked chối dù phiên/raw
        // trông như primary.
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let probe = store
            .probe_owner_primary_device(f.account, f.primary, at(100))
            .unwrap();
        assert_eq!(format!("{probe:?}"), "PresenterDeviceProbe(..)");
        assert_eq!(format!("{probe:#?}"), "PresenterDeviceProbe(..)");
        drop(probe);
        assert_eq!(
            store
                .probe_owner_primary_device(f.account, f.secondary, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeDeviceMismatch
        );
        assert_eq!(
            store
                .probe_owner_primary_device(f.account, f.third, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeDeviceMismatch
        );
        assert_eq!(
            store
                .probe_owner_primary_device(AccountId::new(), f.primary, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );

        let revoked_store = new_store();
        revoked_store
            .seed_bundle(revoked_primary_bundle(&f))
            .unwrap();
        assert_eq!(
            revoked_store
                .probe_owner_primary_device(f.account, f.primary, at(300))
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeDeviceMismatch
        );
        // Máy phụ Active cũng không phải primary hiện tại.
        assert_eq!(
            revoked_store
                .probe_owner_primary_device(f.account, f.secondary, at(300))
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeDeviceMismatch
        );
    }

    #[test]
    fn join4_closed_candidate_real_aggregate_denied_without_new_seam() {
        use duovault_domain::account_closure::{
            AccountClosurePolicy, AccountClosureSnapshot, ActiveVaultTransferState,
            BackupDisposition, ClosureConfirmationEvidence, PlanItem,
        };
        use duovault_domain::ids::{AccountClosureId, AccountClosureOperationId};
        crate::session_ledger_cross_tests::join_review::assert_join4_closed_candidate_denied(
            |store, candidate| {
                let operation = AccountClosureOperationId::new();
                let action = SensitiveAction::DeleteAccount;
                let grant = authorize_sensitive_action(
                    SensitiveActionContext {
                        account_id: candidate.account_id(),
                        account_state: AccountState::Active,
                        device_id: Some(candidate.device_id()),
                        device_trust: DeviceTrustState::TrustedPrimary,
                        session_authentication: SessionAuthentication::TrustedDevice,
                        restriction: AccountRestriction::None,
                    },
                    action,
                    Some(
                        VerifiedReauthentication::from_server_verification_with_binding_and_session(
                            candidate.account_id(),
                            Some(candidate.device_id()),
                            SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                            action,
                            ReauthenticationMethod::VaultPassword,
                            at(250),
                            at(550),
                            SensitiveGrantBinding {
                                param_digest: [1; 32],
                                fence_digest: [2; 32],
                                audience_digest: [3; 32],
                                digest_version: 1,
                            },
                            candidate.session_id().session_binding(),
                        ),
                    ),
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: 300,
                    },
                    at(250),
                )
                .unwrap();
                // This is inside the store's existing private test module:
                // mutate the real aggregate via its domain API, no new seam.
                let mut bundles = store.lock().unwrap();
                let authority = &mut bundles.get_mut(&candidate.account_id()).unwrap().authority;
                let snapshot = AccountClosureSnapshot::new(
                    candidate.account_id(),
                    AccountState::Active,
                    AccountRestriction::None,
                    authority.email_change.current_email_identity(),
                    ActiveVaultTransferState::None,
                    Some(candidate.device_id()),
                    DeviceTrustState::TrustedPrimary,
                );
                let outcome = authority
                    .account_closure
                    .confirm_closure(
                        &snapshot,
                        operation,
                        AccountClosureId::new(),
                        vec![PlanItem::Backup {
                            disposition: BackupDisposition::NoBackup,
                        }],
                        vec![],
                        ClosureConfirmationEvidence::FreshGrant(grant),
                        AccountClosurePolicy {
                            max_grant_window_secs: 300,
                            max_evidence_window_secs: 900,
                            max_plan_items: 10,
                        },
                        at(250),
                    )
                    .unwrap();
                assert_eq!(
                    authority.account_closure.account_state(),
                    AccountState::Inactive
                );
                // No closure facade/effect dispatch yet. Even retaining the
                // fake live session, canonical closed state must deny join.
                drop(outcome);
            },
        );
    }

    #[test]
    fn m3_snapshot_before_account_locked_cannot_begin_pending_device() {
        use duovault_domain::account_lock::{
            AccountLockAuthority, AccountLockPasskeyState, AccountLockReason, AccountLockSnapshot,
        };
        use duovault_domain::ids::{AccountLockId, AccountLockOperationId};
        let f = fx();
        let store = new_store();
        let _genesis = genesis_ok(&store, &f);
        let stale = snapshot(&f);
        let operation = AccountLockOperationId::new();
        let action = SensitiveAction::LockAccount;
        let grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.primary),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            action,
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.account,
                    Some(f.primary),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    at(10),
                    at(100),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    fixture_session_id(f.account, f.primary).session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(10),
        )
        .unwrap();
        {
            let mut bundles = store.lock().unwrap();
            let authority = &mut bundles.get_mut(&f.account).unwrap().authority;
            authority
                .account_lock
                .lock_account(
                    operation,
                    AccountLockId::new(),
                    AccountLockReason::Precautionary,
                    AccountLockAuthority::TrustedDevice(grant),
                    &AccountLockSnapshot {
                        account_id: f.account,
                        account_state: AccountState::Active,
                        device_id: Some(f.primary),
                        device_trust: DeviceTrustState::TrustedPrimary,
                        restriction: AccountRestriction::None,
                        current_email_identity: f.email,
                        current_recovery_key_version: 1,
                        defensive_passkey_state: AccountLockPasskeyState::Active,
                    },
                    at(10),
                )
                .unwrap();
            assert!(matches!(
                authority.account_lock.restriction(None),
                AccountRestriction::Locked { .. }
            ));
        }
        let result = store.begin_pending_device(
            f.account,
            f.secondary,
            test_session(&store, f.account, f.secondary),
            1,
            &stale,
            assertion(&f, PendingDeviceEnrollmentId::new(), f.secondary, 100),
            policy(),
            at(100),
        );
        assert!(result.is_err());
    }

    #[test]
    fn m1_live_presenter_corrupt_bundle_denies_before_operation() {
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.entries.push(entry(&f, f.primary, 0));
        bundle.entries = sorted_entries(bundle.entries);
        store.seed_bundle(bundle).unwrap();
        let session = test_session(&store, f.account, f.primary);
        let mut ran = false;
        let result =
            store.with_live_presenter_session(f.account, f.primary, session, at(100), |_, _| {
                ran = true;
            });
        assert!(result.is_err());
        assert!(!ran);
    }

    #[test]
    fn probe_owner_primary_device_corrupt_and_grandfather_fail_closed() {
        // Entry trùng: raw head trỏ primary + entry Active
        // trông đúng, derivation vẫn chối (cấm đọc head thô).
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.entries.push(entry(&f, f.primary, 0));
        bundle.entries = sorted_entries(bundle.entries);
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .probe_owner_primary_device(f.account, f.primary, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );

        // Head lệch tài khoản trình: bundle lưu dưới khóa
        // f.account nhưng head khai tài khoản khác; raw
        // primary/entry trông đúng vẫn chối.
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        store
            .bundles
            .lock()
            .unwrap()
            .get_mut(&f.account)
            .unwrap()
            .rows
            .bundle
            .head
            .account_id = AccountId::new();
        assert_eq!(
            store
                .probe_owner_primary_device(f.account, f.primary, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::SnapshotMismatch
        );

        // Grandfather enroll thiếu trục: unsupported
        // fail-closed, không hạ cấp/bịa trục để qua probe.
        let f = fx();
        let store = new_store();
        let mut bundle = recovery_enroll_bundle(&f);
        bundle.head.last_operation = enroll_op(
            f.secondary,
            Some(f.primary),
            EnrollmentMethodRow::TrustedDeviceApproval,
            200,
            f.primary,
        );
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .probe_owner_primary_device(f.account, f.primary, at(200))
                .unwrap_err(),
            DeviceRegistryBundleError::UnsupportedLastOperationAxes
        );
    }

    #[test]
    fn probe_owner_primary_device_guard_holds_bundles_lock_until_drop() {
        // Guard probe giữ khóa bundles: register_session và
        // mutation (revoke_session) ở thread khác không xong
        // khi còn giữ, xong sau drop.
        let f = fx();
        let store = Arc::new(new_store());
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let probe = store
            .probe_owner_primary_device(f.account, f.primary, at(100))
            .unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<&'static str>();
        let register_store = Arc::clone(&store);
        let register_tx = done_tx.clone();
        let session = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        let register_thread = std::thread::spawn(move || {
            let result =
                register_store.register_session(f.account, f.primary, session, at(0), at(10_000));
            assert!(result.is_ok());
            register_tx.send("register").unwrap();
        });
        let revoke_store = Arc::clone(&store);
        let revoke_thread = std::thread::spawn(move || {
            let result = revoke_store.revoke_session(f.account, session);
            assert!(result.is_ok());
            done_tx.send("revoke").unwrap();
        });
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "thao tác bundle xong trong lúc probe còn giữ guard"
        );
        drop(probe);
        let mut finished = [
            done_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            done_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
        ];
        finished.sort_unstable();
        assert_eq!(finished, ["register", "revoke"]);
        register_thread.join().unwrap();
        revoke_thread.join().unwrap();
    }

    #[test]
    fn probe_active_presenter_device_primary_secondary_revoked_unknown_absent() {
        // Primary và secondary Active đều qua (không đòi
        // primary); unknown/vắng bundle chối; Debug guard che.
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let probe = store
            .probe_active_presenter_device(f.account, f.primary, at(100))
            .unwrap();
        assert_eq!(format!("{probe:?}"), "PresenterDeviceProbe(..)");
        assert_eq!(format!("{probe:#?}"), "PresenterDeviceProbe(..)");
        drop(probe);
        drop(
            store
                .probe_active_presenter_device(f.account, f.secondary, at(100))
                .unwrap(),
        );
        assert_eq!(
            store
                .probe_active_presenter_device(f.account, f.third, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeDeviceMismatch
        );
        assert_eq!(
            store
                .probe_active_presenter_device(AccountId::new(), f.primary, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );

        // Primary đã Revoked nhưng head còn trỏ nó: presenter
        // là chính máy Revoked đó chối, secondary Active qua
        // (không đòi primary còn sống).
        let revoked_store = new_store();
        revoked_store
            .seed_bundle(revoked_primary_bundle(&f))
            .unwrap();
        assert_eq!(
            revoked_store
                .probe_active_presenter_device(f.account, f.primary, at(300))
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeDeviceMismatch
        );
        drop(
            revoked_store
                .probe_active_presenter_device(f.account, f.secondary, at(300))
                .unwrap(),
        );

        // Secondary đã Revoked: presenter secondary chối,
        // primary Active vẫn qua.
        let mut bundle = revoked_primary_bundle(&f);
        bundle.head.last_operation.target_device_id = Some(f.secondary);
        bundle.head.last_operation.actor_device_id = Some(f.primary);
        bundle.head.last_operation.was_primary = Some(false);
        for entry in &mut bundle.entries {
            if entry.device_id == f.primary {
                entry.status = DeviceStatusRow::Active;
                entry.revoked_at = None;
            } else {
                entry.status = DeviceStatusRow::Revoked;
                entry.revoked_at = Some(at(300));
            }
        }
        let revoked_secondary_store = new_store();
        revoked_secondary_store.seed_bundle(bundle).unwrap();
        assert_eq!(
            revoked_secondary_store
                .probe_active_presenter_device(f.account, f.secondary, at(300))
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeDeviceMismatch
        );
        drop(
            revoked_secondary_store
                .probe_active_presenter_device(f.account, f.primary, at(300))
                .unwrap(),
        );
    }

    #[test]
    fn probe_active_presenter_device_corrupt_grandfather_poison_fail_closed() {
        // Entry trùng: raw secondary Active trông đúng,
        // derivation vẫn chối (cấm đọc head/entries thô).
        let f = fx();
        let store = new_store();
        let mut bundle = legacy_two_bundle(&f);
        bundle.entries.push(entry(&f, f.secondary, 100));
        bundle.entries = sorted_entries(bundle.entries);
        store.seed_bundle(bundle).unwrap();
        assert_eq!(
            store
                .probe_active_presenter_device(f.account, f.secondary, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );

        // Head lệch tài khoản trình: raw trông đúng vẫn chối.
        let f = fx();
        let store = new_store();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        store
            .bundles
            .lock()
            .unwrap()
            .get_mut(&f.account)
            .unwrap()
            .rows
            .bundle
            .head
            .account_id = AccountId::new();
        assert_eq!(
            store
                .probe_active_presenter_device(f.account, f.secondary, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::SnapshotMismatch
        );

        // Grandfather enroll thiếu trục: unsupported
        // fail-closed cho cả primary lẫn secondary.
        let f = fx();
        let store = new_store();
        let mut bundle = recovery_enroll_bundle(&f);
        bundle.head.last_operation = enroll_op(
            f.secondary,
            Some(f.primary),
            EnrollmentMethodRow::TrustedDeviceApproval,
            200,
            f.primary,
        );
        store.seed_bundle(bundle).unwrap();
        for device in [f.primary, f.secondary] {
            assert_eq!(
                store
                    .probe_active_presenter_device(f.account, device, at(200))
                    .unwrap_err(),
                DeviceRegistryBundleError::UnsupportedLastOperationAxes
            );
        }

        // Mutex poison: fail-closed, không Ok dối.
        let f = fx();
        let store = Arc::new(new_store());
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let poison_store = Arc::clone(&store);
        let poison_thread = std::thread::spawn(move || {
            let _guard = poison_store.bundles.lock().unwrap();
            panic!("poison bundles mutex for probe test");
        });
        assert!(poison_thread.join().is_err());
        assert_eq!(
            store
                .probe_active_presenter_device(f.account, f.primary, at(100))
                .unwrap_err(),
            DeviceRegistryBundleError::Poisoned
        );
    }

    #[test]
    fn genesis_operation_bind_preserved_through_all_swaps_and_seed_none() {
        // Bind operation genesis sống qua đủ 5 swap
        // begin/cancel/enroll/promote/revoke: probe đúng
        // operation + thiết bị ceremony (primary genesis)
        // present sau mỗi bước, kể cả promote rời khỏi nó và
        // revoke chính nó; operation khác không present.
        let f = fx();
        let store = new_store();
        let probe = |store: &DeviceRegistryBundleStore| {
            store
                .probe_genesis_bundle(f.account, f.operation, f.primary)
                .unwrap()
                .present()
        };
        assert_eq!(genesis_ok(&store, &f).generation(), 1);
        assert!(probe(&store));
        assert!(
            !store
                .probe_genesis_bundle(f.account, AccountCreationOperationId::new(), f.primary,)
                .unwrap()
                .present()
        );
        // Begin gen 2, cancel gen 3.
        let first_pending = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                1,
                &snapshot(&f),
                assertion(&f, first_pending, f.secondary, 100),
                policy(),
                at(100),
            )
            .unwrap();
        assert!(probe(&store));
        store
            .cancel_pending_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                &snapshot(&f),
                cancel_assertion(&f, first_pending, f.primary, 200),
                policy(),
                at(200),
            )
            .unwrap();
        assert!(probe(&store));
        // Begin lại gen 4, enroll gen 5.
        let second_pending = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.secondary,
                fresh_test_session(&store, f.account, f.secondary),
                3,
                &snapshot(&f),
                assertion(&f, second_pending, f.secondary, 300),
                policy(),
                at(300),
            )
            .unwrap();
        assert!(probe(&store));
        let enroll_operation = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                4,
                enroll_operation,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, enroll_operation, f.secondary, second_pending, 400),
                policy(),
                at(400),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(probe(&store));
        // Promote secondary gen 6 qua composite bundle
        // presenter máy đích: primary genesis rời ghế.
        let promote_operation = DeviceOperationId::new();
        let prepared = prepare_direct_composite(
            &store,
            &f,
            f.secondary,
            test_session(&store, f.account, f.secondary),
            5,
            VaultTransferOperationId::new(),
            promote_operation,
            VaultTransferOperationId::new(),
            500,
        )
        .unwrap();
        let (_outcome, _transfer, committed) = prepared.commit_promoted();
        assert!(store.bundles.try_lock().is_err());
        drop(committed);
        assert!(probe(&store));
        // Revoke chính thiết bị ceremony gen 7 bởi primary mới.
        let mut snap = snapshot(&f);
        snap.primary_device_id = f.secondary;
        let revoke_operation = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                6,
                revoke_operation,
                f.primary,
                &snap,
                revoke_grant(
                    &f,
                    revoke_operation,
                    f.secondary,
                    f.primary,
                    ReauthenticationMethod::VaultPassword,
                    600,
                ),
                policy(),
                at(600),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(probe(&store));

        // Seed clone từ bundle genesis thật: provenance None
        // nên probe cùng operation/thiết bị vẫn không present.
        let seeded = new_store();
        seeded
            .seed_bundle(stored_bundle(&store, f.account))
            .unwrap();
        assert!(!probe(&seeded));
    }

    #[test]
    fn e2e_genesis_begin_cancel_begin_enroll_revoke() {
        let f = fx();
        let store = new_store();
        // Genesis gen 1.
        assert_eq!(genesis_ok(&store, &f).generation(), 1);
        // Begin gen 2, cancel gen 3.
        let first_pending = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                1,
                &snapshot(&f),
                assertion(&f, first_pending, f.secondary, 100),
                policy(),
                at(100),
            )
            .unwrap();
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );
        store
            .cancel_pending_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                &snapshot(&f),
                cancel_assertion(&f, first_pending, f.primary, 200),
                policy(),
                at(200),
            )
            .unwrap();
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            3
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(200))
            .unwrap();
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Cancelled
        );
        assert_eq!(aggregate.last_operation(), None);
        // Begin định danh mới cùng ứng viên gen 4, enroll gen 5.
        // Phiên ứng viên cũ đã thu hồi theo cancel: đăng nhập lại.
        let second_pending = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.secondary,
                fresh_test_session(&store, f.account, f.secondary),
                3,
                &snapshot(&f),
                assertion(&f, second_pending, f.secondary, 300),
                policy(),
                at(300),
            )
            .unwrap();
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, 4), at(300))
            .unwrap();
        assert_eq!(
            aggregate.pending_device().unwrap().pending_id,
            second_pending
        );
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Pending
        );
        let enroll_operation = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                4,
                enroll_operation,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, enroll_operation, f.secondary, second_pending, 400),
                policy(),
                at(400),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            5
        );
        let aggregate = store
            .load_registry(f.account, &expected(&f, 5), at(400))
            .unwrap();
        assert_eq!(aggregate.devices().len(), 2);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
        // Revoke máy phụ gen 6, reload exact.
        let revoke_operation = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                5,
                revoke_operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    revoke_operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    500,
                ),
                policy(),
                at(500),
                expected_grant_binding(),
            )
            .unwrap();
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            6
        );
        assert_eq!(stored_bundle(&store, f.account).refs.len(), 2);
        let aggregate = store
            .load_registry(f.account, &expected(&f, 6), at(500))
            .unwrap();
        assert_eq!(aggregate.generation(), 6);
        assert_eq!(aggregate.active_primary_device_id(), Some(f.primary));
        assert_eq!(
            aggregate.device(f.secondary).unwrap().status,
            DeviceStatus::Revoked
        );
        assert_eq!(aggregate.last_operation().unwrap().id, revoke_operation);
        assert_eq!(
            aggregate.pending_device().unwrap().status,
            PendingDeviceStatus::Consumed
        );
    }

    #[test]
    fn bundle_from_record_and_revoke_row_fail_closed() {
        let f = fx();
        // Cờ require_last_operation tường minh: genesis/cancel
        // nhận None thành hàng rỗng, enroll/promote/revoke bắt Some.
        let aggregate = AccountDeviceRegistry::create(f.account, f.primary, at(0));
        assert_eq!(
            bundle_from_record(&aggregate, None, true).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        let bundle = bundle_from_record(&aggregate, None, false).unwrap();
        assert_eq!(bundle.head.generation, 1);
        assert_eq!(bundle.head.last_operation, LastOperationRow::empty());
        assert!(bundle.refs.is_empty());
        // LegacyEnroll không map record→hàng.
        let legacy = DeviceLastOperation {
            id: DeviceOperationId::new(),
            fingerprint: DeviceOperationFingerprint::LegacyEnroll {
                candidate_device_id: f.secondary,
                method: EnrollmentMethod::PrimaryDeviceApproval,
                approver_device_id: Some(f.primary),
            },
            outcome: DeviceRecordedOutcome::Enrolled,
            recorded_at: at(100),
            resulting_primary_device_id: f.primary,
        };
        assert_eq!(
            last_operation_row(legacy).unwrap_err(),
            DeviceRegistryBundleError::InvalidBundle
        );
        // Revoke lệch trục: actor None/trùng đích, was_primary
        // lệch primary kết quả, khóa khôi phục đích phụ, outcome
        // lệch — mọi nhánh InvalidBundle.
        let revoke = |actor: Option<DeviceId>,
                      target: DeviceId,
                      method: ReauthenticationMethod,
                      was_primary: bool,
                      outcome: DeviceRecordedOutcome| DeviceLastOperation {
            id: DeviceOperationId::new(),
            fingerprint: DeviceOperationFingerprint::Revoke {
                target_device_id: target,
                actor_device_id: actor,
                method,
                was_primary,
            },
            outcome,
            recorded_at: at(300),
            resulting_primary_device_id: f.primary,
        };
        for last in [
            revoke(
                None,
                f.secondary,
                ReauthenticationMethod::VaultPassword,
                false,
                DeviceRecordedOutcome::Revoked,
            ),
            revoke(
                Some(f.secondary),
                f.secondary,
                ReauthenticationMethod::VaultPassword,
                false,
                DeviceRecordedOutcome::Revoked,
            ),
            revoke(
                Some(f.primary),
                f.secondary,
                ReauthenticationMethod::VaultPassword,
                true,
                DeviceRecordedOutcome::Revoked,
            ),
            revoke(
                Some(f.primary),
                f.secondary,
                ReauthenticationMethod::RecoveryKey,
                false,
                DeviceRecordedOutcome::Revoked,
            ),
            revoke(
                Some(f.primary),
                f.secondary,
                ReauthenticationMethod::VaultPassword,
                false,
                DeviceRecordedOutcome::Enrolled,
            ),
        ] {
            assert_eq!(
                last_operation_row(last).unwrap_err(),
                DeviceRegistryBundleError::InvalidBundle
            );
        }
        // Revoke hợp lệ map exact, trục enroll/promote rỗng.
        let row = last_operation_row(revoke(
            Some(f.secondary),
            f.primary,
            ReauthenticationMethod::RecoveryKey,
            true,
            DeviceRecordedOutcome::Revoked,
        ))
        .unwrap();
        assert_eq!(row.kind, Some(LastOperationKindRow::Revoke));
        assert_eq!(row.target_device_id, Some(f.primary));
        assert_eq!(row.actor_device_id, Some(f.secondary));
        assert_eq!(row.reauth_method, Some(ReauthMethodRow::RecoveryKey));
        assert_eq!(row.was_primary, Some(true));
        assert!(row.enroll_axes_all_null());
        assert!(row.promote_axes_all_null());
    }

    #[test]
    fn operation_id_aba_enroll_blocked_exact_cross_kind_and_precedence() {
        let f = fx();
        let store = new_store();
        let pending_id = genesis_and_begin(&store, &f, f.secondary);
        let operation_a = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                operation_a,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, operation_a, f.secondary, pending_id, 200),
                policy(),
                at(200),
                Some(expected_grant_binding()),
            )
            .unwrap();
        let operation_b = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation_b,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation_b,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    300,
                ),
                policy(),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        let after_b = stored_bundle(&store, f.account);

        // A-B-A exact (bằng chứng tươi cùng mọi trục): chặn
        // fail-closed tại adapter, không AlreadyApplied, domain
        // không chạy, trạng thái nguyên vẹn.
        let error = store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                4,
                operation_a,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, operation_a, f.secondary, pending_id, 350),
                policy(),
                at(350),
                Some(expected_grant_binding()),
            )
            .unwrap_err();
        assert_eq!(error, DeviceRegistryBundleError::OperationIdAlreadyUsed);
        assert_eq!(format!("{error:?}"), "OperationIdAlreadyUsed");
        assert_eq!(error.public_code(), "device_registry.not_available");
        assert_eq!(stored_bundle(&store, f.account), after_b);

        // Tái dùng A chéo kind: revoke và promote đều bị chặn
        // trước domain, không phân biệt exact/khác trục.
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    4,
                    operation_a,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_a,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        360,
                    ),
                    policy(),
                    at(360),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::OperationIdAlreadyUsed
        );
        // Promote đích là máy vừa bị thu hồi: `test_session`
        // register cho máy `Revoked` bị chối
        // `ScopeDeviceMismatch` và lỗi bị bỏ qua có chủ đích,
        // nên `session_id` trình lên chưa từng tồn tại trong sổ
        // phiên; đối chiếu phiên chặn trước cả trình diện/tái
        // dùng vì phiên không tồn tại (không phải phiên đã
        // register bị thu hồi cùng lần swap revoke — hành vi đó
        // khóa ở test endpoint
        // `session_revoke_device_kills_target_sessions_actor_lives`),
        // vẫn fail-closed không đổi trạng thái.
        assert_eq!(
            store
                .promote_primary(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    4,
                    operation_a,
                    f.secondary,
                    &snapshot(&f),
                    PromotionEvidence::ExactRetry {
                        receipt: backup_receipt(&f, operation_a, VaultSnapshotId::new(), 370),
                    },
                    policy(),
                    at(370),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeSessionMismatch
        );
        assert_eq!(stored_bundle(&store, f.account), after_b);

        // Precedence: generation cũ là CasConflict, snapshot lệch
        // tài khoản là SnapshotMismatch, không lộ tín hiệu tái
        // dùng; tài khoản không tồn tại là NotFound.
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation_a,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_a,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        380,
                    ),
                    policy(),
                    at(380),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::CasConflict
        );
        let other = fx();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    4,
                    operation_a,
                    f.secondary,
                    &snapshot(&other),
                    revoke_grant(
                        &f,
                        operation_a,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        390,
                    ),
                    policy(),
                    at(390),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::SnapshotMismatch
        );
        assert_eq!(
            store
                .revoke_device(
                    other.account,
                    f.primary,
                    test_session(&store, other.account, f.primary),
                    4,
                    operation_a,
                    f.secondary,
                    &snapshot(&other),
                    revoke_grant(
                        &f,
                        operation_a,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        390,
                    ),
                    policy(),
                    at(390),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );
        assert_eq!(stored_bundle(&store, f.account), after_b);

        // Thao tác hợp lệ tiếp theo vẫn qua: begin + enroll máy
        // thứ ba bằng operation-id mới.
        let pending_third = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                4,
                &snapshot(&f),
                assertion(&f, pending_third, f.third, 400),
                policy(),
                at(400),
            )
            .unwrap();
        let operation_c = DeviceOperationId::new();
        let outcome = store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                5,
                operation_c,
                f.third,
                &snapshot(&f),
                trusted_evidence(&f, operation_c, f.third, pending_third, 500),
                policy(),
                at(500),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            6
        );
    }

    #[test]
    fn operation_id_aba_revoke_and_promote_blocked() {
        // Revoke A -> enroll B -> trình lại A grant tươi exact.
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        let operation_a = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation_a,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation_a,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    300,
                ),
                policy(),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        let pending_third = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                4,
                &snapshot(&f),
                assertion(&f, pending_third, f.third, 400),
                policy(),
                at(400),
            )
            .unwrap();
        let operation_b = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                5,
                operation_b,
                f.third,
                &snapshot(&f),
                trusted_evidence(&f, operation_b, f.third, pending_third, 500),
                policy(),
                at(500),
                Some(expected_grant_binding()),
            )
            .unwrap();
        let after_b = stored_bundle(&store, f.account);
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    6,
                    operation_a,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_a,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        550,
                    ),
                    policy(),
                    at(550),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::OperationIdAlreadyUsed
        );
        assert_eq!(stored_bundle(&store, f.account), after_b);

        // Promote A (backup restore) -> enroll B -> trình lại A
        // bằng biên nhận ExactRetry tươi cùng trục: chặn tại
        // adapter, không AlreadyApplied/ExactRetryNotAllowed.
        let f = fx();
        let store = new_store();
        store.seed_bundle(revoked_primary_bundle(&f)).unwrap();
        let operation_a = DeviceOperationId::new();
        let snapshot_id = VaultSnapshotId::new();
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification_with_session(
            f.account,
            operation_a,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            snapshot_id,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(begin_op),
            Some(complete_op),
            Some([5; 32]),
            Some(at(350)),
            Some(1),
            Some(false),
            Some(false),
            at(390),
            at(500),
            fixture_session_id(f.account, f.secondary).session_binding(),
        );
        let assertion_promote =
            VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
                f.account,
                operation_a,
                f.secondary,
                snapshot_id,
                1,
                ReauthenticationMethod::RecoveryKey,
                begin_op,
                complete_op,
                [5; 32],
                1,
                false,
                false,
                at(390),
                at(500),
                fixture_session_id(f.account, f.secondary).session_binding(),
            );
        store
            .promote_primary(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                4,
                operation_a,
                f.secondary,
                &snapshot(&f),
                PromotionEvidence::BackupRestore {
                    assertion: assertion_promote,
                    receipt,
                },
                policy(),
                at(400),
            )
            .unwrap();
        let mut snap = snapshot(&f);
        snap.primary_device_id = f.secondary;
        let pending_third = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                5,
                &snap,
                assertion(&f, pending_third, f.third, 450),
                policy(),
                at(450),
            )
            .unwrap();
        let operation_b = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                6,
                operation_b,
                f.third,
                &snap,
                recovery_evidence(&f, operation_b, f.third, pending_third, 500),
                policy(),
                at(500),
                None,
            )
            .unwrap();
        let after_b = stored_bundle(&store, f.account);
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification_with_session(
            f.account,
            operation_a,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            snapshot_id,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(begin_op),
            Some(complete_op),
            Some([5; 32]),
            Some(at(350)),
            Some(1),
            Some(false),
            Some(false),
            at(540),
            at(650),
            fixture_session_id(f.account, f.secondary).session_binding(),
        );
        assert_eq!(
            store
                .promote_primary(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    7,
                    operation_a,
                    f.secondary,
                    &snap,
                    PromotionEvidence::ExactRetry { receipt },
                    policy(),
                    at(550),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::OperationIdAlreadyUsed
        );
        assert_eq!(stored_bundle(&store, f.account), after_b);
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    at(0)
                )
                .unwrap(),
            7
        );
    }

    #[test]
    fn operation_refs_capacity_full_and_rejected_id_not_consumed() {
        // Trần refs = 0 là InvalidLimits.
        assert_eq!(
            DeviceRegistryBundleStore::new(
                DeviceRegistryBundleStoreLimits {
                    max_bundles: 1,
                    max_entries_per_bundle: 1,
                    max_refs_per_bundle: 1,
                    max_operation_refs_per_bundle: 0,
                },
                crate::session_registry::SessionLedger::new(4096).unwrap(),
                crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
            )
            .unwrap_err(),
            DeviceRegistryBundleError::InvalidLimits
        );

        // Trần refs = 1: A áp dụng, exact-retry A vẫn
        // AlreadyApplied, B mới CapacityFull nguyên trạng và B
        // không bị append (trình lại vẫn CapacityFull, không
        // OperationIdAlreadyUsed); lỗi domain khi đầy thắng
        // capacity.
        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 1,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        let pending_id = genesis_and_begin(&store, &f, f.secondary);
        let operation_a = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                operation_a,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, operation_a, f.secondary, pending_id, 200),
                policy(),
                at(200),
                Some(expected_grant_binding()),
            )
            .unwrap();
        let outcome = store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation_a,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, operation_a, f.secondary, pending_id, 250),
                policy(),
                at(250),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        let after_a = stored_bundle(&store, f.account);
        let operation_b = DeviceOperationId::new();
        for now_offset in [300, 350] {
            assert_eq!(
                store
                    .revoke_device(
                        f.account,
                        f.primary,
                        test_session(&store, f.account, f.primary),
                        3,
                        operation_b,
                        f.secondary,
                        &snapshot(&f),
                        revoke_grant(
                            &f,
                            operation_b,
                            f.primary,
                            f.secondary,
                            ReauthenticationMethod::VaultPassword,
                            now_offset,
                        ),
                        policy(),
                        at(now_offset),
                        expected_grant_binding(),
                    )
                    .unwrap_err(),
                DeviceRegistryBundleError::CapacityFull
            );
            assert_eq!(stored_bundle(&store, f.account), after_a);
        }
        let operation_unknown = DeviceOperationId::new();
        assert!(matches!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation_unknown,
                    f.third,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_unknown,
                        f.primary,
                        f.third,
                        ReauthenticationMethod::VaultPassword,
                        400,
                    ),
                    policy(),
                    at(400),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::Domain(_)
        ));
        assert_eq!(stored_bundle(&store, f.account), after_a);

        // Domain từ chối không tiêu hao id: trình lại cùng id
        // hợp lệ áp dụng được, sau đó A-B-A bị chặn.
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        let operation_x = DeviceOperationId::new();
        assert!(matches!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation_x,
                    f.third,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_x,
                        f.primary,
                        f.third,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::Domain(_)
        ));
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation_x,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation_x,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    350,
                ),
                policy(),
                at(350),
                expected_grant_binding(),
            )
            .unwrap();
        let pending_third = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                4,
                &snapshot(&f),
                assertion(&f, pending_third, f.third, 400),
                policy(),
                at(400),
            )
            .unwrap();
        let operation_y = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                5,
                operation_y,
                f.third,
                &snapshot(&f),
                trusted_evidence(&f, operation_y, f.third, pending_third, 500),
                policy(),
                at(500),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    6,
                    operation_x,
                    f.third,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_x,
                        f.primary,
                        f.third,
                        ReauthenticationMethod::VaultPassword,
                        550,
                    ),
                    policy(),
                    at(550),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::OperationIdAlreadyUsed
        );
    }

    #[test]
    fn operation_refs_seed_cross_account_and_begin_cancel_preserve() {
        // Seed nạp ref last-op: B áp dụng rồi A (last-op seed)
        // bị chặn; ref seed tính vào trần.
        let f = fx();
        let bundle = legacy_two_bundle(&f);
        let operation_a = bundle.head.last_operation.id.unwrap();
        let store = new_store();
        store.seed_bundle(bundle).unwrap();
        let operation_b = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                operation_b,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation_b,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    200,
                ),
                policy(),
                at(200),
                expected_grant_binding(),
            )
            .unwrap();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation_a,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_a,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        250,
                    ),
                    policy(),
                    at(250),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::OperationIdAlreadyUsed
        );

        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 1,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        store.seed_bundle(legacy_two_bundle(&f)).unwrap();
        let operation_b = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    2,
                    operation_b,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_b,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        200,
                    ),
                    policy(),
                    at(200),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::CapacityFull
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            2
        );

        // Khóa theo tài khoản: cùng operation UUID áp dụng ở hai
        // tài khoản khác nhau.
        let store = new_store();
        let f1 = fx();
        let pending1 = genesis_and_begin(&store, &f1, f1.secondary);
        let operation = DeviceOperationId::new();
        store
            .enroll_device(
                f1.account,
                f1.primary,
                test_session(&store, f1.account, f1.primary),
                2,
                operation,
                f1.secondary,
                &snapshot(&f1),
                trusted_evidence(&f1, operation, f1.secondary, pending1, 200),
                policy(),
                at(200),
                Some(expected_grant_binding()),
            )
            .unwrap();
        let f2 = fx();
        let pending2 = genesis_and_begin(&store, &f2, f2.secondary);
        let outcome = store
            .enroll_device(
                f2.account,
                f2.primary,
                test_session(&store, f2.account, f2.primary),
                2,
                operation,
                f2.secondary,
                &snapshot(&f2),
                trusted_evidence(&f2, operation, f2.secondary, pending2, 200),
                policy(),
                at(200),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));

        // Begin/cancel chen giữa không đụng refs: exact-retry A
        // ở generation hiện tại vẫn AlreadyApplied, sau B thì A
        // bị chặn.
        let f = fx();
        let store = new_store();
        let pending_id = genesis_and_begin(&store, &f, f.secondary);
        let operation_a = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                operation_a,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, operation_a, f.secondary, pending_id, 200),
                policy(),
                at(200),
                Some(expected_grant_binding()),
            )
            .unwrap();
        let pending_third = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                3,
                &snapshot(&f),
                assertion(&f, pending_third, f.third, 300),
                policy(),
                at(300),
            )
            .unwrap();
        store
            .cancel_pending_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                4,
                &snapshot(&f),
                cancel_assertion(&f, pending_third, f.primary, 350),
                policy(),
                at(350),
            )
            .unwrap();
        let outcome = store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                5,
                operation_a,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, operation_a, f.secondary, pending_id, 400),
                policy(),
                at(400),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        let operation_b = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                5,
                operation_b,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation_b,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    450,
                ),
                policy(),
                at(450),
                expected_grant_binding(),
            )
            .unwrap();
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    6,
                    operation_a,
                    f.secondary,
                    &snapshot(&f),
                    trusted_evidence(&f, operation_a, f.secondary, pending_id, 500),
                    policy(),
                    at(500),
                    Some(expected_grant_binding()),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::OperationIdAlreadyUsed
        );
    }

    #[test]
    fn operation_id_concurrent_same_id_one_wins_then_aba_blocked() {
        let f = Arc::new(fx());
        let store = Arc::new(
            DeviceRegistryBundleStore::new(
                DeviceRegistryBundleStoreLimits {
                    max_bundles: 8,
                    max_entries_per_bundle: 32,
                    max_refs_per_bundle: 64,
                    max_operation_refs_per_bundle: 3,
                },
                crate::session_registry::SessionLedger::new(4096).unwrap(),
                crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
            )
            .unwrap(),
        );
        genesis_begin_enroll_secondary(&store, &f);
        let operation_a = DeviceOperationId::new();
        let mut handles = Vec::new();
        for _ in 0..2 {
            let f = Arc::clone(&f);
            let store = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                store.revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation_a,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_a,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Ok(DeviceRegistryOutcome::Revoked { .. })))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(DeviceRegistryBundleError::CasConflict)))
                .count(),
            1
        );
        assert_eq!(
            store
                .generation(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    at(0)
                )
                .unwrap(),
            4
        );
        // Refs đầy ba mục sau B (enroll đầu + A + B): A bị chặn,
        // C mới CapacityFull.
        let pending_third = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                4,
                &snapshot(&f),
                assertion(&f, pending_third, f.third, 400),
                policy(),
                at(400),
            )
            .unwrap();
        let operation_b = DeviceOperationId::new();
        store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                5,
                operation_b,
                f.third,
                &snapshot(&f),
                trusted_evidence(&f, operation_b, f.third, pending_third, 500),
                policy(),
                at(500),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    6,
                    operation_a,
                    f.third,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_a,
                        f.primary,
                        f.third,
                        ReauthenticationMethod::VaultPassword,
                        550,
                    ),
                    policy(),
                    at(550),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::OperationIdAlreadyUsed
        );
        let operation_c = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    6,
                    operation_c,
                    f.third,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_c,
                        f.primary,
                        f.third,
                        ReauthenticationMethod::VaultPassword,
                        600,
                    ),
                    policy(),
                    at(600),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::CapacityFull
        );
    }

    #[test]
    fn cancel_pending_active_candidate_seed_rejected_sessions_live() {
        // Nhánh cancel giữ phiên ứng viên đang `Active` không
        // dựng được hợp lệ: begin chối ứng viên đã có trong sổ
        // (`CandidateAlreadyRegistered` ở domain) và rehydrate
        // đòi ứng viên `Pending` chưa từng có entry
        // (`candidate_new`), nên trạng thái đó chỉ tới được qua
        // seed hỏng. Seed như vậy phải bị derivation chối
        // fail-closed trước domain: không swap, phiên actor và
        // phiên ứng viên `Active` đều không bị thu hồi.
        let f = fx();
        let store = new_store();
        let (mut bundle, pending_id) = plain_pending_bundle(&f);
        bundle.entries.push(entry(&f, f.secondary, 50));
        bundle.entries = sorted_entries(bundle.entries);
        store.seed_bundle(bundle).unwrap();
        let primary_session = test_session(&store, f.account, f.primary);
        let candidate_session = test_session(&store, f.account, f.secondary);
        let before = stored_bundle(&store, f.account);
        let error = store
            .cancel_pending_device(
                f.account,
                f.primary,
                primary_session,
                2,
                &snapshot(&f),
                cancel_assertion(&f, pending_id, f.primary, 150),
                policy(),
                at(150),
            )
            .unwrap_err();
        assert!(matches!(error, DeviceRegistryBundleError::Domain(_)));
        assert_eq!(error.public_code(), "device_registry.not_available");
        assert_eq!(stored_bundle(&store, f.account), before);
        assert_eq!(
            store
                .generation(f.account, f.primary, primary_session, at(150))
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .generation(f.account, f.secondary, candidate_session, at(150))
                .unwrap(),
            2
        );
    }

    fn wrong_expected_binding() -> ServerExpectedGrantBinding {
        ServerExpectedGrantBinding::from_server_computation(SensitiveGrantBinding {
            param_digest: [9; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        })
    }

    #[test]
    fn grant_ledger_burn_mismatch_and_cross_kind_blocked() {
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        assert_eq!(store.grant_ledger.len().unwrap(), 1);
        // Binding kỳ vọng lệch grant: cháy khóa, đích vẫn Active,
        // domain không chạy.
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    wrong_expected_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Mismatch)
        );
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(300))
            .unwrap();
        assert_eq!(
            aggregate.device(f.secondary).unwrap().status,
            DeviceStatus::Active
        );
        // Trình exact lại cùng operation_id: AlreadyConsumed.
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        310,
                    ),
                    policy(),
                    at(310),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::AlreadyConsumed)
        );
        // Chéo-kind: operation_id đã cháy ở revoke không dùng cho
        // enroll phê duyệt được (begin máy thứ ba trước).
        let pending_id = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                3,
                &snapshot(&f),
                assertion(&f, pending_id, f.third, 320),
                policy(),
                at(320),
            )
            .unwrap();
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    4,
                    operation,
                    f.third,
                    &snapshot(&f),
                    trusted_evidence(&f, operation, f.third, pending_id, 330),
                    policy(),
                    at(330),
                    Some(expected_grant_binding()),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::AlreadyConsumed)
        );
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
    }

    #[test]
    fn grant_ledger_domain_reject_and_cas_gate_do_not_burn() {
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        let operation = DeviceOperationId::new();
        // Cổng CAS trước prepare: không cháy khóa.
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    2,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::CasConflict
        );
        assert_eq!(store.grant_ledger.len().unwrap(), 1);
        // Domain reject (recovery key thu hồi máy phụ): không ghi
        // sổ, operation_id dùng lại được.
        assert!(matches!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::RecoveryKey,
                        310,
                    ),
                    policy(),
                    at(310),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::Domain(_)
        ));
        assert_eq!(store.grant_ledger.len().unwrap(), 1);
        // Grant tươi đúng cùng operation_id: thành công, sổ +1.
        let outcome = store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    320,
                ),
                policy(),
                at(320),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
    }

    #[test]
    fn grant_ledger_enroll_matrix_and_recovery_untouched() {
        let f = fx();
        let store = new_store();
        let pending_id = genesis_and_begin(&store, &f, f.secondary);
        let operation = DeviceOperationId::new();
        // Approval + None: generic, không cháy, sổ không chạm.
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    2,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    trusted_evidence(&f, operation, f.secondary, pending_id, 200),
                    policy(),
                    at(200),
                    None,
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Mismatch)
        );
        // Recovery + Some: generic, không cháy.
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    2,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    recovery_evidence(&f, operation, f.secondary, pending_id, 210),
                    policy(),
                    at(210),
                    Some(expected_grant_binding()),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Mismatch)
        );
        assert_eq!(store.grant_ledger.len().unwrap(), 0);
        // Recovery + None: thành công, sổ vẫn không chạm.
        let outcome = store
            .enroll_device(
                f.account,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                2,
                operation,
                f.secondary,
                &snapshot(&f),
                recovery_evidence(&f, operation, f.secondary, pending_id, 220),
                policy(),
                at(220),
                None,
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        assert_eq!(store.grant_ledger.len().unwrap(), 0);
    }

    #[test]
    fn grant_ledger_full_fail_closed_but_ack_passes() {
        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(2).unwrap(),
        )
        .unwrap();
        genesis_begin_enroll_secondary(&store, &f);
        let operation = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    300,
                ),
                policy(),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
        // Ack khi sổ đầy vẫn qua, không ghi thêm.
        let outcome = store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                4,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    350,
                ),
                policy(),
                at(350),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
        // Thao tác grant mới khi đầy: LedgerFull, không hiệu ứng.
        let pending_id = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                4,
                &snapshot(&f),
                assertion(&f, pending_id, f.third, 360),
                policy(),
                at(360),
            )
            .unwrap();
        let operation_b = DeviceOperationId::new();
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    5,
                    operation_b,
                    f.third,
                    &snapshot(&f),
                    trusted_evidence(&f, operation_b, f.third, pending_id, 370),
                    policy(),
                    at(370),
                    Some(expected_grant_binding()),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::LedgerFull)
        );
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
    }

    #[test]
    fn grant_ledger_cross_account_grant_does_not_burn_victim() {
        let a = fx();
        let b = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &a);
        genesis_begin_enroll_secondary(&store, &b);
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
        // Grant mint lệch tuple: account B, device/session A.
        let operation = DeviceOperationId::new();
        let grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: b.account,
                account_state: AccountState::Active,
                device_id: Some(a.primary),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            SensitiveAction::RevokeDevice {
                target_device: a.secondary,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    b.account,
                    Some(a.primary),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    SensitiveAction::RevokeDevice {
                        target_device: a.secondary,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at(290),
                    at(400),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    fixture_session_id(a.account, a.primary).session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(300),
        )
        .unwrap();
        assert_eq!(
            store
                .revoke_device(
                    a.account,
                    a.primary,
                    test_session(&store, a.account, a.primary),
                    3,
                    operation,
                    a.secondary,
                    &snapshot(&a),
                    grant,
                    policy(),
                    at(300),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeDeviceMismatch
        );
        // Khóa của B không cháy: B dùng operation đó hợp lệ.
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
        let outcome = store
            .revoke_device(
                b.account,
                b.primary,
                test_session(&store, b.account, b.primary),
                3,
                operation,
                b.secondary,
                &snapshot(&b),
                revoke_grant(
                    &b,
                    operation,
                    b.primary,
                    b.secondary,
                    ReauthenticationMethod::VaultPassword,
                    310,
                ),
                policy(),
                at(310),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));
    }

    #[test]
    fn grant_ledger_seed_last_op_without_record_does_not_ack() {
        // Enroll seed: bundle đã enroll ở store A, seed sang B
        // (sổ B rỗng) rồi exact-retry approval: không ack.
        let f = fx();
        let store_a = new_store();
        let pending_id = genesis_and_begin(&store_a, &f, f.secondary);
        let operation = DeviceOperationId::new();
        store_a
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store_a, f.account, f.primary),
                2,
                operation,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, operation, f.secondary, pending_id, 200),
                policy(),
                at(200),
                Some(expected_grant_binding()),
            )
            .unwrap();
        let store_b = new_store();
        store_b
            .seed_bundle(stored_bundle(&store_a, f.account))
            .unwrap();
        assert_eq!(
            store_b
                .enroll_device(
                    f.account,
                    f.primary,
                    test_session(&store_b, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    trusted_evidence(&f, operation, f.secondary, pending_id, 250),
                    policy(),
                    at(250),
                    Some(expected_grant_binding()),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::AlreadyConsumed)
        );
        assert_eq!(store_b.grant_ledger.len().unwrap(), 0);

        // Revoke seed tương tự.
        let f = fx();
        let store_a = new_store();
        genesis_begin_enroll_secondary(&store_a, &f);
        let operation = DeviceOperationId::new();
        store_a
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store_a, f.account, f.primary),
                3,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    300,
                ),
                policy(),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        let store_b = new_store();
        store_b
            .seed_bundle(stored_bundle(&store_a, f.account))
            .unwrap();
        assert_eq!(
            store_b
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store_b, f.account, f.primary),
                    4,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        350,
                    ),
                    policy(),
                    at(350),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::AlreadyConsumed)
        );
        assert_eq!(store_b.grant_ledger.len().unwrap(), 0);
    }

    #[test]
    fn grant_ledger_ack_fresh_binding_may_differ_from_record() {
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        let operation = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    300,
                ),
                policy(),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        // Ack grant tươi binding Y (fence đổi sau áp dụng) +
        // expected Y: ack, sổ không đổi.
        let fresh_binding = SensitiveGrantBinding {
            param_digest: [4; 32],
            fence_digest: [5; 32],
            audience_digest: [6; 32],
            digest_version: 1,
        };
        let grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.primary),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            SensitiveAction::RevokeDevice {
                target_device: f.secondary,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.account,
                    Some(f.primary),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    SensitiveAction::RevokeDevice {
                        target_device: f.secondary,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at(340),
                    at(450),
                    fresh_binding,
                    fixture_session_id(f.account, f.primary).session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(350),
        )
        .unwrap();
        let outcome = store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                4,
                operation,
                f.secondary,
                &snapshot(&f),
                grant,
                policy(),
                at(350),
                ServerExpectedGrantBinding::from_server_computation(fresh_binding),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
    }

    #[test]
    fn grant_ledger_outside_window_burns_and_ack_outside_window_rejected() {
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        let operation = DeviceOperationId::new();
        // Grant cửa sổ [290, 400), trình tại 500: cháy khóa.
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(500),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::OutsideWindow)
        );
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
        // Exact lại cùng operation: AlreadyConsumed.
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        510,
                    ),
                    policy(),
                    at(510),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::AlreadyConsumed)
        );
        // Ack ngoài cửa sổ: áp dụng hợp lệ rồi ack grant hết hạn.
        let operation_b = DeviceOperationId::new();
        store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                operation_b,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    operation_b,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    520,
                ),
                policy(),
                at(520),
                expected_grant_binding(),
            )
            .unwrap();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    4,
                    operation_b,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation_b,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        530,
                    ),
                    policy(),
                    at(700),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::AlreadyConsumed)
        );
    }

    #[test]
    fn grant_ledger_capacity_prep_reject_does_not_burn_and_limit_zero_invalid() {
        // Trần sổ grant thuộc chính sổ inject: dựng sổ trần 0 bị
        // chối ngay ở `AtomicGrantLedger::new`, store không còn
        // trường trần grant trong limits.
        assert_eq!(
            crate::atomic_grant::AtomicGrantLedger::new(0).unwrap_err(),
            AtomicGrantError::InvalidLimit
        );
        // Trần entries = 1: enroll approval domain thành công
        // nhưng prep capacity chối, sổ không ghi, trình lại cùng
        // operation vẫn CapacityFull (không AlreadyConsumed).
        let f = fx();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 1,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        let pending_id = genesis_and_begin(&store, &f, f.secondary);
        let operation = DeviceOperationId::new();
        for now_offset in [200, 210] {
            assert_eq!(
                store
                    .enroll_device(
                        f.account,
                        f.primary,
                        test_session(&store, f.account, f.primary),
                        2,
                        operation,
                        f.secondary,
                        &snapshot(&f),
                        trusted_evidence(&f, operation, f.secondary, pending_id, now_offset),
                        policy(),
                        at(now_offset),
                        Some(expected_grant_binding()),
                    )
                    .unwrap_err(),
                DeviceRegistryBundleError::CapacityFull
            );
            assert_eq!(store.grant_ledger.len().unwrap(), 0);
        }
    }

    #[test]
    fn grant_burn_and_applied_visible_through_dev_store_same_handle() {
        // Fixture hai store một handle: bundle + kho dev inject
        // clone của cùng `AtomicGrantLedger` (như cùng sổ phiên).
        // Applied enroll phê duyệt + burn revoke lệch binding phía
        // bundle đều nhìn thấy qua phía kho dev (`len`/`contains`
        // của chính handle kho giữ); hai ledger riêng sẽ không
        // thấy nhau (split-brain, doc `atomic_grant`).
        let f = fx();
        let sessions = crate::session_registry::SessionLedger::new(4096).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            sessions.clone(),
            grant_ledger.clone(),
        )
        .unwrap();
        let dev = crate::in_memory_dev_store::InMemoryDevStore::new(
            crate::in_memory_dev_store::DevStoreLimits::new(8, 8, 8).unwrap(),
            sessions,
            grant_ledger,
        );
        assert_eq!(dev.grant_ledger_for_test().len().unwrap(), 0);

        // Applied: enroll phê duyệt máy phụ commit bản ghi grant.
        let enroll_operation = genesis_begin_enroll_secondary(&store, &f);
        assert_eq!(dev.grant_ledger_for_test().len().unwrap(), 1);
        assert!(
            dev.grant_ledger_for_test()
                .contains(
                    f.account,
                    SensitiveOperationId::from_uuid(enroll_operation.as_uuid()).unwrap(),
                )
                .unwrap()
        );

        // Burn: revoke với binding kỳ vọng lệch commit bản ghi
        // cháy, domain không chạy, khóa cháy nhìn thấy phía dev.
        let burn_operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    burn_operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        burn_operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    wrong_expected_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Mismatch)
        );
        assert_eq!(dev.grant_ledger_for_test().len().unwrap(), 2);
        assert!(
            dev.grant_ledger_for_test()
                .contains(
                    f.account,
                    SensitiveOperationId::from_uuid(burn_operation.as_uuid()).unwrap(),
                )
                .unwrap()
        );
        assert_eq!(store.grant_ledger.len().unwrap(), 2);
    }

    #[test]
    fn grant_ledger_poison_fail_closed_both_stores_same_handle() {
        // F3: pair hai store inject clone cùng một handle sổ
        // grant (mẫu
        // `grant_burn_and_applied_visible_through_dev_store_same_handle`).
        // Setup trước poison: enroll phê duyệt Applied phía
        // bundle + đổi cấu hình Applied phía kho dev (gọi thẳng
        // `change_configuration_bound`, fixture test-only).
        // Một sự kiện poison duy nhất sau đó brick mọi đường
        // grant + ba đường non-grant peek `contains` của hai
        // consumer, không ack/không hiệu ứng; đường không chạm
        // sổ đã pin vẫn sống; len/contains vẫn Poisoned.
        use crate::auth_scope::{AuthenticatedScope, VerifiedSpaceOwnershipAssertion};
        use duovault_domain::ids::{SpaceConfigOperationId, SpaceId};
        use duovault_domain::lease::AccessMode;
        use duovault_domain::lifecycle::DeleteMode;
        use duovault_domain::permission::MemberPermissions;
        use duovault_domain::space_config::{SpaceConfig, UnknownDevicePolicy};

        let f = fx();
        let sessions = crate::session_registry::SessionLedger::new(4096).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            sessions.clone(),
            grant_ledger.clone(),
        )
        .unwrap();
        let dev = crate::in_memory_dev_store::InMemoryDevStore::new(
            crate::in_memory_dev_store::DevStoreLimits::new(8, 8, 8).unwrap(),
            sessions,
            grant_ledger.clone(),
        );

        // Setup bundle: genesis + begin + enroll phê duyệt máy
        // phụ Applied tại 200 (gen 3), giữ operation/pending
        // cho exact-retry ack sau poison.
        let pending_id = genesis_and_begin(&store, &f, f.secondary);
        let enroll_operation = DeviceOperationId::new();
        let outcome = store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                2,
                enroll_operation,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, enroll_operation, f.secondary, pending_id, 200),
                policy(),
                at(200),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));

        // Setup kho dev trực tiếp: sổ tài khoản + slot space +
        // đổi cấu hình Applied tại 300 qua bound.
        let primary_session = test_session(&store, f.account, f.primary);
        let space = SpaceId::new();
        let dev_scope = |verified_offset: i64| {
            AuthenticatedScope::from_server_verification(
                f.account,
                f.primary,
                primary_session,
                at(verified_offset),
            )
        };
        dev.insert_account_operation_ledger_genesis(
            &dev_scope(0),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 10,
            },
            Uuid::new_v4(),
            OperationIntentFingerprint::from_bytes([0x11; 32]),
            at(0),
        )
        .unwrap();
        dev.insert_space_slot(
            &dev_scope(0),
            VerifiedSpaceOwnershipAssertion::from_server_verification(space, f.account),
            crate::in_memory_dev_store::fake_space_config_for_test(),
            DeleteMode::Recovery24h,
            at(0),
        )
        .unwrap();
        let config_with = |watermark: bool, cache: bool| {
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
        };
        let change_configuration = |uuid: Uuid, proposed: SpaceConfig, now_offset: i64| {
            let action = SensitiveAction::ChangeSpaceConfiguration { space };
            let grant = authorize_sensitive_action(
                SensitiveActionContext {
                    account_id: f.account,
                    account_state: AccountState::Active,
                    device_id: Some(f.primary),
                    device_trust: DeviceTrustState::TrustedPrimary,
                    session_authentication: SessionAuthentication::TrustedDevice,
                    restriction: AccountRestriction::None,
                },
                action,
                Some(
                    VerifiedReauthentication::from_server_verification_with_binding_and_session(
                        f.account,
                        Some(f.primary),
                        SensitiveOperationId::from_uuid(uuid).unwrap(),
                        action,
                        ReauthenticationMethod::VaultPassword,
                        at(now_offset - 10),
                        at(now_offset + 290),
                        SensitiveGrantBinding {
                            param_digest: [1; 32],
                            fence_digest: [2; 32],
                            audience_digest: [3; 32],
                            digest_version: 1,
                        },
                        primary_session.session_binding(),
                    ),
                ),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 300,
                },
                at(now_offset),
            )
            .unwrap();
            dev.change_configuration_bound(
                &dev_scope(now_offset - 10),
                space,
                SpaceConfigOperationId::from_uuid(uuid).unwrap(),
                proposed,
                grant,
                expected_grant_binding(),
                AccountRestriction::None,
                at(now_offset),
            )
        };
        let config_uuid = Uuid::new_v4();
        assert_eq!(
            change_configuration(config_uuid, config_with(false, true), 300).unwrap(),
            crate::in_memory_dev_store::SpaceConfigurationChangeOutcome::Applied
        );
        assert_eq!(grant_ledger.len().unwrap(), 2);
        let bundle_before = stored_bundle(&store, f.account);
        let dev_before = dev
            .inspect_space_configuration_for_test(space, at(300))
            .unwrap();

        // Sự kiện poison duy nhất của test.
        grant_ledger.poison_for_test();

        // (d) Bundle grant tươi revoke: GrantConsumption
        // (Poisoned) generic, generation/bundle không đổi,
        // máy đích không bị revoke.
        let revoke_operation = DeviceOperationId::new();
        let error = store
            .revoke_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                revoke_operation,
                f.secondary,
                &snapshot(&f),
                revoke_grant(
                    &f,
                    revoke_operation,
                    f.primary,
                    f.secondary,
                    ReauthenticationMethod::VaultPassword,
                    400,
                ),
                policy(),
                at(400),
                expected_grant_binding(),
            )
            .unwrap_err();
        assert_eq!(
            error,
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Poisoned)
        );
        assert_eq!(error.public_code(), "device_registry.not_available");
        assert_eq!(
            store
                .generation(f.account, f.primary, primary_session, at(400))
                .unwrap(),
            3
        );
        assert_eq!(stored_bundle(&store, f.account), bundle_before);
        let aggregate = store
            .load_registry(f.account, &expected(&f, 3), at(400))
            .unwrap();
        assert_eq!(
            aggregate.device(f.secondary).unwrap().status,
            DeviceStatus::Active
        );

        // (e) Bundle exact-retry ack enroll phê duyệt: lỗi
        // generic Poisoned, không AlreadyApplied.
        let error = store
            .enroll_device(
                f.account,
                f.primary,
                test_session(&store, f.account, f.primary),
                3,
                enroll_operation,
                f.secondary,
                &snapshot(&f),
                trusted_evidence(&f, enroll_operation, f.secondary, pending_id, 450),
                policy(),
                at(450),
                Some(expected_grant_binding()),
            )
            .unwrap_err();
        assert_eq!(
            error,
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Poisoned)
        );
        assert_eq!(error.public_code(), "device_registry.not_available");
        assert_eq!(stored_bundle(&store, f.account), bundle_before);

        // (f) Kho dev đổi cấu hình tươi: CasConflict generic,
        // cấu hình/journal/fence (toàn tuple inspect) không
        // đổi. (g) Exact-retry ack cùng operation/cấu hình
        // setup: CasConflict, không ack.
        assert_eq!(
            change_configuration(Uuid::new_v4(), config_with(false, false), 500).unwrap_err(),
            crate::in_memory_dev_store::StoreError::CasConflict
        );
        assert_eq!(
            dev.inspect_space_configuration_for_test(space, at(300))
                .unwrap(),
            dev_before
        );
        assert_eq!(
            change_configuration(config_uuid, config_with(false, true), 600).unwrap_err(),
            crate::in_memory_dev_store::StoreError::CasConflict
        );
        assert_eq!(
            dev.inspect_space_configuration_for_test(space, at(300))
                .unwrap(),
            dev_before
        );

        // (h) Ba đường non-grant peek `contains` đều
        // GrantConsumption(Poisoned): enroll recovery-key,
        // promote_primary, prepare_effectuate_promote_complete.
        let recovery_operation = DeviceOperationId::new();
        let recovery_pending = PendingDeviceEnrollmentId::new();
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.third,
                    test_session(&store, f.account, f.third),
                    3,
                    recovery_operation,
                    f.third,
                    &snapshot(&f),
                    recovery_evidence(&f, recovery_operation, f.third, recovery_pending, 700),
                    policy(),
                    at(700),
                    None,
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Poisoned)
        );
        let promote_operation = DeviceOperationId::new();
        let promote_snapshot_id = VaultSnapshotId::new();
        let promote_begin = VaultBackupOperationId::new();
        let promote_complete = VaultBackupOperationId::new();
        assert_eq!(
            store
                .promote_primary(
                    f.account,
                    f.secondary,
                    test_session(&store, f.account, f.secondary),
                    3,
                    promote_operation,
                    f.secondary,
                    &snapshot(&f),
                    PromotionEvidence::BackupRestore {
                        assertion:
                            VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
                                f.account,
                                promote_operation,
                                f.secondary,
                                promote_snapshot_id,
                                1,
                                ReauthenticationMethod::RecoveryKey,
                                promote_begin,
                                promote_complete,
                                [5; 32],
                                1,
                                false,
                                false,
                                at(790),
                                at(900),
                                fixture_session_id(f.account, f.secondary).session_binding(),
                            ),
                        receipt: VerifiedVaultReceiptAssertion::from_server_verification_with_session(
                            f.account,
                            promote_operation,
                            PrimaryTransferPath::BackupRestore,
                            f.primary,
                            f.secondary,
                            promote_snapshot_id,
                            Some(1),
                            Some(ReauthenticationMethod::RecoveryKey),
                            Some(promote_begin),
                            Some(promote_complete),
                            Some([5; 32]),
                            Some(at(350)),
                            Some(1),
                            Some(false),
                            Some(false),
                            at(790),
                            at(900),
                            fixture_session_id(f.account, f.secondary).session_binding(),
                        ),
                    },
                    policy(),
                    at(800),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Poisoned)
        );
        assert_eq!(
            prepare_direct_composite(
                &store,
                &f,
                f.secondary,
                test_session(&store, f.account, f.secondary),
                3,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                900,
            )
            .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Poisoned)
        );
        assert_eq!(stored_bundle(&store, f.account), bundle_before);

        // (i) Đường không chạm sổ đã pin vẫn sống sau poison:
        // register_session + generation phía bundle,
        // insert_space_slot phía kho dev.
        let fresh_session = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        store
            .register_session(f.account, f.primary, fresh_session, at(1_000), at(2_000))
            .unwrap();
        assert_eq!(
            store
                .generation(f.account, f.primary, fresh_session, at(1_100))
                .unwrap(),
            3
        );
        let extra_space = SpaceId::new();
        dev.insert_space_slot(
            &dev_scope(1_000),
            VerifiedSpaceOwnershipAssertion::from_server_verification(extra_space, f.account),
            crate::in_memory_dev_store::fake_space_config_for_test(),
            DeleteMode::Recovery24h,
            at(1_000),
        )
        .unwrap();
        assert!(
            dev.inspect_space_configuration_for_test(extra_space, at(1_000))
                .is_some()
        );

        // (j) Sau poison (và sau các đường sống ở trên)
        // len/contains đều Poisoned; chỉ assert lỗi + không
        // hiệu ứng ở hai store, không assert nội dung sổ.
        assert_eq!(
            dev.grant_ledger_for_test().len().unwrap_err(),
            AtomicGrantError::Poisoned
        );
        assert_eq!(
            grant_ledger
                .contains(
                    f.account,
                    SensitiveOperationId::from_uuid(enroll_operation.as_uuid()).unwrap(),
                )
                .unwrap_err(),
            AtomicGrantError::Poisoned
        );
        assert_eq!(stored_bundle(&store, f.account), bundle_before);
        assert_eq!(
            dev.inspect_space_configuration_for_test(space, at(300))
                .unwrap(),
            dev_before
        );
    }

    #[test]
    fn grant_ledger_recovery_enroll_cannot_reuse_burned_operation() {
        let f = fx();
        let store = new_store();
        genesis_begin_enroll_secondary(&store, &f);
        // Đốt operation ở revoke (binding kỳ vọng lệch).
        let operation = DeviceOperationId::new();
        assert_eq!(
            store
                .revoke_device(
                    f.account,
                    f.primary,
                    test_session(&store, f.account, f.primary),
                    3,
                    operation,
                    f.secondary,
                    &snapshot(&f),
                    revoke_grant(
                        &f,
                        operation,
                        f.primary,
                        f.secondary,
                        ReauthenticationMethod::VaultPassword,
                        300,
                    ),
                    policy(),
                    at(300),
                    wrong_expected_binding(),
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::Mismatch)
        );
        // Enroll recovery cùng operation: peek sổ chối.
        let pending_id = PendingDeviceEnrollmentId::new();
        store
            .begin_pending_device(
                f.account,
                f.third,
                test_session(&store, f.account, f.third),
                3,
                &snapshot(&f),
                assertion(&f, pending_id, f.third, 320),
                policy(),
                at(320),
            )
            .unwrap();
        assert_eq!(
            store
                .enroll_device(
                    f.account,
                    f.third,
                    test_session(&store, f.account, f.third),
                    4,
                    operation,
                    f.third,
                    &snapshot(&f),
                    recovery_evidence(&f, operation, f.third, pending_id, 330),
                    policy(),
                    at(330),
                    None,
                )
                .unwrap_err(),
            DeviceRegistryBundleError::GrantConsumption(AtomicGrantError::AlreadyConsumed)
        );
    }
}
