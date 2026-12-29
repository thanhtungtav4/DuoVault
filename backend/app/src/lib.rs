//! App nghiệp vụ DuetVault: lớp tích hợp phía server trên
//! `duovault-domain` (quy tắc thuần) và `duovault-contracts` (kiểu dây).
//!
//! Phạm vi hiện tại cố ý hẹp: [`SERVICE_INFO`], [`build_router`] rỗng
//! route nghiệp vụ (chỉ `GET /v1/health` do `duovault-runtime` gắn khi
//! chạy), [`auth_scope`] — phạm vi đã xác thực ở mức kiểu (danh tính đích
//! suy từ scope, chống chiếm slot; kỷ luật mint call-site, chưa có xác
//! thực thật), [`in_memory_dev_store`] — kho dev trong bộ nhớ cho đúng
//! hai slot (sổ khử trùng lặp cấp tài khoản, genesis bootstrap
//! miễn kiểm, và ô lời mời của space; phiên presenter kiểm ở các thao tác kho
//! dev scope-bound liệt kê tường minh (production `pub(crate)`:
//! `probe_space_creation_exact_retry`, `create_space_genesis_bound`,
//! `invite_slot_generation`, `issue_invite`, `consume_invite_bound`,
//! `cancel_invite_bound`, `reject_join_bound`, `complete_join_bound`;
//! `cfg(test)`: `account_operation_ledger_generation`,
//! `lookup_account_operation`, `record_account_operation`, `insert_space_slot`,
//! `consume_invite`; ngoại lệ không kiểm presenter: genesis tài khoản
//! (production `pub(crate)` `prepare_account_operation_ledger_genesis` +
//! `PreparedLedgerGenesis::commit` không nhận scope;
//! `#[cfg(test)] pub(crate)` `insert_account_operation_ledger_genesis`
//! nhận `&AuthenticatedScope` chỉ lấy `account_id`),
//! `lookup_genesis_exact_retry`, register/revoke phiên) trên
//! [`session_registry::SessionLedger`] duy nhất dùng chung với bundle thiết
//! bị),
//! [`caller_guard`] — logic thuần canh tầng gọi cho lease/vé (residual
//! spike S10), [`atomic_grant`] — sổ tiêu thụ grant nhạy cảm nguyên
//! tử trong bộ nhớ (residual #22; handle clone inject cùng một
//! sổ vào cả store sổ thiết bị lẫn kho dev, đã nối revoke/enroll
//! phê duyệt phía bundle + `change_configuration` phía kho dev
//! hai pha prepare/commit cùng critical section từng store; F2
//! đóng ở tầng biên crate ngoài (`export_snapshot`/`len`/
//! `is_empty` `#[cfg(test)] pub(crate)`, field record/checkpoint
//! `pub(crate)`, residual in-crate/persistence ở doc module)),
//! [`device_registry_bundle`] —
//! adapter bundle sổ thiết bị fake/in-memory khóa derivation legacy
//! pending provenance + ghi begin/cancel/enroll/revoke/promote nguyên tử dưới CAS,
//! sổ tham chiếu thao tác thiết bị append-only khử trùng lặp A-B-A, và
//! genesis prepare/commit bind `plan_account_creation`,
//! [`account_creation_endpoint`] — facade genesis fake hai
//! store prepare/commit nguyên tử, chỉ `plan_account_creation`
//! mint, rate-limit genesis hai trục thiết bị/IP đứng trước
//! facade ([`account_creation_rate_limiter`], admission đầu
//! tiên tiêu hao không hoàn, exact-retry bypass, không trục
//! email/toàn cục), một `public_code` generic
//! `account.creation_not_available`, chưa HTTP/xác thực thật
//! (BLOCK expose HTTP genesis vẫn nguyên),
//! [`device_registry_endpoint`] — endpoint layer fake sổ thiết bị
//! bind tài khoản + thiết bị/phiên trình diện theo
//! [`AuthenticatedScope`] đối chiếu sổ thiết bị + sổ phiên fake
//! trong store (session kiểm ở sáu thao tác sổ thiết bị, chín thao
//! tác đơn + một composite chuyển két và các thao tác kho dev scope-bound liệt kê tường minh (production `pub(crate)`: `probe_space_creation_exact_retry`, `create_space_genesis_bound`, `invite_slot_generation`, `issue_invite`, `consume_invite_bound`, `cancel_invite_bound`, `reject_join_bound`, `complete_join_bound`, `change_configuration_bound`; `cfg(test)`: `account_operation_ledger_generation`, `lookup_account_operation`, `record_account_operation`, `insert_space_slot`, `consume_invite`; ngoại lệ không kiểm presenter: genesis tài khoản (production `pub(crate)` `prepare_account_operation_ledger_genesis` + `PreparedLedgerGenesis::commit` không nhận scope; `#[cfg(test)] pub(crate)` `insert_account_operation_ledger_genesis` nhận `&AuthenticatedScope` chỉ lấy `account_id`), `lookup_genesis_exact_retry`, register/revoke phiên) trên một sổ phiên duy
//! nhất dùng chung; chưa xác thực thật/call-site register
//! thật; promote chỉ khôi phục sao lưu/exact-retry presenter
//! đích, token direct chỉ composite nội bộ qua bundle), một
//! `public_code` generic duy nhất, không
//! HTTP/DTO/credential thật, [`login_attempt_endpoint`] — composite login attempt fake nối rate-limit tiền-xác-thực trước seam `verify` closure rồi register phiên hậu-xác-thực (admission đúng một lần việc đầu tiên không pre-check, quota tiêu hao không hoàn/reset/bypass mọi kết cục gồm panic `verify`, limiter chối không gọi `verify`/không chạm store, `None` generic không register, một `public_code` generic `auth.not_available`; closure seam fake không chứng minh caller không verify eager/mint sẵn, khóa không đối chiếu `device_id`, một limiter dùng chung, register trực tiếp trong crate bypass residual, chưa router/HTTP/xác thực thật, BLOCK expose HTTP login vẫn nguyên), [`login_session_endpoint`] — facade login fake register phiên hậu-xác-thực qua bundle (kiểm máy `Revoked`) vào một sổ phiên duy nhất rồi mới mint scope, khẳng định server-asserted, không tự gác rate-limit (chỉ composite trên gác, direct trong crate bypass residual), chưa xác thực thật, một `public_code` generic `auth.not_available`, [`login_attempt_rate_limiter`] — component rate-limit login attempt fake tiền-xác-thực đã nối composite fake trên, vẫn chưa router/HTTP/xác thực thật (hai trục thiết bị/IP, không trục email/tài khoản, một admission nguyên tử, generic `auth.not_available`, không reset/hoàn; BLOCK expose HTTP login vẫn nguyên), [`logout_session_endpoint`] — endpoint logout fake thu hồi đúng phiên presenter bind bộ ba trên một sổ duy nhất, idempotent `Ok` generic (chỉ poison lỗi), không freshness/assertion, [`otp_challenge_issue_endpoint`] — endpoint phát hành challenge OTP fake nối rate-limit vào issuance domain (bundle server-resolved, unknown `None` không dummy qua limiter tiêu quota như known, lệch bundle không chạm limiter/domain, exact-retry còn hạn bypass limiter, admission tiêu hao không hoàn kể cả domain từ chối, một `public_code` generic `otp.not_available`, caller CAS + hiệu ứng đúng một lần mọi nhánh gọi domain, chỉ `Issued` gửi mail tương lai; chưa HTTP/router/`main`/mail/mã/HMAC/lookup/genesis), [`otp_challenge_rate_limiter`] — component rate-limit phát hành challenge OTP fake tiền-xác-thực đã nối vào endpoint phát hành OTP fake trên, vẫn chưa router/`main`/HTTP (ba trục email đích/thiết bị/IP, khóa digest mờ không hoán đổi chéo, một admission nguyên tử một `Mutex`, cửa sổ trượt nửa mở một giờ, bounded trần khóa fail-closed không evict, lỗi generic duy nhất `auth.not_available`; không gác passkey/thiết bị tin cậy/facade/phiên, chạm trần không phải lockout, không idempotent), [`invite_consume_rate_limiter`] — component rate-limit trình mã/link mời fake pre-resolver đã nối composite presentation fake dưới, vẫn chưa resolver thật/router/HTTP (hai trục digest mờ thiết bị 10/giờ + IP 30/giờ cửa sổ trượt nửa mở, một admission nguyên tử outcome-blind trước lookup/hash-compare/mint assertion ở resolver thật tương lai, không trục recipient/space/invite/code-hash/owner/email/session/toàn cục, không hoàn/reset/bypass exact-retry, generic `invite.invalid` không bao giờ join-limit, không gác `consume_invite` ở endpoint, trần nguồn không phải ngân sách đoán — mã ngắn entropy thấp chốt lại trước nối dây thật; BLOCK expose HTTP lời mời vẫn nguyên, residual cancel/reject/complete/consume-assertion chưa đóng), [`invite_presentation_endpoint`] — composite trình mã/link mời fake nối rate-limit tiền-resolver trước seam `resolve` closure rồi `consume_invite` bind exact nguyên trạng (scope tươi trước admission stale không đốt quota, admission đúng một lần trước mọi lookup/probe/store, quota tiêu hao không hoàn/reset/bypass mọi kết cục gồm `None`/recipient lệch/probe `Revoked`/store từ chối/panic `resolve` và exact-retry đếm mốc, limiter chối không gọi `resolve`/không chạm store/fence, cạn quota generic `invite.invalid` che cả `Retry`/join-limit, `JoinLimitReached` chỉ pass-through sau admission+resolve+bind+eligibility; closure seam fake không chứng minh caller không resolve eager/mint sẵn, một admission = một ứng viên cấm batch, khóa không đối chiếu `scope.device_id`, gọi thẳng `consume_invite` trong crate bypass, hai trần tuổi scope lệch cấu hình, spam cancel/reject/complete chưa đóng, chưa resolver/mã/link/hash thật/router/HTTP, BLOCK expose HTTP lời mời vẫn nguyên, cấm diễn đạt rate-limit lời mời đầy đủ), [`invite_generation_rate_limiter`] — component rate-limit đọc fence lời mời fake đã nối vào `generation` của endpoint lời mời dưới (một trục account-chủ 60/giờ cửa sổ trượt nửa mở, bucket/hằng riêng không chung phát hành 10/giờ, khóa suy từ scope admission `pub(crate)`, endpoint mượn limiter tường minh cấm Default/Option, stale/lệch không đốt/không probe, admission tiêu hao không hoàn/reset kể cả probe/store từ chối, chối không ghi mốc, không bypass exact-retry/cấm polling fence quá 60/giờ, bounded trần khóa fail-closed không evict, lỗi generic duy nhất `invite.invalid` không mã/variant/`retry_after` riêng, cấm gác cancel mọi hình thức quota, residual spam thao tác còn lại/contention bundles/Sybil/nhỏ giọt không trần ngày/timing/restart ở doc module; BLOCK expose HTTP lời mời vẫn nguyên), [`invite_endpoint`] — endpoint lời mời fake hẹp đúng sáu thao tác (`generation` đọc fence + `issue_invite` phát hành tự supersede lời mời cũ + `cancel_invite` hủy bind exact invite phía chủ + `reject_join` chủ từ chối lần thử đang chờ bind exact invite/người nhận/attempt kết cục hard-code `Rejected` + `complete_join` chủ hoàn tất tham gia composite bind exact space/invite/ứng viên/attempt kèm khẳng định cấp khóa tươi, eligibility suy trong khóa, kết cục hard-code `Accepted` kèm membership/vòng đời/mốc cấu hình/sổ ứng viên một critical section, exact-retry `AlreadyJoined`, chạm trần ứng viên generic không phân biệt cho chủ, space poison giữ tombstone scan-facts đã biết facts không liên quan không chặn join mới còn ứng viên/alias trong tombstone vẫn đếm/chặn, chỉ tombstone không biết facts/mutex poison chặn toàn cục, exact-retry vẫn ack, `consume_invite` tiêu hao bind exact invite phía người nhận; bundle/assertion server-resolved tiêu hao theo giá trị, một `server_now` duy nhất với `created_at = now = server_now` khi phát hành, cổng `require_fresh` → bundle chủ/assertion hủy/từ chối/hoàn tất chủ/recipient bằng scope + claim ảnh chụp/khẳng định cấp khóa khớp khi hoàn tất → chỉ `generation`/`issue_invite` admission rate-limit một trục account-chủ suy từ scope qua hai limiter/bucket riêng (đọc fence 60/giờ, phát hành 10/giờ; stale/lệch không đốt quota/không probe, tiêu hao không hoàn kể cả probe/store từ chối, không reset/bypass exact-retry) → probe bundle thiết bị presenter scope cả sáu thao tác (inject bắt buộc cấm `Option`/`Default`; năm thao tác ngoài `complete_join` đòi máy `Active` primary/secondary, consume kiểm máy người nhận không kiểm máy chủ, `complete_join` đòi `TrustedPrimary` hiện tại của chủ không kiểm máy ứng viên; mọi lỗi bundle/`Revoked`/unknown gộp `invite.invalid`/`Invalid` không bao giờ join-limit, kho dev không chạm, guard giữ qua lần gọi kho) → đúng một lần gọi kho dev, ID lời mời endpoint mint sau cổng + admission + probe khi phát hành, outcome private gồm fence + superseded/kết cục domain, lỗi phía chủ một `public_code` generic `invite.invalid` từ contracts, phía tiêu hao chỉ `JoinLimitReached` của domain được phân biệt `invite.join_limit_reached` còn lại `invite.invalid`, không pass-through còn lại, không `expected_generation`/eligibility caller trình/tham số kết cục/người ghi khi tiêu hao/hủy/từ chối/hoàn tất, fence chỉ tăng khi `Consumed`/`Cancelled`/`Recorded`/`Joined` thật, `Ok` hủy không đồng nghĩa đã hủy (caller match kết cục `Already*`), exact-retry `Retry`/`AlreadyCancelled`/`AlreadyRejected`/`AlreadyJoined` fence nguyên chỉ khi presenter hiện tại vẫn đạt probe của thao tác (probe trước phân loại, revoke/bundle hỏng sau khi ghi mất ack); sáu method lời mời production của kho dev đã thu `pub(crate)` (wrapper consume CAS + seed insert slot chỉ `cfg(test)`, bound exact invite là đường consume/cancel/reject/complete production duy nhất, không cancel/reject-current trần, genesis space qua facade `plan_space_creation` riêng), BLOCK replace (phát hành đã tự supersede)/`Accepted` trần/`VerificationFailed`/`System`/record outcome tổng quát/insert endpoint lời mời, BLOCK HTTP/router/DTO/token thật/hash mã mời, rate-limit thu hẹp hai thao tác hai bucket riêng: `generation` 60/giờ cửa sổ trượt qua [`invite_generation_rate_limiter`] + `issue_invite` 10/giờ cửa sổ trượt qua [`invite_issue_rate_limiter`] (endpoint mượn cả hai limiter tường minh cấm Default/Option, admission `pub(crate)` khóa suy từ scope, consume/cancel/reject/complete không gác ở endpoint (cấm gác cancel mọi hình thức quota, từ chối/hoàn tất không đốt quota), chạm trần generic `invite.invalid` không mã/variant/`retry_after` riêng, residual rate-limit chung chưa đóng), constructor assertion `pub(crate)` sealed ngoài crate nhưng không xác thực mã/link, residual mint bundle/assertion trong crate/phiên chết đốt quota mình/Sybil/nhỏ giọt không trần ngày/resolver constant-time + rate-limit trước mint/eligibility-context cùng giao dịch thật/attempt ổn định theo join intent/ack-loss sau revoke/cancel-reject bundle hỏng fail-closed/presenter `Revoked` đốt quota issue+generation/contention guard bundles cả sáu thao tác/timing oracle probe + quét phiên/trình mã chỉ gác ở composite presentation (direct `consume_invite` trong crate bypass) còn cancel/reject/complete chưa rate-limit/idempotency ở doc module), [`space_creation_endpoint`] — facade genesis space fake một thao tác qua `plan_space_creation` trong một critical section kho dev (scope tươi → probe exact-retry read-only trong kho (phiên presenter → lookup exact → slot đúng chủ → bất biến chéo → fence, helper dùng chung với create bound) ack `AlreadyCreated` không admission → admission rate-limit một trục account-chủ đúng một lần → create bound một lần: phiên presenter → phân loại exact-retry → đếm owned trong khóa → plan → ghi sổ tài khoản + insert bundle fence 0, exact-retry không remainder/heal, chỉ vượt hạn mức sở hữu của plan sau admission phân biệt `space.owned_limit_reached` (quota cạn che mã hạn mức) còn lại generic `space.creation_not_available`; assertion server-resolved thẩm quyền theo tham chiếu tiêu hao theo giá trị, seed insert slot chỉ `cfg(test)`, BLOCK HTTP/persistence, residual TOCTOU thẩm quyền/remainder drop/fingerprint mờ/race cùng intent/probe không gác quota tốn mutex toàn kho + rehydrate sổ kể cả quota đầy (meter tầng HTTP bao cả probe trước nối)/cấm mint scope trước xác thực phiên ở doc module), [`space_creation_rate_limiter`] — component rate-limit tạo space fake đã nối vào facade genesis space trên, vẫn chưa router/`main`/HTTP (một trục account-chủ 10/giờ cửa sổ trượt nửa mở, khóa suy từ scope admission `pub(crate)`, endpoint mượn limiter tường minh cấm Default/Option, stale không đốt, exact-retry probe ack bypass, admission tiêu hao không hoàn/reset kể cả conflict/hạn mức/plan reject/phiên chết/poison, chối không ghi mốc/không gọi create/operation không cháy, bounded trần khóa fail-closed không evict, lỗi generic duy nhất `space.creation_not_available` không bao giờ mã hạn mức, chạm trần không phải lockout, không trần ngày/Sybil/timing/probe không gác quota cần meter tầng HTTP trước nối HTTP/phiên chết-account ma đốt quota + lấp trần khóa nếu mint scope trước xác thực phiên (cấm)/limiter tươi mỗi request = reset-chia quota như đa instance, một instance dùng chung, residual ở doc module), [`space_configuration_endpoint`] — endpoint đổi cấu hình space fake một thao tác phía chủ trên máy chính (assertion server-resolved sealed trục space/chủ/operation/cấu hình đề xuất/grant/binding kỳ vọng server tính độc lập + mượn aggregate khóa/email genesis của chủ, thiếu record khóa là không dựng được assertion cấm `Unlocked` mặc định, restriction duy nhất `lock.restriction(pending_initiator)` initiator từ `email_change.restriction()`, scope tươi → cổng khớp chủ/khóa/email bằng scope lệch không đốt quota/không chạm store → admission [`space_configuration_change_rate_limiter`] bucket riêng 10/giờ account-chủ cửa sổ nửa mở đúng một lần exact-retry đốt quota không bypass chối không ghi mốc → probe `TrustedPrimary` phía bundle guard giữ qua bound → đúng một lần `change_configuration_bound` kho dev: phiên presenter → claim chủ → tiền-kiểm fence/journal/ô lời mời → snapshot/evidence/fingerprint suy-mint trong khóa → grant prepare/commit hai pha cùng critical section (burn lệch/outside-window, domain chối không cháy, exact-retry ack-candidate + verify) → composite domain năm aggregate audit + hai sổ + advance `policy_version` → journal hiệu ứng cấu hình fake riêng trần 64 dedup operation (thông báo/xóa cache chỉ journal, không outbox/dispatch, mất khi restart) + hủy lời mời đang chờ thật cùng critical section, outcome đúng `Applied`/`AlreadyApplied`/`NoChange` không phơi hiệu ứng/sequence/generation/`policy_version`, một `public_code` generic `space.configuration_not_available`, residual aggregate caller giữ swap/drop + G1 một transaction CAS/fingerprint mờ/ack-loss revoke-khóa/contention bundles/Sybil-nhỏ giọt/limiter tươi chia quota/timing oracle probe ở doc module; BLOCK HTTP/router/DTO/resolver thật vẫn nguyên), [`vault_transfer_endpoint`] —
//! endpoint layer fake chuyển két enforce bind phiên presenter
//! (chín thao tác đơn pub + một composite presenter người
//! dùng: khởi tạo/thử lại/begin/progress (một op, trục
//! gửi)/lưu tạm máy nguồn, begin-receipt/progress (trục
//! nhận)/confirm/initiate promote máy đích (effectuate/
//! complete đơn không tồn tại ở endpoint, domain complete
//! private chỉ composite gọi), cancel presenter bất kỳ vai
//! domain cho phép, và
//! composite effectuate → promote → complete một lần gọi
//! presenter máy đích staged + bundle prepare composite giữ
//! lock, một commit point infallible, token nội bộ composite
//! domain không escape/qua request (đường token duy nhất
//! trong crate; residual composite domain pub snapshot/
//! binding tự khai least-privilege; visibility
//! `rehydrate`/`from_storage`: mẫu số inventory 49 chỉ
//! đếm hàm mang tên `rehydrate`/`from_storage` (gồm biến
//! thể `rehydrate_with_legacy_provenance`) ở domain/app
//! (gồm `AtomicGrantLedger::rehydrate` của app): 43/49
//! đã thu `pub(crate)` kèm tripwire `compile_fail` từng
//! hàm + disclaimer blindness ở doc module tương ứng,
//! còn 6 hàm pub trong mẫu số —
//! `AccountDeviceRegistryRecord::from_storage`,
//! `AccountDeviceRegistry::rehydrate`,
//! `AccountDeviceRegistry::rehydrate_with_legacy_provenance`
//! (caller bundle app sổ thiết bị ngoài crate),
//! `AccountOperationLedger::rehydrate` (caller
//! `in_memory_dev_store` app), `VaultTransfer::rehydrate`
//! (caller endpoint app) và
//! `VaultTransferRecord::from_storage` (ngoại lệ
//! grandfather dưới đây). Ngoài mẫu số 49, residual thứ 7 đã đóng:
//! `SpaceInviteSlot::from_record` đã thu `pub(crate)` cùng
//! `Invite::rehydrate` khi kho dev app chuyển sang giữ trực tiếp
//! aggregate `SpaceInviteSlot` thay bản ghi lời mời (không còn caller
//! ngoài crate; mẫu số giữ nguyên 43/49, 6 hàm pub trong mẫu số không
//! đổi, không cộng vào mẫu số). Không claim đóng mọi đường forge:
//! residual invite còn lại chỉ là đường phát hành tươi pub
//! (`SpaceInviteSlot::new`/`issue_new`/`replace`, `Invite::issue`);
//! `InviteRecord` (cả 6 field)/`Invite::to_record` đã thu `pub(crate)`
//! cùng cặp `Invite::rehydrate`/`SpaceInviteSlot::from_record` vì
//! không còn caller ngoài crate (ngoài mẫu số, 43/49 giữ nguyên); kho
//! dev không còn exercise record round-trip/corrupt-record poison của
//! lời mời, wiring persistence thật bắt buộc reintroduce rehydrate
//! validation + poison, quyết lại visibility cả bộ bốn
//! `InviteRecord`/`Invite::to_record`/`Invite::rehydrate`/
//! `SpaceInviteSlot::from_record` trong phần riêng kèm
//! CAS/unique/hash mã mời/rate limit — BLOCK mở lại pub chỉ để nối DB
//! hay tiện fixture; re-widen phải nêu caller hợp lệ, gỡ/điều chỉnh
//! tripwire cùng thay đổi, cross-review.
//! Assertion domain pub (các hàm mint `from_server*` domain
//! còn `pub`, inventory + residual ở doc lib domain, không
//! claim đóng mọi đường forge), assertion/bundle/khóa
//! digest/cấp phiên của app
//! mint `pub(crate)` sealed ngoài crate (đoạn cuối doc này),
//! token nameable. Re-widen protocol: chỉ
//! mở lại `pub` khi adapter wiring thật có caller hợp lệ
//! ngoài crate, ghi rõ caller/lý do ở residual doc,
//! gỡ/điều chỉnh tripwire tương ứng trong cùng thay đổi,
//! giữ cặp record/aggregate cùng mức và review lại; không
//! mở vì tiện test/fixture. Ngoại lệ grandfather tường
//! minh duy nhất: `VaultTransferRecord::from_storage`
//! giữ pub vì fixture app dựng record — Tech Lead đã
//! quyết giữ cặp cùng mức với `VaultTransfer::rehydrate`,
//! không thu hẹp trong đợt này; đây không phải tiền lệ
//! để mở pub vì tiện test/fixture cho hàm khác. Ngoài mẫu
//! số 49 domain/app, 2 hàm relay admission
//! `SessionByteMeter::rehydrate`/
//! `RelayAdmissionLedger::rehydrate` (crate relay) đã thu
//! `pub(crate)` kèm tripwire `compile_fail` + disclaimer
//! blindness ở doc module admission của crate relay
//! (không đổi 43/49, không cộng mẫu số; 6 hàm pub trong
//! mẫu số giữ nguyên, residual thứ 7 ngoài mẫu số
//! `SpaceInviteSlot::from_record` đã đóng; residual relay
//! còn lại ghi ở doc module
//! đó, không claim đóng mọi đường forge). Actor
//! `None` của singles
//! effectuate/complete chỉ còn ở private/`pub(crate)` nội
//! bộ domain, composite enforce máy đích)),
//! exact-retry
//! không ack/partial không heal, presenter nguồn/actor
//! `None`/sessionless BLOCK chờ quyết định riêng; phiên sống
//! cùng presenter đúng vai trong critical section
//! store, expected binding suy từ scope, aggregate do caller
//! giữ, thao tác hệ thống chuyển két chưa endpoint phiên người dùng), một
//! `public_code` generic duy nhất,
//! [`vault_transfer_system_endpoint`] — endpoint hệ thống fake
//! sessionless bốn thao tác worker (`confirm_relay_cleanup` hai
//! khẳng định tươi riêng; `observe_time`/`fail`/
//! `invalidate_destination_revoked` mỗi thao tác một khẳng định
//! worker tươi riêng, fail mang `cause`, invalidate mang máy
//! đích; bind exact tài khoản/chuyển/thao tác/kênh, snapshot
//! actor `None`, policy CTO cố định, cùng một `public_code`
//! generic; chưa xác thực worker thật/xác minh relay thật;
//! không có đường scheduler sessionless cho effectuate theo
//! thiết kế — effectuate presenter-transaction-only máy đích nội bộ composite,
//! scheduler chỉ observe/expire/fail/invalidate/cleanup).
//! Chưa có DTO,
//! xác thực thật hay persistence DB thật; các module trên
//! chưa được nối vào
//! binary/`main`/router/proxy và không phải bằng chứng
//! G1/production/AC nào.
//!
//! Thu hẹp mint toàn app: 24 constructor mint còn `pub` của
//! app (khẳng định login/genesis/worker chuyển két, bundle/
//! assertion lời mời + tạo space + OTP, binding grant kỳ
//! vọng, `AuthSessionId::from_server_issued`, 9 khóa digest
//! rate-limit) nay `pub(crate)` như scope/khẳng định sở hữu
//! trước đó — sealed ngoài crate, chỉ fixture test trong
//! crate mint hôm nay. Wiring tương lai (router/facade/
//! resolver/worker/suy digest HMAC/cấp phiên) phải nằm trong
//! lib crate này, `main.rs` chỉ `build_router`; cấm nới lại
//! `pub`, cấm shim/wrapper/`pub use` lách, cấm facade `pub`
//! nhận ID/digest trần rồi mint hộ. Disclaimer blindness:
//! tripwire `compile_fail` từng type (đối số hợp lệ về kiểu,
//! digest `[0u8; 32]`) chỉ chứng minh ngoài crate không mint
//! **trực tiếp** được hôm nay; không chứng minh kỷ luật
//! call-site trong crate, facade tương lai không mint hộ,
//! không remint qua getter, và không chặn bypass qua
//! endpoint/store/bundle-field `pub` hay các hàm mint
//! `from_server*` domain còn `pub`. Ba exclusion tường minh
//! ngoài 24
//! mint trên nay đã đóng: `caller_guard::ViewingContext::new`
//! thu `pub(crate)` (dựng trong lib crate từ trạng thái phát
//! phía server), cả 13 field của
//! `caller_guard::ExpectedPresentation` thu `pub(crate)`, và
//! cả 6 field của `ExpectedGrantUse` cùng
//! `AtomicGrantLedger::consume` thu `pub(crate)` (ngoài
//! crate không tự khai kỳ vọng rồi tiêu thụ standalone được
//! nữa), kèm tripwire `compile_fail` từng mục + disclaimer
//! blindness ở doc module `caller_guard`/`atomic_grant`.
//! Ngoại lệ rationale-keep duy nhất còn lại của nhóm này là
//! `caller_guard::PresentationClaim` giữ field `pub` +
//! `Clone`/`Copy`: dữ liệu máy khách trình lên, không mang
//! thẩm quyền — tài khoản/thiết bị trong claim là khai báo bị
//! đối chiếu exact với kỳ vọng phía server đã seal, xác minh
//! proof-of-possession chạy trước đối chiếu sổ, dựng claim
//! không chứng minh gì. Residual chuyển sang kỷ luật
//! call-site trong crate (dựng ngữ cảnh/kỳ vọng từ trạng
//! thái server, không chép từ request/grant trình lên), thứ
//! tự proof-of-possession trước đối chiếu sổ kỳ vọng, và sổ
//! kỳ vọng nhất quán mạnh ở registry khi wiring thật.
//! `ExpectedPresentation`/`ExpectedGrantUse` giữ
//! `Clone`/`Copy` cho dùng trong crate: cấm API `pub` trả
//! các giá trị này theo giá trị trong tương lai mà không
//! review lại. Không tuyên bố app đã sealed; BLOCK HTTP/auth
//! thật ở các module vẫn nguyên.
#![forbid(unsafe_code)]

pub mod account_creation_endpoint;
pub mod account_creation_rate_limiter;
pub mod atomic_grant;
pub mod auth_scope;
pub mod caller_guard;
pub mod config;
pub mod dev_device_registry_http;
pub mod dev_login_http;
pub mod dev_login_issue;
pub mod dev_login_verify;
pub mod dev_mailpit;
#[cfg(test)]
mod dev_peer_capture;
#[cfg(all(test, unix, pg17_tests))]
mod dev_peer_native_fixture;
pub mod dev_relay_http;
pub mod dev_space_http;
pub mod device_registry_bundle;
pub mod device_registry_endpoint;
pub mod in_memory_dev_store;
pub mod invite_consume_rate_limiter;
pub mod invite_endpoint;
pub mod invite_generation_rate_limiter;
pub mod invite_issue_rate_limiter;
pub mod invite_presentation_endpoint;
pub mod login_attempt_endpoint;
pub mod login_attempt_rate_limiter;
pub mod login_session_endpoint;
pub mod logout_session_endpoint;
pub mod otp_challenge_issue_endpoint;
pub mod otp_challenge_rate_limiter;
#[cfg(test)]
mod session_ledger_cross_tests;
pub mod session_registry;
pub mod space_configuration_change_rate_limiter;
pub mod space_configuration_endpoint;
pub mod space_creation_endpoint;
pub mod space_creation_rate_limiter;
pub mod vault_transfer_endpoint;
pub mod vault_transfer_system_endpoint;

pub use account_creation_endpoint::{
    AccountCreationEndpoint, AccountCreationEndpointError, AccountCreationExactRetryReceipt,
    AccountCreationOutcome, AccountCreationRetryRequest, VerifiedGenesisCeremonyAssertion,
};
pub use account_creation_rate_limiter::{
    AccountCreationDeviceKey, AccountCreationIpKey, AccountCreationRateLimitError,
    AccountCreationRateLimiter, AccountCreationRateLimiterLimits,
};
pub use atomic_grant::{
    AtomicGrantError, AtomicGrantLedger, ConsumedGrantRecord, ExpectedAtomicGrantBinding,
    ExpectedGrantUse, GrantConsumptionOutcome, GrantConsumptionReceipt, ServerExpectedGrantBinding,
};
pub use auth_scope::{
    AuthScopeError, AuthSessionId, AuthSessionLevel, AuthenticatedScope,
    VerifiedSpaceOwnershipAssertion,
};
pub use device_registry_bundle::{
    DeviceEntryRow, DeviceRegistryBundle, DeviceRegistryBundleError, DeviceRegistryBundleStore,
    DeviceRegistryBundleStoreLimits, DeviceRegistryHeadRow, DeviceStatusRow, EnrollmentMethodRow,
    LastOperationKindRow, LastOperationRow, PendingBeginRefRow, PendingSlotRow, PendingStatusRow,
    ReauthMethodRow, TransferPathRow,
};
pub use device_registry_endpoint::{
    DeviceRegistryEndpoint, DeviceRegistryEndpointError, DeviceRegistryPromotionEvidence,
};
pub use in_memory_dev_store::{DevStoreLimits, InMemoryDevStore, StoreError};
pub use invite_consume_rate_limiter::{
    InviteConsumeDeviceKey, InviteConsumeIpKey, InviteConsumeRateLimitError,
    InviteConsumeRateLimiter, InviteConsumeRateLimiterLimits,
};
pub use invite_endpoint::{
    CompleteJoinOutcome, InviteCancelOutcome, InviteCompleteJoinOutcome,
    InviteConsumeEndpointError, InviteConsumeOutcome, InviteEndpoint, InviteEndpointError,
    InviteIssueOutcome, InviteRejectJoinOutcome, RejectJoinOutcome,
    ServerResolvedCompleteJoinAssertion, ServerResolvedInviteCancelAssertion,
    ServerResolvedInviteConsumeAssertion, ServerResolvedInviteRejectJoinAssertion,
    ServerResolvedInviteSpace,
};
pub use invite_generation_rate_limiter::{
    InviteGenerationRateLimiter, InviteGenerationRateLimiterLimits,
};
pub use invite_issue_rate_limiter::{InviteIssueRateLimiter, InviteIssueRateLimiterLimits};
pub use invite_presentation_endpoint::InvitePresentationEndpoint;
pub use login_attempt_endpoint::LoginAttemptEndpoint;
pub use login_attempt_rate_limiter::{
    LoginAttemptDeviceKey, LoginAttemptIpKey, LoginAttemptRateLimitError, LoginAttemptRateLimiter,
    LoginAttemptRateLimiterLimits,
};
pub use login_session_endpoint::{
    LoginSessionEndpoint, LoginSessionEndpointError, VerifiedLoginAssertion,
};
pub use logout_session_endpoint::{LogoutSessionEndpoint, LogoutSessionEndpointError};
pub use otp_challenge_issue_endpoint::{
    OtpChallengeIssueEndpoint, OtpChallengeIssueEndpointError, OtpChallengeIssueOutcome,
    OtpIssueAccount,
};
pub use otp_challenge_rate_limiter::{
    OtpChallengeDeviceKey, OtpChallengeEmailKey, OtpChallengeIpKey, OtpChallengeRateLimitError,
    OtpChallengeRateLimiter, OtpChallengeRateLimiterLimits,
};
pub use session_registry::{SessionLedger, SessionLedgerError};
pub use space_configuration_change_rate_limiter::{
    SpaceConfigurationChangeRateLimiter, SpaceConfigurationChangeRateLimiterLimits,
};
pub use space_configuration_endpoint::{
    ServerResolvedSpaceConfigurationChangeAssertion, SpaceConfigurationChangeOutcome,
    SpaceConfigurationEndpoint, SpaceConfigurationEndpointError,
};
pub use space_creation_endpoint::{
    ServerResolvedSpaceCreationAssertion, SpaceCreationEndpoint, SpaceCreationEndpointError,
    SpaceCreationOutcome,
};
pub use space_creation_rate_limiter::{SpaceCreationRateLimiter, SpaceCreationRateLimiterLimits};
pub use vault_transfer_endpoint::{
    EffectuatePromoteCompleteOutcome, VaultTransferEndpoint, VaultTransferEndpointError,
};
pub use vault_transfer_system_endpoint::{
    VaultTransferSystemEndpoint, VerifiedRelayCleanupWorkerAssertion,
    VerifiedVaultTransferFailWorkerAssertion, VerifiedVaultTransferInvalidateWorkerAssertion,
    VerifiedVaultTransferObserveWorkerAssertion,
};

use duovault_runtime::{Router, ServiceInfo};

/// Tên và phiên bản của dịch vụ app, dùng cho `/v1/health` và log.
pub const SERVICE_INFO: ServiceInfo = ServiceInfo {
    name: "app",
    version: env!("CARGO_PKG_VERSION"),
};

/// Router nghiệp vụ của app. Hiện rỗng: chưa có route nghiệp vụ nào,
/// `GET /v1/health` do `duovault-runtime` gắn thêm khi chạy dịch vụ.
pub fn build_router() -> Router {
    Router::new()
}

#[cfg(all(test, unix, pg17_tests))]
mod dev_upload_http;

#[cfg(all(test, unix, pg17_tests))]
mod dev_read_http;

#[cfg(all(test, unix, pg17_tests))]
mod dev_lifecycle_http;

#[cfg(all(test, unix, pg17_tests))]
mod dev_transfer_http;

#[cfg(all(test, unix, pg17_tests))]
mod dev_cloud_migration_http;
