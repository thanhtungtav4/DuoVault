//! Kho dev trong bộ nhớ cho đúng hai loại slot domain: sổ khử trùng lặp
//! thao tác cấp tài khoản ([`AccountOperationLedger`]) và bundle space
//! sáu aggregate (vòng đời + membership + cấu hình + ô lời mời
//! [`SpaceInviteSlot`] + nhật ký audit + sổ thao tác phía space +
//! mốc tham gia cấu hình + journal hiệu ứng
//! tham gia fake app-owned, một fence chung).
//!
//! # Giới hạn (đọc trước khi dùng)
//!
//! - **Dev-only, dữ liệu giả.** Mọi dữ liệu mất khi tiến trình restart,
//!   chỉ đúng trong **một tiến trình** (một [`Mutex`] nội bộ), không
//!   persistence, không chia sẻ giữa các instance, không secret/token.
//! - **Không phải bằng chứng** G1/production/AC nào, và **chưa nối vào
//!   binary/`main`**: `build_router` vẫn rỗng route nghiệp vụ, kho này
//!   chưa được khởi tạo ở đường chạy thật.
//! - Không DTO/xác thực thật/generic trait/HTTP: API là method cụ thể
//!   theo từng slot, lỗi trả [`StoreError`] nội bộ, không ánh xạ sang
//!   `ApiError`/HTTP ở đây. Sáu method lời mời production
//!   (`invite_slot_generation`, `issue_invite`,
//!   `consume_invite_bound`, `cancel_invite_bound`,
//!   `reject_join_bound`, `complete_join_bound`) cùng
//!   `create_space_genesis_bound`/`change_configuration_bound`
//!   là `pub(crate)`, riêng wrapper
//!   CAS `consume_invite` + seed `insert_space_slot` chỉ còn
//!   `cfg(test)` cho fixture trong crate: ngoài crate là endpoint
//!   fake hẹp sáu thao tác lời mời + facade genesis space
//!   ([`crate::invite_endpoint::InviteEndpoint::generation`] /
//!   [`crate::invite_endpoint::InviteEndpoint::issue_invite`] phía
//!   chủ, cổng tươi + bundle chủ trước đúng một lần gọi kho, mọi
//!   lỗi gộp một `invite.invalid`; và
//!   [`crate::invite_endpoint::InviteEndpoint::consume_invite`]
//!   phía người nhận bind exact invite qua assertion
//!   server-resolved, cổng tươi + recipient bằng scope trước đúng
//!   một lần gọi kho bound, chỉ `JoinLimitReached` của domain được
//!   phân biệt, cấm pass-through [`StoreError::public_code`] còn
//!   lại; và
//!   [`crate::invite_endpoint::InviteEndpoint::cancel_invite`]
//!   phía chủ bind exact invite qua assertion server-resolved,
//!   cổng tươi + chủ bằng scope trước đúng một lần gọi kho bound,
//!   mọi lỗi gộp một `invite.invalid`, kết cục domain trả nguyên
//!   cho chính chủ; và
//!   [`crate::invite_endpoint::InviteEndpoint::reject_join`]
//!   phía chủ từ chối lần thử đang chờ bind exact
//!   space/invite/người nhận/attempt qua assertion
//!   server-resolved, cổng tươi + chủ bằng scope trước đúng một
//!   lần gọi kho bound, kết cục hard-code `Rejected` bởi chủ
//!   trong kho, mọi lỗi gộp một `invite.invalid`; và
//!   [`crate::invite_endpoint::InviteEndpoint::complete_join`]
//!   phía chủ hoàn tất tham gia composite bind exact
//!   space/invite/ứng viên/attempt qua assertion server-resolved
//!   kèm khẳng định cấp khóa tươi, cổng tươi + claim khớp trước
//!   đúng một lần gọi kho composite, eligibility suy trong khóa,
//!   kết cục hard-code `Accepted` bởi chủ kèm membership/vòng
//!   đời + append audit `MemberJoined` vào `SpaceAuditLog`
//!   domain qua composite vòng đời + audit (actor ứng viên,
//!   đích audit pre-validate trước mutation: đầy trần/đồng hồ
//!   lùi/pha `Deleted`/trùng UUID là abort generic nguyên
//!   trạng, không poison/tự purge; exact-retry đối chiếu danh
//!   tính audit, entry vắng do purge vẫn ack, outcome không
//!   mang audit sequence, không API đọc audit production)/mốc
//!   cấu hình/journal hiệu ứng tham gia fake (đúng bốn bản ghi
//!   mỗi lần `Joined`, đúng thứ tự hiệu ứng vòng đời, chỉ ghi
//!   trong kho fake: **không** enqueue/dispatch notification,
//!   không hủy lời mời hiện tại, không trả hiệu ứng ra
//!   caller)/sổ ứng viên cùng critical section, mọi lỗi kể cả
//!   chạm trần ứng viên, đầy journal và đầy audit gộp một
//!   `invite.invalid`); residual tường minh của journal fake:
//!   bản ghi `AuditMemberJoined` của journal là bằng chứng
//!   append-only của entry audit domain đã append đồng bộ
//!   (không rút bản ghi khỏi journal, journal tự thân không
//!   phải mục audit domain), sổ thao tác phía space chưa ghi
//!   mục `MemberJoined` của lần join này (residual dedup phía
//!   space, journal + audit + sổ ứng viên là hàng rào hiện
//!   tại — dùng lại UUID lần join cũ chỉ bị chặn chừng nào
//!   một trong các hàng rào đó còn mang UUID; entry audit đã
//!   purge + fingerprint bị ghi đè + journal mất là không
//!   chặn được), notification enqueue/dispatch + resolve người nhận
//!   thật chưa nối, persistence/outbox chưa có (journal mất khi
//!   restart như mọi dữ liệu kho), journal không phải audit đã
//!   xác thực và wiring thật không được dedup theo journal này
//!   thay outbox/audit domain, trần 64 bản ghi là trần fake
//!   fail-closed generic (đầy là abort nguyên trạng, không mã
//!   lỗi riêng), **BLOCK HTTP** vẫn nguyên;
//!   genesis space qua facade fake
//!   [`crate::space_creation_endpoint`] bind `plan_space_creation`
//!   trong một critical section (seed insert chỉ `cfg(test)`,
//!   không tuyên bố tạo space thật/persistence; ghi sổ trần
//!   `record_account_operation` + đọc fence sổ
//!   `account_operation_ledger_generation` đã thu
//!   `#[cfg(test)] pub(crate)` (không caller production; ghi sổ
//!   trần vẫn chặn family `SpaceCreation` trước mutex nên không
//!   ghi được mục genesis không kèm bundle), tra cứu
//!   `lookup_account_operation` cũng `#[cfg(test)] pub(crate)`
//!   read-only (không caller production) và tóm tắt của nó không
//!   phải ack tạo space — ack duy nhất là `AlreadyCreated` của
//!   facade), đường
//!   consume/cancel/reject/complete production
//!   duy nhất của kho là bound exact invite (không
//!   `expected_generation`, không eligibility caller trình,
//!   không tham số kết cục/người ghi).
//!   Constructor assertion không xác thực mã/link mời thật:
//!   BLOCK HTTP/router/DTO/token thật/hash mã mời/`Accepted`
//!   trần/`VerificationFailed`/`System`/record outcome tổng
//!   quát/replace/insert endpoint lời mời vẫn nguyên (genesis
//!   space facade riêng, BLOCK HTTP của nó ở doc facade); rate-limit thu
//!   hẹp `issue_invite` + tạo space, mỗi thao tác một
//!   trục account-chủ riêng ở endpoint
//!   ([`crate::invite_issue_rate_limiter`],
//!   [`crate::space_creation_rate_limiter`]; probe
//!   exact-retry read-only `pub(crate)` của kho cho facade
//!   genesis space ack không qua admission), kho không gác
//!   tần suất và residual rate-limit chung chưa đóng
//!   (residual resolver/attempt/eligibility-context
//!   transaction ở doc [`crate::invite_endpoint`]). Danh tính đích của mọi thao tác suy từ
//!   [`AuthenticatedScope`] (và khẳng định sở hữu space khi tạo ô lời
//!   mời), không nhận ID trần tầng gọi tự khai, để tài khoản đã xác thực
//!   không chiếm trước slot của tài khoản khác; giới hạn/residual của
//!   kỷ luật mint scope ở doc [`crate::auth_scope`].
//! - Không delete/evict slot/mục sổ: slot và mục sổ không bao giờ bị
//!   xóa để nhường chỗ; đầy trần là [`StoreError::CapacityFull`]
//!   fail-closed (ngoại lệ duy nhất là bản ghi phiên hết hạn bị prune
//!   kèm register trên sổ phiên dùng chung, bullet retention dưới).
//!   (Phát hành lại lời mời thay lời mời hiện tại theo đúng ngữ nghĩa
//!   [`SpaceInviteSlot`] trong bundle của domain; kho không giữ bản ghi lời mời đã bị
//!   thay.)
//! - **Phiên presenter được kiểm ở mọi thao tác scope-bound của
//!   kho** (liệt kê tường minh thay số đếm tổng dễ stale khi thêm
//!   probe/wrapper): production `pub(crate)` gồm
//!   `probe_space_creation_exact_retry`,
//!   `create_space_genesis_bound` và sáu method lời mời
//!   (`invite_slot_generation`, `issue_invite`,
//!   `consume_invite_bound`, `cancel_invite_bound`,
//!   `reject_join_bound`, `complete_join_bound`,
//!   `change_configuration_bound`); `cfg(test)` gồm
//!   `account_operation_ledger_generation`,
//!   `lookup_account_operation`, `record_account_operation`,
//!   `insert_space_slot`, `consume_invite`. Ngoại lệ không kiểm
//!   presenter: genesis tài khoản (production `pub(crate)`
//!   `prepare_account_operation_ledger_genesis` +
//!   `PreparedLedgerGenesis::commit` không nhận scope;
//!   `#[cfg(test)] pub(crate)`
//!   `insert_account_operation_ledger_genesis` nhận
//!   `&AuthenticatedScope` chỉ lấy `account_id`; bullet dưới),
//!   `lookup_genesis_exact_retry` (probe retry chưa login, doc
//!   hàm) và register/revoke phiên (quản trị sổ phiên, không
//!   trình scope). Bất biến: tài khoản tồn tại trong kho dev
//!   đúng khi có slot sổ; sổ phiên đăng nhập là sổ duy nhất dùng
//!   chung với bundle thiết bị
//!   ([`crate::session_registry::SessionLedger`], một trần phiên
//!   duy nhất do sổ sở hữu, thứ tự khóa `inner` → sổ phiên, guard
//!   giữ suốt thao tác; riêng `complete_join` qua endpoint lời
//!   mời chạy dưới guard probe bundle nên thứ tự toàn cục là
//!   `bundles` → `inner` → sổ phiên, cấm đường ngược dev →
//!   bundle, contention serialize toàn store fake là residual
//!   ở doc [`crate::invite_endpoint`]). Các thao tác có kiểm đối chiếu bộ ba
//!   (tài khoản khóa slot, `session_id` của scope, thiết bị trình
//!   diện) trong cùng critical section: hợp lệ đúng khi bản ghi tồn
//!   tại, đúng thiết bị, chưa thu hồi và
//!   `issued_at <= now < expires_at` theo `now` của thao tác (phát
//!   hành lời mời kiểm theo `now`, không theo `created_at`). Mọi
//!   nguyên nhân lệch (chưa register, sai thiết bị, đã thu hồi, hết
//!   hạn, chưa tới `issued_at`, presenter chưa có slot sổ ở thao tác
//!   lời mời) gộp một [`StoreError::ScopeSessionMismatch`] nội bộ,
//!   `public_code` `None` (riêng probe genesis space gộp thành
//!   `None` không phân biệt, doc hàm); kho không tự register
//!   phiên khi kiểm và không tự kiểm
//!   `require_fresh`/`verified_at` (cổng tươi của
//!   endpoint). Register/revoke phiên là `pub(crate)`, chưa có
//!   call-site login/logout thật.
//! - **Genesis là bootstrap miễn kiểm phiên**: trước tạo tài khoản
//!   không tồn tại phiên nào để kiểm, genesis không chạm sổ phiên
//!   dùng chung và kho không tự register phiên genesis. Hệ quả:
//!   ngay sau genesis, mọi thao tác scope-bound có kiểm presenter
//!   đều `ScopeSessionMismatch` (probe genesis space: `None`)
//!   tới khi tầng server register phiên
//!   thật (trừ phiên đã register phía bundle trước genesis kho
//!   dev: phiên đó sống tiếp trên sổ dùng chung). Genesis chỉ
//!   expose qua facade fake [`crate::account_creation_endpoint`]:
//!   prepare/commit `pub(crate)` chỉ nhận sealed wrapper
//!   `PlannedOperationLedgerGenesis` của chính aggregate sổ đã
//!   plan bởi `plan_account_creation` qua prepare bundle (kho
//!   không tự mint, không nhận ledger trần; unwrap infallible
//!   delegate vào sink private giam trong module này, chữ ký
//!   minting cũ chỉ còn trong build test và gọi thẳng sink
//!   private đó), mọi lỗi facade
//!   ánh xạ generic không phân biệt được nên oracle tồn
//!   tại/trần/poison qua genesis đã đóng ở facade. **BLOCK
//!   expose HTTP genesis** vẫn nguyên khi chưa có luồng xác
//!   thực thật + rate-limit đứng trước facade.
//! - **Một sổ phiên + một sổ grant duy nhất dùng chung** với
//!   bundle thiết bị ([`crate::session_registry::SessionLedger`] +
//!   [`crate::atomic_grant::AtomicGrantLedger`], inject clone
//!   cùng handle lúc dựng, cấm tự tạo/`Default`/getter công
//!   khai): register/revoke
//!   một phía thấy ở phía kia, revoke-device/cancel phía bundle
//!   giết phiên ở đây tại điểm commit. Cổng tồn tại giữ nguyên
//!   từng phía (register/revoke ở đây đòi slot sổ; thao tác lời
//!   mời đòi presenter có slot sổ trước khi khóa sổ). Bất đối
//!   xứng còn lại: register ở đây không kiểm thiết bị `Revoked`
//!   trong sổ thiết bị (chỉ facade bundle kiểm) — login thật
//!   sau này bắt buộc qua facade bundle. Cả sáu thao tác lời
//!   mời được endpoint đối chiếu thiết bị presenter scope
//!   phía bundle trước khi gọi kho này (năm thao tác ngoài
//!   `complete_join` đòi máy `Active` primary/secondary,
//!   `complete_join` đòi `TrustedPrimary` hiện tại của chủ;
//!   guard probe giữ qua lần gọi bound, thứ tự khóa
//!   `bundles` → `inner` → sổ phiên) — kho này tự thân vẫn
//!   không kiểm sổ thiết bị, residual ack-loss/cancel-reject
//!   bundle hỏng/quota/timing/contention ở doc
//!   [`crate::invite_endpoint`]. Caller inject hai sổ phiên
//!   riêng hay hai sổ grant riêng cho hai store là miswiring
//!   quay lại hai sổ (sổ grant: split-brain replay, doc
//!   [`crate::atomic_grant`]). Kho dev đã nối consumer sổ
//!   grant `change_configuration_bound` fake (endpoint/limiter/
//!   journal cấu hình + composite domain năm aggregate, doc
//!   [`crate::space_configuration_endpoint`]): thứ tự khóa
//!   phía dev là `inner` → sổ phiên
//!   → sổ grant (endpoint còn giữ guard probe bundle thì
//!   `bundles` → `inner` → sổ phiên → sổ grant), cấm mọi
//!   đường ngược (grant → `inner`/sổ phiên, sổ phiên →
//!   `inner`, dev → bundle); guard `inner` giữ suốt một
//!   critical section duy nhất bao trọn kiểm phiên →
//!   `prepare` grant → domain/prep hiệu ứng → commit grant →
//!   swap hiệu ứng, cấm thả `inner` giữa `prepare` và commit
//!   (thả giữa chừng phá nguyên tử chéo phía bundle/kho dev
//!   và mở cửa sổ đổi trạng thái sau phân loại token), cấm
//!   `await`/closure tầng gọi dưới khóa như mọi thao tác kho.
//!   F1 của sổ grant (token bind ledger identity, doc
//!   [`crate::atomic_grant`]) đã đóng ở tầng fake và consumer
//!   đổi cấu hình ack exact-retry qua `verify_prepared` trên
//!   sổ của kho; BLOCK HTTP/G1 vẫn nguyên (journal hiệu ứng
//!   cấu hình fake không phải outbox, mất khi restart, không
//!   dispatch thông báo/xóa cache thật, hủy lời mời thật,
//!   fingerprint ý định mờ kỷ luật call-site, snapshot tài
//!   khoản/thiết bị suy từ genesis + phiên sống + guard probe
//!   máy chính — G1 một transaction CAS đọc hàng thật).
//!   Residual
//!   timing: kiểm phiên
//!   quét tuyến tính và dừng sớm ở bản ghi trùng, nên thời gian phản
//!   hồi lộ vị trí/tồn tại của bản ghi trong sổ (chặn bởi trần phiên
//!   mỗi tài khoản, không phải constant-time); ánh xạ lỗi generic ở
//!   endpoint không xóa kênh timing này.
//! - Đọc fence lời mời: ở tầng kho oracle tồn tại/fence của space
//!   **thu hẹp** xuống presenter có phiên sống (chưa register/không
//!   slot sổ là `ScopeSessionMismatch` giống hệt nhau) nhưng chưa
//!   hết, và kho không đối chiếu chủ ô khi đọc fence. Endpoint
//!   `generation`/`issue_invite` chặn bundle chủ lệch scope trước
//!   kho và gộp mọi lỗi một `invite.invalid`, `consume_invite`
//!   chặn recipient lệch scope trước kho, bind exact `invite_id`
//!   và gộp mọi lỗi một `invite.invalid` trừ `JoinLimitReached`
//!   của domain, `cancel_invite` chặn chủ lệch scope trước kho,
//!   bind exact `invite_id` và gộp mọi lỗi một `invite.invalid`
//!   (kết cục domain chỉ lộ sau kiểm chủ của domain nên assertion
//!   mint sai không hủy được lời mời người khác),
//!   `reject_join` chặn chủ lệch scope trước kho, bind exact
//!   `invite_id` + người nhận/attempt, gộp mọi lỗi một
//!   `invite.invalid` và assertion mint sai không từ chối được
//!   lần thử của người khác (kho chặn scope khác chủ ô trước
//!   phân loại), nhưng
//!   bundle/assertion mint sai (khai chủ/người nhận là scope,
//!   `space_id`/exact-id của người khác) vẫn đọc được fence /
//!   tiêu hao được lời mời đó — chỉ kỷ luật mint
//!   phía server chặn; chưa mã/link thật + hash + rate-limit nên
//!   **BLOCK HTTP** (doc [`crate::invite_endpoint`],
//!   [`crate::auth_scope`]).
//! - Retention phiên: register prune bản ghi `expires_at <=
//!   issued_at` trước kiểm trùng/trần (thứ tự ở
//!   [`crate::session_registry`]) nên brick vĩnh viễn do bản ghi
//!   hết hạn đã gỡ; `session_id` không tái dùng khi còn bản ghi
//!   chưa hết hạn tại mốc register mới, sau prune cấp lại được
//!   nếu caller cấp lại (hàng rào mint UUID tươi phía server).
//!   Residual: bản ghi sống/đã thu hồi chưa hết hạn vẫn chiếm
//!   trần tới `expires_at` nên churn login/logout trong TTL vẫn
//!   brick tới `expires_at` xa nhất (bound theo cấu hình TTL,
//!   retention theo `revoked_at` hoãn tường minh), rollback bản
//!   ghi hết hạn chưa prune vẫn hồi sinh (đã prune thì không),
//!   chưa persistence/worker dọn nền, timing quét tuyến tính
//!   (prune `retain` O(trần) trước quét trùng dừng sớm). Slot sổ
//!   không bao giờ bị xóa nên tài khoản không register nữa giữ
//!   bản ghi phiên tới register kế hoặc restart.
//!
//! # Journal hiệu ứng fake: bằng chứng append-only, không phải outbox
//!
//! **BLOCK dispatch (claim/ack/drain) trên cả hai journal**
//! (`join_effect_journal` + `space_configuration_effect_journal`):
//! journal là bằng chứng append-only trong kho fake, không phải
//! outbox. Drain/xóa bản ghi đã "xử lý" phá các hàng rào đang dựa
//! vào journal nguyên vẹn: exact-retry tham gia đối chiếu **nhóm
//! bốn bản ghi cuối** làm bằng chứng của chính lần join đó
//! (thiếu/lệch là abort không ack, không heal), dedup phía
//! tham gia `lifecycle_operation_id` không trùng bất kỳ nhóm
//! cũ nào (dùng lại qua depart/rejoin abort generic — kiểm
//! thao tác cuối vòng đời không bắt được op-id nhóm cũ), và
//! bất biến hình nhóm kiểm ở mỗi lần take (lệch là poison).
//! Phía cấu hình khác: dedup chính của `operation_id` là thao
//! tác cuối cấu hình + hai sổ domain (space/tài khoản, dùng
//! lại A-B-A là xung đột nguyên trạng), kiểm trùng trong
//! journal cấu hình chỉ là hàng rào dự phòng chặn sớm trước
//! grant/domain và giữ duy nhất nhóm cho bất biến — drain
//! journal cấu hình không tự nó cho phép dùng lại
//! `operation_id` khi hai sổ còn nguyên, nên BLOCK phía cấu
//! hình không dựa duy nhất vào dedup journal mà chủ yếu vào các kind
//! chưa thực thi/đã thực thi đồng bộ ở bảng dưới + bất biến.
//! Chưa có mô hình thẩm quyền worker nào (ai được claim, lease,
//! ack thay ai) nên cấm thêm API đọc/drain production, trường
//! watermark/ack, hay nới trần 64 để "đỡ brick": trần 64 bản ghi
//! mỗi journal là giới hạn fake có chủ đích, fail-closed generic
//! khi đầy (tham gia: tối đa 16 nhóm bốn bản ghi; cấu hình: nhóm
//! 1–2 bản ghi nên 32–64 nhóm tùy hình, lần đổi tươi dự đoán
//! không còn chỗ là abort nguyên trạng), exact-retry vẫn ack khi
//! journal đầy vì không append. Bảy kind thuộc bốn trạng thái
//! thực thi khác nhau (`AuditMemberJoined` nay đã thực thi
//! đồng bộ như `InvalidatePendingInvite`; `NotifyOwner`/
//! `NotifyMember` và `NotifyMemberBeforeNextView` cùng trạng
//! thái chưa-thực-thi, cổng chốt của Smith riêng của chúng nằm
//! ở cột ghi chú/điều kiện gỡ dưới, không phải trạng thái thực
//! thi thứ năm) — một cơ chế drain đồng nhất sai cho cả bảy:
//!
//! | Kind | Trạng thái thực thi | Ghi chú kiểm chứng từ code |
//! |---|---|---|
//! | `AuditMemberJoined` (join) | Đã thực thi đồng bộ cùng critical section | Composite domain vòng đời + audit append đúng một entry `MemberJoined` vào `SpaceAuditLog` của bundle trong chính lần join (nguồn `Lifecycle(lifecycle_operation_id)`, actor ứng viên, `occurred_at` mốc join; đích pre-validate trước mutation, exact-retry đối chiếu danh tính entry/fingerprint, entry vắng do purge vẫn ack); bản ghi journal giữ nguyên làm bằng chứng append-only của lần join đó, thực thi lại từ journal là sai/thừa, không rút bản ghi audit khỏi journal |
//! | `NotifyOwner` / `NotifyMember` (join) | Chưa thực thi, chờ đích thật | Chưa enqueue/dispatch và chưa nối vào aggregate `NotificationDelivery`: đích đúng của hai hiệu ứng Lifecycle `MemberJoined` target `Owner`/`Member` theo ma trận domain là người nhận `PushDevice`/`EmailIdentity` (ngữ cảnh `Space`, còn đủ điều kiện), nhưng bản ghi chỉ có `target_account` đã resolve (chủ/ứng viên), thiếu kênh/thiết bị/địa chỉ/nội dung và resolve người nhận thật chưa nối; hai kind này nằm ngoài năm kind thiết bị đã đóng bảng người nhận nên tập thông báo/kênh/thiết bị của chúng vẫn chờ Smith chốt, đóng fail-closed |
//! | `NotifyMemberBeforeNextView` (cấu hình) | Chưa thực thi, chờ đích thật | Cùng trạng thái chưa-thực-thi trên, cộng cổng semantics riêng: chỉ journal fake, không enqueue; domain hiện phát ở **mọi** thay đổi thật khi đã có thành viên (đóng rộng hơn FR-04) chờ Smith chốt tập hẹp hơn, và kind này bị loại trừ tường minh khỏi `DeviceDirectiveLedger` — đích tiêu thụ chưa chốt |
//! | `CancelInvites` (join) | Bằng-chứng-only, cố ý không thực thi | Không gọi hủy lời mời hiện tại: lời mời `Consumed Accepted` giữ nguyên làm bằng chứng exact-retry; drain rồi thực thi kind này sẽ phá chính bằng chứng đó. Phạm vi loại trừ chỉ là bản ghi journal join fake này (ô lời mời đơn của fake); không suy ra hiệu ứng `CancelInvites` domain ở sự kiện/lời mời khác ngoài fake không cần đích thực thi thật — quyết định đó thuộc wiring/outbox thật, chưa chốt tại đây |
//! | `InvalidatePendingInvite` (cấu hình) | Đã thực thi đồng bộ cùng critical section | Ô `Active` thì `cancel_current` exact `Cancelled` ngay trong lần đổi; ô vắng/trạng thái cuối là no-op đã xử lý, bản ghi không chứng minh đã hủy lời mời cụ thể — thực thi lại từ journal là sai/thừa |
//! | `ClearMemberCacheOnNextConnect` (cấu hình) | Đích đã có aggregate tự ack, chưa nối | Chỉ journal fake, không xóa cache thật và kho chưa ghi chỉ thị nào; đích đúng là `DeviceDirectiveLedger` của thành viên (nguồn `SpaceConfig`, nguyên nhân `CacheDisabled`, đích từng thiết bị chốt tại thời điểm sự kiện) — sổ đó tự sở hữu giao lúc kết nối/ack/purge, journal không ack thay |
//!
//! Điều kiện gỡ BLOCK dispatch (cả bốn, không điều kiện nào tự
//! nó đủ): (1) outbox thật **tách khỏi** journal bằng chứng —
//! ghi outbox cùng giao dịch phát hiệu ứng, journal giữ
//! append-only cho exact-retry/dedup/bất biến, cấm drain journal
//! để thay outbox; (2) đích tiêu thụ thật cho từng kind còn
//! chưa thực thi (enqueue cả `NotifyOwner` lẫn `NotifyMember`
//! vào aggregate `NotificationDelivery` với người nhận
//! `PushDevice`/`EmailIdentity` theo ma trận Lifecycle target
//! `Owner`/`Member`, chốt tại thời điểm sự kiện; đích tiêu thụ
//! cho `NotifyMemberBeforeNextView` theo semantics ở (3); ghi
//! `DeviceDirectiveLedger` cho
//! `ClearMemberCacheOnNextConnect`; bản ghi `CancelInvites`
//! của journal join fake, `AuditMemberJoined` và
//! `InvalidatePendingInvite` không vào outbox **từ journal
//! này** vì lần lượt là bằng-chứng-only và đã thực thi đồng bộ
//! (audit append trong composite domain của chính lần join) —
//! loại trừ
//! `CancelInvites` chỉ trong phạm vi bản ghi fake đó, không
//! phải quyết định cho hiệu ứng `CancelInvites` domain nói
//! chung); (3) Smith chốt cả
//! tập thông báo/kênh/thiết bị cho `NotifyOwner`/`NotifyMember`
//! (ngoài năm kind thiết bị đã đóng bảng người nhận, không tự
//! suy push/email/thiết bị nào cho hai kind này) lẫn semantics
//! `NotifyMemberBeforeNextView` (tập thay đổi phát thông báo +
//! đích tiêu thụ); (4) persistence + worker
//! identity/lease policy của G1 (thẩm quyền claim/ack, retry,
//! dead-letter) — kho fake một tiến trình, mất dữ liệu khi
//! restart, không phải nơi đặt các chính sách đó. Trước khi đủ
//! bốn điều kiện: không API đọc/drain production, không
//! watermark/ack field trên bản ghi journal, không nới trần 64,
//! và wiring thật không dedup theo journal này thay
//! outbox/audit domain.
//!
//! # Mô hình đồng thời và CAS
//!
//! Mỗi slot giữ một `generation` rào (fence) của kho, **tách khỏi dữ
//! liệu domain** (với sổ, tách cả khỏi `generation` nội bộ của
//! [`AccountOperationLedger`], vốn được giữ riêng làm hàng rào kỳ vọng
//! khi dựng lại). Mọi thao tác chạy trọn trong một critical section của
//! [`Mutex`], nhưng hai loại slot giữ dữ liệu khác nhau: sổ vẫn
//! record-based (lấy bản ghi ra (`take`) → dựng lại aggregate bằng
//! `rehydrate` → gọi domain → ghi lại `to_record`), còn slot space giữ
//! trực tiếp bundle sáu aggregate (vòng đời/membership/cấu hình/ô lời
//! mời/nhật ký audit/sổ thao tác phía space) + mốc tham gia cấu
//! hình + journal hiệu ứng tham gia fake + journal hiệu ứng
//! cấu hình fake riêng (thông báo/xóa cache chỉ journal, hủy
//! lời mời thật; trần 64 fail-closed tiền-kiểm, dedup
//! operation, không trả ra caller)
//! (take bundle ra → đối chiếu bất biến
//! chéo: sáu aggregate cùng `space_id` bằng khóa slot, chủ
//! vòng đời/cấu hình/lời mời bằng `owner_id` giữ tách trong slot,
//! thành viên vòng đời bằng thành viên hiện tại membership, mốc tham
//! gia cấu hình bằng `joined_at` hiện tại, journal tham gia gồm
//! các nhóm bốn bản ghi trọn vẹn đúng thứ tự kind trong
//! nhóm/đích trong trần 64, journal cấu hình gồm các nhóm
//! `[Notify]`/`[Notify, Clear]`/`[Invalidate]` trọn vẹn
//! đích/thời gian trong nhóm trong trần 64, operation không
//! trùng giữa các nhóm (bất biến không kiểm thứ tự thời gian
//! `occurred_at` giữa các nhóm của cả hai journal) — lệch là poison
//! slot → gọi
//! domain trên `invite_slot` của bundle với năm thao tác cũ,
//! composite trên cả bundle + sổ ứng viên với `complete_join_bound`,
//! hoặc composite cấu hình năm aggregate + sổ tài khoản chủ +
//! grant hai pha với `change_configuration_bound`
//! → đặt bundle trở lại, kể cả khi domain lỗi, trước khi xét kết
//! quả; composite giữ thứ tự khóa `inner` → sổ phiên suốt một
//! critical section). API
//! đồng bộ, không nhận closure của tầng gọi và không `await` khi đang
//! giữ khóa, nên không có mã lạ chạy dưới khóa.
//!
//! Thao tác ghi sổ/phát hành nhận `expected_generation` và so sánh
//! với fence hiện tại trong cùng critical section (CAS): lệch là
//! [`StoreError::CasConflict`] và domain không được gọi. Tiêu
//! hao/hủy/từ chối/hoàn tất production không nhận
//! `expected_generation`: hàng rào là exact `invite_id` đã
//! bind trong assertion (thêm người nhận/attempt khi từ chối/
//! hoàn tất, thêm trục intent + sổ ứng viên khi hoàn tất;
//! lệch cũng [`StoreError::CasConflict`]/lỗi nội bộ, restore,
//! không domain/fence/poison); wrapper consume CAS trên fence
//! chỉ còn `cfg(test)`.
//! Fence chỉ tăng khi có thay đổi thật: ghi sổ `Applied`, phát hành lời mời thành
//! công, tiêu hao lời mời `Consumed`, hủy lời mời `Cancelled`,
//! từ chối lần thử đang chờ `Recorded`, hoàn tất tham gia
//! `Joined` (fence slot space + fence sổ ứng viên cùng +1),
//! đổi cấu hình tươi `Applied`/`NoChange` (fence slot space +
//! fence sổ tài khoản chủ cùng +1, tiền-kiểm `checked_add`
//! trước mutation, tràn abort generic không poison).
//! `AlreadyApplied` (kể cả exact-retry đổi cấu hình ở fence
//! `u64::MAX` vẫn ack), `Retry`, các kết cục `Already*` của
//! hủy/`AlreadyRejected` của từ chối/`AlreadyJoined` của hoàn
//! tất, tra
//! cứu và mọi lỗi đều không tăng fence. Giao thức thử lại exact sau
//! xung đột CAS: với sổ, đây nay là giao thức test (đọc lại fence
//! qua `account_operation_ledger_generation` `#[cfg(test)]` rồi
//! ghi lại qua `record_account_operation` `#[cfg(test)]`, không
//! caller production); với lời mời, đọc fence
//! `invite_slot_generation` nội bộ qua
//! [`crate::invite_endpoint::InviteEndpoint::generation`] rồi trình
//! lại tường minh (endpoint không auto-retry/refresh fence). Thử
//! lại exact của sổ ở fence mới trả `AlreadyApplied` (trừ family
//! `SpaceCreation`: ghi sổ trần chặn family này trước mutex kể cả
//! exact-retry mục genesis thật, ack duy nhất là `AlreadyCreated`
//! của facade genesis space).
//!
//! Thứ tự kiểm cố định chống oracle/poison-DoS: seed ô lời mời
//! `cfg(test)` kiểm `ScopeMismatch` trước mutex, rồi khóa → phiên
//! chủ → tồn tại → trần chủ → trần toàn cục. Genesis space ở
//! facade: scope tươi → probe exact-retry read-only (phiên
//! presenter → lookup → slot đúng chủ → bất biến chéo →
//! fence; ack không admission) → admission rate-limit một
//! trục account-chủ → create bound một lần: khóa → phiên
//! presenter → phân loại exact-retry dùng chung helper với
//! probe → đếm owned → plan → tồn tại/trần → pre-validate
//! đuôi sổ → ghi sổ → insert fence 0 (chi tiết doc
//! `create_space_genesis_bound`); `AlreadyCreated`
//! exact-retry không tăng fence nào, probe không ghi gì.
//! Ghi sổ trần `record_account_operation` + đọc fence sổ
//! `account_operation_ledger_generation` chỉ
//! `#[cfg(test)] pub(crate)` (không caller production): cổng
//! family `SpaceCreation` của ghi sổ trần trước mutex (chặn vô
//! điều kiện `Ledger(InvalidMatrix)`, thắng
//! `NotFound`/phiên/CAS/fence tràn/poison, không mutation/đốt
//! `operation_id`; mục genesis space chỉ genesis bound ghi trực
//! tiếp kèm bundle) → khóa → slot
//! sổ `NotFound` → phiên → fence/CAS/dựng lại/domain. Tra cứu sổ
//! `lookup_account_operation` chỉ `#[cfg(test)] pub(crate)`
//! read-only (không caller production) kể cả trục
//! `SpaceCreation`, nhưng tóm tắt `ExactRetry` của mục đó không
//! phải ack tạo space. Đọc fence lời mời/phát hành: khóa
//! → phiên presenter → ô `NotFound` → CAS → take/đối chiếu binding
//! aggregate/domain. Tiêu hao/hủy/từ chối bound: khóa →
//! phiên người nhận/chủ → ô `NotFound` → poison → take/đối
//! chiếu binding
//! aggregate → exact `invite_id` (ô rỗng cũng lệch, restore +
//! [`StoreError::CasConflict`], không domain/fence/poison) →
//! riêng hủy: actor đúng chủ ô → `checked_add` fence → domain;
//! riêng từ chối: actor đúng chủ ô → phân loại trạng thái
//! khớp người nhận/attempt → chỉ `Pending` mới `checked_add`
//! fence → domain hard-code `Rejected` bởi chủ; restore mọi
//! đường sau take trừ
//! poison. Hoàn tất composite: khóa → phiên chủ → slot
//! `NotFound` → poison → take/bất biến chéo → claim đối chiếu
//! vòng đời lưu → exact `invite_id` current (rỗng/lệch restore
//! (cộng [`StoreError::CasConflict`] nội bộ, không poison/fence) →
//! sổ ứng viên tồn tại/take/rehydrate (hỏng poison sổ, restore
//! bundle) → lookup `Membership`/`Join` (`Conflict` abort
//! restore cả hai; `ExactRetry` chỉ ack khi bundle đã joined
//! exact mọi trục intent gồm danh tính audit của chính lần
//! join — entry còn theo dõi đúng một/exact hoặc vắng do
//! purge, fingerprint trùng UUID exact — ngược lại abort
//! không ack không heal; `Unseen` join mới) → pre-validate
//! đuôi infallible trước mutation
//! (fence space + sổ `checked_add`, sức chứa/generation/sequence
//! sổ record, lời mời đúng một trong hai hình `Consumed
//! Pending`/`Consumed Accepted` exact, alias không trùng thành
//! viên hiện tại/last-departure mọi bundle lành lẫn tombstone
//! poison đã biết facts trừ exact-retry này,
//! `lifecycle_operation_id` không trùng thao tác cuối vòng đời
//! lẫn bất kỳ nhóm journal cũ nào, đích audit pha `Open`/còn
//! chỗ dưới trần/`last_sequence >= 1`/sequence+generation
//! `checked_add`/đồng hồ không lùi/không entry hay fingerprint
//! audit nào mang UUID thao tác vòng đời — đầy/đồng hồ lùi/pha
//! `Deleted` là abort generic nguyên trạng không poison,
//! exact-retry miễn trừ nên audit đầy vẫn ack,
//! journal còn chỗ cho nhóm bốn bản ghi trong trần fake 64,
//! deadline cấu hình tại mốc join chưa tới —
//! `expiry_deadline(Some(now))` tính được và không
//! `Some(deadline <= now)`, mọi cấu hình có expiry, exact-retry
//! miễn trừ) → eligibility suy trong
//! khóa đếm bundle `Active` ứng viên còn khai ở hợp bảo thủ
//! thành viên hiện tại membership/thành viên vòng đời (như tập
//! thành viên tombstone; bundle lệch chưa take vẫn đếm suất)
//! cộng tombstone poison đã biết facts mà ứng viên còn trong tập
//! thành viên, theo trần free (space poison không liên quan
//! không chặn join mới; chỉ tombstone không biết facts hoặc
//! `Active(None)` khác mới chặn join mới fail-closed toàn cục vì
//! không kiểm chứng được; exact-retry vẫn ack mọi kịch bản
//! poison của space khác)
//! → membership domain → kiểm bốn hiệu ứng đúng thứ tự/trục →
//! ghi `Accepted` bởi chủ → composite domain vòng đời + audit
//! quan sát tham gia + append một entry `MemberJoined` actor
//! ứng viên (hiệu ứng audit/notify/hủy lời mời kiểm đúng
//! hình/thứ tự, app không mint khẳng định/không append trực
//! tiếp) → hàng rào epoch nguyên/`policy_version` +1/thành
//! viên bằng ứng viên → ghi đúng bốn bản ghi journal fake
//! trong kho theo thứ tự hiệu ứng, đích chủ/ứng viên đã
//! resolve (không enqueue/dispatch notification, không hủy
//! lời mời hiện tại `Consumed Accepted`, không trả hiệu ứng/
//! audit sequence ra, không ghi sổ thao tác phía space mục
//! `MemberJoined` — residual) + mốc tham gia cấu hình → bất
//! biến cuối → mint
//! khẳng định ghi sổ ứng viên chỉ tại điểm này
//! kèm record `Applied` → fence space +1, fence sổ +1, restore
//! cả hai. Lệch pre-validate/domain là abort restore nguyên
//! trạng không poison (kể cả join mới ở fence `u64::MAX`, khác
//! năm thao tác bound cũ); lệch bất biến sau mutation, đã
//! joined mà sổ `Unseen`, hay record sổ không `Applied` là
//! poison (record sổ lệch poison cả slot space lẫn sổ ứng
//! viên). Phiên chết vì vậy thắng `CasConflict`/poison/domain và không tự poison
//! slot; chỉ presenter có phiên sống mới chạm được các lỗi đó.
//!
//! Fence kế tiếp được tính bằng `checked_add` **trước** khi gọi domain
//! (riêng consume/cancel/reject bound: kiểm exact-id, thêm
//! chủ/phân loại ở reject, **trước** `checked_add` nên lệch
//! bind/`AlreadyRejected` ở fence tràn không poison): tràn
//! fence ở nhánh ghi thật là poison slot (dưới đây), domain
//! không bị gọi dở. Riêng composite hoàn tất pre-validate cả
//! hai fence trước mutation nên tràn fence join mới là abort
//! restore không poison/partial, exact-retry ở fence `MAX` vẫn
//! ack `AlreadyJoined`.
//!
//! Kho không băm fingerprint: tầng gọi trình
//! [`OperationIntentFingerprint`] đã tính sẵn. Khẳng định ghi sổ
//! fixture test trình ở thao tác ghi sổ trần `cfg(test)` (tiêu
//! hao theo giá trị kể cả khi bị cổng family `SpaceCreation`
//! chặn, CAS lệch hay domain từ chối; thử lại mint khẳng định
//! mới ở fixture), riêng composite hoàn tất tham gia + genesis
//! space kho tự mint khẳng định trục hard-code chỉ tại điểm
//! commit sau khi kết cục nguồn
//! đã áp dụng trong cùng critical section (genesis space gọi
//! `ledger.record` trực tiếp trong khóa, không qua ghi sổ trần).
//!
//! # Poison fail-closed
//!
//! Bản ghi sổ không dựng lại được (rehydrate lỗi), aggregate sau thao
//! tác vi phạm bất biến fence/`generation` kỳ vọng, bundle space ở
//! `Active(None)` ngoài critical section (vi phạm bất biến take/put-
//! back), bất biến chéo bundle lệch ở bất kỳ lần take nào (bốn
//! aggregate/`owner_id` giữ tách/thành viên/mốc tham gia/journal
//! hiệu ứng tham gia fake), hoặc
//! composite phát hiện trạng thái đã joined không có bằng chứng sổ
//! `ExactRetry`/lệch bất biến sau mutation/record sổ không
//! `Applied` thì slot bị **poison vĩnh viễn** (record sổ lệch poison
//! cả slot space lẫn sổ ứng viên): thao
//! tác sau trên slot đó (sau kiểm phiên presenter, trừ
//! register/revoke phiên) trả [`StoreError::Poisoned`], không tự hồi
//! phục, không ghi đè, không heal/unpoison/xóa/quarantine, không
//! lấy lại dữ liệu qua `into_inner` khi mutex poison. Poison slot
//! space giữ tombstone scan-facts tối thiểu trích từ bundle tại
//! thời điểm poison (sau mutation nếu poison sau mutation) qua
//! một helper poison duy nhất: tập thành viên là hợp bảo thủ của
//! thành viên hiện tại membership và thành viên vòng đời, tập
//! alias gồm alias thành viên hiện tại và alias lần rời gần nhất;
//! không còn bundle để trích (vd `Active(None)` ngoài critical
//! section) thì khai tường minh không biết facts, cấm mặc định
//! facts rỗng. [`Mutex`] bị poison (một thread panic khi giữ
//! khóa) thì toàn kho trả [`StoreError::Poisoned`]. Slot khác không bị
//! ảnh hưởng bởi poison của một slot vì sổ của chúng được dựng lại
//! kiểm tra độc lập, còn bundle của chúng được đối chiếu bất biến
//! chéo độc lập ở mỗi lần take. Riêng scan composite
//! `complete_join` thu hẹp blast radius bằng tombstone: space
//! poison đã biết facts mà không liên quan không chặn join mới ở
//! space lành, ứng viên trong tập thành viên tombstone vẫn đếm
//! suất trần free và alias trùng tập alias tombstone vẫn chặn;
//! bundle `Active` khác chưa take cũng đếm suất theo hợp bảo thủ
//! membership/vòng đời như tombstone nên bundle lệch (membership
//! rỗng/khai người khác, vòng đời còn ứng viên, hoặc ngược lại)
//! không lách trần free trước lần take của chính nó (bundle đang
//! take đã qua bất biến chéo nên hợp không đổi kết quả của nó;
//! depart thật vòng đời `member() == None` và membership không
//! còn ứng viên thì không đếm, không chặn oan). Alias phía
//! `Active` đối xứng tombstone ở nguồn duy nhất hiện có (alias
//! thành viên hiện tại/lần rời gần nhất của membership): vòng
//! đời không giữ alias nên không nguồn dự phòng tương đương —
//! membership bị thay rỗng/khai alias khác thì alias gốc mất khỏi
//! cả scan `Active` lẫn tombstone trích sau đó (residual dưới).
//! Mọi nhánh chặn vẫn một lỗi generic `invite.invalid` ở endpoint
//! (mã lỗi không phân biệt nguyên nhân; kết cục success/error và
//! timing tự thân vẫn có thể lộ alias trùng/chạm trần, residual
//! oracle ở doc endpoint); chỉ tombstone không biết
//! facts/`Active(None)` khác và mutex poison mới chặn join mới
//! toàn cục fail-closed, exact-retry `AlreadyJoined` của space
//! lành vẫn ack trong mọi kịch bản poison của space khác.
//! Residual tombstone/scan: fact chưa kiểm chứng trích từ chính
//! bundle có thể đã hỏng/bị thay aggregate, alias không có nguồn
//! dự phòng đối chiếu (vòng đời không giữ alias) nên fact alias
//! có thể thiếu/sai ở cả scan `Active` lẫn tombstone, kho fake
//! này không phải persistence (tombstone mất khi restart như mọi
//! dữ liệu kho, wiring thật phải quyết lại nguồn fact bền);
//! tombstone
//! không biết facts và mutex poison vẫn chặn join mới toàn cục
//! vĩnh viễn không recovery, space poison và sổ ứng viên poison
//! không hồi phục; đếm hợp bảo thủ khi membership/vòng đời lệch
//! có thể chặn oan ứng viên/alias đó (một suất cho mỗi phía lệch,
//! alias giữ tới khi restart); scan vẫn O(N) trong khóa nên
//! contention/timing giữ nguyên, không index; các đường poison
//! hiện tại chưa attacker-reachable qua endpoint fake (bất biến
//! hỏng/fence tràn không dựng được từ input endpoint bình
//! thường), **BLOCK HTTP** vẫn nguyên. Residual khác: kho dev không còn
//! exercise record round-trip/corrupt-record poison của lời mời;
//! wiring persistence thật bắt buộc reintroduce rehydrate validation +
//! poison và quyết lại visibility của
//! `SpaceInviteSlot::from_record` trong một phần riêng — **BLOCK** chỉ
//! mở lại `pub` cho hàm đó để nối DB. Riêng sổ phiên nằm ngoài trạng
//! thái poison của bản ghi sổ: slot sổ đã poison vẫn register/revoke/kiểm phiên được, và
//! thao tác lời mời của presenter đó vẫn chạy (chỉ thao tác sổ của
//! chính slot poison mới `Poisoned`, sau khi phiên đã qua kiểm).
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
//!
//! Register/revoke phiên là `pub(crate)`: crate ngoài không gọi được.
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn register(store: &InMemoryDevStore) {
//!     let _ = store.register_session(todo!(), todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn revoke(store: &InMemoryDevStore) {
//!     let _ = store.revoke_all_sessions(todo!());
//! }
//! ```
//!
//! Sáu method lời mời production cùng
//! `create_space_genesis_bound` và
//! `probe_space_creation_exact_retry` là `pub(crate)`,
//! wrapper consume CAS + seed insert slot + tra cứu sổ
//! `lookup_account_operation` + ghi sổ trần
//! `record_account_operation` + đọc fence sổ
//! `account_operation_ledger_generation` chỉ
//! `#[cfg(test)] pub(crate)` (ba hàm sổ không caller production,
//! BLOCK giữ `pub`/`pub(crate)` trần): crate ngoài không gọi
//! thẳng được, chỉ endpoint
//! fake sáu thao tác lời mời ([`crate::invite_endpoint`]) +
//! facade genesis space ([`crate::space_creation_endpoint`])
//! là bề mặt ngoài. Disclaimer
//! blindness, gồm **arity-blindness tường minh**: mười bốn block
//! dưới chỉ đỏ khi đúng tên + arity đã xét tái xuất hiện gọi
//! được từ ngoài crate (`insert_space_slot` arity 5,
//! `create_space_genesis_bound` arity 3,
//! `probe_space_creation_exact_retry` arity 5,
//! `invite_slot_generation` arity 3, `issue_invite` arity 8,
//! `consume_invite` arity 7, `consume_invite_bound` arity 7,
//! `cancel_invite_bound` arity 4, `reject_join_bound` arity 6,
//! `complete_join_bound` arity 12,
//! `change_configuration_bound` arity 8,
//! `lookup_account_operation` arity 8,
//! `record_account_operation` arity 4,
//! `account_operation_ledger_generation` arity 2,
//! không tính `&self`); chúng không chặn rename/tên khác,
//! arity khác, vị trí/kiểu tham số khác, free function, trait
//! method/impl hay wrapper ở nơi khác — chữ ký đổi arity thì
//! lời gọi trong block vẫn không biên dịch nên block vẫn xanh,
//! tức tripwire không pin chữ ký hiện tại. Doctest từ crate
//! ngoài cũng không phân biệt vắng mặt/private/`pub(crate)`/
//! `cfg(test)`: mọi dạng đều không gọi được từ ngoài nên xanh
//! như nhau, không pin visibility nội bộ (block
//! `consume_invite`/`lookup_account_operation`/
//! `record_account_operation`/
//! `account_operation_ledger_generation` xanh như nhau dù hàm
//! vắng mặt, private, `#[cfg(test)] pub(crate)` hay
//! `pub(crate)` trần không `cfg(test)` — tripwire chỉ đỏ khi
//! tái mở `pub` gọi được từ ngoài crate, không tự pin
//! `cfg(test)`); mức thu hẹp dựa vào
//! visibility + review + grep inventory, không dựa riêng
//! doctest. Tripwire cũng không chứng minh call-site mint
//! scope/bundle/assertion đúng, mã/link mời đã được xác thực,
//! hay HTTP tương lai an toàn khi chưa xác thực thật + hash mã
//! mời + rate-limit.
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn insert(store: &InMemoryDevStore) {
//!     let _ = store.insert_space_slot(todo!(), todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn create_space(store: &InMemoryDevStore) {
//!     let _ = store.create_space_genesis_bound(todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn probe_space(store: &InMemoryDevStore) {
//!     let _ = store.probe_space_creation_exact_retry(
//!         todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn generation(store: &InMemoryDevStore) {
//!     let _ = store.invite_slot_generation(todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn issue(store: &InMemoryDevStore) {
//!     let _ = store.issue_invite(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn consume(store: &InMemoryDevStore) {
//!     let _ = store.consume_invite(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn consume_bound(store: &InMemoryDevStore) {
//!     let _ = store.consume_invite_bound(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn cancel_bound(store: &InMemoryDevStore) {
//!     let _ = store.cancel_invite_bound(todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn reject_bound(store: &InMemoryDevStore) {
//!     let _ = store.reject_join_bound(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn complete_bound(store: &InMemoryDevStore) {
//!     let _ = store.complete_join_bound(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!         todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn change_configuration_bound(store: &InMemoryDevStore) {
//!     let _ = store.change_configuration_bound(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn lookup(store: &InMemoryDevStore) {
//!     let _ = store.lookup_account_operation(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn record(store: &InMemoryDevStore) {
//!     let _ = store.record_account_operation(todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn ledger_generation(store: &InMemoryDevStore) {
//!     let _ = store.account_operation_ledger_generation(todo!(), todo!());
//! }
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use duovault_domain::account_closure::AccountClosure;
use duovault_domain::cloud_connection::AccountCloudConnection;
use duovault_domain::device_registry::AccountDeviceRegistry;
use duovault_domain::email_change::AccountEmailChange;
use duovault_domain::ids::{
    AccountId, DeviceId, InviteId, JoinAttemptId, LifecycleOperationId, MembershipOperationId,
    SpaceId, WatermarkAliasId,
};
use duovault_domain::ids::{
    SpaceCloudMigrationOperationId, SpaceConfigOperationId, SpaceCreationOperationId,
};
use duovault_domain::invite::{
    CancelOutcome, ConsumeOutcome, InviteDeadlineMode, InviteError, InviteState, JoinEligibility,
    JoinOutcome, JoinOutcomeRecorder, SpaceInviteSlot, SpaceJoinContext, UnixSeconds,
};
use duovault_domain::lease::{AccountState, DeviceState, MembershipState, PolicyVersion};
use duovault_domain::lifecycle::{
    DeleteMode, LifecycleEffect, LifecycleEventKind, LifecycleOperationKind, LifecycleSnapshot,
    NotifyTarget, OperationParameters, RecordedOutcome as LifecycleRecordedOutcome, SpaceLifecycle,
    TransitionOutcome,
};
use duovault_domain::membership::{
    MembershipEffect, MembershipOutcome, MembershipPolicy, MembershipRecordedOutcome,
    SpaceMembership, VerifiedMemberKeyProvisionAssertion,
};
use duovault_domain::operation_ledger::{
    AccountCreationOperationKind, AccountCreationRecordedOutcome, AccountOperationLedger,
    AccountOperationLedgerEffect, AccountOperationLedgerError, AccountOperationLedgerOutcome,
    AccountOperationLedgerPolicy, AccountOperationLedgerRecord,
    ExpectedAccountOperationLedgerBinding, MembershipOperationKind, OperationFamily,
    OperationIntentFingerprint, OperationKind, OperationLookupOutcome, OperationRecordedOutcome,
    OperationTarget, RecordedOperationSummary, SpaceCreationOperationKind,
    SpaceCreationRecordedOutcome, VerifiedOperationRecordAssertion,
};
use duovault_domain::permission::DeviceContext;
use duovault_domain::quota::{FREE_MAX_JOINED_SPACES, join_eligibility};
use duovault_domain::sensitive_action::{
    AccountRestriction, SensitiveAction, SensitiveActionGrant,
};
#[cfg(test)]
use duovault_domain::space::Epoch;
use duovault_domain::space::Role;
use duovault_domain::space_audit_log::{
    SpaceAuditActor, SpaceAuditKind, SpaceAuditLog, SpaceAuditLogPhase, SpaceAuditLogPolicy,
    SpaceAuditOperationFingerprint, SpaceAuditSource,
};
use duovault_domain::space_cloud_migration::SpaceCloudStorage;
use duovault_domain::space_config::{
    SpaceConfig, SpaceConfigAuditedChangeOutcome, SpaceConfigEffect, SpaceConfiguration,
    SpaceConfigurationSnapshot,
};
use duovault_domain::space_creation::{
    SpaceCreationAuthority, SpaceCreationEffect, SpaceCreationError, SpaceCreationFingerprint,
    SpaceCreationRequest, plan_space_creation,
};
use duovault_domain::space_operation_ledger::{SpaceOperationLedger, SpaceOperationLedgerPolicy};
use uuid::Uuid;

use crate::atomic_grant::{
    AtomicGrantLedger, ExpectedGrantUse, PreparedGrantKind, ServerExpectedGrantBinding,
};
#[cfg(test)]
use crate::auth_scope::VerifiedSpaceOwnershipAssertion;
use crate::auth_scope::{AuthSessionId, AuthenticatedScope};
use crate::device_registry_bundle::PlannedOperationLedgerGenesis;
use crate::session_registry::{RegisterSessionError, SessionLedger};

/// Trần số slot của kho dev, tầng gọi truyền tường minh. Mọi trần phải
/// dương và trần ô lời mời theo chủ không vượt trần ô lời mời toàn cục;
/// không `Default` để không có trần ngầm nào tự xuất hiện. Tổng số bản
/// ghi phiên toàn kho bị chặn bởi trần tài khoản của hai store
/// nhân trần phiên của sổ dùng chung (register bị cổng tồn tại
/// của một trong hai store chặn).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevStoreLimits {
    max_account_operation_ledgers: usize,
    max_invite_slots: usize,
    max_invite_slots_per_owner: usize,
}

impl DevStoreLimits {
    /// Dựng giới hạn từ ba trần tường minh: sổ cấp tài khoản, ô lời
    /// mời toàn cục, và ô lời mời tối đa cho một chủ space (chặn một
    /// tài khoản chiếm hết trần toàn cục). Trần phiên thuộc sổ
    /// phiên dùng chung, không nằm ở đây.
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
    /// Đã chạm trần số slot, hoặc trần bản ghi phiên còn giữ
    /// sau prune; không evict slot/bản ghi chưa hết hạn.
    CapacityFull,
    /// `expected_generation` lệch fence hiện tại; domain không được gọi.
    CasConflict,
    /// Khẳng định sở hữu space không thuộc tài khoản của scope trình
    /// kèm; kiểm trước mutex/tồn tại/trần nên không lộ slot có tồn tại
    /// hay không, kể cả khi kho poison (không oracle).
    ScopeMismatch,
    /// Phiên presenter không khớp sổ phiên của tài khoản trình diện:
    /// mọi nguyên nhân (chưa register, sai thiết bị, đã thu hồi, hết
    /// hạn, chưa tới `issued_at`, presenter chưa có slot sổ ở thao tác
    /// lời mời) gộp một biến thể, không phân biệt được từ lỗi.
    ScopeSessionMismatch,
    /// Cửa sổ hiệu lực phiên register rỗng/âm (`expires_at <=
    /// issued_at`).
    InvalidSessionWindow,
    /// `session_id` register còn bản ghi chưa hết hạn tại mốc
    /// register mới trong tài khoản (kể cả đã thu hồi); không
    /// tái dùng khi bản ghi còn được giữ, sau prune kèm
    /// register tại mốc >= `expires_at` cũ thì cấp lại được.
    SessionIdAlreadyUsed,
    /// Cấu hình space seed không dựng được genesis (hạn đếm từ lúc
    /// tạo tràn deadline tại mốc seed); không slot nào được tạo.
    InvalidSpaceConfig,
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
            | Self::ScopeSessionMismatch
            | Self::InvalidSessionWindow
            | Self::SessionIdAlreadyUsed
            | Self::InvalidSpaceConfig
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
            Self::ScopeSessionMismatch => (
                "StoreError::ScopeSessionMismatch",
                "dev store scope session mismatch",
            ),
            Self::InvalidSessionWindow => (
                "StoreError::InvalidSessionWindow",
                "dev store invalid session window",
            ),
            Self::SessionIdAlreadyUsed => (
                "StoreError::SessionIdAlreadyUsed",
                "dev store session id already used",
            ),
            Self::InvalidSpaceConfig => (
                "StoreError::InvalidSpaceConfig",
                "invalid dev store space configuration",
            ),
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

/// Kết cục phân loại của một lần chủ từ chối lần thử tham gia
/// đang chờ qua đường bound của kho: `Recorded` là ghi thật
/// `Pending` → `Rejected` lần này (fence tăng 1),
/// `AlreadyRejected` là exact-retry của lần từ chối đã ghi
/// trước đó (cùng lời mời/người nhận/attempt, fence giữ
/// nguyên, domain không được gọi lại). Đây là phân loại của
/// kho, không phải tham số kết cục caller trình: đường bound
/// hard-code người ghi là chủ + kết cục `Rejected`, không có
/// đường ghi `Accepted`/`VerificationFailed`/`Pending` hay
/// người ghi hệ thống qua kho/endpoint (BLOCK doc module).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RejectJoinOutcome {
    /// Vừa ghi `Rejected` cho lần thử đang `Pending`.
    Recorded,
    /// Lần thử exact này đã bị ghi `Rejected` trước đó.
    AlreadyRejected,
}

/// Kết cục phân loại của composite hoàn tất tham gia của kho:
/// `Joined` là ghi thật lần này (invite `Pending` → `Accepted`,
/// membership/lifecycle/config đồng bộ, sổ ứng viên ghi một mục,
/// fence space + sổ ứng viên cùng tăng 1), `AlreadyJoined` là
/// exact-retry của lần tham gia đã ghi trước đó (sổ ứng viên
/// `ExactRetry` + bundle đã joined exact, không đổi gì, fence giữ
/// nguyên). Đây là phân loại của kho, không phải tham số kết cục
/// caller trình: không có đường ghi `Accepted` trần qua kho
/// (BLOCK doc module).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompleteJoinOutcome {
    /// Vừa hoàn tất tham gia lần này.
    Joined,
    /// Lần tham gia exact này đã hoàn tất trước đó.
    AlreadyJoined,
}

/// Trạng thái giá trị trong slot sổ (record-based). Slot space có
/// trạng thái riêng `SpaceSlotState` vì poison của nó giữ tombstone
/// scan-facts cho `complete_join` (doc kiểu đó). `Active(None)` chỉ
/// là trạng thái thoáng qua khi giá trị đã `take` ra trong critical
/// section; quan sát thấy ở đầu thao tác là vi phạm bất biến, poison
/// slot.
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
    /// Chỉ caller `cfg(test)` (đọc fence sổ) dùng bản slot sổ này;
    /// đọc fence lời mời production dùng bản của `SpaceSlotState`.
    #[cfg(test)]
    const fn fence_if_active(&self, fence: u64) -> Result<u64, StoreError> {
        match self {
            Self::Active(_) => Ok(fence),
            Self::Poisoned => Err(StoreError::Poisoned),
        }
    }

    /// Lấy giá trị ra trong critical section; slot đã poison là lỗi.
    fn take_value(&mut self) -> Result<Option<T>, StoreError> {
        match self {
            Self::Poisoned => Err(StoreError::Poisoned),
            Self::Active(value) => Ok(value.take()),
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

/// Đầu vào genesis space đã resolve phía server cho
/// [`InMemoryDevStore::create_space_genesis_bound`]: mọi trục ý
/// định tường minh + thẩm quyền theo tham chiếu (không theo giá
/// trị: đốt aggregate sống của caller ép dựng genesis tươi thay
/// aggregate thật). Không `owner`/`device_id`/`owned_spaces`/
/// `now`/outcome/family/kind/target: chủ + thiết bị suy từ scope,
/// số space sở hữu đếm trong khóa, `now` là `server_now` duy
/// nhất, trục sổ hard-code trong kho. Chỉ trong crate; bề mặt
/// ngoài là assertion của
/// [`crate::space_creation_endpoint`].
pub(crate) struct SpaceCreationGenesisInput<'a> {
    pub(crate) operation_id: SpaceCreationOperationId,
    pub(crate) space_id: SpaceId,
    pub(crate) config: SpaceConfig,
    pub(crate) delete_mode: DeleteMode,
    pub(crate) max_owned_spaces: u32,
    pub(crate) audit_policy: SpaceAuditLogPolicy,
    pub(crate) storage_operation_id: SpaceCloudMigrationOperationId,
    pub(crate) config_operation_id: SpaceConfigOperationId,
    pub(crate) space_operation_ledger_policy: SpaceOperationLedgerPolicy,
    pub(crate) config_genesis_fingerprint: OperationIntentFingerprint,
    pub(crate) storage_genesis_fingerprint: OperationIntentFingerprint,
    pub(crate) ledger_fingerprint: OperationIntentFingerprint,
    pub(crate) device_registry: &'a AccountDeviceRegistry,
    pub(crate) account_closure: &'a AccountClosure,
    pub(crate) email_change: &'a AccountEmailChange,
    pub(crate) cloud_connection: &'a AccountCloudConnection,
}

/// Aggregate genesis còn lại + fingerprint trả caller persist:
/// kho giữ sáu aggregate bundle (gồm nhật ký audit + sổ thao tác
/// phía space từ kế hoạch genesis) + mục sổ tài khoản, caller
/// drop remainder (cloud storage + fingerprint) là mất vĩnh viễn
/// (exact-retry không khôi phục/heal). Trường chỉ trong crate,
/// `Debug` che.
pub(crate) struct SpaceCreationGenesisRemainder {
    pub(crate) cloud_storage: SpaceCloudStorage,
    pub(crate) fingerprint: SpaceCreationFingerprint,
}

impl fmt::Debug for SpaceCreationGenesisRemainder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceCreationGenesisRemainder(..)")
    }
}

/// Kết cục genesis space của kho: `Created` ghi thật lần này
/// (fence slot 0 + remainder), `AlreadyCreated` exact-retry của
/// lần tạo đã commit (fence hiện tại, không remainder/fingerprint
/// chế lại/effects, không mutation).
pub(crate) enum SpaceCreationGenesisOutcome {
    Created {
        fence: u64,
        remainder: Box<SpaceCreationGenesisRemainder>,
    },
    AlreadyCreated {
        fence: u64,
    },
}

impl fmt::Debug for SpaceCreationGenesisOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Created { .. } => "SpaceCreationGenesisOutcome::Created(..)",
            Self::AlreadyCreated { .. } => "SpaceCreationGenesisOutcome::AlreadyCreated(..)",
        })
    }
}

/// Lỗi genesis space của kho, chỉ trong crate: `OwnedLimitReached`
/// duy nhất được endpoint phân biệt công khai (chỉ từ
/// [`SpaceCreationError::OwnedSpaceLimitReached`] của plan), mọi
/// nguyên nhân còn lại `Generic`. `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpaceCreationGenesisError {
    Generic,
    OwnedLimitReached,
}

impl fmt::Debug for SpaceCreationGenesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Generic => "SpaceCreationGenesisError::Generic",
            Self::OwnedLimitReached => "SpaceCreationGenesisError::OwnedLimitReached",
        })
    }
}

/// Phân loại exact-retry genesis space dùng chung cho probe
/// read-only ([`InMemoryDevStore::probe_space_creation_exact_retry`])
/// và [`InMemoryDevStore::create_space_genesis_bound`]: một
/// nguồn duy nhất cho lookup → tóm tắt exact → slot đúng chủ
/// → bất biến chéo → fence, cấm nhân đôi logic ack. `Exact`
/// là ack duy nhất; `Blocked` gộp conflict và exact-trục-
/// lệch/slot vắng/sai chủ/poison/bất biến lệch (generic,
/// không heal); `Unseen` là intent chưa ghi.
enum SpaceCreationExactRetryClassification {
    Exact { fence: u64 },
    Unseen,
    Blocked,
}

/// Phân loại exact-retry trên sổ đã take + `inner` theo tham
/// chiếu: lookup trục hard-code (`SpaceCreation`/`Create`/
/// đích space) rồi, chỉ khi tóm tắt exact mọi trục, kiểm
/// slot tồn tại đúng chủ + bất biến chéo của bundle **theo
/// tham chiếu** (không take bundle, không poison slot ở
/// đường phân loại này — slot lệch bất biến vẫn `Blocked`
/// fail-closed và mọi thao tác take sau vẫn poison như cũ).
/// Tóm tắt `ExactRetry` của lookup tự thân **không phải
/// ack**: thiếu slot đúng chủ/bất biến đạt là `Blocked`.
/// Không ghi fence/mục/slot nào.
fn classify_space_creation_exact_retry(
    inner: &Inner,
    owner_id: AccountId,
    operation_id: SpaceCreationOperationId,
    space_id: SpaceId,
    ledger_fingerprint: OperationIntentFingerprint,
    ledger: &AccountOperationLedger,
) -> SpaceCreationExactRetryClassification {
    let lookup = ledger.lookup(
        operation_id.as_uuid(),
        OperationFamily::SpaceCreation,
        OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
        OperationTarget::Space(space_id),
        ledger_fingerprint,
        None,
    );
    match lookup {
        OperationLookupOutcome::Conflict => SpaceCreationExactRetryClassification::Blocked,
        OperationLookupOutcome::Unseen => SpaceCreationExactRetryClassification::Unseen,
        OperationLookupOutcome::ExactRetry(summary) => {
            let summary_exact = summary.family() == OperationFamily::SpaceCreation
                && summary.kind()
                    == OperationKind::SpaceCreation(SpaceCreationOperationKind::Create)
                && summary.target() == OperationTarget::Space(space_id)
                && summary.sensitive_action().is_none()
                && summary.outcome()
                    == OperationRecordedOutcome::SpaceCreation(
                        SpaceCreationRecordedOutcome::Created,
                    )
                && summary.resulting_generation().is_none();
            if !summary_exact {
                return SpaceCreationExactRetryClassification::Blocked;
            }
            // Chủ slot kiểm trước bất biến: không soi bundle
            // của nạn nhân, không poison slot nạn nhân.
            match inner.spaces.get(&space_id) {
                Some(slot)
                    if slot.owner_id == owner_id
                        && matches!(
                            &slot.state,
                            SpaceSlotState::Active(Some(bundle))
                                if space_bundle_invariant_holds(bundle, space_id, owner_id)
                        ) =>
                {
                    SpaceCreationExactRetryClassification::Exact { fence: slot.fence }
                }
                _ => SpaceCreationExactRetryClassification::Blocked,
            }
        }
    }
}

/// Trần số bản ghi journal hiệu ứng tham gia fake trong một
/// bundle: trần nội bộ của kho, không thuộc [`DevStoreLimits`],
/// fail-closed generic khi nhóm bốn bản ghi kế tiếp không còn
/// chỗ (pre-validate của `complete_join_bound`, doc hàm).
const MAX_JOIN_EFFECT_RECORDS: usize = 64;

/// Loại hiệu ứng vòng đời của một lần tham gia được ghi vào
/// journal fake của kho, đúng thứ tự hiệu ứng domain trả về:
/// audit thành viên tham gia, thông báo chủ, thông báo thành
/// viên, hủy lời mời. Đây là nhãn journal nội bộ của kho
/// fake: riêng `AuditMemberJoined` là bằng chứng của entry
/// audit domain đã append đồng bộ trong composite vòng đời +
/// audit của chính lần join (bảng trạng thái thực thi ở doc
/// module), các kind còn lại không phải thông báo thật.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum JoinEffectKind {
    /// Hiệu ứng audit `MemberJoined` của vòng đời.
    AuditMemberJoined,
    /// Hiệu ứng thông báo cho chủ space.
    NotifyOwner,
    /// Hiệu ứng thông báo cho thành viên vừa tham gia.
    NotifyMember,
    /// Hiệu ứng hủy lời mời còn lại của space.
    CancelInvites,
}

/// Một bản ghi journal hiệu ứng tham gia fake, app-owned và
/// private trong kho: chỉ bốn trục tối thiểu (thao tác vòng đời
/// sinh hiệu ứng, loại hiệu ứng đóng, tài khoản đích đã resolve
/// phía kho, mốc xảy ra). Không thiết bị/email/trạng thái gửi/
/// lần thử/sequence kiểu domain; ghi journal tự thân không
/// append `SpaceAuditLog` domain (entry `MemberJoined` do
/// composite domain append đồng bộ trước đó cùng critical
/// section), không enqueue/dispatch thông báo và không trả
/// hiệu ứng ra caller (residual doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct JoinEffectRecord {
    lifecycle_operation_id: LifecycleOperationId,
    kind: JoinEffectKind,
    target_account: Option<AccountId>,
    occurred_at: UnixSeconds,
}

impl fmt::Debug for JoinEffectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinEffectKind(..)")
    }
}

impl fmt::Debug for JoinEffectRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinEffectRecord(..)")
    }
}

#[cfg(test)]
impl JoinEffectRecord {
    /// Chỉ cho test: thao tác vòng đời sinh hiệu ứng này.
    pub(crate) const fn lifecycle_operation_id(&self) -> LifecycleOperationId {
        self.lifecycle_operation_id
    }

    /// Chỉ cho test: loại hiệu ứng đóng của bản ghi.
    pub(crate) const fn kind(&self) -> JoinEffectKind {
        self.kind
    }

    /// Chỉ cho test: tài khoản đích đã resolve (`None` cho
    /// audit/hủy lời mời).
    pub(crate) const fn target_account(&self) -> Option<AccountId> {
        self.target_account
    }

    /// Chỉ cho test: mốc hiệu ứng xảy ra (mốc tham gia).
    pub(crate) const fn occurred_at(&self) -> UnixSeconds {
        self.occurred_at
    }
}

/// Trần số bản ghi journal hiệu ứng đổi cấu hình fake trong
/// một bundle: trần nội bộ của kho, không thuộc
/// [`DevStoreLimits`], fail-closed generic khi nhóm bản ghi
/// kế tiếp không còn chỗ (tiền-kiểm của
/// `change_configuration_bound`, doc hàm). Trần riêng, không
/// chung hằng/bucket với journal hiệu ứng tham gia.
const MAX_SPACE_CONFIGURATION_EFFECT_RECORDS: usize = 64;

/// Loại hiệu ứng đổi cấu hình được ghi vào journal fake của
/// kho, đúng tập hiệu ứng còn lại của composite domain sau
/// khi audit/advance đã thực thi trong domain: thông báo
/// thành viên trước lần xem kế tiếp, xóa cache thành viên ở
/// lần kết nối kế tiếp, hủy lời mời đang chờ. Đây chỉ là
/// nhãn journal nội bộ của kho fake, không phải outbox/
/// thông báo thật và không trả ra caller (residual doc
/// module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SpaceConfigurationEffectKind {
    /// Hiệu ứng thông báo thành viên trước lần xem kế tiếp.
    NotifyMemberBeforeNextView,
    /// Hiệu ứng xóa cache thành viên ở lần kết nối kế tiếp.
    ClearMemberCacheOnNextConnect,
    /// Hiệu ứng hủy ô lời mời đang chờ đã xử lý cùng critical
    /// section (doc hàm bound): bản ghi này tự thân **không**
    /// chứng minh đã hủy một lời mời cụ thể — hủy thật chỉ khi
    /// tiền-kiểm ô là `Active` và đuôi `cancel_current` trả
    /// exact `Cancelled`; ô vắng/trạng thái cuối là effect đã
    /// xử lý no-op (không còn pending để hủy) vẫn ghi bản ghi
    /// theo hình đóng hiệu ứng domain "(nếu có)".
    InvalidatePendingInvite,
}

/// Một bản ghi journal hiệu ứng đổi cấu hình fake, app-owned
/// và private trong kho: chỉ bốn trục tối thiểu (thao tác
/// cấu hình sinh hiệu ứng, loại hiệu ứng đóng, tài khoản
/// đích đã resolve phía kho — thành viên cho thông báo/xóa
/// cache, không đích cho hủy lời mời — mốc xảy ra). Không
/// thiết bị/email/trạng thái gửi/lần thử/sequence kiểu
/// domain; ghi journal không enqueue/dispatch thông báo,
/// không xóa cache thật và không trả hiệu ứng ra caller
/// (residual doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct SpaceConfigurationEffectRecord {
    operation_id: SpaceConfigOperationId,
    kind: SpaceConfigurationEffectKind,
    target_account: Option<AccountId>,
    occurred_at: UnixSeconds,
}

impl fmt::Debug for SpaceConfigurationEffectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceConfigurationEffectKind(..)")
    }
}

impl fmt::Debug for SpaceConfigurationEffectRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceConfigurationEffectRecord(..)")
    }
}

#[cfg(test)]
impl SpaceConfigurationEffectRecord {
    /// Chỉ cho test: thao tác cấu hình sinh hiệu ứng này.
    pub(crate) const fn operation_id(&self) -> SpaceConfigOperationId {
        self.operation_id
    }

    /// Chỉ cho test: loại hiệu ứng đóng của bản ghi.
    pub(crate) const fn kind(&self) -> SpaceConfigurationEffectKind {
        self.kind
    }

    /// Chỉ cho test: tài khoản đích đã resolve (`None` cho
    /// hủy lời mời).
    pub(crate) const fn target_account(&self) -> Option<AccountId> {
        self.target_account
    }

    /// Chỉ cho test: mốc hiệu ứng xảy ra.
    pub(crate) const fn occurred_at(&self) -> UnixSeconds {
        self.occurred_at
    }
}

/// Kết cục phân loại của một lần đổi cấu hình qua đường bound
/// của kho: `Applied` đổi thật tươi, `AlreadyApplied`
/// exact-retry thao tác `Applied` đã ghi, `NoChange` đề xuất
/// bằng cấu hình hiện tại (tươi hoặc exact-retry của lần
/// `NoChange` đã ghi). Không mang hiệu ứng/sequence/
/// generation/`policy_version`, không `Clone`, `Debug` che:
/// bề mặt ngoài duy nhất là outcome của
/// [`crate::space_configuration_endpoint`].
#[derive(PartialEq, Eq)]
pub(crate) enum SpaceConfigurationChangeOutcome {
    Applied,
    AlreadyApplied,
    NoChange,
}

impl fmt::Debug for SpaceConfigurationChangeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceConfigurationChangeOutcome(..)")
    }
}

/// Bundle sáu aggregate của một space giữ trực tiếp trong kho:
/// vòng đời, tư cách thành viên, cấu hình, ô lời mời, nhật ký
/// audit và sổ thao tác phía space (hai aggregate đích của
/// `change_configuration` tương lai, genesis từ
/// `plan_space_creation` — seed `cfg(test)` cũng dựng qua kế
/// hoạch đó với thẩm quyền giả lập, không aggregate chế tay),
/// cộng mốc
/// thành viên tham gia đồng bộ với cấu hình
/// (`config_member_joined_at`, nguồn sự thật là
/// `membership.current_member().joined_at`). Bất biến chéo kiểm ở
/// mỗi lần take (doc module): sáu aggregate cùng `space_id` với
/// khóa slot; chủ vòng đời/cấu hình/ô lời mời bằng `owner_id` giữ
/// tách trong slot; thành viên vòng đời bằng thành viên hiện tại
/// của membership; `config_member_joined_at` bằng `joined_at` của
/// thành viên hiện tại; `join_effect_journal` là journal hiệu
/// ứng tham gia fake app-owned (nhóm bốn bản ghi mỗi lần
/// `Joined`, bất biến ở `space_bundle_invariant_holds`). Lệch
/// bất kỳ trục nào là poison slot.
struct SpaceBundle {
    lifecycle: SpaceLifecycle,
    membership: SpaceMembership,
    config: SpaceConfiguration,
    invite_slot: SpaceInviteSlot,
    audit_log: SpaceAuditLog,
    space_operation_ledger: SpaceOperationLedger,
    config_member_joined_at: Option<UnixSeconds>,
    join_effect_journal: Vec<JoinEffectRecord>,
    space_configuration_effect_journal: Vec<SpaceConfigurationEffectRecord>,
}

/// Tombstone scan-facts tối thiểu giữ lại khi slot space poison,
/// trích từ bundle tại thời điểm poison (sau mutation nếu poison
/// xảy ra sau mutation) để scan của `complete_join_bound` thu hẹp
/// blast radius: space poison không liên quan không còn chặn join
/// mới ở space lành, nhưng ứng viên còn là thành viên trong
/// tombstone vẫn đếm suất trần free và alias trong tombstone vẫn
/// chặn alias trùng. Tập thành viên là hợp bảo thủ của thành viên
/// hiện tại membership và thành viên vòng đời (lệch nhau thì giữ cả
/// hai phía, đếm một suất cho mỗi phía); tập alias gồm alias thành
/// viên hiện tại và alias lần rời gần nhất. `Known` với cả hai tập
/// rỗng chỉ tới được bằng trích xuất thật từ bundle không thành
/// viên/lần rời — không có `Default`/constructor rỗng nào để mặc
/// định facts rỗng. `Unknown` là khai tường minh khi không còn
/// bundle để trích (vd `Active(None)` ngoài critical section):
/// scan coi như không kiểm chứng được và join mới bị chặn toàn cục
/// fail-closed như trước. Fact là **chưa kiểm chứng**: trích từ
/// chính bundle có thể đã hỏng/bị thay aggregate, không nguồn dự
/// phòng đối chiếu, nên có thể thiếu/sai và đếm bảo thủ có thể chặn
/// oan ứng viên/alias đó (residual doc module).
enum SpacePoisonFacts {
    Known {
        members: [Option<AccountId>; 2],
        aliases: [Option<WatermarkAliasId>; 2],
    },
    Unknown,
}

impl SpacePoisonFacts {
    /// Trích tombstone từ bundle tại thời điểm poison; caller có
    /// bundle (kể cả bundle đã mutate/bất biến lệch) bắt buộc đi
    /// đường này, cấm khai `Unknown` cho tiện.
    fn from_bundle(bundle: &SpaceBundle) -> Self {
        let current = bundle.membership.current_member();
        Self::Known {
            members: [
                current.map(|member| member.account),
                bundle.lifecycle.member(),
            ],
            aliases: [
                current.map(|member| member.alias),
                bundle
                    .membership
                    .last_departure()
                    .map(|departure| departure.alias),
            ],
        }
    }

    /// Khai tường minh không trích được fact nào (không còn
    /// bundle): scan `complete_join` chặn join mới toàn cục.
    const fn unknown() -> Self {
        Self::Unknown
    }
}

/// Trạng thái slot space: bundle trực tiếp khi active, tombstone
/// scan-facts khi poison (bundle bị hủy, không heal/unpoison/xóa/
/// quarantine, không đường đọc bundle trở lại). `Active(None)` chỉ
/// là trạng thái thoáng qua khi bundle đã `take` ra trong critical
/// section; quan sát thấy ở đầu thao tác là vi phạm bất biến, poison
/// slot với facts `Unknown` (ô lời mời rỗng hợp lệ là aggregate
/// [`SpaceInviteSlot::new`] chưa có lời mời hiện tại trong bundle,
/// không phải `Active(None)`).
enum SpaceSlotState {
    // Bundle box để slot poison chỉ giữ tombstone nhỏ, không
    // phình mọi slot theo kích thước bundle sáu aggregate.
    Active(Option<Box<SpaceBundle>>),
    Poisoned(SpacePoisonFacts),
}

impl SpaceSlotState {
    /// Lỗi khi tạo slot đã tồn tại: slot đã poison trả
    /// [`StoreError::Poisoned`] trước [`StoreError::AlreadyExists`].
    /// Chỉ caller `cfg(test)` (seed insert slot) dùng bản slot
    /// space này; genesis space production phân loại exact-retry
    /// riêng, không qua đây.
    #[cfg(test)]
    const fn existing_error(&self) -> StoreError {
        match self {
            Self::Poisoned(_) => StoreError::Poisoned,
            Self::Active(_) => StoreError::AlreadyExists,
        }
    }

    /// Fence hiện tại nếu slot còn active, lỗi poison nếu đã poison.
    const fn fence_if_active(&self, fence: u64) -> Result<u64, StoreError> {
        match self {
            Self::Active(_) => Ok(fence),
            Self::Poisoned(_) => Err(StoreError::Poisoned),
        }
    }

    /// Lấy bundle ra trong critical section; slot đã poison là lỗi.
    fn take_value(&mut self) -> Result<Option<SpaceBundle>, StoreError> {
        match self {
            Self::Poisoned(_) => Err(StoreError::Poisoned),
            Self::Active(value) => Ok(value.take().map(|bundle| *bundle)),
        }
    }
}

struct SpaceSlot {
    /// Fence CAS của kho, tách khỏi các aggregate của bundle.
    fence: u64,
    /// Chủ space kỳ vọng, giữ tách khỏi bundle để đối chiếu binding
    /// mỗi lần take (aggregate tự khai không làm hàng rào của chính nó).
    owner_id: AccountId,
    state: SpaceSlotState,
}

/// Helper poison **duy nhất** cho slot space: mọi điểm poison slot
/// space phải qua đây kèm facts trích từ bundle
/// (`SpacePoisonFacts::from_bundle`, sau mutation nếu đã mutate)
/// hoặc khai tường minh `SpacePoisonFacts::unknown()` khi không còn
/// bundle — cấm gán trạng thái poison trực tiếp ở nơi khác, cấm
/// mặc định facts rỗng. Slot đã poison giữ nguyên tombstone đầu
/// tiên (không heal, không hạ cấp facts đã giữ, không ghi đè).
fn poison_space_slot(slot: &mut SpaceSlot, facts: SpacePoisonFacts) {
    if matches!(slot.state, SpaceSlotState::Poisoned(_)) {
        return;
    }
    slot.state = SpaceSlotState::Poisoned(facts);
}

#[derive(Default)]
struct Inner {
    ledgers: HashMap<AccountId, LedgerSlot>,
    spaces: HashMap<SpaceId, SpaceSlot>,
}

/// Kho dev trong bộ nhớ: xem giới hạn ở doc module. `Debug` che toàn bộ.
pub struct InMemoryDevStore {
    limits: DevStoreLimits,
    inner: Mutex<Inner>,
    /// Sổ phiên đăng nhập duy nhất dùng chung với bundle thiết
    /// bị (inject clone cùng handle lúc dựng, cấm tự tạo nội
    /// bộ: hai sổ trá hình). Thứ tự khóa: `inner` → sổ phiên
    /// (consumer grant tương lai nối tiếp → sổ grant, doc
    /// module); guard giữ suốt thao tác có kiểm phiên.
    sessions: SessionLedger,
    /// Sổ tiêu thụ grant nguyên tử duy nhất dùng chung với
    /// bundle thiết bị (inject clone cùng handle lúc dựng, cấm
    /// tự tạo nội bộ/`Default`/getter công khai: hai sổ trá
    /// hình là split-brain replay, doc [`crate::atomic_grant`]).
    /// Consumer phía kho dev là `change_configuration_bound`
    /// (prepare/commit hai pha trong cùng critical section
    /// `inner`, thứ tự khóa `inner` → sổ phiên → sổ grant,
    /// guard `inner` giữ suốt `prepare` → domain → commit,
    /// doc module; F1 token bind ledger identity đã đóng, doc
    /// [`crate::atomic_grant`]).
    grant_ledger: AtomicGrantLedger,
}

impl fmt::Debug for InMemoryDevStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InMemoryDevStore(..)")
    }
}

/// Slot sổ genesis phía kho dev đã chuẩn bị xong mọi kiểm
/// fallible, guard khóa còn giữ, chưa insert:
/// [`Self::commit`] là insert infallible duy nhất còn lại,
/// drop là rollback sạch. Facade genesis giữ qua commit phía
/// bundle (thứ tự khóa bundle → dev inner).
pub(crate) struct PreparedLedgerGenesis<'a> {
    inner: MutexGuard<'a, Inner>,
    account_id: AccountId,
    slot: LedgerSlot,
}

/// Keeps the dev lock after single-use commit until both genesis stores have
/// committed. No second commit method exists.
#[must_use]
pub(crate) struct CommittedLedgerGenesis<'a> {
    _inner: MutexGuard<'a, Inner>,
    fence: u64,
}

impl CommittedLedgerGenesis<'_> {
    pub(crate) const fn fence(&self) -> u64 {
        self.fence
    }
}

impl<'a> PreparedLedgerGenesis<'a> {
    pub(crate) fn commit(mut self) -> CommittedLedgerGenesis<'a> {
        let fence = self.slot.fence;
        self.inner.ledgers.insert(self.account_id, self.slot);
        CommittedLedgerGenesis {
            _inner: self.inner,
            fence,
        }
    }
}

impl InMemoryDevStore {
    /// Dựng kho rỗng với trần tường minh + sổ phiên + sổ grant
    /// dùng chung: `sessions` và `grant_ledger` đều phải là clone
    /// của cùng handle inject vào bundle thiết bị, cấm sổ riêng
    /// cho mỗi store (doc module); kho không tự tạo/`Default` sổ
    /// nào và không có getter sổ công khai.
    #[must_use]
    pub fn new(
        limits: DevStoreLimits,
        sessions: SessionLedger,
        grant_ledger: AtomicGrantLedger,
    ) -> Self {
        Self {
            limits,
            inner: Mutex::new(Inner::default()),
            sessions,
            grant_ledger,
        }
    }

    /// Chỉ cho test chéo hai store: handle sổ grant kho đang giữ,
    /// để assert burn/applied phía bundle nhìn thấy qua phía kho
    /// dev (`len`/`contains`) khi hai store inject clone cùng một
    /// handle. `cfg(test)` + `pub(crate)`: không vào
    /// binary/release, không phải getter production.
    #[cfg(test)]
    pub(crate) fn grant_ledger_for_test(&self) -> &AtomicGrantLedger {
        &self.grant_ledger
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

    /// Pha chuẩn bị slot sổ genesis từ sealed wrapper của
    /// chính aggregate sổ đã plan bởi `plan_account_creation`
    /// qua prepare bundle (facade genesis
    /// [`crate::account_creation_endpoint`] move vào): không
    /// scope/policy/UUID/fingerprint/`now` rời, không ledger
    /// trần, kho **không tự mint** genesis. Unwrap infallible
    /// (không khóa/I/O/kiểm sớm) rồi delegate nguyên thân kiểm
    /// vào sink private giam trong module này. Kiểm hình
    /// genesis exact (`generation` 2, đúng một mục sequence 1)
    /// fail-closed ở sink đó, slot đã tồn tại (poison trước
    /// `AlreadyExists`), trần kho — chưa insert, guard giữ
    /// trong [`PreparedLedgerGenesis`], drop là rollback sạch.
    /// Miễn kiểm phiên presenter (bootstrap: chưa có tài khoản
    /// nên chưa có phiên; không tự register phiên). Effects
    /// genesis đã tiêu thụ trong plan, cấm phát lại ở đây.
    /// Wrapper là bằng chứng kiểu qua lắp ráp prepare bundle,
    /// không phải provenance mật mã (module bundle trusted;
    /// domain `AccountOperationLedger::create_genesis` vẫn là
    /// kỷ luật call-site phía server, ledger trần mint ở đó
    /// không vào được pha này).
    ///
    /// # Errors
    /// [`StoreError::AlreadyExists`], [`StoreError::CapacityFull`],
    /// [`StoreError::Ledger`] khi aggregate không đúng hình
    /// genesis, [`StoreError::Poisoned`] khi slot/mutex poison.
    pub(crate) fn prepare_account_operation_ledger_genesis(
        &self,
        planned: PlannedOperationLedgerGenesis,
    ) -> Result<PreparedLedgerGenesis<'_>, StoreError> {
        self.prepare_raw_account_operation_ledger_genesis(planned.into_ledger())
    }

    /// Sink ledger trần duy nhất của genesis kho dev, private
    /// giam trong module này (không `pub(crate)`): chỉ unwrap
    /// của pha chuẩn bị sealed ở trên và seed `#[cfg(test)]`
    /// dưới đây gọi. Thân kiểm genesis gốc giữ nguyên tại đây:
    /// hình exact trước khóa, rồi slot tồn tại/poison, trần.
    fn prepare_raw_account_operation_ledger_genesis(
        &self,
        ledger: AccountOperationLedger,
    ) -> Result<PreparedLedgerGenesis<'_>, StoreError> {
        if ledger.generation() != 2 || ledger.entry_count() != 1 || ledger.last_sequence() != 1 {
            return Err(StoreError::Ledger(
                AccountOperationLedgerError::InvalidRecord,
            ));
        }
        let account_id = ledger.account_id();
        let inner = self.lock()?;
        if let Some(slot) = inner.ledgers.get(&account_id) {
            return Err(slot.state.existing_error());
        }
        if inner.ledgers.len() >= self.limits.max_account_operation_ledgers {
            return Err(StoreError::CapacityFull);
        }
        let slot = LedgerSlot {
            fence: 1,
            policy: ledger.policy(),
            domain_generation: ledger.generation(),
            state: LedgerSlotState::Active(Some(ledger.to_record())),
        };
        Ok(PreparedLedgerGenesis {
            inner,
            account_id,
            slot,
        })
    }

    /// Probe exact-retry genesis phía kho dev (chỉ facade
    /// genesis gọi, dưới guard bundle + kiểm ceremony xong):
    /// trục family/kind/target/sensitive cố định tại đây,
    /// caller chỉ trình account/operation/fingerprint ý định.
    /// Không phiên/scope (retry genesis chưa login; mint scope
    /// là login giả), không mutation ngoài poison fail-closed
    /// khi bản ghi không dựng lại được. `Some` chỉ khi mục
    /// sequence 1 exact mọi trục + outcome `Created`; slot
    /// vắng/conflict/unseen đều `None` không phân biệt.
    ///
    /// # Errors
    /// [`StoreError::Poisoned`] khi mutex/slot/bản ghi hỏng.
    pub(crate) fn lookup_genesis_exact_retry(
        &self,
        account_id: AccountId,
        operation_uuid: Uuid,
        fingerprint: OperationIntentFingerprint,
    ) -> Result<Option<RecordedOperationSummary>, StoreError> {
        let mut inner = self.lock()?;
        let Some(slot) = inner.ledgers.get_mut(&account_id) else {
            return Ok(None);
        };
        let ledger = take_ledger(slot, account_id)?;
        let outcome = ledger.lookup(
            operation_uuid,
            OperationFamily::AccountCreation,
            OperationKind::AccountCreation(AccountCreationOperationKind::Create),
            OperationTarget::Account(account_id),
            fingerprint,
            None,
        );
        restore_ledger(slot, &ledger, false)?;
        Ok(match outcome {
            OperationLookupOutcome::ExactRetry(summary)
                if summary.sequence() == 1
                    && summary.outcome()
                        == OperationRecordedOutcome::AccountCreation(
                            AccountCreationRecordedOutcome::Created,
                        ) =>
            {
                Some(summary)
            }
            _ => None,
        })
    }

    /// Seed slot sổ genesis một phía cho fixture test trong
    /// crate (tự mint qua domain, nửa vời có chủ đích của
    /// fixture): **không** tồn tại ở production build — đường
    /// genesis duy nhất ngoài crate là facade
    /// [`crate::account_creation_endpoint`], chỉ
    /// `plan_account_creation` mint.
    ///
    /// # Errors
    /// Như pha chuẩn bị, cộng lỗi domain khi mint seed.
    #[cfg(test)]
    pub(crate) fn insert_account_operation_ledger_genesis(
        &self,
        scope: &AuthenticatedScope,
        policy: AccountOperationLedgerPolicy,
        operation_uuid: Uuid,
        fingerprint: OperationIntentFingerprint,
        now: UnixSeconds,
    ) -> Result<(u64, AccountOperationLedgerEffect), StoreError> {
        let (ledger, effect) = AccountOperationLedger::create_genesis(
            scope.account_id(),
            policy,
            operation_uuid,
            fingerprint,
            now,
        )
        .map_err(StoreError::Ledger)?;
        let prepared = self.prepare_raw_account_operation_ledger_genesis(ledger)?;
        let committed = prepared.commit();
        let fence = committed.fence();
        drop(committed);
        Ok((fence, effect))
    }

    // --- Sổ phiên đăng nhập trong slot sổ (pub(crate), chưa login/logout thật) ---

    /// Đăng ký một phiên đăng nhập cho tài khoản đã genesis (có slot
    /// sổ), bind với `device_id`; `issued_at`/`expires_at` do server
    /// cấp theo từng bản ghi. Chỉ tầng server sau xác thực thật mới
    /// gọi (đường login ngoài crate là facade fake qua bundle,
    /// không qua đây); kho dev không kiểm thiết bị có
    /// trong sổ thiết bị hay đã `Revoked` ở đó (bất đối xứng
    /// residual doc module; login thật bắt buộc qua facade
    /// bundle). Slot sổ đã poison vẫn register
    /// được. `issued_at` là mốc server tin cậy tương đương
    /// `server_now`, cấm future-date. Thứ tự của hàm thuần: cửa
    /// sổ (rỗng/âm không prune) → prune bản ghi hết hạn theo
    /// `issued_at` → trùng định danh → trần → append; từ chối
    /// trùng/đầy trần vẫn đã prune bản ghi hết hạn khác, còn
    /// [`StoreError::NotFound`] chối trước khi chạm sổ nên
    /// không prune.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] khi tài khoản chưa genesis,
    /// [`StoreError::InvalidSessionWindow`],
    /// [`StoreError::SessionIdAlreadyUsed`],
    /// [`StoreError::CapacityFull`], [`StoreError::Poisoned`] khi
    /// mutex poison.
    #[allow(dead_code)] // chưa call-site login thật, xem doc module
    pub(crate) fn register_session(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
        session_id: AuthSessionId,
        issued_at: UnixSeconds,
        expires_at: UnixSeconds,
    ) -> Result<(), StoreError> {
        let inner = self.lock()?;
        if !inner.ledgers.contains_key(&account_id) {
            return Err(StoreError::NotFound);
        }
        self.sessions
            .lock()
            .map_err(|_| StoreError::Poisoned)?
            .register(account_id, session_id, device_id, issued_at, expires_at)
            .map_err(|error| match error {
                RegisterSessionError::InvalidWindow => StoreError::InvalidSessionWindow,
                RegisterSessionError::DuplicateSessionId => StoreError::SessionIdAlreadyUsed,
                RegisterSessionError::CapacityFull => StoreError::CapacityFull,
            })
    }

    /// Thu hồi một phiên theo định danh, idempotent: đã thu hồi hoặc
    /// không tồn tại trong tài khoản đều `Ok` khi slot sổ tồn tại
    /// (kể cả slot đã poison). Logout presenter fake đi qua bundle bind bộ ba, không qua hàm này.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] khi tài khoản chưa genesis,
    /// [`StoreError::Poisoned`] khi mutex poison.
    #[allow(dead_code)] // chưa call-site logout thật, xem doc module
    pub(crate) fn revoke_session(
        &self,
        account_id: AccountId,
        session_id: AuthSessionId,
    ) -> Result<(), StoreError> {
        let inner = self.lock()?;
        if !inner.ledgers.contains_key(&account_id) {
            return Err(StoreError::NotFound);
        }
        self.sessions
            .lock()
            .map_err(|_| StoreError::Poisoned)?
            .revoke(account_id, session_id);
        Ok(())
    }

    /// Thu hồi mọi phiên của tài khoản trên sổ dùng chung,
    /// idempotent khi slot sổ tồn tại (kể cả slot đã poison):
    /// phiên chết cả phía bundle. Chưa nối flow đóng tài
    /// khoản/đổi email.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] khi tài khoản chưa genesis,
    /// [`StoreError::Poisoned`] khi mutex poison.
    #[allow(dead_code)] // chưa call-site thật, xem doc module
    pub(crate) fn revoke_all_sessions(&self, account_id: AccountId) -> Result<(), StoreError> {
        let inner = self.lock()?;
        if !inner.ledgers.contains_key(&account_id) {
            return Err(StoreError::NotFound);
        }
        self.sessions
            .lock()
            .map_err(|_| StoreError::Poisoned)?
            .revoke_all(account_id);
        Ok(())
    }

    /// Thu hồi mọi phiên bind với một thiết bị của tài khoản,
    /// idempotent khi slot sổ tồn tại (kể cả slot đã poison); phiên
    /// của thiết bị khác không đổi.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] khi tài khoản chưa genesis,
    /// [`StoreError::Poisoned`] khi mutex poison.
    #[allow(dead_code)] // chưa call-site thật, xem doc module
    pub(crate) fn revoke_sessions_for_device(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
    ) -> Result<(), StoreError> {
        let inner = self.lock()?;
        if !inner.ledgers.contains_key(&account_id) {
            return Err(StoreError::NotFound);
        }
        self.sessions
            .lock()
            .map_err(|_| StoreError::Poisoned)?
            .revoke_for_device(account_id, device_id);
        Ok(())
    }

    /// Đọc fence hiện tại của slot sổ của tài khoản `scope` (bước đọc
    /// lại trong giao thức thử lại test sau
    /// [`StoreError::CasConflict`]): chỉ `#[cfg(test)] pub(crate)`
    /// (không caller production; BLOCK giữ `pub`/`pub(crate)` trần
    /// — wiring thật muốn đọc fence sổ phải quyết lại visibility
    /// trong phần riêng kèm caller hợp lệ + gỡ/điều chỉnh
    /// tripwire, không mở lại vì tiện fixture).
    /// Không dựng lại bản ghi; tài khoản khác không đọc được fence này.
    /// Thứ tự: slot sổ không tồn tại là [`StoreError::NotFound`] trước
    /// kiểm phiên, rồi phiên presenter theo `now`, rồi poison.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], [`StoreError::ScopeSessionMismatch`],
    /// [`StoreError::Poisoned`].
    #[cfg(test)]
    pub(crate) fn account_operation_ledger_generation(
        &self,
        scope: &AuthenticatedScope,
        now: UnixSeconds,
    ) -> Result<u64, StoreError> {
        let inner = self.lock()?;
        let slot = inner
            .ledgers
            .get(&scope.account_id())
            .ok_or(StoreError::NotFound)?;
        let _sessions = self.check_slot_session(scope, now)?;
        slot.state.fence_if_active(slot.fence)
    }

    /// Tra cứu thuần một thao tác trong sổ của tài khoản `scope` (ủy
    /// quyền [`AccountOperationLedger::lookup`]): không CAS, không tăng
    /// fence, read-only và chỉ `#[cfg(test)] pub(crate)` kể cả với
    /// trục `SpaceCreation` (không caller production; BLOCK giữ
    /// `pub`/`pub(crate)` trần — wiring thật muốn tra cứu phải quyết
    /// lại visibility trong phần riêng kèm caller hợp lệ +
    /// gỡ/điều chỉnh tripwire, không mở lại vì tiện fixture).
    /// Trả kèm fence hiện tại để test ghi tiếp bằng CAS nếu
    /// `Unseen` (family `SpaceCreation` không ghi tiếp qua
    /// [`Self::record_account_operation`]: đường đó chặn family này
    /// trước mutex). Tóm tắt `ExactRetry` của một mục
    /// `SpaceCreation` **không phải ack tạo space**: ack duy nhất là
    /// `AlreadyCreated` của facade genesis
    /// ([`crate::space_creation_endpoint`], kiểm thêm slot đúng chủ +
    /// bất biến chéo); cấm dùng summary lookup thay ack đó. Phiên
    /// presenter kiểm theo `now` sau [`StoreError::NotFound`] của
    /// slot sổ và trước dựng lại bản ghi (phiên chết không poison
    /// slot). Fixture test vẫn theo kỷ luật xác thực thật +
    /// `require_fresh` phía tầng gọi như doc domain/module yêu cầu;
    /// kho không tự kiểm `require_fresh`.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], [`StoreError::ScopeSessionMismatch`],
    /// [`StoreError::Poisoned`] (kể cả khi bản ghi không dựng lại được:
    /// slot poison vĩnh viễn).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lookup_account_operation(
        &self,
        scope: &AuthenticatedScope,
        operation_uuid: Uuid,
        family: OperationFamily,
        kind: OperationKind,
        target: OperationTarget,
        fingerprint: OperationIntentFingerprint,
        sensitive_action: Option<SensitiveAction>,
        now: UnixSeconds,
    ) -> Result<(u64, OperationLookupOutcome), StoreError> {
        let account_id = scope.account_id();
        let mut inner = self.lock()?;
        let slot = inner
            .ledgers
            .get_mut(&account_id)
            .ok_or(StoreError::NotFound)?;
        let _sessions = self.check_slot_session(scope, now)?;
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
    /// domain quyết). Chỉ `#[cfg(test)] pub(crate)` (không caller
    /// production; BLOCK giữ `pub`/`pub(crate)` trần — wiring thật
    /// muốn ghi sổ trần phải quyết lại visibility trong phần
    /// riêng kèm caller hợp lệ + gỡ/điều chỉnh tripwire, không mở
    /// lại vì tiện fixture). **Family `SpaceCreation` bị chặn vô
    /// điều kiện ở câu lệnh đầu tiên, trước mutex**: mục genesis
    /// space chỉ ghi qua `create_space_genesis_bound` (facade
    /// [`crate::space_creation_endpoint`]) kèm bundle trong cùng
    /// critical section, không ghi trần qua đường này — kể cả
    /// exact-retry của mục genesis thật (ack duy nhất là
    /// `AlreadyCreated` của facade, không `AlreadyApplied` ở đây,
    /// cấm lookup-trước-chặn). Cổng chỉ soi
    /// [`VerifiedOperationRecordAssertion::family`]: family
    /// `SpaceCreation` với kind lệch vẫn chặn, family khác với kind
    /// `SpaceCreation` qua cổng rồi chết `InvalidMatrix` ở ma trận
    /// domain. Chặn thắng mọi trạng thái kho
    /// (`NotFound`/phiên/CAS/fence tràn/poison/lỗi domain), không
    /// mutation/fence/generation/poison, `operation_id` không cháy
    /// (tra cứu sau vẫn `Unseen` nếu chưa ghi), lỗi tái dùng
    /// `Ledger(InvalidMatrix)` với `public_code` generic giữ nguyên.
    /// Ngoài cổng đó, khẳng định mint cho tài khoản khác bị domain
    /// từ chối như cũ (kho không pre-check thêm). Fence chỉ tăng khi
    /// `Applied`; `AlreadyApplied` và lỗi domain giữ nguyên fence.
    /// Khẳng định bị tiêu hao kể cả khi bị chặn/CAS lệch. Phiên
    /// presenter kiểm theo `now` sau [`StoreError::NotFound`] của
    /// slot sổ và trước CAS/dựng lại/domain (phiên chết thắng
    /// `CasConflict`/poison, exact-retry bằng phiên chết không nhận
    /// ack). Trả `(fence sau thao tác, kết cục domain)`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Ledger`] (`InvalidMatrix` khi family
    /// `SpaceCreation`, trước mọi lỗi khác),
    /// [`StoreError::NotFound`], [`StoreError::ScopeSessionMismatch`],
    /// [`StoreError::CasConflict`], [`StoreError::Poisoned`].
    #[cfg(test)]
    pub(crate) fn record_account_operation(
        &self,
        scope: &AuthenticatedScope,
        expected_generation: u64,
        assertion: VerifiedOperationRecordAssertion,
        now: UnixSeconds,
    ) -> Result<(u64, AccountOperationLedgerOutcome), StoreError> {
        // Cổng family genesis space trước mutex: mục SpaceCreation
        // chỉ ghi qua genesis bound kèm bundle; chặn vô điều kiện,
        // không chạm kho nên không mutation/poison/đốt operation_id.
        if assertion.family() == OperationFamily::SpaceCreation {
            return Err(StoreError::Ledger(
                AccountOperationLedgerError::InvalidMatrix,
            ));
        }
        let account_id = scope.account_id();
        let mut inner = self.lock()?;
        let slot = inner
            .ledgers
            .get_mut(&account_id)
            .ok_or(StoreError::NotFound)?;
        let _sessions = self.check_slot_session(scope, now)?;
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

    // --- Slot bundle của space (sáu aggregate genesis) ---

    /// Seed bundle genesis giả cho space trong `assertion`, fence
    /// khởi đầu 0; space/chủ suy từ khẳng định sở hữu phía server,
    /// không nhận ID trần. Bundle dựng **trong kho** qua
    /// `plan_space_creation` nội bộ `cfg(test)` với thẩm quyền giả
    /// lập (helper `seed_space_bundle_for_test`: aggregate thẩm
    /// quyền dựng tại mốc trước `now` bằng phép trừ checked, lỗi
    /// tràn/kế hoạch chối đều [`StoreError::InvalidSpaceConfig`];
    /// policy nhật ký/sổ space tường minh trong helper, operation +
    /// fingerprint genesis mint trong helper, effects +
    /// cloud storage + fingerprint tiêu thụ tại chỗ, seed
    /// **không ghi sổ tài khoản**) từ `config`/`delete_mode`
    /// tường minh của fixture: sáu aggregate genesis exact của kế
    /// hoạch (gồm nhật ký audit sequence 1 + sổ thao tác phía
    /// space generation 3/last sequence 2, cùng `space_id` khóa
    /// slot nên qua bất biến take), `config_member_joined_at` là
    /// `None`, journal hiệu ứng tham gia fake rỗng. Đây là seed
    /// fake fixture `cfg(test)` trong crate, không tuyên bố tạo
    /// space thật; đường genesis production duy nhất ngoài crate
    /// là facade [`crate::space_creation_endpoint`]. Thứ tự kiểm
    /// cố định, vô điều kiện: (a) chủ trong khẳng định khác tài
    /// khoản `scope` là [`StoreError::ScopeMismatch`], kiểm
    /// **trước khi lấy mutex** nên thắng cả mutex poison, kiểm
    /// tồn tại và trần (không oracle: lỗi giống hệt dù slot đã có
    /// hay chưa, kho có poison hay không, khẳng định vẫn bị tiêu
    /// hao); (b) dựng genesis thuần từ `config` (cấu hình không
    /// dựng được là [`StoreError::InvalidSpaceConfig`], chưa chạm
    /// kho); (c) phiên presenter của chủ theo `now` (chủ chưa có
    /// slot sổ/phiên chết là
    /// [`StoreError::ScopeSessionMismatch`], thắng tồn tại/trần);
    /// (d) slot đã có (slot đã poison trả
    /// [`StoreError::Poisoned`] trước
    /// [`StoreError::AlreadyExists`], không ghi đè); (e) trần slot
    /// theo chủ; (f) trần toàn cục. Trần
    /// `max_invite_slots`/`max_invite_slots_per_owner` giữ tên và
    /// ngữ nghĩa cũ, nay đếm slot bundle của space. Slot poison
    /// tính vào cả hai trần, không evict khi đầy trần.
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeMismatch`],
    /// [`StoreError::InvalidSpaceConfig`],
    /// [`StoreError::ScopeSessionMismatch`],
    /// [`StoreError::AlreadyExists`], [`StoreError::CapacityFull`],
    /// [`StoreError::Poisoned`] khi slot đã poison hoặc mutex poison.
    #[cfg(test)]
    pub(crate) fn insert_space_slot(
        &self,
        scope: &AuthenticatedScope,
        assertion: VerifiedSpaceOwnershipAssertion,
        config: SpaceConfig,
        delete_mode: DeleteMode,
        now: UnixSeconds,
    ) -> Result<u64, StoreError> {
        self.insert_space_slot_with_audit_policy_for_test(
            scope,
            assertion,
            config,
            delete_mode,
            SpaceAuditLogPolicy {
                max_tracked_entries: 100,
            },
            now,
        )
    }

    /// Như [`Self::insert_space_slot`] nhưng policy nhật ký
    /// audit genesis tường minh của fixture (trần nhỏ cho pin
    /// audit đầy qua genesis thật). Chỉ `cfg(test)`, cùng thứ
    /// tự kiểm/lỗi như seed gốc.
    #[cfg(test)]
    pub(crate) fn insert_space_slot_with_audit_policy_for_test(
        &self,
        scope: &AuthenticatedScope,
        assertion: VerifiedSpaceOwnershipAssertion,
        config: SpaceConfig,
        delete_mode: DeleteMode,
        audit_policy: SpaceAuditLogPolicy,
        now: UnixSeconds,
    ) -> Result<u64, StoreError> {
        let space_id = assertion.space_id();
        let owner_id = assertion.owner_account_id();
        // ScopeMismatch trước mutex: thứ tự cố định vô điều kiện, lỗi
        // không phụ thuộc trạng thái kho (kể cả mutex poison).
        if owner_id != scope.account_id() {
            return Err(StoreError::ScopeMismatch);
        }
        // Genesis thuần trước khóa qua kế hoạch domain với thẩm
        // quyền giả lập `cfg(test)`: cấu hình/kế hoạch hỏng không
        // chạm kho, không tạo slot nửa vời, không ghi sổ tài khoản.
        let bundle = seed_space_bundle_with_audit_policy_for_test(
            space_id,
            owner_id,
            scope.device_id(),
            config,
            delete_mode,
            audit_policy,
            now,
        )?;
        let mut inner = self.lock()?;
        let _sessions = self.check_presenter_session(&inner, scope, now)?;
        if let Some(slot) = inner.spaces.get(&space_id) {
            // Slot đã poison: Poisoned trước AlreadyExists, không ghi đè.
            return Err(slot.state.existing_error());
        }
        let owned_slots = inner
            .spaces
            .values()
            .filter(|slot| slot.owner_id == owner_id)
            .count();
        if owned_slots >= self.limits.max_invite_slots_per_owner {
            return Err(StoreError::CapacityFull);
        }
        if inner.spaces.len() >= self.limits.max_invite_slots {
            return Err(StoreError::CapacityFull);
        }
        inner.spaces.insert(
            space_id,
            SpaceSlot {
                fence: 0,
                owner_id,
                state: SpaceSlotState::Active(Some(Box::new(bundle))),
            },
        );
        Ok(0)
    }

    /// Probe exact-retry genesis space read-only cho facade
    /// [`crate::space_creation_endpoint`]: `Some(fence)` đúng
    /// khi intent này đã commit và ack được ngay (phiên
    /// presenter sống → lookup exact → slot đúng chủ → bất
    /// biến chéo → fence hiện tại, qua helper phân loại dùng
    /// chung với [`Self::create_space_genesis_bound`]);
    /// `None` cho mọi đường còn lại (unseen/conflict/phiên
    /// chết/slot vắng/sai chủ/poison/bất biến lệch/mutex
    /// poison) — endpoint khi đó admission rate-limit đúng
    /// một lần rồi gọi create bound đúng một lần, create tự
    /// phân loại lại trong khóa của nó. Probe **không ghi**
    /// fence/generation/mục sổ/slot và không heal: sổ take/
    /// restore nguyên trạng như tra cứu read-only
    /// `lookup_account_operation` `cfg(test)` (bản ghi sổ hỏng
    /// không dựng lại được vẫn poison slot sổ fail-closed
    /// như tra cứu đó), bundle chỉ kiểm theo tham chiếu
    /// không take/poison. Tóm tắt lookup tự thân không phải
    /// ack (helper kiểm thêm slot/bất biến). `pub(crate)`:
    /// bề mặt ngoài duy nhất là facade, probe không phải
    /// đường ack độc lập cho caller ngoài crate. Kho không
    /// tự kiểm `require_fresh` (cổng endpoint trước probe).
    pub(crate) fn probe_space_creation_exact_retry(
        &self,
        scope: &AuthenticatedScope,
        operation_id: SpaceCreationOperationId,
        space_id: SpaceId,
        ledger_fingerprint: OperationIntentFingerprint,
        server_now: UnixSeconds,
    ) -> Option<u64> {
        let owner_id = scope.account_id();
        let mut inner = self.lock().ok()?;
        let _sessions = self
            .check_presenter_session(&inner, scope, server_now)
            .ok()?;
        // Take sổ: slot chắc chắn tồn tại vì kiểm phiên
        // presenter đã đòi slot sổ. Hỏng dựng lại là poison
        // fail-closed (doc trên) và probe trả `None`.
        let ledger = {
            let slot = inner
                .ledgers
                .get_mut(&owner_id)
                .expect("presenter ledger slot present");
            take_ledger(slot, owner_id).ok()?
        };
        let classification = classify_space_creation_exact_retry(
            &inner,
            owner_id,
            operation_id,
            space_id,
            ledger_fingerprint,
            &ledger,
        );
        // Restore nguyên trạng mọi đường phân loại; restore
        // lệch bất biến là poison sổ và probe không ack.
        restore_ledger(
            inner
                .ledgers
                .get_mut(&owner_id)
                .expect("ledger slot present"),
            &ledger,
            false,
        )
        .ok()?;
        match classification {
            SpaceCreationExactRetryClassification::Exact { fence } => Some(fence),
            SpaceCreationExactRetryClassification::Unseen
            | SpaceCreationExactRetryClassification::Blocked => None,
        }
    }

    /// Genesis space qua kế hoạch domain, nguyên tử một critical
    /// section `inner` → sổ phiên (guard giữ suốt): bề mặt ngoài
    /// duy nhất là facade fake
    /// [`crate::space_creation_endpoint`], seed
    /// `insert_space_slot` chỉ còn `cfg(test)`. Thứ tự kiểm cố
    /// định: phiên presenter (đòi slot sổ + bộ ba đúng cửa sổ,
    /// trước mọi oracle tồn tại/hạn mức, phiên chết không poison)
    /// rồi take sổ tài khoản → lookup khử trùng lặp trục hard-code
    /// (`SpaceCreation`/`Create`/đích space, trước plan: conflict
    /// generic không plan, exact-retry chỉ ack khi summary exact
    /// kèm slot tồn tại đúng chủ + bất biến chéo đạt, không xét lại
    /// thẩm quyền/hạn mức/trần/đồng hồ, không heal slot vắng)
    /// rồi đếm space sở hữu trong khóa (mọi slot của chủ, mọi trạng
    /// thái kể cả poison/mọi pha; định nghĩa fake fail-closed,
    /// định nghĩa theo trạng thái chờ Smith) → `plan_space_creation`
    /// trong khóa (chủ/thiết bị từ scope, `now = server_now`; chỉ
    /// vượt hạn mức sở hữu của plan mới phân biệt, lỗi plan khác
    /// generic và `operation_id` chưa cháy) → effects genesis
    /// exact + bất biến bundle + fingerprint khớp trục → tồn
    /// tại/trần slot sau plan (trước plan là oracle hạn mức) →
    /// pre-validate đuôi sổ (fence/generation/sequence
    /// `checked_add`, làn thường reserve 5%, đồng hồ không lùi)
    /// rồi mint khẳng định ghi sổ chỉ tại điểm commit trong kho,
    /// trục hard-code, `record` phải `Applied` đúng sequence kế
    /// (khác là poison sổ, chưa insert space) → restore sổ +
    /// fence sổ +1 → insert slot fence 0 cuối cùng infallible.
    /// Không quan sát viên nào thấy sổ-không-space hay
    /// space-không-sổ. Thẩm quyền là ảnh chụp tham chiếu của
    /// caller: nguyên tử chỉ với kho này + phiên presenter, không
    /// với store sổ thiết bị/đóng tài khoản/đổi email/cloud
    /// (residual TOCTOU ở doc facade).
    ///
    /// # Errors
    /// [`SpaceCreationGenesisError::OwnedLimitReached`] chỉ khi
    /// plan chạm hạn mức sở hữu; còn lại
    /// [`SpaceCreationGenesisError::Generic`] cho mọi nguyên nhân.
    pub(crate) fn create_space_genesis_bound(
        &self,
        scope: &AuthenticatedScope,
        input: SpaceCreationGenesisInput<'_>,
        server_now: UnixSeconds,
    ) -> Result<SpaceCreationGenesisOutcome, SpaceCreationGenesisError> {
        let owner_id = scope.account_id();
        let mut inner = self
            .lock()
            .map_err(|_| SpaceCreationGenesisError::Generic)?;
        let _sessions = self
            .check_presenter_session(&inner, scope, server_now)
            .map_err(|_| SpaceCreationGenesisError::Generic)?;
        // Take sổ tài khoản: slot chắc chắn tồn tại vì kiểm phiên
        // presenter đã đòi slot sổ.
        let mut ledger = {
            let slot = inner
                .ledgers
                .get_mut(&owner_id)
                .expect("presenter ledger slot present");
            take_ledger(slot, owner_id).map_err(|_| SpaceCreationGenesisError::Generic)?
        };
        // Phân loại exact-retry dùng chung helper với probe
        // read-only của endpoint (lookup → tóm tắt exact →
        // slot đúng chủ → bất biến chéo → fence): `Exact` ack
        // không xét lại thẩm quyền/hạn mức/trần/đồng hồ,
        // không heal, không remainder; `Blocked` (conflict/
        // exact lệch trục) generic không plan; `Unseen` đi
        // tiếp plan.
        match classify_space_creation_exact_retry(
            &inner,
            owner_id,
            input.operation_id,
            input.space_id,
            input.ledger_fingerprint,
            &ledger,
        ) {
            SpaceCreationExactRetryClassification::Exact { fence } => {
                restore_ledger(
                    inner
                        .ledgers
                        .get_mut(&owner_id)
                        .expect("ledger slot present"),
                    &ledger,
                    false,
                )
                .map_err(|_| SpaceCreationGenesisError::Generic)?;
                return Ok(SpaceCreationGenesisOutcome::AlreadyCreated { fence });
            }
            SpaceCreationExactRetryClassification::Blocked => {
                restore_ledger(
                    inner
                        .ledgers
                        .get_mut(&owner_id)
                        .expect("ledger slot present"),
                    &ledger,
                    false,
                )
                .map_err(|_| SpaceCreationGenesisError::Generic)?;
                return Err(SpaceCreationGenesisError::Generic);
            }
            SpaceCreationExactRetryClassification::Unseen => {}
        }
        // Đếm owned trong khóa: mọi slot của chủ, mọi trạng thái.
        let owned_count = inner
            .spaces
            .values()
            .filter(|slot| slot.owner_id == owner_id)
            .count();
        let owned_spaces = match u32::try_from(owned_count) {
            Ok(count) => count,
            Err(_) => {
                restore_ledger(
                    inner
                        .ledgers
                        .get_mut(&owner_id)
                        .expect("ledger slot present"),
                    &ledger,
                    false,
                )
                .map_err(|_| SpaceCreationGenesisError::Generic)?;
                return Err(SpaceCreationGenesisError::Generic);
            }
        };
        let request = SpaceCreationRequest {
            operation_id: input.operation_id,
            space_id: input.space_id,
            owner: owner_id,
            device_id: scope.device_id(),
            config: input.config,
            delete_mode: input.delete_mode,
            owned_spaces,
            max_owned_spaces: input.max_owned_spaces,
            audit_policy: input.audit_policy,
            storage_operation_id: input.storage_operation_id,
            config_operation_id: input.config_operation_id,
            space_operation_ledger_policy: input.space_operation_ledger_policy,
            config_genesis_fingerprint: input.config_genesis_fingerprint,
            storage_genesis_fingerprint: input.storage_genesis_fingerprint,
            now: server_now,
        };
        let authority = SpaceCreationAuthority {
            device_registry: input.device_registry,
            account_closure: input.account_closure,
            email_change: input.email_change,
            cloud_connection: input.cloud_connection,
        };
        let bundle = match plan_space_creation(request, authority) {
            Ok(bundle) => bundle,
            Err(error) => {
                restore_ledger(
                    inner
                        .ledgers
                        .get_mut(&owner_id)
                        .expect("ledger slot present"),
                    &ledger,
                    false,
                )
                .map_err(|_| SpaceCreationGenesisError::Generic)?;
                return Err(if error == SpaceCreationError::OwnedSpaceLimitReached {
                    SpaceCreationGenesisError::OwnedLimitReached
                } else {
                    SpaceCreationGenesisError::Generic
                });
            }
        };
        // Effects exact + fingerprint khớp trục request/scope/cloud.
        let fingerprint = bundle.fingerprint();
        let axes_ok = bundle.effects()
            == [
                SpaceCreationEffect::AuditEntryRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 2 },
            ]
            && fingerprint.operation_id() == input.operation_id
            && fingerprint.space_id() == input.space_id
            && fingerprint.owner() == owner_id
            && fingerprint.device_id() == scope.device_id()
            && fingerprint.config() == input.config
            && fingerprint.delete_mode() == input.delete_mode
            && fingerprint.cloud_connection_id() == input.cloud_connection.cloud_connection_id()
            && fingerprint.storage_connection_id()
                == input.cloud_connection.storage_connection_id()
            && fingerprint.audit_max_tracked_entries() == input.audit_policy.max_tracked_entries
            && fingerprint.storage_operation_id() == input.storage_operation_id
            && fingerprint.config_operation_id() == input.config_operation_id;
        let parts = bundle.into_parts();
        let space_bundle = SpaceBundle {
            lifecycle: parts.lifecycle,
            membership: parts.membership,
            config: parts.configuration,
            invite_slot: parts.invite_slot,
            audit_log: parts.audit_log,
            space_operation_ledger: parts.space_operation_ledger,
            config_member_joined_at: None,
            join_effect_journal: Vec::new(),
            space_configuration_effect_journal: Vec::new(),
        };
        if !axes_ok || !space_bundle_invariant_holds(&space_bundle, input.space_id, owner_id) {
            restore_ledger(
                inner
                    .ledgers
                    .get_mut(&owner_id)
                    .expect("ledger slot present"),
                &ledger,
                false,
            )
            .map_err(|_| SpaceCreationGenesisError::Generic)?;
            return Err(SpaceCreationGenesisError::Generic);
        }
        // Tồn tại/trần sau plan: trước plan là oracle hạn mức.
        let owned_slots = owned_count;
        if inner.spaces.contains_key(&input.space_id)
            || owned_slots >= self.limits.max_invite_slots_per_owner
            || inner.spaces.len() >= self.limits.max_invite_slots
        {
            restore_ledger(
                inner
                    .ledgers
                    .get_mut(&owner_id)
                    .expect("ledger slot present"),
                &ledger,
                false,
            )
            .map_err(|_| SpaceCreationGenesisError::Generic)?;
            return Err(SpaceCreationGenesisError::Generic);
        }
        // Pre-validate đuôi sổ trước mọi mutation.
        let ledger_fence = inner
            .ledgers
            .get(&owner_id)
            .expect("ledger slot present")
            .fence;
        let cap = ledger.policy().max_tracked_entries;
        let percent = duovault_domain::cto_policy::LEDGER_EMERGENCY_LANE_TARGET_PERCENT as u64;
        let reserve = cap / 100 * percent + cap % 100 * percent / 100;
        let tail_ok = ledger_fence.checked_add(1).is_some()
            && ledger.generation().checked_add(1).is_some()
            && ledger.last_sequence().checked_add(1).is_some()
            && ledger.entry_count() < cap - reserve
            && ledger
                .last_recorded_at()
                .is_none_or(|last| server_now >= last);
        if !tail_ok {
            restore_ledger(
                inner
                    .ledgers
                    .get_mut(&owner_id)
                    .expect("ledger slot present"),
                &ledger,
                false,
            )
            .map_err(|_| SpaceCreationGenesisError::Generic)?;
            return Err(SpaceCreationGenesisError::Generic);
        }
        let expected_sequence = ledger.last_sequence() + 1;
        // Mint khẳng định ghi sổ chỉ tại điểm commit, trục hard-code.
        let assertion = VerifiedOperationRecordAssertion::from_server_verification(
            owner_id,
            input.operation_id.as_uuid(),
            OperationFamily::SpaceCreation,
            OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
            OperationTarget::Space(input.space_id),
            None,
            input.ledger_fingerprint,
            OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created),
            None,
        );
        let record_result = ledger.record(assertion, server_now);
        let applied_exact = matches!(
            &record_result,
            Ok(AccountOperationLedgerOutcome::Applied { effects })
                if effects.len() == 1
                    && matches!(
                        effects[0],
                        AccountOperationLedgerEffect::OperationRecorded { sequence }
                            if sequence == expected_sequence
                    )
        );
        if !applied_exact {
            // Bất nhất nội bộ sau pre-validate: poison sổ, chưa
            // insert space, generic.
            inner
                .ledgers
                .get_mut(&owner_id)
                .expect("ledger slot present")
                .state = LedgerSlotState::Poisoned;
            return Err(SpaceCreationGenesisError::Generic);
        }
        {
            let slot = inner
                .ledgers
                .get_mut(&owner_id)
                .expect("ledger slot present");
            restore_ledger(slot, &ledger, true).map_err(|_| SpaceCreationGenesisError::Generic)?;
            slot.fence = ledger_fence + 1;
        }
        inner.spaces.insert(
            input.space_id,
            SpaceSlot {
                fence: 0,
                owner_id,
                state: SpaceSlotState::Active(Some(Box::new(space_bundle))),
            },
        );
        Ok(SpaceCreationGenesisOutcome::Created {
            fence: 0,
            remainder: Box::new(SpaceCreationGenesisRemainder {
                cloud_storage: parts.cloud_storage,
                fingerprint: parts.fingerprint,
            }),
        })
    }

    /// Đọc fence hiện tại của ô lời mời của `space_id` cho presenter
    /// có phiên sống theo `now`. Không take aggregate, không kiểm
    /// chủ ô: oracle tồn tại/fence thu hẹp xuống presenter có phiên
    /// sống nhưng chưa hết ở tầng kho; bề mặt ngoài duy nhất là
    /// [`crate::invite_endpoint::InviteEndpoint::generation`] (cổng
    /// tươi + bundle chủ bằng scope trước kho, lỗi generic duy
    /// nhất; bundle mint sai vẫn là residual, chưa rate-limit nên
    /// BLOCK HTTP — doc module/[`crate::auth_scope`]). Phiên kiểm
    /// trước tồn tại của ô.
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeSessionMismatch`], [`StoreError::NotFound`],
    /// [`StoreError::Poisoned`].
    pub(crate) fn invite_slot_generation(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        now: UnixSeconds,
    ) -> Result<u64, StoreError> {
        let inner = self.lock()?;
        let _sessions = self.check_presenter_session(&inner, scope, now)?;
        let slot = inner.spaces.get(&space_id).ok_or(StoreError::NotFound)?;
        slot.state.fence_if_active(slot.fence)
    }

    /// Phát hành lời mời mới trong ô bằng CAS trên fence, actor là tài
    /// khoản `scope` (ủy quyền [`SpaceInviteSlot::issue_new`], domain
    /// từ chối actor không phải chủ; lời mời cũ còn hiệu lực bị thay
    /// theo ngữ nghĩa domain, trả ID của nó nếu vừa bị thay). Thành
    /// công là thay đổi thật nên fence tăng 1; lỗi giữ nguyên fence.
    /// Phiên actor kiểm theo `now` (không theo `created_at`) trước
    /// tồn tại của ô/CAS/domain: phiên chết thắng
    /// `NotFound`/`CasConflict`/`NotOwner`/poison và không poison ô.
    /// Bề mặt ngoài duy nhất là
    /// [`crate::invite_endpoint::InviteEndpoint::issue_invite`]
    /// (`created_at = now = server_now` duy nhất, ID endpoint mint
    /// sau cổng tươi/bundle, mọi lỗi gộp `invite.invalid`).
    /// Residual tường minh: `deadline_mode` là snapshot phía
    /// server-resolved trình vào, kho **không** đối chiếu nó
    /// với `bundle.config` (`invite_deadline_mode()` của cấu
    /// hình lưu) tại đây, nên snapshot lệch có thể làm hạn lời
    /// mời khác deadline cấu hình; kiểm expiry tại
    /// `complete_join_bound` chỉ chặn đường join mới vào space
    /// đã tới deadline cấu hình, không sửa snapshot này và
    /// không thay wiring suy `deadline_mode` từ cấu hình thật.
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeSessionMismatch`], [`StoreError::NotFound`],
    /// [`StoreError::CasConflict`], [`StoreError::Invite`],
    /// [`StoreError::Poisoned`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issue_invite(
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
        let _sessions = self.check_presenter_session(&inner, scope, now)?;
        let slot = inner
            .spaces
            .get_mut(&space_id)
            .ok_or(StoreError::NotFound)?;
        let next_fence = cas_next_fence_space(slot, expected_generation)?;
        let mut bundle = take_space_bundle(slot, space_id)?;
        let result = bundle.invite_slot.issue_new(
            scope.account_id(),
            invite_id,
            created_at,
            deadline_mode,
            context,
            now,
        );
        restore_space_bundle(slot, bundle);
        match result {
            Ok(superseded) => {
                slot.fence = next_fence;
                Ok((slot.fence, superseded))
            }
            Err(error) => Err(StoreError::Invite(error)),
        }
    }

    /// Tiêu hao lời mời **bind exact** `expected_invite_id`, người
    /// nhận là tài khoản `scope`, nguyên tử trong cùng critical
    /// section với việc take/đặt lại aggregate (ủy quyền
    /// [`SpaceInviteSlot::consume_current`]). Đây là đường consume
    /// production duy nhất của kho, bề mặt ngoài duy nhất là
    /// [`crate::invite_endpoint::InviteEndpoint::consume_invite`]
    /// (assertion server-resolved bind exact invite, cổng tươi +
    /// recipient bằng scope trước đúng một lần gọi kho, không
    /// `expected_generation`); constructor assertion không xác thực
    /// mã/link mời thật (residual ở doc
    /// [`crate::invite_endpoint`]/[`crate::auth_scope`]).
    ///
    /// Thứ tự kiểm cố định: khóa → phiên người nhận theo `now` →
    /// ô tồn tại → ô đã poison → take + đối chiếu binding
    /// `space_id`/chủ của aggregate → lời mời hiện tại đúng
    /// `expected_invite_id` (ô rỗng cũng là lệch) → `checked_add`
    /// fence kế → domain. Lệch exact-id: restore aggregate,
    /// [`StoreError::CasConflict`], domain không được gọi, fence
    /// không đổi, không poison — kiểm bound **trước** `checked_add`
    /// nên assertion của lời mời đã bị supersede không ăn lời mời
    /// mới và không poison ô kể cả khi fence sát tràn. Tràn fence
    /// sau khi bound khớp thì poison ô như mọi đường ghi, domain
    /// không được gọi. Mọi đường sau take còn lại (domain thành
    /// công hay lỗi) đều restore aggregate trước khi xét kết quả.
    /// Fence chỉ tăng khi `Consumed` thật; `Retry` và lỗi (kể cả
    /// `JoinLimitReached`, không tiêu hao lời mời) giữ nguyên
    /// fence. Chỉ phiên **người nhận** được kiểm; phiên chủ space
    /// không được kiểm ở đây: chủ đã thu hồi phiên không chặn
    /// người nhận có phiên sống tiêu hao.
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeSessionMismatch`], [`StoreError::NotFound`],
    /// [`StoreError::CasConflict`] khi exact-id lệch,
    /// [`StoreError::Invite`], [`StoreError::Poisoned`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn consume_invite_bound(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        expected_invite_id: InviteId,
        attempt: JoinAttemptId,
        eligibility: JoinEligibility,
        context: SpaceJoinContext,
        now: UnixSeconds,
    ) -> Result<(u64, ConsumeOutcome), StoreError> {
        self.consume_invite_inner(
            scope,
            space_id,
            None,
            Some(expected_invite_id),
            attempt,
            eligibility,
            context,
            now,
        )
    }

    /// Hủy lời mời **bind exact** `expected_invite_id`, actor là
    /// tài khoản `scope` (ủy quyền
    /// [`SpaceInviteSlot::cancel_current`], domain từ chối actor
    /// không phải chủ ô). Đây là đường cancel production duy
    /// nhất của kho, bề mặt ngoài duy nhất là
    /// [`crate::invite_endpoint::InviteEndpoint::cancel_invite`]
    /// (assertion server-resolved bind exact invite + chủ, cổng
    /// tươi + chủ bằng scope trước đúng một lần gọi kho, không
    /// `expected_generation`, mọi lỗi gộp `invite.invalid`).
    /// Không có đường cancel-current trần: assertion của lời mời
    /// đã bị supersede không hủy được lời mời mới.
    ///
    /// Thứ tự kiểm cố định, sao khuôn bound-consume: khóa →
    /// phiên chủ theo `now` → ô tồn tại → ô đã poison → take +
    /// đối chiếu binding `space_id`/chủ của aggregate → lời mời
    /// hiện tại đúng `expected_invite_id` (ô rỗng cũng là lệch)
    ///   rồi actor đúng chủ ô (mint sai exact khớp vẫn không poison
    /// ô nạn nhân ở fence tràn) → `checked_add` fence kế →
    /// domain. Lệch exact-id: restore
    /// aggregate, [`StoreError::CasConflict`], domain không được
    /// gọi, fence không đổi, không poison — kiểm bound + chủ
    /// **trước** `checked_add` nên exact lệch hay mint sai ở
    /// fence `u64::MAX` không poison ô. Tràn fence sau khi bound
    /// khớp và đúng chủ thì poison ô như
    /// mọi đường ghi, domain không được gọi, kể cả khi kết cục
    /// lẽ ra là `Already*`. Mọi đường sau take còn lại (domain
    /// thành công hay lỗi) đều restore aggregate trước khi xét
    /// kết quả. Fence chỉ tăng khi `Cancelled` thật; các kết cục
    /// `Already*` (idempotent-retry exact trả
    /// `AlreadyCancelled` + fence hiện tại) và lỗi giữ nguyên
    /// fence. `AlreadySuperseded`/`NoCurrentInvite` không tới
    /// được qua đường bound này (lời mời bị supersede không còn
    /// là current, ô rỗng đã lệch exact trước domain).
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeSessionMismatch`], [`StoreError::NotFound`],
    /// [`StoreError::CasConflict`] khi exact-id lệch,
    /// [`StoreError::Invite`], [`StoreError::Poisoned`].
    pub(crate) fn cancel_invite_bound(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        expected_invite_id: InviteId,
        now: UnixSeconds,
    ) -> Result<(u64, CancelOutcome), StoreError> {
        let mut inner = self.lock()?;
        let _sessions = self.check_presenter_session(&inner, scope, now)?;
        let slot = inner
            .spaces
            .get_mut(&space_id)
            .ok_or(StoreError::NotFound)?;
        if matches!(slot.state, SpaceSlotState::Poisoned(_)) {
            return Err(StoreError::Poisoned);
        }
        let mut bundle = take_space_bundle(slot, space_id)?;
        if bundle.invite_slot.current().map(|invite| invite.id()) != Some(expected_invite_id) {
            restore_space_bundle(slot, bundle);
            return Err(StoreError::CasConflict);
        }
        if scope.account_id() != slot.owner_id {
            // Kiểm chủ trước checked_add: assertion mint sai exact
            // khớp không được poison ô của nạn nhân ở fence tràn
            // (domain vẫn kiểm lại NotOwner, endpoint generic).
            restore_space_bundle(slot, bundle);
            return Err(StoreError::Invite(InviteError::NotOwner));
        }
        let Some(next_fence) = slot.fence.checked_add(1) else {
            // Tràn fence sau bound khớp và đúng chủ: poison ô kèm
            // tombstone trích từ bundle, domain không được gọi
            // (như consume bound).
            poison_space_slot(slot, SpacePoisonFacts::from_bundle(&bundle));
            return Err(StoreError::Poisoned);
        };
        let result = bundle.invite_slot.cancel_current(scope.account_id(), now);
        restore_space_bundle(slot, bundle);
        match result {
            Ok(outcome @ CancelOutcome::Cancelled) => {
                slot.fence = next_fence;
                Ok((slot.fence, outcome))
            }
            Ok(outcome) => Ok((slot.fence, outcome)),
            Err(error) => Err(StoreError::Invite(error)),
        }
    }

    /// Chủ từ chối lần thử tham gia đang chờ của lời mời
    /// **bind exact** `expected_invite_id`, actor là tài khoản
    /// `scope`, bind thêm đúng người nhận + `attempt` đã tiêu
    /// hao. Người ghi và kết cục **hard-code** trong kho
    /// (`Owner(scope.account_id())` + `Rejected` qua
    /// [`SpaceInviteSlot::record_current_join_outcome`]): chữ
    /// ký không nhận tham số kết cục/người ghi nào, nên không
    /// có đường ghi `Accepted`/`VerificationFailed`/`Pending`
    /// hay người ghi hệ thống qua kho này (BLOCK doc module).
    /// Đây là đường ghi kết cục production duy nhất của kho,
    /// bề mặt ngoài duy nhất là
    /// [`crate::invite_endpoint::InviteEndpoint::reject_join`]
    /// (assertion server-resolved bind exact
    /// space/invite/chủ/người nhận/attempt, cổng tươi + chủ
    /// bằng scope trước đúng một lần gọi kho, không
    /// `expected_generation`, mọi lỗi gộp `invite.invalid`).
    /// Không đòi thiết bị chính (primary): phiên presenter
    /// sống bất kỳ của chủ qua được (residual doc endpoint),
    /// không rate-limit/quota/audit/notification ở kho.
    ///
    /// Thứ tự kiểm cố định, sao khuôn bound-cancel: khóa →
    /// phiên chủ theo `now` → ô tồn tại → ô đã poison → take +
    /// đối chiếu binding `space_id`/chủ của aggregate → lời
    /// mời hiện tại đúng `expected_invite_id` (ô rỗng cũng là
    /// lệch) → actor đúng chủ ô → phân loại trạng thái lời
    /// mời hiện tại → chỉ nhánh ghi thật mới `checked_add`
    /// fence kế → domain. Phân loại: `Consumed` đúng người
    /// nhận + đúng `attempt` và kết cục `Pending` là ghi thật
    /// (kể cả khi `now` đã qua hạn lời mời: trạng thái đã tiêu
    /// hao không đổi theo thời gian); đúng người nhận/attempt
    /// mà kết cục đã `Rejected` là exact-retry
    /// [`RejectJoinOutcome::AlreadyRejected`] + fence hiện tại,
    /// kho phân loại trước nên domain không được gọi và fence
    /// giữ nguyên kể cả ở fence `u64::MAX` (không poison); đã
    /// `Accepted`/`VerificationFailed`, chưa tiêu hao
    /// (`Active`/`Cancelled`/hết hạn tại `now`), lệch người
    /// nhận/attempt hay lệch exact-id đều lỗi nội bộ, restore
    /// aggregate, fence giữ nguyên, không poison — kiểm
    /// bound + chủ + phân loại **trước** `checked_add` nên mọi
    /// lệch ở fence `MAX` không poison ô. Tràn fence chỉ ở
    /// nhánh `Pending` exact khớp và đúng chủ: poison ô như
    /// mọi đường ghi, domain không được gọi nên kết cục vẫn
    /// `Pending` chưa ghi (ô poison vĩnh viễn, không hồi
    /// phục). Mọi đường sau take còn lại (phân loại, domain
    /// thành công hay lỗi) đều restore aggregate vô điều kiện
    /// trước khi xét kết quả. Fence chỉ tăng khi ghi thật
    /// `Recorded`. Ô chỉ giữ lời mời hiện tại: lần thử
    /// `Pending` đã bị phát hành lại thay khỏi vị trí hiện tại
    /// thì exact-id lệch và không ghi được nữa (residual doc
    /// endpoint).
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeSessionMismatch`], [`StoreError::NotFound`],
    /// [`StoreError::CasConflict`] khi exact-id lệch,
    /// [`StoreError::Invite`], [`StoreError::Poisoned`].
    pub(crate) fn reject_join_bound(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        expected_invite_id: InviteId,
        recipient_account_id: AccountId,
        attempt: JoinAttemptId,
        now: UnixSeconds,
    ) -> Result<(u64, RejectJoinOutcome), StoreError> {
        let mut inner = self.lock()?;
        let _sessions = self.check_presenter_session(&inner, scope, now)?;
        let slot = inner
            .spaces
            .get_mut(&space_id)
            .ok_or(StoreError::NotFound)?;
        if matches!(slot.state, SpaceSlotState::Poisoned(_)) {
            return Err(StoreError::Poisoned);
        }
        let mut bundle = take_space_bundle(slot, space_id)?;
        if bundle.invite_slot.current().map(|invite| invite.id()) != Some(expected_invite_id) {
            restore_space_bundle(slot, bundle);
            return Err(StoreError::CasConflict);
        }
        if scope.account_id() != slot.owner_id {
            // Kiểm chủ trước phân loại/checked_add: assertion
            // mint sai exact khớp không đọc được kết cục của ô
            // nạn nhân và không poison ô ở fence tràn (domain
            // vẫn kiểm lại NotOwner, endpoint generic).
            restore_space_bundle(slot, bundle);
            return Err(StoreError::Invite(InviteError::NotOwner));
        }
        // Phân loại trước checked_add: chỉ Pending exact mới
        // chạm fence/domain; AlreadyRejected và mọi lệch giữ
        // nguyên fence, không poison kể cả ở u64::MAX.
        let state = bundle
            .invite_slot
            .current()
            .map(|invite| invite.state_at(now))
            .unwrap_or(InviteState::Expired);
        match state {
            InviteState::Consumed {
                by,
                attempt: consumed_attempt,
                outcome: JoinOutcome::Rejected,
            } if by == recipient_account_id && consumed_attempt == attempt => {
                restore_space_bundle(slot, bundle);
                Ok((slot.fence, RejectJoinOutcome::AlreadyRejected))
            }
            InviteState::Consumed {
                by,
                attempt: consumed_attempt,
                outcome: JoinOutcome::Pending,
            } if by == recipient_account_id && consumed_attempt == attempt => {
                let Some(next_fence) = slot.fence.checked_add(1) else {
                    // Tràn fence ở nhánh ghi thật: poison ô kèm
                    // tombstone trích từ bundle, domain không được
                    // gọi, kết cục vẫn Pending chưa ghi (như
                    // consume/cancel bound).
                    poison_space_slot(slot, SpacePoisonFacts::from_bundle(&bundle));
                    return Err(StoreError::Poisoned);
                };
                let result = bundle.invite_slot.record_current_join_outcome(
                    JoinOutcomeRecorder::Owner(scope.account_id()),
                    JoinOutcome::Rejected,
                );
                restore_space_bundle(slot, bundle);
                match result {
                    Ok(()) => {
                        slot.fence = next_fence;
                        Ok((slot.fence, RejectJoinOutcome::Recorded))
                    }
                    Err(error) => Err(StoreError::Invite(error)),
                }
            }
            InviteState::Consumed {
                by,
                attempt: consumed_attempt,
                outcome: JoinOutcome::Accepted | JoinOutcome::VerificationFailed,
            } if by == recipient_account_id && consumed_attempt == attempt => {
                restore_space_bundle(slot, bundle);
                Err(StoreError::Invite(InviteError::OutcomeAlreadyRecorded))
            }
            InviteState::Consumed { .. } => {
                restore_space_bundle(slot, bundle);
                Err(StoreError::Invite(InviteError::AlreadyUsed))
            }
            _ => {
                restore_space_bundle(slot, bundle);
                Err(StoreError::Invite(InviteError::NotConsumed))
            }
        }
    }

    /// Hoàn tất tham gia **composite** bind exact `invite_id`:
    /// một critical section duy nhất (`inner` → sổ phiên) thực
    /// thi nguyên tử membership + ghi `Accepted` cho lời mời +
    /// composite domain vòng đời + audit (quan sát tham gia +
    /// append một entry `MemberJoined` actor ứng viên vào
    /// `SpaceAuditLog` của bundle) + ghi journal hiệu ứng tham
    /// gia fake + đồng bộ `config_member_joined_at` +
    /// ghi sổ khử trùng lặp của **ứng viên**, không compose tuần
    /// tự qua các op đơn. Bề mặt ngoài duy nhất là
    /// [`crate::invite_endpoint::InviteEndpoint::complete_join`]
    /// (assertion server-resolved + khẳng định cấp khóa tươi,
    /// cổng tươi/claim trước đúng một lần gọi kho, mọi lỗi gộp
    /// `invite.invalid` kể cả chạm trần ứng viên — không phân
    /// biệt trần cho chủ). Kho **không** tự mint
    /// `operation_id`/alias/`lifecycle_operation_id`/fingerprint
    /// (resolver mint ổn định theo join intent, doc endpoint),
    /// không tự mint khẳng định cấp khóa, không nhận
    /// eligibility/kết cục/người ghi từ caller: eligibility suy
    /// trong khóa bằng cách đếm bundle `Active` mà ứng viên còn
    /// khai ở hợp bảo thủ thành viên hiện tại membership/thành
    /// viên vòng đời (như tombstone; bundle lệch chưa take vẫn
    /// đếm) cộng tombstone poison đã biết facts mà ứng viên còn
    /// trong tập thành viên, rồi
    /// `join_eligibility(count, FREE_MAX_JOINED_SPACES)`, chính
    /// sách membership là `MembershipPolicy::cto()` nội bộ, kết
    /// cục ghi sổ hard-code `Accepted` bởi chủ, và hiệu ứng suất
    /// không trả ra ngoài (suất là chính số đếm hợp bảo thủ
    /// membership/vòng đời của bundle `Active` + thành viên
    /// tombstone poison đã biết facts trong kho fake; hiệu ứng
    /// audit của vòng đời append đồng bộ vào audit domain qua
    /// composite, hiệu ứng audit/notify/hủy lời mời còn ghi
    /// thành bốn bản ghi journal fake trong kho (bằng chứng
    /// exact-retry/dedup), không enqueue/dispatch
    /// notification/hủy lời mời hiện tại, outcome không mang
    /// audit sequence, không ghi sổ thao tác phía space mục
    /// `MemberJoined` (residual doc module).
    ///
    /// Thứ tự kiểm cố định: khóa → phiên chủ theo `now` → slot
    /// space tồn tại → slot đã poison → take bundle + bất biến
    /// chéo (lệch poison slot) → claim: scope đúng chủ slot,
    /// snapshot/khẳng định cấp khóa khớp vòng đời lưu + scope +
    /// trục assertion (lệch restore, generic nội bộ, không
    /// poison/fence) → lời mời hiện tại đúng exact `invite_id`
    /// (ô rỗng cũng lệch, restore +
    /// [`StoreError::CasConflict`], không poison/fence) → sổ ứng
    /// viên tồn tại, take + dựng lại (bản ghi hỏng poison sổ ứng
    /// viên, bundle restore) → tra cứu sổ ứng viên trục
    /// `Membership`/`Join`/đích `Membership{space, member:
    /// candidate}`/fingerprint/UUID của `operation_id`:
    /// `Conflict` abort restore cả hai; `ExactRetry` chỉ là
    /// đường thử lại và bundle không đã-joined exact mọi trục
    /// (membership/lời mời `Accepted`/vòng đời/fingerprint thao
    /// tác cuối/tóm tắt sổ/nhóm journal cuối/danh tính audit —
    /// entry `MemberJoined` còn theo dõi đúng một exact mọi
    /// trục hoặc vắng do purge, fingerprint audit trùng UUID
    /// exact) thì abort không ack, không heal/append bù
    /// journal/audit; `Unseen` là
    /// tham gia mới. Trước mọi mutation của đường mới, đuôi
    /// infallible được pre-validate trong khóa: fence space +
    /// fence sổ ứng viên `checked_add`, sức chứa/generation/
    /// sequence/đồng hồ/`resulting_generation` của lần ghi sổ
    /// sắp tới, lời mời đúng một trong hai hình `Consumed`
    /// `Pending` exact (mới) / `Consumed` `Accepted` exact
    /// (thử lại), alias không trùng thành viên hiện tại/lần rời
    /// gần nhất của mọi bundle lành lẫn tập alias tombstone poison
    /// đã biết facts (trừ chính exact-retry này),
    /// `lifecycle_operation_id` không trùng `id` của thao tác
    /// cuối vòng đời lưu (trùng thì quan sát tham gia sau
    /// mutation sẽ `OperationConflict`/`AlreadyApplied` và
    /// poison slot — chặn trước mutation) lẫn không thuộc bất
    /// kỳ nhóm journal cũ nào (dùng lại qua depart/rejoin sẽ
    /// tạo hai nhóm trùng định danh — abort generic nguyên
    /// trạng), `generation`/`policy_version` vòng đời
    /// `checked_add` khả thi (tràn abort generic thay vì lỗi
    /// composite sau mutation), đích audit của composite (pha
    /// `Open`, `tracked_count` dưới trần policy,
    /// `last_sequence >= 1`, sequence/`generation`
    /// `checked_add`, `now` không lùi so với mốc tạo/mốc sự
    /// kiện cuối qua bản ghi, không entry còn theo dõi hay
    /// fingerprint thao tác cuối audit nào mang UUID
    /// `lifecycle_operation_id` bất kỳ kind/nguồn — đầy trần/
    /// đồng hồ lùi/pha `Deleted`/dùng lại UUID kể cả journal
    /// đã xóa (chừng nào entry/fingerprint còn mang UUID;
    /// entry đã purge + fingerprint bị ghi đè + journal mất
    /// là residual không chặn được, dedup bền phía space chờ
    /// wiring thật) đều abort generic nguyên trạng lời mời
    /// `Pending`, không partial/poison, không tự purge/nới
    /// trần; exact-retry không qua pre-validate này nên audit
    /// đầy vẫn ack), journal hiệu ứng
    /// tham gia fake còn chỗ cho nhóm bốn bản ghi trong trần nội
    /// bộ 64 (đầy là abort generic nguyên trạng, lời mời giữ
    /// `Pending`, không partial; exact-retry không append), và
    /// deadline cấu hình tại mốc join chưa tới:
    /// `config.expiry_deadline(Some(now))` phải tính được và
    /// không phải `Some(deadline)` với `deadline <= now` (đúng
    /// biên cũng chặn; mọi cấu hình có expiry đều xét, không
    /// chỉ `TimeLimited` — đếm từ lúc tạo là deadline cố định
    /// nên `Pending` lag qua deadline bị abort generic nguyên
    /// trạng, đếm từ lúc tham gia neo deadline tại `now` nên
    /// lag dài vẫn qua, không expiry là `None`; exact-retry
    /// không qua pre-validate này nên `AlreadyJoined` sau
    /// deadline vẫn ack, không grace/backdate mốc join);
    /// space khác
    /// poison đã biết facts xét bằng tombstone của nó (không
    /// liên quan thì không chặn, ứng viên/alias trong tombstone
    /// vẫn đếm/chặn), chỉ tombstone không biết facts hoặc
    /// `Active(None)` khác mới làm số đếm suất/alias không kiểm
    /// chứng được nên đường mới abort fail-closed toàn cục
    /// (exact-retry vẫn ack). Mọi
    /// pre-validate lệch là abort restore nguyên trạng, không
    /// partial, không poison, fence giữ nguyên (kể cả fence
    /// `u64::MAX` của tham gia mới; exact-retry ở fence `MAX`
    /// vẫn `AlreadyJoined`).
    ///
    /// Sau pre-validate mới gọi `membership.complete_join`:
    /// lỗi domain restore nguyên trạng generic;
    /// `AlreadyApplied` bắt buộc tra cứu `ExactRetry` trước đó
    /// (nếu `Unseen` thì bundle/sổ bất nhất: poison slot space,
    /// generic, không ack), hợp lệ là `AlreadyJoined` fence
    /// nguyên; `Joined` bắt buộc `Unseen` trước đó (ngược lại
    /// poison), kiểm đúng bốn hiệu ứng membership theo thứ tự/
    /// trục rồi thực thi cùng khóa: ghi `Accepted` bởi chủ
    /// (lỗi là poison slot), composite vòng đời + audit tại
    /// đúng vị trí quan sát trần cũ phải `Applied` đúng bốn
    /// hiệu ứng audit/notify chủ/notify thành viên/hủy lời mời
    /// và append đúng một entry audit `MemberJoined` (khác là
    /// poison; đích đã pre-validate nên lỗi tại đây là bất
    /// nhất nội bộ), hàng rào epoch nguyên/`policy_version`
    /// +1/thành viên đúng ứng viên (lệch poison), ghi đúng bốn
    /// bản ghi journal fake đúng thứ tự hiệu ứng (đích chủ/ứng
    /// viên đã resolve, audit/hủy lời mời không đích, mốc
    /// `now`; không enqueue/dispatch notification, hiệu ứng
    /// hủy lời mời chỉ là bản ghi thứ tư — lời mời hiện tại
    /// giữ `Consumed Accepted` làm bằng chứng exact-retry,
    /// không trả hiệu ứng/audit sequence ra caller) +
    /// `config_member_joined_at = Some(joined_at)`, kiểm bất
    /// biến cuối, rồi mới
    /// mint khẳng định ghi sổ ứng viên **chỉ tại điểm này**
    /// (ứng viên, UUID thao tác, `Membership`/`Join`, đích
    /// trên, không cặp nhạy cảm, fingerprint,
    /// `Membership(Joined)`,
    /// `resulting_generation = membership.generation()`) và ghi
    /// phải `Applied` (khác là poison cả slot space lẫn sổ ứng
    /// viên). Thành công fence space +1 và fence sổ ứng viên
    /// +1, restore cả hai, trả `Joined`.
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeSessionMismatch`],
    /// [`StoreError::NotFound`] khi slot space/sổ ứng viên
    /// vắng, [`StoreError::CasConflict`] cho mọi abort generic
    /// nội bộ (claim/exact-id/lookup conflict/pre-validate/lỗi
    /// domain membership — endpoint gộp tất cả một
    /// `invite.invalid`, không phân biệt trần),
    /// [`StoreError::Poisoned`] khi slot/sổ poison hoặc bất
    /// nhất nội bộ sau mutation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_join_bound(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        invite_id: InviteId,
        candidate: AccountId,
        attempt: JoinAttemptId,
        alias: WatermarkAliasId,
        candidate_account_state: AccountState,
        snapshot: LifecycleSnapshot,
        lifecycle_operation_id: LifecycleOperationId,
        ledger_fingerprint: OperationIntentFingerprint,
        key_assertion: VerifiedMemberKeyProvisionAssertion,
        now: UnixSeconds,
    ) -> Result<(u64, CompleteJoinOutcome), StoreError> {
        let operation_id = key_assertion.operation_id();
        let mut inner = self.lock()?;
        let _sessions = self.check_presenter_session(&inner, scope, now)?;
        let slot = inner
            .spaces
            .get_mut(&space_id)
            .ok_or(StoreError::NotFound)?;
        if matches!(slot.state, SpaceSlotState::Poisoned(_)) {
            return Err(StoreError::Poisoned);
        }
        let owner_id = slot.owner_id;
        let space_fence = slot.fence;
        let mut bundle = take_space_bundle(slot, space_id)?;

        // Claim đối chiếu trạng thái lưu: lệch restore generic,
        // không poison/fence, sổ ứng viên chưa bị chạm.
        let claim_matches = scope.account_id() == owner_id
            && snapshot.space_id == space_id
            && snapshot.actor == scope.account_id()
            && snapshot.device_id == scope.device_id()
            && snapshot.expected_owner == owner_id
            && snapshot.expected_member == bundle.lifecycle.member()
            && snapshot.epoch == bundle.lifecycle.epoch()
            && snapshot.policy_version == bundle.lifecycle.policy_version()
            && key_assertion.space_id() == space_id
            && key_assertion.owner() == owner_id
            && key_assertion.owner_device_id() == scope.device_id()
            && key_assertion.candidate() == candidate
            && key_assertion.invite_id() == invite_id
            && key_assertion.join_attempt_id() == attempt
            && key_assertion.epoch() == snapshot.epoch
            && key_assertion.policy_version() == snapshot.policy_version;
        if !claim_matches {
            restore_taken_space_bundle(&mut inner, space_id, bundle);
            return Err(StoreError::CasConflict);
        }
        // Exact invite: ô rỗng cũng lệch, restore generic không
        // poison/fence (khuôn bound consume/cancel/reject).
        if bundle.invite_slot.current().map(|invite| invite.id()) != Some(invite_id) {
            restore_taken_space_bundle(&mut inner, space_id, bundle);
            return Err(StoreError::CasConflict);
        }
        // Sổ ứng viên: vắng là abort restore bundle; bản ghi
        // hỏng poison sổ ứng viên, bundle restore nguyên trạng.
        let Some(ledger_slot) = inner.ledgers.get_mut(&candidate) else {
            restore_taken_space_bundle(&mut inner, space_id, bundle);
            return Err(StoreError::NotFound);
        };
        let ledger_fence = ledger_slot.fence;
        let mut ledger = match take_ledger(ledger_slot, candidate) {
            Ok(ledger) => ledger,
            Err(error) => {
                restore_taken_space_bundle(&mut inner, space_id, bundle);
                return Err(error);
            }
        };
        let target = OperationTarget::Membership {
            space_id,
            member: candidate,
        };
        let lookup = ledger.lookup(
            operation_id.as_uuid(),
            OperationFamily::Membership,
            OperationKind::Membership(MembershipOperationKind::Join),
            target,
            ledger_fingerprint,
            None,
        );
        // Hình lời mời hiện tại: đúng một trong hai hình exact
        // mới/thử lại; mọi hình khác abort trước mutation.
        let invite_state = bundle
            .invite_slot
            .current()
            .expect("exact invite checked above")
            .state_at(now);
        let consumed_exact = |outcome| {
            invite_state
                == InviteState::Consumed {
                    by: candidate,
                    attempt,
                    outcome,
                }
        };
        let pending_exact = consumed_exact(JoinOutcome::Pending);
        let accepted_exact = consumed_exact(JoinOutcome::Accepted);
        if !pending_exact && !accepted_exact {
            restore_space_and_ledger(&mut inner, space_id, bundle, candidate, &ledger)?;
            return Err(StoreError::CasConflict);
        }
        let exact_retry = matches!(lookup, OperationLookupOutcome::ExactRetry(_));
        match &lookup {
            OperationLookupOutcome::Conflict => {
                restore_space_and_ledger(&mut inner, space_id, bundle, candidate, &ledger)?;
                return Err(StoreError::CasConflict);
            }
            OperationLookupOutcome::ExactRetry(summary) => {
                // ExactRetry chỉ ack khi bundle đã joined exact
                // mọi trục; còn lại abort không ack, nguyên trạng.
                if !accepted_exact
                    || !bundle_already_joined_exact(
                        &bundle,
                        owner_id,
                        scope.device_id(),
                        candidate,
                        invite_id,
                        attempt,
                        alias,
                        &snapshot,
                        operation_id,
                        lifecycle_operation_id,
                        summary,
                    )
                {
                    restore_space_and_ledger(&mut inner, space_id, bundle, candidate, &ledger)?;
                    return Err(StoreError::CasConflict);
                }
            }
            OperationLookupOutcome::Unseen => {}
        }

        // Đếm suất + alias trên mọi bundle lành + tombstone
        // poison đã biết facts trong khóa (bundle đang take xét
        // riêng vì slot của nó đang Active(None)); tombstone
        // không biết facts/`Active(None)` khác là None.
        let scan = scan_joined_spaces_and_alias(&inner, space_id, &bundle, candidate, alias);
        let eligibility = match scan {
            Some((joined_count, _)) => join_eligibility(joined_count, FREE_MAX_JOINED_SPACES),
            // Space khác không kiểm chứng được (tombstone không
            // biết facts/`Active(None)`): đường mới abort ở
            // pre-validate dưới; exact-retry không xét lại suất
            // nên giá trị này không tới domain retry.
            None => JoinEligibility::Eligible,
        };

        // Pre-validate đuôi infallible của đường mới trước mọi
        // mutation; exact-retry và Accepted+Unseen (membership
        // sẽ quyết AlreadyApplied-poison hay lỗi restore) không
        // qua đuôi này.
        let mut next_fences = None;
        if !exact_retry && pending_exact {
            let prevalidated = (|| {
                let next_space_fence = space_fence.checked_add(1)?;
                let next_ledger_fence = ledger_fence.checked_add(1)?;
                let (_, alias_duplicate) = scan?;
                if alias_duplicate {
                    return None;
                }
                // Journal hiệu ứng tham gia fake phải còn chỗ
                // cho đúng nhóm bốn bản ghi của lần join này:
                // đầy trần nội bộ là abort generic nguyên trạng
                // (lời mời giữ `Pending`, không partial), trần
                // fake fail-closed ở doc module.
                if bundle.join_effect_journal.len() + 4 > MAX_JOIN_EFFECT_RECORDS {
                    return None;
                }
                // Trùng id thao tác cuối vòng đời (vd lần rời
                // gần nhất) thì observe_member_joined sau
                // mutation membership/Accepted sẽ conflict/
                // already-applied -> poison; abort generic
                // nguyên trạng tại đây (khuôn exact-retry đọc
                // last_operation qua bản ghi).
                if bundle
                    .lifecycle
                    .to_record()
                    .last_operation()
                    .is_some_and(|last| last.id == lifecycle_operation_id)
                {
                    return None;
                }
                // Dùng lại op-id của một nhóm journal cũ (vd
                // depart rồi rejoin trình lại op-id lần join
                // trước, thao tác cuối vòng đời đã là lần rời
                // nên kiểm trên không bắt) sẽ tạo hai nhóm
                // journal trùng định danh: abort generic nguyên
                // trạng như mọi pre-validate khác.
                if bundle
                    .join_effect_journal
                    .iter()
                    .any(|record| record.lifecycle_operation_id == lifecycle_operation_id)
                {
                    return None;
                }
                // Tràn generation/policy_version vòng đời:
                // plan domain tăng cả hai checked, tiền kiểm
                // để tràn abort generic nguyên trạng thay vì
                // lỗi composite sau mutation (poison).
                if !lifecycle_join_axes_prevalidated(
                    bundle.lifecycle.generation(),
                    bundle.lifecycle.policy_version().get(),
                ) {
                    return None;
                }
                // Đích audit của composite vòng đời + audit:
                // pha/trần/sequence/generation/đồng hồ/danh tính
                // UUID tiền kiểm tại đây để append sau mutation
                // membership/Accepted không thể chối (đầy trần/
                // đồng hồ lùi/pha Deleted/dùng lại UUID qua
                // depart/rejoin kể cả journal đã xóa — chừng nào
                // entry/fingerprint audit còn mang UUID, residual
                // purge ở doc audit_destination_prevalidated —
                // đều abort generic nguyên trạng, không poison,
                // không tự purge/nới trần). Exact-retry không
                // qua khối pre-validate này.
                if !audit_destination_prevalidated(&bundle, lifecycle_operation_id, now) {
                    return None;
                }
                // Expiry lag: `Consumed Pending` không tự hết
                // hạn theo thời gian, nên đường mới phải đối
                // chiếu deadline cấu hình tại chính mốc join
                // này trong khóa, trước mutation. Mọi cấu hình
                // có expiry đều xét (không chỉ `TimeLimited`):
                // đếm từ lúc tạo cho deadline cố định, đã tới
                // (`deadline <= now`, gồm đúng biên) là abort
                // generic nguyên trạng; đếm từ lúc tham gia cho
                // deadline `now + duration` nên lag Pending dài
                // vẫn qua và deadline neo tại mốc join; không
                // expiry là `None`. Lỗi tính deadline (tràn/
                // mốc join trước mốc tạo) vẫn abort như trước.
                // Exact-retry không qua pre-validate này nên
                // `AlreadyJoined` sau deadline vẫn ack.
                if matches!(
                    bundle.config.expiry_deadline(Some(now)).ok()?,
                    Some(deadline) if deadline <= now
                ) {
                    return None;
                }
                // Đuôi ghi sổ ứng viên: đồng hồ, sức chứa theo
                // làn thường (Join không khẩn cấp, reserve 5%),
                // generation/sequence và resulting_generation
                // tăng nghiêm ngặt cùng instance membership.
                if ledger.last_recorded_at().is_some_and(|last| now < last) {
                    return None;
                }
                let cap = ledger.policy().max_tracked_entries;
                let percent =
                    duovault_domain::cto_policy::LEDGER_EMERGENCY_LANE_TARGET_PERCENT as u64;
                let reserve = cap / 100 * percent + cap % 100 * percent / 100;
                if ledger.entry_count() >= cap - reserve {
                    return None;
                }
                ledger.generation().checked_add(1)?;
                ledger.last_sequence().checked_add(1)?;
                let resulting_generation = bundle.membership.generation().checked_add(1)?;
                let record = ledger.to_record();
                if record.entries.iter().any(|entry| {
                    entry.family == OperationFamily::Membership
                        && matches!(
                            entry.target,
                            OperationTarget::Membership {
                                space_id: entry_space,
                                ..
                            } if entry_space == space_id
                        )
                        && entry
                            .resulting_generation
                            .is_some_and(|previous| resulting_generation <= previous)
                }) {
                    return None;
                }
                Some((next_space_fence, next_ledger_fence))
            })();
            let Some(fences) = prevalidated else {
                restore_space_and_ledger(&mut inner, space_id, bundle, candidate, &ledger)?;
                return Err(StoreError::CasConflict);
            };
            next_fences = Some(fences);
        }

        let membership_result = bundle.membership.complete_join(
            operation_id,
            &bundle.lifecycle,
            &snapshot,
            candidate,
            candidate_account_state,
            eligibility,
            bundle
                .invite_slot
                .current()
                .expect("exact invite checked above"),
            alias,
            key_assertion,
            MembershipPolicy::cto(),
            now,
        );
        match membership_result {
            Err(_) => {
                restore_space_and_ledger(&mut inner, space_id, bundle, candidate, &ledger)?;
                Err(StoreError::CasConflict)
            }
            Ok(MembershipOutcome::AlreadyApplied) => {
                if !exact_retry {
                    // Đã joined phía membership mà sổ ứng viên
                    // Unseen: bất nhất, poison slot, không ack.
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, candidate, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                }
                restore_space_and_ledger(&mut inner, space_id, bundle, candidate, &ledger)?;
                Ok((space_fence, CompleteJoinOutcome::AlreadyJoined))
            }
            Ok(MembershipOutcome::Joined { effects }) => {
                if exact_retry {
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, candidate, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                }
                let Some((next_space_fence, next_ledger_fence)) = next_fences else {
                    // Joined ngoài đường Pending+Unseen đã
                    // pre-validate là bất nhất nội bộ.
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, candidate, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                };
                let expected_policy_version = PolicyVersion::new(snapshot.policy_version.get() + 1);
                let expected_effects = [
                    MembershipEffect::RecordInviteAccepted {
                        invite_id,
                        join_attempt_id: attempt,
                        member: candidate,
                    },
                    MembershipEffect::ApplyLifecycleMemberJoined {
                        member: candidate,
                        joined_at: now,
                        expected_epoch: snapshot.epoch,
                        expected_policy_version,
                    },
                    MembershipEffect::ConsumeJoinedSpaceSlot { member: candidate },
                    MembershipEffect::AssignWatermarkAlias {
                        member: candidate,
                        alias,
                    },
                ];
                if effects.as_slice() != expected_effects
                    || bundle
                        .invite_slot
                        .record_current_join_outcome(
                            JoinOutcomeRecorder::Owner(scope.account_id()),
                            JoinOutcome::Accepted,
                        )
                        .is_err()
                {
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, candidate, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                }
                // Composite domain vòng đời + audit tại đúng vị
                // trí quan sát trần cũ, cùng critical section:
                // plan append audit trước, quan sát Applied đúng
                // bốn hiệu ứng, commit append một entry
                // MemberJoined (actor ứng viên) — app không mint
                // khẳng định/không append trực tiếp, đích đã
                // pre-validate ở trên nên lỗi tại đây là bất
                // nhất nội bộ (poison như quan sát trần cũ).
                let lifecycle_result = bundle.lifecycle.observe_member_joined_with_audit(
                    &mut bundle.audit_log,
                    lifecycle_operation_id,
                    candidate,
                    now,
                );
                let expected_lifecycle_effects = [
                    LifecycleEffect::Audit(LifecycleEventKind::MemberJoined),
                    LifecycleEffect::Notify {
                        target: NotifyTarget::Owner,
                        kind: LifecycleEventKind::MemberJoined,
                    },
                    LifecycleEffect::Notify {
                        target: NotifyTarget::Member,
                        kind: LifecycleEventKind::MemberJoined,
                    },
                    LifecycleEffect::CancelInvites,
                ];
                let lifecycle_applied = matches!(
                    &lifecycle_result,
                    Ok(TransitionOutcome::Applied { effects })
                        if effects.as_slice() == expected_lifecycle_effects
                );
                if !lifecycle_applied
                    || bundle.lifecycle.epoch() != snapshot.epoch
                    || bundle.lifecycle.policy_version() != expected_policy_version
                    || bundle.lifecycle.member() != Some(candidate)
                {
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, candidate, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                }
                // Ghi đúng bốn bản ghi journal hiệu ứng tham
                // gia fake trong kho, đúng thứ tự hiệu ứng vòng
                // đời vừa kiểm, đích đã resolve (chủ/ứng viên;
                // audit/hủy lời mời không đích): bản ghi
                // `AuditMemberJoined` là bằng chứng journal của
                // entry audit domain composite vừa append đồng
                // bộ ở trên (journal giữ nguyên bốn bản ghi/trần
                // 64, không rút bản ghi audit khỏi journal),
                // không enqueue/dispatch thông báo, không gọi
                // hủy lời mời hiện tại (lời mời `Consumed
                // Accepted` giữ nguyên làm bằng chứng
                // exact-retry), không trả hiệu ứng/audit
                // sequence ra caller (residual doc module).
                bundle.join_effect_journal.extend([
                    JoinEffectRecord {
                        lifecycle_operation_id,
                        kind: JoinEffectKind::AuditMemberJoined,
                        target_account: None,
                        occurred_at: now,
                    },
                    JoinEffectRecord {
                        lifecycle_operation_id,
                        kind: JoinEffectKind::NotifyOwner,
                        target_account: Some(owner_id),
                        occurred_at: now,
                    },
                    JoinEffectRecord {
                        lifecycle_operation_id,
                        kind: JoinEffectKind::NotifyMember,
                        target_account: Some(candidate),
                        occurred_at: now,
                    },
                    JoinEffectRecord {
                        lifecycle_operation_id,
                        kind: JoinEffectKind::CancelInvites,
                        target_account: None,
                        occurred_at: now,
                    },
                ]);
                bundle.config_member_joined_at = Some(now);
                if !space_bundle_invariant_holds(&bundle, space_id, owner_id) {
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, candidate, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                }
                // Mint khẳng định ghi sổ chỉ tại điểm này, sau
                // khi mọi aggregate nguồn đã áp dụng trong khóa.
                let record_assertion = VerifiedOperationRecordAssertion::from_server_verification(
                    candidate,
                    operation_id.as_uuid(),
                    OperationFamily::Membership,
                    OperationKind::Membership(MembershipOperationKind::Join),
                    target,
                    None,
                    ledger_fingerprint,
                    OperationRecordedOutcome::Membership(MembershipRecordedOutcome::Joined),
                    Some(bundle.membership.generation()),
                );
                let expected_sequence = ledger.last_sequence() + 1;
                let record_result = ledger.record(record_assertion, now);
                let record_applied = matches!(
                    &record_result,
                    Ok(AccountOperationLedgerOutcome::Applied { effects })
                        if matches!(
                            effects.as_slice(),
                            [AccountOperationLedgerEffect::OperationRecorded { sequence }]
                                if *sequence == expected_sequence
                        )
                );
                if !record_applied {
                    // Ghi sổ khác Applied sau mutation: poison
                    // cả slot space (tombstone trích từ bundle đã
                    // mutate) lẫn sổ ứng viên, generic.
                    poison_space_slot(
                        inner.spaces.get_mut(&space_id).expect("space slot present"),
                        SpacePoisonFacts::from_bundle(&bundle),
                    );
                    inner
                        .ledgers
                        .get_mut(&candidate)
                        .expect("candidate ledger slot present")
                        .state = LedgerSlotState::Poisoned;
                    return Err(StoreError::Poisoned);
                }
                // Tombstone trích từ bundle đã mutate trước khi
                // bundle move trở lại slot, để đường poison dưới
                // đây (restore sổ lệch) vẫn giữ đúng facts sau
                // mutation thay vì khai unknown.
                let poison_facts = SpacePoisonFacts::from_bundle(&bundle);
                restore_taken_space_bundle(&mut inner, space_id, bundle);
                let ledger_slot = inner
                    .ledgers
                    .get_mut(&candidate)
                    .expect("candidate ledger slot present");
                if restore_ledger(ledger_slot, &ledger, true).is_err() {
                    poison_space_slot(
                        inner.spaces.get_mut(&space_id).expect("space slot present"),
                        poison_facts,
                    );
                    return Err(StoreError::Poisoned);
                }
                inner
                    .spaces
                    .get_mut(&space_id)
                    .expect("space slot present")
                    .fence = next_space_fence;
                inner
                    .ledgers
                    .get_mut(&candidate)
                    .expect("candidate ledger slot present")
                    .fence = next_ledger_fence;
                Ok((next_space_fence, CompleteJoinOutcome::Joined))
            }
            Ok(_) => {
                // Kết cục membership khác Joined/AlreadyApplied
                // không tới được từ complete_join; fail-closed.
                poison_space_and_restore_ledger(&mut inner, space_id, &bundle, candidate, &ledger)?;
                Err(StoreError::Poisoned)
            }
        }
    }

    /// Đổi cấu hình space **composite** bind exact
    /// `space_id`/`operation_id`/`proposed`: một critical
    /// section duy nhất (`inner` → sổ phiên → sổ grant; endpoint
    /// còn giữ guard probe bundle phía ngoài nên thứ tự toàn
    /// cục là `bundles` → `inner` → sổ phiên → sổ grant, cấm
    /// mọi đường ngược) thực thi nguyên tử composite domain năm
    /// aggregate
    /// (`change_configuration_with_lifecycle_audit_and_ledgers`:
    /// cấu hình + vòng đời + audit + sổ space + sổ tài khoản
    /// chủ) + journal hiệu ứng đổi cấu hình fake + hủy lời mời
    /// đang chờ thật + tiêu thụ grant hai pha, không compose
    /// tuần tự qua các op đơn. Bề mặt ngoài duy nhất là
    /// [`crate::space_configuration_endpoint::SpaceConfigurationEndpoint::change_configuration`]
    /// (assertion server-resolved sealed trục, cổng tươi/khớp
    /// scope + admission rate-limit + probe máy chính trước
    /// đúng một lần gọi kho, mọi lỗi gộp
    /// `space.configuration_not_available`). Caller không trình
    /// snapshot/restriction/evidence/fingerprint/eligibility
    /// qua assertion: `restriction` ở đây là giá trị endpoint
    /// **suy trong crate** từ aggregate khóa + đổi email của
    /// chính chủ (`lock.restriction(pending_initiator)`,
    /// initiator từ `email_change.restriction()`; thiếu record
    /// khóa là assertion không dựng được phía endpoint, cấm
    /// suy `Unlocked`), snapshot/evidence/fingerprint suy/mint
    /// trong bound này từ bundle + scope + `restriction` đó.
    /// Aggregate khóa/email do caller giữ theo tham chiếu ở
    /// assertion: swap/drop giữa các lần gọi là kỷ luật caller
    /// (residual doc endpoint), G1 thật đọc hai record trong
    /// cùng một transaction CAS với năm aggregate đích.
    ///
    /// Thứ tự kiểm cố định: khóa `inner` → phiên presenter
    /// theo `now` (trước take bundle; phiên chết nguyên trạng,
    /// không poison) → slot space tồn tại → slot đã poison →
    /// take bundle + bất biến chéo (lệch poison slot kèm
    /// tombstone) → claim scope đúng chủ slot (lệch restore
    /// generic, không poison/fence, grant chưa prepare nên
    /// không cháy) → phân loại trạng thái ô lời mời tại `now`
    /// (`state_at(now)`, trước grant `prepare`/domain):
    /// `Consumed { outcome: Pending }` là abort restore bundle
    /// nguyên trạng generic (grant chưa prepare nên không
    /// cháy, cấu hình/audit/hai sổ/journal/lời mời không đổi;
    /// quota admission endpoint đã đốt như mọi abort tiền-
    /// kiểm; chủ phải `reject_join` riêng trước khi đổi cấu
    /// hình — lần thử đang chờ không được sống qua điều khoản
    /// cấu hình mới, và chặn cả `NoChange`/exact-retry ack
    /// fail-closed như probe/hạn chế, doc endpoint) → sổ tài
    /// khoản chủ tồn tại, take + dựng lại
    /// (vắng restore bundle generic cấm heal; bản ghi hỏng
    /// poison sổ tài khoản, bundle restore nguyên trạng) →
    /// tiền-kiểm đuôi infallible của đường tươi dự đoán (thao
    /// tác cuối cấu hình khác `operation_id`): fence space
    /// `checked_add`, journal hiệu ứng cấu hình còn chỗ cho
    /// đúng số hiệu ứng dự đoán theo hình đóng domain
    /// (thành viên: `Notify` + `Clear` khi tắt cache; chưa
    /// thành viên: `Invalidate`; `NoChange`: không hiệu ứng)
    /// trong trần nội bộ riêng + `operation_id` chưa thuộc
    /// nhóm journal cũ nào (dedup); phân loại ô lời mời ở trên
    /// bảo đảm đuôi hủy: chỉ `Active` mới hủy thật và
    /// `cancel_current(owner, now)` sau composite phải trả
    /// exact `Cancelled` (khác là bất nhất nội bộ, poison
    /// fail-closed ở đuôi — tiền-kiểm phải bảo đảm không xảy
    /// ra sau domain commit), ô vắng/trạng thái cuối
    /// (`Cancelled`/`Superseded`/`Expired`/`Consumed` kết cục
    /// cuối) là effect `InvalidatePendingInvite` đã xử lý
    /// no-op: vẫn ghi bản ghi journal theo hình đóng domain
    /// "(nếu có)" nhưng không gọi cancel và bản ghi không
    /// chứng minh đã hủy lời mời nào —
    /// lệch tiền-kiểm là abort restore nguyên trạng, không
    /// poison, grant chưa prepare nên không cháy; exact-retry
    /// dự đoán (thao tác cuối đúng `operation_id`) miễn tiền-
    /// kiểm fence/journal nên ack được cả ở fence `u64::MAX`/
    /// journal đầy → snapshot cấu hình + ảnh chụp vòng đời suy
    /// trong khóa (chủ/thành viên kỳ vọng/mốc tham gia/epoch/
    /// `policy_version` từ bundle, quyền thành viên từ cấu
    /// hình hiện tại, tài khoản `Active` suy từ genesis + phiên
    /// sống + probe máy chính của endpoint, membership
    /// `Active(Owner)`, thiết bị `Active(Primary)` theo guard
    /// probe endpoint giữ qua lần gọi này — bound `pub(crate)`
    /// chỉ endpoint gọi, residual doc module) → mint bằng
    /// chứng ủy quyền `lifecycle.authorize_configuration` cửa
    /// sổ `[now, now + trần assertion)` (`None` là abort
    /// restore generic, grant chưa cháy) → `prepare` grant
    /// đúng một lần với kỳ vọng exact suy từ scope/space/
    /// binding kỳ vọng server tính trong assertion (lệch
    /// `operation_id` assertion so với UUID grant ép mismatch
    /// để cháy qua token; binding lệch operation/space/
    /// proposed đều cháy + generic) → phân loại token:
    /// `BurnMismatch`/`BurnOutsideWindow` commit bản ghi cháy
    /// rồi generic, domain không chạy; `AlreadyConsumed`
    /// không ack-candidate hoặc không phải exact-retry dự đoán
    /// là generic không domain (replay lệch trục không ack,
    /// không áp dụng tươi bằng grant đã cháy);
    /// `AlreadyConsumed` ack-candidate + exact-retry dự đoán
    /// verify token thuộc sổ này (`verify_prepared`, F1) rồi
    /// mới domain; `WouldApply` + exact-retry dự đoán là
    /// generic không domain (exact-retry đòi grant ack, grant
    /// tươi không ack thay bản ghi đã tiêu thụ); `WouldApply`
    /// tươi mới chuyển đổi grant thành bằng chứng xác thực lại
    /// (`into_configuration_evidence`, định danh trả kèm phải
    /// khớp `operation_id`) + fingerprint ý định app tính
    /// deterministic khác 0 ràng buộc siêu tập trục ý định
    /// (cấu hình đề xuất + space/chủ/thiết bị/operation + trục
    /// `Sensitive` họ/kind/đích/cặp nhạy cảm; một fingerprint
    /// duy nhất cho cả hai sổ) → đúng một lần composite domain.
    ///
    /// Kết cục domain: lỗi là restore nguyên trạng generic,
    /// token `WouldApply` drop không commit nên grant **không
    /// cháy** (dùng lại được bằng grant tươi cùng trục sau khi
    /// nguyên nhân chối hết, vd mở khóa); `Applied` tươi ghi
    /// journal hiệu ứng cấu hình đúng thứ tự hiệu ứng domain
    /// (thông báo/xóa cache chỉ journal fake, không dispatch/
    /// xóa cache thật; `InvalidatePendingInvite` chỉ hủy thật
    /// `invite_slot.cancel_current(owner, now)` cùng critical
    /// section khi tiền-kiểm ô là `Active` và kết cục phải
    /// exact `Cancelled`, ô vắng/trạng thái cuối ghi bản ghi
    /// journal no-op đã xử lý không gọi cancel,
    /// `Consumed { Pending }` tới được đuôi là bất nhất nội bộ
    /// poison vì đã abort tiền-kiểm), kiểm bất biến cuối,
    /// restore bundle + sổ tài khoản (`applied`), rồi
    /// `commit_applied` grant là bước fallible cuối trước tăng
    /// fence +1 — commit/restore/bất biến lệch sau mutation là
    /// poison slot space (kèm tombstone) + generic, không ack,
    /// không heal; `NoChange` tươi không audit/journal/hiệu
    /// ứng, vẫn ghi cả hai sổ trong domain + commit grant +
    /// fence +1; exact-retry `AlreadyApplied`/`NoChange` ack
    /// sau verify token, không ghi thêm audit/sổ/journal,
    /// không commit grant lần hai, fence giữ nguyên. Mọi lỗi
    /// nội bộ ở đây endpoint gộp một
    /// `space.configuration_not_available`, không phân biệt
    /// nguyên nhân, outcome không mang hiệu ứng/sequence/
    /// generation/`policy_version`.
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeSessionMismatch`],
    /// [`StoreError::NotFound`] khi slot space/sổ tài khoản
    /// vắng, [`StoreError::CasConflict`] cho mọi abort generic
    /// nội bộ (claim/tiền-kiểm/evidence/grant/domain — endpoint
    /// gộp tất cả một mã), [`StoreError::Poisoned`] khi
    /// slot/sổ poison hoặc bất nhất nội bộ sau mutation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn change_configuration_bound(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        grant: SensitiveActionGrant,
        expected_binding: ServerExpectedGrantBinding,
        restriction: AccountRestriction,
        now: UnixSeconds,
    ) -> Result<SpaceConfigurationChangeOutcome, StoreError> {
        let mut inner = self.lock()?;
        let _sessions = self.check_presenter_session(&inner, scope, now)?;
        let slot = inner
            .spaces
            .get_mut(&space_id)
            .ok_or(StoreError::NotFound)?;
        if matches!(slot.state, SpaceSlotState::Poisoned(_)) {
            return Err(StoreError::Poisoned);
        }
        let owner_id = slot.owner_id;
        let space_fence = slot.fence;
        let mut bundle = take_space_bundle(slot, space_id)?;

        // Claim chủ slot: lệch restore generic, không
        // poison/fence, sổ tài khoản/grant chưa bị chạm.
        if scope.account_id() != owner_id {
            restore_taken_space_bundle(&mut inner, space_id, bundle);
            return Err(StoreError::CasConflict);
        }
        // Phân loại ô lời mời tại `now` TRƯỚC grant prepare/
        // domain (và trước take sổ tài khoản): lần thử đang chờ
        // `Consumed { Pending }` chặn mọi lần gọi này — abort
        // restore bundle nguyên trạng, grant chưa prepare nên
        // không cháy, không ghi cấu hình/audit/hai sổ/journal,
        // lời mời giữ `Pending`; chủ phải `reject_join` riêng
        // trước. Chỉ `Active` ở đuôi mới hủy thật exact
        // `Cancelled`; vắng/trạng thái cuối là no-op đã xử lý.
        let invite_state_at_now = bundle
            .invite_slot
            .current()
            .map(|invite| invite.state_at(now));
        if matches!(
            invite_state_at_now,
            Some(InviteState::Consumed {
                outcome: JoinOutcome::Pending,
                ..
            })
        ) {
            restore_taken_space_bundle(&mut inner, space_id, bundle);
            return Err(StoreError::CasConflict);
        }
        // Sổ tài khoản chủ: vắng abort restore bundle cấm heal;
        // bản ghi hỏng poison sổ, bundle restore nguyên trạng.
        let Some(ledger_slot) = inner.ledgers.get_mut(&owner_id) else {
            restore_taken_space_bundle(&mut inner, space_id, bundle);
            return Err(StoreError::NotFound);
        };
        let ledger_fence = ledger_slot.fence;
        let mut ledger = match take_ledger(ledger_slot, owner_id) {
            Ok(ledger) => ledger,
            Err(error) => {
                restore_taken_space_bundle(&mut inner, space_id, bundle);
                return Err(error);
            }
        };

        // Dự đoán đường tươi/exact-retry từ thao tác cuối cấu
        // hình để tiền-kiểm đuôi + cổng grant ack; domain vẫn
        // là nguồn quyết định cuối (dự đoán lệch hình domain là
        // bất nhất nội bộ ở đuôi, không map lặng kết cục).
        let predicted_retry = bundle
            .config
            .last_operation()
            .is_some_and(|last| last.id == operation_id);
        let predicted_effects = if predicted_retry || proposed == bundle.config.config() {
            0
        } else if bundle.lifecycle.member().is_some() {
            1 + usize::from(bundle.config.config().cache_enabled() && !proposed.cache_enabled())
        } else {
            1
        };
        let mut next_fences = None;
        if !predicted_retry {
            let prevalidated = (|| {
                let next = (space_fence.checked_add(1)?, ledger_fence.checked_add(1)?);
                if bundle.space_configuration_effect_journal.len() + predicted_effects
                    > MAX_SPACE_CONFIGURATION_EFFECT_RECORDS
                {
                    return None;
                }
                if bundle
                    .space_configuration_effect_journal
                    .iter()
                    .any(|record| record.operation_id == operation_id)
                {
                    return None;
                }
                Some(next)
            })();
            let Some(next) = prevalidated else {
                restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                return Err(StoreError::CasConflict);
            };
            next_fences = Some(next);
        }
        // Snapshot suy trong bound từ bundle + scope +
        // restriction endpoint suy từ aggregate khóa/email;
        // caller không trình trục nào trong các trục này.
        let snapshot = SpaceConfigurationSnapshot {
            space_id,
            actor: owner_id,
            device_id: scope.device_id(),
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner_id,
            expected_member: bundle.lifecycle.member(),
            member_joined_at: bundle.config_member_joined_at,
            epoch: bundle.lifecycle.epoch(),
            policy_version: bundle.lifecycle.policy_version(),
            restriction,
        };
        let lifecycle_snapshot = LifecycleSnapshot {
            space_id,
            actor: owner_id,
            device_id: scope.device_id(),
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: bundle.config.config().member_permissions(),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner_id,
            expected_member: bundle.lifecycle.member(),
            epoch: bundle.lifecycle.epoch(),
            policy_version: bundle.lifecycle.policy_version(),
            restriction,
        };
        let Some(valid_until) = now
            .get()
            .checked_add(duovault_domain::cto_policy::AUTH_ASSERTION_WINDOW_SECS)
            .map(UnixSeconds::new)
        else {
            restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
            return Err(StoreError::CasConflict);
        };
        let Some(evidence) = bundle.lifecycle.authorize_configuration(
            &lifecycle_snapshot,
            bundle.config_member_joined_at,
            operation_id,
            proposed,
            now,
            valid_until,
            now,
        ) else {
            restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
            return Err(StoreError::CasConflict);
        };

        // Prepare grant đúng một lần, trước domain, trong cùng
        // critical section `inner` (khóa sổ grant là lá: prepare/
        // commit tự khóa sổ của nó, không đường ngược). Lệch
        // operation assertion/grant ép mismatch qua cờ thử lại
        // để token cháy đúng khuôn burn thay vì lách qua kỳ vọng
        // tự khớp.
        let operation_matches = grant.operation_id().as_uuid() == operation_id.as_uuid();
        let expected = ExpectedGrantUse {
            account_id: owner_id,
            device_id: Some(scope.device_id()),
            session_id: scope.session_id(),
            action: SensitiveAction::ChangeSpaceConfiguration { space: space_id },
            binding: expected_binding.binding(),
            pending_email_change_retry: if operation_matches {
                false
            } else {
                !grant.is_pending_email_change_retry()
            },
        };
        let prepared = match self.grant_ledger.prepare(&grant, expected, now) {
            Ok(prepared) => prepared,
            Err(_) => {
                restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                return Err(StoreError::CasConflict);
            }
        };
        let grant_ack = match prepared.kind() {
            PreparedGrantKind::BurnMismatch | PreparedGrantKind::BurnOutsideWindow => {
                // Cháy grant + generic, domain không chạy.
                let _ = self.grant_ledger.commit_burn(prepared);
                restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                return Err(StoreError::CasConflict);
            }
            PreparedGrantKind::AlreadyConsumed { ack_candidate } => {
                if !ack_candidate || !predicted_retry {
                    restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                    return Err(StoreError::CasConflict);
                }
                if self.grant_ledger.verify_prepared(&prepared).is_err() {
                    restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                    return Err(StoreError::CasConflict);
                }
                true
            }
            PreparedGrantKind::WouldApply => {
                if predicted_retry {
                    restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                    return Err(StoreError::CasConflict);
                }
                false
            }
        };

        // Bằng chứng xác thực lại mint trong bound bằng chuyển
        // đổi tiêu hao grant; định danh trả kèm phải khớp
        // operation assertion (lệch là bất nhất nội bộ, token
        // drop không commit).
        let (evidence_operation_id, reauthentication) =
            match grant.into_configuration_evidence(space_id, proposed, now) {
                Ok(pair) => pair,
                Err(_) => {
                    restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                    return Err(StoreError::CasConflict);
                }
            };
        if evidence_operation_id != operation_id {
            restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
            return Err(StoreError::CasConflict);
        }
        let fingerprint = Self::space_configuration_intent_fingerprint(
            space_id,
            owner_id,
            scope.device_id(),
            operation_id,
            proposed,
        );
        let domain_result = bundle
            .config
            .change_configuration_with_lifecycle_audit_and_ledgers(
                &mut bundle.lifecycle,
                &mut bundle.audit_log,
                &mut bundle.space_operation_ledger,
                &mut ledger,
                operation_id,
                &snapshot,
                evidence,
                reauthentication,
                proposed,
                fingerprint,
                now,
            );
        let domain_outcome = match domain_result {
            Ok(outcome) => outcome,
            Err(_) => {
                // Domain chối: token drop, grant không cháy.
                restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                return Err(StoreError::CasConflict);
            }
        };

        match domain_outcome {
            SpaceConfigAuditedChangeOutcome::Applied { effects, .. } => {
                if grant_ack {
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, owner_id, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                }
                // Đuôi hiệu ứng infallible theo tiền-kiểm: journal
                // đúng thứ tự domain, hủy lời mời thật cùng khóa.
                let member = bundle.lifecycle.member();
                let mut tail_ok = effects.len() == predicted_effects;
                for effect in effects {
                    match effect {
                        SpaceConfigEffect::NotifyMemberBeforeNextView => match member {
                            Some(member) => bundle.space_configuration_effect_journal.push(
                                SpaceConfigurationEffectRecord {
                                    operation_id,
                                    kind: SpaceConfigurationEffectKind::NotifyMemberBeforeNextView,
                                    target_account: Some(member),
                                    occurred_at: now,
                                },
                            ),
                            None => tail_ok = false,
                        },
                        SpaceConfigEffect::ClearMemberCacheOnNextConnect => {
                            match member {
                                Some(member) => bundle
                                    .space_configuration_effect_journal
                                    .push(SpaceConfigurationEffectRecord {
                                    operation_id,
                                    kind:
                                        SpaceConfigurationEffectKind::ClearMemberCacheOnNextConnect,
                                    target_account: Some(member),
                                    occurred_at: now,
                                }),
                                None => tail_ok = false,
                            }
                        }
                        SpaceConfigEffect::InvalidatePendingInvite => {
                            // Hủy thật chỉ khi tiền-kiểm `Active`
                            // và đuôi phải exact `Cancelled`:
                            // `Ok(Already*)`/lỗi đều là bất nhất
                            // nội bộ fail-closed (poison ở dưới),
                            // cấm chỉ kiểm `is_err` — `AlreadyConsumed`
                            // từng để lần thử `Pending` sống qua
                            // đổi cấu hình. Vắng/trạng thái cuối:
                            // effect đã xử lý no-op, ghi bản ghi
                            // journal theo hình đóng "(nếu có)",
                            // không gọi cancel, bản ghi không
                            // chứng minh đã hủy lời mời nào.
                            // `Consumed { Pending }` tới đây là
                            // bất nhất (đã abort tiền-kiểm).
                            match invite_state_at_now {
                                Some(InviteState::Active) => {
                                    if bundle.invite_slot.cancel_current(owner_id, now)
                                        != Ok(CancelOutcome::Cancelled)
                                    {
                                        tail_ok = false;
                                    } else {
                                        bundle.space_configuration_effect_journal.push(
                                            SpaceConfigurationEffectRecord {
                                                operation_id,
                                                kind: SpaceConfigurationEffectKind::InvalidatePendingInvite,
                                                target_account: None,
                                                occurred_at: now,
                                            },
                                        );
                                    }
                                }
                                Some(InviteState::Consumed {
                                    outcome: JoinOutcome::Pending,
                                    ..
                                }) => {
                                    tail_ok = false;
                                }
                                Some(_) | None => {
                                    bundle
                                        .space_configuration_effect_journal
                                        .push(SpaceConfigurationEffectRecord {
                                        operation_id,
                                        kind: SpaceConfigurationEffectKind::InvalidatePendingInvite,
                                        target_account: None,
                                        occurred_at: now,
                                    });
                                }
                            }
                        }
                        SpaceConfigEffect::RecordAudit { .. }
                        | SpaceConfigEffect::AdvanceSpacePolicyVersion { .. } => {
                            tail_ok = false;
                        }
                    }
                }
                if !tail_ok
                    || bundle.space_configuration_effect_journal.len()
                        > MAX_SPACE_CONFIGURATION_EFFECT_RECORDS
                    || !space_bundle_invariant_holds(&bundle, space_id, owner_id)
                {
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, owner_id, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                }
                let poison_facts = SpacePoisonFacts::from_bundle(&bundle);
                restore_taken_space_bundle(&mut inner, space_id, bundle);
                let ledger_slot = inner
                    .ledgers
                    .get_mut(&owner_id)
                    .expect("owner ledger slot present");
                if restore_ledger(ledger_slot, &ledger, true).is_err() {
                    poison_space_slot(
                        inner.spaces.get_mut(&space_id).expect("space slot present"),
                        poison_facts,
                    );
                    return Err(StoreError::Poisoned);
                }
                if self.grant_ledger.commit_applied(prepared).is_err() {
                    poison_space_slot(
                        inner.spaces.get_mut(&space_id).expect("space slot present"),
                        poison_facts,
                    );
                    inner
                        .ledgers
                        .get_mut(&owner_id)
                        .expect("owner ledger slot present")
                        .state = LedgerSlotState::Poisoned;
                    return Err(StoreError::Poisoned);
                }
                let (next_space_fence, next_ledger_fence) =
                    next_fences.expect("fresh fences prevalidated");
                inner
                    .spaces
                    .get_mut(&space_id)
                    .expect("space slot present")
                    .fence = next_space_fence;
                inner
                    .ledgers
                    .get_mut(&owner_id)
                    .expect("owner ledger slot present")
                    .fence = next_ledger_fence;
                Ok(SpaceConfigurationChangeOutcome::Applied)
            }
            SpaceConfigAuditedChangeOutcome::NoChange { .. } => {
                if grant_ack {
                    // Exact-retry NoChange ack: không ghi thêm,
                    // không commit grant lần hai, fence nguyên.
                    restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                    return Ok(SpaceConfigurationChangeOutcome::NoChange);
                }
                if !space_bundle_invariant_holds(&bundle, space_id, owner_id) {
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, owner_id, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                }
                let poison_facts = SpacePoisonFacts::from_bundle(&bundle);
                restore_taken_space_bundle(&mut inner, space_id, bundle);
                let ledger_slot = inner
                    .ledgers
                    .get_mut(&owner_id)
                    .expect("owner ledger slot present");
                if restore_ledger(ledger_slot, &ledger, true).is_err() {
                    poison_space_slot(
                        inner.spaces.get_mut(&space_id).expect("space slot present"),
                        poison_facts,
                    );
                    return Err(StoreError::Poisoned);
                }
                if self.grant_ledger.commit_applied(prepared).is_err() {
                    poison_space_slot(
                        inner.spaces.get_mut(&space_id).expect("space slot present"),
                        poison_facts,
                    );
                    inner
                        .ledgers
                        .get_mut(&owner_id)
                        .expect("owner ledger slot present")
                        .state = LedgerSlotState::Poisoned;
                    return Err(StoreError::Poisoned);
                }
                let (next_space_fence, next_ledger_fence) =
                    next_fences.expect("fresh fences prevalidated");
                inner
                    .spaces
                    .get_mut(&space_id)
                    .expect("space slot present")
                    .fence = next_space_fence;
                inner
                    .ledgers
                    .get_mut(&owner_id)
                    .expect("owner ledger slot present")
                    .fence = next_ledger_fence;
                Ok(SpaceConfigurationChangeOutcome::NoChange)
            }
            SpaceConfigAuditedChangeOutcome::AlreadyApplied { .. } => {
                if !grant_ack {
                    poison_space_and_restore_ledger(
                        &mut inner, space_id, &bundle, owner_id, &ledger,
                    )?;
                    return Err(StoreError::Poisoned);
                }
                restore_space_and_ledger(&mut inner, space_id, bundle, owner_id, &ledger)?;
                Ok(SpaceConfigurationChangeOutcome::AlreadyApplied)
            }
        }
    }

    /// Fingerprint ý định đổi cấu hình phía app: deterministic,
    /// khác 0, một fingerprint duy nhất dùng chung cả hai sổ
    /// khử trùng lặp, ràng buộc siêu tập trục ý định của cả hai
    /// sổ (cấu hình đề xuất mọi trường + space/chủ/thiết bị/
    /// operation + họ `SpaceConfig`/`Sensitive`, kind
    /// `Change`/`ChangeSpaceConfiguration`, đích space, cặp
    /// nhạy cảm `ChangeSpaceConfiguration { space }`). Domain
    /// không băm/chọn thuật toán: trộn FNV-1a 64 bốn hạt ở đây
    /// là fingerprint mờ của fake, **không khóa crypto** —
    /// va chạm có chủ đích và chuẩn hóa digest thật là residual
    /// kỷ luật call-site/G2 (doc endpoint/module), cấm coi
    /// fingerprint này là bằng chứng mật mã của cấu hình đề
    /// xuất.
    fn space_configuration_intent_fingerprint(
        space_id: SpaceId,
        owner_id: AccountId,
        device_id: DeviceId,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
    ) -> OperationIntentFingerprint {
        use duovault_domain::lease::{AccessMode, CoOnlineRequirement};
        use duovault_domain::lifecycle::ExpiryBehavior;
        use duovault_domain::space_config::{ExpiryStart, UnknownDevicePolicy};

        let mut axes: Vec<u8> = Vec::new();
        axes.extend_from_slice(b"duetvault:space-configuration-change:v1");
        axes.extend_from_slice(b":family=SpaceConfig+Sensitive");
        axes.extend_from_slice(b":kind=Change+ChangeSpaceConfiguration");
        axes.extend_from_slice(b":target=Space");
        axes.extend_from_slice(b":sensitive=ChangeSpaceConfiguration");
        axes.extend_from_slice(space_id.as_uuid().as_bytes());
        axes.extend_from_slice(owner_id.as_uuid().as_bytes());
        axes.extend_from_slice(device_id.as_uuid().as_bytes());
        axes.extend_from_slice(operation_id.as_uuid().as_bytes());
        let permissions = proposed.member_permissions();
        axes.extend_from_slice(&[
            u8::from(permissions.can_view),
            u8::from(permissions.can_add),
            u8::from(permissions.can_delete_own_items),
            u8::from(permissions.can_delete_space),
        ]);
        axes.push(match proposed.access_mode() {
            AccessMode::Free => 0,
            AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline) => 1,
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace) => 2,
            AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession) => 3,
            AccessMode::TimeLimited => 4,
        });
        match proposed.expiry() {
            None => axes.push(0),
            Some(expiry) => {
                axes.push(1);
                axes.extend_from_slice(&expiry.duration_secs().to_le_bytes());
                axes.push(match expiry.start() {
                    ExpiryStart::FromJoin => 0,
                    ExpiryStart::FromCreation => 1,
                });
                axes.push(match expiry.behavior() {
                    ExpiryBehavior::CeaseAccess => 0,
                    ExpiryBehavior::DeleteSpace => 1,
                });
            }
        }
        axes.extend_from_slice(&[
            u8::from(proposed.watermark_enabled()),
            u8::from(proposed.cache_enabled()),
            match proposed.unknown_device_policy() {
                UnknownDevicePolicy::Block => 0,
                UnknownDevicePolicy::WarnAndAllow => 1,
            },
        ]);
        let mut bytes = [0_u8; 32];
        for (index, chunk) in bytes.chunks_exact_mut(8).enumerate() {
            let mut hash =
                0xcbf2_9ce4_8422_2325_u64 ^ (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            for byte in &axes {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            chunk.copy_from_slice(&hash.to_le_bytes());
        }
        if bytes == [0; 32] {
            bytes[31] = 1;
        }
        OperationIntentFingerprint::from_bytes(bytes)
    }

    /// Tiêu hao lời mời hiện tại bằng CAS trên fence — **chỉ còn
    /// trong build test** để test cũ trong crate giữ nguyên thứ tự
    /// precedence CAS → take; không phải đường production (đường
    /// production duy nhất là
    /// [`InMemoryDevStore::consume_invite_bound`] bind exact
    /// invite, không `expected_generation`).
    ///
    /// # Errors
    ///
    /// [`StoreError::ScopeSessionMismatch`], [`StoreError::NotFound`],
    /// [`StoreError::CasConflict`], [`StoreError::Invite`],
    /// [`StoreError::Poisoned`].
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn consume_invite(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        expected_generation: u64,
        attempt: JoinAttemptId,
        eligibility: JoinEligibility,
        context: SpaceJoinContext,
        now: UnixSeconds,
    ) -> Result<(u64, ConsumeOutcome), StoreError> {
        self.consume_invite_inner(
            scope,
            space_id,
            Some(expected_generation),
            None,
            attempt,
            eligibility,
            context,
            now,
        )
    }

    /// Lõi consume dùng chung cho đường bound production
    /// (`expected_invite_id` có, `expected_generation` không) và
    /// wrapper CAS chỉ-test (`expected_generation` có,
    /// `expected_invite_id` không): đúng một trong hai hàng rào
    /// được trình, tổ hợp còn lại fail-closed
    /// [`StoreError::CasConflict`] trước mọi kiểm khác (không
    /// caller nào trong crate dựng tổ hợp đó). Thứ tự từng đường
    /// ở doc hai wrapper; phần chung sau take: domain
    /// `consume_current`, restore vô điều kiện, fence chỉ tăng
    /// khi `Consumed`.
    #[allow(clippy::too_many_arguments)]
    fn consume_invite_inner(
        &self,
        scope: &AuthenticatedScope,
        space_id: SpaceId,
        expected_generation: Option<u64>,
        expected_invite_id: Option<InviteId>,
        attempt: JoinAttemptId,
        eligibility: JoinEligibility,
        context: SpaceJoinContext,
        now: UnixSeconds,
    ) -> Result<(u64, ConsumeOutcome), StoreError> {
        if expected_generation.is_some() == expected_invite_id.is_some() {
            return Err(StoreError::CasConflict);
        }
        let mut inner = self.lock()?;
        let _sessions = self.check_presenter_session(&inner, scope, now)?;
        let slot = inner
            .spaces
            .get_mut(&space_id)
            .ok_or(StoreError::NotFound)?;
        let (next_fence, mut bundle) = match (expected_generation, expected_invite_id) {
            (None, Some(expected_invite_id)) => {
                // Đường bound: poison trước take, bound exact-id
                // trước checked_add (doc consume_invite_bound).
                if matches!(slot.state, SpaceSlotState::Poisoned(_)) {
                    return Err(StoreError::Poisoned);
                }
                let bundle = take_space_bundle(slot, space_id)?;
                if bundle.invite_slot.current().map(|invite| invite.id())
                    != Some(expected_invite_id)
                {
                    restore_space_bundle(slot, bundle);
                    return Err(StoreError::CasConflict);
                }
                let Some(next_fence) = slot.fence.checked_add(1) else {
                    // Tràn fence sau bound khớp: poison ô kèm
                    // tombstone trích từ bundle, domain không được
                    // gọi (như cas_next_fence_space).
                    poison_space_slot(slot, SpacePoisonFacts::from_bundle(&bundle));
                    return Err(StoreError::Poisoned);
                };
                (next_fence, bundle)
            }
            (Some(expected_generation), None) => {
                // Đường CAS chỉ-test: precedence cũ CAS → take.
                let next_fence = cas_next_fence_space(slot, expected_generation)?;
                let bundle = take_space_bundle(slot, space_id)?;
                (next_fence, bundle)
            }
            _ => return Err(StoreError::CasConflict),
        };
        let result = bundle.invite_slot.consume_current(
            scope.account_id(),
            attempt,
            eligibility,
            context,
            now,
        );
        restore_space_bundle(slot, bundle);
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

impl InMemoryDevStore {
    /// Khóa sổ phiên dùng chung và kiểm phiên presenter, trả
    /// guard để caller giữ suốt thao tác (thu hồi phía bundle
    /// không chen giữa kiểm và domain/swap). Cổng tồn tại slot
    /// do caller kiểm trước khi gọi (thứ tự chống oracle).
    fn check_slot_session(
        &self,
        scope: &AuthenticatedScope,
        now: UnixSeconds,
    ) -> Result<crate::session_registry::SessionLedgerGuard<'_>, StoreError> {
        let sessions = self.sessions.lock().map_err(|_| StoreError::Poisoned)?;
        if sessions.check(
            scope.account_id(),
            scope.session_id(),
            scope.device_id(),
            now,
        ) {
            Ok(sessions)
        } else {
            Err(StoreError::ScopeSessionMismatch)
        }
    }

    /// Kiểm phiên presenter cho thao tác lời mời: presenter chưa
    /// có slot sổ (chưa genesis) và phiên chết đều là
    /// [`StoreError::ScopeSessionMismatch`] giống hệt nhau (không
    /// oracle tài khoản có tồn tại hay không); cổng slot kiểm
    /// trước khi khóa sổ nên tài khoản chỉ genesis phía bundle
    /// không qua được thao tác lời mời. Sổ của chủ space không
    /// được kiểm ở đây; chỉ presenter của thao tác.
    fn check_presenter_session(
        &self,
        inner: &Inner,
        scope: &AuthenticatedScope,
        now: UnixSeconds,
    ) -> Result<crate::session_registry::SessionLedgerGuard<'_>, StoreError> {
        if !inner.ledgers.contains_key(&scope.account_id()) {
            return Err(StoreError::ScopeSessionMismatch);
        }
        self.check_slot_session(scope, now)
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
    let record = slot.state.take_value()?;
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

/// Kiểm CAS + `checked_add` fence slot sổ trước khi gọi domain.
/// Thứ tự: đã poison, lệch fence, rồi tràn fence (poison slot,
/// domain không được gọi). Slot space dùng `cas_next_fence_space`
/// riêng vì poison của nó phải giữ tombstone scan-facts. Chỉ
/// caller `cfg(test)` (ghi sổ trần) dùng bản slot sổ này.
#[cfg(test)]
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

/// Kiểm CAS + `checked_add` fence slot space trước khi take bundle
/// (phát hành lời mời + wrapper consume CAS chỉ-test). Thứ tự như
/// `cas_next_fence`: đã poison, lệch fence, rồi tràn fence — tràn
/// thì poison qua helper duy nhất kèm tombstone trích từ bundle
/// còn trong slot, hoặc khai `Unknown` tường minh nếu slot đang
/// `Active(None)` ngoài critical section (không bundle để trích),
/// domain không được gọi.
fn cas_next_fence_space(slot: &mut SpaceSlot, expected_generation: u64) -> Result<u64, StoreError> {
    if matches!(slot.state, SpaceSlotState::Poisoned(_)) {
        return Err(StoreError::Poisoned);
    }
    if slot.fence != expected_generation {
        return Err(StoreError::CasConflict);
    }
    match slot.fence.checked_add(1) {
        Some(next) => Ok(next),
        None => {
            let facts = match &slot.state {
                SpaceSlotState::Active(Some(bundle)) => SpacePoisonFacts::from_bundle(bundle),
                SpaceSlotState::Active(None) => SpacePoisonFacts::unknown(),
                // Không tới được (đã trả Poisoned ở trên); helper
                // giữ nguyên tombstone đầu tiên nên facts này
                // không bao giờ ghi đè được.
                SpaceSlotState::Poisoned(_) => SpacePoisonFacts::unknown(),
            };
            poison_space_slot(slot, facts);
            Err(StoreError::Poisoned)
        }
    }
}

/// Bất biến chéo của bundle so với khóa `space_id` + `owner_id`
/// giữ tách trong slot: sáu aggregate cùng space; chủ vòng
/// đời/cấu hình/ô lời mời (kèm lời mời hiện tại nếu có) bằng chủ
/// kỳ vọng; thành viên vòng đời bằng thành viên hiện tại của
/// membership; `config_member_joined_at` bằng `joined_at` của
/// thành viên hiện tại; journal hiệu ứng tham gia fake gồm các
/// nhóm bốn bản ghi trọn vẹn trong trần nội bộ, từng nhóm đúng
/// thứ tự/loại hiệu ứng, cùng thao tác vòng đời/mốc xảy ra trong
/// nhóm, đích `NotifyOwner` khớp chủ, đích `NotifyMember` chỉ
/// kiểm khác chủ (không đối chiếu thành viên của nhóm vì nhóm
/// cũ không lưu trục đó; audit/hủy lời mời không đích), và
/// `lifecycle_operation_id` duy nhất giữa các nhóm. Journal
/// không buộc thành viên hiện tại
/// phải có nhóm journal (seed/genesis rỗng, thành viên đã rời
/// vẫn giữ nhóm cũ); journal hiệu ứng đổi cấu hình fake gồm
/// các nhóm liên tiếp cùng `operation_id` trong trần nội bộ
/// riêng, từng nhóm đúng một trong ba hình đóng
/// (`[Notify]`, `[Notify, Clear]`, `[Invalidate]`) cùng mốc
/// xảy ra, đích thông báo/xóa cache chỉ kiểm khác chủ (nhóm
/// cũ không lưu trục thành viên của nó; hủy lời mời không
/// đích — nhóm `[Invalidate]` có thể là effect no-op đã xử
/// lý khi ô vắng/trạng thái cuối, không chứng minh đã hủy
/// lời mời cụ thể, doc kiểu journal), và `operation_id` duy
/// nhất giữa các nhóm. Bất biến **không** kiểm thứ tự thời
/// gian (`occurred_at`) giữa các nhóm của cả hai journal
/// (chỉ cùng mốc trong nhóm tham gia và trong cặp
/// `[Notify, Clear]`), cũng không đối chiếu mốc nhóm cũ với
/// `joined_at`/mốc đổi cấu hình tương ứng: nhóm đảo thứ tự
/// thời gian nhưng đúng hình/đích/duy nhất vẫn qua bất biến,
/// nên journal không phải dòng thời gian đã kiểm chứng. Kiểm
/// ở **mỗi lần take** của mọi thao tác chạm bundle; lệch là
/// poison slot (không tự sửa/heal).
fn space_bundle_invariant_holds(
    bundle: &SpaceBundle,
    space_id: SpaceId,
    owner_id: AccountId,
) -> bool {
    let current = bundle.membership.current_member();
    let journal = &bundle.join_effect_journal;
    let journal_holds = journal.len().is_multiple_of(4)
        && journal.len() <= MAX_JOIN_EFFECT_RECORDS
        && journal.chunks_exact(4).enumerate().all(|(index, group)| {
            journal.chunks_exact(4).take(index).all(|previous| {
                previous[0].lifecycle_operation_id != group[0].lifecycle_operation_id
            })
        })
        && journal.chunks_exact(4).all(|group| {
            let kinds = [
                JoinEffectKind::AuditMemberJoined,
                JoinEffectKind::NotifyOwner,
                JoinEffectKind::NotifyMember,
                JoinEffectKind::CancelInvites,
            ];
            group
                .iter()
                .zip(kinds)
                .all(|(record, kind)| record.kind == kind)
                && group.iter().all(|record| {
                    record.lifecycle_operation_id == group[0].lifecycle_operation_id
                        && record.occurred_at == group[0].occurred_at
                })
                && group[0].target_account.is_none()
                && group[1].target_account == Some(owner_id)
                && group[2]
                    .target_account
                    .is_some_and(|member| member != owner_id)
                && group[3].target_account.is_none()
        });
    let config_journal = &bundle.space_configuration_effect_journal;
    let config_journal_holds = config_journal.len() <= MAX_SPACE_CONFIGURATION_EFFECT_RECORDS && {
        // Nhóm liên tiếp cùng operation_id: hình đóng duy
        // nhất của một lần đổi thật tươi (doc kiểu journal).
        let mut index = 0;
        let mut seen: Vec<SpaceConfigOperationId> = Vec::new();
        let mut holds = true;
        while index < config_journal.len() {
            let first = config_journal[index];
            if seen.contains(&first.operation_id) {
                holds = false;
                break;
            }
            seen.push(first.operation_id);
            let group_len = match first.kind {
                SpaceConfigurationEffectKind::InvalidatePendingInvite => {
                    if first.target_account.is_some() {
                        holds = false;
                        break;
                    }
                    1
                }
                SpaceConfigurationEffectKind::NotifyMemberBeforeNextView => {
                    if first.target_account.is_none_or(|member| member == owner_id) {
                        holds = false;
                        break;
                    }
                    match config_journal.get(index + 1) {
                        Some(second)
                            if second.operation_id == first.operation_id
                                && second.kind
                                    == SpaceConfigurationEffectKind::ClearMemberCacheOnNextConnect
                                && second.target_account == first.target_account
                                && second.occurred_at == first.occurred_at =>
                        {
                            2
                        }
                        Some(second) if second.operation_id == first.operation_id => {
                            holds = false;
                            break;
                        }
                        _ => 1,
                    }
                }
                SpaceConfigurationEffectKind::ClearMemberCacheOnNextConnect => {
                    holds = false;
                    break;
                }
            };
            index += group_len;
        }
        holds
    };
    bundle.lifecycle.space_id() == space_id
        && bundle.membership.space_id() == space_id
        && bundle.config.space_id() == space_id
        && bundle.invite_slot.space_id() == space_id
        && bundle.audit_log.space_id() == space_id
        && bundle.space_operation_ledger.space_id() == space_id
        && bundle.lifecycle.owner() == owner_id
        && bundle.config.owner() == owner_id
        && bundle.invite_slot.owner_id() == owner_id
        && bundle
            .invite_slot
            .current()
            .is_none_or(|invite| invite.space_id() == space_id && invite.owner_id() == owner_id)
        && bundle.lifecycle.member() == current.map(|member| member.account)
        && bundle.config_member_joined_at == current.map(|member| member.joined_at)
        && journal_holds
        && config_journal_holds
}

/// Lấy bundle ra khỏi slot và đối chiếu bất biến chéo với khóa
/// `space_id` + `owner_id` giữ tách trong slot. `Active(None)`
/// ngoài critical section là vi phạm toàn vẹn không còn bundle để
/// trích facts: poison slot vĩnh viễn với tombstone `Unknown`
/// tường minh (join mới bị chặn toàn cục). Bất biến lệch cũng
/// poison vĩnh viễn nhưng kèm tombstone trích từ chính bundle lệch
/// đó (fact chưa kiểm chứng, residual doc module). Không gọi
/// domain ở cả hai đường.
fn take_space_bundle(slot: &mut SpaceSlot, space_id: SpaceId) -> Result<SpaceBundle, StoreError> {
    let Some(bundle) = slot.state.take_value()? else {
        // Active(None) ngoài critical section là vi phạm bất biến,
        // không bundle để trích facts.
        poison_space_slot(slot, SpacePoisonFacts::unknown());
        return Err(StoreError::Poisoned);
    };
    if !space_bundle_invariant_holds(&bundle, space_id, slot.owner_id) {
        poison_space_slot(slot, SpacePoisonFacts::from_bundle(&bundle));
        return Err(StoreError::Poisoned);
    }
    Ok(bundle)
}

/// Đặt bundle trở lại slot vô điều kiện sau thao tác domain (kể
/// cả khi domain lỗi), trước khi caller xét kết quả/fence. Đường
/// poison tường minh không gọi hàm này: slot giữ tombstone poison.
fn restore_space_bundle(slot: &mut SpaceSlot, bundle: SpaceBundle) {
    slot.state = SpaceSlotState::Active(Some(Box::new(bundle)));
}

/// Đặt bundle đã take trở lại slot của nó trong `inner` (slot
/// chắc chắn còn vì đang giữ khóa và không đường nào xóa slot
/// trong critical section).
fn restore_taken_space_bundle(inner: &mut Inner, space_id: SpaceId, bundle: SpaceBundle) {
    restore_space_bundle(
        inner.spaces.get_mut(&space_id).expect("space slot present"),
        bundle,
    );
}

/// Restore bundle + sổ ứng viên nguyên trạng sau abort của
/// composite (sổ không ghi nên `applied` là `false`); restore sổ
/// lệch bất biến generation là poison sổ và trả lỗi đó, bundle
/// đã restore trước.
fn restore_space_and_ledger(
    inner: &mut Inner,
    space_id: SpaceId,
    bundle: SpaceBundle,
    candidate: AccountId,
    ledger: &AccountOperationLedger,
) -> Result<(), StoreError> {
    restore_taken_space_bundle(inner, space_id, bundle);
    let ledger_slot = inner
        .ledgers
        .get_mut(&candidate)
        .expect("candidate ledger slot present");
    restore_ledger(ledger_slot, ledger, false)
}

/// Poison slot space kèm tombstone trích từ `bundle` tại trạng
/// thái hiện tại của nó (bundle đã take bị hủy ở caller; đã mutate
/// thì facts phản ánh trạng thái đã mutate) và restore sổ ứng
/// viên nguyên trạng: đường bất nhất nội bộ của composite sau
/// khi membership đã mutate hoặc ack không có căn cứ sổ.
fn poison_space_and_restore_ledger(
    inner: &mut Inner,
    space_id: SpaceId,
    bundle: &SpaceBundle,
    candidate: AccountId,
    ledger: &AccountOperationLedger,
) -> Result<(), StoreError> {
    poison_space_slot(
        inner.spaces.get_mut(&space_id).expect("space slot present"),
        SpacePoisonFacts::from_bundle(bundle),
    );
    let ledger_slot = inner
        .ledgers
        .get_mut(&candidate)
        .expect("candidate ledger slot present");
    restore_ledger(ledger_slot, ledger, false)
}

/// UUID thao tác nguồn của một entry audit, mọi biến thể nguồn:
/// pre-validate/exact-retry đối chiếu danh tính theo UUID trần
/// này (một UUID không tái dùng giữa các biến thể nguồn/loại
/// thao tác sổ audit), không nới visibility mint/plan của
/// domain ra app — chỉ đọc bản ghi qua `to_record()` hiện hữu.
fn audit_source_uuid(source: SpaceAuditSource) -> Uuid {
    match source {
        SpaceAuditSource::Lifecycle(id) => id.as_uuid(),
        SpaceAuditSource::Item(id) => id.as_uuid(),
        SpaceAuditSource::Upload(id) => id.as_uuid(),
        SpaceAuditSource::Config(id) => id.as_uuid(),
        SpaceAuditSource::Migration(id) => id.as_uuid(),
    }
}

/// UUID của fingerprint thao tác cuối sổ audit, mọi loại
/// (append/purge/close): trùng UUID với thao tác đang xét là
/// cùng một danh tính thao tác, bất kỳ kind/nguồn nào.
fn audit_fingerprint_uuid(fingerprint: &SpaceAuditOperationFingerprint) -> Uuid {
    match fingerprint {
        SpaceAuditOperationFingerprint::Append { source, .. } => audit_source_uuid(*source),
        SpaceAuditOperationFingerprint::Purge { operation_id, .. } => operation_id.as_uuid(),
        SpaceAuditOperationFingerprint::Close { source, .. } => source.as_uuid(),
    }
}

/// Trục thuần của pre-validate đích audit (tách khỏi bundle
/// để pin pha `Deleted`/tràn sequence/`generation` ở tầng app
/// mà không cần dựng sổ `Deleted`/cực trị qua seam — app
/// không mint được khẳng định đóng sổ của domain và bản ghi
/// cực trị bất khả thi ở rehydrate domain): pha `Open`, còn
/// chỗ theo dõi dưới trần policy (kèm trần CTO của
/// `plan_append` domain), `last_sequence >= 1`, sequence/
/// `generation` `checked_add` khả thi, `now` không lùi so với
/// mốc tạo/mốc sự kiện cuối, không trùng UUID thao tác.
#[allow(clippy::too_many_arguments)]
fn audit_destination_axes_prevalidated(
    phase: SpaceAuditLogPhase,
    tracked_count: u64,
    max_tracked_entries: u64,
    last_sequence: u64,
    generation: u64,
    now: UnixSeconds,
    created_at: UnixSeconds,
    last_occurred_at: Option<UnixSeconds>,
    uuid_collision: bool,
) -> bool {
    phase == SpaceAuditLogPhase::Open
        && tracked_count < max_tracked_entries
        && max_tracked_entries <= duovault_domain::cto_policy::SPACE_AUDIT_MAX_ENTRIES
        && last_sequence >= 1
        && last_sequence.checked_add(1).is_some()
        && generation.checked_add(1).is_some()
        && now >= created_at
        && last_occurred_at.is_none_or(|last| now >= last)
        && !uuid_collision
}

/// Trục tràn của quan sát vòng đời tham gia (`plan` domain
/// tăng `generation` + `policy_version` checked): tiền kiểm
/// tại pre-validate để tràn là abort generic nguyên trạng
/// thay vì lỗi composite sau mutation membership/`Accepted`
/// (poison) hay tràn `policy_version + 1` phía app.
fn lifecycle_join_axes_prevalidated(generation: u64, policy_version: u64) -> bool {
    generation.checked_add(1).is_some() && policy_version.checked_add(1).is_some()
}

/// Pre-validate đích audit của lần tham gia tươi trước mọi
/// mutation (đường `Pending` + sổ ứng viên `Unseen` của
/// `complete_join_bound`): các trục thuần ở
/// [`audit_destination_axes_prevalidated`] (đọc qua
/// `to_record()`), và không entry còn theo dõi nào cũng
/// không fingerprint thao tác cuối nào mang UUID
/// `lifecycle_operation_id` (bất kỳ kind/nguồn — dùng lại
/// qua depart/rejoin bị chặn tại đây kể cả khi journal fake
/// đã bị xóa, hàng rào audit độc lập với hàng rào journal/
/// thao tác cuối vòng đời, **chừng nào entry còn theo dõi
/// hoặc fingerprint cuối còn mang UUID đó**; residual: entry
/// đã purge, fingerprint cuối đã bị thao tác khác ghi đè và
/// journal cũng mất thì dùng lại UUID không còn dấu vết để
/// chặn — dedup bền phía space, vd sổ thao tác phía space
/// ghi mục `MemberJoined`, là việc của wiring thật). Lệch
/// bất kỳ trục nào là `false`: caller abort restore generic
/// nguyên trạng, lời mời giữ `Pending`, không partial,
/// không poison, không tự purge/nới trần khi đầy.
/// Exact-retry không qua kiểm này.
fn audit_destination_prevalidated(
    bundle: &SpaceBundle,
    lifecycle_operation_id: LifecycleOperationId,
    now: UnixSeconds,
) -> bool {
    let audit_log = &bundle.audit_log;
    let record = audit_log.to_record();
    let uuid_collision = record
        .entries()
        .iter()
        .any(|entry| audit_source_uuid(entry.source) == lifecycle_operation_id.as_uuid())
        || record.last_operation().is_some_and(|fingerprint| {
            audit_fingerprint_uuid(fingerprint) == lifecycle_operation_id.as_uuid()
        });
    audit_destination_axes_prevalidated(
        audit_log.phase(),
        audit_log.tracked_count(),
        audit_log.policy().max_tracked_entries,
        audit_log.last_sequence(),
        audit_log.generation(),
        now,
        record.created_at(),
        record.last_occurred_at(),
        uuid_collision,
    )
}

/// Đối chiếu danh tính audit của lần tham gia đã ghi ở
/// exact-retry, kiểu `check_audit_identity` của composite cấu
/// hình: entry còn theo dõi mang UUID `lifecycle_operation_id`
/// phải đúng một và exact mọi trục (nguồn
/// `Lifecycle(lifecycle_operation_id)`, kind
/// `Lifecycle(MemberJoined)`, actor ứng viên,
/// `occurred_at = joined_at`, không item/deadline); vắng entry
/// (đã purge) vẫn đạt. Fingerprint thao tác cuối trùng UUID
/// phải là append exact cùng các trục đó (sequence khớp entry
/// còn theo dõi khi cả hai còn); fingerprint purge/close trùng
/// UUID là lệch. Lệch là `false`: caller abort không ack
/// nguyên trạng, không heal/append bù. Thuần đọc qua
/// `to_record()`, không bị chặn bởi đầy trần/đồng hồ/pha đích
/// nên exact-retry khi audit đầy vẫn ack.
fn audit_identity_exact_for_joined(
    bundle: &SpaceBundle,
    lifecycle_operation_id: LifecycleOperationId,
    candidate: AccountId,
    joined_at: UnixSeconds,
) -> bool {
    let record = bundle.audit_log.to_record();
    let exact_axes = |source: SpaceAuditSource,
                      kind: SpaceAuditKind,
                      actor: SpaceAuditActor,
                      item_id: Option<duovault_domain::ids::ItemId>,
                      recovery_deadline: Option<UnixSeconds>,
                      occurred_at: UnixSeconds| {
        source == SpaceAuditSource::Lifecycle(lifecycle_operation_id)
            && kind == SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined)
            && actor == SpaceAuditActor::Account(candidate)
            && item_id.is_none()
            && recovery_deadline.is_none()
            && occurred_at == joined_at
    };
    let tracked: Vec<_> = record
        .entries()
        .iter()
        .filter(|entry| audit_source_uuid(entry.source) == lifecycle_operation_id.as_uuid())
        .collect();
    let tracked_sequence = match tracked.as_slice() {
        [] => None,
        [entry]
            if exact_axes(
                entry.source,
                entry.kind,
                entry.actor,
                entry.item_id,
                entry.recovery_deadline,
                entry.occurred_at,
            ) =>
        {
            Some(entry.sequence)
        }
        _ => return false,
    };
    match record.last_operation() {
        Some(fingerprint)
            if audit_fingerprint_uuid(fingerprint) == lifecycle_operation_id.as_uuid() =>
        {
            matches!(
                fingerprint,
                SpaceAuditOperationFingerprint::Append {
                    source,
                    kind,
                    actor,
                    item_id,
                    recovery_deadline,
                    occurred_at,
                    sequence,
                    ..
                } if exact_axes(
                    *source,
                    *kind,
                    *actor,
                    *item_id,
                    *recovery_deadline,
                    *occurred_at,
                ) && tracked_sequence.is_none_or(|tracked| tracked == *sequence)
            )
        }
        _ => true,
    }
}

/// Bundle đã joined exact mọi trục của một exact-retry: thành
/// viên hiện tại đúng ứng viên/alias/lời mời/attempt, vòng đời
/// đúng thành viên, thao tác cuối membership là chính lần join
/// này (fingerprint mọi trục, hàng rào kỳ vọng bằng snapshot
/// hiện tại, base `policy_version` thấp hơn đúng 1), tóm tắt
/// sổ ứng viên ghi kết cục `Joined` với
/// `resulting_generation` bằng generation membership hiện tại,
/// nhóm bốn bản ghi journal hiệu ứng tham gia fake cuối cùng
/// khớp exact thao tác vòng đời/ứng viên/chủ/`joined_at` của
/// thành viên hiện tại, và danh tính audit của chính lần tham
/// gia đó exact (`audit_identity_exact_for_joined`: entry còn
/// theo dõi đúng một/exact mọi trục hoặc vắng do purge,
/// fingerprint trùng UUID exact; thiếu/lệch là abort không
/// ack, không heal/append bù ở caller). Hình lời mời
/// `Accepted` exact kiểm riêng ở caller.
#[allow(clippy::too_many_arguments)]
fn bundle_already_joined_exact(
    bundle: &SpaceBundle,
    owner_id: AccountId,
    owner_device_id: DeviceId,
    candidate: AccountId,
    invite_id: InviteId,
    attempt: JoinAttemptId,
    alias: WatermarkAliasId,
    snapshot: &LifecycleSnapshot,
    operation_id: MembershipOperationId,
    lifecycle_operation_id: LifecycleOperationId,
    summary: &RecordedOperationSummary,
) -> bool {
    use duovault_domain::membership::{
        MembershipOperationFingerprint, MembershipRecordedOutcome as MembershipOutcomeRecorded,
    };

    let Some(current) = bundle.membership.current_member() else {
        return false;
    };
    if current.account != candidate
        || current.alias != alias
        || current.invite_id != invite_id
        || current.join_attempt_id != attempt
        || bundle.lifecycle.member() != Some(candidate)
        || bundle.config_member_joined_at != Some(current.joined_at)
        || summary.outcome()
            != OperationRecordedOutcome::Membership(MembershipOutcomeRecorded::Joined)
        || summary.resulting_generation() != Some(bundle.membership.generation())
    {
        return false;
    }
    let Some(last) = bundle.membership.last_operation() else {
        return false;
    };
    let Some(base_policy_version) = snapshot.policy_version.get().checked_sub(1) else {
        return false;
    };
    // Định danh thao tác vòng đời cũng là trục intent: thao
    // tác cuối vòng đời phải là chính lần quan sát tham gia này
    // (đọc qua bản ghi vì aggregate không phơi getter này).
    let lifecycle_last = bundle.lifecycle.to_record().last_operation();
    // Nhóm journal cuối là bằng chứng hiệu ứng của chính lần
    // join này: thiếu nhóm (journal rỗng/ngắn) hay lệch bất kỳ
    // trục nào đều không ack exact-retry.
    let journal = &bundle.join_effect_journal;
    let journal_exact = journal.len() >= 4 && {
        let group = &journal[journal.len() - 4..];
        let kinds = [
            JoinEffectKind::AuditMemberJoined,
            JoinEffectKind::NotifyOwner,
            JoinEffectKind::NotifyMember,
            JoinEffectKind::CancelInvites,
        ];
        group
            .iter()
            .zip(kinds)
            .all(|(record, kind)| record.kind == kind)
            && group.iter().all(|record| {
                record.lifecycle_operation_id == lifecycle_operation_id
                    && record.occurred_at == current.joined_at
            })
            && group[0].target_account.is_none()
            && group[1].target_account == Some(owner_id)
            && group[2].target_account == Some(candidate)
            && group[3].target_account.is_none()
    };
    let lifecycle_exact = matches!(
        lifecycle_last,
        Some(last)
            if last.id == lifecycle_operation_id
                && last.kind == LifecycleOperationKind::MemberJoined
                && last.actor.is_none()
                && last.parameters
                    == OperationParameters::Member { member: candidate }
                && last.outcome == LifecycleRecordedOutcome::Applied
                && last.resulting_policy_version == snapshot.policy_version
    );
    journal_exact
        && lifecycle_exact
        && audit_identity_exact_for_joined(
            bundle,
            lifecycle_operation_id,
            candidate,
            current.joined_at,
        )
        && last.id == operation_id
        && last.outcome == MembershipOutcomeRecorded::Joined
        && last.fingerprint
            == MembershipOperationFingerprint::Join {
                owner: owner_id,
                owner_device_id,
                member: candidate,
                invite_id,
                join_attempt_id: attempt,
                alias,
                base_epoch: snapshot.epoch,
                base_policy_version: PolicyVersion::new(base_policy_version),
                expected_epoch: snapshot.epoch,
                expected_policy_version: snapshot.policy_version,
            }
}

/// Quét trong khóa: số bundle ứng viên còn khai là thành viên
/// (suất đã tiêu) và alias có trùng thành viên hiện tại/lần rời
/// gần nhất của bất kỳ bundle nào không. Bundle đang take xét
/// riêng; slot khác poison với tombstone `Known` xét bằng chính
/// facts đã giữ (ứng viên trong tập thành viên tombstone đếm một
/// suất cho space đó, alias trong tập alias tombstone là trùng),
/// nên space poison không liên quan không chặn join mới. Slot
/// khác poison `Unknown` hoặc `Active(None)` chưa poison là không
/// kiểm chứng được (`None`, đường mới abort fail-closed toàn cục;
/// exact-retry vẫn ack ở caller). Bất biến chéo của bundle
/// `Active` khác không kiểm ở đây, nhưng suất đếm hợp bảo thủ cả
/// hai phía như tombstone (thành viên hiện tại membership hoặc
/// thành viên vòng đời là ứng viên đều đếm một suất cho bundle
/// đó) nên bundle lệch chưa take không lách trần; poison của
/// chính chúng chờ lần take của chúng. Alias chỉ có nguồn
/// membership (hiện tại/lần rời gần nhất) ở cả phía `Active` lẫn
/// tombstone — vòng đời không giữ alias nên không hợp dự phòng
/// được (residual doc module).
fn scan_joined_spaces_and_alias(
    inner: &Inner,
    taken_space_id: SpaceId,
    taken_bundle: &SpaceBundle,
    candidate: AccountId,
    alias: WatermarkAliasId,
) -> Option<(u32, bool)> {
    let mut joined_count: u32 = 0;
    let mut alias_duplicate = false;
    // Một bundle đóng góp tối đa một suất: hợp bảo thủ như
    // tombstone `Known` — ứng viên là thành viên hiện tại
    // membership HOẶC thành viên vòng đời của bundle đó đều đếm,
    // nên bundle `Active` lệch chưa take (membership rỗng/khai
    // người khác mà vòng đời còn ứng viên, hoặc ngược lại) không
    // lách trần free. Bundle đang take đã qua bất biến chéo
    // (hai phía bằng nhau) nên hợp không đổi suất của nó; depart
    // thật cả hai phía đều không còn ứng viên nên không chặn oan.
    // Alias không hợp được tương tự: vòng đời không giữ alias,
    // chỉ membership hiện tại/lần rời gần nhất (residual module).
    let visit = |bundle: &SpaceBundle| {
        let current = bundle.membership.current_member();
        (
            current.is_some_and(|member| member.account == candidate)
                || bundle.lifecycle.member() == Some(candidate),
            current.is_some_and(|member| member.alias == alias)
                || bundle
                    .membership
                    .last_departure()
                    .is_some_and(|departure| departure.alias == alias),
        )
    };
    // Ghi đóng góp của một space (bundle đang take, bundle
    // `Active` khác, hay tombstone `Known`) theo cùng một luật:
    // tối đa một suất cho space đó, alias trùng là dính.
    let mut record = |joined: bool, duplicate: bool| {
        if joined {
            joined_count = joined_count.saturating_add(1);
        }
        alias_duplicate |= duplicate;
    };
    let (taken_joined, taken_alias_duplicate) = visit(taken_bundle);
    record(taken_joined, taken_alias_duplicate);
    for (space_id, slot) in &inner.spaces {
        if *space_id == taken_space_id {
            continue;
        }
        match &slot.state {
            SpaceSlotState::Active(Some(bundle)) => {
                let (joined, duplicate) = visit(bundle);
                record(joined, duplicate);
            }
            SpaceSlotState::Active(None) | SpaceSlotState::Poisoned(SpacePoisonFacts::Unknown) => {
                return None;
            }
            SpaceSlotState::Poisoned(SpacePoisonFacts::Known { members, aliases }) => {
                record(
                    members.contains(&Some(candidate)),
                    aliases.contains(&Some(alias)),
                );
            }
        }
    }
    Some((joined_count, alias_duplicate))
}

/// Dựng bundle seed `cfg(test)` qua [`plan_space_creation`] với
/// thẩm quyền giả lập: aggregate thẩm quyền (sổ thiết bị/đóng tài
/// khoản/đổi email/kết nối cloud) dựng tươi cho đúng chủ/thiết bị
/// presenter tại mốc `now - 1_000` bằng phép trừ **checked**
/// (tràn là [`StoreError::InvalidSpaceConfig`], như mọi lỗi kế
/// hoạch — gồm cấu hình không dựng được genesis). Policy nhật ký
/// audit do caller fixture cấp tường minh (mặc định seed 100,
/// policy genesis nhỏ cho pin trần audit đầy), policy sổ thao
/// tác phía space tường minh tại đây (100),
/// operation genesis + hai fingerprint genesis mint tại đây,
/// `owned_spaces = 0`/`max_owned_spaces = 1` là trục giả lập của
/// seed (trần slot thật của kho vẫn kiểm ở `insert_space_slot`
/// theo thứ tự cũ). Effects genesis + cloud storage +
/// fingerprint tiêu thụ tại chỗ (drop, không phát lại, không
/// remainder); seed không ghi sổ tài khoản. Helper + mọi import
/// riêng của nó chỉ tồn tại `cfg(test)`: production không có
/// đường dựng thẩm quyền giả.
#[cfg(test)]
fn seed_space_bundle_for_test(
    space_id: SpaceId,
    owner_id: AccountId,
    device_id: DeviceId,
    config: SpaceConfig,
    delete_mode: DeleteMode,
    now: UnixSeconds,
) -> Result<SpaceBundle, StoreError> {
    seed_space_bundle_with_audit_policy_for_test(
        space_id,
        owner_id,
        device_id,
        config,
        delete_mode,
        SpaceAuditLogPolicy {
            max_tracked_entries: 100,
        },
        now,
    )
}

/// Như [`seed_space_bundle_for_test`] nhưng policy nhật ký
/// audit genesis tường minh của fixture (trần nhỏ để pin audit
/// đầy dựng qua genesis thật của kế hoạch tạo space, không
/// tamper lấp entry). Chỉ `cfg(test)`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn seed_space_bundle_with_audit_policy_for_test(
    space_id: SpaceId,
    owner_id: AccountId,
    device_id: DeviceId,
    config: SpaceConfig,
    delete_mode: DeleteMode,
    audit_policy: SpaceAuditLogPolicy,
    now: UnixSeconds,
) -> Result<SpaceBundle, StoreError> {
    use duovault_domain::cloud_connection::{
        CloudConnectionPolicy, CloudConnectionSnapshot, CloudProvider,
        VerifiedCloudConnectAssertion,
    };
    use duovault_domain::ids::{
        CloudConnectionId, CloudConnectionOperationId, EmailIdentityId, OAuthScopeBindingId,
        ProviderAccountRefId, StorageConnectionId,
    };
    use duovault_domain::sensitive_action::{AccountRestriction, DeviceTrustState};

    let authority_at = now
        .get()
        .checked_sub(1_000)
        .map(UnixSeconds::new)
        .ok_or(StoreError::InvalidSpaceConfig)?;
    let assertion_valid_until = authority_at
        .get()
        .checked_add(300)
        .map(UnixSeconds::new)
        .ok_or(StoreError::InvalidSpaceConfig)?;
    let device_registry = AccountDeviceRegistry::create(owner_id, device_id, authority_at);
    let account_closure = AccountClosure::create(owner_id, authority_at);
    let email_change = AccountEmailChange::create(owner_id, EmailIdentityId::new(), authority_at);
    let cloud_operation = CloudConnectionOperationId::new();
    let cloud_connection = AccountCloudConnection::create(
        cloud_operation,
        &CloudConnectionSnapshot::new(
            owner_id,
            AccountState::Active,
            Some(device_id),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        ),
        VerifiedCloudConnectAssertion::from_server_verification(
            owner_id,
            device_id,
            CloudConnectionId::new(),
            StorageConnectionId::new(),
            CloudProvider::GoogleDrive,
            ProviderAccountRefId::new(),
            OAuthScopeBindingId::new(),
            cloud_operation,
            0,
            authority_at,
            assertion_valid_until,
        ),
        CloudConnectionPolicy {
            max_assertion_window_secs: 300,
        },
        authority_at,
    )
    .map_err(|_| StoreError::InvalidSpaceConfig)?;
    let request = SpaceCreationRequest {
        operation_id: SpaceCreationOperationId::new(),
        space_id,
        owner: owner_id,
        device_id,
        config,
        delete_mode,
        owned_spaces: 0,
        max_owned_spaces: 1,
        audit_policy,
        storage_operation_id: SpaceCloudMigrationOperationId::new(),
        config_operation_id: SpaceConfigOperationId::new(),
        space_operation_ledger_policy: SpaceOperationLedgerPolicy {
            max_tracked_entries: 100,
        },
        config_genesis_fingerprint: OperationIntentFingerprint::from_bytes([0x51; 32]),
        storage_genesis_fingerprint: OperationIntentFingerprint::from_bytes([0x52; 32]),
        now,
    };
    let authority = SpaceCreationAuthority {
        device_registry: &device_registry,
        account_closure: &account_closure,
        email_change: &email_change,
        cloud_connection: &cloud_connection,
    };
    let parts = plan_space_creation(request, authority)
        .map_err(|_| StoreError::InvalidSpaceConfig)?
        .into_parts();
    // Effects + remainder seed tiêu thụ tại chỗ: không phát lại
    // hiệu ứng genesis, không trả remainder, không ghi sổ tài
    // khoản (seed không phải genesis production).
    let _consumed_effects = parts.effects;
    let _consumed_remainder = (parts.cloud_storage, parts.fingerprint);
    Ok(SpaceBundle {
        lifecycle: parts.lifecycle,
        membership: parts.membership,
        config: parts.configuration,
        invite_slot: parts.invite_slot,
        audit_log: parts.audit_log,
        space_operation_ledger: parts.space_operation_ledger,
        config_member_joined_at: None,
        join_effect_journal: Vec::new(),
        space_configuration_effect_journal: Vec::new(),
    })
}

/// Cấu hình space giả cho fixture seed trong crate: quyền thành
/// viên mở xem/thêm/xóa tệp của mình, không xóa space, truy cập
/// tự do, không thời hạn, watermark + cache bật, chặn thiết bị
/// lạ. Chỉ `cfg(test)`: production seed nhận `SpaceConfig`
/// tường minh của caller fixture, kho không tự chế mặc định.
#[cfg(test)]
pub(crate) fn fake_space_config_for_test() -> SpaceConfig {
    use duovault_domain::lease::AccessMode;
    use duovault_domain::permission::MemberPermissions;
    use duovault_domain::space_config::UnknownDevicePolicy;

    SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        },
        AccessMode::Free,
        None,
        true,
        true,
        UnknownDevicePolicy::Block,
    )
    .expect("fake space config fixture hợp lệ")
}

#[cfg(test)]
impl InMemoryDevStore {
    /// Chỉ cho test: làm lệch `generation` trong bản ghi sổ để lần dựng
    /// lại kế tiếp thất bại đối chiếu hàng rào kỳ vọng.
    pub(crate) fn corrupt_ledger_record_for_test(&self, account_id: AccountId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.ledgers.get_mut(&account_id).unwrap();
        if let LedgerSlotState::Active(Some(record)) = &mut slot.state {
            record.generation += 1;
        } else {
            panic!("expected active ledger record");
        }
    }

    /// Chỉ cho test: thay aggregate lời mời bằng aggregate do
    /// `make` dựng từ khóa `space_id` + chủ kỳ vọng giữ tách trong
    /// slot, để test tamper từng trục binding độc lập (sai một trục,
    /// đúng trục còn lại) thay vì sai cả hai cùng lúc.
    /// `pub(crate)` trong `cfg(test)` để test endpoint dựng
    /// fixture nội bộ trạng thái không tới được qua endpoint
    /// (kết cục đã ghi ngoài `Rejected`); không vào
    /// binary/release, không phải bề mặt ngoài crate.
    pub(crate) fn tamper_invite_slot_binding_with_for_test(
        &self,
        space_id: SpaceId,
        make: impl FnOnce(SpaceId, AccountId) -> SpaceInviteSlot,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        if let SpaceSlotState::Active(Some(bundle)) = &mut slot.state {
            bundle.invite_slot = make(space_id, slot.owner_id);
        } else {
            panic!("expected active space bundle");
        }
    }

    /// Chỉ cho test: thay aggregate lời mời bằng aggregate sai cả
    /// space lẫn chủ để lần take kế tiếp lệch binding và poison ô.
    pub(crate) fn tamper_invite_slot_binding_for_test(&self, space_id: SpaceId) {
        self.tamper_invite_slot_binding_with_for_test(space_id, |_, _| {
            SpaceInviteSlot::new(SpaceId::new(), AccountId::new())
        });
    }

    /// Chỉ cho test: aggregate sai space nhưng đúng chủ kỳ vọng, để
    /// chứng minh riêng trục space của kiểm binding ở take.
    fn tamper_invite_slot_space_binding_for_test(&self, space_id: SpaceId) {
        self.tamper_invite_slot_binding_with_for_test(space_id, |space_id, owner_id| {
            let mut wrong_space_id = SpaceId::new();
            while wrong_space_id == space_id {
                wrong_space_id = SpaceId::new();
            }
            SpaceInviteSlot::new(wrong_space_id, owner_id)
        });
    }

    /// Chỉ cho test: aggregate đúng space nhưng sai chủ kỳ vọng, để
    /// chứng minh riêng trục chủ của kiểm binding ở take.
    fn tamper_invite_slot_owner_binding_for_test(&self, space_id: SpaceId) {
        self.tamper_invite_slot_binding_with_for_test(space_id, |space_id, owner_id| {
            let mut wrong_owner_id = AccountId::new();
            while wrong_owner_id == owner_id {
                wrong_owner_id = AccountId::new();
            }
            SpaceInviteSlot::new(space_id, wrong_owner_id)
        });
    }

    /// Chỉ cho test: đưa ô lời mời về `Active(None)` ngoài critical
    /// section (vi phạm bất biến take/put-back) để lần take kế tiếp
    /// poison ô. `pub(crate)` trong `cfg(test)` để test endpoint
    /// lời mời poison ô qua endpoint; không vào binary/release,
    /// không phải bề mặt ngoài crate.
    pub(crate) fn set_invite_slot_active_none_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        if matches!(slot.state, SpaceSlotState::Active(Some(_))) {
            slot.state = SpaceSlotState::Active(None);
        } else {
            panic!("expected active space bundle");
        }
    }

    /// Chỉ cho test: gỡ hẳn slot sổ của tài khoản để pin đường
    /// sổ ứng viên thiếu của composite (phiên đăng ký trong slot
    /// sổ nên gỡ cả phiên; genesis lại + register lại sau).
    /// `pub(crate)` trong `cfg(test)`, không vào binary/release.
    pub(crate) fn remove_ledger_for_test(&self, account_id: AccountId) {
        let mut inner = self.inner.lock().unwrap();
        inner.ledgers.remove(&account_id);
    }

    /// Chỉ cho test: đặt fence sổ tới giá trị biên.
    /// `pub(crate)` trong `cfg(test)` để test endpoint pin biên
    /// tràn fence sổ ứng viên của composite; không vào
    /// binary/release, không phải bề mặt ngoài crate.
    pub(crate) fn set_ledger_fence_for_test(&self, account_id: AccountId, fence: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.ledgers.get_mut(&account_id).unwrap().fence = fence;
    }

    /// Chỉ cho test: đặt fence ô lời mời tới giá trị biên.
    /// `pub(crate)` trong `cfg(test)` để test endpoint lời mời
    /// pin biên tràn fence qua endpoint; không vào
    /// binary/release, không phải bề mặt ngoài crate.
    pub(crate) fn set_invite_fence_for_test(&self, space_id: SpaceId, fence: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.spaces.get_mut(&space_id).unwrap().fence = fence;
    }

    /// Chỉ cho test: thay vòng đời bằng aggregate sai chủ (đúng
    /// space/epoch/policy) để lần take kế tiếp lệch bất biến chéo
    /// và poison slot. `pub(crate)` trong `cfg(test)` cho test
    /// endpoint composite; không vào binary/release.
    pub(crate) fn tamper_lifecycle_owner_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        if let SpaceSlotState::Active(Some(bundle)) = &mut slot.state {
            let mut wrong_owner = AccountId::new();
            while wrong_owner == slot.owner_id {
                wrong_owner = AccountId::new();
            }
            bundle.lifecycle = SpaceLifecycle::new(
                space_id,
                wrong_owner,
                bundle.lifecycle.member(),
                bundle.lifecycle.delete_mode(),
                bundle.lifecycle.epoch(),
                bundle.lifecycle.policy_version(),
                bundle.lifecycle.last_event_at(),
            )
            .unwrap();
        } else {
            panic!("expected active space bundle");
        }
    }

    /// Chỉ cho test: thay membership bằng aggregate sai space để
    /// lần take kế tiếp lệch bất biến chéo và poison slot.
    pub(crate) fn tamper_membership_space_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        if let SpaceSlotState::Active(Some(bundle)) = &mut slot.state {
            let mut wrong_space = SpaceId::new();
            while wrong_space == space_id {
                wrong_space = SpaceId::new();
            }
            bundle.membership =
                SpaceMembership::create(wrong_space, bundle.membership.last_event_at());
        } else {
            panic!("expected active space bundle");
        }
    }

    /// Chỉ cho test: thay cấu hình bằng aggregate sai chủ (đúng
    /// space/cấu hình/mốc tạo) để lần take kế tiếp lệch bất biến
    /// chéo và poison slot.
    pub(crate) fn tamper_config_owner_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        if let SpaceSlotState::Active(Some(bundle)) = &mut slot.state {
            let mut wrong_owner = AccountId::new();
            while wrong_owner == slot.owner_id {
                wrong_owner = AccountId::new();
            }
            bundle.config = SpaceConfiguration::create(
                space_id,
                wrong_owner,
                bundle.config.config(),
                bundle.config.created_at(),
            )
            .unwrap()
            .configuration;
        } else {
            panic!("expected active space bundle");
        }
    }

    /// Chỉ cho test: làm lệch `config_member_joined_at` khỏi
    /// `joined_at` của thành viên hiện tại để lần take kế tiếp
    /// lệch bất biến chéo và poison slot.
    pub(crate) fn tamper_config_member_joined_at_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        if let SpaceSlotState::Active(Some(bundle)) = &mut slot.state {
            bundle.config_member_joined_at = Some(UnixSeconds::new(1));
        } else {
            panic!("expected active space bundle");
        }
    }

    /// Chỉ cho test: vòng đời khai thành viên khác membership
    /// hiện tại để lần take kế tiếp lệch bất biến chéo và poison
    /// slot.
    pub(crate) fn tamper_lifecycle_member_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        if let SpaceSlotState::Active(Some(bundle)) = &mut slot.state {
            let mut wrong_member = AccountId::new();
            while wrong_member == slot.owner_id || Some(wrong_member) == bundle.lifecycle.member() {
                wrong_member = AccountId::new();
            }
            bundle.lifecycle = SpaceLifecycle::new(
                space_id,
                slot.owner_id,
                Some(wrong_member),
                bundle.lifecycle.delete_mode(),
                bundle.lifecycle.epoch(),
                bundle.lifecycle.policy_version(),
                bundle.lifecycle.last_event_at(),
            )
            .unwrap();
        } else {
            panic!("expected active space bundle");
        }
    }

    /// Chỉ cho test: thay membership bằng aggregate đúng space
    /// nhưng thành viên hiện tại là tài khoản khác (join qua
    /// domain độc lập), giữ nguyên vòng đời — bundle lệch phía
    /// membership mà vòng đời còn khai ứng viên cũ, để pin scan
    /// `complete_join` đếm hợp bảo thủ phía vòng đời khi bundle
    /// chưa take/poison. `pub(crate)` trong `cfg(test)` cho test
    /// endpoint; không vào binary/release.
    pub(crate) fn tamper_membership_member_for_test(&self, space_id: SpaceId) {
        use duovault_domain::invite::Invite;
        use duovault_domain::lease::{DeviceState, MembershipState};
        use duovault_domain::permission::DeviceContext;
        use duovault_domain::sensitive_action::AccountRestriction;
        use duovault_domain::space::Role;

        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        let mut other = AccountId::new();
        while other == owner_id || Some(other) == bundle.lifecycle.member() {
            other = AccountId::new();
        }
        let genesis_at = bundle.membership.last_event_at();
        let joined_at = UnixSeconds::new(genesis_at.get() + 1);
        let invite_id = InviteId::new();
        let attempt = JoinAttemptId::new();
        let context = SpaceJoinContext {
            status: duovault_domain::status::SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        let mut invite = Invite::issue(
            invite_id,
            space_id,
            owner_id,
            genesis_at,
            InviteDeadlineMode::FromJoin,
            context,
        )
        .unwrap();
        invite
            .consume(
                other,
                attempt,
                JoinEligibility::Eligible,
                context,
                genesis_at,
            )
            .unwrap();
        let lifecycle = SpaceLifecycle::new(
            space_id,
            owner_id,
            None,
            bundle.lifecycle.delete_mode(),
            Epoch::INITIAL,
            PolicyVersion::new(1),
            genesis_at,
        )
        .unwrap();
        let snapshot = LifecycleSnapshot {
            space_id,
            actor: owner_id,
            device_id: DeviceId::new(),
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: bundle.config.config().member_permissions(),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner_id,
            expected_member: None,
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            restriction: AccountRestriction::None,
        };
        let operation_id = MembershipOperationId::new();
        let mut membership = SpaceMembership::create(space_id, genesis_at);
        let outcome = membership
            .complete_join(
                operation_id,
                &lifecycle,
                &snapshot,
                other,
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                WatermarkAliasId::new(),
                VerifiedMemberKeyProvisionAssertion::from_server_verification(
                    space_id,
                    owner_id,
                    snapshot.device_id,
                    other,
                    invite_id,
                    attempt,
                    Epoch::INITIAL,
                    PolicyVersion::new(1),
                    operation_id,
                    joined_at,
                    UnixSeconds::new(joined_at.get() + 300),
                ),
                MembershipPolicy::cto(),
                joined_at,
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        bundle.membership = membership;
    }

    /// Chỉ cho test: quan sát bundle không mutate, trả `None`
    /// khi slot poison/`Active(None)`. Bộ giá trị: fence, thành
    /// viên vòng đời, thành viên membership, alias hiện tại,
    /// `joined_at` membership, `config_member_joined_at`, epoch,
    /// `policy_version`, trạng thái lời mời hiện tại tại `now`.
    /// `pub(crate)` trong `cfg(test)` cho test endpoint assert
    /// trạng thái sau composite; không phải bề mặt đọc production
    /// (không endpoint đọc bundle).
    #[allow(clippy::type_complexity)]
    pub(crate) fn inspect_space_bundle_for_test(
        &self,
        space_id: SpaceId,
        now: UnixSeconds,
    ) -> Option<(
        u64,
        Option<AccountId>,
        Option<AccountId>,
        Option<WatermarkAliasId>,
        Option<UnixSeconds>,
        Option<UnixSeconds>,
        u32,
        u64,
        Option<InviteState>,
    )> {
        let inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get(&space_id)?;
        let SpaceSlotState::Active(Some(bundle)) = &slot.state else {
            return None;
        };
        let current = bundle.membership.current_member();
        Some((
            slot.fence,
            bundle.lifecycle.member(),
            current.map(|member| member.account),
            current.map(|member| member.alias),
            current.map(|member| member.joined_at),
            bundle.config_member_joined_at,
            bundle.lifecycle.epoch().get(),
            bundle.lifecycle.policy_version().get(),
            bundle
                .invite_slot
                .current()
                .map(|invite| invite.state_at(now)),
        ))
    }

    /// Chỉ cho test: quan sát journal hiệu ứng tham gia fake
    /// không mutate, trả `None` khi slot vắng/poison/
    /// `Active(None)` như `inspect_space_bundle_for_test`.
    /// `pub(crate)` trong `cfg(test)` cho test endpoint assert
    /// bản ghi sau composite; không phải bề mặt đọc production
    /// và outcome endpoint không mang journal/hiệu ứng.
    pub(crate) fn inspect_join_effect_journal_for_test(
        &self,
        space_id: SpaceId,
    ) -> Option<Vec<JoinEffectRecord>> {
        let inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get(&space_id)?;
        let SpaceSlotState::Active(Some(bundle)) = &slot.state else {
            return None;
        };
        Some(bundle.join_effect_journal.clone())
    }

    /// Chỉ cho test: quan sát trạng thái đổi cấu hình không
    /// mutate — (fence, cấu hình hiện tại, `generation` cấu
    /// hình, `policy_version` vòng đời, `last_sequence` audit,
    /// `generation` sổ space, `last_sequence` sổ space, journal
    /// hiệu ứng cấu hình, trạng thái lời mời hiện tại tại
    /// `now`) — trả `None` khi slot vắng/poison/`Active(None)`.
    /// `pub(crate)` trong `cfg(test)`; không phải bề mặt đọc
    /// production và outcome endpoint không mang các trục này.
    #[allow(clippy::type_complexity)]
    pub(crate) fn inspect_space_configuration_for_test(
        &self,
        space_id: SpaceId,
        now: UnixSeconds,
    ) -> Option<(
        u64,
        SpaceConfig,
        u64,
        u64,
        u64,
        u64,
        u64,
        Vec<SpaceConfigurationEffectRecord>,
        Option<InviteState>,
    )> {
        let inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get(&space_id)?;
        let SpaceSlotState::Active(Some(bundle)) = &slot.state else {
            return None;
        };
        Some((
            slot.fence,
            bundle.config.config(),
            bundle.config.generation(),
            bundle.lifecycle.policy_version().get(),
            bundle.audit_log.last_sequence(),
            bundle.space_operation_ledger.generation(),
            bundle.space_operation_ledger.last_sequence(),
            bundle.space_configuration_effect_journal.clone(),
            bundle
                .invite_slot
                .current()
                .map(|invite| invite.state_at(now)),
        ))
    }

    /// Chỉ cho test: quan sát sổ tài khoản không mutate —
    /// (fence, `generation` domain kỳ vọng, số mục,
    /// `last_sequence`) — trả `None` khi slot vắng/poison.
    /// `pub(crate)` trong `cfg(test)`.
    pub(crate) fn inspect_account_ledger_for_test(
        &self,
        account_id: AccountId,
    ) -> Option<(u64, u64, usize, u64)> {
        let inner = self.inner.lock().unwrap();
        let slot = inner.ledgers.get(&account_id)?;
        let LedgerSlotState::Active(Some(record)) = &slot.state else {
            return None;
        };
        Some((
            slot.fence,
            slot.domain_generation,
            record.entries.len(),
            record.entries.last().map_or(0, |entry| entry.sequence),
        ))
    }

    /// Chỉ cho test: lấp journal hiệu ứng cấu hình tới đúng
    /// trần nội bộ bằng các nhóm `[Notify]` hợp lệ bất biến
    /// (đích `member`, thao tác tươi mỗi nhóm) để pin tiền-
    /// kiểm đầy journal abort generic nguyên trạng và exact-
    /// retry vẫn ack. Journal phải đang rỗng hoặc đúng một
    /// nhóm của lần đổi thật trước đó tùy fixture gọi: helper
    /// lấp tiếp tới trần từ trạng thái hiện tại.
    pub(crate) fn fill_space_configuration_journal_to_capacity_for_test(
        &self,
        space_id: SpaceId,
        member: AccountId,
        occurred_at: UnixSeconds,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        while bundle.space_configuration_effect_journal.len()
            < MAX_SPACE_CONFIGURATION_EFFECT_RECORDS
        {
            bundle
                .space_configuration_effect_journal
                .push(SpaceConfigurationEffectRecord {
                    operation_id: SpaceConfigOperationId::new(),
                    kind: SpaceConfigurationEffectKind::NotifyMemberBeforeNextView,
                    target_account: Some(member),
                    occurred_at,
                });
        }
    }

    /// Chỉ cho test: làm lệch đích bản ghi journal cấu hình
    /// đầu tiên thành chủ slot để lần take kế tiếp lệch bất
    /// biến chéo và poison slot. Journal phải không rỗng và
    /// bản ghi đầu là thông báo/xóa cache có đích.
    pub(crate) fn tamper_space_configuration_journal_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        bundle
            .space_configuration_effect_journal
            .first_mut()
            .expect("space configuration journal fixture non-empty")
            .target_account = Some(owner_id);
    }

    /// Chỉ cho test: cài thành viên hiện tại đã joined exact
    /// (membership qua domain `complete_join` độc lập, vòng đời
    /// thành viên + `policy_version` 2, `config_member_joined_at`
    /// đồng bộ) mà không ghi sổ ứng viên/journal tham gia, để
    /// pin hiệu ứng thông báo/xóa cache của đổi cấu hình khi đã
    /// có thành viên. Ô lời mời giữ nguyên.
    pub(crate) fn seed_space_member_for_test(
        &self,
        space_id: SpaceId,
        member: AccountId,
        joined_at: UnixSeconds,
    ) {
        use duovault_domain::invite::Invite;
        use duovault_domain::lease::{DeviceState, MembershipState};
        use duovault_domain::permission::DeviceContext;
        use duovault_domain::sensitive_action::AccountRestriction;
        use duovault_domain::space::{Epoch, Role};

        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        let genesis_at = bundle.membership.last_event_at();
        let owner_device_id = DeviceId::new();
        let invite_id = InviteId::new();
        let attempt = JoinAttemptId::new();
        let context = SpaceJoinContext {
            status: duovault_domain::status::SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        let mut invite = Invite::issue(
            invite_id,
            space_id,
            owner_id,
            genesis_at,
            InviteDeadlineMode::FromJoin,
            context,
        )
        .unwrap();
        invite
            .consume(
                member,
                attempt,
                JoinEligibility::Eligible,
                context,
                genesis_at,
            )
            .unwrap();
        let lifecycle = SpaceLifecycle::new(
            space_id,
            owner_id,
            None,
            bundle.lifecycle.delete_mode(),
            Epoch::INITIAL,
            PolicyVersion::new(1),
            genesis_at,
        )
        .unwrap();
        let snapshot = LifecycleSnapshot {
            space_id,
            actor: owner_id,
            device_id: owner_device_id,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: bundle.config.config().member_permissions(),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner_id,
            expected_member: None,
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            restriction: AccountRestriction::None,
        };
        let operation_id = MembershipOperationId::new();
        let mut membership = SpaceMembership::create(space_id, genesis_at);
        let outcome = membership
            .complete_join(
                operation_id,
                &lifecycle,
                &snapshot,
                member,
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                WatermarkAliasId::new(),
                VerifiedMemberKeyProvisionAssertion::from_server_verification(
                    space_id,
                    owner_id,
                    owner_device_id,
                    member,
                    invite_id,
                    attempt,
                    Epoch::INITIAL,
                    PolicyVersion::new(1),
                    operation_id,
                    joined_at,
                    UnixSeconds::new(joined_at.get() + 300),
                ),
                MembershipPolicy::cto(),
                joined_at,
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        bundle.membership = membership;
        bundle.lifecycle = SpaceLifecycle::new(
            space_id,
            owner_id,
            Some(member),
            bundle.lifecycle.delete_mode(),
            Epoch::INITIAL,
            PolicyVersion::new(2),
            joined_at,
        )
        .unwrap();
        bundle.config_member_joined_at = Some(joined_at);
    }

    /// Chỉ cho test: phát hành lời mời `Active` hiện tại trong
    /// ô của bundle để pin hủy thật khi đổi cấu hình chưa có
    /// thành viên. Ô phải đang trống.
    pub(crate) fn seed_active_invite_for_test(
        &self,
        space_id: SpaceId,
        invite_id: InviteId,
        created_at: UnixSeconds,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        assert!(
            bundle.invite_slot.current().is_none(),
            "seed active invite fixture expects empty slot"
        );
        bundle
            .invite_slot
            .issue_new(
                owner_id,
                invite_id,
                created_at,
                InviteDeadlineMode::FromJoin,
                SpaceJoinContext {
                    status: duovault_domain::status::SpaceStatus::DraftOrInvited,
                    participant_count: 1,
                },
                created_at,
            )
            .unwrap();
    }

    /// Chỉ cho test: quan sát hai aggregate đích trong bundle
    /// không mutate — (`space_id` nhật ký audit, `last_sequence`
    /// audit, `space_id` sổ thao tác phía space, `generation` sổ,
    /// `last_sequence` sổ) — trả `None` khi slot vắng/poison/
    /// `Active(None)`. `pub(crate)` trong `cfg(test)` để test
    /// genesis/seed assert audit + sổ nằm trong bundle nội bộ;
    /// không phải bề mặt đọc production và outcome facade không
    /// mang hai aggregate này.
    pub(crate) fn inspect_space_audit_ledger_for_test(
        &self,
        space_id: SpaceId,
    ) -> Option<(SpaceId, u64, SpaceId, u64, u64)> {
        let inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get(&space_id)?;
        let SpaceSlotState::Active(Some(bundle)) = &slot.state else {
            return None;
        };
        Some((
            bundle.audit_log.space_id(),
            bundle.audit_log.last_sequence(),
            bundle.space_operation_ledger.space_id(),
            bundle.space_operation_ledger.generation(),
            bundle.space_operation_ledger.last_sequence(),
        ))
    }

    /// Chỉ cho test: quan sát entry audit còn theo dõi không
    /// mutate — mỗi entry (sequence, nguồn, kind, actor,
    /// `item_id`, `recovery_deadline`, `occurred_at`) đọc qua
    /// bản ghi — trả `None` khi slot vắng/poison/
    /// `Active(None)`. `pub(crate)` trong `cfg(test)`; không
    /// phải API đọc audit production và outcome complete_join
    /// không mang audit sequence/entry.
    #[allow(clippy::type_complexity)]
    pub(crate) fn inspect_space_audit_entries_for_test(
        &self,
        space_id: SpaceId,
    ) -> Option<
        Vec<(
            u64,
            SpaceAuditSource,
            SpaceAuditKind,
            SpaceAuditActor,
            Option<duovault_domain::ids::ItemId>,
            Option<UnixSeconds>,
            UnixSeconds,
        )>,
    > {
        let inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get(&space_id)?;
        let SpaceSlotState::Active(Some(bundle)) = &slot.state else {
            return None;
        };
        Some(
            bundle
                .audit_log
                .to_record()
                .entries()
                .iter()
                .map(|entry| {
                    (
                        entry.sequence,
                        entry.source,
                        entry.kind,
                        entry.actor,
                        entry.item_id,
                        entry.recovery_deadline,
                        entry.occurred_at,
                    )
                })
                .collect(),
        )
    }

    /// Chỉ cho test: thay nhật ký audit của bundle bằng nhật ký
    /// genesis cùng space/chủ dựng qua kế hoạch tạo space tại
    /// `genesis_at` (chỉ entry `SpaceCreated` sequence 1),
    /// tùy chọn append thêm đúng một entry `MemberJoined` qua
    /// composite domain với thao tác/thành viên/mốc cho trước.
    /// Fixture tamper danh tính audit mà bất biến chéo vẫn đạt
    /// (đúng `space_id`): entry lệch actor/mốc cho pin
    /// exact-retry abort không ack/không heal, genesis-only mô
    /// phỏng entry tham gia đã purge (exact-retry vẫn ack,
    /// không append bù), genesis mốc muộn mô phỏng đích audit
    /// đồng hồ lùi so với mốc join. Không vào binary/release.
    pub(crate) fn replace_space_audit_log_for_test(
        &self,
        space_id: SpaceId,
        genesis_at: UnixSeconds,
        joined: Option<(LifecycleOperationId, AccountId, UnixSeconds)>,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        let mut seed = seed_space_bundle_for_test(
            space_id,
            owner_id,
            DeviceId::new(),
            fake_space_config_for_test(),
            bundle.lifecycle.delete_mode(),
            genesis_at,
        )
        .unwrap();
        if let Some((operation_id, member, occurred_at)) = joined {
            let outcome = seed.lifecycle.observe_member_joined_with_audit(
                &mut seed.audit_log,
                operation_id,
                member,
                occurred_at,
            );
            assert!(
                matches!(outcome, Ok(TransitionOutcome::Applied { .. })),
                "audit tamper fixture join: {outcome:?}"
            );
        }
        bundle.audit_log = seed.audit_log;
    }

    /// Chỉ cho test: hoán đổi nhật ký audit giữa hai bundle
    /// (transplant khác space) để lần take kế tiếp lệch bất biến
    /// chéo `audit_log.space_id()` và poison slot.
    pub(crate) fn swap_space_audit_log_for_test(&self, first: SpaceId, second: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let [Some(first_slot), Some(second_slot)] =
            inner.spaces.get_disjoint_mut([&first, &second])
        else {
            panic!("expected both space slots present");
        };
        let (
            SpaceSlotState::Active(Some(first_bundle)),
            SpaceSlotState::Active(Some(second_bundle)),
        ) = (&mut first_slot.state, &mut second_slot.state)
        else {
            panic!("expected both space bundles active");
        };
        std::mem::swap(&mut first_bundle.audit_log, &mut second_bundle.audit_log);
    }

    /// Chỉ cho test: hoán đổi sổ thao tác phía space giữa hai
    /// bundle (transplant khác space) để lần take kế tiếp lệch
    /// bất biến chéo `space_operation_ledger.space_id()` và
    /// poison slot.
    pub(crate) fn swap_space_operation_ledger_for_test(&self, first: SpaceId, second: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let [Some(first_slot), Some(second_slot)] =
            inner.spaces.get_disjoint_mut([&first, &second])
        else {
            panic!("expected both space slots present");
        };
        let (
            SpaceSlotState::Active(Some(first_bundle)),
            SpaceSlotState::Active(Some(second_bundle)),
        ) = (&mut first_slot.state, &mut second_slot.state)
        else {
            panic!("expected both space bundles active");
        };
        std::mem::swap(
            &mut first_bundle.space_operation_ledger,
            &mut second_bundle.space_operation_ledger,
        );
    }

    /// Chỉ cho test: lấp journal hiệu ứng tham gia fake tới
    /// đúng trần nội bộ bằng các nhóm bốn bản ghi hợp lệ bất
    /// biến (đích thông báo chủ/thành viên `member`, mốc
    /// `occurred_at`, thao tác vòng đời tươi mỗi nhóm) để pin
    /// pre-validate đầy journal abort generic nguyên trạng và
    /// exact-retry vẫn ack khi journal đầy. Nhóm đệm chèn
    /// **trước** các nhóm hiện có để nhóm cuối (bằng chứng
    /// exact-retry của lần join thật) giữ nguyên vị trí cuối;
    /// journal rỗng thì kết quả như lấp từ đầu.
    pub(crate) fn fill_join_effect_journal_to_capacity_for_test(
        &self,
        space_id: SpaceId,
        member: AccountId,
        occurred_at: UnixSeconds,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        assert!(
            bundle.join_effect_journal.len().is_multiple_of(4)
                && bundle.join_effect_journal.len() <= MAX_JOIN_EFFECT_RECORDS,
            "fill journal fixture expects whole groups within capacity"
        );
        let mut filler = Vec::new();
        while filler.len() + bundle.join_effect_journal.len() < MAX_JOIN_EFFECT_RECORDS {
            let lifecycle_operation_id = LifecycleOperationId::new();
            filler.extend([
                JoinEffectRecord {
                    lifecycle_operation_id,
                    kind: JoinEffectKind::AuditMemberJoined,
                    target_account: None,
                    occurred_at,
                },
                JoinEffectRecord {
                    lifecycle_operation_id,
                    kind: JoinEffectKind::NotifyOwner,
                    target_account: Some(owner_id),
                    occurred_at,
                },
                JoinEffectRecord {
                    lifecycle_operation_id,
                    kind: JoinEffectKind::NotifyMember,
                    target_account: Some(member),
                    occurred_at,
                },
                JoinEffectRecord {
                    lifecycle_operation_id,
                    kind: JoinEffectKind::CancelInvites,
                    target_account: None,
                    occurred_at,
                },
            ]);
        }
        filler.append(&mut bundle.join_effect_journal);
        bundle.join_effect_journal = filler;
    }

    /// Chỉ cho test: làm lệch đích thông báo chủ của nhóm
    /// journal đầu tiên khỏi chủ slot để lần take kế tiếp lệch
    /// bất biến chéo và poison slot. Journal phải không rỗng.
    pub(crate) fn tamper_join_effect_journal_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        let mut wrong_target = AccountId::new();
        while wrong_target == owner_id {
            wrong_target = AccountId::new();
        }
        bundle
            .join_effect_journal
            .get_mut(1)
            .expect("join effect journal fixture non-empty")
            .target_account = Some(wrong_target);
    }

    /// Chỉ cho test: xóa sạch journal hiệu ứng tham gia fake
    /// (bất biến vẫn đạt vì journal rỗng hợp lệ) để pin
    /// exact-retry thiếu nhóm journal cuối abort không ack,
    /// không heal/append bù.
    pub(crate) fn clear_join_effect_journal_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        if let SpaceSlotState::Active(Some(bundle)) = &mut slot.state {
            bundle.join_effect_journal.clear();
        } else {
            panic!("expected active space bundle");
        }
    }

    /// Chỉ cho test: cài một nhóm bốn bản ghi journal hợp lệ
    /// bất biến với `lifecycle_operation_id` cho trước (như nhóm
    /// của lần join trước khi thành viên rời) để pin
    /// pre-validate complete_join dùng lại op-id nhóm cũ abort
    /// generic nguyên trạng. Journal phải đang rỗng.
    pub(crate) fn seed_join_effect_journal_group_for_test(
        &self,
        space_id: SpaceId,
        member: AccountId,
        lifecycle_operation_id: LifecycleOperationId,
        occurred_at: UnixSeconds,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        assert!(
            bundle.join_effect_journal.is_empty(),
            "seed journal group fixture expects empty journal"
        );
        bundle.join_effect_journal.extend([
            JoinEffectRecord {
                lifecycle_operation_id,
                kind: JoinEffectKind::AuditMemberJoined,
                target_account: None,
                occurred_at,
            },
            JoinEffectRecord {
                lifecycle_operation_id,
                kind: JoinEffectKind::NotifyOwner,
                target_account: Some(owner_id),
                occurred_at,
            },
            JoinEffectRecord {
                lifecycle_operation_id,
                kind: JoinEffectKind::NotifyMember,
                target_account: Some(member),
                occurred_at,
            },
            JoinEffectRecord {
                lifecycle_operation_id,
                kind: JoinEffectKind::CancelInvites,
                target_account: None,
                occurred_at,
            },
        ]);
    }

    /// Chỉ cho test: nhân đôi nhóm bốn bản ghi journal đầu tiên
    /// thành nhóm thứ hai trùng `lifecycle_operation_id` để lần
    /// take kế tiếp lệch bất biến op-id duy nhất giữa các nhóm
    /// và poison slot. Journal phải đúng một nhóm.
    pub(crate) fn duplicate_join_effect_journal_group_for_test(&self, space_id: SpaceId) {
        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        assert_eq!(
            bundle.join_effect_journal.len(),
            4,
            "duplicate journal group fixture expects exactly one group"
        );
        let group = bundle.join_effect_journal.clone();
        bundle.join_effect_journal.extend(group);
    }

    /// Chỉ cho test: cài bundle đã joined exact (membership qua
    /// domain `complete_join` độc lập, vòng đời thành viên +
    /// `policy_version` 2, lời mời hiện tại ghi `Accepted`,
    /// `config_member_joined_at = now`) mà **không** ghi sổ ứng
    /// viên, để pin đường sổ `Unseen` + membership
    /// `AlreadyApplied` poison không ack. Lời mời hiện tại phải
    /// đang `Pending` exact ứng viên/attempt.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seed_already_joined_bundle_for_test(
        &self,
        space_id: SpaceId,
        owner_device_id: DeviceId,
        candidate: AccountId,
        invite_id: InviteId,
        attempt: JoinAttemptId,
        alias: WatermarkAliasId,
        operation_id: MembershipOperationId,
        now: UnixSeconds,
    ) {
        use duovault_domain::invite::Invite;
        use duovault_domain::lease::{DeviceState, MembershipState};
        use duovault_domain::permission::DeviceContext;
        use duovault_domain::sensitive_action::AccountRestriction;
        use duovault_domain::space::Role;

        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        let genesis_at = bundle.membership.last_event_at();
        let created_at = bundle
            .invite_slot
            .current()
            .expect("pending invite fixture")
            .created_at();
        let context = SpaceJoinContext {
            status: duovault_domain::status::SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        let mut invite = Invite::issue(
            invite_id,
            space_id,
            owner_id,
            created_at,
            InviteDeadlineMode::FromJoin,
            context,
        )
        .unwrap();
        invite
            .consume(
                candidate,
                attempt,
                JoinEligibility::Eligible,
                context,
                created_at,
            )
            .unwrap();
        let lifecycle = SpaceLifecycle::new(
            space_id,
            owner_id,
            None,
            bundle.lifecycle.delete_mode(),
            Epoch::INITIAL,
            PolicyVersion::new(1),
            genesis_at,
        )
        .unwrap();
        let snapshot = LifecycleSnapshot {
            space_id,
            actor: owner_id,
            device_id: owner_device_id,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: bundle.config.config().member_permissions(),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner_id,
            expected_member: None,
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            restriction: AccountRestriction::None,
        };
        let mut membership = SpaceMembership::create(space_id, genesis_at);
        let outcome = membership
            .complete_join(
                operation_id,
                &lifecycle,
                &snapshot,
                candidate,
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias,
                VerifiedMemberKeyProvisionAssertion::from_server_verification(
                    space_id,
                    owner_id,
                    owner_device_id,
                    candidate,
                    invite_id,
                    attempt,
                    Epoch::INITIAL,
                    PolicyVersion::new(1),
                    operation_id,
                    now,
                    UnixSeconds::new(now.get() + 300),
                ),
                MembershipPolicy::cto(),
                now,
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        bundle.membership = membership;
        bundle.lifecycle = SpaceLifecycle::new(
            space_id,
            owner_id,
            Some(candidate),
            bundle.lifecycle.delete_mode(),
            Epoch::INITIAL,
            PolicyVersion::new(2),
            now,
        )
        .unwrap();
        bundle
            .invite_slot
            .record_current_join_outcome(
                JoinOutcomeRecorder::Owner(owner_id),
                JoinOutcome::Accepted,
            )
            .unwrap();
        bundle.config_member_joined_at = Some(now);
    }

    /// Chỉ cho test: cài membership có lần rời gần nhất mang
    /// `alias` (join + leave qua domain độc lập) và vòng đời
    /// epoch 2/`policy_version` 3 không thành viên, giữ nguyên ô
    /// lời mời hiện tại, để pin alias trùng last-departure bị
    /// pre-validate chặn. `now` là mốc rời; lần join độc lập ở
    /// `now - 50`.
    pub(crate) fn seed_last_departure_alias_for_test(
        &self,
        space_id: SpaceId,
        alias: WatermarkAliasId,
        now: UnixSeconds,
    ) {
        use duovault_domain::invite::Invite;
        use duovault_domain::lease::{DeviceState, MembershipState};
        use duovault_domain::membership::LeaveChoice;
        use duovault_domain::permission::DeviceContext;
        use duovault_domain::sensitive_action::AccountRestriction;
        use duovault_domain::space::Role;

        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        let genesis_at = bundle.membership.last_event_at();
        let departed = AccountId::new();
        let owner_device_id = DeviceId::new();
        let departed_device_id = DeviceId::new();
        let invite_id = InviteId::new();
        let attempt = JoinAttemptId::new();
        let context = SpaceJoinContext {
            status: duovault_domain::status::SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        let mut invite = Invite::issue(
            invite_id,
            space_id,
            owner_id,
            genesis_at,
            InviteDeadlineMode::FromJoin,
            context,
        )
        .unwrap();
        invite
            .consume(
                departed,
                attempt,
                JoinEligibility::Eligible,
                context,
                genesis_at,
            )
            .unwrap();
        let lifecycle = SpaceLifecycle::new(
            space_id,
            owner_id,
            None,
            bundle.lifecycle.delete_mode(),
            Epoch::INITIAL,
            PolicyVersion::new(1),
            genesis_at,
        )
        .unwrap();
        let permissions = bundle.config.config().member_permissions();
        let join_snapshot = LifecycleSnapshot {
            space_id,
            actor: owner_id,
            device_id: owner_device_id,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: permissions,
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner_id,
            expected_member: None,
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            restriction: AccountRestriction::None,
        };
        let joined_at = UnixSeconds::new(now.get() - 50);
        let operation_id = MembershipOperationId::new();
        let mut membership = SpaceMembership::create(space_id, genesis_at);
        membership
            .complete_join(
                operation_id,
                &lifecycle,
                &join_snapshot,
                departed,
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias,
                VerifiedMemberKeyProvisionAssertion::from_server_verification(
                    space_id,
                    owner_id,
                    owner_device_id,
                    departed,
                    invite_id,
                    attempt,
                    Epoch::INITIAL,
                    PolicyVersion::new(1),
                    operation_id,
                    joined_at,
                    UnixSeconds::new(joined_at.get() + 300),
                ),
                MembershipPolicy::cto(),
                joined_at,
            )
            .unwrap();
        let joined_lifecycle = SpaceLifecycle::new(
            space_id,
            owner_id,
            Some(departed),
            bundle.lifecycle.delete_mode(),
            Epoch::INITIAL,
            PolicyVersion::new(2),
            joined_at,
        )
        .unwrap();
        let leave_snapshot = LifecycleSnapshot {
            space_id,
            actor: departed,
            device_id: departed_device_id,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Member),
            member_permissions: permissions,
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner_id,
            expected_member: Some(departed),
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(2),
            restriction: AccountRestriction::None,
        };
        membership
            .leave(
                MembershipOperationId::new(),
                &joined_lifecycle,
                &leave_snapshot,
                LeaveChoice::KeepItems,
                MembershipPolicy::cto(),
                now,
            )
            .unwrap();
        bundle.membership = membership;
        bundle.lifecycle = SpaceLifecycle::new(
            space_id,
            owner_id,
            None,
            bundle.lifecycle.delete_mode(),
            Epoch::from_raw(2).unwrap(),
            PolicyVersion::new(3),
            now,
        )
        .unwrap();
        bundle.config_member_joined_at = None;
    }

    /// Chỉ cho test: mô phỏng thành viên hiện tại tự rời qua
    /// domain (membership `leave` + vòng đời quan sát rời +
    /// `config_member_joined_at = None`, fence fixture giữ
    /// nguyên) để pin suất được giải phóng/eligible lại sau
    /// chạm trần. Trả `LifecycleOperationId` của lần quan sát
    /// rời (thao tác cuối vòng đời sau helper) để test pin
    /// complete_join trình trùng id đó bị pre-validate chặn.
    /// Không phải op production: composite rời chưa
    /// thuộc phần này, helper không vào binary/release.
    pub(crate) fn simulate_member_departure_for_test(
        &self,
        space_id: SpaceId,
        member_device_id: DeviceId,
        now: UnixSeconds,
    ) -> LifecycleOperationId {
        use duovault_domain::lease::{DeviceState, MembershipState};
        use duovault_domain::membership::LeaveChoice;
        use duovault_domain::permission::DeviceContext;
        use duovault_domain::sensitive_action::AccountRestriction;
        use duovault_domain::space::Role;

        let mut inner = self.inner.lock().unwrap();
        let slot = inner.spaces.get_mut(&space_id).unwrap();
        let owner_id = slot.owner_id;
        let SpaceSlotState::Active(Some(bundle)) = &mut slot.state else {
            panic!("expected active space bundle");
        };
        let member = bundle
            .membership
            .current_member()
            .expect("current member fixture")
            .account;
        let snapshot = LifecycleSnapshot {
            space_id,
            actor: member,
            device_id: member_device_id,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Member),
            member_permissions: bundle.config.config().member_permissions(),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner_id,
            expected_member: Some(member),
            epoch: bundle.lifecycle.epoch(),
            policy_version: bundle.lifecycle.policy_version(),
            restriction: AccountRestriction::None,
        };
        // Tách borrow: leave cần &lifecycle trong khi &mut
        // membership; hai trường rời nhau của bundle.
        let outcome = bundle.membership.leave(
            MembershipOperationId::new(),
            &bundle.lifecycle,
            &snapshot,
            LeaveChoice::KeepItems,
            MembershipPolicy::cto(),
            now,
        );
        assert!(
            matches!(outcome, Ok(MembershipOutcome::Left { .. })),
            "departure fixture leave: {outcome:?}"
        );
        let departure_operation_id = LifecycleOperationId::new();
        let observed =
            bundle
                .lifecycle
                .observe_member_departure(departure_operation_id, member, now);
        assert!(
            matches!(observed, Ok(TransitionOutcome::Applied { .. })),
            "departure fixture observe: {observed:?}"
        );
        bundle.config_member_joined_at = None;
        departure_operation_id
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
        SensitiveOperationKind, SensitiveOperationTarget, SensitiveRecordedOutcome,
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
        InMemoryDevStore::new(
            DevStoreLimits::new(32, 32, 32).unwrap(),
            crate::session_registry::SessionLedger::new(8).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
    }

    #[test]
    fn m5_dev_genesis_commit_is_single_use_and_retains_guard() {
        let store = store();
        let (ledger, _) = AccountOperationLedger::create_genesis(
            AccountId::new(),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 100,
            },
            Uuid::new_v4(),
            OperationIntentFingerprint::from_bytes([1; 32]),
            at(0),
        )
        .unwrap();
        let prepared = store
            .prepare_raw_account_operation_ledger_genesis(ledger)
            .unwrap();
        let committed = prepared.commit();
        assert_eq!(committed.fence(), 1);
        assert!(store.inner.try_lock().is_err());
        drop(committed);
        assert!(store.inner.try_lock().is_ok());
        let _: fn(PreparedLedgerGenesis<'static>) -> CommittedLedgerGenesis<'static> =
            PreparedLedgerGenesis::commit;
    }

    /// Thiết bị presenter ổn định theo tài khoản (fixture suy xác định
    /// từ UUID tài khoản; hằng xor giữ nguyên nibble version/variant
    /// của UUID v4 nên không bao giờ nil). `scope()` tự nó KHÔNG
    /// register gì: register là việc của `genesis()`/`issued_invite()`/
    /// `ensure_presenter()`.
    fn presenter_device(account_id: AccountId) -> DeviceId {
        let raw = account_id.as_uuid().as_u128() ^ 0xa5a5_a5a5_a5a5_05a5_05a5_a5a5_a5a5_a5a5;
        DeviceId::from_uuid(Uuid::from_u128(if raw == 0 { 1 } else { raw })).unwrap()
    }

    /// Phiên presenter ổn định theo tài khoản, cặp với
    /// [`presenter_device`].
    fn presenter_session(account_id: AccountId) -> AuthSessionId {
        let raw = account_id.as_uuid().as_u128() ^ 0x5a5a_5a5a_5a5a_05a5_05a5_5a5a_5a5a_5a5a;
        AuthSessionId::from_server_issued(Uuid::from_u128(if raw == 0 { 1 } else { raw })).unwrap()
    }

    fn fresh_session_id() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
    }

    /// Mint scope fixture cho một tài khoản (test đóng vai endpoint đã
    /// xác thực thật; presenter ổn định theo tài khoản, mốc xác thực
    /// `T0`). Không tự register: tài khoản chưa qua
    /// `genesis()`/`ensure_presenter()` thì scope này bị kho chối
    /// `ScopeSessionMismatch`/`NotFound` như presenter chưa register.
    fn scope(account_id: AccountId) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            account_id,
            presenter_device(account_id),
            presenter_session(account_id),
            T0,
        )
    }

    /// Scope fixture với thiết bị/phiên tường minh (test phiên chết/
    /// sai thiết bị/phiên mới sau thu hồi).
    fn scope_with(
        account_id: AccountId,
        device_id: DeviceId,
        session_id: AuthSessionId,
    ) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(account_id, device_id, session_id, T0)
    }

    /// Register presenter ổn định với cửa sổ rộng bao mọi mốc fixture
    /// (kể cả hạn lời mời 72h). Trùng định danh (đã register trước đó)
    /// là `Ok` cho fixture; trạng thái thu hồi/hết hạn cũ không bị
    /// hồi sinh.
    fn register_presenter(store: &InMemoryDevStore, account_id: AccountId) {
        match store.register_session(
            account_id,
            presenter_device(account_id),
            presenter_session(account_id),
            at(-1_000_000),
            at(1_000_000),
        ) {
            Ok(()) | Err(StoreError::SessionIdAlreadyUsed) => {}
            Err(error) => panic!("register presenter fixture: {error:?}"),
        }
    }

    /// Đảm bảo tài khoản có slot sổ + presenter sống để trình diện
    /// (người nhận/stranger/chủ trong test lời mời): genesis nếu chưa
    /// có (slot đã có/đã poison thì giữ nguyên), rồi register
    /// presenter cửa sổ rộng. Trần sổ đầy là lỗi fixture, panic rõ.
    fn ensure_presenter(store: &InMemoryDevStore, account_id: AccountId) {
        match store.insert_account_operation_ledger_genesis(
            &scope(account_id),
            policy(10),
            Uuid::new_v4(),
            fingerprint(1),
            T0,
        ) {
            Ok(_) | Err(StoreError::AlreadyExists) | Err(StoreError::Poisoned) => {}
            Err(error) => panic!("ensure presenter genesis fixture: {error:?}"),
        }
        register_presenter(store, account_id);
    }

    /// Mint khẳng định sở hữu fixture (test đóng vai giao dịch tạo
    /// space/xác minh chủ phía server).
    fn ownership(
        space_id: SpaceId,
        owner_account_id: AccountId,
    ) -> VerifiedSpaceOwnershipAssertion {
        VerifiedSpaceOwnershipAssertion::from_server_verification(space_id, owner_account_id)
    }

    /// Tạo ô lời mời với scope + khẳng định cùng một chủ; chủ được
    /// `ensure_presenter` trước (fixture đóng vai tài khoản đã genesis
    /// + login).
    fn insert_space_slot_as_owner(
        store: &InMemoryDevStore,
        space_id: SpaceId,
        owner_id: AccountId,
    ) -> Result<u64, StoreError> {
        ensure_presenter(store, owner_id);
        store.insert_space_slot(
            &scope(owner_id),
            ownership(space_id, owner_id),
            fake_space_config_for_test(),
            DeleteMode::Recovery24h,
            T0,
        )
    }

    fn fingerprint(byte: u8) -> OperationIntentFingerprint {
        OperationIntentFingerprint::from_bytes([byte; 32])
    }

    fn policy(max_tracked_entries: u64) -> AccountOperationLedgerPolicy {
        AccountOperationLedgerPolicy {
            max_tracked_entries,
        }
    }

    /// Genesis một sổ + register presenter cửa sổ rộng (fixture đóng
    /// vai login ngay sau tạo tài khoản), trả fence khởi đầu.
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
        register_presenter(store, account_id);
        (fence, genesis_uuid)
    }

    /// Khẳng định ghi filler family thường (fixture giả phía tầng
    /// gọi test; kho không tự mint khẳng định/băm fingerprint):
    /// `Sensitive`/`ChangeSpaceConfiguration` không genesis,
    /// `resulting_generation` `None`, giữ tham số `space_id` làm
    /// đích nhạy cảm. Family `SpaceCreation` không dùng làm filler
    /// nữa vì ghi sổ trần chặn family đó trước mutex.
    fn sensitive_config_assertion(
        account_id: AccountId,
        operation_uuid: Uuid,
        space_id: SpaceId,
        fingerprint_byte: u8,
    ) -> VerifiedOperationRecordAssertion {
        VerifiedOperationRecordAssertion::from_server_verification(
            account_id,
            operation_uuid,
            OperationFamily::Sensitive,
            OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
            OperationTarget::Sensitive(SensitiveOperationTarget::Space(space_id)),
            Some(SensitiveAction::ChangeSpaceConfiguration { space: space_id }),
            fingerprint(fingerprint_byte),
            OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
            None,
        )
    }

    /// Tra cứu soi gương trục filler của
    /// [`sensitive_config_assertion`].
    fn lookup_sensitive_config(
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
                OperationFamily::Sensitive,
                OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
                OperationTarget::Sensitive(SensitiveOperationTarget::Space(space_id)),
                fingerprint(fingerprint_byte),
                Some(SensitiveAction::ChangeSpaceConfiguration { space: space_id }),
                T0,
            )
            .unwrap()
    }

    /// Khẳng định family `SpaceCreation` thật, **chỉ** cho test pin
    /// cổng chặn ở ghi sổ trần: mục genesis thật seed qua genesis
    /// bound/facade, cấm dùng helper này làm filler ghi thường.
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

    /// Tra cứu trục `SpaceCreation` thật qua
    /// `lookup_account_operation` `#[cfg(test)] pub(crate)`
    /// read-only (không caller production): chứng minh
    /// `operation_id` bị chặn không cháy (`Unseen`); tóm tắt của
    /// nó không phải ack tạo space.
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
                T0,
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

    /// Tạo ô + phát hành lời mời (chủ được `ensure_presenter` trước),
    /// trả fence sau phát hành.
    fn issued_invite(store: &InMemoryDevStore, space_id: SpaceId, owner_id: AccountId) -> u64 {
        issued_invite_with_id(store, space_id, owner_id).0
    }

    /// Như [`issued_invite`] nhưng trả cả ID lời mời đã phát hành,
    /// cho test đường bound bind exact `invite_id`.
    fn issued_invite_with_id(
        store: &InMemoryDevStore,
        space_id: SpaceId,
        owner_id: AccountId,
    ) -> (u64, InviteId) {
        ensure_presenter(store, owner_id);
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(owner_id),
                    ownership(space_id, owner_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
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
        assert_eq!(superseded, None);
        (fence, invite_id)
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
                .account_operation_ledger_generation(&scope(account_id), T0)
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
                .account_operation_ledger_generation(&scope(account_id), T0)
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
                T0,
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
                .account_operation_ledger_generation(&scope(other_account), T0)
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
            lookup_sensitive_config(&store, account_id, operation_uuid, space_id, 7);
        assert_eq!(lookup_fence, fence);
        assert_eq!(outcome, OperationLookupOutcome::Unseen);

        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(fence, 2);
        assert_eq!(applied_sequence(&outcome), 2);

        // Đã ghi exact: ExactRetry kèm tóm tắt, fence vẫn 2.
        let (lookup_fence, outcome) =
            lookup_sensitive_config(&store, account_id, operation_uuid, space_id, 7);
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
                .account_operation_ledger_generation(&scope(account_id), T0)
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
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();

        // Ghi lại exact ở fence hiện tại: AlreadyApplied, fence nguyên.
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert_eq!(outcome, AccountOperationLedgerOutcome::AlreadyApplied);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            fence
        );
    }

    // Cổng family SpaceCreation ở ghi sổ trần, ca cơ bản: genesis +
    // phiên sống + fence đúng vẫn chặn Ledger(InvalidMatrix),
    // fence/generation nguyên, operation_id không cháy.
    #[test]
    fn record_space_creation_family_blocked_basic_no_mutation() {
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();

        let blocked = store
            .record_account_operation(
                &scope(account_id),
                fence,
                space_creation_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap_err();
        assert_eq!(
            blocked,
            StoreError::Ledger(AccountOperationLedgerError::InvalidMatrix)
        );
        assert_eq!(
            blocked.public_code(),
            Some("operation.ledger_not_available")
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            fence
        );
        let (lookup_fence, outcome) =
            lookup_space_creation(&store, account_id, operation_uuid, space_id, 7);
        assert_eq!(lookup_fence, fence);
        assert_eq!(outcome, OperationLookupOutcome::Unseen);

        // Ghi family khác cùng UUID sau đó Applied ở sequence kế
        // genesis: chặn không append mục/đốt operation_id.
        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(fence, 2);
        assert_eq!(applied_sequence(&outcome), 2);
    }

    // Cổng family SpaceCreation thắng mọi trạng thái kho: chưa slot,
    // phiên chết, CAS lệch, slot corrupt, fence tràn — đều
    // InvalidMatrix, không chạm slot/không poison.
    #[test]
    fn record_space_creation_family_block_precedes_store_states() {
        let blocked_error = StoreError::Ledger(AccountOperationLedgerError::InvalidMatrix);
        let store = store();

        // Chưa slot: chặn thắng NotFound.
        let missing_account = AccountId::new();
        assert_eq!(
            store
                .record_account_operation(
                    &scope(missing_account),
                    0,
                    space_creation_assertion(missing_account, Uuid::new_v4(), SpaceId::new(), 7,),
                    at(1),
                )
                .unwrap_err(),
            blocked_error
        );

        // Phiên chết và CAS lệch: chặn thắng ScopeSessionMismatch/
        // CasConflict, fence nguyên, ghi thường sau vẫn Applied.
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let dead_scope = scope_with(account_id, presenter_device(account_id), fresh_session_id());
        assert_eq!(
            store
                .record_account_operation(
                    &dead_scope,
                    fence,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            blocked_error
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence + 99,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            blocked_error
        );
        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                at(1),
            )
            .unwrap();
        assert_eq!(fence, 2);
        assert_eq!(applied_sequence(&outcome), 2);

        // Slot corrupt: chặn không chạm slot (chưa poison), ghi
        // family khác sau mới Poisoned khi dựng lại bản ghi hỏng.
        let corrupt_account = AccountId::new();
        let (corrupt_fence, _) = genesis(&store, corrupt_account, 10);
        store.corrupt_ledger_record_for_test(corrupt_account);
        assert_eq!(
            store
                .record_account_operation(
                    &scope(corrupt_account),
                    corrupt_fence,
                    space_creation_assertion(corrupt_account, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            blocked_error
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(corrupt_account),
                    corrupt_fence,
                    sensitive_config_assertion(corrupt_account, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );

        // Fence tràn u64::MAX: chặn không poison slot.
        let max_account = AccountId::new();
        genesis(&store, max_account, 10);
        store.set_ledger_fence_for_test(max_account, u64::MAX);
        assert_eq!(
            store
                .record_account_operation(
                    &scope(max_account),
                    u64::MAX,
                    space_creation_assertion(max_account, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            blocked_error
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(max_account), T0)
                .unwrap(),
            u64::MAX,
            "chặn ở fence tràn không poison slot"
        );
    }

    // Cổng family SpaceCreation trước cả mutex poison; family khác
    // vẫn chạm mutex và Poisoned như cũ.
    #[test]
    fn record_space_creation_family_block_precedes_mutex_poison() {
        let store = Arc::new(store());
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let poisoner = {
            let store = Arc::clone(&store);
            std::thread::spawn(move || store.poison_mutex_for_test())
        };
        assert!(poisoner.join().is_err());

        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence,
                    space_creation_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::InvalidMatrix)
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence,
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    // Cổng chỉ soi assertion.family(): family SpaceCreation + kind
    // lệch vẫn chặn trước mutex; family khác + kind SpaceCreation
    // qua cổng (scope chưa slot -> NotFound; có slot -> chết
    // InvalidMatrix ở ma trận domain); assertion tài khoản khác
    // family SpaceCreation cũng chặn trước mutex.
    #[test]
    fn record_space_creation_gate_checks_family_only() {
        let blocked_error = StoreError::Ledger(AccountOperationLedgerError::InvalidMatrix);
        let store = store();
        let space_id = SpaceId::new();

        // Family SpaceCreation, kind Sensitive lệch: scope chưa slot
        // vẫn InvalidMatrix (chặn trước NotFound), không phải ma
        // trận domain.
        let missing_account = AccountId::new();
        let family_space_kind_sensitive =
            VerifiedOperationRecordAssertion::from_server_verification(
                missing_account,
                Uuid::new_v4(),
                OperationFamily::SpaceCreation,
                OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
                OperationTarget::Sensitive(SensitiveOperationTarget::Space(space_id)),
                Some(SensitiveAction::ChangeSpaceConfiguration { space: space_id }),
                fingerprint(7),
                OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
                None,
            );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(missing_account),
                    0,
                    family_space_kind_sensitive,
                    at(1)
                )
                .unwrap_err(),
            blocked_error
        );

        // Assertion tài khoản khác family SpaceCreation: chặn trước
        // mutex/NotFound của scope trình diện.
        let other_account = AccountId::new();
        assert_eq!(
            store
                .record_account_operation(
                    &scope(missing_account),
                    0,
                    space_creation_assertion(other_account, Uuid::new_v4(), space_id, 7),
                    at(1),
                )
                .unwrap_err(),
            blocked_error
        );

        // Family Sensitive, kind SpaceCreation trên cùng scope chưa
        // slot: qua cổng nên NotFound, không InvalidMatrix — pin
        // phân biệt cổng soi family với cổng chặn cả kind (trường
        // hợp có slot dưới đây cả hai cách đều InvalidMatrix).
        let missing_family_sensitive_kind_space =
            VerifiedOperationRecordAssertion::from_server_verification(
                missing_account,
                Uuid::new_v4(),
                OperationFamily::Sensitive,
                OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                OperationTarget::Space(space_id),
                None,
                fingerprint(7),
                OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created),
                None,
            );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(missing_account),
                    0,
                    missing_family_sensitive_kind_space,
                    at(1)
                )
                .unwrap_err(),
            StoreError::NotFound
        );

        // Family Sensitive, kind SpaceCreation: qua cổng, chết
        // InvalidMatrix ở ma trận domain; fence nguyên và UUID
        // không cháy (ghi filler cùng UUID sau Applied).
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let operation_uuid = Uuid::new_v4();
        let family_sensitive_kind_space =
            VerifiedOperationRecordAssertion::from_server_verification(
                account_id,
                operation_uuid,
                OperationFamily::Sensitive,
                OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                OperationTarget::Space(space_id),
                None,
                fingerprint(7),
                OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created),
                None,
            );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence,
                    family_sensitive_kind_space,
                    at(1)
                )
                .unwrap_err(),
            blocked_error
        );
        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(fence, 2);
        assert_eq!(applied_sequence(&outcome), 2);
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
                sensitive_config_assertion(account_id, uuid_a, space_a, 7),
                at(1),
            )
            .unwrap();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
                at(2),
            )
            .unwrap();

        // A lại với đích/fingerprint khác: xung đột domain, fence nguyên.
        let conflict = store.record_account_operation(
            &scope(account_id),
            fence,
            sensitive_config_assertion(account_id, uuid_a, SpaceId::new(), 9),
            at(3),
        );
        assert_eq!(
            conflict.unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::OperationConflict)
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            fence
        );
        let (_, outcome) = lookup_sensitive_config(&store, account_id, uuid_a, SpaceId::new(), 9);
        assert_eq!(outcome, OperationLookupOutcome::Conflict);
        // Exact A vẫn ExactRetry: xung đột không phá mục đã ghi.
        let (_, outcome) = lookup_sensitive_config(&store, account_id, uuid_a, space_a, 7);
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
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(fence, 2);

        // Thử lại exact với fence cũ (1): CasConflict, domain không gọi.
        let stale = store.record_account_operation(
            &scope(account_id),
            1,
            sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
            at(2),
        );
        assert_eq!(stale.unwrap_err(), StoreError::CasConflict);
        // Fence tương lai cũng lệch.
        let future = store.record_account_operation(
            &scope(account_id),
            99,
            sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
            at(2),
        );
        assert_eq!(future.unwrap_err(), StoreError::CasConflict);

        // Đọc lại fence rồi thử lại exact: AlreadyApplied, không tăng.
        let current = store
            .account_operation_ledger_generation(&scope(account_id), T0)
            .unwrap();
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                current,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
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
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();

        let full = store.record_account_operation(
            &scope(account_id),
            fence,
            sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
            at(2),
        );
        assert_eq!(
            full.unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::LedgerFull)
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            fence
        );

        // Đầy vẫn thử lại exact được: AlreadyApplied, không tăng fence.
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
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
                        sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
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
            .account_operation_ledger_generation(&scope(account_id), T0)
            .unwrap();
        assert_eq!(current, fence + 1);
        let (_, outcome) = store
            .record_account_operation(
                &scope(account_id),
                current,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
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
                            sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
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
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap();
            let (_, outcome) = store
                .record_account_operation(
                    &scope(account_id),
                    current,
                    sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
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
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            fence + 8
        );
        // Mọi UUID tra cứu exact đều thấy mục của mình.
        for (operation_uuid, space_id) in operations {
            let (_, outcome) =
                lookup_sensitive_config(&store, account_id, operation_uuid, space_id, 7);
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
        ensure_presenter(&store, recipient);
        assert_eq!(fence, 1);

        // Phát hành lại trùng ô không qua insert: AlreadyExists.
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(owner_id),
                    ownership(space_id, owner_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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
        let other = AccountId::new();
        ensure_presenter(&store, other);
        for (who, which_attempt) in [(recipient, JoinAttemptId::new()), (other, attempt)] {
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
                    .invite_slot_generation(&scope(owner_id), space_id, T0)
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
        let recipients: Vec<_> = (0..8).map(|_| AccountId::new()).collect();
        for recipient in &recipients {
            ensure_presenter(&store, *recipient);
        }
        let barrier = Arc::new(Barrier::new(8));

        let handles: Vec<_> = recipients
            .into_iter()
            .map(|recipient| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            fence + 1
        );

        // Người thắng thử lại exact ở fence mới: Retry, không tăng fence.
        let (winner, winner_attempt, _) = consumed[0];
        let current = store
            .invite_slot_generation(&scope(owner_id), space_id, T0)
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
        ensure_presenter(&store, recipient);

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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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
        // Trần phiên 0 bị sổ phiên dùng chung chối lúc dựng.
        assert_eq!(
            crate::session_registry::SessionLedger::new(0).unwrap_err(),
            crate::session_registry::SessionLedgerError::InvalidLimits
        );

        let store = InMemoryDevStore::new(
            DevStoreLimits::new(1, 1, 1).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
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
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            1
        );

        let space_id = SpaceId::new();
        // Chủ ô phải là tài khoản đã genesis (bất biến slot sổ) nên
        // dùng chính account_id: trần ô 1 đầy ở ô thứ hai.
        insert_space_slot_as_owner(&store, space_id, account_id).unwrap();
        assert_eq!(
            insert_space_slot_as_owner(&store, SpaceId::new(), account_id).unwrap_err(),
            StoreError::CapacityFull
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_id), space_id, T0)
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
            sensitive_config_assertion(account_id, operation_uuid, SpaceId::new(), 7),
            at(1),
        );
        assert_eq!(poisoned.unwrap_err(), StoreError::Poisoned);
        // Vĩnh viễn: đọc fence, tra cứu, ghi lại đều Poisoned.
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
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
                    T0
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        // Slot khác không bị ảnh hưởng.
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            1
        );

        // Tamper aggregate lời mời sai space/chủ: tiêu hao poison ô
        // vĩnh viễn, slot khác không bị ảnh hưởng.
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        store.tamper_invite_slot_binding_for_test(space_id);
        let poisoned = store.consume_invite(
            &scope(recipient),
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
        // Ô lời mời khác của cùng chủ không bị ảnh hưởng.
        let other_space_id = SpaceId::new();
        assert_eq!(
            insert_space_slot_as_owner(&store, other_space_id, owner_id).unwrap(),
            0
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), other_space_id, T0)
                .unwrap(),
            0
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

    // Tamper từng trục binding độc lập: sai một trục, đúng trục còn
    // lại, nên kiểm binding bỏ sót một trục nào cũng lộ (consume sẽ
    // chạm domain trên aggregate rỗng thay vì Poisoned ở take).
    #[test]
    fn invite_slot_wrong_space_correct_owner_poisons_on_consume() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let invite_fence = issued_invite(&store, space_id, owner_id);
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);

        store.tamper_invite_slot_space_binding_for_test(space_id);
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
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
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn invite_slot_correct_space_wrong_owner_poisons_on_consume() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let invite_fence = issued_invite(&store, space_id, owner_id);
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);

        store.tamper_invite_slot_owner_binding_for_test(space_id);
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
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
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn invite_slot_active_none_poisons_on_consume() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let invite_fence = issued_invite(&store, space_id, owner_id);
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);

        // Active(None) quan sát ở đầu thao tác là vi phạm bất biến:
        // fence khớp nên qua CAS, take poison ô thay vì gọi domain.
        store.set_invite_slot_active_none_for_test(space_id);
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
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
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn seed_space_slot_bundle_carries_genesis_audit_and_ledger() {
        // Seed qua `plan_space_creation` thẩm quyền giả lập: audit
        // sequence 1 + sổ space generation 3/last sequence 2 đúng
        // `space_id` khóa slot, và bundle qua bất biến take
        // (phát hành lời mời thành công, fence 0 -> 1).
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        assert_eq!(
            insert_space_slot_as_owner(&store, space_id, owner_id).unwrap(),
            0
        );
        assert_eq!(
            store.inspect_space_audit_ledger_for_test(space_id),
            Some((space_id, 1, space_id, 3, 2))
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
        assert_eq!(fence, 1);
        assert_eq!(superseded, None);
    }

    #[test]
    fn audit_destination_axes_pin_deleted_overflow_and_lifecycle_max() {
        // Pin tầng app các trục pre-validate đích audit không
        // dựng được qua seam bundle (pha Deleted cần khẳng
        // định đóng sổ domain không mint ở app, sequence/
        // generation cực trị bất khả thi ở rehydrate): trục
        // thuần chối từng lệch, đạt ở hình genesis lành.
        let ok = |phase, tracked, max, last_sequence, generation, now, collision| {
            audit_destination_axes_prevalidated(
                phase,
                tracked,
                max,
                last_sequence,
                generation,
                now,
                T0,
                Some(T0),
                collision,
            )
        };
        assert!(ok(SpaceAuditLogPhase::Open, 1, 100, 1, 2, at(300), false));
        // Pha Deleted: chối dù mọi trục còn lại lành.
        assert!(!ok(
            SpaceAuditLogPhase::Deleted,
            0,
            100,
            2,
            3,
            at(300),
            false
        ));
        // Tràn sequence/generation audit: chối.
        assert!(!ok(
            SpaceAuditLogPhase::Open,
            1,
            100,
            u64::MAX,
            2,
            at(300),
            false
        ));
        assert!(!ok(
            SpaceAuditLogPhase::Open,
            1,
            100,
            1,
            u64::MAX,
            at(300),
            false
        ));
        // Đầy trần, chưa genesis, đồng hồ lùi, trùng UUID: chối.
        assert!(!ok(
            SpaceAuditLogPhase::Open,
            100,
            100,
            1,
            2,
            at(300),
            false
        ));
        assert!(!ok(SpaceAuditLogPhase::Open, 0, 100, 0, 1, at(300), false));
        assert!(!ok(SpaceAuditLogPhase::Open, 1, 100, 1, 2, at(-1), false));
        assert!(!ok(SpaceAuditLogPhase::Open, 1, 100, 1, 2, at(300), true));
        // Tràn generation/policy_version vòng đời: chối từng
        // trục, đạt ở giá trị thường.
        assert!(lifecycle_join_axes_prevalidated(1, 1));
        assert!(!lifecycle_join_axes_prevalidated(u64::MAX, 1));
        assert!(!lifecycle_join_axes_prevalidated(1, u64::MAX));
    }

    #[test]
    fn transplanted_audit_log_poisons_on_next_take() {
        // Audit của space khác transplant vào bundle: bất biến
        // take lệch `audit_log.space_id()` -> poison slot, domain
        // không chạy.
        let store = store();
        let owner_id = AccountId::new();
        let (first, second) = (SpaceId::new(), SpaceId::new());
        insert_space_slot_as_owner(&store, first, owner_id).unwrap();
        insert_space_slot_as_owner(&store, second, owner_id).unwrap();
        store.swap_space_audit_log_for_test(first, second);
        assert_eq!(
            store
                .issue_invite(
                    &scope(owner_id),
                    first,
                    0,
                    InviteId::new(),
                    T0,
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    T0,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), first, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn transplanted_space_operation_ledger_poisons_on_next_take() {
        // Sổ thao tác phía space của space khác transplant vào
        // bundle: bất biến take lệch
        // `space_operation_ledger.space_id()` -> poison slot.
        let store = store();
        let owner_id = AccountId::new();
        let (first, second) = (SpaceId::new(), SpaceId::new());
        insert_space_slot_as_owner(&store, first, owner_id).unwrap();
        insert_space_slot_as_owner(&store, second, owner_id).unwrap();
        store.swap_space_operation_ledger_for_test(first, second);
        assert_eq!(
            store
                .issue_invite(
                    &scope(owner_id),
                    first,
                    0,
                    InviteId::new(),
                    T0,
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    T0,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), first, T0)
                .unwrap_err(),
            StoreError::Poisoned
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
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(account_id),
                    ownership(SpaceId::new(), account_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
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
            sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
            at(1),
        );
        assert_eq!(result.unwrap_err(), StoreError::Poisoned);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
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

        // Poison cả hai slot (bản ghi sổ hỏng, aggregate lời mời sai
        // binding) + lần dùng kế tiếp.
        store.corrupt_ledger_record_for_test(account_id);
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence,
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        store.tamper_invite_slot_binding_for_test(space_id);
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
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
            insert_space_slot_as_owner(&store, space_id, owner_id).unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
        // Tiêu hao sau poison cũng Poisoned, không hồi phục.
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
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
        let presenter = AccountId::new();
        ensure_presenter(&store, presenter);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(presenter), space_id, T0)
                .unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store
                .consume_invite(
                    &scope(presenter),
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
            StoreError::ScopeMismatch,
            StoreError::ScopeSessionMismatch,
            StoreError::InvalidSessionWindow,
            StoreError::SessionIdAlreadyUsed,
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

        // Người không phải chủ (phiên sống) phát hành: lỗi domain,
        // fence nguyên.
        let stranger = AccountId::new();
        ensure_presenter(&store, stranger);
        let not_owner = store.issue_invite(
            &scope(stranger),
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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

    #[test]
    fn invite_issue_expired_at_now_keeps_fence_and_current_consumable() {
        // Chủ có phiên sống, đúng fence, nhưng lời mời mới hết hiệu lực
        // đúng tại `now` (space_deadline == now > created_at): domain
        // từ chối InviteNotActive, fence/generation giữ nguyên và lời
        // mời hiện tại vẫn tiêu hao được.
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_id);

        let rejected = store.issue_invite(
            &scope(owner_id),
            space_id,
            fence,
            InviteId::new(),
            at(120),
            InviteDeadlineMode::FromCreation {
                space_deadline: at(180),
            },
            invitable(),
            at(180),
        );
        assert_eq!(
            rejected.unwrap_err(),
            StoreError::Invite(InviteError::InviteNotActive)
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, at(180))
                .unwrap(),
            fence
        );

        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        let (fence, outcome) = store
            .consume_invite(
                &scope(recipient),
                space_id,
                fence,
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                invitable(),
                at(180),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
        assert_eq!(fence, 2);
    }

    // --- Security PoC (dữ liệu giả): khóa hành vi fail-closed ---

    #[test]
    fn security_poc_concurrent_capacity_and_same_slot_insert() {
        // Race capacity: trần 4, 16 thread insert slot phân biệt cho cả
        // hai loại slot: đúng 4 thắng, 12 CapacityFull, không evict.
        let store = Arc::new(InMemoryDevStore::new(
            DevStoreLimits::new(4, 4, 4).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        ));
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
        // Genesis bootstrap chưa có phiên: register presenter cho
        // người thắng rồi mới đọc fence được.
        for account_id in &winners {
            register_presenter(&store, *account_id);
        }
        let invite_owner = winners[0];
        for account_id in winners {
            assert_eq!(
                store
                    .account_operation_ledger_generation(&scope(account_id), T0)
                    .unwrap(),
                1,
                "slot thắng không bị evict khi kho đầy"
            );
        }

        // Race ô lời mời: chủ chung là một tài khoản thắng genesis
        // (presenter chung, trần theo chủ = trần toàn cục = 4).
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
                        insert_space_slot_as_owner(&store, space_id, invite_owner),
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
        let store = Arc::new(InMemoryDevStore::new(
            DevStoreLimits::new(4, 4, 4).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        ));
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
        register_presenter(&store, account_id);
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    insert_space_slot_as_owner(&store, space_id, account_id)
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
                            .account_operation_ledger_generation(&scope(account_id), T0)
                            .unwrap();
                        match store.record_account_operation(
                            &scope(account_id),
                            current,
                            sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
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
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            fence + 1
        );
        let (_, outcome) = lookup_sensitive_config(&store, account_id, operation_uuid, space_id, 7);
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
        let recipients: Vec<_> = (0..8).map(|_| AccountId::new()).collect();
        for recipient in &recipients {
            ensure_presenter(&store, *recipient);
        }
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = recipients
            .into_iter()
            .map(|recipient| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                let attempt = JoinAttemptId::new();
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..64 {
                        let current = store
                            .invite_slot_generation(&scope(recipient), space_id, T0)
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            fence + 1
        );
        // Người thắng thử lại exact vẫn Retry, fence không tăng.
        let (winner, winner_attempt, _) = winners[0];
        let current = store
            .invite_slot_generation(&scope(owner_id), space_id, T0)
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
                sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                at(1),
            )
            .unwrap();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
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
                        sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 9),
                        at(3),
                    )
                    .unwrap_err(),
                StoreError::CasConflict,
                "stale fence {stale}"
            );
        }
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            3,
            "CasConflict không poison slot"
        );

        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        ensure_presenter(&store, recipient);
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
                        &scope(recipient),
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            3
        );
        // Fence hiện tại vẫn tiêu hao được: các lần lệch không phá ô.
        let other = AccountId::new();
        ensure_presenter(&store, other);
        let (_, outcome) = store
            .consume_invite(
                &scope(other),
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
            sensitive_config_assertion(account_b, operation_uuid, space_id, 7),
            at(1),
        );
        let error = cross.unwrap_err();
        assert!(matches!(error, StoreError::Ledger(_)), "{error:?}");
        assert_eq!(error.public_code(), Some("operation.ledger_not_available"));
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_a), T0)
                .unwrap(),
            fence_a
        );
        let (_, outcome) = lookup_sensitive_config(&store, account_a, operation_uuid, space_id, 7);
        assert_eq!(outcome, OperationLookupOutcome::Unseen);
        let (_, outcome) = lookup_sensitive_config(&store, account_b, operation_uuid, space_id, 7);
        assert_eq!(outcome, OperationLookupOutcome::Unseen);

        // UUID nil / fingerprint 0 trong khẳng định tự mint cũng bị
        // từ chối, fence nguyên.
        for assertion in [
            sensitive_config_assertion(account_a, Uuid::nil(), SpaceId::new(), 7),
            sensitive_config_assertion(account_a, Uuid::new_v4(), SpaceId::new(), 0),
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
                .account_operation_ledger_generation(&scope(account_a), T0)
                .unwrap(),
            fence_a
        );

        let (_, outcome) = store
            .record_account_operation(
                &scope(account_b),
                fence_b,
                sensitive_config_assertion(account_b, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(applied_sequence(&outcome), 2);
        let (_, outcome) = lookup_sensitive_config(&store, account_a, operation_uuid, space_id, 7);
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
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(1, 1, 1).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let space_id = SpaceId::new();
        // Trần sổ 1: chủ ô là chính account_id (bất biến slot sổ).
        let owner_id = account_id;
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
                    T0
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
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        // Ô lời mời không bị ảnh hưởng bởi poison của sổ, kể cả khi
        // presenter là chính tài khoản có sổ poison (kiểm phiên vẫn
        // chạy ngoài trạng thái poison của bản ghi sổ).
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            invite_fence
        );

        store.tamper_invite_slot_binding_for_test(space_id);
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
                .insert_space_slot(
                    &scope(owner_id),
                    ownership(space_id, owner_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            insert_space_slot_as_owner(&store, SpaceId::new(), owner_id).unwrap_err(),
            StoreError::CapacityFull
        );
        assert_eq!(
            store
                .consume_invite(
                    &scope(owner_id),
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
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        store.set_invite_fence_for_test(space_id, u64::MAX);
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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
                T0,
            )
            .unwrap();
        assert_eq!(fence, u64::MAX);
        assert!(matches!(outcome, OperationLookupOutcome::ExactRetry(_)));
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            u64::MAX
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    u64::MAX,
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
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
                StoreError::ScopeSessionMismatch,
                "StoreError::ScopeSessionMismatch",
                "dev store scope session mismatch",
            ),
            (
                StoreError::InvalidSessionWindow,
                "StoreError::InvalidSessionWindow",
                "dev store invalid session window",
            ),
            (
                StoreError::SessionIdAlreadyUsed,
                "StoreError::SessionIdAlreadyUsed",
                "dev store session id already used",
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
        // Khóa giới hạn đã biết của riêng wrapper CAS `cfg(test)`
        // `consume_invite` dùng trong test này: wrapper không nhận
        // invite_id/token, chỉ space + fence + recipient/attempt/
        // eligibility/context do tầng gọi trình, nên sau khi phát
        // hành lại một recipient bất kỳ có phiên sống (chưa từng
        // thấy lời mời mới) vẫn tiêu hao được lời mời hiện tại nếu
        // tầng gọi trình Eligible. Wrapper này không vào production:
        // đường consume production duy nhất của kho là
        // `consume_invite_bound`, bind exact `invite_id` (assertion
        // lời mời đã supersede không ăn lời mời mới; test bound ở
        // module này + endpoint). Kho vẫn không tự xác thực
        // mã/link mời: resolver/endpoint phải xác thực mã/link +
        // eligibility thật trước khi mint assertion bound, và kho
        // dev chưa nối vào binary.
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            fence
        );

        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        let (_, outcome) = store
            .consume_invite(
                &scope(recipient),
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
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(1, 2, 2).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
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

        // Sổ đã đầy nhưng chủ đã genesis vẫn mở đủ 2 ô lời mời; ô thứ
        // ba mới đầy (trần theo chủ = trần toàn cục = 2).
        let space_a = SpaceId::new();
        let space_b = SpaceId::new();
        assert_eq!(
            insert_space_slot_as_owner(&store, space_a, account_id),
            Ok(0)
        );
        assert_eq!(
            insert_space_slot_as_owner(&store, space_b, account_id),
            Ok(0)
        );
        assert_eq!(
            insert_space_slot_as_owner(&store, SpaceId::new(), account_id).unwrap_err(),
            StoreError::CapacityFull
        );
        // Slot cũ của cả hai loại vẫn đọc được khi kho đầy.
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_id), space_a, T0)
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_id), space_b, T0)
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
                sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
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
                T0,
            )
            .unwrap();
        assert_eq!(fence, u64::MAX);
        assert!(matches!(outcome, OperationLookupOutcome::ExactRetry(_)));
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    u64::MAX,
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 8),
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
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn qa_error_precedence_notfound_cas_then_poisoned() {
        let store = store();
        let missing_account = AccountId::new();
        let missing_space = SpaceId::new();
        let presenter = AccountId::new();
        ensure_presenter(&store, presenter);

        // Slot không tồn tại: presenter phiên sống nhận NotFound bất
        // kể fence trình (0 hay MAX), không lộ thành
        // CasConflict/Poisoned. (Presenter chết/chưa có sổ là
        // ScopeSessionMismatch trước NotFound: test phiên riêng.)
        for fence in [0, u64::MAX] {
            assert_eq!(
                store
                    .record_account_operation(
                        &scope(missing_account),
                        fence,
                        sensitive_config_assertion(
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
                        &scope(presenter),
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
                        &scope(presenter),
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
                    T0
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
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
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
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
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned,
            "đã poison thì Poisoned trước CasConflict"
        );

        store.tamper_invite_slot_binding_for_test(space_id);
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
                    &scope(presenter),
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
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(10),
            )
            .unwrap();
        assert_eq!(applied_sequence(&outcome), 2);

        // Lệch đúng một trục (fingerprint hoặc đích) đã là xung đột ở
        // cả tra cứu lẫn ghi; fence không đổi, mục exact còn nguyên.
        for (target, fingerprint_byte) in [(space_id, 8), (SpaceId::new(), 7)] {
            let (_, outcome) = lookup_sensitive_config(
                &store,
                account_id,
                operation_uuid,
                target,
                fingerprint_byte,
            );
            assert_eq!(outcome, OperationLookupOutcome::Conflict);
            assert_eq!(
                store
                    .record_account_operation(
                        &scope(account_id),
                        fence,
                        sensitive_config_assertion(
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
                .account_operation_ledger_generation(&scope(account_id), T0)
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
                    sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                    at(9),
                )
                .unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::ClockRollback)
        );
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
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
                    sensitive_config_assertion(account_id, fresh_uuid, fresh_space, 9),
                    at(9),
                )
                .unwrap_err(),
            StoreError::Ledger(AccountOperationLedgerError::ClockRollback)
        );
        let (_, outcome) = lookup_sensitive_config(&store, account_id, fresh_uuid, fresh_space, 9);
        assert_eq!(outcome, OperationLookupOutcome::Unseen);
        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, fresh_uuid, fresh_space, 9),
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
        ensure_presenter(&store, owner_id);
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(owner_id),
                    ownership(space_id, owner_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap(),
            0
        );

        // Ô trống: tiêu hao là NoCurrentInvite, fence 0 giữ nguyên,
        // ô vẫn phát hành được ngay sau đó.
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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
                    .invite_slot_generation(&scope(owner_id), space_id, T0)
                    .unwrap(),
                fence
            );
        }

        // Một giây trước hạn lời mời còn hiệu lực (JoinLimitReached
        // xét sau hạn); đúng mốc hết hạn đã là Expired. Cả hai đều
        // không tăng fence và không tiêu hao.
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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
        let other = AccountId::new();
        ensure_presenter(&store, other);
        let (fence, outcome) = store
            .consume_invite(
                &scope(other),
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

        assert_eq!(store.limits(), DevStoreLimits::new(32, 32, 32).unwrap());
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
                .account_operation_ledger_generation(&scope(account_id), T0)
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
                    T0
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    ledger_fence,
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(owner_id),
                    ownership(SpaceId::new(), owner_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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
                    &scope(owner_id),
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
        // Register/revoke phiên cũng fail-closed khi mutex poison.
        assert_eq!(
            store
                .register_session(
                    account_id,
                    presenter_device(account_id),
                    fresh_session_id(),
                    at(0),
                    at(1_000),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .revoke_session(account_id, presenter_session(account_id))
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store.revoke_all_sessions(account_id).unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .revoke_sessions_for_device(account_id, presenter_device(account_id))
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
                    .account_operation_ledger_generation(&scope(account_id), T0)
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
                .account_operation_ledger_generation(&scope(account_b), T0)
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
                    T0
                )
                .unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_a), T0)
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
            .insert_space_slot(
                &scope(account_a),
                ownership(missing_space, account_b),
                fake_space_config_for_test(),
                DeleteMode::Recovery24h,
                T0,
            )
            .unwrap_err();
        assert_eq!(mismatch_missing, StoreError::ScopeMismatch);
        assert_eq!(mismatch_missing.public_code(), None);
        // Không slot nào bị tạo: chủ thật B (đã genesis + phiên) tạo
        // ô cùng space vẫn được.
        ensure_presenter(&store, account_b);
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(account_b),
                    ownership(missing_space, account_b),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap(),
            0
        );

        let mismatch_existing = store
            .insert_space_slot(
                &scope(account_a),
                ownership(missing_space, account_b),
                fake_space_config_for_test(),
                DeleteMode::Recovery24h,
                T0,
            )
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
        ensure_presenter(&store, account_a);
        store.tamper_invite_slot_binding_for_test(poisoned_space);
        assert_eq!(
            store
                .consume_invite(
                    &scope(account_a),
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
                .insert_space_slot(
                    &scope(account_a),
                    ownership(poisoned_space, account_b),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::ScopeMismatch
        );
    }

    #[test]
    fn auth_scope_invite_slots_per_owner_cap_and_poison_counts() {
        // Trần theo chủ chạm trước trần toàn cục: A đầy 2/2 ô theo chủ
        // thì CapacityFull dù toàn cục còn chỗ, B vẫn tạo được.
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(4, 4, 2).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
        let account_a = AccountId::new();
        let account_b = AccountId::new();
        for _ in 0..2 {
            insert_space_slot_as_owner(&store, SpaceId::new(), account_a).unwrap();
        }
        assert_eq!(
            insert_space_slot_as_owner(&store, SpaceId::new(), account_a).unwrap_err(),
            StoreError::CapacityFull
        );
        insert_space_slot_as_owner(&store, SpaceId::new(), account_b).unwrap();

        // Ô poison vẫn chiếm trần theo chủ (không evict/thu hồi): A có
        // trần 1 ô đã poison thì không tạo thêm được, B vẫn tạo được.
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(4, 4, 1).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
        let space_id = SpaceId::new();
        let fence = issued_invite(&store, space_id, account_a);
        ensure_presenter(&store, account_b);
        store.tamper_invite_slot_binding_for_test(space_id);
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
            insert_space_slot_as_owner(&store, SpaceId::new(), account_a).unwrap_err(),
            StoreError::CapacityFull
        );
        insert_space_slot_as_owner(&store, SpaceId::new(), account_b).unwrap();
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
        let stranger = AccountId::new();
        ensure_presenter(&store, stranger);

        assert_eq!(
            store
                .issue_invite(
                    &scope(stranger),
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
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
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            fence
        );

        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        let (_, outcome) = store
            .consume_invite(
                &scope(recipient),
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
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(1, 1, 1).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
        let account_a = AccountId::new();
        let account_b = AccountId::new();
        let space_b = SpaceId::new();
        insert_space_slot_as_owner(&store, space_b, account_b).unwrap();
        for space_id in [SpaceId::new(), space_b] {
            assert_eq!(
                store
                    .insert_space_slot(
                        &scope(account_a),
                        ownership(space_id, account_b),
                        fake_space_config_for_test(),
                        DeleteMode::Recovery24h,
                        T0
                    )
                    .unwrap_err(),
                StoreError::ScopeMismatch
            );
        }
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(account_b),
                    ownership(space_b, account_b),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::AlreadyExists
        );
        // A chưa có slot sổ/phiên: đọc fence là ScopeSessionMismatch
        // (oracle thu hẹp), chủ B phiên sống đọc được.
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_a), space_b, T0)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_b), space_b, T0)
                .unwrap(),
            0
        );

        // Lệch scope lặp lại không tiêu trần theo chủ của người bị
        // khẳng định lẫn trần toàn cục: B vẫn mở đủ trần theo chủ 1,
        // A mở ô còn lại của trần toàn cục 2, người thứ ba mới đầy.
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(4, 2, 1).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
        for _ in 0..3 {
            assert_eq!(
                store
                    .insert_space_slot(
                        &scope(account_a),
                        ownership(SpaceId::new(), account_b),
                        fake_space_config_for_test(),
                        DeleteMode::Recovery24h,
                        T0
                    )
                    .unwrap_err(),
                StoreError::ScopeMismatch
            );
        }
        insert_space_slot_as_owner(&store, SpaceId::new(), account_b).unwrap();
        assert_eq!(
            insert_space_slot_as_owner(&store, SpaceId::new(), account_b).unwrap_err(),
            StoreError::CapacityFull
        );
        insert_space_slot_as_owner(&store, SpaceId::new(), account_a).unwrap();
        let account_c = AccountId::new();
        ensure_presenter(&store, account_c);
        assert_eq!(
            insert_space_slot_as_owner(&store, SpaceId::new(), account_c).unwrap_err(),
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
        ensure_presenter(&store, squatter_b);

        assert_eq!(
            store
                .insert_space_slot(
                    &scope(squatter_b),
                    ownership(space_id, squatter_b),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::AlreadyExists
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(squatter_b), space_id, T0)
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

        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        let (fence, outcome) = store
            .consume_invite(
                &scope(recipient),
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
        let other = AccountId::new();
        ensure_presenter(&store, other);
        let (_, outcome) = store
            .consume_invite(
                &scope(other),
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
    fn qa_genesis_exact_retry_and_reminted_scope_session_mismatch() {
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
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            fence
        );

        // FLIP hành vi cũ: scope mint lại cùng tài khoản nhưng khác
        // thiết bị/phiên chưa register KHÔNG còn qua được: mọi thao
        // tác bind phiên đều ScopeSessionMismatch, exact-retry không
        // nhận ack. Presenter sống trình lại exact mới AlreadyApplied.
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        let reminted = AuthenticatedScope::from_server_verification(
            account_id,
            DeviceId::new(),
            fresh_session_id(),
            at(10_000),
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&reminted, T0)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .lookup_account_operation(
                    &reminted,
                    operation_uuid,
                    OperationFamily::SpaceCreation,
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                    OperationTarget::Space(space_id),
                    fingerprint(7),
                    None,
                    T0,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .record_account_operation(
                    &reminted,
                    fence,
                    sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                    at(2),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        // State nguyên vẹn: presenter sống đọc fence + exact-retry ack.
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            fence
        );
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert_eq!(outcome, AccountOperationLedgerOutcome::AlreadyApplied);

        // Tiêu hao thử lại exact qua scope mint lại của cùng người
        // nhận nhưng phiên chưa register: mismatch, không Retry;
        // presenter sống thử lại exact mới Retry, fence không tăng.
        let invite_space = SpaceId::new();
        let owner_id = AccountId::new();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        let fence = issued_invite(&store, invite_space, owner_id);
        ensure_presenter(&store, recipient);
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
            fresh_session_id(),
            at(10_000),
        );
        assert_eq!(
            store
                .consume_invite(
                    &reminted_recipient,
                    invite_space,
                    fence,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(2),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        let (retry_fence, outcome) = store
            .consume_invite(
                &scope(recipient),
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
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        store.tamper_invite_slot_binding_for_test(space_id);
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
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
                sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                at(1),
            )
            .unwrap();
        assert_eq!(applied_sequence(&outcome), 2);
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_id), space_id, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );

        // Ngược lại: sổ poison, ô lời mời vẫn tạo/phát hành/tiêu hao
        // trọn vẹn.
        let store2 = InMemoryDevStore::new(
            DevStoreLimits::new(4, 4, 4).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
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
                    T0
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store2, space_id, owner_id);
        let recipient = AccountId::new();
        ensure_presenter(&store2, recipient);
        let (_, outcome) = store2
            .consume_invite(
                &scope(recipient),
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
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn qa_documented_residuals_stale_scope_and_invite_generation_oracle() {
        use crate::auth_scope::AuthScopeError;

        // Residual đã ghi ở doc auth_scope: kho KHÔNG tự kiểm
        // require_fresh (endpoint phải gọi trước lần gọi kho đầu
        // tiên), nhưng phiên presenter thì kho kiểm. Genesis
        // bootstrap miễn kiểm phiên nên scope hết tươi + phiên chưa
        // register vẫn genesis được; thao tác kế tiếp mismatch tới
        // khi register phiên đó, rồi hết tươi vẫn qua ở tầng kho.
        let store = store();
        let account_id = AccountId::new();
        let stale_device = DeviceId::new();
        let stale_session = fresh_session_id();
        let stale_scope = AuthenticatedScope::from_server_verification(
            account_id,
            stale_device,
            stale_session,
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
                .insert_space_slot(
                    &stale_scope,
                    ownership(space_id, account_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch,
            "genesis không tự register phiên của scope"
        );
        store
            .register_session(
                account_id,
                stale_device,
                stale_session,
                at(-200_000),
                at(200_000),
            )
            .unwrap();
        assert_eq!(
            store
                .insert_space_slot(
                    &stale_scope,
                    ownership(space_id, account_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap(),
            0,
            "phiên sống nhưng scope hết tươi vẫn qua: require_fresh là cổng endpoint"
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

        // Oracle generation thu hẹp: stranger chưa có slot sổ/phiên
        // nhận ScopeSessionMismatch giống hệt cho space tồn tại lẫn
        // không tồn tại; stranger có phiên sống vẫn đọc được
        // fence/tồn tại (residual chưa hết, endpoint generic +
        // rate-limit).
        let stranger_id = AccountId::new();
        let stranger = scope(stranger_id);
        for probe in [space_id, SpaceId::new()] {
            assert_eq!(
                store
                    .invite_slot_generation(&stranger, probe, T0)
                    .unwrap_err(),
                StoreError::ScopeSessionMismatch
            );
        }
        ensure_presenter(&store, stranger_id);
        assert_eq!(
            store
                .invite_slot_generation(&stranger, space_id, T0)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .invite_slot_generation(&stranger, SpaceId::new(), T0)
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
                .insert_space_slot(
                    &scope(AccountId::new()),
                    ownership(SpaceId::new(), AccountId::new()),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::ScopeMismatch
        );
        let matching_owner = AccountId::new();
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(matching_owner),
                    ownership(SpaceId::new(), matching_owner),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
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
    // --- Bind phiên presenter kho dev (thao tác scope-bound, liệt kê ở doc module) ---

    #[test]
    fn session_register_revoke_lifecycle_and_errors() {
        let store = store();
        let account_id = AccountId::new();
        let device = presenter_device(account_id);
        let session = fresh_session_id();

        // Trước genesis (chưa slot sổ): cả bốn API phiên NotFound.
        assert_eq!(
            store
                .register_session(account_id, device, session, at(0), at(1_000))
                .unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store.revoke_session(account_id, session).unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store.revoke_all_sessions(account_id).unwrap_err(),
            StoreError::NotFound
        );
        assert_eq!(
            store
                .revoke_sessions_for_device(account_id, device)
                .unwrap_err(),
            StoreError::NotFound
        );

        genesis(&store, account_id, 10);
        // Cửa sổ rỗng/âm: InvalidSessionWindow, không ghi bản ghi
        // (register lại cùng định danh với cửa sổ đúng vẫn được).
        for (issued_at, expires_at) in [(at(100), at(100)), (at(100), at(99))] {
            assert_eq!(
                store
                    .register_session(account_id, device, session, issued_at, expires_at)
                    .unwrap_err(),
                StoreError::InvalidSessionWindow
            );
        }
        store
            .register_session(account_id, device, session, at(0), at(10))
            .unwrap();
        // Trùng định danh khi đang sống là SessionIdAlreadyUsed;
        // sau expires_at bản ghi bị prune kèm register nên cấp
        // lại được, đã thu hồi nhưng chưa hết hạn vẫn chối.
        assert_eq!(
            store
                .register_session(account_id, device, session, at(0), at(1_000))
                .unwrap_err(),
            StoreError::SessionIdAlreadyUsed
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(
                    &scope_with(account_id, device, session),
                    at(10),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch,
            "đúng expires_at đã hết hạn"
        );
        store
            .register_session(account_id, device, session, at(20), at(30))
            .unwrap();
        assert_eq!(
            store
                .account_operation_ledger_generation(
                    &scope_with(account_id, device, session),
                    at(25),
                )
                .unwrap(),
            1
        );
        store.revoke_session(account_id, session).unwrap();
        assert_eq!(
            store
                .register_session(account_id, device, session, at(25), at(40))
                .unwrap_err(),
            StoreError::SessionIdAlreadyUsed
        );
        // Qua expires_at của bản ghi đã thu hồi: prune kèm
        // register, định danh cấp lại được.
        store
            .register_session(account_id, device, session, at(30), at(40))
            .unwrap();

        // Revoke idempotent: lặp lại và định danh không tồn tại đều Ok
        // khi slot sổ tồn tại.
        store.revoke_session(account_id, session).unwrap();
        store
            .revoke_session(account_id, fresh_session_id())
            .unwrap();

        // Cùng session_id ở hai tài khoản là hai bản ghi độc lập:
        // thu hồi ở A không giết phiên của B; scope B trình thiết bị
        // của A vẫn mismatch (bind theo tài khoản + thiết bị).
        let other = AccountId::new();
        genesis(&store, other, 10);
        let shared = fresh_session_id();
        let other_device = presenter_device(other);
        store
            .register_session(account_id, device, shared, at(0), at(1_000))
            .unwrap();
        store
            .register_session(other, other_device, shared, at(0), at(1_000))
            .unwrap();
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_with(other, device, shared), T0,)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        store.revoke_session(account_id, shared).unwrap();
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_with(other, other_device, shared), T0,)
                .unwrap(),
            1
        );

        // Revoke theo thiết bị chỉ giết phiên của thiết bị đó;
        // revoke tất cả giết nốt, lặp lại idempotent.
        let device_b = DeviceId::new();
        let session_b = fresh_session_id();
        store
            .register_session(account_id, device_b, session_b, at(0), at(1_000))
            .unwrap();
        store
            .revoke_sessions_for_device(account_id, device)
            .unwrap();
        store
            .revoke_sessions_for_device(account_id, device)
            .unwrap();
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch,
            "presenter bind device đã bị thu hồi theo thiết bị"
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(
                    &scope_with(account_id, device_b, session_b),
                    T0,
                )
                .unwrap(),
            1
        );
        store.revoke_all_sessions(account_id).unwrap();
        store.revoke_all_sessions(account_id).unwrap();
        assert_eq!(
            store
                .account_operation_ledger_generation(
                    &scope_with(account_id, device_b, session_b),
                    T0,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );

        // Đầy trần phiên chưa hết hạn: CapacityFull, không
        // evict phiên cũ.
        let capped = InMemoryDevStore::new(
            DevStoreLimits::new(4, 4, 4).unwrap(),
            crate::session_registry::SessionLedger::new(2).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
        let capped_account = AccountId::new();
        genesis(&capped, capped_account, 10);
        capped
            .register_session(
                capped_account,
                presenter_device(capped_account),
                fresh_session_id(),
                at(0),
                at(1_000),
            )
            .unwrap();
        assert_eq!(
            capped
                .register_session(
                    capped_account,
                    presenter_device(capped_account),
                    fresh_session_id(),
                    at(0),
                    at(1_000),
                )
                .unwrap_err(),
            StoreError::CapacityFull
        );
        assert_eq!(
            capped
                .account_operation_ledger_generation(&scope(capped_account), T0)
                .unwrap(),
            1,
            "phiên cũ nguyên vẹn khi đầy trần"
        );

        // Nhãn Debug/Display che + public_code None cho lỗi phiên mới,
        // kể cả pretty Debug.
        for (error, debug, display) in [
            (
                StoreError::ScopeSessionMismatch,
                "StoreError::ScopeSessionMismatch",
                "dev store scope session mismatch",
            ),
            (
                StoreError::InvalidSessionWindow,
                "StoreError::InvalidSessionWindow",
                "dev store invalid session window",
            ),
            (
                StoreError::SessionIdAlreadyUsed,
                "StoreError::SessionIdAlreadyUsed",
                "dev store session id already used",
            ),
        ] {
            assert_eq!(format!("{error:?}"), debug);
            assert_eq!(format!("{error:#?}"), debug);
            assert_eq!(error.to_string(), display);
            assert_eq!(error.public_code(), None);
        }
    }

    #[test]
    fn session_register_revoke_and_invite_ops_survive_ledger_poison() {
        // Slot sổ poison: register/revoke/kiểm phiên vẫn chạy, thao
        // tác lời mời của presenter đó vẫn chạy; chỉ thao tác sổ của
        // slot poison mới Poisoned (sau kiểm phiên).
        let store = store();
        let account_id = AccountId::new();
        genesis(&store, account_id, 10);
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
                    T0,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );

        let device = DeviceId::new();
        let session = fresh_session_id();
        store
            .register_session(account_id, device, session, at(0), at(1_000))
            .unwrap();
        let live = scope_with(account_id, device, session);
        // Kiểm phiên qua rồi mới Poisoned ở thao tác sổ.
        assert_eq!(
            store
                .account_operation_ledger_generation(&live, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
        // Thao tác lời mời của presenter sổ-poison chạy trọn vẹn.
        let space_id = SpaceId::new();
        assert_eq!(
            store
                .insert_space_slot(
                    &live,
                    ownership(space_id, account_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap(),
            0
        );
        let (fence, _) = store
            .issue_invite(
                &live,
                space_id,
                0,
                InviteId::new(),
                T0,
                InviteDeadlineMode::FromJoin,
                invitable(),
                T0,
            )
            .unwrap();
        assert_eq!(
            store.invite_slot_generation(&live, space_id, T0).unwrap(),
            fence
        );
        // Revoke trên slot poison vẫn chạy và có hiệu lực ngay.
        store.revoke_session(account_id, session).unwrap();
        assert_eq!(
            store
                .invite_slot_generation(&live, space_id, T0)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        store.revoke_all_sessions(account_id).unwrap();
    }

    #[test]
    fn genesis_bootstrap_exempt_then_session_required_duplicate_independent() {
        let store = store();
        let account_id = AccountId::new();
        // Genesis với scope phiên chưa register: bootstrap miễn kiểm.
        let (fence, effect) = store
            .insert_account_operation_ledger_genesis(
                &scope(account_id),
                policy(10),
                Uuid::new_v4(),
                fingerprint(1),
                T0,
            )
            .unwrap();
        assert_eq!(fence, 1);
        assert_eq!(
            effect,
            AccountOperationLedgerEffect::OperationRecorded { sequence: 1 }
        );
        // Seed sessions rỗng, không tự register: thao tác kế mismatch.
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(account_id),
                    ownership(SpaceId::new(), account_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        // Genesis trùng không phụ thuộc phiên trình diện.
        let dead = scope_with(account_id, DeviceId::new(), fresh_session_id());
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &dead,
                    policy(10),
                    Uuid::new_v4(),
                    fingerprint(1),
                    T0,
                )
                .unwrap_err(),
            StoreError::AlreadyExists
        );
        // Register presenter xong thao tác chạy bình thường.
        register_presenter(&store, account_id);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            1
        );
        // Slot poison: genesis trùng vẫn Poisoned bất kể phiên chết.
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
                    T0,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .insert_account_operation_ledger_genesis(
                    &dead,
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
    fn exact_retry_dead_session_no_ack_new_session_acks() {
        // Sổ: Applied xong thu hồi presenter, exact-retry mismatch
        // không ack; phiên mới register ack AlreadyApplied.
        let store = store();
        let account_id = AccountId::new();
        let (fence, _) = genesis(&store, account_id, 10);
        let operation_uuid = Uuid::new_v4();
        let space_id = SpaceId::new();
        let (fence, _) = store
            .record_account_operation(
                &scope(account_id),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(1),
            )
            .unwrap();
        store
            .revoke_session(account_id, presenter_session(account_id))
            .unwrap();
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    fence,
                    sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                    at(2),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        let new_session = fresh_session_id();
        store
            .register_session(
                account_id,
                presenter_device(account_id),
                new_session,
                at(0),
                at(1_000),
            )
            .unwrap();
        let (retry_fence, outcome) = store
            .record_account_operation(
                &scope_with(account_id, presenter_device(account_id), new_session),
                fence,
                sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert_eq!(outcome, AccountOperationLedgerOutcome::AlreadyApplied);

        // Lời mời: Consumed xong thu hồi người nhận, exact-retry
        // mismatch không Retry; phiên mới Retry.
        let invite_space = SpaceId::new();
        let owner_id = AccountId::new();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        let fence = issued_invite(&store, invite_space, owner_id);
        ensure_presenter(&store, recipient);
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
        store.revoke_all_sessions(recipient).unwrap();
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
                    invite_space,
                    fence,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(2),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        let new_session = fresh_session_id();
        store
            .register_session(
                recipient,
                presenter_device(recipient),
                new_session,
                at(0),
                at(1_000),
            )
            .unwrap();
        let (retry_fence, outcome) = store
            .consume_invite(
                &scope_with(recipient, presenter_device(recipient), new_session),
                invite_space,
                fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(2),
            )
            .unwrap();
        assert_eq!(retry_fence, fence);
        assert!(matches!(outcome, ConsumeOutcome::Retry { .. }));
    }

    #[test]
    fn consume_checks_recipient_session_not_owner_session() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        ensure_presenter(&store, recipient);

        // Người nhận chết / chủ sống: mismatch, lời mời chưa tiêu hao.
        store.revoke_all_sessions(recipient).unwrap();
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
                    space_id,
                    fence,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            fence
        );

        // Người nhận sống (phiên mới) / chủ thu hồi hết phiên: vẫn
        // tiêu hao được, sổ chủ không được kiểm ở consume.
        let new_session = fresh_session_id();
        store
            .register_session(
                recipient,
                presenter_device(recipient),
                new_session,
                at(0),
                at(1_000),
            )
            .unwrap();
        store.revoke_all_sessions(owner_id).unwrap();
        let (_, outcome) = store
            .consume_invite(
                &scope_with(recipient, presenter_device(recipient), new_session),
                space_id,
                fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
    }

    /// Dựng scope presenter chết theo nguyên nhân cho ma trận bind
    /// phiên; trả `(scope chết, now trình diện)`. Presenter sống để
    /// retry là `scope(account_id)` cửa sổ rộng ở cùng `now`.
    fn dead_presenter(
        store: &InMemoryDevStore,
        account_id: AccountId,
        cause: &str,
    ) -> (AuthenticatedScope, UnixSeconds) {
        match cause {
            "unregistered" => (
                scope_with(account_id, presenter_device(account_id), fresh_session_id()),
                at(1),
            ),
            "wrong_device" => (
                scope_with(account_id, DeviceId::new(), presenter_session(account_id)),
                at(1),
            ),
            "revoked" => {
                let session = fresh_session_id();
                store
                    .register_session(
                        account_id,
                        presenter_device(account_id),
                        session,
                        at(0),
                        at(1_000),
                    )
                    .unwrap();
                store.revoke_session(account_id, session).unwrap();
                (
                    scope_with(account_id, presenter_device(account_id), session),
                    at(1),
                )
            }
            "expired" => {
                let session = fresh_session_id();
                store
                    .register_session(
                        account_id,
                        presenter_device(account_id),
                        session,
                        at(-100),
                        at(10),
                    )
                    .unwrap();
                (
                    scope_with(account_id, presenter_device(account_id), session),
                    at(10),
                )
            }
            "before_issued" => {
                let session = fresh_session_id();
                store
                    .register_session(
                        account_id,
                        presenter_device(account_id),
                        session,
                        at(100),
                        at(200),
                    )
                    .unwrap();
                (
                    scope_with(account_id, presenter_device(account_id), session),
                    at(1),
                )
            }
            other => panic!("unknown cause {other}"),
        }
    }

    #[test]
    fn session_bind_matrix_seven_ops_dead_presenter_state_intact_live_retry() {
        // Ma trận 7 thao tác bind phiên × 5 nguyên nhân chết: mọi
        // nguyên nhân gộp ScopeSessionMismatch, state nguyên vẹn,
        // retry presenter sống ở cùng now thành công.
        for cause in [
            "unregistered",
            "wrong_device",
            "revoked",
            "expired",
            "before_issued",
        ] {
            // 1) account_operation_ledger_generation (sổ chính scope).
            {
                let store = store();
                let account_id = AccountId::new();
                genesis(&store, account_id, 10);
                let (dead, now) = dead_presenter(&store, account_id, cause);
                assert_eq!(
                    store
                        .account_operation_ledger_generation(&dead, now)
                        .unwrap_err(),
                    StoreError::ScopeSessionMismatch,
                    "generation/{cause}"
                );
                assert_eq!(
                    store
                        .account_operation_ledger_generation(&scope(account_id), now)
                        .unwrap(),
                    1,
                    "generation retry/{cause}"
                );
            }
            // 2) lookup_account_operation (sổ chính scope).
            {
                let store = store();
                let account_id = AccountId::new();
                let (_, genesis_uuid) = genesis(&store, account_id, 10);
                let (dead, now) = dead_presenter(&store, account_id, cause);
                let lookup = |scope: &AuthenticatedScope| {
                    store.lookup_account_operation(
                        scope,
                        genesis_uuid,
                        OperationFamily::AccountCreation,
                        OperationKind::AccountCreation(
                            duovault_domain::operation_ledger::AccountCreationOperationKind::Create,
                        ),
                        OperationTarget::Account(account_id),
                        fingerprint(1),
                        None,
                        now,
                    )
                };
                assert_eq!(
                    lookup(&dead).unwrap_err(),
                    StoreError::ScopeSessionMismatch,
                    "lookup/{cause}"
                );
                let (fence, outcome) = lookup(&scope(account_id)).unwrap();
                assert_eq!(fence, 1, "lookup retry fence/{cause}");
                assert!(
                    matches!(outcome, OperationLookupOutcome::ExactRetry(_)),
                    "lookup retry/{cause}"
                );
            }
            // 3) record_account_operation (sổ chính scope).
            {
                let store = store();
                let account_id = AccountId::new();
                let (fence, _) = genesis(&store, account_id, 10);
                let operation_uuid = Uuid::new_v4();
                let space_id = SpaceId::new();
                let (dead, now) = dead_presenter(&store, account_id, cause);
                assert_eq!(
                    store
                        .record_account_operation(
                            &dead,
                            fence,
                            sensitive_config_assertion(account_id, operation_uuid, space_id, 7,),
                            now,
                        )
                        .unwrap_err(),
                    StoreError::ScopeSessionMismatch,
                    "record/{cause}"
                );
                // State nguyên: mục chưa ghi, fence nguyên.
                let (_, outcome) =
                    lookup_sensitive_config(&store, account_id, operation_uuid, space_id, 7);
                assert_eq!(
                    outcome,
                    OperationLookupOutcome::Unseen,
                    "record state/{cause}"
                );
                let (retry_fence, outcome) = store
                    .record_account_operation(
                        &scope(account_id),
                        fence,
                        sensitive_config_assertion(account_id, operation_uuid, space_id, 7),
                        now,
                    )
                    .unwrap();
                assert_eq!(retry_fence, fence + 1, "record retry fence/{cause}");
                assert_eq!(applied_sequence(&outcome), 2, "record retry/{cause}");
            }
            // 4) insert_space_slot (chủ).
            {
                let store = store();
                let owner_id = AccountId::new();
                ensure_presenter(&store, owner_id);
                let space_id = SpaceId::new();
                let (dead, now) = dead_presenter(&store, owner_id, cause);
                assert_eq!(
                    store
                        .insert_space_slot(
                            &dead,
                            ownership(space_id, owner_id),
                            fake_space_config_for_test(),
                            DeleteMode::Recovery24h,
                            now
                        )
                        .unwrap_err(),
                    StoreError::ScopeSessionMismatch,
                    "insert/{cause}"
                );
                // Ô chưa bị tạo: retry sống tạo được cùng space.
                assert_eq!(
                    store
                        .insert_space_slot(
                            &scope(owner_id),
                            ownership(space_id, owner_id),
                            fake_space_config_for_test(),
                            DeleteMode::Recovery24h,
                            now
                        )
                        .unwrap(),
                    0,
                    "insert retry/{cause}"
                );
            }
            // 5) invite_slot_generation (người đọc).
            {
                let store = store();
                let space_id = SpaceId::new();
                let owner_id = AccountId::new();
                let fence = issued_invite(&store, space_id, owner_id);
                let reader = AccountId::new();
                ensure_presenter(&store, reader);
                let (dead, now) = dead_presenter(&store, reader, cause);
                assert_eq!(
                    store
                        .invite_slot_generation(&dead, space_id, now)
                        .unwrap_err(),
                    StoreError::ScopeSessionMismatch,
                    "invite generation/{cause}"
                );
                assert_eq!(
                    store
                        .invite_slot_generation(&scope(reader), space_id, now)
                        .unwrap(),
                    fence,
                    "invite generation retry/{cause}"
                );
            }
            // 6) issue_invite (actor chủ; kiểm theo now).
            {
                let store = store();
                let space_id = SpaceId::new();
                let owner_id = AccountId::new();
                let fence = issued_invite(&store, space_id, owner_id);
                let invite_id = InviteId::new();
                let (dead, now) = dead_presenter(&store, owner_id, cause);
                assert_eq!(
                    store
                        .issue_invite(
                            &dead,
                            space_id,
                            fence,
                            invite_id,
                            now,
                            InviteDeadlineMode::FromJoin,
                            invitable(),
                            now,
                        )
                        .unwrap_err(),
                    StoreError::ScopeSessionMismatch,
                    "issue/{cause}"
                );
                assert_eq!(
                    store
                        .invite_slot_generation(&scope(owner_id), space_id, now)
                        .unwrap(),
                    fence,
                    "issue state/{cause}"
                );
                // Cùng invite_id retry sống thành công: domain chưa
                // từng được gọi ở lần chết.
                let (retry_fence, superseded) = store
                    .issue_invite(
                        &scope(owner_id),
                        space_id,
                        fence,
                        invite_id,
                        now,
                        InviteDeadlineMode::FromJoin,
                        invitable(),
                        now,
                    )
                    .unwrap();
                assert_eq!(retry_fence, fence + 1, "issue retry fence/{cause}");
                assert!(superseded.is_some(), "issue retry/{cause}");
            }
            // 7) consume_invite (người nhận; không kiểm sổ chủ).
            {
                let store = store();
                let space_id = SpaceId::new();
                let owner_id = AccountId::new();
                let recipient = AccountId::new();
                let attempt = JoinAttemptId::new();
                let fence = issued_invite(&store, space_id, owner_id);
                ensure_presenter(&store, recipient);
                let (dead, now) = dead_presenter(&store, recipient, cause);
                assert_eq!(
                    store
                        .consume_invite(
                            &dead,
                            space_id,
                            fence,
                            attempt,
                            JoinEligibility::Eligible,
                            invitable(),
                            now,
                        )
                        .unwrap_err(),
                    StoreError::ScopeSessionMismatch,
                    "consume/{cause}"
                );
                assert_eq!(
                    store
                        .invite_slot_generation(&scope(owner_id), space_id, now)
                        .unwrap(),
                    fence,
                    "consume state/{cause}"
                );
                let (retry_fence, outcome) = store
                    .consume_invite(
                        &scope(recipient),
                        space_id,
                        fence,
                        attempt,
                        JoinEligibility::Eligible,
                        invitable(),
                        now,
                    )
                    .unwrap();
                assert_eq!(retry_fence, fence + 1, "consume retry fence/{cause}");
                assert_eq!(outcome, ConsumeOutcome::Consumed, "consume retry/{cause}");
            }
        }
    }

    #[test]
    fn session_bind_no_ledger_presenter_ledger_notfound_invite_mismatch() {
        // Presenter không có slot sổ: thao tác sổ là NotFound của
        // chính presenter (thắng kiểm phiên), thao tác lời mời là
        // ScopeSessionMismatch gộp. Genesis + register xong retry
        // sống qua được cả tám.
        let store = store();
        let account_id = AccountId::new();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let invite_fence = issued_invite(&store, space_id, owner_id);

        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap_err(),
            StoreError::NotFound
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
                    T0,
                )
                .unwrap_err(),
            StoreError::NotFound
        );
        let operation_uuid = Uuid::new_v4();
        let target_space = SpaceId::new();
        assert_eq!(
            store
                .record_account_operation(
                    &scope(account_id),
                    1,
                    sensitive_config_assertion(account_id, operation_uuid, target_space, 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::NotFound
        );
        let own_space = SpaceId::new();
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(account_id),
                    ownership(own_space, account_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_id), space_id, T0)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .issue_invite(
                    &scope(account_id),
                    space_id,
                    invite_fence,
                    InviteId::new(),
                    at(1),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        let attempt = JoinAttemptId::new();
        assert_eq!(
            store
                .consume_invite(
                    &scope(account_id),
                    space_id,
                    invite_fence,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );

        // Retry sống sau genesis + register: sổ đọc/ghi/tra được, ô
        // riêng tạo được, fence lời mời người khác đọc được, phát
        // hành vào ô người khác qua kiểm phiên rồi mới NotOwner,
        // tiêu hao được.
        ensure_presenter(&store, account_id);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            1
        );
        let (fence, outcome) = store
            .record_account_operation(
                &scope(account_id),
                1,
                sensitive_config_assertion(account_id, operation_uuid, target_space, 7),
                at(1),
            )
            .unwrap();
        assert_eq!(applied_sequence(&outcome), 2);
        let (_, outcome) =
            lookup_sensitive_config(&store, account_id, operation_uuid, target_space, 7);
        assert!(matches!(outcome, OperationLookupOutcome::ExactRetry(_)));
        assert_eq!(fence, 2);
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(account_id),
                    ownership(own_space, account_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(account_id), space_id, T0)
                .unwrap(),
            invite_fence
        );
        assert_eq!(
            store
                .issue_invite(
                    &scope(account_id),
                    space_id,
                    invite_fence,
                    InviteId::new(),
                    at(1),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Invite(InviteError::NotOwner)
        );
        let (_, outcome) = store
            .consume_invite(
                &scope(account_id),
                space_id,
                invite_fence,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);
    }

    #[test]
    fn session_oracle_order_dead_presenter_wins_and_never_poisons() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        let (dead_recipient, now) = dead_presenter(&store, recipient, "revoked");
        let (dead_owner, _) = dead_presenter(&store, owner_id, "unregistered");
        let missing_space = SpaceId::new();

        // Phiên chết thắng invite NotFound ở mọi thao tác đọc/ghi ô
        // (generation/issue/consume CAS/consume bound/cancel bound).
        assert_eq!(
            store
                .invite_slot_generation(&dead_recipient, missing_space, now)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .issue_invite(
                    &dead_owner,
                    missing_space,
                    0,
                    InviteId::new(),
                    now,
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .consume_invite(
                    &dead_recipient,
                    missing_space,
                    0,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .consume_invite_bound(
                    &dead_recipient,
                    missing_space,
                    InviteId::new(),
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .cancel_invite_bound(&dead_owner, missing_space, InviteId::new(), now)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        // Phiên chết thắng AlreadyExists (insert ô đã có) và
        // CasConflict (fence lệch) và JoinLimitReached.
        assert_eq!(
            store
                .insert_space_slot(
                    &dead_owner,
                    ownership(space_id, owner_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    now
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .issue_invite(
                    &dead_owner,
                    space_id,
                    fence + 9,
                    InviteId::new(),
                    now,
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .consume_invite(
                    &dead_recipient,
                    space_id,
                    fence + 9,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .consume_invite(
                    &dead_recipient,
                    space_id,
                    fence,
                    JoinAttemptId::new(),
                    JoinEligibility::JoinLimitReached,
                    invitable(),
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        // Phiên chết thắng NotOwner: stranger chết phát hành vào ô
        // người khác là mismatch, không lộ NotOwner.
        let stranger = AccountId::new();
        ensure_presenter(&store, stranger);
        let (dead_stranger, _) = dead_presenter(&store, stranger, "expired");
        assert_eq!(
            store
                .issue_invite(
                    &dead_stranger,
                    space_id,
                    fence,
                    InviteId::new(),
                    at(10),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(10),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        // State nguyên vẹn sau mọi lần chết.
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            fence
        );

        // Phiên chết thắng trần đầy ở insert (không lộ CapacityFull).
        let capped = InMemoryDevStore::new(
            DevStoreLimits::new(4, 1, 1).unwrap(),
            crate::session_registry::SessionLedger::new(4).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        );
        let capped_owner = AccountId::new();
        insert_space_slot_as_owner(&capped, SpaceId::new(), capped_owner).unwrap();
        let (dead_capped, capped_now) = dead_presenter(&capped, capped_owner, "revoked");
        assert_eq!(
            capped
                .insert_space_slot(
                    &dead_capped,
                    ownership(SpaceId::new(), capped_owner),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    capped_now
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            insert_space_slot_as_owner(&capped, SpaceId::new(), capped_owner).unwrap_err(),
            StoreError::CapacityFull,
            "presenter sống mới thấy trần đầy"
        );

        // Phiên chết thắng Poisoned của ô đã poison (insert/generation/
        // issue/consume), presenter sống mới thấy Poisoned.
        store.tamper_invite_slot_binding_for_test(space_id);
        assert_eq!(
            store
                .insert_space_slot(
                    &dead_owner,
                    ownership(space_id, owner_id),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    now
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .invite_slot_generation(&dead_recipient, space_id, now)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .consume_invite(
                    &dead_recipient,
                    space_id,
                    fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch,
            "phiên chết không chạm aggregate sai binding nên chưa poison ô"
        );
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
                    space_id,
                    fence,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    now,
                )
                .unwrap_err(),
            StoreError::Poisoned,
            "presenter sống mới lộ poison"
        );
        assert_eq!(
            store
                .issue_invite(
                    &dead_owner,
                    space_id,
                    fence,
                    InviteId::new(),
                    now,
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );

        // Phiên chết không poison slot qua fence tràn: fence MAX +
        // presenter chết là mismatch và fence vẫn MAX đọc được bằng
        // presenter sống; ghi sống ở MAX mới poison.
        let store2 = self::store();
        let account_id = AccountId::new();
        genesis(&store2, account_id, 10);
        store2.set_ledger_fence_for_test(account_id, u64::MAX);
        let (dead, now) = dead_presenter(&store2, account_id, "revoked");
        assert_eq!(
            store2
                .record_account_operation(
                    &dead,
                    u64::MAX,
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store2
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            u64::MAX,
            "phiên chết không poison slot sổ"
        );
        assert_eq!(
            store2
                .record_account_operation(
                    &scope(account_id),
                    u64::MAX,
                    sensitive_config_assertion(account_id, Uuid::new_v4(), SpaceId::new(), 7),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );

        // Bản ghi sổ hỏng + phiên chết: mismatch, slot chưa poison;
        // presenter sống tra cứu mới poison.
        let store3 = self::store();
        let account_id = AccountId::new();
        genesis(&store3, account_id, 10);
        store3.corrupt_ledger_record_for_test(account_id);
        let (dead, now) = dead_presenter(&store3, account_id, "unregistered");
        assert_eq!(
            store3
                .lookup_account_operation(
                    &dead,
                    Uuid::new_v4(),
                    OperationFamily::SpaceCreation,
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                    OperationTarget::Space(SpaceId::new()),
                    fingerprint(7),
                    None,
                    now,
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store3
                .account_operation_ledger_generation(&scope(account_id), T0)
                .unwrap(),
            1,
            "generation không dựng lại bản ghi nên chưa poison"
        );
        assert_eq!(
            store3
                .lookup_account_operation(
                    &scope(account_id),
                    Uuid::new_v4(),
                    OperationFamily::SpaceCreation,
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                    OperationTarget::Space(SpaceId::new()),
                    fingerprint(7),
                    None,
                    T0,
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn session_scope_mismatch_wins_mutex_poison_and_dead_session() {
        // ScopeMismatch kiểm trước mutex: thắng cả mutex poison lẫn
        // phiên chết/chưa có sổ của cả hai phía; chủ khớp scope nhưng
        // phiên chết vẫn Poisoned (mutex trước kiểm phiên).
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
                .insert_space_slot(
                    &scope(AccountId::new()),
                    ownership(SpaceId::new(), AccountId::new()),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::ScopeMismatch
        );
        let matching_owner = AccountId::new();
        assert_eq!(
            store
                .insert_space_slot(
                    &scope(matching_owner),
                    ownership(SpaceId::new(), matching_owner),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    T0
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn issue_session_checked_by_now_not_created_at() {
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let fence = issued_invite(&store, space_id, owner_id);

        // Phiên hết hạn ở at(50): created_at at(1) trong cửa sổ nhưng
        // now at(60) ngoài cửa sổ là mismatch.
        let expiring = fresh_session_id();
        store
            .register_session(
                owner_id,
                presenter_device(owner_id),
                expiring,
                at(0),
                at(50),
            )
            .unwrap();
        assert_eq!(
            store
                .issue_invite(
                    &scope_with(owner_id, presenter_device(owner_id), expiring),
                    space_id,
                    fence,
                    InviteId::new(),
                    at(1),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(60),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        // Phiên chưa tới issued_at at(100): created_at at(150) trong
        // cửa sổ nhưng now at(60) trước cửa sổ là mismatch.
        let future = fresh_session_id();
        store
            .register_session(
                owner_id,
                presenter_device(owner_id),
                future,
                at(100),
                at(200),
            )
            .unwrap();
        assert_eq!(
            store
                .issue_invite(
                    &scope_with(owner_id, presenter_device(owner_id), future),
                    space_id,
                    fence,
                    InviteId::new(),
                    at(150),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(60),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        // Fence nguyên vẹn; presenter sống phát hành ở now at(60)
        // được (created_at = now).
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            fence
        );
        let (fence, superseded) = store
            .issue_invite(
                &scope(owner_id),
                space_id,
                fence,
                InviteId::new(),
                at(60),
                InviteDeadlineMode::FromJoin,
                invitable(),
                at(60),
            )
            .unwrap();
        assert_eq!(fence, 2);
        assert!(superseded.is_some());
    }

    #[test]
    fn session_concurrent_shared_presenter_and_after_revoke_mismatch() {
        // Presenter chung nhiều thread: đúng một Consumed, còn lại
        // CasConflict; register cùng session_id đua nhau đúng một Ok.
        let store = Arc::new(store());
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        let fence = issued_invite(&store, space_id, owner_id);
        ensure_presenter(&store, recipient);
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    store.consume_invite(
                        &scope(recipient),
                        space_id,
                        fence,
                        attempt,
                        JoinEligibility::Eligible,
                        invitable(),
                        at(1),
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Ok((_, ConsumeOutcome::Consumed))))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(StoreError::CasConflict)))
                .count(),
            7
        );

        let shared_session = fresh_session_id();
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    store.register_session(
                        recipient,
                        presenter_device(recipient),
                        shared_session,
                        at(0),
                        at(1_000),
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(StoreError::SessionIdAlreadyUsed)))
                .count(),
            7
        );

        // Sau revoke_all presenter chung chết ở mọi thao tác bind.
        store.revoke_all_sessions(recipient).unwrap();
        assert_eq!(
            store
                .invite_slot_generation(&scope(recipient), space_id, T0)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(recipient), T0)
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
        assert_eq!(
            store
                .consume_invite(
                    &scope(recipient),
                    space_id,
                    fence + 1,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(2),
                )
                .unwrap_err(),
            StoreError::ScopeSessionMismatch
        );
    }

    #[test]
    fn bound_consume_fence_max_mismatch_cas_no_poison_then_match_limit_poisons() {
        // Đường bound ở fence MAX: exact-id lệch bị chặn trước
        // `checked_add`/domain nên CasConflict và ô không poison;
        // exact-id khớp thì `checked_add` tràn trước domain nên
        // Poisoned (không phải JoinLimitReached của domain).
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let (_, invite_id) = issued_invite_with_id(&store, space_id, owner_id);
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        store.set_invite_fence_for_test(space_id, u64::MAX);

        assert_eq!(
            store
                .consume_invite_bound(
                    &scope(recipient),
                    space_id,
                    InviteId::new(),
                    JoinAttemptId::new(),
                    JoinEligibility::JoinLimitReached,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::CasConflict
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap(),
            u64::MAX,
            "exact-id lệch ở fence MAX không poison ô"
        );

        assert_eq!(
            store
                .consume_invite_bound(
                    &scope(recipient),
                    space_id,
                    invite_id,
                    JoinAttemptId::new(),
                    JoinEligibility::JoinLimitReached,
                    invitable(),
                    at(1),
                )
                .unwrap_err(),
            StoreError::Poisoned,
            "bound khớp ở fence MAX: tràn fence trước domain, không JoinLimitReached"
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .consume_invite_bound(
                    &scope(recipient),
                    space_id,
                    invite_id,
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    invitable(),
                    at(2),
                )
                .unwrap_err(),
            StoreError::Poisoned,
            "ô đã poison không hồi phục ở đường bound"
        );
    }

    #[test]
    fn bound_consume_retry_at_fence_max_poisons_not_retry() {
        // Exact-retry cùng tài khoản + cùng attempt vốn trả Retry,
        // nhưng ở fence MAX `checked_add` chạy trước domain nên ô
        // poison thay vì Retry (endpoint ánh xạ Poisoned thành
        // Invalid generic; doc invite_endpoint).
        let store = store();
        let space_id = SpaceId::new();
        let owner_id = AccountId::new();
        let (_, invite_id) = issued_invite_with_id(&store, space_id, owner_id);
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        let attempt = JoinAttemptId::new();
        let (fence, outcome) = store
            .consume_invite_bound(
                &scope(recipient),
                space_id,
                invite_id,
                attempt,
                JoinEligibility::Eligible,
                invitable(),
                at(1),
            )
            .unwrap();
        assert_eq!((fence, outcome), (2, ConsumeOutcome::Consumed));

        store.set_invite_fence_for_test(space_id, u64::MAX);
        assert_eq!(
            store
                .consume_invite_bound(
                    &scope(recipient),
                    space_id,
                    invite_id,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(2),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .invite_slot_generation(&scope(owner_id), space_id, T0)
                .unwrap_err(),
            StoreError::Poisoned
        );
        assert_eq!(
            store
                .consume_invite_bound(
                    &scope(recipient),
                    space_id,
                    invite_id,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(3),
                )
                .unwrap_err(),
            StoreError::Poisoned
        );
    }

    #[test]
    fn bound_consume_binding_tamper_and_active_none_poison_permanently() {
        // Đường bound trên aggregate sai binding / Active(None):
        // take poison ô vĩnh viễn trước exact-id/checked_add/domain
        // (kể cả eligibility chạm trần cũng Poisoned, không
        // JoinLimitReached), generation/bound sau đó đều Poisoned.
        let store = store();
        let recipient = AccountId::new();
        ensure_presenter(&store, recipient);
        type Tamper = fn(&InMemoryDevStore, SpaceId);
        let cases: [(&str, Tamper); 2] = [
            (
                "binding lệch",
                InMemoryDevStore::tamper_invite_slot_binding_for_test,
            ),
            (
                "Active(None)",
                InMemoryDevStore::set_invite_slot_active_none_for_test,
            ),
        ];
        for (name, tamper) in cases {
            let space_id = SpaceId::new();
            let owner_id = AccountId::new();
            let (_, invite_id) = issued_invite_with_id(&store, space_id, owner_id);
            tamper(&store, space_id);
            assert_eq!(
                store
                    .consume_invite_bound(
                        &scope(recipient),
                        space_id,
                        invite_id,
                        JoinAttemptId::new(),
                        JoinEligibility::JoinLimitReached,
                        invitable(),
                        at(1),
                    )
                    .unwrap_err(),
                StoreError::Poisoned,
                "{name}: bound consume phải poison ô"
            );
            assert_eq!(
                store
                    .invite_slot_generation(&scope(owner_id), space_id, T0)
                    .unwrap_err(),
                StoreError::Poisoned,
                "{name}: generation sau poison"
            );
            assert_eq!(
                store
                    .consume_invite_bound(
                        &scope(recipient),
                        space_id,
                        invite_id,
                        JoinAttemptId::new(),
                        JoinEligibility::Eligible,
                        invitable(),
                        at(2),
                    )
                    .unwrap_err(),
                StoreError::Poisoned,
                "{name}: bound consume không hồi phục ô"
            );
        }
    }
}
