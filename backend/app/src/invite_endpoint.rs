//! Endpoint lời mời fake, hẹp đúng sáu thao tác:
//! [`InviteEndpoint::generation`] (đọc fence CAS của ô, phía
//! chủ), [`InviteEndpoint::issue_invite`] (phát hành lời mời
//! mới, lời mời cũ còn hiệu lực tự bị thay theo ngữ nghĩa
//! `issue_new` của domain, phía chủ),
//! [`InviteEndpoint::consume_invite`] (tiêu hao **bind exact**
//! một `invite_id` cho đúng một tài khoản người nhận, phía
//! người nhận), [`InviteEndpoint::cancel_invite`] (hủy
//! **bind exact** một `invite_id`, phía chủ) và
//! [`InviteEndpoint::reject_join`] (chủ từ chối **bind exact**
//! lần thử đang chờ của một `invite_id`, đúng người
//! nhận/attempt, kết cục hard-code `Rejected`) và
//! [`InviteEndpoint::complete_join`] (chủ hoàn tất tham gia
//! **composite** bind exact space/lời mời/ứng viên/attempt:
//! membership + ghi `Accepted` + vòng đời + mốc cấu hình + sổ
//! ứng viên trong một critical section của kho, eligibility suy
//! trong khóa). Dữ liệu giả/in-memory qua
//! [`InMemoryDevStore`], chưa nối binary/router/`main`, không
//! phải bằng chứng G1/production/AC nào, không tick gate/nâng
//! AC/khóa crypto.
//!
//! # BLOCK tường minh (không thuộc phần này)
//!
//! Không `replace` (phát hành qua `issue_invite` đã tự
//! supersede lời mời cũ còn hiệu lực — đó là replace đúng
//! nghĩa sản phẩm; endpoint nhận `Invite` dựng sẵn của domain
//! `replace` là biến thể yếu bị BLOCK, không có đường mint
//! song song), không ghi kết cục `Accepted` trần/
//! `VerificationFailed`/người ghi hệ thống (`System`)/ghi lại
//! `Pending`/record outcome tổng quát nhận tham số kết cục
//! hay người ghi ở endpoint/store (chỉ `reject_join`
//! hard-code `Rejected` bởi chủ trong kho và `complete_join`
//! composite hard-code `Accepted` bởi chủ kèm membership/vòng
//! đời/sổ ứng viên trong cùng khóa — không đường `Accepted`
//! trần tách rời), không tạo slot space (insert) ở endpoint; không
//! HTTP/router/DTO, không mã/link mời thật, không băm (hash)
//! mã mời. Rate-limit **thu hẹp đúng hai thao tác, hai
//! bucket riêng**: `generation` đọc fence qua admission một
//! trục account-chủ 60/giờ
//! ([`crate::invite_generation_rate_limiter`], CTO-AUTH-01
//! bổ sung 25/12/2026; đọc fence không tạo mã/link/
//! notification, chi phí spam là probe derivation +
//! contention guard bundles, cấm polling fence quá 60/giờ)
//! và `issue_invite` qua admission một trục account-chủ
//! 10/giờ ([`crate::invite_issue_rate_limiter`], CTO-AUTH-01
//! bổ sung 24/12/2026), cấm chung bucket/hằng giữa hai
//! limiter; `consume_invite`/`cancel_invite`/`reject_join`/
//! `complete_join` cố ý không gác ở endpoint
//! (lý do ở doc hai limiter: hủy là thu hồi fail-safe cấm
//! gác mọi hình thức quota, đoán mã/link là rate-limit
//! resolver trước mint assertion chứ không phải gác consume
//! theo người nhận, từ chối/hoàn tất lần thử đang chờ là
//! quyết định của chủ cấm gác quota phát hành/đọc;
//! component pre-resolver
//! [`crate::invite_consume_rate_limiter`] hai trục thiết
//! bị/IP đã nối composite fake
//! [`crate::invite_presentation_endpoint`] trước seam
//! resolve, chưa resolver thật) — không gác chung sáu thao
//! tác, không trục space/invite/recipient/email/device/IP/
//! session/toàn cục. Method slot space của kho dev
//! (`invite_slot_generation`, `issue_invite`,
//! `consume_invite_bound`, `cancel_invite_bound`,
//! `reject_join_bound`, `complete_join_bound`,
//! `create_space_genesis_bound`) đều `pub(crate)`, riêng
//! wrapper CAS `consume_invite` + seed `insert_space_slot`
//! của kho chỉ còn `cfg(test)` cho fixture trong crate: ngoài
//! crate là sáu thao tác endpoint này + facade genesis space
//! riêng, và đường
//! consume/cancel/reject/complete production duy nhất của kho
//! là bound
//! exact invite qua endpoint này, và đường ghi `Accepted` duy
//! nhất là composite `complete_join_bound` qua endpoint này
//! (không cancel/reject-current
//! trần: hủy/từ chối không bind exact có thể giết/từ chối lời
//! mời/lần thử mới vừa thay cái định hủy/từ chối). **BLOCK
//! expose HTTP** sáu thao tác
//! này khi chưa có xác thực thật, DTO, mã/link mời thật kèm
//! hash + resolver nối admission trình mã/link đứng trước
//! vẫn nguyên: trần phát hành account-chủ chỉ chặn
//! supersede spam của một chủ (10/giờ cửa sổ trượt, burst
//! biên tối đa 20, không trần ngày), trần đọc fence chặn
//! polling fence của một chủ (60/giờ cửa sổ trượt, burst
//! biên tối đa 120, không trần ngày) và component trình
//! mã/link mới nối composite fake chưa resolver thật nên
//! chưa chặn đoán mã ngoài fake, còn đoán mã tiêu
//! hao/hủy/từ chối/hoàn tất spam chưa có hàng rào tần suất
//! đang chạy, contention guard bundles chưa đóng và
//! residual rate-limit chung **chưa đóng** (component đọc
//! fence không đóng residual
//! cancel/reject/complete/consume-assertion).
//!
//! # Hợp đồng
//!
//! - [`InviteEndpoint`] mượn `&`[`InMemoryDevStore`],
//!   `&`[`DeviceRegistryBundleStore`](crate::device_registry_bundle::DeviceRegistryBundleStore),
//!   `&`[`InviteIssueRateLimiter`](crate::invite_issue_rate_limiter::InviteIssueRateLimiter),
//!   `&`[`InviteGenerationRateLimiter`](crate::invite_generation_rate_limiter::InviteGenerationRateLimiter)
//!   (cấm `Default`/`Option` bundle store/limiter: không đường
//!   sáu thao tác không đối chiếu thiết bị presenter, không
//!   đường `issue_invite`/`generation` không gác; hai limiter
//!   hai bucket riêng) và `max_scope_age_secs` tường
//!   minh lúc dựng (không `Default`, không hằng chính sách
//!   bịa trong module; trần tuổi scope/trần số khóa limiter
//!   do cấu hình server chốt, trần phát hành/đọc fence mỗi
//!   giờ là hằng CTO ở từng limiter). Chữ ký không có `AccountId`/`SpaceId` trần:
//!   tài khoản đích suy từ [`AuthenticatedScope`],
//!   space/chủ/ngữ cảnh/deadline phía chủ suy từ
//!   [`ServerResolvedInviteSpace`], space/lời mời
//!   exact/người nhận/attempt/eligibility/context phía tiêu
//!   hao suy từ [`ServerResolvedInviteConsumeAssertion`],
//!   space/lời mời exact/chủ phía hủy suy từ
//!   [`ServerResolvedInviteCancelAssertion`], space/lời mời
//!   exact/chủ/người nhận/attempt phía từ chối suy từ
//!   [`ServerResolvedInviteRejectJoinAssertion`], space/lời mời
//!   exact/chủ/ứng viên/attempt/alias/trạng thái ứng viên/ảnh
//!   chụp vòng đời/định danh thao tác vòng đời/fingerprint phía
//!   hoàn tất suy từ [`ServerResolvedCompleteJoinAssertion`]
//!   kèm khẳng định cấp khóa domain
//!   `VerifiedMemberKeyProvisionAssertion` tươi. Bundle store
//!   inject dùng cho **cả sáu thao tác**: năm thao tác
//!   `generation`/`issue_invite`/`consume_invite`/
//!   `cancel_invite`/`reject_join` probe thiết bị presenter
//!   scope (account_id + device_id của scope) đòi trust ∈
//!   {`TrustedPrimary`, `TrustedSecondary`} (máy `Active`,
//!   **không** đòi primary), riêng `complete_join` probe đòi
//!   `TrustedPrimary` hiện tại của chủ (dưới). Máy
//!   `Revoked`/`Unknown`/`Untrusted`, bundle vắng/corrupt/
//!   grandfather/poison đều fail-closed generic ở cả sáu —
//!   residual máy `Revoked` phiên còn sống ở năm thao tác
//!   ngoài `complete_join` đã đóng tại endpoint này (residual
//!   ack-loss/bundle hỏng/quota/timing dưới còn nguyên).
//!   `consume_invite` kiểm máy người nhận/presenter, **không**
//!   kiểm máy chủ; `complete_join` không kiểm máy ứng viên.
//!   Bundle store và kho
//!   dev phải dùng chung một sổ phiên duy nhất (inject clone
//!   cùng handle lúc dựng hai store); inject hai sổ riêng là
//!   miswiring quay lại hai sổ.
//! - [`ServerResolvedInviteSpace`] là bundle server-resolved:
//!   trường private, `Debug` che, không
//!   `Clone`/`Copy`/`Default`/`Serialize`, constructor
//!   server-named duy nhất
//!   `from_server_resolved_space` `pub(crate)`,
//!   chứa `space_id` + chủ space + [`SpaceJoinContext`] +
//!   [`InviteDeadlineMode`], tiêu hao theo giá trị trên **mọi**
//!   đường kể cả scope stale/bundle lệch/store từ chối (thử lại
//!   phải resolve bundle tươi). `generation` cũng tiêu hao cả
//!   bundle dù chỉ dùng space/chủ: không có đường đọc fence
//!   bằng `SpaceId` trần.
//! - [`ServerResolvedInviteConsumeAssertion`] là assertion
//!   server-resolved bind exact invite: trường private,
//!   `Debug` che, không `Clone`/`Copy`/`Default`/`Serialize`,
//!   không getter, constructor server-named duy nhất
//!   `from_server_resolved_invite_consume` `pub(crate)`
//!   chứa `space_id` + `invite_id` exact + tài khoản người
//!   nhận + [`JoinAttemptId`] + [`JoinEligibility`] +
//!   [`SpaceJoinContext`], tiêu hao theo giá trị trên **mọi**
//!   đường kể cả scope stale/recipient lệch/store từ chối (thử
//!   lại phải resolve assertion tươi). Constructor **không xác
//!   thực mã/link mời** nào: nó chỉ gói kết quả server đã
//!   resolve, và `InviteId` là định danh nội bộ **không phải
//!   secret**: cấm trả/log nó ra client như mã mời. Assertion
//!   bind tài khoản người nhận, **không bind session/device**
//!   (phiên presenter vẫn do kho kiểm theo bộ ba của scope).
//! - [`ServerResolvedInviteCancelAssertion`] là assertion
//!   server-resolved bind exact invite phía chủ: trường
//!   private, `Debug` che, không
//!   `Clone`/`Copy`/`Default`/`Serialize`, không getter,
//!   constructor server-named duy nhất
//!   `from_server_resolved_invite_cancel` `pub(crate)`
//!   chứa `space_id` + `invite_id` exact + tài khoản chủ, tiêu
//!   hao theo giá trị trên **mọi** đường kể cả scope stale/chủ
//!   lệch/store từ chối (thử lại phải resolve assertion tươi).
//!   Không tái dùng bundle phía chủ (context/deadline vô nghĩa
//!   cho hủy: hủy phải chạy được khi space đầy/không còn mời
//!   được, domain hủy không xét context) và không tái dùng
//!   assertion tiêu hao (người nhận/attempt/eligibility vô
//!   nghĩa). Assertion bind tài khoản chủ, **không bind
//!   session/device** (phiên presenter vẫn do kho kiểm theo bộ
//!   ba của scope); `InviteId` là định danh nội bộ **không
//!   phải secret**.
//! - [`ServerResolvedInviteRejectJoinAssertion`] là assertion
//!   server-resolved bind exact lần thử đang chờ phía chủ:
//!   trường private, `Debug` che, không
//!   `Clone`/`Copy`/`Default`/`Serialize`, không getter,
//!   constructor server-named duy nhất
//!   `from_server_resolved_invite_reject_join` `pub(crate)`
//!   chứa `space_id` + `invite_id` exact + tài khoản chủ +
//!   tài khoản người nhận + [`JoinAttemptId`], tiêu hao theo
//!   giá trị trên **mọi** đường kể cả scope stale/chủ
//!   lệch/store từ chối (thử lại phải resolve assertion tươi).
//!   Không mang context/deadline/eligibility (từ chối không
//!   xét space còn mời được/người nhận còn đủ điều kiện, chạy
//!   được sau hạn lời mời khi lần thử đã tiêu hao đang chờ)
//!   và không mang tham số kết cục/người ghi (kết cục hard-code
//!   `Rejected` bởi chủ trong kho, BLOCK trên). Assertion bind
//!   tài khoản chủ/người nhận/attempt, **không bind
//!   session/device** (phiên presenter vẫn do kho kiểm theo bộ
//!   ba của scope; endpoint probe máy presenter `Active`,
//!   không đòi primary, residual dưới);
//!   `InviteId` là định danh nội bộ **không phải secret**.
//! - [`ServerResolvedCompleteJoinAssertion`] là assertion
//!   server-resolved bind exact lần thử đang chờ phía chủ cho
//!   composite hoàn tất: trường private, `Debug` che, không
//!   `Clone`/`Copy`/`Default`/`Serialize`, không getter,
//!   constructor server-named duy nhất
//!   `from_server_resolved_complete_join` `pub(crate)`
//!   chứa `space_id` + `invite_id` exact + tài khoản chủ +
//!   tài khoản ứng viên + [`JoinAttemptId`] + alias watermark
//!   mờ + hàng rào kỳ vọng + binding grant độc lập +
//!   định danh thao tác vòng đời + fingerprint sổ ứng viên,
//!   tiêu hao theo giá trị trên **mọi** đường kể cả scope
//!   stale/chủ lệch/store từ chối (thử lại phải resolve
//!   assertion tươi cùng trục intent, ảnh chụp hàng rào hiện
//!   tại). Không mang eligibility (kho suy trong khóa, dưới),
//!   không mang `operation_id` riêng (suy từ khẳng định cấp
//!   khóa đi kèm), không mang tham số kết cục/người ghi.
//!   Resolver mint `operation_id`/alias/định danh thao tác vòng
//!   đời/fingerprint **ổn định theo join intent** và trình lại
//!   nguyên vẹn ở exact-retry; endpoint/store cấm mint chúng
//!   mỗi lần gọi và cấm tự mint khẳng định cấp khóa (xác minh
//!   khóa thật phía server là residual dưới). Assertion bind
//!   chủ/ứng viên/attempt/alias, ảnh chụp bind actor/thiết bị
//!   chủ; `invite_id`/alias là định danh nội bộ **không phải
//!   secret**.
//! - Join dùng authority chủ và ứng viên từ cùng mutex bundle, rồi khóa
//!   dev store → session → grant; staging domain qua rehydrate, commit
//!   không fallible. Grant sai binding/hết hạn bị đốt; tiền điều kiện
//!   nghiệp vụ từ chối thì giữ grant. Test app dùng duy nhất seam chờ
//!   email cfg(test); test end-to-end chờ → hủy → join bằng facade email
//!   thật là bắt buộc trước khi mở route (G1, chưa triển khai).
//! - Một `server_now` duy nhất cho mỗi thao tác, chỉ từ đồng hồ
//!   server, không bao giờ từ máy khách (fake không dựng clock
//!   trait: kỷ luật call-site). Phát hành truyền
//!   `created_at = now = server_now` xuống kho: không giờ
//!   client, không hai mốc lệch nhau, nên `NotYetValid` do
//!   `created_at` tương lai không xảy ra ở đường này. Đồng hồ
//!   server lùi xuống trước `created_at` của lời mời hiện tại
//!   thì domain từ chối `StaleInvite`, ánh xạ generic như mọi
//!   lỗi (dưới); phát hành lại đúng cùng mốc `created_at` thì
//!   không stale và supersede bình thường. Đồng hồ đơn điệu/
//!   NTP là residual vận hành phía server. Residual lấy mẫu
//!   gắn với kiểm deadline cấu hình của `complete_join`:
//!   `server_now` do call-site lấy mẫu **trước** các cổng/
//!   probe/khóa kho và không được lấy mẫu lại trong critical
//!   section, nên kiểm `deadline <= server_now` chỉ đúng tại
//!   mốc đã lấy mẫu, không phải giờ thực tại mutation — mẫu
//!   cũ (chờ khóa/contention qua deadline) hoặc đồng hồ lùi
//!   nông (vẫn không dưới các mốc neo `verified_at` của
//!   scope, `created_at` của space, `last_event_at` của
//!   bundle chủ và `last_recorded_at` của sổ ứng viên, là các
//!   mốc mà cổng khác chặn khi lùi sâu hơn) vẫn có thể cho
//!   join mới qua dù giờ thực đã tới deadline đếm từ lúc tạo,
//!   và mốc tham gia ghi theo `server_now` đó. Cấm tuyên bố
//!   kiểm này chặn theo giờ thực tại mutation; wiring thật
//!   phải lấy mẫu sát lúc gọi trên đồng hồ đơn điệu đã hiệu
//!   chỉnh, hoặc lấy mẫu lại trong giao dịch thật.
//! - Thứ tự cổng cố định mọi thao tác: (1)
//!   `scope.require_fresh(server_now, max_scope_age_secs)`
//!   **trước** mọi lần gọi store; (2) chủ trong bundle/assertion
//!   hủy/assertion từ chối/assertion hoàn tất (phía chủ) /
//!   người nhận trong assertion (phía tiêu hao) phải bằng
//!   `scope.account_id()` (hoàn tất thêm claim ảnh chụp/khẳng
//!   định cấp khóa khớp mọi trục), lệch là lỗi generic
//!   **không chạm bundle lẫn kho dev**, không đốt quota; (3)
//!   chỉ `generation`/`issue_invite`: admission rate-limit
//!   đúng **một lần** trên trục account-chủ suy trong
//!   endpoint từ `scope.account_id()`, qua limiter riêng của
//!   từng thao tác (đọc fence 60/giờ bucket riêng, phát hành
//!   10/giờ bucket riêng, cấm chung bucket/hằng; caller
//!   không trình khóa/digest; scope stale/bundle lệch ở
//!   (1)/(2) không đốt quota/không probe, khóa limiter nhả
//!   trước khóa bundle/store, tiêu hao không hoàn kể cả
//!   probe/store từ chối ở (4)/(5) — presenter
//!   `Revoked`/bundle hỏng đốt đúng một mốc quota của thao
//!   tác đó, residual dưới — thành công không reset, chối
//!   không ghi mốc/không kéo dài, không bypass exact-retry,
//!   cấm polling fence quá 60/giờ — hợp đồng đầy đủ ở doc
//!   [`crate::invite_generation_rate_limiter`] +
//!   [`crate::invite_issue_rate_limiter`]);
//!   `consume_invite`/`cancel_invite`/`reject_join`/
//!   `complete_join` không qua admission nào (không đốt/hoàn
//!   quota phát hành/đọc, cấm gác cancel mọi hình thức
//!   quota); (4) probe thiết bị presenter phía bundle trên
//!   scope account/device, cùng `server_now`, sau claim khớp
//!   (và sau admission ở `generation`/`issue_invite`), trước kho dev: năm
//!   thao tác ngoài `complete_join` qua
//!   `probe_active_presenter_device` đòi trust ∈
//!   {`TrustedPrimary`, `TrustedSecondary`}, riêng
//!   `complete_join` qua `probe_owner_primary_device` đòi
//!   `TrustedPrimary` (derivation đầy đủ từ đầu sổ đã lưu,
//!   binding kỳ vọng suy từ head, cấm đọc head/entries thô);
//!   probe chối là generic (`invite.invalid`, phía tiêu hao
//!   `Invalid` không bao giờ `JoinLimitReached`), kho dev
//!   không bị chạm (trừ quota generation/issue đã đốt ở (3)), trạng thái
//!   lời mời/fence nguyên, retry bằng máy `Active` (primary
//!   với `complete_join`) được; (5) đúng **một** lần gọi kho
//!   dev trong lúc giữ guard probe (bind tên cấm `let _ =`,
//!   drop sau outcome; kho tự kiểm phiên presenter theo bộ ba
//!   tài khoản/`session_id`/thiết bị trong critical section
//!   của nó theo cùng `server_now` — probe không kiểm phiên;
//!   thứ tự khóa `bundles` → dev `inner` → sổ phiên,
//!   contention residual dưới). Probe đứng trước phân loại
//!   exact-retry của kho ở mọi thao tác: ack exact-retry
//!   (`Retry`/`AlreadyCancelled`/`AlreadyRejected`/
//!   `AlreadyJoined`) chỉ trả khi presenter hiện tại vẫn đạt
//!   probe của thao tác đó — residual mất ack dưới.
//!   Cấm auto-retry, cấm tự refresh `expected_generation` khi
//!   CAS lệch: `expected_generation` là token đồng thời do
//!   caller trình (đọc từ [`InviteEndpoint::generation`] của
//!   chính chủ), không phải authority, và thử lại là quyết
//!   định tường minh của caller với bundle/scope tươi; riêng
//!   phát hành **cấm retry mù**: mỗi lần thử lại đếm thêm một
//!   mốc quota và supersede lời mời của lần trước.
//! - Endpoint tự mint `InviteId::new()` **sau** cổng tươi/claim,
//!   admission và probe presenter `Active` trên, ngay trước
//!   lần gọi store duy nhất khi phát hành (probe chối không
//!   mint, không supersede);
//!   caller/máy khách không trình ID lời mời mới. Store từ
//!   chối thì ID đó cháy, không tái dùng, không outcome.
//!   `InviteId` là định danh nội bộ, **không phải mã/link mời
//!   bí mật**: cấm trả nó ra client như mã mời, cấm
//!   serialize/log outcome; sinh mã mời + lưu bản băm là phần
//!   riêng chưa làm (BLOCK trên).
//! - Thành công phát hành trả [`InviteIssueOutcome`]: trường
//!   private, getter `#[must_use]`, không
//!   `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che, gồm ID
//!   lời mời mới, fence mới sau phát hành và ID lời mời vừa bị
//!   supersede (nếu có) để tầng server tương lai thu hồi
//!   mã/link cũ. Residual idempotency: **không** khóa
//!   idempotency nào ở đây — thử lại một lần phát hành đã
//!   thành công nhưng mất phản hồi sẽ mint ID mới, supersede
//!   lời mời của lần trước và tăng fence thêm 1; caller phải
//!   coi mỗi lần gọi thành công là một lời mời mới thay lời
//!   mời cũ, không phải exact-retry.
//! - Tiêu hao không nhận `expected_generation`: hàng rào đồng
//!   thời là chính `invite_id` exact đã bind. Endpoint probe
//!   máy người nhận/presenter `Active` trước kho (không kiểm
//!   máy chủ: chủ `Revoked` không chặn người nhận `Active`
//!   tiêu hao; probe chối `Invalid` kể cả khi chạm trần join,
//!   lời mời không bị ăn, retry máy `Active` qua). Kho kiểm phiên
//!   người nhận → ô tồn tại → poison → take/đối chiếu binding
//!   aggregate → lời mời hiện tại đúng exact-id (ô rỗng cũng
//!   lệch) → `checked_add` fence → domain; lệch exact-id
//!   (assertion của lời mời đã bị supersede) là generic
//!   `Invalid`, restore, không gọi domain, không đổi fence,
//!   không poison, và **không ăn lời mời mới** — assertion
//!   đúng exact-id sau đó vẫn tiêu hao được. Fence chỉ tăng
//!   khi domain `Consumed`; `Retry` exact cùng tài khoản +
//!   cùng attempt đã tiêu hao trước đó trả kết cục hiện tại
//!   của lần thử (nay có thể là `Rejected` sau `reject_join`,
//!   vẫn không `Accepted`/`VerificationFailed` qua endpoint
//!   này; `Ok`/`Retry` không đồng nghĩa thành viên), fence giữ
//!   nguyên, kể cả khi retry đến sau
//!   hạn/context đầy/chạm trần eligibility (domain xét retry
//!   trước các kiểm đó) — nhưng chỉ khi presenter hiện tại
//!   vẫn `Active`: probe trước phân loại nên máy đã
//!   `Revoked`/bundle hỏng mất ack `Retry` (residual dưới);
//!   khác attempt sau khi đã tiêu hao là
//!   generic `Invalid`. Ngoại lệ biên fence: exact-id khớp ở
//!   fence `u64::MAX` thì kho `checked_add` trước domain nên ô
//!   poison và kết quả là generic `Invalid` — không `Retry`,
//!   không phân biệt chạm trần; exact-id lệch ở fence `MAX`
//!   vẫn bị chặn trước `checked_add` nên `Invalid` mà không
//!   poison. Thành công trả
//!   [`InviteConsumeOutcome`]: trường private, getter
//!   `#[must_use]`, không `Clone`/`Copy`/`Default`/`Serialize`,
//!   `Debug` che, gồm fence sau thao tác + kết cục domain.
//! - Hủy không nhận `expected_generation`: hàng rào đồng thời
//!   là chính `invite_id` exact đã bind (CAS trên fence sẽ
//!   giết idempotent-retry sau khi fence đã tăng). Endpoint
//!   probe presenter `Active` fail-closed trước kho, kể cả
//!   bundle hỏng (cấm fail-open cho hủy: bundle
//!   corrupt/grandfather/vắng chặn hủy tới khi sửa, residual
//!   dưới; probe chối lời mời nguyên trạng, retry máy
//!   `Active` qua). Kho kiểm
//!   phiên chủ → ô tồn tại → poison → take/đối chiếu binding
//!   aggregate → lời mời hiện tại đúng exact-id (ô rỗng cũng
//!   lệch) → `checked_add` fence → domain; lệch exact-id
//!   (assertion của lời mời đã bị supersede) là generic, không
//!   gọi domain, không đổi fence, không poison, và **không hủy
//!   lời mời mới**. Fence chỉ tăng khi domain `Cancelled`;
//!   thử lại exact sau khi mất phản hồi (assertion tươi, cùng
//!   lời mời) trả `AlreadyCancelled` + fence hiện tại chỉ khi
//!   presenter hiện tại vẫn `Active` (probe trước phân loại,
//!   máy `Revoked`/bundle hỏng mất ack — residual dưới), còn
//!   `AlreadyConsumed`/`AlreadyExpired` (đúng biên
//!   `expires_at`) cũng giữ nguyên fence. `AlreadySuperseded`
//!   và `NoCurrentInvite` không tới được qua đường bound này.
//!   Đồng hồ server lùi trước `created_at` của lời mời thì hủy
//!   vẫn thành công **chỉ khi** `now >= last_event_at` của
//!   bundle thiết bị (hướng fail-safe, domain không xét
//!   `NotYetValid` khi hủy); lùi sâu hơn mốc đó thì derivation
//!   rehydrate của probe chối generic trước kho — cấm clamp
//!   `now` để lách, residual (b) dưới. Ngoại lệ biên fence
//!   như tiêu hao:
//!   exact-id khớp ở fence `u64::MAX` thì kho `checked_add`
//!   trước domain nên ô poison và kết quả generic kể cả kết
//!   cục lẽ ra `Already*`; exact-id lệch ở fence `MAX` vẫn
//!   generic không poison. Thành công trả
//!   [`InviteCancelOutcome`]: trường private, getter
//!   `#[must_use]`, không `Clone`/`Copy`/`Default`/`Serialize`,
//!   `Debug` che, gồm fence sau thao tác + kết cục domain.
//!   `Ok` **không** đồng nghĩa đã hủy: caller bắt buộc match
//!   kết cục — `AlreadyConsumed` nghĩa là đã có người tiêu
//!   hao, không được coi là hủy thành công.
//! - Từ chối lần thử đang chờ không nhận
//!   `expected_generation` và không nhận tham số kết cục/người
//!   ghi: hàng rào đồng thời là bộ bind exact
//!   space/invite/người nhận/attempt, kết cục hard-code
//!   `Rejected` bởi chủ (`Owner(scope)`) trong kho. Endpoint
//!   probe presenter `Active` fail-closed trước kho, kể cả
//!   bundle hỏng (cấm fail-open cho từ chối, residual dưới;
//!   probe chối lần thử nguyên trạng, retry máy `Active`
//!   qua). Kho kiểm
//!   phiên chủ → ô tồn tại → poison → take/đối chiếu binding
//!   aggregate → lời mời hiện tại đúng exact-id (ô rỗng cũng
//!   lệch) → scope đúng chủ ô → phân loại trạng thái
//!   `Consumed{by, attempt, outcome}` khớp người nhận/attempt
//!   → chỉ `Pending` mới `checked_add` fence + domain ghi kết
//!   cục → restore vô điều kiện (trừ poison tràn fence dưới).
//!   Fence chỉ tăng +1 khi ghi thật `Pending` → `Rejected`
//!   (`Recorded`); exact-retry đã `Rejected` (assertion tươi,
//!   cùng lời mời/người nhận/attempt) trả `AlreadyRejected` +
//!   fence hiện tại chỉ khi presenter hiện tại vẫn `Active`
//!   (probe trước phân loại, mất ack sau revoke/bundle hỏng —
//!   residual dưới), kho phân loại trước không gọi domain,
//!   fence giữ nguyên. Đã `Accepted`/`VerificationFailed`,
//!   chưa tiêu hao (`Active`/`Cancelled`/hết hạn), lệch người
//!   nhận/attempt/exact-id đều generic, fence giữ nguyên,
//!   không poison. Từ chối chạy được sau hạn lời mời khi lần
//!   thử đã tiêu hao đang chờ (trạng thái đã tiêu hao không đổi
//!   theo thời gian). Biên fence: lệch bind và
//!   `AlreadyRejected` ở fence `u64::MAX` không poison (phân
//!   loại trước `checked_add`); `Pending` exact khớp ở fence
//!   `MAX` thì poison ô + generic, domain không được gọi nên
//!   kết cục vẫn `Pending` chưa ghi. Thành công trả
//!   [`InviteRejectJoinOutcome`]: trường private, getter
//!   `#[must_use]`, không `Clone`/`Copy`/`Default`/`Serialize`,
//!   `Debug` che, gồm fence sau thao tác + phân loại
//!   `Recorded`/`AlreadyRejected`; caller bắt buộc match phân
//!   loại, `Ok` không đồng nghĩa đã thông báo cho người nhận
//!   (không audit/notification, residual dưới).
//! - Hoàn tất tham gia composite không nhận
//!   `expected_generation`/eligibility/tham số kết cục/người
//!   ghi: hàng rào đồng thời là bộ bind exact
//!   space/invite/ứng viên/attempt + trục intent ổn định +
//!   sổ ứng viên. Cổng endpoint: `require_fresh` → chủ
//!   assertion bằng scope, actor/thiết bị/space/expected-owner
//!   của ảnh chụp khớp scope/assertion, mọi trục khẳng định
//!   cấp khóa khớp assertion/thiết bị scope — lệch generic
//!   **không chạm bundle lẫn kho dev** → probe bundle đòi
//!   thiết bị scope là `TrustedPrimary` hiện tại của chủ
//!   (derivation đầy đủ từ đầu sổ đã lưu; bundle vắng/corrupt/
//!   grandfather, máy secondary/`Revoked`/unknown đều generic,
//!   kho dev không chạm, không poison/fence, `Pending` nguyên,
//!   sửa bundle retry cùng intent được; không đối chiếu thiết
//!   bị ứng viên) → đúng một lần gọi kho composite trong lúc
//!   giữ guard probe, drop sau outcome. Probe chạy **trước**
//!   phân loại exact-retry của kho: `AlreadyJoined` chỉ ack
//!   khi hiện tại vẫn `Active` + primary; thiết bị đã đổi
//!   trạng thái sau khi join (promote/revoke) thì exact-retry
//!   generic — residual mất ack dưới.
//!   Kho trong một critical section (thứ tự/pre-validate/
//!   poison/abort đầy đủ ở doc
//!   [`crate::in_memory_dev_store`]): phiên chủ → slot
//!   space/bundle bất biến chéo → claim đối chiếu vòng đời lưu
//!   → lời mời exact-current đúng một trong hai hình
//!   `Consumed Pending`/`Consumed Accepted` exact
//!   ứng viên/attempt → sổ ứng viên lookup
//!   `Membership`/`Join` (`Conflict` abort generic;
//!   `ExactRetry` chỉ ack khi bundle đã joined exact, ngược
//!   lại abort không ack, không heal/append bù journal;
//!   `Unseen` join mới) → pre-validate
//!   đuôi infallible (fence space + sổ, sức chứa/generation sổ,
//!   alias không trùng thành viên hiện tại/last-departure mọi
//!   bundle lành lẫn tập alias tombstone poison đã biết facts
//!   trừ exact-retry này, `lifecycle_operation_id` không
//!   trùng thao tác cuối vòng đời lẫn nhóm journal cũ nào,
//!   journal hiệu ứng tham gia fake
//!   còn chỗ cho nhóm bốn bản ghi trong trần 64, deadline cấu
//!   hình tại mốc join chưa tới —
//!   `config.expiry_deadline(Some(server_now))` tính được và
//!   không `Some(deadline <= server_now)`, mọi cấu hình có
//!   expiry chứ không chỉ `TimeLimited`: đếm từ lúc tạo là
//!   deadline cố định nên `Pending` lag qua deadline (gồm
//!   đúng biên) abort generic nguyên trạng, đếm từ lúc tham
//!   gia neo deadline tại `server_now` nên lag dài vẫn qua trước
//!   hạn pending độc lập 72h kể từ tiêu hao,
//!   không expiry là `None`, exact-retry miễn trừ nên
//!   `AlreadyJoined` sau deadline vẫn ack, không
//!   grace/backdate mốc join) →
//!   eligibility suy trong khóa đếm bundle `Active` ứng viên còn
//!   khai ở hợp bảo thủ thành viên hiện tại membership/thành viên
//!   vòng đời (như tombstone; bundle lệch chưa take vẫn đếm) cộng
//!   tombstone poison đã biết facts mà ứng viên còn trong tập
//!   thành viên, theo trần free,
//!   caller không trình,
//!   hiệu ứng suất không trả ra → domain membership (chính
//!   sách CTO nội bộ) → ghi `Accepted` bởi chủ + vòng đời quan
//!   sát tham gia (hiệu ứng audit/notify/hủy lời mời kiểm đúng
//!   hình/thứ tự rồi ghi đúng bốn bản ghi journal fake trong
//!   kho theo thứ tự đó, đích chủ/ứng viên đã resolve; **không**
//!   append `SpaceAuditLog` domain, **không** enqueue/dispatch
//!   notification, không hủy lời mời hiện tại `Consumed
//!   Accepted`, không trả hiệu ứng ra) → mốc tham gia cấu hình
//!   → ghi sổ ứng viên → fence
//!   space +1, fence sổ +1. Fence chỉ tăng khi `Joined` thật;
//!   exact-retry (assertion/khẳng định tươi, cùng trục intent,
//!   ảnh chụp hàng rào hiện tại `policy_version` +1) trả
//!   `AlreadyJoined` + fence hiện tại kể cả fence `u64::MAX`,
//!   không đổi gì, journal nguyên trạng; join mới ở
//!   fence `MAX`/sổ đầy/alias trùng/chạm trần suất/journal đầy
//!   trần fake 64 là generic không partial, lời mời giữ
//!   `Pending`, journal nguyên trạng. Đã joined mà sổ `Unseen`
//!   (ack không có bằng
//!   chứng sổ) là poison slot generic không ack. Thành công
//!   trả [`InviteCompleteJoinOutcome`]: trường private, getter
//!   `#[must_use]`, không `Clone`/`Copy`/`Default`/`Serialize`,
//!   `Debug` che, gồm fence + phân loại
//!   `Joined`/`AlreadyJoined` của kho re-export; caller bắt
//!   buộc match phân loại, `Ok` không đồng nghĩa đã thông báo
//!   ứng viên (chỉ ghi journal fake trong kho, không
//!   audit/notification thực thi, residual dưới).
//! - Mọi nguyên nhân từ chối phía chủ gộp một
//!   [`InviteEndpointError`] unit duy nhất, `public_code` đúng
//!   hằng contracts `INVITE_INVALID` (`invite.invalid`): scope
//!   stale/tương lai, bundle/assertion hủy/từ chối/hoàn tất lệch chủ,
//!   chạm trần đọc fence/phát hành/đầy trần số khóa/poison
//!   limiter (chỉ `generation`/`issue_invite` qua limiter
//!   riêng của từng thao tác, không mã/variant/`retry_after`
//!   riêng),
//!   phiên presenter chưa
//!   register/đã thu hồi/hết hạn/sai thiết bị/chưa genesis,
//!   ô không tồn tại, CAS/exact-id/recipient/attempt lệch,
//!   lần thử chưa tiêu hao/đã ghi kết cục khác `Rejected`,
//!   claim/ảnh chụp/khẳng định cấp khóa lệch, mọi lỗi bundle
//!   khi probe presenter ở cả sáu thao tác
//!   (vắng/corrupt/grandfather/`Revoked`/`Unknown`/
//!   `Untrusted`/poison, thêm secondary ở probe primary hoàn
//!   tất — gộp, cấm pass-through mã bundle, không mã mới/
//!   `retry_after`), ứng viên chạm
//!   trần suất (không phân biệt trần cho chủ, không
//!   `join_limit_reached` ở đường hoàn tất), sổ ứng viên
//!   thiếu/hỏng/xung đột, alias trùng, mọi
//!   lỗi domain (không phải chủ, space không mời được,
//!   deadline đã qua, stale do
//!   đồng hồ lùi, tràn mốc thời gian), poison. Cấm pass-through
//!   `StoreError::public_code`/biến thể nào, không mã lỗi mới,
//!   không `source()`/ID/mốc trong lỗi, `Debug`/`Display` một
//!   nhãn che.
//! - Phía tiêu hao, [`InviteConsumeEndpointError`] đúng hai
//!   biến thể: `Invalid` (`INVITE_INVALID`) gộp mọi nguyên
//!   nhân như trên cộng recipient lệch, exact-id
//!   lệch/superseded, ô rỗng, sai space, hết hạn, chủ tự join,
//!   context không mời được, đã dùng (kể cả khác attempt), và
//!   `JoinLimitReached` (`INVITE_JOIN_LIMIT_REACHED`) là
//!   nguyên nhân **duy nhất** được phân biệt — chỉ khi domain
//!   thật sự chạm kiểm eligibility. Chạm trần kèm hết
//!   hạn/context đầy/chủ tự join/phiên chết/recipient lệch/
//!   presenter `Revoked`/bundle vắng-corrupt-grandfather đều
//!   bị chặn trước kiểm eligibility nên vẫn `Invalid` (probe
//!   chối không bao giờ thành `JoinLimitReached`);
//!   chạm trần (hay exact-retry) với exact-id khớp ở fence
//!   `u64::MAX` cũng vậy: `checked_add` của kho chạy trước
//!   domain, ô poison, generic `Invalid`:
//!   phân biệt chạm trần không thành oracle tồn tại/hiệu lực
//!   cho các nguyên nhân đứng trước. `JoinLimitReached` không
//!   tiêu hao lời mời, fence giữ nguyên; eligible lại cùng
//!   attempt sau đó tiêu hao được. Cấm pass-through
//!   `StoreError::public_code`/biến thể kho nào khác, không
//!   `source()`/ID/mốc trong lỗi, `Debug`/`Display` che.
//!
//! # Giới hạn trung thực / residual
//!
//! - Mint scope/bundle/assertion vẫn là kỷ luật call-site
//!   trong crate: constructor nay `pub(crate)` sealed ngoài
//!   crate nên crate phụ thuộc không mint trực tiếp được nữa
//!   (resolver tương lai phải mint trong lib crate này), nhưng
//!   mã trong crate mint sai vẫn qua; endpoint không tự
//!   chứng minh xác thực thật đã xảy ra, bundle resolve đúng
//!   space/chủ/context/deadline, hay assertion resolve đúng
//!   space/lời mời exact/người nhận/attempt/eligibility/
//!   context (tiêu hao), space/lời mời exact/chủ (hủy),
//!   space/lời mời exact/chủ/người nhận/attempt (từ chối) hoặc
//!   space/lời mời exact/chủ/ứng viên/attempt/alias/trạng thái
//!   ứng viên/ảnh chụp/định danh vòng đời/fingerprint (hoàn
//!   tất) từ
//!   trạng thái server (tương lai: resolve trong
//!   cùng giao dịch với kiểm chủ space khi phát hành; cấm nhận
//!   các trường này từ máy khách). Hàng rào cứng còn lại:
//!   bundle/assertion hủy/từ chối/hoàn tất lệch chủ / assertion
//!   lệch recipient so với scope bị chặn trước store,
//!   domain/kho từ chối actor không phải chủ ô khi phát
//!   hành/hủy/từ chối/hoàn tất, và kho bind exact `invite_id`
//!   khi tiêu hao/hủy/từ chối/hoàn tất (thêm người
//!   nhận/attempt khi từ chối, ứng viên/attempt khi hoàn
//!   tất). Riêng `generation`: kho không đối chiếu chủ ô với
//!   bundle, nên bundle mint sai (khai chủ là scope nhưng
//!   `space_id` của người khác) vẫn đọc được fence ô đó — chỉ
//!   kỷ luật mint trong crate chặn (ngoài crate constructor
//!   `pub(crate)` chặn trực tiếp), lỗi generic không xóa
//!   oracle này nếu call-site resolve sai. Tương tự assertion
//!   mint sai
//!   (khai người nhận là scope nhưng exact-id của lời mời
//!   người khác trình được) vẫn tiêu hao được lời mời đó —
//!   chỉ kỷ luật mint trong crate của resolver chặn. Riêng
//!   hủy không có residual tương tự: assertion mint sai khai
//!   chủ là scope nhưng space/lời mời của người khác vẫn bị
//!   domain từ chối không phải chủ ô thành generic, lời mời
//!   nguyên vẹn; khai chủ là nạn nhân thì bị chặn ở cổng chủ
//!   bằng scope trước store.
//! - Từ chối lần thử đang chờ, residual riêng: assertion mint
//!   sai khai chủ là scope nhưng space/lời mời của người khác
//!   vẫn bị kho chặn scope khác chủ ô thành generic trước phân
//!   loại/`checked_add`, lần thử nguyên vẹn không poison ô nạn
//!   nhân; khai chủ là nạn nhân thì bị chặn ở cổng chủ bằng
//!   scope trước store. Nhưng mint đúng ô của chính chủ mà
//!   resolve sai lần thử đang chờ (đúng người nhận/attempt của
//!   lần thử không định từ chối) thì ghi `Rejected` không đảo
//!   ngược được — chỉ kỷ luật mint call-site trong crate chặn.
//!   Lần thử `Pending` bị phát hành lại thay khỏi vị trí hiện
//!   tại thì không ghi được nữa (ô chỉ giữ lời mời hiện tại,
//!   exact-id lệch generic, kết cục cũ rời khỏi kho fake) —
//!   chủ phát hành lại trước khi quyết định là mất đường từ
//!   chối lần thử cũ. Không audit/notification/quota ở phần
//!   này: từ chối không ghi audit kind, không thông báo người
//!   nhận (họ chỉ thấy `Retry` mang `Rejected` khi exact-retry
//!   tiêu hao cùng attempt), không đốt/hoàn quota phát hành/đọc.
//!   Không đòi primary: presenter `Active` bất kỳ của chủ
//!   (primary/secondary, đúng bộ ba tài khoản/phiên/thiết bị
//!   của scope, probe bundle qua) từ chối được, assertion
//!   không bind session/device; máy `Revoked`/bundle hỏng
//!   fail-closed (residual dưới).
//! - Hoàn tất composite, residual riêng: khẳng định cấp khóa
//!   và ảnh chụp vòng đời là kỷ luật mint phía server —
//!   endpoint/store không tự chứng minh khóa thành viên thật đã
//!   cấp, trạng thái
//!   tài khoản ứng viên/ảnh chụp suy từ sổ đăng ký thật, hay
//!   gói phí/trần suất thật (eligibility suy từ đếm hợp bảo thủ
//!   membership/vòng đời trong kho fake theo trần free, không sổ
//!   quota/
//!   gói trả phí). Hiệu ứng audit/notify/hủy lời mời của vòng
//!   đời kiểm đúng hình/thứ tự trong khóa: hiệu ứng audit
//!   append đồng bộ một entry `MemberJoined` (actor ứng viên)
//!   vào `SpaceAuditLog` domain trong bundle của kho qua
//!   composite vòng đời + audit (đích audit pre-validate trước
//!   mutation — đầy trần/đồng hồ lùi/pha `Deleted`/trùng UUID
//!   abort generic nguyên trạng không poison; exact-retry đối
//!   chiếu danh tính audit, entry vắng do purge vẫn ack,
//!   outcome không mang audit sequence, sổ thao tác phía
//!   space chưa ghi mục `MemberJoined` — residual), rồi ghi
//!   đúng bốn bản ghi journal fake trong kho (đích chủ/ứng
//!   viên đã resolve, audit/hủy lời mời không đích) và không
//!   trả hiệu ứng ra caller; **không** enqueue/dispatch
//!   notification và chưa resolve
//!   người nhận thật (thiết bị/email/trạng thái gửi), hiệu ứng
//!   hủy lời mời chỉ là bản ghi journal thứ tư (lời mời hiện
//!   tại giữ `Consumed Accepted` làm bằng chứng exact-retry,
//!   không gọi hủy thật), persistence/outbox chưa có (journal
//!   mất khi restart như mọi dữ liệu kho fake), journal không
//!   phải audit đã xác thực và wiring thật không được dedup
//!   theo journal này thay outbox/audit domain, trần 64 bản ghi
//!   là trần fake fail-closed generic (đầy là abort nguyên
//!   trạng `invite.invalid`, không mã/variant riêng, lời mời
//!   giữ `Pending`), **BLOCK HTTP** vẫn nguyên. Thiết bị chủ
//!   nay được đối chiếu thật với sổ thiết bị: probe bundle (derivation đầy đủ, đòi
//!   `TrustedPrimary` hiện tại, guard giữ qua composite) chặn
//!   máy secondary/`Revoked`/unknown và bundle vắng/corrupt/
//!   grandfather dù ảnh chụp khai `Active(Primary)` và phiên
//!   dev còn sống; nhưng probe không chứng minh ảnh chụp/khóa
//!   thật (trên), không đối chiếu thiết bị ứng viên, và bundle
//!   store inject sai (store khác sổ thiết bị thật của chủ)
//!   vẫn là kỷ luật wiring call-site. Exact-retry bị chặn khi
//!   thiết bị đổi trạng thái sau join: probe trước phân loại
//!   nên mất ack `AlreadyJoined` sau promote/revoke máy chủ —
//!   caller không phân biệt được qua endpoint này là đã join
//!   rồi mất phản hồi hay chưa join, phải đối chiếu tư cách
//!   thành viên qua đường đọc khác trước khi quyết định lại;
//!   không nới probe cho exact-retry (ack không bằng chứng
//!   primary hiện tại là đường vòng). Space poison giữ
//!   tombstone scan-facts tối thiểu trích từ bundle lúc poison
//!   (tập thành viên hợp bảo thủ membership/vòng đời, tập alias
//!   hiện tại/lần rời gần nhất; doc kho): space poison đã biết
//!   facts không liên quan không chặn join mới ở space lành,
//!   ứng viên/alias trong tombstone vẫn đếm suất/chặn alias
//!   trùng; bundle `Active` khác chưa take cũng đếm suất hợp bảo
//!   thủ membership/vòng đời như tombstone nên bundle lệch chưa
//!   poison không lách trần free (alias phía `Active` chỉ có
//!   nguồn membership như tombstone, vòng đời không giữ alias
//!   nên không nguồn dự phòng — residual dưới). Mọi nhánh chặn
//!   cùng một mã `invite.invalid` (mã lỗi tự thân không phân biệt
//!   nguyên nhân), nhưng đó không phải "không oracle": kết cục
//!   success/error tự thân có thể lộ alias chưa/trùng hoặc ứng
//!   viên chưa/chạm trần cho presenter cầm assertion/khẳng định
//!   khớp, và timing đường chối cũng không hằng (residual timing
//!   dưới); `complete_join` hiện chưa rate-limit ở endpoint nên
//!   khi nối HTTP thật phải đo và thu hẹp kênh này (rate-limit,
//!   sàn thời gian) thay vì tuyên bố đã kín. Chỉ tombstone không
//!   biết facts (vd `Active(None)`
//!   ngoài critical section) và mutex poison mới chặn join mới
//!   toàn cục fail-closed vĩnh viễn không recovery. Residual
//!   tombstone/scan: fact chưa kiểm chứng từ bundle có thể đã
//!   hỏng, alias không nguồn dự phòng ở cả scan `Active` lẫn
//!   tombstone (vòng đời không giữ alias), kho fake không phải
//!   persistence, space/sổ ứng viên poison không hồi phục, đếm
//!   bảo thủ có thể chặn oan ứng viên/alias đó, scan O(N)
//!   contention/timing giữ nguyên, poison chưa
//!   attacker-reachable qua endpoint fake, **BLOCK HTTP** vẫn
//!   nguyên (chi tiết doc kho). Exact-retry vẫn ack được khi
//!   probe primary qua, kể cả khi space khác poison mọi kịch
//!   bản trên. Lần thử `Pending` bị phát hành
//!   lại thay khỏi vị trí hiện tại thì không hoàn tất được nữa
//!   (exact-id lệch generic). Không đòi phiên ứng viên: chỉ
//!   phiên chủ presenter được kho kiểm.
//! - Timing oracle probe, residual riêng cho **cả sáu thao
//!   tác**: mọi lỗi gộp một `invite.invalid`/`Invalid` nhưng
//!   thời gian chối không hằng. Scope stale/tương lai hoặc
//!   claim/assertion lệch chối ngay trước khi chạm store nào
//!   (nhanh nhất; riêng `generation`/`issue_invite` chạm trần
//!   limiter chối sau admission, trước probe); bundle vắng chối ngay sau
//!   tra `bundles`, chưa derivation; bundle corrupt/
//!   grandfather thoát khi derivation fail (sớm muộn theo vị
//!   trí lỗi); máy `Revoked`/`Unknown`/`Untrusted` (thêm
//!   secondary ở `complete_join`) chạy derivation đầy đủ rồi
//!   mới chối ở `trust_state`; máy đạt probe rồi bị kho dev
//!   chối (phiên/slot/exact-bind/eligibility...) là đường
//!   chối lâu nhất. Hàng rào phạm vi: chỉ caller cầm scope
//!   tươi (`require_fresh` qua) + claim/assertion khớp mới
//!   tới được probe (hoàn tất thêm khẳng định cấp khóa khớp
//!   mọi trục), nên kênh timing probe chủ yếu lộ trạng thái
//!   thiết bị presenter của chính tài khoản scope (`Active`/
//!   primary hiện tại hay không, bundle vắng/corrupt) cho chính
//!   chủ phiên đó. Thu hẹp riêng `complete_join`: presenter là
//!   chủ còn ứng viên là tài khoản khác, nên kết cục
//!   success/error tự thân (chưa kể timing scan/chặn) có thể lộ
//!   ứng viên chạm trần suất hoặc alias trùng cho presenter cầm
//!   assertion/khẳng định cấp khóa khớp mọi trục — mã generic
//!   không xóa kênh kết cục/timing này, và `complete_join` hiện
//!   chưa rate-limit ở endpoint. Khi nối HTTP thật phải đo/thu
//!   hẹp (rate-limit
//!   cả sáu thao tác, sàn thời gian phản hồi) thay vì tuyên
//!   bố đã kín — `consume_invite`/`cancel_invite`/
//!   `reject_join`/`complete_join` hiện chưa gác tần suất ở
//!   endpoint, `generation`/`issue_invite` gác bucket riêng
//!   (residual rate-limit dưới).
//! - Resolver tương lai (phần riêng, BLOCK trên): xác thực
//!   mã/link mời bằng hash so sánh **constant-time** +
//!   admission [`crate::invite_consume_rate_limiter`] đúng
//!   một lần **trước lookup**/hash-compare/mint assertion
//!   (component đã nối composite fake
//!   [`crate::invite_presentation_endpoint`] trước seam
//!   resolve; hợp đồng nối dây thật + outcome-blind + mã
//!   ngắn entropy thấp chốt lại trước nối dây thật ở doc
//!   component/composite), và
//!   eligibility/context phải được đọc + tiêu hao trong
//!   **cùng một giao dịch thật** với consume; ở fake này
//!   eligibility/context là ảnh chụp (snapshot) trong
//!   assertion nên có thể stale giữa lúc mint và lúc gọi —
//!   mint sát lúc gọi, không cache assertion qua request.
//!   `attempt` phải ổn định theo join intent (cùng một ý định
//!   tham gia trình lại cùng attempt để exact-retry nhận
//!   `Retry`, intent mới mint attempt mới), và resolver tương
//!   lai phải resolve được cả lời mời **đã consumed** cho
//!   exact-retry cùng attempt, không chỉ lời mời còn hiệu lực.
//! - Phiên presenter được kho kiểm trên sổ phiên dùng chung
//!   và **cả sáu thao tác** nay đối chiếu thiết bị presenter
//!   scope trong sổ thiết bị: năm thao tác ngoài
//!   `complete_join` đòi máy `Active` (primary/secondary),
//!   `complete_join` đòi `TrustedPrimary` hiện tại. Máy đã
//!   `Revoked` mà phiên còn sống trên sổ dùng chung
//!   (miswiring hai sổ, thu hồi thiết bị không kèm thu hồi
//!   phiên) bị probe chặn generic ở cả sáu, kho dev không
//!   chạm; residual máy `Revoked` phiên còn sống ở năm thao
//!   tác đó **đã đóng** tại endpoint này. Residual còn lại:
//!   (a) mất ack exact-retry — probe trước phân loại nên
//!   `Retry`/`AlreadyCancelled`/`AlreadyRejected`/
//!   `AlreadyJoined` chỉ ack khi presenter hiện tại vẫn đạt
//!   probe; máy bị revoke/bundle hỏng sau khi thao tác đã ghi
//!   thì exact-retry generic, caller không phân biệt được qua
//!   endpoint này là đã ghi rồi mất phản hồi hay chưa ghi,
//!   phải đối chiếu trạng thái qua đường đọc khác/máy
//!   `Active` trước khi quyết định lại, cấm nới probe cho
//!   exact-retry; (b) cancel/reject fail-closed khi bundle
//!   hỏng — bundle corrupt/grandfather/vắng/poison chặn cả
//!   đường thu hồi/từ chối fail-safe: bundle là của cả tài
//!   khoản nên máy nào cùng tài khoản cũng bị chặn như nhau
//!   tới khi sửa bundle (đổi sang máy `Active` khác chỉ cứu
//!   được khi bundle lành mà presenter `Revoked`/unknown),
//!   cấm fail-open (máy bị chiếm/`Revoked` không hủy được,
//!   nhưng chủ mất đường hủy khẩn qua endpoint này khi sổ
//!   thiết bị hỏng). Cùng họ fail-closed: đồng hồ server lùi
//!   trước `last_event_at` của bundle thì derivation rehydrate
//!   của probe chối generic, chặn cả năm thao tác probe
//!   `Active` kể cả cancel (probe primary `complete_join`
//!   cùng derivation cũng chặn) tới khi đồng hồ đúng lại —
//!   cấm clamp `now` để lách;
//!   (c) `generation`/`issue_invite` presenter
//!   `Revoked`/bundle hỏng đốt đúng một mốc quota admission
//!   của thao tác đó (admission trước probe, không
//!   mint/supersede/đọc fence) nên phiên máy `Revoked` bị
//!   chiếm vẫn đốt quota đọc/phát hành của chủ tới hết cửa
//!   sổ, chặn phát hành mới cần đọc fence tới khi mốc hết
//!   cửa sổ (phát hành bằng fence đã biết + hủy bằng máy
//!   `Active` vẫn mở); (d) bundle store
//!   inject sai (store khác sổ thiết bị thật) vẫn là kỷ luật
//!   wiring call-site, kho dev tự thân vẫn không kiểm sổ
//!   thiết bị (doc [`crate::in_memory_dev_store`] và
//!   [`crate::auth_scope`]). Login thật bắt buộc qua facade
//!   bundle (kiểm `Revoked`, cùng một sổ phiên inject vào cả
//!   hai store). Contention mở rộng cả sáu thao tác: guard
//!   `bundles` giữ suốt lần gọi kho dev của từng thao tác
//!   (thứ tự khóa `bundles` → dev `inner` → sổ phiên) nên
//!   thao tác bundle/phiên khác chờ thao tác lời mời xong và
//!   ngược lại — serialize toàn store fake, residual tới
//!   transaction thật G1; cấm đường ngược dev → bundle
//!   (deadlock). `bundles` là một `std` `Mutex` toàn cục
//!   không fairness: spam thao tác lời mời (bốn thao tác
//!   không gác tần suất, probe derivation đầy đủ mỗi lần;
//!   đọc fence/phát hành đã gác bucket riêng nhưng vẫn giữ
//!   guard qua probe/store) có thể làm đói khóa, trì hoãn vô
//!   hạn revoke/cancel của tài khoản khác chờ cùng khóa —
//!   không chỉ chậm đều, contention chưa đóng.
//! - Rate-limit đọc fence + phát hành thu hẹp hai bucket
//!   riêng (doc [`crate::invite_generation_rate_limiter`] +
//!   [`crate::invite_issue_rate_limiter`]): phiên chết/chưa
//!   register và presenter `Revoked`/bundle hỏng đốt quota
//!   của thao tác đó của chính tài khoản mình (admission
//!   trước probe + kiểm phiên trong store), phiên bị chiếm
//!   đốt quota đọc/phát hành của chủ tới hết cửa sổ (hủy/từ
//!   chối/hoàn tất bằng máy `Active` vẫn mở, cấm gác cancel
//!   mọi hình thức quota; cạn quota đọc chặn phát hành mới
//!   cần fence tới hết cửa sổ, phát hành bằng fence đã biết
//!   vẫn qua); đoán mã/link ở resolver tương lai (component
//!   trình mã/link đã nối composite fake trước seam
//!   resolve nhưng gọi thẳng `consume_invite` trong crate
//!   bypass admission — residual kỷ luật call-site, chưa
//!   resolver thật) và spam `cancel_invite`/
//!   `reject_join`/`complete_join` chưa gác tần suất ở
//!   endpoint (probe derivation đầy đủ mỗi lần gọi là chi phí
//!   khuếch đại khi spam bốn thao tác không gác này),
//!   contention guard bundles chưa đóng; Sybil nhiều tài
//!   khoản-chủ không bị trục account-chủ chặn; nhỏ giọt đọc
//!   60/giờ + phát hành 10/giờ không trần ngày, cấm polling
//!   fence quá 60/giờ. Không tuyên bố đóng residual
//!   rate-limit chung, BLOCK HTTP nguyên (trên).
//! - Fake/in-memory một tiến trình: mất dữ liệu khi restart
//!   (gồm bộ đếm hai limiter đọc fence/phát hành), không persistence/đa
//!   instance/audit, timing quét phiên tuyến tính inherited
//!   từ sổ phiên, timing oracle probe cả sáu thao tác (trên)
//!   và timing chặn-limiter/quét toàn trục lúc
//!   đầy trần khóa (ánh xạ lỗi generic không xóa các kênh
//!   timing này), trần toàn cục của kho dev vẫn là điểm DoS
//!   nếu tạo tài khoản không rate-limit.
//!
//! Tripwire `compile_fail` dưới đây chỉ gác đúng các hình
//! dạng đã xét với crate ngoài (clone/default/serialize/dựng
//! trực tiếp bundle/assertion/outcome theo đúng bộ trường
//! hiện tại, `issue_invite(AccountId, ..)` arity 4,
//! `consume_invite` với `AccountId` trần / `SpaceId` trần
//! arity 3, `cancel_invite`/`reject_join` với
//! `AccountId`/`SpaceId`/`InviteId` trần arity 3,
//! `reject_join` với tham số kết cục/người ghi arity 3 và
//! `complete_join` với `AccountId`/`SpaceId`/`InviteId` trần/
//! tham số eligibility/kết cục/người ghi arity 4 trên
//! endpoint, không tính
//! `&self`, và `InviteEndpoint::new` với `Option` bundle
//! store/limiter arity 5, gồm `Option` limiter đọc fence
//! đúng vị trí/kiểu còn lại). Disclaimer
//! blindness, gồm **arity-blindness tường minh**: mỗi block
//! chỉ đỏ khi đúng tên + arity + receiver + hình dạng đó tái
//! xuất hiện gọi được từ ngoài crate; chúng không chặn
//! rename/tên khác (kể cả thao tác thêm dưới tên khác như
//! replace/insert/record outcome tổng quát/ghi `Accepted`),
//! arity khác, vị
//! trí/kiểu tham số khác, free function, trait method/impl,
//! `From` hay wrapper ở nơi khác — chữ ký đổi arity thì lời
//! gọi trong block vẫn không biên dịch nên block vẫn xanh,
//! tức tripwire không pin chữ ký hiện tại. Doctest từ crate
//! ngoài cũng không phân biệt vắng mặt/private/`pub(crate)`/
//! `cfg(test)`: mọi dạng đều không gọi được từ ngoài nên xanh
//! như nhau, không pin visibility nội bộ; "đúng sáu op" dựa
//! vào visibility + review + grep inventory, không dựa riêng
//! doctest. Chúng cũng **không** chứng minh call-site mint
//! scope/bundle/assertion đúng, `server_now` là giờ server
//! thật, context/deadline/eligibility/attempt resolve đúng,
//! mã/link mời đã được xác thực, hay mã trong crate không
//! remint bundle/assertion tương đương qua constructor
//! server-named (ngoài crate constructor `pub(crate)` chặn
//! trực tiếp, tripwire mint riêng ở cuối header này);
//! cũng không chứng minh admission đọc fence/phát hành chạy
//! đúng thứ tự/khóa trục suy từ scope, hay HTTP tương lai an toàn khi
//! chưa rate-limit resolver/xác thực thật/hash mã mời.
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteSpace;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ServerResolvedInviteSpace>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteSpace;
//! let _bundle = ServerResolvedInviteSpace::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteSpace;
//! fn serialize(bundle: &ServerResolvedInviteSpace) {
//!     let _ = serde_json::to_string(bundle);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteSpace;
//! use duovault_domain::ids::{AccountId, SpaceId};
//! use duovault_domain::invite::{InviteDeadlineMode, SpaceJoinContext};
//! use duovault_domain::status::SpaceStatus;
//! let _bundle = ServerResolvedInviteSpace {
//!     space_id: SpaceId::new(),
//!     owner_account_id: AccountId::new(),
//!     context: SpaceJoinContext {
//!         status: SpaceStatus::DraftOrInvited,
//!         participant_count: 1,
//!     },
//!     deadline_mode: InviteDeadlineMode::FromJoin,
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteConsumeAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ServerResolvedInviteConsumeAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteConsumeAssertion;
//! let _assertion = ServerResolvedInviteConsumeAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteConsumeAssertion;
//! fn serialize(assertion: &ServerResolvedInviteConsumeAssertion) {
//!     let _ = serde_json::to_string(assertion);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteConsumeAssertion;
//! use duovault_domain::ids::{AccountId, InviteId, JoinAttemptId, SpaceId};
//! use duovault_domain::invite::{JoinEligibility, SpaceJoinContext};
//! use duovault_domain::status::SpaceStatus;
//! let _assertion = ServerResolvedInviteConsumeAssertion {
//!     space_id: SpaceId::new(),
//!     invite_id: InviteId::new(),
//!     recipient_account_id: AccountId::new(),
//!     attempt: JoinAttemptId::new(),
//!     eligibility: JoinEligibility::Eligible,
//!     context: SpaceJoinContext {
//!         status: SpaceStatus::DraftOrInvited,
//!         participant_count: 1,
//!     },
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteIssueOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<InviteIssueOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteIssueOutcome;
//! let _outcome = InviteIssueOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteIssueOutcome;
//! fn serialize(outcome: &InviteIssueOutcome) {
//!     let _ = serde_json::to_string(outcome);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteIssueOutcome;
//! use duovault_domain::ids::InviteId;
//! let _outcome = InviteIssueOutcome {
//!     invite_id: InviteId::new(),
//!     generation: 1,
//!     superseded_invite_id: None,
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteConsumeOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<InviteConsumeOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteConsumeOutcome;
//! let _outcome = InviteConsumeOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteConsumeOutcome;
//! fn serialize(outcome: &InviteConsumeOutcome) {
//!     let _ = serde_json::to_string(outcome);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteConsumeOutcome;
//! use duovault_domain::invite::ConsumeOutcome;
//! let _outcome = InviteConsumeOutcome {
//!     generation: 1,
//!     outcome: ConsumeOutcome::Consumed,
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account(endpoint: &InviteEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.issue_invite(account, todo!(), 0, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::in_memory_dev_store::InMemoryDevStore;
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! fn optional_bundle_and_limiters(store: &InMemoryDevStore) {
//!     let _endpoint = InviteEndpoint::new(store, None, None, None, 0);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::device_registry_bundle::DeviceRegistryBundleStore;
//! use duovault_app::in_memory_dev_store::InMemoryDevStore;
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_app::invite_issue_rate_limiter::InviteIssueRateLimiter;
//! fn optional_generation_limiter(
//!     store: &InMemoryDevStore,
//!     bundle_store: &DeviceRegistryBundleStore,
//!     issue_limiter: &InviteIssueRateLimiter,
//! ) {
//!     let _endpoint = InviteEndpoint::new(store, bundle_store, issue_limiter, None, 0);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account_consume(endpoint: &InviteEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.consume_invite(account, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::SpaceId;
//! fn raw_space_consume(endpoint: &InviteEndpoint<'_>, space: SpaceId) {
//!     let _ = endpoint.consume_invite(todo!(), space, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteCancelAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ServerResolvedInviteCancelAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteCancelAssertion;
//! let _assertion = ServerResolvedInviteCancelAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteCancelAssertion;
//! fn serialize(assertion: &ServerResolvedInviteCancelAssertion) {
//!     let _ = serde_json::to_string(assertion);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteCancelAssertion;
//! use duovault_domain::ids::{AccountId, InviteId, SpaceId};
//! let _assertion = ServerResolvedInviteCancelAssertion {
//!     space_id: SpaceId::new(),
//!     invite_id: InviteId::new(),
//!     owner_account_id: AccountId::new(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteCancelOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<InviteCancelOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteCancelOutcome;
//! let _outcome = InviteCancelOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteCancelOutcome;
//! fn serialize(outcome: &InviteCancelOutcome) {
//!     let _ = serde_json::to_string(outcome);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteCancelOutcome;
//! use duovault_domain::invite::CancelOutcome;
//! let _outcome = InviteCancelOutcome {
//!     generation: 1,
//!     outcome: CancelOutcome::Cancelled,
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account_cancel(endpoint: &InviteEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.cancel_invite(account, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::SpaceId;
//! fn raw_space_cancel(endpoint: &InviteEndpoint<'_>, space: SpaceId) {
//!     let _ = endpoint.cancel_invite(todo!(), space, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::InviteId;
//! fn raw_invite_cancel(endpoint: &InviteEndpoint<'_>, invite: InviteId) {
//!     let _ = endpoint.cancel_invite(todo!(), invite, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteRejectJoinAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ServerResolvedInviteRejectJoinAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteRejectJoinAssertion;
//! let _assertion = ServerResolvedInviteRejectJoinAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteRejectJoinAssertion;
//! fn serialize(assertion: &ServerResolvedInviteRejectJoinAssertion) {
//!     let _ = serde_json::to_string(assertion);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteRejectJoinAssertion;
//! use duovault_domain::ids::{AccountId, InviteId, JoinAttemptId, SpaceId};
//! let _assertion = ServerResolvedInviteRejectJoinAssertion {
//!     space_id: SpaceId::new(),
//!     invite_id: InviteId::new(),
//!     owner_account_id: AccountId::new(),
//!     recipient_account_id: AccountId::new(),
//!     attempt: JoinAttemptId::new(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteRejectJoinOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<InviteRejectJoinOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteRejectJoinOutcome;
//! let _outcome = InviteRejectJoinOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteRejectJoinOutcome;
//! fn serialize(outcome: &InviteRejectJoinOutcome) {
//!     let _ = serde_json::to_string(outcome);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteRejectJoinOutcome;
//! use duovault_app::invite_endpoint::RejectJoinOutcome;
//! let _outcome = InviteRejectJoinOutcome {
//!     generation: 1,
//!     outcome: RejectJoinOutcome::Recorded,
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account_reject(endpoint: &InviteEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.reject_join(account, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::SpaceId;
//! fn raw_space_reject(endpoint: &InviteEndpoint<'_>, space: SpaceId) {
//!     let _ = endpoint.reject_join(todo!(), space, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::InviteId;
//! fn raw_invite_reject(endpoint: &InviteEndpoint<'_>, invite: InviteId) {
//!     let _ = endpoint.reject_join(todo!(), invite, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::invite::JoinOutcome;
//! fn outcome_param_reject(endpoint: &InviteEndpoint<'_>) {
//!     let _ = endpoint.reject_join(todo!(), JoinOutcome::Accepted, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::invite::JoinOutcomeRecorder;
//! fn recorder_param_reject(endpoint: &InviteEndpoint<'_>) {
//!     let _ = endpoint.reject_join(todo!(), JoinOutcomeRecorder::System, todo!());
//! }
//! ```

//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedCompleteJoinAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ServerResolvedCompleteJoinAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedCompleteJoinAssertion;
//! let _assertion = ServerResolvedCompleteJoinAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedCompleteJoinAssertion;
//! fn serialize(assertion: &ServerResolvedCompleteJoinAssertion) {
//!     let _ = serde_json::to_string(assertion);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedCompleteJoinAssertion;
//! use duovault_domain::ids::{
//!     AccountId, InviteId, JoinAttemptId, LifecycleOperationId, SpaceId, WatermarkAliasId,
//! };
//! use duovault_domain::operation_ledger::OperationIntentFingerprint;
//! let _assertion = ServerResolvedCompleteJoinAssertion {
//!     space_id: SpaceId::new(),
//!     invite_id: InviteId::new(),
//!     owner_account_id: AccountId::new(),
//!     candidate_account_id: AccountId::new(),
//!     attempt: JoinAttemptId::new(),
//!     alias: WatermarkAliasId::new(),
//!     expected: todo!(),
//!     lifecycle_operation_id: LifecycleOperationId::new(),
//!     ledger_fingerprint: OperationIntentFingerprint::from_bytes([0; 32]),
//!     expected_grant_binding: todo!(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteCompleteJoinOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<InviteCompleteJoinOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteCompleteJoinOutcome;
//! let _outcome = InviteCompleteJoinOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteCompleteJoinOutcome;
//! fn serialize(outcome: &InviteCompleteJoinOutcome) {
//!     let _ = serde_json::to_string(outcome);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::CompleteJoinOutcome;
//! use duovault_app::invite_endpoint::InviteCompleteJoinOutcome;
//! let _outcome = InviteCompleteJoinOutcome {
//!     generation: 1,
//!     outcome: CompleteJoinOutcome::Joined,
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account_complete(endpoint: &InviteEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.complete_join(account, todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::SpaceId;
//! fn raw_space_complete(endpoint: &InviteEndpoint<'_>, space: SpaceId) {
//!     let _ = endpoint.complete_join(todo!(), space, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::InviteId;
//! fn raw_invite_complete(endpoint: &InviteEndpoint<'_>, invite: InviteId) {
//!     let _ = endpoint.complete_join(todo!(), invite, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::invite::JoinEligibility;
//! fn eligibility_param_complete(endpoint: &InviteEndpoint<'_>) {
//!     let _ = endpoint.complete_join(todo!(), JoinEligibility::Eligible, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::invite::JoinOutcome;
//! fn outcome_param_complete(endpoint: &InviteEndpoint<'_>) {
//!     let _ = endpoint.complete_join(todo!(), JoinOutcome::Accepted, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::invite::JoinOutcomeRecorder;
//! fn recorder_param_complete(endpoint: &InviteEndpoint<'_>) {
//!     let _ = endpoint.complete_join(todo!(), JoinOutcomeRecorder::System, todo!(), todo!());
//! }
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
//! use duovault_app::invite_endpoint::ServerResolvedInviteSpace;
//! let _minted = ServerResolvedInviteSpace::from_server_resolved_space(
//!     todo!(), todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteConsumeAssertion;
//! let _minted = ServerResolvedInviteConsumeAssertion::from_server_resolved_invite_consume(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteCancelAssertion;
//! let _minted = ServerResolvedInviteCancelAssertion::from_server_resolved_invite_cancel(
//!     todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteRejectJoinAssertion;
//! let _minted = ServerResolvedInviteRejectJoinAssertion::from_server_resolved_invite_reject_join(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedCompleteJoinAssertion;
//! let _minted = ServerResolvedCompleteJoinAssertion::from_server_resolved_complete_join(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(),
//! );
//! ```

use std::fmt;

use duovault_domain::ids::DeviceId;
use duovault_domain::ids::{
    AccountId, InviteId, JoinAttemptId, LifecycleOperationId, SpaceId, WatermarkAliasId,
};
use duovault_domain::invite::{
    CancelOutcome, ConsumeOutcome, InviteDeadlineMode, InviteError, JoinEligibility,
    SpaceJoinContext, UnixSeconds,
};
use duovault_domain::lease::PolicyVersion;
use duovault_domain::membership::VerifiedMemberKeyProvisionAssertion;
use duovault_domain::operation_ledger::OperationIntentFingerprint;
use duovault_domain::sensitive_action::SensitiveActionGrant;
use duovault_domain::space::Epoch;

use crate::atomic_grant::ServerExpectedGrantBinding;
use crate::auth_scope::AuthenticatedScope;
use crate::device_registry_bundle::{DeviceRegistryBundleStore, PresenterDeviceProbe};
use crate::in_memory_dev_store::{InMemoryDevStore, StoreError};

/// Phân loại kết cục hoàn tất tham gia của kho (ghi thật /
/// exact-retry đã tham gia), re-export để caller match kết cục
/// trong [`InviteCompleteJoinOutcome`] qua cùng module endpoint.
pub use crate::in_memory_dev_store::CompleteJoinOutcome;
/// Phân loại kết cục từ chối của kho (ghi thật / exact-retry
/// đã từ chối), re-export để caller match kết cục trong
/// [`InviteRejectJoinOutcome`] qua cùng module endpoint.
pub use crate::in_memory_dev_store::RejectJoinOutcome;
use crate::invite_generation_rate_limiter::InviteGenerationRateLimiter;
use crate::invite_issue_rate_limiter::InviteIssueRateLimiter;

/// Lỗi endpoint lời mời duy nhất, generic không chi tiết: mọi
/// nguyên nhân từ chối (doc module) đều là lỗi unit này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteEndpointError;

impl InviteEndpointError {
    /// Mã công khai generic duy nhất, đúng hằng contracts
    /// `INVITE_INVALID`; không pass-through mã kho/domain,
    /// không `join_limit_reached` ở đường phát hành/đọc
    /// fence/hủy/từ chối/hoàn tất.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        duovault_contracts::INVITE_INVALID
    }
}

impl fmt::Debug for InviteEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteEndpointError")
    }
}

impl fmt::Display for InviteEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invite invalid")
    }
}

impl std::error::Error for InviteEndpointError {}

/// Lỗi endpoint tiêu hao lời mời: đúng hai biến thể. `Invalid`
/// gộp mọi nguyên nhân từ chối (doc module) dưới mã generic
/// `INVITE_INVALID`; `JoinLimitReached` là nguyên nhân duy nhất
/// được phân biệt, mã `INVITE_JOIN_LIMIT_REACHED`, và chỉ khi
/// domain thật sự chạm kiểm eligibility (mọi nguyên nhân đứng
/// trước nó trong thứ tự domain — hết hạn, chủ tự join, context
/// không mời được — cùng cổng recipient/phiên đều là `Invalid`).
/// Không ID/mốc nào trong lỗi, `Debug`/`Display` che,
/// `source()` luôn `None`: cấm pass-through
/// `StoreError::public_code`/biến thể kho nào khác.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InviteConsumeEndpointError {
    /// Mọi nguyên nhân từ chối trừ chạm trần join (doc module).
    Invalid,
    /// Người nhận chạm trần số space tham gia; lời mời không bị
    /// tiêu hao, fence không đổi.
    JoinLimitReached,
}

impl InviteConsumeEndpointError {
    /// Mã công khai đúng hằng contracts của biến thể:
    /// `INVITE_INVALID` cho `Invalid`,
    /// `INVITE_JOIN_LIMIT_REACHED` cho `JoinLimitReached`.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        match self {
            Self::Invalid => duovault_contracts::INVITE_INVALID,
            Self::JoinLimitReached => duovault_contracts::INVITE_JOIN_LIMIT_REACHED,
        }
    }

    /// Nhãn che toàn bộ cho `Debug`/`Display`: không định danh,
    /// không mốc thời gian. Một bảng duy nhất để hai bề mặt
    /// không lệch.
    const fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Invalid => ("InviteConsumeEndpointError::Invalid", "invite invalid"),
            Self::JoinLimitReached => (
                "InviteConsumeEndpointError::JoinLimitReached",
                "invite join limit reached",
            ),
        }
    }
}

impl fmt::Debug for InviteConsumeEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.labels().0)
    }
}

impl fmt::Display for InviteConsumeEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.labels().1)
    }
}

impl std::error::Error for InviteConsumeEndpointError {}

/// Bundle space server-resolved cho một thao tác lời mời của
/// chủ: space, chủ space, ngữ cảnh join và chế độ deadline do
/// server tự cấp từ trạng thái/chính sách phía server, không
/// nhận từ máy khách. Riêng `deadline_mode` là snapshot phía
/// resolver trình vào: endpoint/kho **không** đối chiếu nó
/// với `bundle.config` (`invite_deadline_mode()` của cấu
/// hình lưu trong kho) khi phát hành, nên snapshot lệch có
/// thể làm hạn lời mời khác deadline cấu hình thật — kiểm
/// expiry tại `complete_join` chỉ chặn đường join mới vào
/// space đã tới deadline cấu hình, không sửa snapshot này
/// và không thay wiring suy `deadline_mode` từ cấu hình
/// thật trong cùng giao dịch resolve. Trường private, `Debug`
/// che, không `Clone`/`Copy`/`Default`/`Serialize`, tiêu hao
/// theo giá trị trên mọi đường của endpoint kể cả bị từ chối.
/// Constructor
/// mint `pub(crate)` sealed ngoài crate (doc module).
pub struct ServerResolvedInviteSpace {
    space_id: SpaceId,
    owner_account_id: AccountId,
    context: SpaceJoinContext,
    deadline_mode: InviteDeadlineMode,
}

impl ServerResolvedInviteSpace {
    /// Dựng từ kết quả server đã resolve space này thuộc đúng
    /// chủ này, kèm ngữ cảnh join + deadline mode hiện hành
    /// phía server; kỷ luật call-site, không phải bằng chứng
    /// mật mã (doc module). Chỉ mint theo từng thao tác, không
    /// cache qua request.
    #[must_use]
    // Chỉ fixture test mint hôm nay; resolver lời mời tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_resolved_space(
        space_id: SpaceId,
        owner_account_id: AccountId,
        context: SpaceJoinContext,
        deadline_mode: InviteDeadlineMode,
    ) -> Self {
        Self {
            space_id,
            owner_account_id,
            context,
            deadline_mode,
        }
    }
}

impl fmt::Debug for ServerResolvedInviteSpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerResolvedInviteSpace(..)")
    }
}

/// Assertion server-resolved cho một lần tiêu hao lời mời:
/// bind **exact** một `invite_id` trong một space cho đúng một
/// tài khoản người nhận, kèm lần thử join, eligibility và ngữ
/// cảnh join do server tự cấp. Trường private, `Debug` che,
/// không `Clone`/`Copy`/`Default`/`Serialize`, không getter,
/// tiêu hao theo giá trị trên **mọi** đường của
/// [`InviteEndpoint::consume_invite`] kể cả bị từ chối (thử lại
/// phải resolve assertion tươi). Constructor **không xác thực
/// mã/link mời**: nó chỉ gói kết quả server đã resolve, kỷ luật
/// mint call-site trong crate (constructor `pub(crate)` sealed
/// ngoài crate, resolver tương lai mint trong lib crate này;
/// doc module); `invite_id` là định
/// danh nội bộ không phải secret, cấm trả/log nó như mã mời.
/// Assertion bind tài khoản người nhận, không bind
/// session/device (phiên presenter vẫn do kho kiểm theo scope).
pub struct ServerResolvedInviteConsumeAssertion {
    space_id: SpaceId,
    invite_id: InviteId,
    recipient_account_id: AccountId,
    attempt: JoinAttemptId,
    eligibility: JoinEligibility,
    context: SpaceJoinContext,
}

impl ServerResolvedInviteConsumeAssertion {
    /// Dựng từ kết quả server đã resolve lời mời exact này cho
    /// đúng người nhận này, kèm attempt ổn định theo join
    /// intent, eligibility + context hiện hành phía server; kỷ
    /// luật call-site, không phải bằng chứng mã/link mời đã
    /// được xác thực (doc module). Chỉ mint sát lúc gọi, không
    /// cache qua request.
    #[must_use]
    // Chỉ fixture test mint hôm nay; resolver lời mời tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_resolved_invite_consume(
        space_id: SpaceId,
        invite_id: InviteId,
        recipient_account_id: AccountId,
        attempt: JoinAttemptId,
        eligibility: JoinEligibility,
        context: SpaceJoinContext,
    ) -> Self {
        Self {
            space_id,
            invite_id,
            recipient_account_id,
            attempt,
            eligibility,
            context,
        }
    }
}

impl fmt::Debug for ServerResolvedInviteConsumeAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerResolvedInviteConsumeAssertion(..)")
    }
}

/// Assertion server-resolved cho một lần hủy lời mời: bind
/// **exact** một `invite_id` trong một space cho đúng tài khoản
/// chủ của nó. Trường private, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`, không getter, tiêu
/// hao theo giá trị trên **mọi** đường của
/// [`InviteEndpoint::cancel_invite`] kể cả bị từ chối (thử lại
/// phải resolve assertion tươi). Kỷ luật mint call-site phía
/// trong crate (constructor `pub(crate)` sealed ngoài crate,
/// resolver tương lai mint trong lib crate này; doc module);
/// `invite_id` là định danh nội bộ không phải secret, cấm
/// trả/log nó như mã mời. Assertion bind tài
/// khoản chủ, không bind session/device (phiên presenter vẫn
/// do kho kiểm theo scope), và không mang context/deadline:
/// hủy phải chạy được khi space không còn mời được.
pub struct ServerResolvedInviteCancelAssertion {
    space_id: SpaceId,
    invite_id: InviteId,
    owner_account_id: AccountId,
}

impl ServerResolvedInviteCancelAssertion {
    /// Dựng từ kết quả server đã resolve lời mời exact này
    /// thuộc đúng chủ này; kỷ luật call-site, không phải bằng
    /// chứng mật mã (doc module). Chỉ mint theo từng thao tác,
    /// không cache qua request.
    #[must_use]
    // Chỉ fixture test mint hôm nay; resolver lời mời tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_resolved_invite_cancel(
        space_id: SpaceId,
        invite_id: InviteId,
        owner_account_id: AccountId,
    ) -> Self {
        Self {
            space_id,
            invite_id,
            owner_account_id,
        }
    }
}

impl fmt::Debug for ServerResolvedInviteCancelAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerResolvedInviteCancelAssertion(..)")
    }
}

/// Assertion server-resolved cho một lần chủ từ chối lần thử
/// tham gia đang chờ: bind **exact** một `invite_id` trong một
/// space cho đúng tài khoản chủ, đúng tài khoản người nhận đã
/// tiêu hao và đúng `attempt` của lần thử đó. Trường private,
/// `Debug` che, không `Clone`/`Copy`/`Default`/`Serialize`,
/// không getter, tiêu hao theo giá trị trên **mọi** đường của
/// [`InviteEndpoint::reject_join`] kể cả bị từ chối (thử lại
/// phải resolve assertion tươi). Không mang
/// context/deadline/eligibility: từ chối không xét space còn
/// mời được hay người nhận còn đủ điều kiện, và chạy được cả
/// sau hạn lời mời khi lần thử đã tiêu hao đang chờ. Không
/// mang tham số kết cục/người ghi: kết cục ghi vào hard-code
/// `Rejected` bởi chủ trong kho, không có đường ghi
/// `Accepted`/`VerificationFailed`/`Pending` hay người ghi hệ
/// thống qua assertion này (BLOCK doc module). Kỷ luật mint
/// call-site trong crate (constructor `pub(crate)` sealed ngoài
/// crate, resolver tương lai mint trong lib crate này; doc
/// module); `invite_id` là định danh nội
/// bộ không phải secret, cấm trả/log nó như mã mời. Assertion
/// bind tài khoản chủ/người nhận/attempt, không bind
/// session/device (phiên presenter vẫn do kho kiểm theo
/// scope; endpoint probe máy presenter `Active`, không đòi
/// primary, residual doc module).
pub struct ServerResolvedInviteRejectJoinAssertion {
    space_id: SpaceId,
    invite_id: InviteId,
    owner_account_id: AccountId,
    recipient_account_id: AccountId,
    attempt: JoinAttemptId,
}

impl ServerResolvedInviteRejectJoinAssertion {
    /// Dựng từ kết quả server đã resolve lần thử đang chờ exact
    /// này (space/lời mời/chủ/người nhận/attempt) từ trạng
    /// thái phía server; kỷ luật call-site, không phải bằng
    /// chứng mật mã (doc module). Chỉ mint theo từng thao tác,
    /// không cache qua request.
    #[must_use]
    // Chỉ fixture test mint hôm nay; resolver lời mời tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_resolved_invite_reject_join(
        space_id: SpaceId,
        invite_id: InviteId,
        owner_account_id: AccountId,
        recipient_account_id: AccountId,
        attempt: JoinAttemptId,
    ) -> Self {
        Self {
            space_id,
            invite_id,
            owner_account_id,
            recipient_account_id,
            attempt,
        }
    }
}

impl fmt::Debug for ServerResolvedInviteRejectJoinAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerResolvedInviteRejectJoinAssertion(..)")
    }
}

/// Caller claim contains identity and expected fences only. Account, trust,
/// membership authority, eligibility and restriction are never supplied here.
#[derive(Clone, Copy)]
pub(crate) struct JoinExpectedBinding {
    pub(crate) space_id: SpaceId,
    pub(crate) actor: AccountId,
    pub(crate) device_id: DeviceId,
    pub(crate) expected_owner: AccountId,
    pub(crate) expected_member: Option<AccountId>,
    pub(crate) epoch: Epoch,
    pub(crate) policy_version: PolicyVersion,
}

/// Assertion server-resolved cho một lần hoàn tất tham gia
/// composite: bind **exact** space/lời mời/chủ/ứng viên/attempt,
/// kèm alias watermark mờ, hàng rào kỳ vọng (không chứa thẩm quyền),
/// định danh thao tác vòng đời, binding grant độc lập và
/// fingerprint sổ ứng viên do resolver phía server mint **ổn
/// định theo join intent** (doc module). Trường private,
/// `Debug` che, không `Clone`/`Copy`/`Default`/`Serialize`,
/// không getter, tiêu hao theo giá trị trên **mọi** đường của
/// [`InviteEndpoint::complete_join`] kể cả bị từ chối (thử lại
/// phải resolve assertion tươi cùng trục intent). Không mang
/// eligibility (kho suy trong khóa từ số suất hiện tại), không
/// mang `operation_id` riêng (suy từ khẳng định cấp khóa đi
/// kèm), không mang tham số kết cục/người ghi: kết cục ghi vào
/// hard-code `Accepted` bởi chủ trong composite kho, không có
/// đường ghi `Accepted` trần/`VerificationFailed`/hệ thống qua
/// assertion này (BLOCK doc module). Kỷ luật mint call-site
/// trong crate (constructor `pub(crate)` sealed ngoài crate,
/// resolver tương lai mint trong lib crate này; doc module);
/// `invite_id`/alias là định danh nội bộ
/// không phải secret/khóa/mã watermark thật.
pub struct ServerResolvedCompleteJoinAssertion {
    space_id: SpaceId,
    invite_id: InviteId,
    owner_account_id: AccountId,
    candidate_account_id: AccountId,
    attempt: JoinAttemptId,
    alias: WatermarkAliasId,
    expected: JoinExpectedBinding,
    lifecycle_operation_id: LifecycleOperationId,
    ledger_fingerprint: OperationIntentFingerprint,
    expected_grant_binding: ServerExpectedGrantBinding,
}

impl ServerResolvedCompleteJoinAssertion {
    /// Mint intent/expected fence and independently computed grant binding.
    /// Authority facts are resolved while the canonical bundle guard is held.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)]
    pub(crate) const fn from_server_resolved_complete_join(
        space_id: SpaceId,
        invite_id: InviteId,
        owner_account_id: AccountId,
        candidate_account_id: AccountId,
        attempt: JoinAttemptId,
        alias: WatermarkAliasId,
        expected: JoinExpectedBinding,
        lifecycle_operation_id: LifecycleOperationId,
        ledger_fingerprint: OperationIntentFingerprint,
        expected_grant_binding: ServerExpectedGrantBinding,
    ) -> Self {
        Self {
            space_id,
            invite_id,
            owner_account_id,
            candidate_account_id,
            attempt,
            alias,
            expected,
            lifecycle_operation_id,
            ledger_fingerprint,
            expected_grant_binding,
        }
    }
}

impl fmt::Debug for ServerResolvedCompleteJoinAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerResolvedCompleteJoinAssertion(..)")
    }
}

/// Kết cục phát hành lời mời thành công, nội bộ phía server:
/// ID lời mời mới, fence mới của ô và ID lời mời vừa bị
/// supersede (nếu có). Trường private, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`; cấm serialize/log
/// hay trả `invite_id` ra client như mã mời (doc module).
#[must_use]
pub struct InviteIssueOutcome {
    invite_id: InviteId,
    generation: u64,
    superseded_invite_id: Option<InviteId>,
}

impl InviteIssueOutcome {
    /// ID nội bộ của lời mời vừa phát hành (không phải mã/link
    /// mời bí mật).
    #[must_use]
    pub const fn invite_id(&self) -> InviteId {
        self.invite_id
    }

    /// Fence mới của ô sau phát hành, cho lần CAS kế tiếp.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// ID lời mời cũ vừa bị thay bởi lần phát hành này, nếu
    /// lời mời cũ còn hiệu lực tại `server_now`.
    #[must_use]
    pub const fn superseded_invite_id(&self) -> Option<InviteId> {
        self.superseded_invite_id
    }
}

impl fmt::Debug for InviteIssueOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteIssueOutcome(..)")
    }
}

/// Kết cục tiêu hao lời mời thành công, nội bộ phía server:
/// fence của ô sau thao tác (chỉ tăng khi `Consumed`, giữ
/// nguyên khi `Retry` exact cùng attempt) và kết cục domain.
/// `Ok` chứa outcome này — kể cả `Retry` — **không** đồng
/// nghĩa người nhận đã là thành viên: `Consumed` ngầm kết cục
/// join `Pending`, `Retry` trả kết cục hiện tại của lần thử
/// (nay có thể là `Rejected` sau khi chủ từ chối qua
/// `reject_join`; vẫn không ghi được
/// `Accepted`/`VerificationFailed` qua endpoint này, BLOCK
/// doc module). Caller phải xét kết cục domain và kiểm tư
/// cách thành viên
/// riêng, không suy thành viên từ `Ok`/`Retry`. Trường
/// private, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`; cấm serialize/log
/// outcome (doc module).
#[must_use]
pub struct InviteConsumeOutcome {
    generation: u64,
    outcome: ConsumeOutcome,
}

impl InviteConsumeOutcome {
    /// Fence của ô sau lần tiêu hao này.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Kết cục domain: `Consumed` lần đầu hoặc `Retry` exact
    /// cùng tài khoản + cùng attempt đã tiêu hao trước đó.
    /// Cả hai đều không tự chứng minh tư cách thành viên:
    /// `Retry` nay có thể mang `Rejected` sau `reject_join`,
    /// vẫn không `Accepted`/`VerificationFailed` qua endpoint
    /// này (doc struct).
    #[must_use]
    pub const fn outcome(&self) -> ConsumeOutcome {
        self.outcome
    }
}

impl fmt::Debug for InviteConsumeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteConsumeOutcome(..)")
    }
}

/// Kết cục hủy lời mời thành công, nội bộ phía server: fence
/// của ô sau thao tác (chỉ tăng khi `Cancelled`, giữ nguyên
/// khi kết cục `Already*`) và kết cục domain. `Ok` chứa
/// outcome này **không** đồng nghĩa đã hủy: caller bắt buộc
/// match [`InviteCancelOutcome::outcome`] — `AlreadyConsumed`
/// nghĩa là đã có người tiêu hao lời mời, không được coi là
/// hủy thành công; `AlreadyCancelled` là idempotent-retry
/// exact. Trường private, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`; cấm serialize/log
/// outcome (doc module).
#[must_use]
pub struct InviteCancelOutcome {
    generation: u64,
    outcome: CancelOutcome,
}

impl InviteCancelOutcome {
    /// Fence của ô sau lần hủy này.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Kết cục domain: `Cancelled` lần đầu hoặc `Already*`
    /// (`AlreadyCancelled`/`AlreadyConsumed`/`AlreadyExpired`
    /// qua đường bound này; `AlreadySuperseded` không tới được
    /// vì lời mời bị supersede không còn là current). Chỉ
    /// `Cancelled` là hủy thật lần này (doc struct).
    #[must_use]
    pub const fn outcome(&self) -> CancelOutcome {
        self.outcome
    }
}

impl fmt::Debug for InviteCancelOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteCancelOutcome(..)")
    }
}

/// Kết cục từ chối lần thử tham gia thành công, nội bộ phía
/// server: fence của ô sau thao tác (chỉ tăng khi ghi thật
/// `Recorded`, giữ nguyên khi exact-retry `AlreadyRejected`)
/// và phân loại kết cục của kho. `Ok` chứa outcome này
/// **không** tự nó là thông báo cho người nhận (không
/// audit/notification ở phần này, residual doc module):
/// người nhận chỉ thấy kết cục khi exact-retry tiêu hao cùng
/// attempt trả `Retry` mang `Rejected`, và `Ok`/`Retry` đều
/// không đồng nghĩa tư cách thành viên. Caller bắt buộc match
/// [`InviteRejectJoinOutcome::outcome`] để phân biệt ghi thật
/// với exact-retry. Trường private, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`; cấm serialize/log
/// outcome (doc module).
#[must_use]
pub struct InviteRejectJoinOutcome {
    generation: u64,
    outcome: RejectJoinOutcome,
}

impl InviteRejectJoinOutcome {
    /// Fence của ô sau lần từ chối này.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Phân loại kết cục: `Recorded` ghi thật `Pending` →
    /// `Rejected` lần này, hoặc `AlreadyRejected` exact-retry
    /// của lần từ chối đã ghi trước đó (doc struct).
    #[must_use]
    pub const fn outcome(&self) -> RejectJoinOutcome {
        self.outcome
    }
}

impl fmt::Debug for InviteRejectJoinOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteRejectJoinOutcome(..)")
    }
}

/// Kết cục hoàn tất tham gia composite thành công, nội bộ phía
/// server: fence của slot space sau thao tác (tăng đúng 1 khi
/// `Joined`, giữ nguyên khi exact-retry `AlreadyJoined`) và
/// phân loại kết cục của kho. `Ok` chứa outcome này không tự nó
/// là thông báo cho ứng viên và không mang hiệu ứng
/// audit/notify/suất/journal nào và không mang audit sequence
/// (lần `Joined` append một entry audit `MemberJoined` vào
/// sổ domain trong bundle + ghi bốn bản ghi journal fake
/// trong kho, không enqueue/dispatch notification, residual
/// doc module):
/// caller phải match phân loại, cấm serialize/log outcome.
/// Trường private, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`.
#[must_use]
pub struct InviteCompleteJoinOutcome {
    generation: u64,
    outcome: CompleteJoinOutcome,
}

impl InviteCompleteJoinOutcome {
    /// Fence của slot space sau lần hoàn tất này.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Phân loại kết cục: `Joined` ghi thật lần này, hoặc
    /// `AlreadyJoined` exact-retry của lần tham gia đã ghi
    /// trước đó (doc struct).
    #[must_use]
    pub const fn outcome(&self) -> CompleteJoinOutcome {
        self.outcome
    }
}

impl fmt::Debug for InviteCompleteJoinOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteCompleteJoinOutcome(..)")
    }
}

/// Endpoint lời mời fake sáu thao tác: năm phía chủ
/// (`generation`/`issue_invite`/`cancel_invite`/
/// `reject_join`/`complete_join`) và tiêu hao
/// bind exact invite phía người nhận (`consume_invite`); hợp
/// đồng ở doc module.
/// Mượn kho dev + bundle thiết bị (cả sáu thao tác probe
/// thiết bị presenter scope: năm thao tác ngoài
/// `complete_join` đòi máy `Active`, `complete_join` đòi
/// thiết bị chính của chủ) + limiter phát
/// hành (chỉ `issue_invite` qua admission) + limiter đọc
/// fence (chỉ `generation` qua admission, bucket riêng),
/// trần tuổi scope là cấu hình server (doc module).
pub struct InviteEndpoint<'a> {
    store: &'a InMemoryDevStore,
    bundle_store: &'a DeviceRegistryBundleStore,
    issue_limiter: &'a InviteIssueRateLimiter,
    generation_limiter: &'a InviteGenerationRateLimiter,
    max_scope_age_secs: u64,
}

impl fmt::Debug for InviteEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteEndpoint(..)")
    }
}

impl<'a> InviteEndpoint<'a> {
    /// Dựng endpoint với bundle thiết bị + limiter phát hành
    /// lời mời + limiter đọc fence mượn tường minh (cấm
    /// `Default`/`Option` bundle store/limiter: không có
    /// đường sáu thao tác không đối chiếu thiết bị presenter,
    /// không đường `issue_invite`/`generation` không gác) và
    /// trần tuổi scope (giây) do cấu hình server chốt; không
    /// `Default`, không hằng trong module. Hai limiter là hai
    /// bucket riêng, cấm truyền cùng một instance qua hai
    /// kiểu khác nhau (kiểu đã phân biệt) và cấm chung
    /// bucket/hằng giữa đọc fence với phát hành.
    /// `bundle_store` và `store`
    /// phải dùng chung một sổ phiên duy nhất (doc module).
    #[must_use]
    pub const fn new(
        store: &'a InMemoryDevStore,
        bundle_store: &'a DeviceRegistryBundleStore,
        issue_limiter: &'a InviteIssueRateLimiter,
        generation_limiter: &'a InviteGenerationRateLimiter,
        max_scope_age_secs: u64,
    ) -> Self {
        Self {
            store,
            bundle_store,
            issue_limiter,
            generation_limiter,
            max_scope_age_secs,
        }
    }

    /// Hai cổng trước admission/probe/store, thứ tự cố định:
    /// scope tươi theo `server_now`, rồi chủ bundle bằng tài
    /// khoản scope. Mọi lệch là lỗi generic duy nhất, không
    /// chạm bundle/kho dev, không đốt quota.
    fn gate(
        &self,
        scope: &AuthenticatedScope,
        space: &ServerResolvedInviteSpace,
        server_now: UnixSeconds,
    ) -> Result<(), InviteEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| InviteEndpointError)?;
        if space.owner_account_id != scope.account_id() {
            return Err(InviteEndpointError);
        }
        Ok(())
    }

    /// Probe thiết bị presenter scope là máy `Active` hiện
    /// tại (trust ∈ {`TrustedPrimary`, `TrustedSecondary`},
    /// không đòi primary) phía bundle cho năm thao tác ngoài
    /// `complete_join`: derivation đầy đủ, mọi lỗi bundle
    /// (vắng/corrupt/grandfather/`Revoked`/`Unknown`/
    /// `Untrusted`/poison) trả `Err(())` để caller gộp
    /// generic của thao tác đó, cấm pass-through mã bundle.
    /// Caller bắt buộc bind tên guard và giữ qua đúng một lần
    /// gọi kho dev rồi mới drop (cấm `let _ =`); thứ tự khóa
    /// `bundles` → dev `inner` → sổ phiên (doc module).
    fn probe_active_presenter(
        &self,
        scope: &AuthenticatedScope,
        server_now: UnixSeconds,
    ) -> Result<PresenterDeviceProbe<'_>, ()> {
        self.bundle_store
            .probe_active_presenter_device(scope.account_id(), scope.device_id(), server_now)
            .map_err(|_| ())
    }

    /// Fence hiện tại của ô lời mời trong bundle, cho giao
    /// thức CAS phát hành của chính chủ. Thứ tự cố định: scope
    /// tươi → chủ bundle bằng scope (lệch không đốt quota/
    /// không probe) → admission rate-limit đọc fence đúng một
    /// lần trên trục account-chủ suy từ `scope.account_id()`
    /// (bucket riêng 60/giờ, khóa limiter nhả trước khóa
    /// bundle/store; tiêu hao không hoàn kể cả probe/store từ
    /// chối — presenter `Revoked`/bundle hỏng đốt đúng một
    /// mốc, residual doc module — thành công không reset,
    /// không bypass exact-retry, cấm polling fence quá
    /// 60/giờ, doc
    /// [`crate::invite_generation_rate_limiter`]) → probe
    /// presenter `Active` (không đòi primary; chối generic,
    /// kho dev không chạm) → đúng một lần gọi store trong lúc
    /// giữ guard probe. Bundle tiêu hao theo giá trị kể cả
    /// khi bị từ chối; không tự refresh/retry.
    ///
    /// # Errors
    /// [`InviteEndpointError`] generic duy nhất cho mọi nguyên
    /// nhân, gồm chạm trần đọc fence (doc module).
    pub fn generation(
        &self,
        scope: &AuthenticatedScope,
        space: ServerResolvedInviteSpace,
        server_now: UnixSeconds,
    ) -> Result<u64, InviteEndpointError> {
        self.gate(scope, &space, server_now)?;
        self.generation_limiter
            .admit_invite_generation(scope.account_id(), server_now)?;
        // Probe presenter Active sau admission: probe chối
        // generic, kho dev không chạm, fence nguyên, quota
        // admission đã đốt (residual doc module). Guard giữ
        // qua lần gọi kho duy nhất.
        let presenter_probe = self
            .probe_active_presenter(scope, server_now)
            .map_err(|()| InviteEndpointError)?;
        let generation = self
            .store
            .invite_slot_generation(scope, space.space_id, server_now)
            .map_err(|_| InviteEndpointError)?;
        drop(presenter_probe);
        Ok(generation)
    }

    /// Phát hành lời mời mới trong ô của bundle bằng CAS trên
    /// `expected_generation`; lời mời cũ còn hiệu lực tự bị
    /// supersede. Thứ tự cố định: scope tươi → chủ bundle
    /// bằng scope (lệch không đốt quota/không probe) →
    /// admission rate-limit đúng một lần trên trục account-chủ
    /// suy từ `scope.account_id()` (khóa limiter nhả trước
    /// khóa bundle/store; tiêu hao không hoàn kể cả probe/
    /// store từ chối — presenter `Revoked`/bundle hỏng đốt
    /// đúng một mốc, residual doc module — thành công không
    /// reset, không bypass exact-retry, cấm retry mù, doc
    /// [`crate::invite_issue_rate_limiter`]) → probe presenter
    /// `Active` (không đòi primary; chối generic, không
    /// mint/supersede, kho dev không chạm) → `InviteId` do
    /// endpoint mint → đúng một lần gọi store trong lúc giữ
    /// guard probe.
    /// `created_at = now = server_now` duy nhất, không
    /// auto-retry/refresh fence. Bundle tiêu hao theo giá trị
    /// kể cả khi bị từ chối.
    ///
    /// # Errors
    /// [`InviteEndpointError`] generic duy nhất cho mọi nguyên
    /// nhân, gồm chạm trần phát hành (doc module).
    pub fn issue_invite(
        &self,
        scope: &AuthenticatedScope,
        space: ServerResolvedInviteSpace,
        expected_generation: u64,
        server_now: UnixSeconds,
    ) -> Result<InviteIssueOutcome, InviteEndpointError> {
        self.gate(scope, &space, server_now)?;
        self.issue_limiter
            .admit_invite_issue(scope.account_id(), server_now)?;
        // Probe presenter Active sau admission, trước mint:
        // probe chối generic, kho dev không chạm, không
        // supersede/mint, quota admission đã đốt (residual
        // doc module). Guard giữ qua lần gọi kho duy nhất.
        let presenter_probe = self
            .probe_active_presenter(scope, server_now)
            .map_err(|()| InviteEndpointError)?;
        let invite_id = InviteId::new();
        let (generation, superseded_invite_id) = self
            .store
            .issue_invite(
                scope,
                space.space_id,
                expected_generation,
                invite_id,
                server_now,
                space.deadline_mode,
                space.context,
                server_now,
            )
            .map_err(|_| InviteEndpointError)?;
        drop(presenter_probe);
        Ok(InviteIssueOutcome {
            invite_id,
            generation,
            superseded_invite_id,
        })
    }

    /// Tiêu hao lời mời exact trong assertion cho người nhận là
    /// tài khoản của `scope`, không `expected_generation`: hàng
    /// rào đồng thời là chính `invite_id` đã bind, nên assertion
    /// của lời mời đã bị supersede không ăn được lời mời mới.
    /// Thứ tự cổng cố định: (1) scope tươi theo `server_now`
    /// trước mọi lần gọi store; (2) người nhận trong assertion
    /// bằng `scope.account_id()`, lệch là
    /// [`InviteConsumeEndpointError::Invalid`] **không chạm
    /// bundle lẫn kho dev**; (3) probe máy người
    /// nhận/presenter `Active` (không đòi primary, không kiểm
    /// máy chủ; chối là `Invalid` không bao giờ
    /// `JoinLimitReached`, kho dev không chạm, lời mời không
    /// bị ăn); (4) đúng **một** lần gọi store bound trong lúc
    /// giữ guard probe (kho kiểm phiên presenter, ô, poison,
    /// binding aggregate, exact-id, rồi domain — thứ tự ở doc
    /// kho). Assertion tiêu hao theo
    /// giá trị trên mọi đường kể cả bị từ chối; cấm auto-retry.
    /// Chỉ lỗi domain `JoinLimitReached` được phân biệt thành
    /// [`InviteConsumeEndpointError::JoinLimitReached`], mọi
    /// nguyên nhân còn lại (kể cả chạm trần kèm hết hạn/context
    /// đầy/chủ tự join/phiên chết/recipient lệch/presenter
    /// `Revoked`/bundle hỏng, vốn bị chặn trước kiểm
    /// eligibility) đều là `Invalid` generic. Exact-retry
    /// `Retry` chỉ ack khi presenter hiện tại vẫn `Active`
    /// (residual mất ack doc module). Ở
    /// fence `u64::MAX` với exact-id khớp, kho `checked_add`
    /// trước domain nên cả chạm trần lẫn exact-retry đều
    /// poison ô + `Invalid`, không `Retry`/phân biệt chạm trần;
    /// exact-id lệch ở fence `MAX` là `Invalid` không poison.
    ///
    /// # Errors
    /// [`InviteConsumeEndpointError::Invalid`] generic cho mọi
    /// nguyên nhân trừ chạm trần join, hoặc
    /// [`InviteConsumeEndpointError::JoinLimitReached`] khi
    /// domain chạm kiểm eligibility và người nhận chạm trần
    /// (doc module).
    pub fn consume_invite(
        &self,
        scope: &AuthenticatedScope,
        assertion: ServerResolvedInviteConsumeAssertion,
        server_now: UnixSeconds,
    ) -> Result<InviteConsumeOutcome, InviteConsumeEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| InviteConsumeEndpointError::Invalid)?;
        if assertion.recipient_account_id != scope.account_id() {
            return Err(InviteConsumeEndpointError::Invalid);
        }
        // Probe máy người nhận/presenter Active (không kiểm
        // máy chủ): probe chối là `Invalid`, không bao giờ
        // `JoinLimitReached`, kho dev không chạm, lời mời
        // không bị ăn. Guard giữ qua lần gọi bound duy nhất.
        let presenter_probe = self
            .probe_active_presenter(scope, server_now)
            .map_err(|()| InviteConsumeEndpointError::Invalid)?;
        let result = match self.store.consume_invite_bound(
            scope,
            assertion.space_id,
            assertion.invite_id,
            assertion.attempt,
            assertion.eligibility,
            assertion.context,
            server_now,
        ) {
            Ok((generation, outcome)) => Ok(InviteConsumeOutcome {
                generation,
                outcome,
            }),
            Err(StoreError::Invite(InviteError::JoinLimitReached)) => {
                Err(InviteConsumeEndpointError::JoinLimitReached)
            }
            Err(_) => Err(InviteConsumeEndpointError::Invalid),
        };
        drop(presenter_probe);
        result
    }

    /// Hủy lời mời exact trong assertion, chủ là tài khoản của
    /// `scope`, không `expected_generation`: hàng rào đồng thời
    /// là chính `invite_id` đã bind, nên assertion của lời mời
    /// đã bị supersede không hủy được lời mời mới và
    /// idempotent-retry exact trả `AlreadyCancelled` chỉ khi
    /// presenter hiện tại vẫn `Active`. Thứ tự cổng cố định:
    /// (1) scope tươi theo `server_now` trước mọi lần gọi
    /// store; (2) chủ trong assertion bằng
    /// `scope.account_id()`, lệch là lỗi generic **không chạm
    /// bundle lẫn kho dev**; (3) probe presenter `Active`
    /// fail-closed kể cả bundle hỏng (cấm fail-open; chối
    /// generic, kho dev không chạm, lời mời nguyên trạng);
    /// (4) đúng **một** lần gọi store bound trong lúc giữ
    /// guard probe (kho kiểm phiên presenter, ô, poison,
    /// binding aggregate, exact-id, rồi domain — thứ tự ở doc
    /// kho). Assertion tiêu hao theo
    /// giá trị trên mọi đường kể cả bị từ chối; cấm auto-retry.
    /// Fence chỉ tăng khi `Cancelled`; ở fence `u64::MAX` với
    /// exact-id khớp, kho `checked_add` trước domain nên ô
    /// poison + generic kể cả kết cục lẽ ra `Already*`,
    /// exact-id lệch ở fence `MAX` là generic không poison.
    /// `Ok` không đồng nghĩa đã hủy: caller phải match kết cục
    /// domain (doc [`InviteCancelOutcome`]).
    ///
    /// # Errors
    /// [`InviteEndpointError`] generic duy nhất cho mọi nguyên
    /// nhân (doc module).
    pub fn cancel_invite(
        &self,
        scope: &AuthenticatedScope,
        assertion: ServerResolvedInviteCancelAssertion,
        server_now: UnixSeconds,
    ) -> Result<InviteCancelOutcome, InviteEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| InviteEndpointError)?;
        if assertion.owner_account_id != scope.account_id() {
            return Err(InviteEndpointError);
        }
        // Probe presenter Active fail-closed kể cả bundle
        // hỏng (cấm fail-open cho hủy): probe chối generic,
        // kho dev không chạm, lời mời nguyên trạng. Guard giữ
        // qua lần gọi bound duy nhất.
        let presenter_probe = self
            .probe_active_presenter(scope, server_now)
            .map_err(|()| InviteEndpointError)?;
        let (generation, outcome) = self
            .store
            .cancel_invite_bound(scope, assertion.space_id, assertion.invite_id, server_now)
            .map_err(|_| InviteEndpointError)?;
        drop(presenter_probe);
        Ok(InviteCancelOutcome {
            generation,
            outcome,
        })
    }

    /// Chủ từ chối lần thử tham gia đang chờ exact trong
    /// assertion, chủ là tài khoản của `scope`, không
    /// `expected_generation` và không tham số kết cục/người
    /// ghi: kết cục ghi vào hard-code `Rejected` bởi chủ trong
    /// kho, nên không có đường ghi
    /// `Accepted`/`VerificationFailed`/`Pending` hay người ghi
    /// hệ thống qua endpoint này. Hàng rào đồng thời là chính
    /// bộ bind exact space/invite/người nhận/attempt, nên
    /// assertion của lần thử đã bị phát hành lại thay khỏi vị
    /// trí hiện tại không từ chối được lần thử mới. Thứ tự
    /// cổng cố định: (1) scope tươi theo `server_now` duy nhất
    /// trước mọi lần gọi store; (2) chủ trong assertion bằng
    /// `scope.account_id()`, lệch là lỗi generic **không chạm
    /// bundle lẫn kho dev**; (3) probe presenter `Active`
    /// fail-closed kể cả bundle hỏng (cấm fail-open; chối
    /// generic, kho dev không chạm, lần thử nguyên trạng);
    /// (4) đúng **một** lần gọi store bound trong lúc giữ
    /// guard probe (kho kiểm phiên presenter, ô, poison,
    /// binding aggregate, exact-id, chủ ô, phân loại trạng
    /// thái, rồi domain chỉ ở nhánh `Pending` exact — thứ tự
    /// ở doc kho). Không qua admission rate-limit nào và
    /// không đốt/hoàn quota phát hành/đọc; không đòi primary
    /// (presenter `Active` bất kỳ của chủ qua được, residual
    /// doc module).
    /// Assertion tiêu hao theo giá trị trên mọi đường kể cả bị
    /// từ chối; cấm auto-retry. Fence chỉ tăng khi ghi thật
    /// `Recorded`; exact-retry đã `Rejected` (assertion tươi,
    /// cùng lời mời/người nhận/attempt) trả `AlreadyRejected`
    /// kèm fence hiện tại chỉ khi presenter hiện tại vẫn
    /// `Active`, kể cả ở fence `u64::MAX` (kho phân
    /// loại trước `checked_add`, không poison), còn `Pending`
    /// exact ở fence `MAX` thì poison ô + generic, domain
    /// không được gọi. Từ chối chạy được sau hạn lời mời khi
    /// lần thử đã tiêu hao đang chờ, trước hạn pending 72h. `Ok` không đồng nghĩa đã
    /// thông báo cho người nhận: caller phải match kết cục
    /// (doc [`InviteRejectJoinOutcome`]).
    ///
    /// # Errors
    /// [`InviteEndpointError`] generic duy nhất cho mọi nguyên
    /// nhân (doc module).
    pub fn reject_join(
        &self,
        scope: &AuthenticatedScope,
        assertion: ServerResolvedInviteRejectJoinAssertion,
        server_now: UnixSeconds,
    ) -> Result<InviteRejectJoinOutcome, InviteEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| InviteEndpointError)?;
        if assertion.owner_account_id != scope.account_id() {
            return Err(InviteEndpointError);
        }
        // Probe presenter Active fail-closed kể cả bundle
        // hỏng (cấm fail-open cho từ chối): probe chối
        // generic, kho dev không chạm, lần thử nguyên trạng.
        // Guard giữ qua lần gọi bound duy nhất.
        let presenter_probe = self
            .probe_active_presenter(scope, server_now)
            .map_err(|()| InviteEndpointError)?;
        let (generation, outcome) = self
            .store
            .reject_join_bound(
                scope,
                assertion.space_id,
                assertion.invite_id,
                assertion.recipient_account_id,
                assertion.attempt,
                server_now,
            )
            .map_err(|_| InviteEndpointError)?;
        drop(presenter_probe);
        Ok(InviteRejectJoinOutcome {
            generation,
            outcome,
        })
    }
    /// Chủ hoàn tất tham gia cho ứng viên của lần thử đang chờ
    /// exact trong assertion, chủ là tài khoản của `scope`,
    /// không `expected_generation` và không tham số
    /// eligibility/kết cục/người ghi: composite kho thực thi
    /// nguyên tử membership + ghi `Accepted` bởi chủ + composite
    /// vòng đời + audit (quan sát tham gia + append entry
    /// `MemberJoined` actor ứng viên) + ghi bốn bản ghi journal
    /// hiệu ứng tham gia fake trong kho (không
    /// enqueue/dispatch notification, không trả hiệu ứng/audit
    /// sequence ra outcome) + đồng bộ mốc tham gia của cấu
    /// hình + ghi sổ
    /// ứng viên trong một critical section (thứ tự/pre-validate/
    /// poison ở doc kho), eligibility suy trong khóa từ số
    /// space ứng viên đang là thành viên hiện tại theo trần
    /// free, chính sách membership CTO nội bộ. Thứ tự cổng cố
    /// định: (1) scope tươi theo `server_now` duy nhất trước
    /// mọi lần gọi store; (2) claim khớp nhau trước store —
    /// chủ assertion bằng `scope.account_id()`, actor/thiết bị/
    /// space của snapshot khớp scope/assertion, và mọi trục
    /// khẳng định cấp khóa (space/chủ/thiết bị chủ/ứng viên/
    /// lời mời/attempt/epoch/`policy_version`) khớp
    /// assertion/snapshot/thiết bị scope — lệch là lỗi generic
    /// **không chạm bundle lẫn kho dev**; (3) probe bundle đòi
    /// thiết bị scope là `TrustedPrimary` hiện tại của chủ
    /// (derivation đầy đủ từ đầu sổ đã lưu; vắng/corrupt/
    /// grandfather/secondary/`Revoked`/unknown đều generic
    /// `invite.invalid`, kho dev không chạm, `Pending` nguyên,
    /// sửa bundle retry cùng intent được; không đối chiếu
    /// thiết bị ứng viên) — probe trước phân loại exact-retry
    /// nên `AlreadyJoined` chỉ ack khi hiện tại vẫn `Active` +
    /// primary, đổi trạng thái sau join là generic mất ack
    /// (residual doc module); (4) đúng **một** lần gọi kho dev
    /// composite trong lúc giữ guard probe (bind tên, drop sau
    /// outcome; thứ tự khóa `bundles` → dev `inner` → sổ
    /// phiên) (kho kiểm phiên chủ, bundle/bất biến chéo,
    /// claim đối chiếu vòng đời lưu, exact invite, sổ ứng
    /// viên, pre-validate đuôi, rồi domain — thứ tự ở doc
    /// kho). Pre-validate đường join mới gồm deadline cấu
    /// hình tại mốc join: `expiry_deadline(Some(server_now))`
    /// phải tính được và không `Some(deadline <= server_now)`
    /// ở mọi cấu hình có expiry (đếm từ lúc tạo đã tới deadline
    /// gồm đúng biên là generic nguyên trạng, `Pending` giữ
    /// nguyên; đếm từ lúc tham gia/không expiry vẫn qua;
    /// exact-retry miễn trừ, `AlreadyJoined` sau deadline vẫn
    /// ack) — đúng tại mốc `server_now` đã lấy mẫu, residual
    /// lấy mẫu/đồng hồ lùi ở doc module. Không qua admission
    /// rate-limit nào và không đốt/hoàn quota phát hành/đọc.
    /// Assertion + khẳng định cấp
    /// khóa tiêu hao theo giá trị trên mọi đường kể cả bị từ
    /// chối; endpoint/store cấm mint
    /// `operation_id`/alias/`lifecycle_operation_id`/
    /// fingerprint mỗi lần gọi và cấm tự mint khẳng định cấp
    /// khóa (resolver mint ổn định theo intent + xác minh khóa
    /// thật phía server, residual doc module). Fence chỉ tăng
    /// +1 khi `Joined` thật; exact-retry (assertion/khẳng định
    /// tươi, cùng trục intent, snapshot hàng rào hiện tại
    /// `policy_version` +1) trả `AlreadyJoined` kèm fence hiện
    /// tại kể cả ở fence `u64::MAX`, còn tham gia mới ở fence
    /// `MAX` là generic không partial. Mọi nguyên nhân từ chối
    /// — kể cả ứng viên chạm trần suất — gộp một
    /// [`InviteEndpointError`] `invite.invalid`, không phân
    /// biệt trần cho chủ, không mã/variant/`retry_after` riêng.
    ///
    /// # Errors
    /// [`InviteEndpointError`] generic duy nhất cho mọi nguyên
    /// nhân (doc module).
    pub fn complete_join(
        &self,
        scope: &AuthenticatedScope,
        assertion: ServerResolvedCompleteJoinAssertion,
        key_assertion: VerifiedMemberKeyProvisionAssertion,
        grant: Option<&SensitiveActionGrant>,
        server_now: UnixSeconds,
    ) -> Result<InviteCompleteJoinOutcome, InviteEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| InviteEndpointError)?;
        let expected = assertion.expected;
        let grant = grant.ok_or(InviteEndpointError)?;
        let claim_matches = assertion.owner_account_id == scope.account_id()
            && expected.space_id == assertion.space_id
            && expected.actor == scope.account_id()
            && expected.device_id == scope.device_id()
            && expected.expected_owner == assertion.owner_account_id
            && key_assertion.space_id() == assertion.space_id
            && key_assertion.owner() == assertion.owner_account_id
            && key_assertion.owner_device_id() == scope.device_id()
            && key_assertion.candidate() == assertion.candidate_account_id
            && key_assertion.invite_id() == assertion.invite_id
            && key_assertion.join_attempt_id() == assertion.attempt
            && key_assertion.epoch() == expected.epoch
            && key_assertion.policy_version() == expected.policy_version;
        if !claim_matches {
            return Err(InviteEndpointError);
        }
        // Probe primary phía bundle sau claim khớp, trước kho
        // dev: mọi lỗi bundle gộp generic, kho dev không chạm.
        // Guard bind tên giữ qua composite (cấm `let _ =` thả
        // ngay), drop sau outcome; thứ tự khóa bundles -> dev
        // inner -> sessions (doc module).
        let primary_probe = self
            .bundle_store
            .probe_owner_primary_device(scope.account_id(), scope.device_id(), server_now)
            .map_err(|_| InviteEndpointError)?;
        // Preserve the sealed binding even when the candidate cannot be
        // resolved. The store classifies the grant under its locks before
        // denying missing/invalid candidate facts; the public error stays generic.
        let authority =
            primary_probe.resolve_join_candidate(assertion.candidate_account_id, server_now);
        let (generation, outcome) = self
            .store
            .complete_join_bound(
                scope,
                assertion.space_id,
                assertion.invite_id,
                assertion.candidate_account_id,
                assertion.attempt,
                assertion.alias,
                &authority,
                expected,
                assertion.lifecycle_operation_id,
                assertion.ledger_fingerprint,
                key_assertion,
                grant,
                assertion.expected_grant_binding,
                server_now,
            )
            .map_err(|_| InviteEndpointError)?;
        drop(primary_probe);
        Ok(InviteCompleteJoinOutcome {
            generation,
            outcome,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_scope::{AuthSessionId, VerifiedSpaceOwnershipAssertion};
    use crate::device_registry_bundle::{
        DeviceEntryRow, DeviceRegistryBundle, DeviceRegistryBundleStore,
        DeviceRegistryBundleStoreLimits, DeviceRegistryHeadRow, DeviceStatusRow,
        EnrollmentMethodRow, LastOperationKindRow, LastOperationRow, PendingBeginRefRow,
        PendingSlotRow, PendingStatusRow, ReauthMethodRow,
    };
    use crate::in_memory_dev_store::{
        DevStoreLimits, JoinEffectKind, StoreError, fake_space_config_for_test,
    };
    use crate::session_registry::SessionLedger;
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{
        AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
        VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion,
    };
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::SensitiveOperationId;
    use duovault_domain::ids::{
        AccountCreationOperationId, EmailIdentityId, VaultBackupOperationId,
    };
    use duovault_domain::ids::{
        DeviceId, DeviceOperationId, JoinAttemptId, LifecycleOperationId, MembershipOperationId,
        PendingDeviceEnrollmentId, WatermarkAliasId,
    };
    use duovault_domain::invite::{
        ConsumeOutcome, INVITE_TTL_SECS, InviteError, InviteState, JoinEligibility, JoinOutcome,
        JoinOutcomeRecorder, SpaceInviteSlot,
    };
    use duovault_domain::lease::{
        AccessMode, AccountState, CoOnlineRequirement, DeviceState, MembershipState, PolicyVersion,
    };
    use duovault_domain::lifecycle::LifecycleSnapshot;
    use duovault_domain::lifecycle::{DeleteMode, ExpiryBehavior, LifecycleEventKind};
    use duovault_domain::membership::MembershipRecordedOutcome;
    use duovault_domain::membership::VerifiedMemberKeyProvisionAssertion;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, MembershipOperationKind, OperationFamily,
        OperationIntentFingerprint, OperationKind, OperationLookupOutcome,
        OperationRecordedOutcome, OperationTarget,
    };
    use duovault_domain::permission::{DeviceContext, MemberPermissions};
    use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
    use duovault_domain::sensitive_action::AccountRestriction;
    use duovault_domain::sensitive_action::{
        DeviceTrustState, ReauthenticationMethod, RestrictionInitiator, SensitiveAction,
        SensitiveActionContext, SensitiveActionPolicy, SensitiveGrantBinding,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
    };
    use duovault_domain::space::{Epoch, Role};
    use duovault_domain::space_audit_log::{
        SpaceAuditActor, SpaceAuditKind, SpaceAuditLogPolicy, SpaceAuditSource,
    };
    use duovault_domain::space_config::{ExpiryStart, SpaceConfig, SpaceExpiry};
    use duovault_domain::status::SpaceStatus;
    use duovault_domain::vault_backup::VaultBackupPolicy;
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const MAX_AGE: u64 = 3_600;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset_secs)
    }

    fn new_session() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
    }

    struct Fx {
        owner: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        space: SpaceId,
    }

    fn fx() -> Fx {
        Fx {
            owner: AccountId::new(),
            device: DeviceId::new(),
            session: new_session(),
            space: SpaceId::new(),
        }
    }

    /// Kho dev + bundle thiết bị dùng chung một sổ phiên duy
    /// nhất (clone cùng handle), đúng wiring production fake:
    /// probe primary `complete_join` và kiểm phiên kho dev
    /// nhìn cùng một sổ.
    fn stores() -> (InMemoryDevStore, DeviceRegistryBundleStore, SessionLedger) {
        let sessions = SessionLedger::new(64).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let bundle_store = new_bundle_store(sessions.clone(), grant_ledger.clone());
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(32, 32, 32).unwrap(),
            sessions.clone(),
            grant_ledger,
        );
        (store, bundle_store, sessions)
    }

    fn new_bundle_store(
        sessions: SessionLedger,
        grant_ledger: crate::atomic_grant::AtomicGrantLedger,
    ) -> DeviceRegistryBundleStore {
        DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 32,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            sessions,
            grant_ledger,
        )
        .unwrap()
    }

    /// Genesis phía bundle với `primary` là thiết bị chính
    /// `Active` (fixture đóng vai tài khoản đã tạo phía
    /// server); không tự register phiên nào.
    fn genesis_bundle(
        bundle_store: &DeviceRegistryBundleStore,
        account: AccountId,
        primary: DeviceId,
    ) {
        let operation = AccountCreationOperationId::new();
        let email = EmailIdentityId::new();
        let request = AccountCreationRequest {
            operation_id: operation,
            account_id: account,
            email_identity: email,
            device_id: primary,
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
        };
        let otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
            account,
            operation,
            email,
            at(-60),
            at(240),
        );
        let vault = VerifiedVaultGenesisAssertion::from_server_verification(
            account,
            operation,
            primary,
            RecoverySetup::File,
            at(-60),
            at(240),
        );
        assert_eq!(
            bundle_store
                .create_genesis_registry(request, otp, vault)
                .unwrap()
                .generation(),
            1
        );
    }

    fn device_entry(
        account: AccountId,
        device: DeviceId,
        enrolled_offset: i64,
        revoked_offset: Option<i64>,
    ) -> DeviceEntryRow {
        DeviceEntryRow {
            account_id: account,
            device_id: device,
            status: if revoked_offset.is_some() {
                DeviceStatusRow::Revoked
            } else {
                DeviceStatusRow::Active
            },
            enrolled_at: at(enrolled_offset),
            revoked_at: revoked_offset.map(at),
        }
    }

    fn sorted_device_entries(mut entries: Vec<DeviceEntryRow>) -> Vec<DeviceEntryRow> {
        entries.sort_by_key(|entry| entry.device_id);
        entries
    }

    fn consumed_pending_slot(candidate: DeviceId) -> PendingSlotRow {
        PendingSlotRow {
            pending_id: Some(PendingDeviceEnrollmentId::new()),
            candidate_device_id: Some(candidate),
            fingerprint_digest: Some([7; 32]),
            platform_digest: Some([9; 32]),
            digest_version: Some(1),
            status: Some(PendingStatusRow::Consumed),
            created_at: Some(at(100)),
            expires_at: Some(at(1_000)),
            terminal_at: Some(at(200)),
            cancelled_by_device_id: None,
        }
    }

    fn begin_ref(account: AccountId, pending_id: PendingDeviceEnrollmentId) -> PendingBeginRefRow {
        PendingBeginRefRow {
            account_id: account,
            pending_id,
            begun_at: at(100),
            resulting_generation: 2,
        }
    }

    /// Bundle hai máy `Active`: `primary` chính, `secondary`
    /// phụ enroll ở at(100), generation 2 (hình legacy hai máy
    /// của fixture bundle).
    fn two_active_bundle(
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
    ) -> DeviceRegistryBundle {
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
            entries: sorted_device_entries(vec![
                device_entry(account, primary, 0, None),
                device_entry(account, secondary, 100, None),
            ]),
            refs: Vec::new(),
        }
    }

    /// Bundle generation 4: begin at(100), enroll `secondary`
    /// at(200), revoke `revoked` at(300) bởi máy còn lại;
    /// `primary` vẫn là head kể cả khi chính nó bị revoke.
    fn revoked_device_bundle(
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
        revoked: DeviceId,
    ) -> DeviceRegistryBundle {
        let slot = consumed_pending_slot(secondary);
        let pending_id = slot.pending_id.unwrap();
        let actor = if revoked == primary {
            secondary
        } else {
            primary
        };
        DeviceRegistryBundle {
            head: DeviceRegistryHeadRow {
                account_id: account,
                primary_device_id: primary,
                generation: 4,
                created_at: at(0),
                last_event_at: at(300),
                last_operation: LastOperationRow {
                    id: Some(DeviceOperationId::new()),
                    kind: Some(LastOperationKindRow::Revoke),
                    recorded_at: Some(at(300)),
                    resulting_primary_device_id: Some(primary),
                    target_device_id: Some(revoked),
                    actor_device_id: Some(actor),
                    reauth_method: Some(ReauthMethodRow::VaultPassword),
                    was_primary: Some(revoked == primary),
                    ..LastOperationRow::empty()
                },
                pending_slot: slot,
            },
            entries: sorted_device_entries(vec![
                device_entry(account, primary, 0, (revoked == primary).then_some(300)),
                device_entry(
                    account,
                    secondary,
                    200,
                    (revoked == secondary).then_some(300),
                ),
            ]),
            refs: vec![begin_ref(account, pending_id)],
        }
    }

    /// Bundle grandfather enroll: slot consumed + begin ref
    /// nhưng last-op enroll thiếu trục pending (hình fixture
    /// bundle): derivation fail-closed unsupported.
    fn grandfather_bundle(
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
    ) -> DeviceRegistryBundle {
        let slot = consumed_pending_slot(secondary);
        let pending_id = slot.pending_id.unwrap();
        DeviceRegistryBundle {
            head: DeviceRegistryHeadRow {
                account_id: account,
                primary_device_id: primary,
                generation: 3,
                created_at: at(0),
                last_event_at: at(200),
                last_operation: LastOperationRow {
                    id: Some(DeviceOperationId::new()),
                    kind: Some(LastOperationKindRow::Enroll),
                    recorded_at: Some(at(200)),
                    resulting_primary_device_id: Some(primary),
                    target_device_id: Some(secondary),
                    actor_device_id: Some(primary),
                    enrollment_method: Some(EnrollmentMethodRow::TrustedDeviceApproval),
                    ..LastOperationRow::empty()
                },
                pending_slot: slot,
            },
            entries: sorted_device_entries(vec![
                device_entry(account, primary, 0, None),
                device_entry(account, secondary, 200, None),
            ]),
            refs: vec![begin_ref(account, pending_id)],
        }
    }

    fn seed_bundle(bundle_store: &DeviceRegistryBundleStore, bundle: DeviceRegistryBundle) {
        bundle_store.seed_bundle_for_test(bundle).unwrap();
    }

    fn scope_at(f: &Fx, verified_offset: i64) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            f.owner,
            f.device,
            f.session,
            at(verified_offset),
        )
    }

    fn scope_with(
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        verified_offset: i64,
    ) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(account, device, session, at(verified_offset))
    }

    /// Genesis sổ + register phiên cửa sổ rộng bao cả hạn 72h
    /// (fixture đóng vai tài khoản đã tạo + login phía server).
    fn ensure_presenter(
        store: &InMemoryDevStore,
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
    ) {
        ensure_presenter_with_policy(store, account, device, session, 10);
    }

    fn ensure_presenter_with_policy(
        store: &InMemoryDevStore,
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        max_tracked_entries: u64,
    ) {
        let scope = scope_with(account, device, session, 0);
        store
            .insert_account_operation_ledger_genesis(
                &scope,
                AccountOperationLedgerPolicy {
                    max_tracked_entries,
                },
                Uuid::new_v4(),
                OperationIntentFingerprint::from_bytes([0x11; 32]),
                at(0),
            )
            .unwrap();
        store
            .register_session(account, device, session, at(-1_000), at(1_000_000))
            .unwrap();
    }

    fn insert_slot(store: &InMemoryDevStore, f: &Fx, space: SpaceId) {
        insert_slot_with_config(store, f, space, fake_space_config_for_test());
    }

    fn insert_slot_with_config(
        store: &InMemoryDevStore,
        f: &Fx,
        space: SpaceId,
        config: SpaceConfig,
    ) {
        assert_eq!(
            store
                .insert_space_slot(
                    &scope_at(f, 0),
                    VerifiedSpaceOwnershipAssertion::from_server_verification(space, f.owner),
                    config,
                    DeleteMode::Recovery24h,
                    at(0)
                )
                .unwrap(),
            0
        );
    }

    /// Cấu hình giả cùng quyền thành viên với seed mặc định,
    /// trục truy cập/thời hạn tường minh cho test expiry lag.
    fn space_config_with_expiry(
        access_mode: AccessMode,
        expiry: Option<(i64, ExpiryStart, ExpiryBehavior)>,
    ) -> SpaceConfig {
        SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: false,
            },
            access_mode,
            expiry.map(|(duration_secs, start, behavior)| {
                SpaceExpiry::new(duration_secs, start, behavior).unwrap()
            }),
            true,
            true,
            duovault_domain::space_config::UnknownDevicePolicy::Block,
        )
        .unwrap()
    }

    fn setup(store: &InMemoryDevStore, bundle_store: &DeviceRegistryBundleStore, f: &Fx) {
        genesis_bundle(bundle_store, f.owner, f.device);
        ensure_presenter(store, f.owner, f.device, f.session);
        insert_slot(store, f, f.space);
    }

    fn invitable() -> SpaceJoinContext {
        SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        }
    }

    fn bundle(f: &Fx) -> ServerResolvedInviteSpace {
        bundle_for(f.space, f.owner, invitable(), InviteDeadlineMode::FromJoin)
    }

    fn bundle_for(
        space: SpaceId,
        owner: AccountId,
        context: SpaceJoinContext,
        deadline_mode: InviteDeadlineMode,
    ) -> ServerResolvedInviteSpace {
        ServerResolvedInviteSpace::from_server_resolved_space(space, owner, context, deadline_mode)
    }

    fn limiter() -> InviteIssueRateLimiter {
        limiter_with_keys(4096)
    }

    fn limiter_with_keys(max_account_keys: usize) -> InviteIssueRateLimiter {
        InviteIssueRateLimiter::new(
            crate::invite_issue_rate_limiter::InviteIssueRateLimiterLimits::new(max_account_keys)
                .unwrap(),
        )
    }

    fn gen_limiter() -> InviteGenerationRateLimiter {
        gen_limiter_with_keys(4096)
    }

    fn gen_limiter_with_keys(max_account_keys: usize) -> InviteGenerationRateLimiter {
        InviteGenerationRateLimiter::new(
            crate::invite_generation_rate_limiter::InviteGenerationRateLimiterLimits::new(
                max_account_keys,
            )
            .unwrap(),
        )
    }

    fn assert_generic(error: InviteEndpointError) {
        assert_eq!(error, InviteEndpointError);
        assert_eq!(error.public_code(), "invite.invalid");
        assert_eq!(error.public_code(), duovault_contracts::INVITE_INVALID);
        assert_ne!(
            error.public_code(),
            duovault_contracts::INVITE_JOIN_LIMIT_REACHED
        );
        assert_eq!(format!("{error:?}"), "InviteEndpointError");
        assert_eq!(format!("{error:#?}"), "InviteEndpointError");
        assert_eq!(error.to_string(), "invite invalid");
        assert!(std::error::Error::source(&error).is_none());
    }

    /// Tiêu hao trực tiếp qua wrapper CAS `cfg(test)` của kho:
    /// chỉ để chứng minh `created_at` của lời mời endpoint phát
    /// hành và lời mời gốc còn sống (đường endpoint bind exact
    /// invite có test riêng ở dưới).
    fn consume_via_store(
        store: &InMemoryDevStore,
        recipient: &Fx,
        space: SpaceId,
        expected_generation: u64,
        now_offset: i64,
    ) -> Result<(u64, ConsumeOutcome), StoreError> {
        store.consume_invite(
            &scope_at(recipient, 0),
            space,
            expected_generation,
            JoinAttemptId::new(),
            JoinEligibility::Eligible,
            invitable(),
            at(now_offset),
        )
    }

    fn full_context() -> SpaceJoinContext {
        SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 2,
        }
    }

    fn assertion_for(
        space: SpaceId,
        invite_id: InviteId,
        recipient: AccountId,
        attempt: JoinAttemptId,
        eligibility: JoinEligibility,
        context: SpaceJoinContext,
    ) -> ServerResolvedInviteConsumeAssertion {
        ServerResolvedInviteConsumeAssertion::from_server_resolved_invite_consume(
            space,
            invite_id,
            recipient,
            attempt,
            eligibility,
            context,
        )
    }

    /// Assertion eligible/context mời được cho người nhận `r`.
    fn assertion(
        space: SpaceId,
        invite_id: InviteId,
        recipient: &Fx,
        attempt: JoinAttemptId,
    ) -> ServerResolvedInviteConsumeAssertion {
        assertion_for(
            space,
            invite_id,
            recipient.owner,
            attempt,
            JoinEligibility::Eligible,
            invitable(),
        )
    }

    fn cancel_assertion(
        space: SpaceId,
        invite_id: InviteId,
        owner: AccountId,
    ) -> ServerResolvedInviteCancelAssertion {
        ServerResolvedInviteCancelAssertion::from_server_resolved_invite_cancel(
            space, invite_id, owner,
        )
    }

    fn reject_assertion(
        space: SpaceId,
        invite_id: InviteId,
        owner: AccountId,
        recipient: AccountId,
        attempt: JoinAttemptId,
    ) -> ServerResolvedInviteRejectJoinAssertion {
        ServerResolvedInviteRejectJoinAssertion::from_server_resolved_invite_reject_join(
            space, invite_id, owner, recipient, attempt,
        )
    }

    /// Phát hành ở `at(100)` rồi tiêu hao ở `at(200)` tại ô
    /// `space` của chủ `f`: fence 1 → 2, lần thử `Pending`.
    /// Trả (invite_id, attempt) của lần thử đang chờ.
    fn pending_join(
        endpoint: &InviteEndpoint<'_>,
        f: &Fx,
        space: SpaceId,
        r: &Fx,
    ) -> (InviteId, JoinAttemptId) {
        let issued = endpoint
            .issue_invite(
                &scope_at(f, 0),
                bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                0,
                at(100),
            )
            .unwrap();
        let attempt = JoinAttemptId::new();
        let consumed = endpoint
            .consume_invite(
                &scope_at(r, 0),
                assertion(space, issued.invite_id(), r, attempt),
                at(200),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 2);
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
        (issued.invite_id(), attempt)
    }

    fn recipient(store: &InMemoryDevStore, bundle_store: &DeviceRegistryBundleStore) -> Fx {
        let recipient = fx();
        genesis_bundle(bundle_store, recipient.owner, recipient.device);
        ensure_presenter(store, recipient.owner, recipient.device, recipient.session);
        recipient
    }

    /// Trục intent ổn định của một lần hoàn tất tham gia do
    /// resolver fixture mint một lần và trình lại nguyên vẹn ở
    /// exact-retry (endpoint/store cấm mint mỗi lần gọi).
    #[derive(Clone, Copy)]
    struct JoinIntent {
        operation_id: MembershipOperationId,
        lifecycle_operation_id: LifecycleOperationId,
        alias: WatermarkAliasId,
        fingerprint: OperationIntentFingerprint,
    }

    fn join_intent(fingerprint_byte: u8) -> JoinIntent {
        JoinIntent {
            operation_id: MembershipOperationId::new(),
            lifecycle_operation_id: LifecycleOperationId::new(),
            alias: WatermarkAliasId::new(),
            fingerprint: OperationIntentFingerprint::from_bytes([fingerprint_byte; 32]),
        }
    }

    /// Ảnh chụp vòng đời phía chủ trên thiết bị chính, hàng rào
    /// tường minh; quyền thành viên khớp cấu hình giả của seed.
    fn owner_snapshot(
        f: &Fx,
        space: SpaceId,
        expected_member: Option<AccountId>,
        epoch: u32,
        policy_version: u64,
    ) -> LifecycleSnapshot {
        LifecycleSnapshot {
            space_id: space,
            actor: f.owner,
            device_id: f.device,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: false,
            },
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: f.owner,
            expected_member,
            epoch: Epoch::from_raw(epoch).unwrap(),
            policy_version: PolicyVersion::new(policy_version),
            restriction: AccountRestriction::None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_assertion(
        space: SpaceId,
        invite_id: InviteId,
        owner: AccountId,
        candidate: AccountId,
        attempt: JoinAttemptId,
        intent: JoinIntent,
        snapshot: LifecycleSnapshot,
    ) -> ServerResolvedCompleteJoinAssertion {
        ServerResolvedCompleteJoinAssertion::from_server_resolved_complete_join(
            space,
            invite_id,
            owner,
            candidate,
            attempt,
            intent.alias,
            JoinExpectedBinding {
                space_id: snapshot.space_id,
                actor: snapshot.actor,
                device_id: snapshot.device_id,
                expected_owner: snapshot.expected_owner,
                expected_member: snapshot.expected_member,
                epoch: snapshot.epoch,
                policy_version: snapshot.policy_version,
            },
            intent.lifecycle_operation_id,
            intent.fingerprint,
            ServerExpectedGrantBinding::from_server_computation(join_binding()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn key_assertion(
        space: SpaceId,
        owner: &Fx,
        candidate: AccountId,
        invite_id: InviteId,
        attempt: JoinAttemptId,
        snapshot: LifecycleSnapshot,
        operation_id: MembershipOperationId,
        observed_offset: i64,
        valid_offset: i64,
    ) -> VerifiedMemberKeyProvisionAssertion {
        VerifiedMemberKeyProvisionAssertion::from_server_verification(
            space,
            owner.owner,
            owner.device,
            candidate,
            invite_id,
            attempt,
            snapshot.epoch,
            snapshot.policy_version,
            operation_id,
            at(observed_offset),
            at(valid_offset),
        )
    }

    fn join_binding() -> SensitiveGrantBinding {
        SensitiveGrantBinding {
            param_digest: [1; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        }
    }

    trait CompleteJoinFixture {
        fn complete_join_fixture(
            &self,
            scope: &AuthenticatedScope,
            assertion: ServerResolvedCompleteJoinAssertion,
            key: VerifiedMemberKeyProvisionAssertion,
            now: UnixSeconds,
        ) -> Result<InviteCompleteJoinOutcome, InviteEndpointError>;
    }

    impl CompleteJoinFixture for InviteEndpoint<'_> {
        fn complete_join_fixture(
            &self,
            scope: &AuthenticatedScope,
            assertion: ServerResolvedCompleteJoinAssertion,
            key: VerifiedMemberKeyProvisionAssertion,
            now: UnixSeconds,
        ) -> Result<InviteCompleteJoinOutcome, InviteEndpointError> {
            let action = SensitiveAction::ConfirmMember {
                space: assertion.space_id,
                member: assertion.candidate_account_id,
            };
            let grant = authorize_sensitive_action(
                SensitiveActionContext {
                    account_id: scope.account_id(),
                    account_state: AccountState::Active,
                    device_id: Some(scope.device_id()),
                    device_trust: DeviceTrustState::TrustedPrimary,
                    session_authentication: SessionAuthentication::TrustedDevice,
                    restriction: AccountRestriction::None,
                },
                action,
                Some(
                    VerifiedReauthentication::from_server_verification_with_binding_and_session(
                        scope.account_id(),
                        Some(scope.device_id()),
                        SensitiveOperationId::from_uuid(key.operation_id().as_uuid()).unwrap(),
                        action,
                        ReauthenticationMethod::VaultPassword,
                        UnixSeconds::new(now.get().saturating_sub(10)),
                        UnixSeconds::new(now.get().saturating_add(290)),
                        join_binding(),
                        scope.session_id().session_binding(),
                    ),
                ),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 300,
                },
                now,
            )
            .map_err(|_| InviteEndpointError)?;
            // Every legacy denial fixture with a valid grant must leave that
            // operation's consumption record unchanged (including quota races
            // with a different operation). Do not compare unrelated records.
            let grants = self.store.grant_ledger_for_test();
            let record = || {
                grants.export_snapshot().unwrap().0.into_iter().find(|r| {
                    r.account_id == grant.account_id() && r.operation_id == grant.operation_id()
                })
            };
            let before = record();
            let result = self.complete_join(scope, assertion, key, Some(&grant), now);
            if result.is_err() {
                assert_eq!(record(), before, "valid grant changed on join denial");
            }
            result
        }
    }

    /// Gọi complete_join với assertion/khẳng định tươi khớp mọi
    /// trục, cửa sổ khóa `[now-10, now+290)`.
    #[allow(clippy::too_many_arguments)]
    fn try_complete(
        endpoint: &InviteEndpoint<'_>,
        owner: &Fx,
        space: SpaceId,
        invite_id: InviteId,
        candidate: AccountId,
        attempt: JoinAttemptId,
        intent: JoinIntent,
        snapshot: LifecycleSnapshot,
        now_offset: i64,
    ) -> Result<InviteCompleteJoinOutcome, InviteEndpointError> {
        try_complete_with_scope_verified_offset(
            endpoint, owner, space, invite_id, candidate, attempt, intent, snapshot, now_offset, 0,
        )
    }

    /// Như [`try_complete`] nhưng scope chủ tươi tại
    /// `now - 10`, cho lần hoàn tất lag dài vượt `MAX_AGE` kể
    /// từ mốc scope fixture `at(0)`.
    #[allow(clippy::too_many_arguments)]
    fn try_complete_with_fresh_scope(
        endpoint: &InviteEndpoint<'_>,
        owner: &Fx,
        space: SpaceId,
        invite_id: InviteId,
        candidate: AccountId,
        attempt: JoinAttemptId,
        intent: JoinIntent,
        snapshot: LifecycleSnapshot,
        now_offset: i64,
    ) -> Result<InviteCompleteJoinOutcome, InviteEndpointError> {
        try_complete_with_scope_verified_offset(
            endpoint,
            owner,
            space,
            invite_id,
            candidate,
            attempt,
            intent,
            snapshot,
            now_offset,
            now_offset - 10,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn try_complete_with_scope_verified_offset(
        endpoint: &InviteEndpoint<'_>,
        owner: &Fx,
        space: SpaceId,
        invite_id: InviteId,
        candidate: AccountId,
        attempt: JoinAttemptId,
        intent: JoinIntent,
        snapshot: LifecycleSnapshot,
        now_offset: i64,
        scope_verified_offset: i64,
    ) -> Result<InviteCompleteJoinOutcome, InviteEndpointError> {
        endpoint.complete_join_fixture(
            &scope_at(owner, scope_verified_offset),
            complete_assertion(
                space,
                invite_id,
                owner.owner,
                candidate,
                attempt,
                intent,
                snapshot,
            ),
            key_assertion(
                space,
                owner,
                candidate,
                invite_id,
                attempt,
                snapshot,
                intent.operation_id,
                now_offset - 10,
                now_offset + 290,
            ),
            at(now_offset),
        )
    }

    /// Seed slot + phát hành + tiêu hao Pending tại `space`
    /// (chủ/người nhận đã ensure presenter trước).
    fn pending_space(
        store: &InMemoryDevStore,
        endpoint: &InviteEndpoint<'_>,
        owner: &Fx,
        recipient_fx: &Fx,
        space: SpaceId,
    ) -> (InviteId, JoinAttemptId) {
        insert_slot(store, owner, space);
        pending_join(endpoint, owner, space, recipient_fx)
    }

    /// Như [`pending_space`] nhưng seed bundle với trần audit
    /// genesis nhỏ tường minh (pin audit đầy qua genesis thật,
    /// không tamper lấp entry).
    fn pending_space_with_audit_policy(
        store: &InMemoryDevStore,
        endpoint: &InviteEndpoint<'_>,
        owner: &Fx,
        recipient_fx: &Fx,
        space: SpaceId,
        max_tracked_entries: u64,
    ) -> (InviteId, JoinAttemptId) {
        assert_eq!(
            store
                .insert_space_slot_with_audit_policy_for_test(
                    &scope_at(owner, 0),
                    VerifiedSpaceOwnershipAssertion::from_server_verification(space, owner.owner),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    SpaceAuditLogPolicy {
                        max_tracked_entries,
                    },
                    at(0),
                )
                .unwrap(),
            0
        );
        pending_join(endpoint, owner, space, recipient_fx)
    }

    /// Hoàn tất một space Pending ở `at(300)` và assert Joined
    /// fence 3; trả intent đã dùng cho exact-retry.
    fn join_pending_space(
        endpoint: &InviteEndpoint<'_>,
        owner: &Fx,
        recipient_fx: &Fx,
        space: SpaceId,
        invite_id: InviteId,
        attempt: JoinAttemptId,
        fingerprint_byte: u8,
    ) -> JoinIntent {
        let intent = join_intent(fingerprint_byte);
        let outcome = try_complete(
            endpoint,
            owner,
            space,
            invite_id,
            recipient_fx.owner,
            attempt,
            intent,
            owner_snapshot(owner, space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(outcome.generation(), 3);
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        intent
    }

    /// Poison một space qua tamper cấu hình + lần take kế tiếp
    /// (cancel chạm take trước exact-id/domain, không đốt quota
    /// issue/generation): generic một mã, bundle không còn đọc
    /// được, tombstone trích từ bundle tại thời điểm poison.
    fn poison_space_via_config_tamper(
        store: &InMemoryDevStore,
        endpoint: &InviteEndpoint<'_>,
        owner: &Fx,
        space: SpaceId,
        invite_id: InviteId,
    ) {
        store.tamper_config_owner_for_test(space);
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(owner, 0),
                    cancel_assertion(space, invite_id, owner.owner),
                    at(400),
                )
                .unwrap_err(),
        );
        assert_eq!(store.inspect_space_bundle_for_test(space, at(400)), None);
    }

    fn assert_consume_invalid(error: InviteConsumeEndpointError) {
        assert_eq!(error, InviteConsumeEndpointError::Invalid);
        assert_eq!(error.public_code(), "invite.invalid");
        assert_eq!(error.public_code(), duovault_contracts::INVITE_INVALID);
        assert_ne!(
            error.public_code(),
            duovault_contracts::INVITE_JOIN_LIMIT_REACHED
        );
        assert_eq!(format!("{error:?}"), "InviteConsumeEndpointError::Invalid");
        assert_eq!(format!("{error:#?}"), "InviteConsumeEndpointError::Invalid");
        assert_eq!(error.to_string(), "invite invalid");
        assert!(std::error::Error::source(&error).is_none());
    }

    fn assert_join_limit(error: InviteConsumeEndpointError) {
        assert_eq!(error, InviteConsumeEndpointError::JoinLimitReached);
        assert_eq!(error.public_code(), "invite.join_limit_reached");
        assert_eq!(
            error.public_code(),
            duovault_contracts::INVITE_JOIN_LIMIT_REACHED
        );
        assert_ne!(error.public_code(), duovault_contracts::INVITE_INVALID);
        assert_eq!(
            format!("{error:?}"),
            "InviteConsumeEndpointError::JoinLimitReached"
        );
        assert_eq!(
            format!("{error:#?}"),
            "InviteConsumeEndpointError::JoinLimitReached"
        );
        assert_eq!(error.to_string(), "invite join limit reached");
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn generation_issue_supersede_fence_and_ids() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(10))
                .unwrap(),
            0
        );
        let first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        assert_eq!(first.generation(), 1);
        assert_eq!(first.superseded_invite_id(), None);

        let second = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
            .unwrap();
        assert_eq!(second.generation(), 2);
        assert_eq!(second.superseded_invite_id(), Some(first.invite_id()));
        assert_ne!(second.invite_id(), first.invite_id());
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            2
        );

        // Debug che toàn bộ: không ID/mốc nào rò ra.
        for rendered in [
            format!("{:?}", bundle(&f)),
            format!("{first:?}"),
            format!("{second:#?}"),
            format!("{endpoint:?}"),
        ] {
            for identifier in [
                f.space.to_string(),
                f.owner.to_string(),
                first.invite_id().to_string(),
                second.invite_id().to_string(),
            ] {
                assert!(
                    !rendered.contains(&identifier),
                    "{rendered} lộ {identifier}"
                );
            }
        }
        assert_eq!(format!("{:?}", bundle(&f)), "ServerResolvedInviteSpace(..)");
        assert_eq!(format!("{first:?}"), "InviteIssueOutcome(..)");
        assert_eq!(format!("{endpoint:?}"), "InviteEndpoint(..)");
    }

    #[test]
    fn stale_and_bundle_mismatch_generic_no_touch() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        assert_eq!(first.generation(), 1);

        // Đúng biên tuổi == trần qua; vượt trần và verified_at
        // tương lai đều generic, fence không đổi.
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(MAX_AGE as i64))
                .unwrap(),
            1
        );
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(MAX_AGE as i64 + 1))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 500), bundle(&f), at(400))
                .unwrap_err(),
        );

        // Bundle chủ khác scope: generic cả hai op, không chạm
        // store (fence giữ nguyên, lời mời gốc chưa bị thay).
        let other_owner = AccountId::new();
        assert_generic(
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        other_owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    1,
                    at(200),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        other_owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            1
        );

        // Lời mời gốc còn tiêu hao được: các lần bị chặn trên
        // không supersede nó.
        let recipient = fx();
        ensure_presenter(&store, recipient.owner, recipient.device, recipient.session);
        let (fence, outcome) = consume_via_store(&store, &recipient, f.space, 1, 300).unwrap();
        assert_eq!((fence, outcome), (2, ConsumeOutcome::Consumed));
    }

    #[test]
    fn all_causes_one_generic_code_fence_unchanged() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let _outcome = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();

        // Ô không tồn tại (bundle khai đúng chủ, space lạ).
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        SpaceId::new(),
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );
        // CAS lệch.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 99, at(200))
                .unwrap_err(),
        );
        // Space không mời được (đã đủ hai người).
        assert_generic(
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        f.owner,
                        SpaceJoinContext {
                            status: SpaceStatus::DraftOrInvited,
                            participant_count: 2,
                        },
                        InviteDeadlineMode::FromJoin,
                    ),
                    1,
                    at(200),
                )
                .unwrap_err(),
        );
        // FromCreation deadline đã qua tại server_now.
        assert_generic(
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromCreation {
                            space_deadline: at(200),
                        },
                    ),
                    1,
                    at(200),
                )
                .unwrap_err(),
        );
        // Presenter chưa genesis/chưa register.
        let ghost = fx();
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&ghost, 0),
                    bundle_for(
                        ghost.space,
                        ghost.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );

        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            1
        );
    }

    #[test]
    fn created_at_equals_server_now_ttl_and_from_creation() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued_at = 1_000_i64;

        // FromJoin: còn tiêu hao ở server_now + 72h - 1.
        let _outcome = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(issued_at))
            .unwrap();
        let recipient = fx();
        ensure_presenter(&store, recipient.owner, recipient.device, recipient.session);
        let (_, outcome) = consume_via_store(
            &store,
            &recipient,
            f.space,
            1,
            issued_at + INVITE_TTL_SECS - 1,
        )
        .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);

        // FromJoin ô thứ hai: đúng server_now + 72h đã hết hạn
        // (created_at neo đúng server_now, không sớm/muộn hơn).
        let space_b = SpaceId::new();
        insert_slot(&store, &f, space_b);
        let _outcome = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(space_b, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                0,
                at(issued_at),
            )
            .unwrap();
        let recipient_b = fx();
        ensure_presenter(
            &store,
            recipient_b.owner,
            recipient_b.device,
            recipient_b.session,
        );
        assert_eq!(
            consume_via_store(
                &store,
                &recipient_b,
                space_b,
                1,
                issued_at + INVITE_TTL_SECS
            )
            .unwrap_err(),
            StoreError::Invite(InviteError::Expired)
        );

        // FromCreation deadline sớm hơn 72h: tiêu hao được ở
        // deadline - 1, hết hạn đúng deadline.
        for (consume_offset, should_consume) in [(3_599, true), (3_600, false)] {
            let space = SpaceId::new();
            insert_slot(&store, &f, space);
            let _outcome = endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(
                        space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromCreation {
                            space_deadline: at(issued_at + 3_600),
                        },
                    ),
                    0,
                    at(issued_at),
                )
                .unwrap();
            let recipient = fx();
            ensure_presenter(&store, recipient.owner, recipient.device, recipient.session);
            let result =
                consume_via_store(&store, &recipient, space, 1, issued_at + consume_offset);
            if should_consume {
                assert_eq!(result.unwrap().1, ConsumeOutcome::Consumed);
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    StoreError::Invite(InviteError::Expired)
                );
            }
        }
    }

    #[test]
    fn cas_stale_and_clock_backwards_generic_original_survives() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(1_000))
            .unwrap();

        // CAS stale: không auto-retry/refresh, fence giữ nguyên.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(1_100))
                .unwrap_err(),
        );
        // Đồng hồ lùi trước created_at hiện tại: StaleInvite
        // domain gộp generic, không supersede.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 900), bundle(&f), 1, at(900))
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(1_100))
                .unwrap(),
            1
        );

        // Phát hành lại đúng cùng mốc created_at: không stale,
        // supersede lời mời gốc.
        let second = endpoint
            .issue_invite(&scope_at(&f, 1_000), bundle(&f), 1, at(1_000))
            .unwrap();
        assert_eq!(second.generation(), 2);
        assert_eq!(second.superseded_invite_id(), Some(first.invite_id()));
    }

    #[test]
    fn session_revoked_expired_wrong_device_and_generation_wrong_owner() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let _outcome = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();

        // Generation lệch chủ cả hai chiều: bundle khai chủ
        // khác scope, và scope tài khoản khác trình bundle của
        // chủ thật (tài khoản kia có phiên sống riêng).
        let other = fx();
        ensure_presenter(&store, other.owner, other.device, other.session);
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        other.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&other, 0), bundle(&f), at(200))
                .unwrap_err(),
        );

        // Sai thiết bị trình diện (cùng session_id).
        let wrong_device = scope_with(f.owner, DeviceId::new(), f.session, 0);
        assert_generic(
            endpoint
                .generation(&wrong_device, bundle(&f), at(200))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&wrong_device, bundle(&f), 1, at(200))
                .unwrap_err(),
        );

        // Phiên hết hạn: scope còn tươi nhưng bản ghi phiên đã
        // qua expires_at tại server_now.
        let short_session = new_session();
        store
            .register_session(f.owner, f.device, short_session, at(0), at(500))
            .unwrap();
        let expired_scope = scope_with(f.owner, f.device, short_session, 400);
        assert_generic(
            endpoint
                .generation(&expired_scope, bundle(&f), at(600))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&expired_scope, bundle(&f), 1, at(600))
                .unwrap_err(),
        );

        // Phiên bị thu hồi: cả hai op generic; phiên mới cùng
        // tài khoản/thiết bị đọc lại fence chứng minh không
        // lần nào trên chạm trạng thái.
        store.revoke_session(f.owner, f.session).unwrap();
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
                .unwrap_err(),
        );
        let fresh_session = new_session();
        store
            .register_session(f.owner, f.device, fresh_session, at(0), at(1_000_000))
            .unwrap();
        let fresh_scope = scope_with(f.owner, f.device, fresh_session, 200);
        assert_eq!(
            endpoint
                .generation(&fresh_scope, bundle(&f), at(200))
                .unwrap(),
            1
        );
    }

    #[test]
    fn slot_owner_differs_from_scope_issue_generic_generation_oracle_residual() {
        // Trục khác bundle-lệch-scope đã test ở trên: bundle khai
        // chủ ĐÚNG scope (cổng endpoint qua) nhưng chủ ô thật
        // trong kho là người khác — bundle mint sai space của
        // người khác. Scope tươi, phiên sống, CAS đúng fence,
        // context mời được: trục duy nhất sai là chủ ô.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let _first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();

        let other = fx();
        genesis_bundle(&bundle_store, other.owner, other.device);
        ensure_presenter(&store, other.owner, other.device, other.session);
        let mis_minted = |endpoint_space: SpaceId| {
            bundle_for(
                endpoint_space,
                other.owner,
                invitable(),
                InviteDeadlineMode::FromJoin,
            )
        };

        // Residual oracle đã ghi ở doc module, pin tường minh:
        // kho không đối chiếu chủ ô khi đọc fence nên bundle
        // mint sai vẫn đọc được fence ô người khác; chỉ kỷ luật
        // mint chặn. Đổi hành vi này phải chủ đích + sửa doc.
        assert_eq!(
            endpoint
                .generation(&scope_at(&other, 0), mis_minted(f.space), at(200))
                .unwrap(),
            1
        );

        // Phát hành thì domain từ chối actor không phải chủ ô:
        // generic duy nhất, fence giữ nguyên, lời mời gốc chưa
        // bị supersede (còn tiêu hao được ở dưới).
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&other, 0), mis_minted(f.space), 1, at(200))
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            1
        );
        let recipient = fx();
        ensure_presenter(&store, recipient.owner, recipient.device, recipient.session);
        let (fence, outcome) = consume_via_store(&store, &recipient, f.space, 1, 300).unwrap();
        assert_eq!((fence, outcome), (2, ConsumeOutcome::Consumed));
    }

    #[test]
    fn poisoned_invite_slot_generic_both_ops_no_recovery_other_slot_ok() {
        // Poison chính ô lời mời (khác poison sổ phiên ở test
        // dưới): Active(None) ngoài critical section, lần
        // issue kế tiếp take phải poison ô vĩnh viễn.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let _first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let other_space = SpaceId::new();
        insert_slot(&store, &f, other_space);

        store.set_invite_slot_active_none_for_test(f.space);
        // Issue đúng CAS: generic, và ô nay đã poison.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
                .unwrap_err(),
        );
        // Cả hai op generic sau poison, không hồi phục.
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(300))
                .unwrap_err(),
        );

        // Poison theo ô, không toàn kho: ô khác của cùng chủ
        // vẫn đọc fence + phát hành bình thường qua endpoint.
        assert_eq!(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        other_space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin
                    ),
                    at(300),
                )
                .unwrap(),
            0
        );
        let outcome = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    other_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 1);
    }

    #[test]
    fn poisoned_session_ledger_generic() {
        let sessions = SessionLedger::new(16).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let bundle_store = new_bundle_store(sessions.clone(), grant_ledger.clone());
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(32, 32, 32).unwrap(),
            sessions.clone(),
            grant_ledger,
        );
        let f = fx();
        setup(&store, &bundle_store, &f);
        assert!(
            std::thread::spawn(move || {
                let _guard = sessions.lock().unwrap();
                panic!("poison session ledger for test");
            })
            .join()
            .is_err()
        );
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(100))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
                .unwrap_err(),
        );
    }

    #[test]
    fn consume_success_fence_retry_diff_attempt_already_used_debug_redacted() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let r = recipient(&store, &bundle_store);
        let attempt = JoinAttemptId::new();

        let pending = assertion(f.space, issued.invite_id(), &r, attempt);
        assert_eq!(
            format!("{pending:?}"),
            "ServerResolvedInviteConsumeAssertion(..)"
        );
        assert_eq!(
            format!("{pending:#?}"),
            "ServerResolvedInviteConsumeAssertion(..)"
        );
        let outcome = endpoint
            .consume_invite(&scope_at(&r, 0), pending, at(300))
            .unwrap();
        assert_eq!(outcome.generation(), 2);
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
        assert_eq!(format!("{outcome:?}"), "InviteConsumeOutcome(..)");
        assert_eq!(format!("{outcome:#?}"), "InviteConsumeOutcome(..)");
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            2
        );

        // Exact-retry cùng tài khoản + cùng attempt: Retry kết
        // cục hiện tại, fence giữ nguyên.
        let retry = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, attempt),
                at(400),
            )
            .unwrap();
        assert_eq!(retry.generation(), 2);
        assert_eq!(
            retry.outcome(),
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Pending
            }
        );

        // Khác attempt sau consume và người khác dùng lại đều
        // generic Invalid, fence giữ nguyên.
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(f.space, issued.invite_id(), &r, JoinAttemptId::new()),
                    at(400),
                )
                .unwrap_err(),
        );
        let other = recipient(&store, &bundle_store);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&other, 0),
                    assertion(f.space, issued.invite_id(), &other, JoinAttemptId::new()),
                    at(400),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(400))
                .unwrap(),
            2
        );

        // Debug che toàn bộ: không ID nào rò ra ở
        // assertion/outcome/error.
        let rendered = [
            format!("{:?}", assertion(f.space, issued.invite_id(), &r, attempt)),
            format!("{outcome:?}"),
            format!("{:?}", InviteConsumeEndpointError::Invalid),
            format!("{:?}", InviteConsumeEndpointError::JoinLimitReached),
            InviteConsumeEndpointError::Invalid.to_string(),
            InviteConsumeEndpointError::JoinLimitReached.to_string(),
        ];
        for text in rendered {
            for identifier in [
                f.space.to_string(),
                f.owner.to_string(),
                r.owner.to_string(),
                issued.invite_id().to_string(),
            ] {
                assert!(!text.contains(&identifier), "{text} lộ {identifier}");
            }
        }
    }

    #[test]
    fn superseded_assertion_does_not_eat_new_invite_then_correct_consumes() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let second = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
            .unwrap();
        assert_eq!(second.superseded_invite_id(), Some(first.invite_id()));
        let r = recipient(&store, &bundle_store);
        let attempt = JoinAttemptId::new();

        // Assertion bind lời mời đã supersede: generic, không
        // ăn lời mời mới, fence giữ nguyên, không poison.
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(f.space, first.invite_id(), &r, attempt),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            2
        );

        // Assertion đúng exact-id mới, cùng attempt: tiêu hao
        // được, fence tăng đúng 1.
        let outcome = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, second.invite_id(), &r, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 3);
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
    }

    #[test]
    fn recipient_mismatch_stale_and_dead_session_generic_no_touch() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let r = recipient(&store, &bundle_store);
        let attempt = JoinAttemptId::new();

        // Recipient trong assertion lệch scope: generic, không
        // chạm store.
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        f.space,
                        issued.invite_id(),
                        AccountId::new(),
                        attempt,
                        JoinEligibility::Eligible,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        // Scope stale (vượt trần tuổi): generic trước store.
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(f.space, issued.invite_id(), &r, attempt),
                    at(MAX_AGE as i64 + 1),
                )
                .unwrap_err(),
        );
        // Phiên presenter đã thu hồi: generic từ kho.
        let dead = recipient(&store, &bundle_store);
        store.revoke_session(dead.owner, dead.session).unwrap();
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&dead, 0),
                    assertion(f.space, issued.invite_id(), &dead, JoinAttemptId::new()),
                    at(300),
                )
                .unwrap_err(),
        );

        // Không lần nào trên đổi trạng thái: fence giữ nguyên,
        // lời mời gốc còn tiêu hao được.
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            1
        );
        let outcome = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 2);
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
    }

    #[test]
    fn join_limit_distinct_no_consume_then_eligible_same_attempt() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let r = recipient(&store, &bundle_store);
        let attempt = JoinAttemptId::new();

        assert_join_limit(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        f.space,
                        issued.invite_id(),
                        r.owner,
                        attempt,
                        JoinEligibility::JoinLimitReached,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        // Không tiêu hao, fence giữ nguyên.
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            1
        );

        // Eligible lại cùng attempt: tiêu hao được.
        let outcome = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, attempt),
                at(400),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 2);
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
    }

    #[test]
    fn join_limit_with_earlier_causes_is_invalid_not_distinct() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let issue_in = |space: SpaceId| {
            insert_slot(&store, &f, space);
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    0,
                    at(100),
                )
                .unwrap()
        };
        let limit = JoinEligibility::JoinLimitReached;

        // Chạm trần + context đầy: Invalid (context xét trước
        // eligibility), lời mời không bị tiêu hao.
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        f.space,
                        issued.invite_id(),
                        r.owner,
                        JoinAttemptId::new(),
                        limit,
                        full_context(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );

        // Chạm trần + chủ tự join: Invalid, sau đó người nhận
        // eligible tiêu hao được.
        let space_b = SpaceId::new();
        let issued_b = issue_in(space_b);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&f, 0),
                    assertion_for(
                        space_b,
                        issued_b.invite_id(),
                        f.owner,
                        JoinAttemptId::new(),
                        limit,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        let outcome_b = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(space_b, issued_b.invite_id(), &r, JoinAttemptId::new()),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome_b.outcome(), ConsumeOutcome::Consumed);

        // Chạm trần + recipient lệch scope: Invalid không chạm
        // store, sau đó đúng recipient tiêu hao được.
        let space_c = SpaceId::new();
        let issued_c = issue_in(space_c);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        space_c,
                        issued_c.invite_id(),
                        AccountId::new(),
                        JoinAttemptId::new(),
                        limit,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        let outcome_c = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(space_c, issued_c.invite_id(), &r, JoinAttemptId::new()),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome_c.outcome(), ConsumeOutcome::Consumed);

        // Chạm trần + phiên chết: Invalid, sau đó phiên sống
        // tiêu hao được.
        let space_d = SpaceId::new();
        let issued_d = issue_in(space_d);
        let dead = recipient(&store, &bundle_store);
        store.revoke_session(dead.owner, dead.session).unwrap();
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&dead, 0),
                    assertion_for(
                        space_d,
                        issued_d.invite_id(),
                        dead.owner,
                        JoinAttemptId::new(),
                        limit,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        let outcome_d = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(space_d, issued_d.invite_id(), &r, JoinAttemptId::new()),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome_d.outcome(), ConsumeOutcome::Consumed);

        // Chạm trần + hết hạn: Invalid, fence giữ nguyên.
        let space_e = SpaceId::new();
        let issued_e = issue_in(space_e);
        let expiry = 100 + INVITE_TTL_SECS;
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, expiry - 10),
                    assertion_for(
                        space_e,
                        issued_e.invite_id(),
                        r.owner,
                        JoinAttemptId::new(),
                        limit,
                        invitable(),
                    ),
                    at(expiry),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(
                    &scope_at(&f, expiry - 10),
                    bundle_for(space_e, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(expiry),
                )
                .unwrap(),
            1
        );

        // Lời mời chính vẫn còn: eligible/context mời được tiêu
        // hao được sau lần chạm trần + context đầy ở trên.
        let outcome = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, JoinAttemptId::new()),
                at(400),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 2);
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
    }

    #[test]
    fn retry_same_attempt_after_expiry_context_full_and_limit_fence_held() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let r = recipient(&store, &bundle_store);
        let attempt = JoinAttemptId::new();
        let outcome = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 2);
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
        let retry_outcome = ConsumeOutcome::Retry {
            outcome: JoinOutcome::Pending,
        };

        // Retry cùng attempt khi context đã đầy.
        let retry = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion_for(
                    f.space,
                    issued.invite_id(),
                    r.owner,
                    attempt,
                    JoinEligibility::Eligible,
                    full_context(),
                ),
                at(400),
            )
            .unwrap();
        assert_eq!(retry.generation(), 2);
        assert_eq!(retry.outcome(), retry_outcome);

        // Retry cùng attempt khi chạm trần eligibility.
        let retry = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion_for(
                    f.space,
                    issued.invite_id(),
                    r.owner,
                    attempt,
                    JoinEligibility::JoinLimitReached,
                    invitable(),
                ),
                at(400),
            )
            .unwrap();
        assert_eq!(retry.generation(), 2);
        assert_eq!(retry.outcome(), retry_outcome);

        // Retry cùng attempt sau hạn lời mời.
        let expiry = 100 + INVITE_TTL_SECS;
        let retry = endpoint
            .consume_invite(
                &scope_at(&r, expiry - 10),
                assertion(f.space, issued.invite_id(), &r, attempt),
                at(expiry),
            )
            .unwrap();
        assert_eq!(retry.generation(), 2);
        assert_eq!(retry.outcome(), retry_outcome);
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, expiry - 10), bundle(&f), at(expiry))
                .unwrap(),
            2
        );
    }

    #[test]
    fn consume_generic_owner_context_expired_empty_and_wrong_space() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let issue_in = |space: SpaceId| {
            insert_slot(&store, &f, space);
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    0,
                    at(100),
                )
                .unwrap()
        };

        // Ô rỗng: exact-id bất kỳ đều lệch generic, không
        // poison — phát hành + tiêu hao đúng sau đó vẫn được.
        let empty = SpaceId::new();
        insert_slot(&store, &f, empty);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(empty, InviteId::new(), &r, JoinAttemptId::new()),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(empty, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(300),
                )
                .unwrap(),
            0
        );
        let issued_empty = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(empty, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                0,
                at(300),
            )
            .unwrap();
        let outcome_empty = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(empty, issued_empty.invite_id(), &r, JoinAttemptId::new()),
                at(400),
            )
            .unwrap();
        assert_eq!(outcome_empty.outcome(), ConsumeOutcome::Consumed);

        // Sai space: invite của ô A trình vào ô B generic, cả
        // hai lời mời còn nguyên.
        let space_a = SpaceId::new();
        let issued_a = issue_in(space_a);
        let space_b = SpaceId::new();
        let issued_b = issue_in(space_b);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(space_b, issued_a.invite_id(), &r, JoinAttemptId::new()),
                    at(300),
                )
                .unwrap_err(),
        );
        for (space, issued) in [(space_a, &issued_a), (space_b, &issued_b)] {
            let outcome = endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(space, issued.invite_id(), &r, JoinAttemptId::new()),
                    at(300),
                )
                .unwrap();
            assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
        }

        // Chủ tự join: generic, người nhận thật còn tiêu hao
        // được.
        let space_c = SpaceId::new();
        let issued_c = issue_in(space_c);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&f, 0),
                    assertion_for(
                        space_c,
                        issued_c.invite_id(),
                        f.owner,
                        JoinAttemptId::new(),
                        JoinEligibility::Eligible,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        let outcome_c = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(space_c, issued_c.invite_id(), &r, JoinAttemptId::new()),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome_c.outcome(), ConsumeOutcome::Consumed);

        // Context đầy: generic, cùng attempt với context mời
        // được sau đó tiêu hao được.
        let space_d = SpaceId::new();
        let issued_d = issue_in(space_d);
        let attempt_d = JoinAttemptId::new();
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        space_d,
                        issued_d.invite_id(),
                        r.owner,
                        attempt_d,
                        JoinEligibility::Eligible,
                        full_context(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        let outcome_d = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(space_d, issued_d.invite_id(), &r, attempt_d),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome_d.generation(), 2);
        assert_eq!(outcome_d.outcome(), ConsumeOutcome::Consumed);

        // Hết hạn: generic, fence giữ nguyên.
        let space_e = SpaceId::new();
        let issued_e = issue_in(space_e);
        let expiry = 100 + INVITE_TTL_SECS;
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, expiry - 10),
                    assertion(space_e, issued_e.invite_id(), &r, JoinAttemptId::new()),
                    at(expiry),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(
                    &scope_at(&f, expiry - 10),
                    bundle_for(space_e, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(expiry),
                )
                .unwrap(),
            1
        );
    }

    #[test]
    fn join_limit_bound_earlier_causes_invalid_not_distinct() {
        // Matrix oracle chạm trần ở đường bound: nguyên nhân đứng
        // trước kiểm eligibility (exact-id lệch/superseded, ô rỗng,
        // space chưa có ô, ô hỏng/poison, scope stale) kèm
        // JoinLimitReached đều generic Invalid, không phân biệt;
        // fence/lời mời gốc nguyên vẹn khi áp dụng được.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let limit = JoinEligibility::JoinLimitReached;
        let issue_in = |space: SpaceId| {
            insert_slot(&store, &f, space);
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    0,
                    at(100),
                )
                .unwrap()
        };

        // Exact-id đã supersede + chạm trần: Invalid, không ăn
        // lời mời mới, fence nguyên; lời mời mới còn tiêu hao được.
        let first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let second = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
            .unwrap();
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        f.space,
                        first.invite_id(),
                        r.owner,
                        JoinAttemptId::new(),
                        limit,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            2
        );
        let outcome = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, second.invite_id(), &r, JoinAttemptId::new()),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 3);
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);

        // Ô rỗng + chạm trần: Invalid, fence 0 nguyên, không
        // poison — phát hành + tiêu hao đúng sau đó vẫn được.
        let empty = SpaceId::new();
        insert_slot(&store, &f, empty);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        empty,
                        InviteId::new(),
                        r.owner,
                        JoinAttemptId::new(),
                        limit,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(empty, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(300),
                )
                .unwrap(),
            0
        );
        let issued_empty = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(empty, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                0,
                at(300),
            )
            .unwrap();
        let outcome_empty = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(empty, issued_empty.invite_id(), &r, JoinAttemptId::new()),
                at(400),
            )
            .unwrap();
        assert_eq!(outcome_empty.outcome(), ConsumeOutcome::Consumed);

        // Space chưa có ô + chạm trần: Invalid; không để lại trạng
        // thái ma — tạo ô + phát hành + tiêu hao sau đó bình thường.
        let missing = SpaceId::new();
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        missing,
                        InviteId::new(),
                        r.owner,
                        JoinAttemptId::new(),
                        limit,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        let issued_missing = issue_in(missing);
        let outcome_missing = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(
                    missing,
                    issued_missing.invite_id(),
                    &r,
                    JoinAttemptId::new(),
                ),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome_missing.outcome(), ConsumeOutcome::Consumed);

        // Ô hỏng Active(None) + chạm trần: take poison ô, vẫn
        // Invalid không phân biệt, không hồi phục. (Ô đã poison
        // sẵn + chạm trần: test
        // `consume_on_poisoned_slot_invalid_no_recovery_other_slot_consumes`
        // ngay dưới.)
        let space_d = SpaceId::new();
        let issued_d = issue_in(space_d);
        store.set_invite_slot_active_none_for_test(space_d);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        space_d,
                        issued_d.invite_id(),
                        r.owner,
                        JoinAttemptId::new(),
                        limit,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(space_d, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(space_d, issued_d.invite_id(), &r, JoinAttemptId::new()),
                    at(300),
                )
                .unwrap_err(),
        );

        // Scope stale + chạm trần: Invalid trước store, fence
        // nguyên, scope tươi sau đó tiêu hao được lời mời gốc.
        let space_e = SpaceId::new();
        let issued_e = issue_in(space_e);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        space_e,
                        issued_e.invite_id(),
                        r.owner,
                        JoinAttemptId::new(),
                        limit,
                        invitable(),
                    ),
                    at(MAX_AGE as i64 + 1),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(space_e, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(300),
                )
                .unwrap(),
            1
        );
        let outcome_e = endpoint
            .consume_invite(
                &scope_at(&r, 100),
                assertion(space_e, issued_e.invite_id(), &r, JoinAttemptId::new()),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome_e.generation(), 2);
        assert_eq!(outcome_e.outcome(), ConsumeOutcome::Consumed);
    }

    #[test]
    fn consume_on_poisoned_slot_invalid_no_recovery_other_slot_consumes() {
        // Consume (kể cả chạm trần) trên ô đã poison sẵn: generic
        // Invalid, không hồi phục; ô khác consume bình thường.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let other_space = SpaceId::new();
        insert_slot(&store, &f, other_space);
        let issued_other = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    other_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let r = recipient(&store, &bundle_store);

        // Poison ô chính trước (Active(None) + issue đúng CAS),
        // để consume chạm nhánh ô-đã-poison của đường bound.
        store.set_invite_slot_active_none_for_test(f.space);
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
                .unwrap_err(),
        );

        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion_for(
                        f.space,
                        issued.invite_id(),
                        r.owner,
                        JoinAttemptId::new(),
                        JoinEligibility::JoinLimitReached,
                        invitable(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(f.space, issued.invite_id(), &r, JoinAttemptId::new()),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap_err(),
        );

        // Poison theo ô: ô khác của cùng chủ consume bình thường.
        let outcome_other = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(
                    other_space,
                    issued_other.invite_id(),
                    &r,
                    JoinAttemptId::new(),
                ),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome_other.generation(), 2);
        assert_eq!(outcome_other.outcome(), ConsumeOutcome::Consumed);
    }
    #[test]
    fn cancel_happy_retry_fence_and_consume_after_generic() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();

        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(f.space, issued.invite_id(), f.owner),
                at(200),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 2);
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);

        // Idempotent-retry exact (assertion tươi): AlreadyCancelled,
        // fence không tăng thêm.
        let retry = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(f.space, issued.invite_id(), f.owner),
                at(300),
            )
            .unwrap();
        assert_eq!(retry.generation(), 2);
        assert_eq!(retry.outcome(), CancelOutcome::AlreadyCancelled);
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            2
        );

        // Lời mời đã hủy không tiêu hao được nữa.
        let r = recipient(&store, &bundle_store);
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(f.space, issued.invite_id(), &r, JoinAttemptId::new()),
                    at(400),
                )
                .unwrap_err(),
        );

        // Debug che: assertion/outcome không lộ ID.
        for rendered in [
            format!(
                "{:?}",
                cancel_assertion(f.space, issued.invite_id(), f.owner)
            ),
            format!("{cancelled:?}"),
            format!("{retry:#?}"),
        ] {
            for identifier in [
                f.space.to_string(),
                f.owner.to_string(),
                issued.invite_id().to_string(),
            ] {
                assert!(
                    !rendered.contains(&identifier),
                    "{rendered} lộ {identifier}"
                );
            }
        }
        assert_eq!(
            format!(
                "{:?}",
                cancel_assertion(f.space, issued.invite_id(), f.owner)
            ),
            "ServerResolvedInviteCancelAssertion(..)"
        );
        assert_eq!(format!("{cancelled:?}"), "InviteCancelOutcome(..)");
    }

    #[test]
    fn cancel_already_consumed_and_already_expired_boundary() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let r = recipient(&store, &bundle_store);
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, JoinAttemptId::new()),
                at(200),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 2);

        // Đã tiêu hao: Ok nhưng AlreadyConsumed, fence giữ nguyên —
        // không phải hủy thành công.
        let outcome = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(f.space, issued.invite_id(), f.owner),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 2);
        assert_eq!(outcome.outcome(), CancelOutcome::AlreadyConsumed);

        // Hết hạn đúng biên expires_at: AlreadyExpired, fence giữ.
        let other_space = SpaceId::new();
        insert_slot(&store, &f, other_space);
        let issued_other = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    other_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let expiry_offset = 100 + INVITE_TTL_SECS;
        let outcome = endpoint
            .cancel_invite(
                &scope_at(&f, expiry_offset - 10),
                cancel_assertion(other_space, issued_other.invite_id(), f.owner),
                at(expiry_offset),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 1);
        assert_eq!(outcome.outcome(), CancelOutcome::AlreadyExpired);
    }

    #[test]
    fn cancel_superseded_old_generic_new_invite_untouched() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let second = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
            .unwrap();
        assert_eq!(second.superseded_invite_id(), Some(first.invite_id()));

        // Hủy lời mời cũ đã supersede: generic exact-lệch, lời mời
        // mới không bị đụng (không cancel-current trần).
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(f.space, first.invite_id(), f.owner),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            2
        );
        let r = recipient(&store, &bundle_store);
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, second.invite_id(), &r, JoinAttemptId::new()),
                at(400),
            )
            .unwrap();
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
        assert_eq!(consumed.generation(), 3);
    }

    #[test]
    fn cancel_gates_no_touch_and_mint_wrong_owner_generic() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();

        // Scope stale: generic trước store.
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(f.space, issued.invite_id(), f.owner),
                    at(MAX_AGE as i64 + 1),
                )
                .unwrap_err(),
        );
        // Chủ trong assertion lệch scope: generic không chạm store.
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(f.space, issued.invite_id(), AccountId::new()),
                    at(200),
                )
                .unwrap_err(),
        );
        // Ô không tồn tại và ô rỗng: generic.
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(SpaceId::new(), issued.invite_id(), f.owner),
                    at(200),
                )
                .unwrap_err(),
        );
        let empty_space = SpaceId::new();
        insert_slot(&store, &f, empty_space);
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(empty_space, InviteId::new(), f.owner),
                    at(200),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            1
        );

        // Mint sai: kẻ khác khai chủ là chính mình, exact-id đúng
        // của nạn nhân — domain từ chối không phải chủ ô, generic,
        // lời mời nguyên vẹn.
        let attacker = recipient(&store, &bundle_store);
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&attacker, 0),
                    cancel_assertion(f.space, issued.invite_id(), attacker.owner),
                    at(300),
                )
                .unwrap_err(),
        );
        // Phiên chết (chưa register) thắng mọi lỗi sau: generic.
        let ghost = fx();
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&ghost, 0),
                    cancel_assertion(f.space, issued.invite_id(), ghost.owner),
                    at(300),
                )
                .unwrap_err(),
        );

        // Lời mời gốc vẫn tiêu hao được: mọi lần bị chặn trên
        // không hủy nó.
        let r = recipient(&store, &bundle_store);
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, JoinAttemptId::new()),
                at(400),
            )
            .unwrap();
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
    }

    #[test]
    fn cancel_fence_max_exact_match_poisons_mismatch_does_not() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        store.set_invite_fence_for_test(f.space, u64::MAX);

        // Exact lệch ở fence MAX: generic, không poison.
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(f.space, InviteId::new(), f.owner),
                    at(200),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            u64::MAX
        );

        // Exact khớp ở fence MAX: checked_add trước domain, poison
        // ô, generic — kể cả retry sau đó cũng generic.
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(f.space, issued.invite_id(), f.owner),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(f.space, issued.invite_id(), f.owner),
                    at(400),
                )
                .unwrap_err(),
        );

        // Mint sai exact khớp ở fence MAX: generic, không poison
        // ô nạn nhân; hạ fence rồi chính chủ hủy thành công.
        let attacker = recipient(&store, &bundle_store);
        let victim_space = SpaceId::new();
        insert_slot(&store, &f, victim_space);
        let issued_victim = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    victim_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        store.set_invite_fence_for_test(victim_space, u64::MAX);
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&attacker, 0),
                    cancel_assertion(victim_space, issued_victim.invite_id(), attacker.owner),
                    at(200),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        victim_space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin
                    ),
                    at(200),
                )
                .unwrap(),
            u64::MAX
        );
        store.set_invite_fence_for_test(victim_space, 1);
        let cancelled_victim = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(victim_space, issued_victim.invite_id(), f.owner),
                at(300),
            )
            .unwrap();
        assert_eq!(cancelled_victim.generation(), 2);
        assert_eq!(cancelled_victim.outcome(), CancelOutcome::Cancelled);

        // Kết cục lẽ ra AlreadyCancelled ở fence MAX cũng poison:
        // checked_add chạy trước domain nên retry exact không
        // nhận AlreadyCancelled mà generic, ô poison vĩnh viễn.
        let other_space = SpaceId::new();
        insert_slot(&store, &f, other_space);
        let issued_other = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    other_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let cancelled_other = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(other_space, issued_other.invite_id(), f.owner),
                at(200),
            )
            .unwrap();
        assert_eq!(cancelled_other.outcome(), CancelOutcome::Cancelled);
        store.set_invite_fence_for_test(other_space, u64::MAX);
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(other_space, issued_other.invite_id(), f.owner),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        other_space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
    }

    #[test]
    fn cancel_clock_before_created_at_still_cancels() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(1_000))
            .unwrap();
        // Lùi sâu trước last_event_at của bundle (genesis at(0)):
        // probe derivation chối generic, lời mời nguyên trạng —
        // cấm clamp now để lách (residual (b)).
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, -1),
                    cancel_assertion(f.space, issued.invite_id(), f.owner),
                    at(-1),
                )
                .unwrap_err(),
        );
        // Đồng hồ đúng lại nhưng vẫn trước created_at
        // (now >= last_event_at): hủy thành công (fail-safe),
        // fence tăng 1.
        let outcome = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(f.space, issued.invite_id(), f.owner),
                at(500),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 2);
        assert_eq!(outcome.outcome(), CancelOutcome::Cancelled);
    }

    /// Phát hành `count` lần thành công tại `at(offset)` từ
    /// fence `start_generation`, trả outcome lần cuối.
    fn issue_n(
        endpoint: &InviteEndpoint<'_>,
        f: &Fx,
        start_generation: u64,
        count: u64,
        offset: i64,
    ) -> InviteIssueOutcome {
        let mut last = None;
        for i in 0..count {
            last = Some(
                endpoint
                    .issue_invite(
                        &scope_at(f, offset),
                        bundle(f),
                        start_generation + i,
                        at(offset),
                    )
                    .unwrap(),
            );
        }
        last.unwrap()
    }

    #[test]
    fn issue_rate_cap_generic_generation_cancel_still_work_no_refund() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        // 10 lần phát hành thành công chạm trần account-chủ:
        // thành công không reset bộ đếm, lần 11 generic duy
        // nhất (không mã/variant/retry_after riêng).
        let last = issue_n(&endpoint, &f, 0, 10, 100);
        assert_eq!(last.generation(), 10);
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 10, at(100))
                .unwrap_err(),
        );

        // generation bucket riêng: vẫn đọc fence khi trần phát hành cạn.
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            10
        );

        // cancel không gác (fail-safe thu hồi): hủy thật ở
        // trần, và hủy không hoàn quota phát hành.
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 100),
                cancel_assertion(f.space, last.invite_id(), f.owner),
                at(100),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 11);
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 11, at(100))
                .unwrap_err(),
        );
    }

    #[test]
    fn issue_rate_cap_consume_and_exact_retry_still_work() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let r = recipient(&store, &bundle_store);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        let last = issue_n(&endpoint, &f, 0, 10, 100);
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 10, at(100))
                .unwrap_err(),
        );

        // consume ở endpoint không gác: tiêu hao lần đầu và
        // exact-retry cùng attempt vẫn chạy khi chủ chạm trần
        // phát hành.
        let attempt = JoinAttemptId::new();
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 200),
                assertion(f.space, last.invite_id(), &r, attempt),
                at(200),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 11);
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
        let retry = endpoint
            .consume_invite(
                &scope_at(&r, 200),
                assertion(f.space, last.invite_id(), &r, attempt),
                at(200),
            )
            .unwrap();
        assert_eq!(retry.generation(), 11);
        assert_eq!(
            retry.outcome(),
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Pending
            }
        );
    }

    #[test]
    fn issue_rate_boundary_oldest_plus_window_reject_does_not_extend() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        let _ = issue_n(&endpoint, &f, 0, 10, 100);
        // Chối không ghi mốc/không kéo dài cửa sổ: chối lặp
        // trong cửa sổ vẫn qua đúng oldest + 3_600.
        for offset in [1_000, 3_699] {
            assert_generic(
                endpoint
                    .issue_invite(&scope_at(&f, offset), bundle(&f), 10, at(offset))
                    .unwrap_err(),
            );
        }
        let admitted = endpoint
            .issue_invite(&scope_at(&f, 3_700), bundle(&f), 10, at(3_700))
            .unwrap();
        assert_eq!(admitted.generation(), 11);
    }

    #[test]
    fn stale_and_bundle_mismatch_do_not_burn_quota() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        // Bundle lệch chủ x10 và scope stale x10 đều bị chặn
        // trước admission: không đốt quota nào.
        for _ in 0..10 {
            assert_generic(
                endpoint
                    .issue_invite(
                        &scope_at(&f, 100),
                        bundle_for(
                            f.space,
                            AccountId::new(),
                            invitable(),
                            InviteDeadlineMode::FromJoin,
                        ),
                        0,
                        at(100),
                    )
                    .unwrap_err(),
            );
            assert_generic(
                endpoint
                    .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(MAX_AGE as i64 + 1))
                    .unwrap_err(),
            );
        }

        // Quota còn nguyên đủ 10 lần tại cùng mốc stale trên.
        let last = issue_n(&endpoint, &f, 0, 10, MAX_AGE as i64 + 1);
        assert_eq!(last.generation(), 10);
        assert_generic(
            endpoint
                .issue_invite(
                    &scope_at(&f, MAX_AGE as i64 + 1),
                    bundle(&f),
                    10,
                    at(MAX_AGE as i64 + 1),
                )
                .unwrap_err(),
        );
    }

    #[test]
    fn store_rejection_cas_burns_quota_no_exact_retry_bypass() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        // CAS lệch: admission cấp rồi store từ chối, tiêu hao
        // không hoàn; thử lại đúng fence sau đó vẫn generic vì
        // quota đã cháy (không bypass exact-retry).
        for _ in 0..10 {
            assert_generic(
                endpoint
                    .issue_invite(&scope_at(&f, 100), bundle(&f), 999, at(100))
                    .unwrap_err(),
            );
        }
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 0, at(100))
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            0
        );
    }

    #[test]
    fn dead_session_burns_own_quota() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        // Phiên presenter chưa register: admission đứng trước
        // kiểm phiên trong store nên đốt quota của chính tài
        // khoản mình (residual doc module).
        let dead = scope_with(f.owner, f.device, new_session(), 100);
        for _ in 0..10 {
            assert_generic(
                endpoint
                    .issue_invite(&dead, bundle(&f), 0, at(100))
                    .unwrap_err(),
            );
        }
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 0, at(100))
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            0
        );
    }

    #[test]
    fn other_account_issue_unaffected_by_owner_cap() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let g = fx();
        setup(&store, &bundle_store, &g);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        let _ = issue_n(&endpoint, &f, 0, 10, 100);
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 10, at(100))
                .unwrap_err(),
        );
        // Trục account-chủ: tài khoản khác không bị trần của
        // chủ này chặn.
        let issued = endpoint
            .issue_invite(&scope_at(&g, 100), bundle(&g), 0, at(100))
            .unwrap();
        assert_eq!(issued.generation(), 1);
    }

    #[test]
    fn key_capacity_full_generic_no_evict_existing_owner_still_issues() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let g = fx();
        setup(&store, &bundle_store, &g);
        let limiter = limiter_with_keys(1);
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        let _ = endpoint
            .issue_invite(&scope_at(&f, 100), bundle(&f), 0, at(100))
            .unwrap();
        // Đầy trần số khóa: chủ mới chối generic, không evict
        // khóa cũ — chủ cũ vẫn phát hành tiếp được.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&g, 100), bundle(&g), 0, at(100))
                .unwrap_err(),
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 100), bundle(&f), 1, at(100))
            .unwrap();
        assert_eq!(issued.generation(), 2);
    }

    #[test]
    fn same_owner_two_spaces_share_account_quota() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let other_space = SpaceId::new();
        insert_slot(&store, &f, other_space);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        // Cùng một chủ, hai space: quota trục account-chủ dùng
        // chung, không phải 10/space — xoay space không lách
        // trần. 6 lần ở space đầu + 4 lần ở space thứ hai.
        for i in 0..6 {
            let issued = endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), i, at(100))
                .unwrap();
            assert_eq!(issued.generation(), i + 1);
        }
        for i in 0..4 {
            let issued = endpoint
                .issue_invite(
                    &scope_at(&f, 100),
                    bundle_for(
                        other_space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    i,
                    at(100),
                )
                .unwrap();
            assert_eq!(issued.generation(), i + 1);
        }

        // 6 + 4 = 10 chạm trần account-chủ: lần 11 ở cả hai
        // space đều generic duy nhất, fence hai ô giữ nguyên.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 6, at(100))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(
                    &scope_at(&f, 100),
                    bundle_for(
                        other_space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    4,
                    at(100),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            6
        );
        assert_eq!(
            endpoint
                .generation(
                    &scope_at(&f, 100),
                    bundle_for(
                        other_space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(100),
                )
                .unwrap(),
            4
        );
    }

    #[test]
    fn poisoned_issue_limiter_generic_fence_intact_generation_cancel_still_work() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = std::sync::Arc::new(limiter());
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        let issued = endpoint
            .issue_invite(&scope_at(&f, 100), bundle(&f), 0, at(100))
            .unwrap();
        assert_eq!(issued.generation(), 1);

        // Poison mutex limiter (thread panic khi giữ khóa).
        let poisoner = std::sync::Arc::clone(&limiter);
        assert!(
            std::thread::spawn(move || poisoner.poison_mutex_for_test())
                .join()
                .is_err()
        );

        // Phát hành qua endpoint khi limiter poison: generic
        // duy nhất fail-closed, không chạm store.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 1, at(100))
                .unwrap_err(),
        );

        // generation bucket riêng: fence nguyên sau lần chối trên.
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            1
        );

        // cancel fail-safe không gác: hủy thật dù limiter
        // poison, fence tăng đúng một.
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 100),
                cancel_assertion(f.space, issued.invite_id(), f.owner),
                at(100),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 2);
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);

        // Poison vĩnh viễn, hủy không hồi limiter: phát hành
        // lại vẫn generic, fence sau hủy giữ nguyên.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 2, at(100))
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            2
        );
    }

    #[test]
    fn generation_rate_cap_sixty_generic_boundary_reject_does_not_extend() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        let issued = endpoint
            .issue_invite(&scope_at(&f, 100), bundle(&f), 0, at(100))
            .unwrap();
        assert_eq!(issued.generation(), 1);

        // Lặp đọc đếm từng lần, thành công không reset, không
        // bypass exact-retry: đúng 60 lần đọc qua, lần 61
        // generic duy nhất (không mã/variant/retry_after).
        for _ in 0..60 {
            assert_eq!(
                endpoint
                    .generation(&scope_at(&f, 100), bundle(&f), at(100))
                    .unwrap(),
                1
            );
        }
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );
        // Chối không ghi mốc/không kéo dài cửa sổ.
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 3_699), bundle(&f), at(3_699))
                .unwrap_err(),
        );
        // Đúng oldest + 3_600: mốc cũ hết đếm, đọc lại qua và
        // đủ lại 60 mốc của cửa sổ mới (chối không chiếm chỗ).
        for _ in 0..60 {
            assert_eq!(
                endpoint
                    .generation(&scope_at(&f, 3_700), bundle(&f), at(3_700))
                    .unwrap(),
                1
            );
        }
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 3_700), bundle(&f), at(3_700))
                .unwrap_err(),
        );
    }

    #[test]
    fn generation_stale_and_bundle_mismatch_burn_no_quota_and_skip_probe() {
        // Stale/lệch chủ chối ở gate trước admission + probe:
        // không đốt quota (59 mốc + 2 lần lệch + 1 lần đúng =
        // đúng trần 60) và không chạm bundle (hoàn tất ngay cả
        // khi guard probe đang giữ khóa bundles ở thread chính).
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        for _ in 0..59 {
            assert_eq!(
                endpoint
                    .generation(&scope_at(&f, 100), bundle(&f), at(100))
                    .unwrap(),
                0
            );
        }

        let store = std::sync::Arc::new(store);
        let bundle_store = std::sync::Arc::new(bundle_store);
        let limiter = std::sync::Arc::new(limiter);
        let generation_limiter = std::sync::Arc::new(generation_limiter);
        let guard = bundle_store
            .probe_active_presenter_device(f.owner, f.device, at(100))
            .unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread_store = std::sync::Arc::clone(&store);
        let thread_bundle = std::sync::Arc::clone(&bundle_store);
        let thread_limiter = std::sync::Arc::clone(&limiter);
        let thread_generation_limiter = std::sync::Arc::clone(&generation_limiter);
        let owner = Fx {
            owner: f.owner,
            device: f.device,
            session: f.session,
            space: f.space,
        };
        let thread = std::thread::spawn(move || {
            let endpoint = InviteEndpoint::new(
                &thread_store,
                &thread_bundle,
                &thread_limiter,
                &thread_generation_limiter,
                MAX_AGE,
            );
            // Scope stale: verified at(0), now vượt trần tuổi.
            let stale =
                endpoint.generation(&scope_at(&owner, 0), bundle(&owner), at(MAX_AGE as i64 + 1));
            // Bundle lệch chủ: khai chủ khác scope.
            let mismatch = endpoint.generation(
                &scope_at(&owner, 100),
                bundle_for(
                    owner.space,
                    AccountId::new(),
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                at(100),
            );
            done_tx.send((stale.is_err(), mismatch.is_err())).unwrap();
        });
        assert_eq!(
            done_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            (true, true),
            "stale/lệch chủ chặn ở bundle: probe chạy trước gate"
        );
        thread.join().unwrap();
        drop(guard);

        // Không đốt quota: lần đọc đúng thứ 60 vẫn qua, thứ 61
        // chạm trần.
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            0
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );
    }

    #[test]
    fn generation_revoked_presenter_burns_exactly_one_quota_fence_intact() {
        // Admission trước probe: presenter Revoked đốt đúng
        // một mốc quota đọc, kho không chạm, fence nguyên.
        // 59 đọc Active ở at(400) + 1 lần Revoked ở at(500) =
        // chạm trần 60; đúng at(400)+3_600 chỉ 59 mốc cũ hết
        // đếm, mốc Revoked còn lại nên đọc thêm đúng 59 lần
        // nữa là đầy lại (đốt >= 2 thì ít hơn, đốt 0 thì trần
        // không chạm ở at(501)).
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        let primary = revoked_owner_setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let active = scope_for_device(&store, f.owner, primary);
        for _ in 0..59 {
            assert_eq!(
                endpoint.generation(&active, bundle(&f), at(400)).unwrap(),
                0
            );
        }
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 500), bundle(&f), at(500))
                .unwrap_err(),
        );
        // Fence + ô nguyên trạng sau lần Revoked.
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(500))
                .unwrap()
                .0,
            0
        );
        // Trần đã chạm đúng 60 mốc (59 Active + 1 Revoked).
        assert_generic(
            endpoint
                .generation(&active, bundle(&f), at(501))
                .unwrap_err(),
        );

        // Đúng oldest + 3_600: scope tươi mới cho mốc at(4_000).
        let session = new_session();
        store
            .register_session(f.owner, primary, session, at(0), at(1_000_000))
            .unwrap();
        let fresh_active = scope_with(f.owner, primary, session, 3_500);
        for _ in 0..59 {
            assert_eq!(
                endpoint
                    .generation(&fresh_active, bundle(&f), at(4_000))
                    .unwrap(),
                0
            );
        }
        assert_generic(
            endpoint
                .generation(&fresh_active, bundle(&f), at(4_000))
                .unwrap_err(),
        );
    }

    #[test]
    fn generation_absent_bundle_and_store_rejection_burn_quota_fence_intact() {
        // Bundle vắng: probe chối sau admission, đốt quota
        // đọc của chính tài khoản mình, kho không chạm.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        ensure_presenter(&store, f.owner, f.device, f.session);
        insert_slot(&store, &f, f.space);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        for _ in 0..59 {
            assert_generic(
                endpoint
                    .generation(&scope_at(&f, 100), bundle(&f), at(100))
                    .unwrap_err(),
            );
        }
        // Sửa bundle: lần đọc đúng thứ 60 qua, thứ 61 chạm
        // trần — 59 lần vắng đốt đúng 59 mốc, fence nguyên 0.
        genesis_bundle(&bundle_store, f.owner, f.device);
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            0
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );
        // Ô nguyên trạng: phát hành bằng fence đã biết vẫn qua
        // bucket phát hành riêng.
        let issued = endpoint
            .issue_invite(&scope_at(&f, 100), bundle(&f), 0, at(100))
            .unwrap();
        assert_eq!(issued.generation(), 1);

        // Store từ chối (ô space vắng, bundle đúng chủ): đốt
        // quota đọc không hoàn, fence ô thật nguyên.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let issue_limiter = limiter_with_keys(4096);
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &issue_limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let absent_space = SpaceId::new();
        for _ in 0..59 {
            assert_generic(
                endpoint
                    .generation(
                        &scope_at(&f, 100),
                        bundle_for(
                            absent_space,
                            f.owner,
                            invitable(),
                            InviteDeadlineMode::FromJoin,
                        ),
                        at(100),
                    )
                    .unwrap_err(),
            );
        }
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            0
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );
    }

    #[test]
    fn generation_quota_exhausted_skips_probe_issue_and_cancel_still_work() {
        // Cạn quota đọc: admission chối trước probe (hoàn tất
        // ngay cả khi guard probe giữ khóa bundles) nên
        // probe/store không chạm; bucket tách riêng nên phát
        // hành bằng fence đã biết + hủy + AlreadyCancelled vẫn
        // qua (cấm gác cancel mọi hình thức quota).
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 100), bundle(&f), 0, at(100))
            .unwrap();
        assert_eq!(issued.generation(), 1);
        for _ in 0..60 {
            assert_eq!(
                endpoint
                    .generation(&scope_at(&f, 100), bundle(&f), at(100))
                    .unwrap(),
                1
            );
        }
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );

        let store = std::sync::Arc::new(store);
        let bundle_store = std::sync::Arc::new(bundle_store);
        let limiter = std::sync::Arc::new(limiter);
        let generation_limiter = std::sync::Arc::new(generation_limiter);
        let guard = bundle_store
            .probe_active_presenter_device(f.owner, f.device, at(100))
            .unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread_store = std::sync::Arc::clone(&store);
        let thread_bundle = std::sync::Arc::clone(&bundle_store);
        let thread_limiter = std::sync::Arc::clone(&limiter);
        let thread_generation_limiter = std::sync::Arc::clone(&generation_limiter);
        let owner = Fx {
            owner: f.owner,
            device: f.device,
            session: f.session,
            space: f.space,
        };
        let thread = std::thread::spawn(move || {
            let endpoint = InviteEndpoint::new(
                &thread_store,
                &thread_bundle,
                &thread_limiter,
                &thread_generation_limiter,
                MAX_AGE,
            );
            let exhausted = endpoint.generation(&scope_at(&owner, 100), bundle(&owner), at(100));
            done_tx.send(exhausted.is_err()).unwrap();
        });
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            "quota đọc cạn chặn ở bundle: probe chạy trước admission"
        );
        thread.join().unwrap();
        drop(guard);

        // Phát hành bằng fence đã biết (1) vẫn qua bucket
        // phát hành riêng, fence tăng đúng một.
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let reissued = endpoint
            .issue_invite(&scope_at(&f, 100), bundle(&f), 1, at(100))
            .unwrap();
        assert_eq!(reissued.generation(), 2);
        assert_eq!(reissued.superseded_invite_id(), Some(issued.invite_id()));

        // Hủy thật + exact-retry AlreadyCancelled vẫn qua khi
        // quota đọc cạn, hủy không hoàn quota đọc.
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 100),
                cancel_assertion(f.space, reissued.invite_id(), f.owner),
                at(100),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 3);
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);
        let retry = endpoint
            .cancel_invite(
                &scope_at(&f, 100),
                cancel_assertion(f.space, reissued.invite_id(), f.owner),
                at(100),
            )
            .unwrap();
        assert_eq!(retry.generation(), 3);
        assert_eq!(retry.outcome(), CancelOutcome::AlreadyCancelled);
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );
    }

    #[test]
    fn issue_quota_exhausted_generation_bucket_still_reads_sixty() {
        // Cạn quota phát hành không chặn đọc fence: bucket
        // đọc riêng còn nguyên đủ 60 lần.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let last = issue_n(&endpoint, &f, 0, 10, 100);
        assert_eq!(last.generation(), 10);
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 100), bundle(&f), 10, at(100))
                .unwrap_err(),
        );
        for _ in 0..60 {
            assert_eq!(
                endpoint
                    .generation(&scope_at(&f, 100), bundle(&f), at(100))
                    .unwrap(),
                10
            );
        }
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );
    }

    #[test]
    fn poisoned_generation_limiter_generic_issue_and_cancel_still_work() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = std::sync::Arc::new(gen_limiter());
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 100), bundle(&f), 0, at(100))
            .unwrap();
        assert_eq!(issued.generation(), 1);

        let poisoner = std::sync::Arc::clone(&generation_limiter);
        assert!(
            std::thread::spawn(move || poisoner.poison_mutex_for_test())
                .join()
                .is_err()
        );

        // Đọc fence khi limiter đọc poison: generic duy nhất
        // fail-closed, probe/store không chạm, fence nguyên.
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(100))
                .unwrap()
                .0,
            1
        );

        // Phát hành bằng fence đã biết vẫn qua bucket riêng.
        let reissued = endpoint
            .issue_invite(&scope_at(&f, 100), bundle(&f), 1, at(100))
            .unwrap();
        assert_eq!(reissued.generation(), 2);

        // Hủy fail-safe không gác: hủy thật + AlreadyCancelled
        // dù limiter đọc poison.
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 100),
                cancel_assertion(f.space, reissued.invite_id(), f.owner),
                at(100),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 3);
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);
        let retry = endpoint
            .cancel_invite(
                &scope_at(&f, 100),
                cancel_assertion(f.space, reissued.invite_id(), f.owner),
                at(100),
            )
            .unwrap();
        assert_eq!(retry.generation(), 3);
        assert_eq!(retry.outcome(), CancelOutcome::AlreadyCancelled);

        // Poison vĩnh viễn, hủy không hồi limiter đọc.
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );
    }

    #[test]
    fn generation_same_owner_spaces_sessions_devices_share_quota() {
        // Trục account-chủ duy nhất: xoay space/phiên/thiết bị
        // không lách trần đọc; tài khoản khác cách ly.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        let secondary = DeviceId::new();
        seed_bundle(
            &bundle_store,
            two_active_bundle(f.owner, f.device, secondary),
        );
        ensure_presenter(&store, f.owner, f.device, f.session);
        let secondary_session = new_session();
        store
            .register_session(
                f.owner,
                secondary,
                secondary_session,
                at(-1_000),
                at(1_000_000),
            )
            .unwrap();
        insert_slot(&store, &f, f.space);
        let other_space = SpaceId::new();
        insert_slot(&store, &f, other_space);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        // 15 đọc space đầu phiên đầu + 15 đọc space đầu phiên
        // thứ hai cùng thiết bị + 15 đọc space thứ hai + 15
        // đọc thiết bị phụ = đúng trần 60 account-chủ.
        for _ in 0..15 {
            assert_eq!(
                endpoint
                    .generation(&scope_at(&f, 100), bundle(&f), at(100))
                    .unwrap(),
                0
            );
        }
        let second_session = new_session();
        store
            .register_session(f.owner, f.device, second_session, at(-1_000), at(1_000_000))
            .unwrap();
        let second_scope = scope_with(f.owner, f.device, second_session, 100);
        for _ in 0..15 {
            assert_eq!(
                endpoint
                    .generation(&second_scope, bundle(&f), at(100))
                    .unwrap(),
                0
            );
        }
        for _ in 0..15 {
            assert_eq!(
                endpoint
                    .generation(
                        &scope_at(&f, 100),
                        bundle_for(
                            other_space,
                            f.owner,
                            invitable(),
                            InviteDeadlineMode::FromJoin,
                        ),
                        at(100),
                    )
                    .unwrap(),
                0
            );
        }
        let secondary_scope = scope_with(f.owner, secondary, secondary_session, 100);
        for _ in 0..15 {
            assert_eq!(
                endpoint
                    .generation(&secondary_scope, bundle(&f), at(100))
                    .unwrap(),
                0
            );
        }

        // Lần 61 generic ở mọi space/phiên/thiết bị của chủ.
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(&secondary_scope, bundle(&f), at(100))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 100),
                    bundle_for(
                        other_space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(100),
                )
                .unwrap_err(),
        );

        // Tài khoản khác không bị trần của chủ này chặn.
        let g = fx();
        setup(&store, &bundle_store, &g);
        assert_eq!(
            endpoint
                .generation(&scope_at(&g, 100), bundle(&g), at(100))
                .unwrap(),
            0
        );
    }

    #[test]
    fn generation_key_capacity_full_generic_no_evict_existing_owner_still_reads() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let g = fx();
        setup(&store, &bundle_store, &g);
        let limiter = limiter();
        let generation_limiter = gen_limiter_with_keys(1);
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            0
        );
        // Đầy trần số khóa: chủ mới chối generic, không evict
        // khóa cũ — chủ cũ vẫn đọc tiếp được.
        assert_generic(
            endpoint
                .generation(&scope_at(&g, 100), bundle(&g), at(100))
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 100), bundle(&f), at(100))
                .unwrap(),
            0
        );
    }

    #[test]
    fn reject_happy_recorded_exact_retry_already_rejected() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);

        // Ghi thật Pending -> Rejected: fence tăng đúng 1.
        let recorded = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(recorded.generation(), 3);
        assert_eq!(recorded.outcome(), RejectJoinOutcome::Recorded);

        // Exact-retry (assertion tươi, cùng invite/recipient/
        // attempt): AlreadyRejected, fence giữ nguyên.
        let retry = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(400),
            )
            .unwrap();
        assert_eq!(retry.generation(), 3);
        assert_eq!(retry.outcome(), RejectJoinOutcome::AlreadyRejected);
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(400))
                .unwrap(),
            3
        );

        // Người nhận exact-retry tiêu hao cùng attempt thấy
        // Retry{Rejected}, fence giữ nguyên; Ok không phải
        // thành viên.
        let consume_retry = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, invite_id, &r, attempt),
                at(500),
            )
            .unwrap();
        assert_eq!(consume_retry.generation(), 3);
        assert_eq!(
            consume_retry.outcome(),
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Rejected
            }
        );

        // Hủy sau từ chối: AlreadyConsumed, fence giữ nguyên —
        // lời mời đã tiêu hao không hủy lại được.
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(f.space, invite_id, f.owner),
                at(600),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 3);
        assert_eq!(cancelled.outcome(), CancelOutcome::AlreadyConsumed);

        // Debug che: assertion/outcome không lộ ID.
        for rendered in [
            format!(
                "{:?}",
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt)
            ),
            format!("{recorded:?}"),
            format!("{retry:#?}"),
        ] {
            for identifier in [
                f.space.to_string(),
                f.owner.to_string(),
                r.owner.to_string(),
                invite_id.to_string(),
            ] {
                assert!(
                    !rendered.contains(&identifier),
                    "{rendered} lộ {identifier}"
                );
            }
        }
        assert_eq!(
            format!(
                "{:?}",
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt)
            ),
            "ServerResolvedInviteRejectJoinAssertion(..)"
        );
        assert_eq!(format!("{recorded:?}"), "InviteRejectJoinOutcome(..)");
    }

    #[test]
    fn reject_concurrent_two_exactly_one_recorded() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);

        // Hai reject exact đồng thời: đúng một Recorded, một
        // AlreadyRejected, fence tăng đúng 1 tổng cộng.
        let outcomes = std::thread::scope(|threads| {
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    threads.spawn(|| {
                        let outcome = endpoint
                            .reject_join(
                                &scope_at(&f, 0),
                                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                                at(300),
                            )
                            .unwrap();
                        (outcome.generation(), outcome.outcome())
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            outcomes
                .iter()
                .filter(|(_, outcome)| *outcome == RejectJoinOutcome::Recorded)
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|(_, outcome)| *outcome == RejectJoinOutcome::AlreadyRejected)
                .count(),
            1
        );
        assert!(outcomes.iter().all(|(generation, _)| *generation == 3));
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            3
        );
    }

    #[test]
    fn reject_already_rejected_attacker_and_recipient_generic() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let recorded = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(recorded.outcome(), RejectJoinOutcome::Recorded);

        // Đã Rejected: kẻ khác và chính người nhận, dù trình
        // exact invite/recipient/attempt và tự khai chủ là mình
        // (qua cổng endpoint, chạm kiểm chủ ở kho), đều generic
        // — AlreadyRejected không rò cho người không phải chủ ô.
        let attacker = recipient(&store, &bundle_store);
        for actor in [&attacker, &r] {
            assert_generic(
                endpoint
                    .reject_join(
                        &scope_at(actor, 0),
                        reject_assertion(f.space, invite_id, actor.owner, r.owner, attempt),
                        at(400),
                    )
                    .unwrap_err(),
            );
        }

        // Fence/state nguyên: chủ exact-retry vẫn AlreadyRejected.
        let retry = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(500),
            )
            .unwrap();
        assert_eq!(retry.generation(), 3);
        assert_eq!(retry.outcome(), RejectJoinOutcome::AlreadyRejected);
    }

    #[test]
    fn reject_concurrent_with_issue_exactly_one_wins() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);

        // Reject exact (fence 2, Pending) đua issue CAS fence 2:
        // đúng một thắng và fence tăng đúng 1. Reject thắng thì
        // issue lệch CAS generic; issue thắng (thay lời mời đã
        // tiêu hao khỏi vị trí hiện tại) thì reject exact-id cũ
        // generic, không ghi lên lần thử mới.
        let (reject_result, issue_result) = std::thread::scope(|threads| {
            let reject = threads.spawn(|| {
                endpoint
                    .reject_join(
                        &scope_at(&f, 0),
                        reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                        at(300),
                    )
                    .map(|outcome| (outcome.generation(), outcome.outcome()))
            });
            let issue = threads.spawn(|| {
                endpoint
                    .issue_invite(&scope_at(&f, 0), bundle(&f), 2, at(300))
                    .map(|outcome| outcome.invite_id())
            });
            (reject.join().unwrap(), issue.join().unwrap())
        });
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            3
        );
        match (reject_result, issue_result) {
            (Ok((3, RejectJoinOutcome::Recorded)), Err(error)) => {
                assert_generic(error);
                let consume_retry = endpoint
                    .consume_invite(
                        &scope_at(&r, 0),
                        assertion(f.space, invite_id, &r, attempt),
                        at(400),
                    )
                    .unwrap();
                assert_eq!(consume_retry.generation(), 3);
                assert_eq!(
                    consume_retry.outcome(),
                    ConsumeOutcome::Retry {
                        outcome: JoinOutcome::Rejected
                    }
                );
            }
            (Err(error), Ok(new_invite_id)) => {
                assert_generic(error);
                assert_ne!(new_invite_id, invite_id);
                let consumed = endpoint
                    .consume_invite(
                        &scope_at(&r, 0),
                        assertion(f.space, new_invite_id, &r, JoinAttemptId::new()),
                        at(400),
                    )
                    .unwrap();
                assert_eq!(consumed.generation(), 4);
                assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
            }
            _ => panic!("reject/issue đồng thời phải đúng một thắng ở fence 3"),
        }
    }

    #[test]
    fn reject_after_invite_expiry_before_pending_deadline_still_recorded() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);

        // Lần thử đã tiêu hao đang chờ: qua hạn lời mời vẫn từ
        // chối được trước hạn độc lập 72h kể từ consume.
        let expiry_offset = 100 + INVITE_TTL_SECS;
        let recorded = endpoint
            .reject_join(
                &scope_at(&f, expiry_offset),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(expiry_offset + 50),
            )
            .unwrap();
        assert_eq!(recorded.generation(), 3);
        assert_eq!(recorded.outcome(), RejectJoinOutcome::Recorded);

        let consume_retry = endpoint
            .consume_invite(
                &scope_at(&r, expiry_offset),
                assertion(f.space, invite_id, &r, attempt),
                at(expiry_offset + 60),
            )
            .unwrap();
        assert_eq!(
            consume_retry.outcome(),
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Rejected
            }
        );
    }

    #[test]
    fn reject_mismatch_matrix_generic_intact_then_valid() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let generation = |space: SpaceId| {
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(300),
                )
                .unwrap()
        };

        // Scope stale: generic trước store, fence/state nguyên.
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                    at(MAX_AGE as i64 + 1),
                )
                .unwrap_err(),
        );
        // Chủ trong assertion lệch scope: generic không chạm
        // store — chứng minh bằng fence MAX: chạm store ở
        // nhánh Pending exact sẽ poison ô, generation vẫn MAX.
        store.set_invite_fence_for_test(f.space, u64::MAX);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(f.space, invite_id, AccountId::new(), r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(generation(f.space), u64::MAX);
        store.set_invite_fence_for_test(f.space, 2);

        // Phiên chết (chưa genesis/register), phiên thu hồi,
        // sai thiết bị trình diện: generic, fence nguyên.
        let ghost = fx();
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&ghost, 0),
                    reject_assertion(f.space, invite_id, ghost.owner, r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );
        let revoked_session = new_session();
        store
            .register_session(f.owner, f.device, revoked_session, at(0), at(1_000_000))
            .unwrap();
        store.revoke_session(f.owner, revoked_session).unwrap();
        assert_generic(
            endpoint
                .reject_join(
                    &scope_with(f.owner, f.device, revoked_session, 0),
                    reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .reject_join(
                    &scope_with(f.owner, DeviceId::new(), f.session, 0),
                    reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );

        // Sai space (ô không tồn tại) và ô rỗng: generic.
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(SpaceId::new(), invite_id, f.owner, r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );
        let empty_space = SpaceId::new();
        insert_slot(&store, &f, empty_space);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(empty_space, InviteId::new(), f.owner, r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(generation(empty_space), 0);

        // Lệch recipient, lệch attempt, lệch exact-id: generic.
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(f.space, invite_id, f.owner, AccountId::new(), attempt),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(f.space, invite_id, f.owner, r.owner, JoinAttemptId::new()),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(f.space, InviteId::new(), f.owner, r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );

        // Mint sai ô người khác: kẻ khác khai chủ là chính mình,
        // exact invite/recipient/attempt đúng của nạn nhân —
        // generic, lần thử nguyên vẹn.
        let attacker = recipient(&store, &bundle_store);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&attacker, 0),
                    reject_assertion(f.space, invite_id, attacker.owner, r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );

        // Mọi lệch trên: fence nguyên, state vẫn Pending.
        assert_eq!(generation(f.space), 2);
        let consume_retry = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, invite_id, &r, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(consume_retry.generation(), 2);
        assert_eq!(
            consume_retry.outcome(),
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Pending
            }
        );

        // Đường hợp lệ sau ma trận vẫn chạy.
        let recorded = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(400),
            )
            .unwrap();
        assert_eq!(recorded.generation(), 3);
        assert_eq!(recorded.outcome(), RejectJoinOutcome::Recorded);

        // Exact-id bị thay: Pending bị phát hành lại thay khỏi
        // vị trí hiện tại thì không ghi được nữa, lời mời mới
        // không bị đụng và lần thử mới từ chối được.
        let replaced_space = SpaceId::new();
        insert_slot(&store, &f, replaced_space);
        let (old_invite, old_attempt) = pending_join(&endpoint, &f, replaced_space, &r);
        let new_issued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    replaced_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                2,
                at(300),
            )
            .unwrap();
        assert_eq!(new_issued.generation(), 3);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(replaced_space, old_invite, f.owner, r.owner, old_attempt),
                    at(400),
                )
                .unwrap_err(),
        );
        assert_eq!(generation(replaced_space), 3);
        let new_attempt = JoinAttemptId::new();
        let consumed_new = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(replaced_space, new_issued.invite_id(), &r, new_attempt),
                at(400),
            )
            .unwrap();
        assert_eq!(consumed_new.outcome(), ConsumeOutcome::Consumed);
        let recorded_new = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(
                    replaced_space,
                    new_issued.invite_id(),
                    f.owner,
                    r.owner,
                    new_attempt,
                ),
                at(500),
            )
            .unwrap();
        assert_eq!(recorded_new.generation(), 5);
        assert_eq!(recorded_new.outcome(), RejectJoinOutcome::Recorded);
    }

    #[test]
    fn reject_not_consumed_active_cancelled_expired_generic_then_valid() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let generation = |space: SpaceId, verified: i64, now: i64| {
            endpoint
                .generation(
                    &scope_at(&f, verified),
                    bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(now),
                )
                .unwrap()
        };

        // Active chưa tiêu hao: generic, fence nguyên, sau đó
        // tiêu hao + từ chối hợp lệ vẫn chạy.
        let active_space = SpaceId::new();
        insert_slot(&store, &f, active_space);
        let issued_active = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    active_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let active_attempt = JoinAttemptId::new();
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(
                        active_space,
                        issued_active.invite_id(),
                        f.owner,
                        r.owner,
                        active_attempt,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );
        assert_eq!(generation(active_space, 0, 200), 1);
        let consumed_active = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(active_space, issued_active.invite_id(), &r, active_attempt),
                at(200),
            )
            .unwrap();
        assert_eq!(consumed_active.outcome(), ConsumeOutcome::Consumed);
        let recorded_active = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(
                    active_space,
                    issued_active.invite_id(),
                    f.owner,
                    r.owner,
                    active_attempt,
                ),
                at(300),
            )
            .unwrap();
        assert_eq!(recorded_active.outcome(), RejectJoinOutcome::Recorded);

        // Cancelled chưa tiêu hao: generic, fence nguyên, phát
        // hành lại + tiêu hao + từ chối hợp lệ vẫn chạy.
        let cancelled_space = SpaceId::new();
        insert_slot(&store, &f, cancelled_space);
        let issued_cancelled = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    cancelled_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(cancelled_space, issued_cancelled.invite_id(), f.owner),
                at(200),
            )
            .unwrap();
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(
                        cancelled_space,
                        issued_cancelled.invite_id(),
                        f.owner,
                        r.owner,
                        JoinAttemptId::new(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(generation(cancelled_space, 0, 300), 2);
        let reissued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    cancelled_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                2,
                at(300),
            )
            .unwrap();
        let reissued_attempt = JoinAttemptId::new();
        let _consumed_reissued = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(cancelled_space, reissued.invite_id(), &r, reissued_attempt),
                at(400),
            )
            .unwrap();
        let recorded_reissued = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(
                    cancelled_space,
                    reissued.invite_id(),
                    f.owner,
                    r.owner,
                    reissued_attempt,
                ),
                at(500),
            )
            .unwrap();
        assert_eq!(recorded_reissued.outcome(), RejectJoinOutcome::Recorded);

        // Expired chưa tiêu hao (đúng biên hết hạn): generic,
        // fence nguyên, phát hành lại + tiêu hao + từ chối hợp
        // lệ vẫn chạy.
        let expired_space = SpaceId::new();
        insert_slot(&store, &f, expired_space);
        let issued_expired = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    expired_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let expiry_offset = 100 + INVITE_TTL_SECS;
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, expiry_offset - 10),
                    reject_assertion(
                        expired_space,
                        issued_expired.invite_id(),
                        f.owner,
                        r.owner,
                        JoinAttemptId::new(),
                    ),
                    at(expiry_offset),
                )
                .unwrap_err(),
        );
        assert_eq!(
            generation(expired_space, expiry_offset - 10, expiry_offset),
            1
        );
        let reissued_expired = endpoint
            .issue_invite(
                &scope_at(&f, expiry_offset - 10),
                bundle_for(
                    expired_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                1,
                at(expiry_offset),
            )
            .unwrap();
        let expired_attempt = JoinAttemptId::new();
        let _consumed_expired = endpoint
            .consume_invite(
                &scope_at(&r, expiry_offset - 10),
                assertion(
                    expired_space,
                    reissued_expired.invite_id(),
                    &r,
                    expired_attempt,
                ),
                at(expiry_offset + 100),
            )
            .unwrap();
        let recorded_expired = endpoint
            .reject_join(
                &scope_at(&f, expiry_offset - 10),
                reject_assertion(
                    expired_space,
                    reissued_expired.invite_id(),
                    f.owner,
                    r.owner,
                    expired_attempt,
                ),
                at(expiry_offset + 200),
            )
            .unwrap();
        assert_eq!(recorded_expired.outcome(), RejectJoinOutcome::Recorded);
    }

    #[test]
    fn reject_accepted_and_verification_failed_fixture_generic() {
        // Fixture nội bộ duy nhất dựng trạng thái đã ghi kết cục
        // ngoài Rejected (không tới được qua endpoint): thay
        // aggregate bằng ô domain đã ghi Accepted (chủ) /
        // VerificationFailed (hệ thống) trong test.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);

        for (outcome, recorder) in [
            (JoinOutcome::Accepted, JoinOutcomeRecorder::Owner(f.owner)),
            (JoinOutcome::VerificationFailed, JoinOutcomeRecorder::System),
        ] {
            let space = SpaceId::new();
            insert_slot(&store, &f, space);
            let (invite_id, attempt) = pending_join(&endpoint, &f, space, &r);
            let mut aggregate = SpaceInviteSlot::new(space, f.owner);
            aggregate
                .issue_new(
                    f.owner,
                    invite_id,
                    at(100),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(100),
                )
                .unwrap();
            aggregate
                .consume_current(
                    r.owner,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(200),
                )
                .unwrap();
            aggregate
                .record_current_join_outcome(recorder, outcome, at(200))
                .unwrap();
            store.tamper_invite_slot_binding_with_for_test(space, |_, _| aggregate);

            // Đã ghi kết cục khác Rejected: generic, fence/state
            // nguyên (exact-retry tiêu hao vẫn trả kết cục cũ).
            assert_generic(
                endpoint
                    .reject_join(
                        &scope_at(&f, 0),
                        reject_assertion(space, invite_id, f.owner, r.owner, attempt),
                        at(300),
                    )
                    .unwrap_err(),
            );
            assert_eq!(
                endpoint
                    .generation(
                        &scope_at(&f, 0),
                        bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                        at(300),
                    )
                    .unwrap(),
                2
            );
            let consume_retry = endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(space, invite_id, &r, attempt),
                    at(300),
                )
                .unwrap();
            assert_eq!(consume_retry.generation(), 2);
            assert_eq!(consume_retry.outcome(), ConsumeOutcome::Retry { outcome });
        }
    }

    #[test]
    fn reject_fence_max_mismatch_already_rejected_no_poison_pending_poisons() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let generation = |space: SpaceId| {
            endpoint.generation(
                &scope_at(&f, 0),
                bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                at(300),
            )
        };

        // Nhánh lệch bind ở fence MAX: exact/recipient/attempt
        // lệch và chủ assertion lệch scope đều generic, không
        // poison; hạ fence rồi từ chối hợp lệ vẫn chạy.
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        store.set_invite_fence_for_test(f.space, u64::MAX);
        for assertion in [
            reject_assertion(f.space, InviteId::new(), f.owner, r.owner, attempt),
            reject_assertion(f.space, invite_id, f.owner, AccountId::new(), attempt),
            reject_assertion(f.space, invite_id, f.owner, r.owner, JoinAttemptId::new()),
            reject_assertion(f.space, invite_id, AccountId::new(), r.owner, attempt),
        ] {
            assert_generic(
                endpoint
                    .reject_join(&scope_at(&f, 0), assertion, at(300))
                    .unwrap_err(),
            );
        }
        assert_eq!(generation(f.space).unwrap(), u64::MAX);
        store.set_invite_fence_for_test(f.space, 2);
        let recorded = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(recorded.outcome(), RejectJoinOutcome::Recorded);
        assert_eq!(recorded.generation(), 3);

        // Nhánh AlreadyRejected ở fence MAX: exact-retry trả
        // AlreadyRejected + fence MAX, không poison (kho phân
        // loại trước checked_add, domain không gọi lại).
        store.set_invite_fence_for_test(f.space, u64::MAX);
        let already = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(400),
            )
            .unwrap();
        assert_eq!(already.generation(), u64::MAX);
        assert_eq!(already.outcome(), RejectJoinOutcome::AlreadyRejected);
        assert_eq!(generation(f.space).unwrap(), u64::MAX);
        store.set_invite_fence_for_test(f.space, 3);
        let consume_retry = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, invite_id, &r, attempt),
                at(400),
            )
            .unwrap();
        assert_eq!(
            consume_retry.outcome(),
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Rejected
            }
        );

        // Nhánh Pending exact ở fence MAX: poison ô + generic,
        // domain không được gọi (kết cục vẫn Pending chưa ghi,
        // ô poison vĩnh viễn không hồi phục); ô khác vẫn chạy.
        let pending_space = SpaceId::new();
        insert_slot(&store, &f, pending_space);
        let (pending_invite, pending_attempt) = pending_join(&endpoint, &f, pending_space, &r);
        store.set_invite_fence_for_test(pending_space, u64::MAX);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(
                        pending_space,
                        pending_invite,
                        f.owner,
                        r.owner,
                        pending_attempt,
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_generic(generation(pending_space).unwrap_err());
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(
                        pending_space,
                        pending_invite,
                        f.owner,
                        r.owner,
                        pending_attempt,
                    ),
                    at(400),
                )
                .unwrap_err(),
        );
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(pending_space, pending_invite, &r, pending_attempt),
                    at(400),
                )
                .unwrap_err(),
        );
        // Poison theo ô: ô chính vẫn đọc fence/từ chối retry.
        assert_eq!(generation(f.space).unwrap(), 3);
    }

    #[test]
    fn reject_fence_max_attacker_mint_accepted_vf_unconsumed_no_poison() {
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let generation = |space: SpaceId, verified: i64, now: i64| {
            endpoint
                .generation(
                    &scope_at(&f, verified),
                    bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(now),
                )
                .unwrap()
        };

        // Attacker mint sai: scope = chủ assertion (attacker)
        // nhưng khác chủ ô nạn nhân, exact invite/recipient/
        // attempt khớp lần thử Pending của nạn nhân. Ở fence
        // MAX vẫn generic, không poison ô nạn nhân (kiểm chủ
        // trước phân loại/checked_add); hạ fence rồi chính chủ
        // từ chối thành công.
        let attacker = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        store.set_invite_fence_for_test(f.space, u64::MAX);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&attacker, 0),
                    reject_assertion(f.space, invite_id, attacker.owner, r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(generation(f.space, 0, 300), u64::MAX);
        store.set_invite_fence_for_test(f.space, 2);
        let recorded = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(recorded.outcome(), RejectJoinOutcome::Recorded);
        assert_eq!(recorded.generation(), 3);

        // Fixture Accepted/VerificationFailed ở fence MAX:
        // exact khớp nhưng kết cục đã ghi khác Rejected nên
        // generic, không poison; hạ fence rồi exact-retry tiêu
        // hao vẫn trả kết cục cũ.
        for (outcome, recorder) in [
            (JoinOutcome::Accepted, JoinOutcomeRecorder::Owner(f.owner)),
            (JoinOutcome::VerificationFailed, JoinOutcomeRecorder::System),
        ] {
            let space = SpaceId::new();
            insert_slot(&store, &f, space);
            let (fixture_invite, fixture_attempt) = pending_join(&endpoint, &f, space, &r);
            let mut aggregate = SpaceInviteSlot::new(space, f.owner);
            aggregate
                .issue_new(
                    f.owner,
                    fixture_invite,
                    at(100),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(100),
                )
                .unwrap();
            aggregate
                .consume_current(
                    r.owner,
                    fixture_attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(200),
                )
                .unwrap();
            aggregate
                .record_current_join_outcome(recorder, outcome, at(200))
                .unwrap();
            store.tamper_invite_slot_binding_with_for_test(space, |_, _| aggregate);
            store.set_invite_fence_for_test(space, u64::MAX);
            assert_generic(
                endpoint
                    .reject_join(
                        &scope_at(&f, 0),
                        reject_assertion(space, fixture_invite, f.owner, r.owner, fixture_attempt),
                        at(300),
                    )
                    .unwrap_err(),
            );
            assert_eq!(generation(space, 0, 300), u64::MAX);
            store.set_invite_fence_for_test(space, 2);
            let consume_retry = endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(space, fixture_invite, &r, fixture_attempt),
                    at(300),
                )
                .unwrap();
            assert_eq!(consume_retry.generation(), 2);
            assert_eq!(consume_retry.outcome(), ConsumeOutcome::Retry { outcome });
        }

        // Chưa tiêu hao Active ở fence MAX: generic, không
        // poison; hạ fence rồi tiêu hao + từ chối hợp lệ chạy.
        let active_space = SpaceId::new();
        insert_slot(&store, &f, active_space);
        let issued_active = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    active_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let active_attempt = JoinAttemptId::new();
        store.set_invite_fence_for_test(active_space, u64::MAX);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(
                        active_space,
                        issued_active.invite_id(),
                        f.owner,
                        r.owner,
                        active_attempt,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );
        assert_eq!(generation(active_space, 0, 200), u64::MAX);
        store.set_invite_fence_for_test(active_space, 1);
        let consumed_active = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(active_space, issued_active.invite_id(), &r, active_attempt),
                at(200),
            )
            .unwrap();
        assert_eq!(consumed_active.outcome(), ConsumeOutcome::Consumed);
        let recorded_active = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(
                    active_space,
                    issued_active.invite_id(),
                    f.owner,
                    r.owner,
                    active_attempt,
                ),
                at(300),
            )
            .unwrap();
        assert_eq!(recorded_active.outcome(), RejectJoinOutcome::Recorded);

        // Chưa tiêu hao Cancelled ở fence MAX: generic, không
        // poison; hạ fence rồi phát hành lại + tiêu hao + từ
        // chối hợp lệ chạy.
        let cancelled_space = SpaceId::new();
        insert_slot(&store, &f, cancelled_space);
        let issued_cancelled = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    cancelled_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(cancelled_space, issued_cancelled.invite_id(), f.owner),
                at(200),
            )
            .unwrap();
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);
        store.set_invite_fence_for_test(cancelled_space, u64::MAX);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(
                        cancelled_space,
                        issued_cancelled.invite_id(),
                        f.owner,
                        r.owner,
                        JoinAttemptId::new(),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(generation(cancelled_space, 0, 300), u64::MAX);
        store.set_invite_fence_for_test(cancelled_space, 2);
        let reissued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    cancelled_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                2,
                at(300),
            )
            .unwrap();
        let reissued_attempt = JoinAttemptId::new();
        let _consumed_reissued = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(cancelled_space, reissued.invite_id(), &r, reissued_attempt),
                at(400),
            )
            .unwrap();
        let recorded_reissued = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(
                    cancelled_space,
                    reissued.invite_id(),
                    f.owner,
                    r.owner,
                    reissued_attempt,
                ),
                at(500),
            )
            .unwrap();
        assert_eq!(recorded_reissued.outcome(), RejectJoinOutcome::Recorded);

        // Chưa tiêu hao Expired (đúng biên hết hạn) ở fence
        // MAX: generic, không poison; hạ fence rồi phát hành
        // lại + tiêu hao + từ chối hợp lệ chạy.
        let expired_space = SpaceId::new();
        insert_slot(&store, &f, expired_space);
        let issued_expired = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    expired_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let expiry_offset = 100 + INVITE_TTL_SECS;
        store.set_invite_fence_for_test(expired_space, u64::MAX);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, expiry_offset - 10),
                    reject_assertion(
                        expired_space,
                        issued_expired.invite_id(),
                        f.owner,
                        r.owner,
                        JoinAttemptId::new(),
                    ),
                    at(expiry_offset),
                )
                .unwrap_err(),
        );
        assert_eq!(
            generation(expired_space, expiry_offset - 10, expiry_offset),
            u64::MAX
        );
        store.set_invite_fence_for_test(expired_space, 1);
        let reissued_expired = endpoint
            .issue_invite(
                &scope_at(&f, expiry_offset - 10),
                bundle_for(
                    expired_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                1,
                at(expiry_offset),
            )
            .unwrap();
        let expired_attempt = JoinAttemptId::new();
        let _consumed_expired = endpoint
            .consume_invite(
                &scope_at(&r, expiry_offset - 10),
                assertion(
                    expired_space,
                    reissued_expired.invite_id(),
                    &r,
                    expired_attempt,
                ),
                at(expiry_offset + 100),
            )
            .unwrap();
        let recorded_expired = endpoint
            .reject_join(
                &scope_at(&f, expiry_offset - 10),
                reject_assertion(
                    expired_space,
                    reissued_expired.invite_id(),
                    f.owner,
                    r.owner,
                    expired_attempt,
                ),
                at(expiry_offset + 200),
            )
            .unwrap();
        assert_eq!(recorded_expired.outcome(), RejectJoinOutcome::Recorded);
    }

    #[test]
    fn reject_issue_quota_exhausted_ok_and_does_not_burn_quota() {
        // Từ chối không đốt quota: 1 phát hành + từ chối + 9
        // phát hành nữa = đủ 10 admission, lần 11 mới generic.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        // The helper consumed at t=200; rollback must not record a
        // rejection or advance the invitation generation.
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 100),
                    reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                    at(100),
                )
                .unwrap_err(),
        );
        let recorded = endpoint
            .reject_join(
                &scope_at(&f, 200),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(200),
            )
            .unwrap();
        assert_eq!(recorded.generation(), 3);
        let last = issue_n(&endpoint, &f, 3, 9, 200);
        assert_eq!(last.generation(), 12);
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 200), bundle(&f), 12, at(200))
                .unwrap_err(),
        );

        // Quota phát hành cạn: từ chối vẫn ghi thật, và từ chối
        // không hoàn quota (phát hành sau đó vẫn generic).
        let g = fx();
        setup(&store, &bundle_store, &g);
        let last_g = issue_n(&endpoint, &g, 0, 10, 100);
        assert_eq!(last_g.generation(), 10);
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&g, 100), bundle(&g), 10, at(100))
                .unwrap_err(),
        );
        let attempt_g = JoinAttemptId::new();
        let consumed_g = endpoint
            .consume_invite(
                &scope_at(&r, 100),
                assertion(g.space, last_g.invite_id(), &r, attempt_g),
                at(100),
            )
            .unwrap();
        assert_eq!(consumed_g.generation(), 11);
        let recorded_g = endpoint
            .reject_join(
                &scope_at(&g, 100),
                reject_assertion(g.space, last_g.invite_id(), g.owner, r.owner, attempt_g),
                at(100),
            )
            .unwrap();
        assert_eq!(recorded_g.generation(), 12);
        assert_eq!(recorded_g.outcome(), RejectJoinOutcome::Recorded);
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&g, 100), bundle(&g), 12, at(100))
                .unwrap_err(),
        );

        // Limiter poison: từ chối không dùng issue limiter nên
        // vẫn ghi thật (phát hành generic fail-closed).
        let h = fx();
        setup(&store, &bundle_store, &h);
        let poisoned_limiter = std::sync::Arc::new(limiter_with_keys(4096));
        let generation_limiter = gen_limiter();
        let poisoned_endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &poisoned_limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let (invite_h, attempt_h) = pending_join(&poisoned_endpoint, &h, h.space, &r);
        let poisoner = std::sync::Arc::clone(&poisoned_limiter);
        assert!(
            std::thread::spawn(move || poisoner.poison_mutex_for_test())
                .join()
                .is_err()
        );
        assert_generic(
            poisoned_endpoint
                .issue_invite(&scope_at(&h, 100), bundle(&h), 2, at(100))
                .unwrap_err(),
        );
        let recorded_h = poisoned_endpoint
            .reject_join(
                &scope_at(&h, 200),
                reject_assertion(h.space, invite_h, h.owner, r.owner, attempt_h),
                at(200),
            )
            .unwrap();
        assert_eq!(recorded_h.generation(), 3);
        assert_eq!(recorded_h.outcome(), RejectJoinOutcome::Recorded);
    }
    #[test]
    fn complete_join_happy_e2e_bundle_ledger_and_five_ops_regression() {
        // E2E seed -> issue -> consume Pending -> complete_join:
        // invite Accepted, membership/lifecycle/joined_at đồng
        // bộ, fence +1, sổ ứng viên đúng một mục mới, suất +1
        // (đếm thành viên hiện tại), năm op cũ vẫn đúng.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_intent(0x21);
        let complete_assertion_value = complete_assertion(
            f.space,
            invite_id,
            f.owner,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, None, 1, 1),
        );
        assert_eq!(
            format!("{complete_assertion_value:?}"),
            "ServerResolvedCompleteJoinAssertion(..)"
        );
        assert_eq!(
            format!("{complete_assertion_value:#?}"),
            "ServerResolvedCompleteJoinAssertion(..)"
        );
        let outcome = endpoint
            .complete_join_fixture(
                &scope_at(&f, 0),
                complete_assertion_value,
                key_assertion(
                    f.space,
                    &f,
                    r.owner,
                    invite_id,
                    attempt,
                    owner_snapshot(&f, f.space, None, 1, 1),
                    intent.operation_id,
                    290,
                    590,
                ),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 3);
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(format!("{outcome:?}"), "InviteCompleteJoinOutcome(..)");
        assert_eq!(
            store.inspect_space_bundle_for_test(f.space, at(300)),
            Some((
                3,
                Some(r.owner),
                Some(r.owner),
                Some(intent.alias),
                Some(at(300)),
                Some(at(300)),
                1,
                2,
                Some(InviteState::Consumed {
                    by: r.owner,
                    attempt,
                    outcome: JoinOutcome::Accepted,
                }),
            ))
        );
        // Sổ ứng viên: fence genesis 1 -> 2, đúng một mục Join
        // sequence 2 kết cục Joined resulting_generation 2.
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_at(&r, 0), at(300))
                .unwrap(),
            2
        );
        let (ledger_fence, lookup) = store
            .lookup_account_operation(
                &scope_at(&r, 0),
                intent.operation_id.as_uuid(),
                OperationFamily::Membership,
                OperationKind::Membership(MembershipOperationKind::Join),
                OperationTarget::Membership {
                    space_id: f.space,
                    member: r.owner,
                },
                intent.fingerprint,
                None,
                at(300),
            )
            .unwrap();
        assert_eq!(ledger_fence, 2);
        match lookup {
            OperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.sequence(), 2);
                assert_eq!(
                    summary.outcome(),
                    OperationRecordedOutcome::Membership(MembershipRecordedOutcome::Joined)
                );
                assert_eq!(summary.resulting_generation(), Some(2));
            }
            other => panic!("expected ExactRetry ledger summary, got {other:?}"),
        }
        // Năm op cũ sau join: generation fence 3, consume retry
        // Accepted, cancel AlreadyConsumed, reject generic,
        // issue ở space khác của cùng chủ vẫn chạy.
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(300))
                .unwrap(),
            3
        );
        let retry = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, invite_id, &r, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(retry.generation(), 3);
        assert_eq!(
            retry.outcome(),
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Accepted
            }
        );
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(f.space, invite_id, f.owner),
                at(300),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 3);
        assert_eq!(cancelled.outcome(), CancelOutcome::AlreadyConsumed);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                    at(300),
                )
                .unwrap_err(),
        );
        let other_space = SpaceId::new();
        insert_slot(&store, &f, other_space);
        let issued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    other_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(300),
            )
            .unwrap();
        assert_eq!(issued.generation(), 1);
    }

    #[test]
    fn complete_join_exact_retry_and_axis_mismatch_matrix() {
        // Exact-retry: assertion/key tươi, cùng trục intent,
        // snapshot hàng rào hiện tại policy+1 -> AlreadyJoined
        // không đổi gì. Lệch từng trục intent/snapshot cũ/cửa sổ
        // key -> generic nguyên trạng, valid retry sau vẫn ack.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x22);
        let retry_snapshot = owner_snapshot(&f, f.space, Some(r.owner), 1, 2);
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            retry_snapshot,
            400,
        )
        .unwrap();
        assert_eq!(retry.generation(), 3);
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_at(&r, 0), at(400))
                .unwrap(),
            2
        );

        // Lệch alias/fingerprint/lifecycle-op/operation-id.
        let mut wrong_alias = intent;
        wrong_alias.alias = WatermarkAliasId::new();
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                wrong_alias,
                retry_snapshot,
                400,
            )
            .unwrap_err(),
        );
        let mut wrong_fingerprint = intent;
        wrong_fingerprint.fingerprint = OperationIntentFingerprint::from_bytes([0x23; 32]);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                wrong_fingerprint,
                retry_snapshot,
                400,
            )
            .unwrap_err(),
        );
        let mut wrong_lifecycle_op = intent;
        wrong_lifecycle_op.lifecycle_operation_id = LifecycleOperationId::new();
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                wrong_lifecycle_op,
                retry_snapshot,
                400,
            )
            .unwrap_err(),
        );
        let mut wrong_operation = intent;
        wrong_operation.operation_id = MembershipOperationId::new();
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                wrong_operation,
                retry_snapshot,
                400,
            )
            .unwrap_err(),
        );
        // Snapshot cũ tiền join (policy 1, chưa thành viên).
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        // Authority is no longer a caller claim. Restrict the actual owner
        // under the stored fixture seam and confirm retry cannot acknowledge.
        bundle_store.set_pending_email_test_seam(
            f.owner,
            Some(RestrictionInitiator::Known(Some(f.device))),
        );
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                retry_snapshot,
                400,
            )
            .unwrap_err(),
        );
        bundle_store.set_pending_email_test_seam(f.owner, None);
        let mut wrong_member = retry_snapshot;
        wrong_member.expected_member = Some(AccountId::new());
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                wrong_member,
                400,
            )
            .unwrap_err(),
        );
        // Cửa sổ key: hết hạn, chưa tới observed, quá dài, quan
        // sát trước mốc tạo lời mời.
        for (observed, valid) in [(100, 400), (500, 800), (100, 401), (50, 350)] {
            assert_generic(
                endpoint
                    .complete_join_fixture(
                        &scope_at(&f, 0),
                        complete_assertion(
                            f.space,
                            invite_id,
                            f.owner,
                            r.owner,
                            attempt,
                            intent,
                            retry_snapshot,
                        ),
                        key_assertion(
                            f.space,
                            &f,
                            r.owner,
                            invite_id,
                            attempt,
                            retry_snapshot,
                            intent.operation_id,
                            observed,
                            valid,
                        ),
                        at(400),
                    )
                    .unwrap_err(),
            );
        }
        // Nguyên trạng + valid retry vẫn ack, fence giữ nguyên.
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(400))
                .unwrap()
                .0,
            3
        );
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            retry_snapshot,
            500,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(retry.generation(), 3);
    }

    #[test]
    fn complete_join_journal_four_records_exact_retry_and_cancel_invites_pin() {
        // Seed journal rỗng; Joined ghi đúng bốn bản ghi journal
        // fake đúng thứ tự hiệu ứng vòng đời/trục/đích/mốc/op-id;
        // CancelInvites chỉ là bản ghi thứ tư, lời mời giữ
        // Consumed Accepted; exact-retry AlreadyJoined ack,
        // journal nguyên trạng, outcome không đổi.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        assert_eq!(
            store.inspect_join_effect_journal_for_test(f.space),
            Some(Vec::new())
        );
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        assert_eq!(
            store.inspect_join_effect_journal_for_test(f.space),
            Some(Vec::new())
        );
        let intent = join_intent(0x31);
        let outcome = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(outcome.generation(), 3);
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(format!("{outcome:?}"), "InviteCompleteJoinOutcome(..)");
        let journal = store.inspect_join_effect_journal_for_test(f.space).unwrap();
        let axes: Vec<_> = journal
            .iter()
            .map(|record| {
                (
                    record.lifecycle_operation_id(),
                    record.kind(),
                    record.target_account(),
                    record.occurred_at(),
                )
            })
            .collect();
        assert_eq!(
            axes,
            vec![
                (
                    intent.lifecycle_operation_id,
                    JoinEffectKind::AuditMemberJoined,
                    None,
                    at(300),
                ),
                (
                    intent.lifecycle_operation_id,
                    JoinEffectKind::NotifyOwner,
                    Some(f.owner),
                    at(300),
                ),
                (
                    intent.lifecycle_operation_id,
                    JoinEffectKind::NotifyMember,
                    Some(r.owner),
                    at(300),
                ),
                (
                    intent.lifecycle_operation_id,
                    JoinEffectKind::CancelInvites,
                    None,
                    at(300),
                ),
            ]
        );
        // CancelInvites không hủy lời mời hiện tại: vẫn Consumed
        // Accepted exact, là bằng chứng exact-retry dưới.
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(300))
                .unwrap()
                .8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt,
                outcome: JoinOutcome::Accepted,
            })
        );
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
            400,
        )
        .unwrap();
        assert_eq!(retry.generation(), 3);
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(
            store.inspect_join_effect_journal_for_test(f.space),
            Some(journal)
        );
    }

    #[test]
    fn complete_join_appends_audit_member_joined_exact_and_journal_four() {
        // Join tươi append đúng một entry audit domain
        // MemberJoined sequence+1 exact mọi trục (nguồn
        // Lifecycle(lifecycle_operation_id), actor ứng viên,
        // không item/deadline, occurred_at = mốc join) đồng bộ
        // cùng critical section, journal giữ nguyên bốn bản
        // ghi, sổ thao tác phía space không ghi mục
        // MemberJoined (generation/last_sequence genesis giữ
        // nguyên), outcome không mang audit sequence;
        // exact-retry ack không append thêm.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let before = store.inspect_space_audit_entries_for_test(f.space).unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].0, 1);
        assert_eq!(before[0].3, SpaceAuditActor::Account(f.owner));
        assert_eq!(before[0].6, at(0));
        let ledger_before = store.inspect_space_audit_ledger_for_test(f.space).unwrap();
        let intent = join_intent(0x41);
        let outcome = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(outcome.generation(), 3);
        let entries = store.inspect_space_audit_entries_for_test(f.space).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], before[0]);
        assert_eq!(
            entries[1],
            (
                2,
                SpaceAuditSource::Lifecycle(intent.lifecycle_operation_id),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                SpaceAuditActor::Account(r.owner),
                None,
                None,
                at(300),
            )
        );
        assert_eq!(
            store
                .inspect_join_effect_journal_for_test(f.space)
                .unwrap()
                .len(),
            4
        );
        // Sổ thao tác phía space không ghi MemberJoined:
        // generation/last_sequence giữ nguyên genesis, chỉ
        // last_sequence audit tăng đúng 1.
        let ledger_after = store.inspect_space_audit_ledger_for_test(f.space).unwrap();
        assert_eq!(ledger_after.1, ledger_before.1 + 1);
        assert_eq!(ledger_after.3, ledger_before.3);
        assert_eq!(ledger_after.4, ledger_before.4);
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
            400,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(
            store.inspect_space_audit_entries_for_test(f.space),
            Some(entries)
        );
    }

    #[test]
    fn complete_join_audit_full_aborts_and_exact_retry_at_full_acks() {
        // Trần audit đầy dựng qua policy genesis nhỏ: trần 1
        // (SpaceCreated lấp trần) join tươi abort generic lời
        // mời Pending/fence/journal nguyên trạng, không
        // poison (đích audit lành lại thì cùng intent Joined);
        // trần 2 join tươi lấp đúng trần, exact-retry audit
        // đầy vẫn AlreadyJoined không append (không qua
        // pre-validate đích).
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);

        let full_space = SpaceId::new();
        let (full_invite, full_attempt) =
            pending_space_with_audit_policy(&store, &endpoint, &f, &r, full_space, 1);
        let intent = join_intent(0x42);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                full_space,
                full_invite,
                r.owner,
                full_attempt,
                intent,
                owner_snapshot(&f, full_space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(full_space, at(300))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.1, None);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt: full_attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        assert_eq!(
            store.inspect_join_effect_journal_for_test(full_space),
            Some(Vec::new())
        );
        assert_eq!(
            store
                .inspect_space_audit_entries_for_test(full_space)
                .unwrap()
                .len(),
            1
        );
        // Không poison/partial: đích audit genesis lành (trần
        // seed mặc định) thì cùng intent vẫn Joined.
        store.replace_space_audit_log_for_test(full_space, at(0), None);
        let joined = try_complete(
            &endpoint,
            &f,
            full_space,
            full_invite,
            r.owner,
            full_attempt,
            intent,
            owner_snapshot(&f, full_space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(joined.outcome(), CompleteJoinOutcome::Joined);

        let retry_space = SpaceId::new();
        let (retry_invite, retry_attempt) =
            pending_space_with_audit_policy(&store, &endpoint, &f, &r, retry_space, 2);
        let retry_intent = join_pending_space(
            &endpoint,
            &f,
            &r,
            retry_space,
            retry_invite,
            retry_attempt,
            0x43,
        );
        let entries = store
            .inspect_space_audit_entries_for_test(retry_space)
            .unwrap();
        assert_eq!(entries.len(), 2);
        let retry = try_complete(
            &endpoint,
            &f,
            retry_space,
            retry_invite,
            r.owner,
            retry_attempt,
            retry_intent,
            owner_snapshot(&f, retry_space, Some(r.owner), 1, 2),
            400,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(retry.generation(), 3);
        assert_eq!(
            store.inspect_space_audit_entries_for_test(retry_space),
            Some(entries)
        );
    }

    #[test]
    fn complete_join_audit_clock_rollback_aborts_without_partial() {
        // Đích audit đồng hồ lùi (genesis audit mốc muộn hơn
        // mốc join qua seam cùng space): abort generic lời mời
        // Pending/fence/journal nguyên trạng, không poison;
        // đích lành lại thì cùng intent Joined entry sequence 2.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        store.replace_space_audit_log_for_test(f.space, at(1_000), None);
        let intent = join_intent(0x44);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(300))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.1, None);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        assert_eq!(
            store.inspect_join_effect_journal_for_test(f.space),
            Some(Vec::new())
        );
        store.replace_space_audit_log_for_test(f.space, at(0), None);
        let joined = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(joined.outcome(), CompleteJoinOutcome::Joined);
        let entries = store.inspect_space_audit_entries_for_test(f.space).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].0, 2);
        assert_eq!(entries[1].6, at(300));
    }

    #[test]
    fn complete_join_exact_retry_audit_entry_mismatch_aborts_absent_acks() {
        // Exact-retry đối chiếu danh tính audit: entry còn
        // theo dõi lệch actor (tamper cùng space/op/mốc) abort
        // generic không ack, không heal (entry lệch giữ
        // nguyên), không poison (entry exact lại thì ack);
        // entry vắng mô phỏng đã purge vẫn ack không append bù.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x45);
        let wrong_actor = AccountId::new();
        store.replace_space_audit_log_for_test(
            f.space,
            at(0),
            Some((intent.lifecycle_operation_id, wrong_actor, at(300))),
        );
        let tampered = store.inspect_space_audit_entries_for_test(f.space).unwrap();
        assert_eq!(tampered.len(), 2);
        assert_eq!(tampered[1].3, SpaceAuditActor::Account(wrong_actor));
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
                400,
            )
            .unwrap_err(),
        );
        // Không heal/không poison: entry lệch + journal +
        // fence + lời mời Accepted nguyên trạng.
        assert_eq!(
            store.inspect_space_audit_entries_for_test(f.space),
            Some(tampered)
        );
        assert_eq!(
            store
                .inspect_join_effect_journal_for_test(f.space)
                .unwrap()
                .len(),
            4
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(400))
            .unwrap();
        assert_eq!(inspected.0, 3);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt,
                outcome: JoinOutcome::Accepted,
            })
        );
        // Entry exact trở lại: ack như thường.
        store.replace_space_audit_log_for_test(
            f.space,
            at(0),
            Some((intent.lifecycle_operation_id, r.owner, at(300))),
        );
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
            400,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        // Entry vắng (purge): vẫn ack, không append bù/heal.
        store.replace_space_audit_log_for_test(f.space, at(0), None);
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
            500,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(
            store
                .inspect_space_audit_entries_for_test(f.space)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn complete_join_reuse_lifecycle_op_after_depart_audit_barrier_and_second_entry() {
        // Depart/rejoin: dùng lại lifecycle_operation_id lần
        // join trước abort generic (journal bắt), xóa journal
        // qua seam vẫn abort (hàng rào audit entry/fingerprint
        // bắt độc lập), op tươi Joined với entry audit thứ hai
        // sequence 3 exact + exact-retry ack.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let first = join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x46);
        assert_eq!(
            store
                .inspect_space_audit_entries_for_test(f.space)
                .unwrap()
                .len(),
            2
        );
        store.simulate_member_departure_for_test(f.space, r.device, at(450));
        let issued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(f.space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                3,
                at(500),
            )
            .unwrap();
        assert_eq!(issued.generation(), 4);
        let rejoin_attempt = JoinAttemptId::new();
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, rejoin_attempt),
                at(600),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 5);
        let mut reused = join_intent(0x47);
        reused.lifecycle_operation_id = first.lifecycle_operation_id;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                issued.invite_id(),
                r.owner,
                rejoin_attempt,
                reused,
                owner_snapshot(&f, f.space, None, 2, 3),
                700,
            )
            .unwrap_err(),
        );
        // Xóa journal: hàng rào audit vẫn bắt reuse, abort
        // nguyên trạng lời mời Pending/fence/entry cũ.
        store.clear_join_effect_journal_for_test(f.space);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                issued.invite_id(),
                r.owner,
                rejoin_attempt,
                reused,
                owner_snapshot(&f, f.space, None, 2, 3),
                700,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(700))
            .unwrap();
        assert_eq!(inspected.0, 5);
        assert_eq!(inspected.1, None);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt: rejoin_attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        assert_eq!(
            store
                .inspect_space_audit_entries_for_test(f.space)
                .unwrap()
                .len(),
            2
        );
        // Op tươi: entry audit thứ hai của thành viên,
        // sequence 3, journal nhóm mới bốn bản ghi.
        let rejoin = join_intent(0x48);
        let joined = try_complete(
            &endpoint,
            &f,
            f.space,
            issued.invite_id(),
            r.owner,
            rejoin_attempt,
            rejoin,
            owner_snapshot(&f, f.space, None, 2, 3),
            700,
        )
        .unwrap();
        assert_eq!(joined.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(joined.generation(), 6);
        let entries = store.inspect_space_audit_entries_for_test(f.space).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[2],
            (
                3,
                SpaceAuditSource::Lifecycle(rejoin.lifecycle_operation_id),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                SpaceAuditActor::Account(r.owner),
                None,
                None,
                at(700),
            )
        );
        assert_eq!(
            store
                .inspect_join_effect_journal_for_test(f.space)
                .unwrap()
                .len(),
            4
        );
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            issued.invite_id(),
            r.owner,
            rejoin_attempt,
            rejoin,
            owner_snapshot(&f, f.space, Some(r.owner), 2, 4),
            800,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(
            store.inspect_space_audit_entries_for_test(f.space),
            Some(entries)
        );
    }

    #[test]
    fn complete_join_journal_abort_claim_alias_and_full_no_partial() {
        // Abort generic (claim lệch phía kho, alias trùng thành
        // viên hiện tại, journal đầy trần fake qua seam): journal
        // nguyên trạng, lời mời giữ Pending, fence không tăng,
        // lỗi generic không đổi.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_intent(0x32);
        // Claim lệch: snapshot khai thành viên kỳ vọng khác vòng
        // đời lưu (None), endpoint qua, kho abort CasConflict.
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, Some(AccountId::new()), 1, 1),
                300,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store.inspect_join_effect_journal_for_test(f.space),
            Some(Vec::new())
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(300))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        // Valid sau abort vẫn Joined (không poison/partial).
        let joined = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(joined.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(
            store
                .inspect_join_effect_journal_for_test(f.space)
                .unwrap()
                .len(),
            4
        );

        // Alias trùng thành viên hiện tại ở space khác.
        let alias_space = SpaceId::new();
        let (alias_invite, alias_attempt) = pending_space(&store, &endpoint, &f, &r, alias_space);
        let mut alias_intent = join_intent(0x33);
        alias_intent.alias = intent.alias;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                alias_space,
                alias_invite,
                r.owner,
                alias_attempt,
                alias_intent,
                owner_snapshot(&f, alias_space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store.inspect_join_effect_journal_for_test(alias_space),
            Some(Vec::new())
        );
        let inspected = store
            .inspect_space_bundle_for_test(alias_space, at(300))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt: alias_attempt,
                outcome: JoinOutcome::Pending,
            })
        );

        // Journal đầy trần fake 64 qua seam cfg(test).
        let full_space = SpaceId::new();
        let (full_invite, full_attempt) = pending_space(&store, &endpoint, &f, &r, full_space);
        store.fill_join_effect_journal_to_capacity_for_test(full_space, r.owner, at(250));
        let full_journal = store
            .inspect_join_effect_journal_for_test(full_space)
            .unwrap();
        assert_eq!(full_journal.len(), 64);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                full_space,
                full_invite,
                r.owner,
                full_attempt,
                join_intent(0x34),
                owner_snapshot(&f, full_space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store.inspect_join_effect_journal_for_test(full_space),
            Some(full_journal)
        );
        let inspected = store
            .inspect_space_bundle_for_test(full_space, at(300))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt: full_attempt,
                outcome: JoinOutcome::Pending,
            })
        );
    }

    #[test]
    fn complete_join_journal_tamper_poisons_next_take() {
        // Tamper đích journal qua seam cfg(test): lần take kế
        // (exact-retry) lệch bất biến chéo, poison slot, generic.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x35);
        store.tamper_join_effect_journal_for_test(f.space);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(store.inspect_space_bundle_for_test(f.space, at(400)), None);
        assert_eq!(store.inspect_join_effect_journal_for_test(f.space), None);
    }

    #[test]
    fn complete_join_exact_retry_missing_journal_aborts_without_heal() {
        // Xóa journal qua seam (bất biến rỗng vẫn đạt): exact-
        // retry thiếu nhóm journal cuối abort generic không ack,
        // không heal/append bù, không poison, fence/lời mời giữ.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x36);
        store.clear_join_effect_journal_for_test(f.space);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store.inspect_join_effect_journal_for_test(f.space),
            Some(Vec::new())
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(400))
            .unwrap();
        assert_eq!(inspected.0, 3);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt,
                outcome: JoinOutcome::Accepted,
            })
        );
    }

    #[test]
    fn complete_join_journal_reused_lifecycle_op_id_aborts_without_partial() {
        // Nhóm journal cũ (lần join trước depart) qua seam
        // cfg(test): complete_join trình lại đúng
        // lifecycle_operation_id của nhóm cũ abort generic
        // nguyên trạng (journal/lời mời Pending/fence giữ,
        // không poison); op-id tươi sau đó vẫn Joined và
        // journal thành hai nhóm op-id phân biệt. Debug của
        // bản ghi/loại hiệu ứng che, không in trục nào.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_intent(0x37);
        store.seed_join_effect_journal_group_for_test(
            f.space,
            r.owner,
            intent.lifecycle_operation_id,
            at(250),
        );
        let seeded = store.inspect_join_effect_journal_for_test(f.space).unwrap();
        assert_eq!(seeded.len(), 4);
        assert_eq!(format!("{:?}", seeded[0]), "JoinEffectRecord(..)");
        assert_eq!(format!("{:?}", seeded[0].kind()), "JoinEffectKind(..)");
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store.inspect_join_effect_journal_for_test(f.space),
            Some(seeded)
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(300))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        // Op-id tươi (intent mới) vẫn Joined: abort trên không
        // poison/partial, journal hai nhóm op-id phân biệt.
        let fresh = join_intent(0x38);
        let joined = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            fresh,
            owner_snapshot(&f, f.space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(joined.outcome(), CompleteJoinOutcome::Joined);
        let journal = store.inspect_join_effect_journal_for_test(f.space).unwrap();
        assert_eq!(journal.len(), 8);
        assert_eq!(
            journal[0].lifecycle_operation_id(),
            intent.lifecycle_operation_id
        );
        assert_eq!(
            journal[4].lifecycle_operation_id(),
            fresh.lifecycle_operation_id
        );
    }

    #[test]
    fn complete_join_journal_duplicate_group_op_id_poisons_next_take() {
        // Nhân đôi nhóm journal qua seam cfg(test) tạo hai nhóm
        // trùng lifecycle_operation_id: lần take kế
        // (exact-retry) lệch bất biến op-id duy nhất giữa các
        // nhóm, poison slot, generic không ack.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x39);
        store.duplicate_join_effect_journal_group_for_test(f.space);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(store.inspect_space_bundle_for_test(f.space, at(400)), None);
        assert_eq!(store.inspect_join_effect_journal_for_test(f.space), None);
    }

    #[test]
    fn complete_join_journal_reuse_after_depart_retry_at_capacity_and_group_brick() {
        // Characterization trần journal tham gia fake (BLOCK
        // dispatch: journal là bằng chứng append-only, không
        // drain): (1) depart thật rồi rejoin trình lại đúng
        // lifecycle_operation_id của nhóm journal lần join trước
        // abort generic nguyên trạng, op-id tươi vẫn Joined;
        // (2) journal lấp tới trần 64 = đúng 16 nhóm bốn bản ghi
        // (nhóm đệm chèn trước, nhóm cuối là bằng chứng lần
        // rejoin) thì exact-retry vẫn ack AlreadyJoined, journal
        // nguyên trạng; (3) depart lần nữa rồi join tươi ở trần
        // 16 nhóm abort generic (brick giới hạn fake đo được),
        // lời mời giữ Pending, journal/fence không đổi, thành
        // viên vẫn vắng và epoch/policy không đổi, không poison.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let first = join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x3A);
        assert_eq!(
            store
                .inspect_join_effect_journal_for_test(f.space)
                .unwrap()
                .len(),
            4
        );
        store.simulate_member_departure_for_test(f.space, r.device, at(450));

        // Lời mời mới: fence 3 -> phát hành 4 -> tiêu hao
        // Pending 5; vòng đời epoch 2/policy 3 sau depart.
        let issued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(f.space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                3,
                at(500),
            )
            .unwrap();
        assert_eq!(issued.generation(), 4);
        let rejoin_attempt = JoinAttemptId::new();
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, rejoin_attempt),
                at(600),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 5);
        // Reuse op-id nhóm journal cũ qua depart/rejoin: intent
        // tươi mọi trục còn lại, chỉ lifecycle_operation_id cũ.
        let mut reused = join_intent(0x3B);
        reused.lifecycle_operation_id = first.lifecycle_operation_id;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                issued.invite_id(),
                r.owner,
                rejoin_attempt,
                reused,
                owner_snapshot(&f, f.space, None, 2, 3),
                700,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(700))
            .unwrap();
        assert_eq!(inspected.0, 5);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt: rejoin_attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        assert_eq!(
            store
                .inspect_join_effect_journal_for_test(f.space)
                .unwrap()
                .len(),
            4
        );
        // Op-id tươi vẫn Joined: abort trên không poison/partial.
        let rejoin = join_intent(0x3C);
        let joined = try_complete(
            &endpoint,
            &f,
            f.space,
            issued.invite_id(),
            r.owner,
            rejoin_attempt,
            rejoin,
            owner_snapshot(&f, f.space, None, 2, 3),
            700,
        )
        .unwrap();
        assert_eq!(joined.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(joined.generation(), 6);

        // Lấp tới trần: đúng 16 nhóm, nhóm cuối vẫn là nhóm của
        // lần rejoin; exact-retry journal đầy vẫn ack.
        store.fill_join_effect_journal_to_capacity_for_test(f.space, r.owner, at(250));
        let full_journal = store.inspect_join_effect_journal_for_test(f.space).unwrap();
        assert_eq!(full_journal.len(), 64);
        assert_eq!(full_journal.len() / 4, 16);
        assert_eq!(
            full_journal[60].lifecycle_operation_id(),
            rejoin.lifecycle_operation_id
        );
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            issued.invite_id(),
            r.owner,
            rejoin_attempt,
            rejoin,
            owner_snapshot(&f, f.space, Some(r.owner), 2, 4),
            800,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(retry.generation(), 6);
        assert_eq!(
            store.inspect_join_effect_journal_for_test(f.space),
            Some(full_journal.clone())
        );

        // Brick đo được: depart rồi join tươi ở trần 16 nhóm
        // abort generic nguyên trạng, không partial/poison.
        store.simulate_member_departure_for_test(f.space, r.device, at(900));
        let issued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(f.space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                6,
                at(1000),
            )
            .unwrap();
        assert_eq!(issued.generation(), 7);
        let brick_attempt = JoinAttemptId::new();
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, brick_attempt),
                at(1100),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 8);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                issued.invite_id(),
                r.owner,
                brick_attempt,
                join_intent(0x3D),
                owner_snapshot(&f, f.space, None, 3, 5),
                1200,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(1200))
            .unwrap();
        assert_eq!(inspected.0, 8);
        // Brick abort không partial: thành viên vòng đời và
        // membership vẫn vắng sau depart, epoch/policy giữ
        // nguyên mốc snapshot của lần join tươi bị chặn.
        assert_eq!(inspected.1, None);
        assert_eq!(inspected.2, None);
        assert_eq!(inspected.6, 3);
        assert_eq!(inspected.7, 5);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt: brick_attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        assert_eq!(
            store.inspect_join_effect_journal_for_test(f.space),
            Some(full_journal)
        );
    }

    #[test]
    fn complete_join_gates_stale_owner_snapshot_key_and_session() {
        // Cổng endpoint: stale scope, chủ assertion lệch,
        // snapshot actor/device/space/expected_owner lệch, mọi
        // trục key lệch -> generic không chạm store (pending
        // nguyên, valid sau thành công). Phiên chủ chết/sai
        // thiết bị -> generic nguyên trạng, phiên sống lại qua.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_intent(0x24);
        let snapshot = owner_snapshot(&f, f.space, None, 1, 1);
        let valid_assertion = || {
            complete_assertion(
                f.space, invite_id, f.owner, r.owner, attempt, intent, snapshot,
            )
        };
        let valid_key = || {
            key_assertion(
                f.space,
                &f,
                r.owner,
                invite_id,
                attempt,
                snapshot,
                intent.operation_id,
                290,
                590,
            )
        };
        // Stale scope: verified at(0), now vượt MAX_AGE.
        assert_generic(
            endpoint
                .complete_join_fixture(&scope_at(&f, 0), valid_assertion(), valid_key(), at(10_000))
                .unwrap_err(),
        );
        // Chủ assertion lệch scope.
        let mut assertion = valid_assertion();
        assertion.owner_account_id = AccountId::new();
        assert_generic(
            endpoint
                .complete_join_fixture(&scope_at(&f, 0), assertion, valid_key(), at(300))
                .unwrap_err(),
        );
        // Snapshot lệch từng trục claim.
        for mutate in [
            |snapshot: &mut LifecycleSnapshot| snapshot.actor = AccountId::new(),
            |snapshot: &mut LifecycleSnapshot| snapshot.device_id = DeviceId::new(),
            |snapshot: &mut LifecycleSnapshot| snapshot.space_id = SpaceId::new(),
            |snapshot: &mut LifecycleSnapshot| snapshot.expected_owner = AccountId::new(),
        ] {
            let mut snapshot = snapshot;
            mutate(&mut snapshot);
            assert_generic(
                endpoint
                    .complete_join_fixture(
                        &scope_at(&f, 0),
                        complete_assertion(
                            f.space, invite_id, f.owner, r.owner, attempt, intent, snapshot,
                        ),
                        valid_key(),
                        at(300),
                    )
                    .unwrap_err(),
            );
        }
        // Key lệch từng trục: space/chủ/thiết bị/ứng viên/lời
        // mời/attempt/epoch/policy.
        let other = AccountId::new();
        for key in [
            VerifiedMemberKeyProvisionAssertion::from_server_verification(
                SpaceId::new(),
                f.owner,
                f.device,
                r.owner,
                invite_id,
                attempt,
                snapshot.epoch,
                snapshot.policy_version,
                intent.operation_id,
                at(290),
                at(590),
            ),
            VerifiedMemberKeyProvisionAssertion::from_server_verification(
                f.space,
                other,
                f.device,
                r.owner,
                invite_id,
                attempt,
                snapshot.epoch,
                snapshot.policy_version,
                intent.operation_id,
                at(290),
                at(590),
            ),
            VerifiedMemberKeyProvisionAssertion::from_server_verification(
                f.space,
                f.owner,
                DeviceId::new(),
                r.owner,
                invite_id,
                attempt,
                snapshot.epoch,
                snapshot.policy_version,
                intent.operation_id,
                at(290),
                at(590),
            ),
            VerifiedMemberKeyProvisionAssertion::from_server_verification(
                f.space,
                f.owner,
                f.device,
                other,
                invite_id,
                attempt,
                snapshot.epoch,
                snapshot.policy_version,
                intent.operation_id,
                at(290),
                at(590),
            ),
            VerifiedMemberKeyProvisionAssertion::from_server_verification(
                f.space,
                f.owner,
                f.device,
                r.owner,
                InviteId::new(),
                attempt,
                snapshot.epoch,
                snapshot.policy_version,
                intent.operation_id,
                at(290),
                at(590),
            ),
            VerifiedMemberKeyProvisionAssertion::from_server_verification(
                f.space,
                f.owner,
                f.device,
                r.owner,
                invite_id,
                JoinAttemptId::new(),
                snapshot.epoch,
                snapshot.policy_version,
                intent.operation_id,
                at(290),
                at(590),
            ),
            VerifiedMemberKeyProvisionAssertion::from_server_verification(
                f.space,
                f.owner,
                f.device,
                r.owner,
                invite_id,
                attempt,
                Epoch::from_raw(2).unwrap(),
                snapshot.policy_version,
                intent.operation_id,
                at(290),
                at(590),
            ),
            VerifiedMemberKeyProvisionAssertion::from_server_verification(
                f.space,
                f.owner,
                f.device,
                r.owner,
                invite_id,
                attempt,
                snapshot.epoch,
                PolicyVersion::new(2),
                intent.operation_id,
                at(290),
                at(590),
            ),
        ] {
            assert_generic(
                endpoint
                    .complete_join_fixture(&scope_at(&f, 0), valid_assertion(), key, at(300))
                    .unwrap_err(),
            );
        }
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(300))
                .unwrap()
                .0,
            2
        );
        // Phiên chủ sai thiết bị (snapshot/key khớp scope sai
        // thiết bị để qua cổng endpoint, kho chặn phiên).
        let wrong_device = DeviceId::new();
        let mut wrong_snapshot = snapshot;
        wrong_snapshot.device_id = wrong_device;
        assert_generic(
            endpoint
                .complete_join_fixture(
                    &scope_with(f.owner, wrong_device, f.session, 0),
                    complete_assertion(
                        f.space,
                        invite_id,
                        f.owner,
                        r.owner,
                        attempt,
                        intent,
                        wrong_snapshot,
                    ),
                    VerifiedMemberKeyProvisionAssertion::from_server_verification(
                        f.space,
                        f.owner,
                        wrong_device,
                        r.owner,
                        invite_id,
                        attempt,
                        snapshot.epoch,
                        snapshot.policy_version,
                        intent.operation_id,
                        at(290),
                        at(590),
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        // Phiên chủ bị thu hồi: generic, pending nguyên; register
        // phiên mới thì valid qua.
        store.revoke_session(f.owner, f.session).unwrap();
        assert_generic(
            endpoint
                .complete_join_fixture(&scope_at(&f, 0), valid_assertion(), valid_key(), at(300))
                .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(300))
                .unwrap()
                .0,
            2
        );
        let new_session = new_session();
        store
            .register_session(f.owner, f.device, new_session, at(-1_000), at(1_000_000))
            .unwrap();
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .complete_join_fixture(
                    &scope_with(f.owner, f.device, new_session, 0).otp_only_for_test(),
                    valid_assertion(),
                    valid_key(),
                    at(300),
                )
                .is_err(),
            "otp_only complete_join_fixture"
        );
        let outcome = endpoint
            .complete_join_fixture(
                &scope_with(f.owner, f.device, new_session, 0),
                valid_assertion(),
                valid_key(),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
    }

    #[test]
    fn complete_join_invite_shapes_not_consumed_wrong_rejected_superseded_empty() {
        // Hình lời mời: chưa consume, sai candidate/attempt,
        // Rejected, superseded, ô rỗng, Accepted/VF fixture trần
        // -> generic nguyên trạng không poison; đường đúng sau
        // vẫn join được ở các space còn Pending.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let other = recipient(&store, &bundle_store);

        // Ô rỗng.
        let empty_space = SpaceId::new();
        insert_slot(&store, &f, empty_space);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                empty_space,
                InviteId::new(),
                r.owner,
                JoinAttemptId::new(),
                join_intent(0x25),
                owner_snapshot(&f, empty_space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        // Chưa consume: phát hành rồi complete luôn.
        let active_space = SpaceId::new();
        insert_slot(&store, &f, active_space);
        let issued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    active_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                active_space,
                issued.invite_id(),
                r.owner,
                JoinAttemptId::new(),
                join_intent(0x26),
                owner_snapshot(&f, active_space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        // Sai candidate/attempt trên Pending thật, rồi valid.
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                other.owner,
                attempt,
                join_intent(0x27),
                owner_snapshot(&f, f.space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                JoinAttemptId::new(),
                join_intent(0x28),
                owner_snapshot(&f, f.space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(300))
                .unwrap()
                .8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x29);

        // Rejected: complete generic; phát hành mới + consume
        // lại thì join được.
        let rejected_space = SpaceId::new();
        let (rejected_invite, rejected_attempt) =
            pending_space(&store, &endpoint, &f, &r, rejected_space);
        let _ = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(
                    rejected_space,
                    rejected_invite,
                    f.owner,
                    r.owner,
                    rejected_attempt,
                ),
                at(250),
            )
            .unwrap();
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                rejected_space,
                rejected_invite,
                r.owner,
                rejected_attempt,
                join_intent(0x2a),
                owner_snapshot(&f, rejected_space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        let reissued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    rejected_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                3,
                at(300),
            )
            .unwrap();
        let new_attempt = JoinAttemptId::new();
        let _ = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(rejected_space, reissued.invite_id(), &r, new_attempt),
                at(350),
            )
            .unwrap();
        let outcome = try_complete(
            &endpoint,
            &f,
            rejected_space,
            reissued.invite_id(),
            r.owner,
            new_attempt,
            join_intent(0x2b),
            owner_snapshot(&f, rejected_space, None, 1, 1),
            400,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);

        // Superseded: assertion lời mời cũ không ăn lời mời mới.
        let superseded_space = SpaceId::new();
        insert_slot(&store, &f, superseded_space);
        let first = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    superseded_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(100),
            )
            .unwrap();
        let second = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    superseded_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                1,
                at(150),
            )
            .unwrap();
        let attempt2 = JoinAttemptId::new();
        let _ = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(superseded_space, second.invite_id(), &r, attempt2),
                at(200),
            )
            .unwrap();
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                superseded_space,
                first.invite_id(),
                r.owner,
                attempt2,
                join_intent(0x2c),
                owner_snapshot(&f, superseded_space, None, 1, 1),
                500,
            )
            .unwrap_err(),
        );
        let outcome = try_complete(
            &endpoint,
            &f,
            superseded_space,
            second.invite_id(),
            r.owner,
            attempt2,
            join_intent(0x2d),
            owner_snapshot(&f, superseded_space, None, 1, 1),
            500,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);

        // Accepted/VF trần fixture (membership chưa joined, sổ
        // Unseen): generic không ack, không poison.
        for (outcome_kind, recorder, byte) in [
            (
                JoinOutcome::Accepted,
                JoinOutcomeRecorder::Owner(f.owner),
                0x2e,
            ),
            (
                JoinOutcome::VerificationFailed,
                JoinOutcomeRecorder::System,
                0x2f,
            ),
        ] {
            let space = SpaceId::new();
            let (invite_id, attempt) = pending_space(&store, &endpoint, &f, &other, space);
            let mut aggregate = SpaceInviteSlot::new(space, f.owner);
            aggregate
                .issue_new(
                    f.owner,
                    invite_id,
                    at(100),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(100),
                )
                .unwrap();
            aggregate
                .consume_current(
                    other.owner,
                    attempt,
                    JoinEligibility::Eligible,
                    invitable(),
                    at(200),
                )
                .unwrap();
            aggregate
                .record_current_join_outcome(recorder, outcome_kind, at(200))
                .unwrap();
            store.tamper_invite_slot_binding_with_for_test(space, |_, _| aggregate);
            assert_generic(
                try_complete(
                    &endpoint,
                    &f,
                    space,
                    invite_id,
                    other.owner,
                    attempt,
                    join_intent(byte),
                    owner_snapshot(&f, space, None, 1, 1),
                    300,
                )
                .unwrap_err(),
            );
            let inspected = store.inspect_space_bundle_for_test(space, at(300)).unwrap();
            assert_eq!(inspected.0, 2);
            assert_eq!(inspected.2, None);
        }
    }
    #[test]
    fn complete_join_candidate_cap_generic_pending_then_eligible_and_race() {
        // Trần free 3 space: space thứ tư generic một mã
        // invite.invalid (không phân biệt trần cho chủ), invite
        // giữ Pending, exact-retry space đã joined vẫn ack;
        // rời một space (fixture) thì intent cũ join được. Đua
        // hai complete_join ở count 2: đúng một Joined.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let mut joined = Vec::new();
        for byte in [0x31, 0x32, 0x33] {
            let space = SpaceId::new();
            let (invite_id, attempt) = pending_space(&store, &endpoint, &f, &r, space);
            let intent = join_pending_space(&endpoint, &f, &r, space, invite_id, attempt, byte);
            joined.push((space, invite_id, attempt, intent));
        }
        let fourth = SpaceId::new();
        let (fourth_invite, fourth_attempt) = pending_space(&store, &endpoint, &f, &r, fourth);
        let fourth_intent = join_intent(0x34);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                fourth,
                fourth_invite,
                r.owner,
                fourth_attempt,
                fourth_intent,
                owner_snapshot(&f, fourth, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(fourth, at(400))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.2, None);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt: fourth_attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        // Exact-retry khi đang chạm trần vẫn ack AlreadyJoined.
        let (space0, invite0, attempt0, intent0) = joined[0];
        let retry = try_complete(
            &endpoint,
            &f,
            space0,
            invite0,
            r.owner,
            attempt0,
            intent0,
            owner_snapshot(&f, space0, Some(r.owner), 1, 2),
            400,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        // Rời một space giải phóng suất: intent thứ tư cũ qua.
        store.simulate_member_departure_for_test(space0, r.device, at(450));
        let outcome = try_complete(
            &endpoint,
            &f,
            fourth,
            fourth_invite,
            r.owner,
            fourth_attempt,
            fourth_intent,
            owner_snapshot(&f, fourth, None, 1, 1),
            500,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(outcome.generation(), 3);

        // Đua trần: ứng viên mới joined 2, hai Pending song song.
        let racer = recipient(&store, &bundle_store);
        for byte in [0x35, 0x36] {
            let space = SpaceId::new();
            let (invite_id, attempt) = pending_space(&store, &endpoint, &f, &racer, space);
            join_pending_space(&endpoint, &f, &racer, space, invite_id, attempt, byte);
        }
        let race_a = SpaceId::new();
        let (invite_a, attempt_a) = pending_space(&store, &endpoint, &f, &racer, race_a);
        let race_b = SpaceId::new();
        let (invite_b, attempt_b) = pending_space(&store, &endpoint, &f, &racer, race_b);
        let intent_a = join_intent(0x37);
        let intent_b = join_intent(0x38);
        let (result_a, result_b) = std::thread::scope(|scope| {
            let handle_a = scope.spawn(|| {
                try_complete(
                    &endpoint,
                    &f,
                    race_a,
                    invite_a,
                    racer.owner,
                    attempt_a,
                    intent_a,
                    owner_snapshot(&f, race_a, None, 1, 1),
                    600,
                )
            });
            let handle_b = scope.spawn(|| {
                try_complete(
                    &endpoint,
                    &f,
                    race_b,
                    invite_b,
                    racer.owner,
                    attempt_b,
                    intent_b,
                    owner_snapshot(&f, race_b, None, 1, 1),
                    600,
                )
            });
            (handle_a.join().unwrap(), handle_b.join().unwrap())
        });
        let joined_count = [&result_a, &result_b]
            .iter()
            .filter(|result| {
                matches!(result, Ok(outcome) if outcome.outcome() == CompleteJoinOutcome::Joined)
            })
            .count();
        assert_eq!(joined_count, 1);
        for result in [result_a, result_b] {
            if let Err(error) = result {
                assert_generic(error);
            }
        }
        let member_count = [race_a, race_b]
            .iter()
            .filter(|space| {
                store
                    .inspect_space_bundle_for_test(**space, at(600))
                    .unwrap()
                    .2
                    == Some(racer.owner)
            })
            .count();
        assert_eq!(member_count, 1);
    }

    #[test]
    fn complete_join_ledger_conflict_exact_retry_not_joined_and_unseen_poison() {
        // A-B-A: cùng operation_id sang space khác là Conflict
        // generic, B Pending nguyên, intent tươi B qua, retry A
        // vẫn ack. ExactRetry sổ mà bundle chưa joined: abort
        // không ack. Bundle đã joined mà sổ Unseen: poison.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let space_a = SpaceId::new();
        let (invite_a, attempt_a) = pending_space(&store, &endpoint, &f, &r, space_a);
        let intent_a = join_pending_space(&endpoint, &f, &r, space_a, invite_a, attempt_a, 0x41);
        let space_b = SpaceId::new();
        let (invite_b, attempt_b) = pending_space(&store, &endpoint, &f, &r, space_b);
        // Cùng operation_id, fingerprint khác.
        let mut conflict = join_intent(0x42);
        conflict.operation_id = intent_a.operation_id;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                space_b,
                invite_b,
                r.owner,
                attempt_b,
                conflict,
                owner_snapshot(&f, space_b, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        // Cùng operation_id + fingerprint, target khác.
        let mut conflict_same_fingerprint = join_intent(0x43);
        conflict_same_fingerprint.operation_id = intent_a.operation_id;
        conflict_same_fingerprint.fingerprint = intent_a.fingerprint;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                space_b,
                invite_b,
                r.owner,
                attempt_b,
                conflict_same_fingerprint,
                owner_snapshot(&f, space_b, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(space_b, at(400))
                .unwrap()
                .8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt: attempt_b,
                outcome: JoinOutcome::Pending,
            })
        );
        join_pending_space(&endpoint, &f, &r, space_b, invite_b, attempt_b, 0x44);
        // join_pending_space hoàn tất ở at(300) nhưng sổ đã ghi
        // at(300) cho A nên mốc bằng nhau vẫn qua; retry A ở 500.
        let retry_a = try_complete(
            &endpoint,
            &f,
            space_a,
            invite_a,
            r.owner,
            attempt_a,
            intent_a,
            owner_snapshot(&f, space_a, Some(r.owner), 1, 2),
            500,
        )
        .unwrap();
        assert_eq!(retry_a.outcome(), CompleteJoinOutcome::AlreadyJoined);

        // ExactRetry sổ nhưng bundle Pending: ghi thẳng một mục
        // Join vào sổ ứng viên trước, complete phải abort không
        // ack, invite Pending nguyên, reject sau vẫn ghi được.
        let other = recipient(&store, &bundle_store);
        let space_c = SpaceId::new();
        let (invite_c, attempt_c) = pending_space(&store, &endpoint, &f, &other, space_c);
        let intent_c = join_intent(0x45);
        let (ledger_fence, recorded) = store
            .record_account_operation(
                &scope_at(&other, 0),
                1,
                duovault_domain::operation_ledger::VerifiedOperationRecordAssertion::from_server_verification(
                    other.owner,
                    intent_c.operation_id.as_uuid(),
                    OperationFamily::Membership,
                    OperationKind::Membership(MembershipOperationKind::Join),
                    OperationTarget::Membership {
                        space_id: space_c,
                        member: other.owner,
                    },
                    None,
                    intent_c.fingerprint,
                    OperationRecordedOutcome::Membership(MembershipRecordedOutcome::Joined),
                    Some(2),
                ),
                at(300),
            )
            .unwrap();
        assert_eq!(ledger_fence, 2);
        assert!(matches!(
            recorded,
            duovault_domain::operation_ledger::AccountOperationLedgerOutcome::Applied { .. }
        ));
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                space_c,
                invite_c,
                other.owner,
                attempt_c,
                intent_c,
                owner_snapshot(&f, space_c, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(space_c, at(400))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.2, None);
        let rejected = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(space_c, invite_c, f.owner, other.owner, attempt_c),
                at(450),
            )
            .unwrap();
        assert_eq!(rejected.outcome(), RejectJoinOutcome::Recorded);

        // Bundle đã joined (fixture) mà sổ Unseen: poison space,
        // generic không ack, sổ ứng viên nguyên.
        let third = recipient(&store, &bundle_store);
        let space_d = SpaceId::new();
        let (invite_d, attempt_d) = pending_space(&store, &endpoint, &f, &third, space_d);
        let intent_d = join_intent(0x46);
        store.seed_already_joined_bundle_for_test(
            space_d,
            f.device,
            third.owner,
            invite_d,
            attempt_d,
            intent_d.alias,
            intent_d.operation_id,
            at(300),
        );
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                space_d,
                invite_d,
                third.owner,
                attempt_d,
                intent_d,
                owner_snapshot(&f, space_d, Some(third.owner), 1, 2),
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(store.inspect_space_bundle_for_test(space_d, at(400)), None);
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(space_d, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                    at(400),
                )
                .unwrap_err(),
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_at(&third, 0), at(400))
                .unwrap(),
            1
        );
    }

    #[test]
    fn complete_join_candidate_ledger_missing_and_corrupt() {
        // Sổ ứng viên thiếu: generic Pending nguyên, genesis sổ
        // rồi intent cũ qua. Sổ hỏng: poison sổ, bundle nguyên,
        // ứng viên khác vẫn join space khác.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let candidate = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &candidate);
        store.remove_ledger_for_test(candidate.owner);
        let intent = join_intent(0x51);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                candidate.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(300))
                .unwrap()
                .0,
            2
        );
        store
            .insert_account_operation_ledger_genesis(
                &scope_at(&candidate, 0),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: 10,
                },
                Uuid::new_v4(),
                OperationIntentFingerprint::from_bytes([0x52; 32]),
                at(0),
            )
            .unwrap();
        let outcome = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            candidate.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);

        let corrupt = recipient(&store, &bundle_store);
        let space = SpaceId::new();
        let (invite_id, attempt) = pending_space(&store, &endpoint, &f, &corrupt, space);
        store.corrupt_ledger_record_for_test(corrupt.owner);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                space,
                invite_id,
                corrupt.owner,
                attempt,
                join_intent(0x53),
                owner_snapshot(&f, space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        let inspected = store.inspect_space_bundle_for_test(space, at(300)).unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.2, None);
        assert!(
            store
                .account_operation_ledger_generation(&scope_at(&corrupt, 0), at(300))
                .is_err()
        );
        let healthy = recipient(&store, &bundle_store);
        let healthy_space = SpaceId::new();
        let (healthy_invite, healthy_attempt) =
            pending_space(&store, &endpoint, &f, &healthy, healthy_space);
        join_pending_space(
            &endpoint,
            &f,
            &healthy,
            healthy_space,
            healthy_invite,
            healthy_attempt,
            0x54,
        );
    }

    #[test]
    fn complete_join_fence_max_and_ledger_capacity_prevalidate() {
        // Fence space MAX join mới: generic không partial/không
        // poison (hạ fence intent cũ qua); exact-retry ở MAX:
        // AlreadyJoined. Fence sổ MAX / sổ đầy: abort trước
        // mutation; exact-retry khi sổ đầy vẫn ack.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_intent(0x61);
        store.set_invite_fence_for_test(f.space, u64::MAX);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(300))
            .unwrap();
        assert_eq!(inspected.0, u64::MAX);
        assert_eq!(inspected.2, None);
        store.set_invite_fence_for_test(f.space, 2);
        let outcome = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        store.set_invite_fence_for_test(f.space, u64::MAX);
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
            400,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(retry.generation(), u64::MAX);
        store.set_invite_fence_for_test(f.space, 3);

        // Fence sổ ứng viên MAX.
        let other = recipient(&store, &bundle_store);
        let space = SpaceId::new();
        let (invite_id, attempt) = pending_space(&store, &endpoint, &f, &other, space);
        let intent = join_intent(0x62);
        store.set_ledger_fence_for_test(other.owner, u64::MAX);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                space,
                invite_id,
                other.owner,
                attempt,
                intent,
                owner_snapshot(&f, space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(space, at(300))
                .unwrap()
                .2,
            None
        );
        store.set_ledger_fence_for_test(other.owner, 1);
        let outcome = try_complete(
            &endpoint,
            &f,
            space,
            invite_id,
            other.owner,
            attempt,
            intent,
            owner_snapshot(&f, space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);

        // Sổ đầy ngay genesis (cap 1): abort trước mutation.
        let full = fx();
        genesis_bundle(&bundle_store, full.owner, full.device);
        ensure_presenter_with_policy(&store, full.owner, full.device, full.session, 1);
        let full_space = SpaceId::new();
        let (full_invite, full_attempt) = pending_space(&store, &endpoint, &f, &full, full_space);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                full_space,
                full_invite,
                full.owner,
                full_attempt,
                join_intent(0x63),
                owner_snapshot(&f, full_space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(full_space, at(300))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.2, None);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_at(&full, 0), at(300))
                .unwrap(),
            1
        );

        // Sổ đầy sau join (cap 2): exact-retry vẫn ack.
        let capped = fx();
        genesis_bundle(&bundle_store, capped.owner, capped.device);
        ensure_presenter_with_policy(&store, capped.owner, capped.device, capped.session, 2);
        let capped_space = SpaceId::new();
        let (capped_invite, capped_attempt) =
            pending_space(&store, &endpoint, &f, &capped, capped_space);
        let capped_intent = join_pending_space(
            &endpoint,
            &f,
            &capped,
            capped_space,
            capped_invite,
            capped_attempt,
            0x64,
        );
        let retry = try_complete(
            &endpoint,
            &f,
            capped_space,
            capped_invite,
            capped.owner,
            capped_attempt,
            capped_intent,
            owner_snapshot(&f, capped_space, Some(capped.owner), 1, 2),
            400,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
    }

    #[test]
    fn complete_join_alias_duplicate_current_and_last_departure() {
        // Alias trùng thành viên hiện tại ở bundle khác hoặc
        // last-departure của chính bundle: generic Pending
        // nguyên; alias tươi qua.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let space_a = SpaceId::new();
        let (invite_a, attempt_a) = pending_space(&store, &endpoint, &f, &r, space_a);
        let intent_a = join_pending_space(&endpoint, &f, &r, space_a, invite_a, attempt_a, 0x71);
        let space_b = SpaceId::new();
        let (invite_b, attempt_b) = pending_space(&store, &endpoint, &f, &r, space_b);
        let mut duplicate = join_intent(0x72);
        duplicate.alias = intent_a.alias;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                space_b,
                invite_b,
                r.owner,
                attempt_b,
                duplicate,
                owner_snapshot(&f, space_b, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(space_b, at(400))
                .unwrap()
                .2,
            None
        );
        let outcome = try_complete(
            &endpoint,
            &f,
            space_b,
            invite_b,
            r.owner,
            attempt_b,
            join_intent(0x73),
            owner_snapshot(&f, space_b, None, 1, 1),
            400,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);

        // Last-departure alias trong chính bundle đích.
        let other = recipient(&store, &bundle_store);
        let space_c = SpaceId::new();
        let (invite_c, attempt_c) = pending_space(&store, &endpoint, &f, &other, space_c);
        let departed_alias = WatermarkAliasId::new();
        store.seed_last_departure_alias_for_test(space_c, departed_alias, at(250));
        let mut duplicate_departed = join_intent(0x74);
        duplicate_departed.alias = departed_alias;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                space_c,
                invite_c,
                other.owner,
                attempt_c,
                duplicate_departed,
                owner_snapshot(&f, space_c, None, 2, 3),
                300,
            )
            .unwrap_err(),
        );
        let outcome = try_complete(
            &endpoint,
            &f,
            space_c,
            invite_c,
            other.owner,
            attempt_c,
            join_intent(0x75),
            owner_snapshot(&f, space_c, None, 2, 3),
            300,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        let inspected = store
            .inspect_space_bundle_for_test(space_c, at(300))
            .unwrap();
        assert_eq!(inspected.6, 2);
        assert_eq!(inspected.7, 4);
    }

    #[test]
    fn complete_join_duplicate_lifecycle_operation_id_prevalidated_no_poison() {
        // lifecycle_operation_id trùng thao tác cuối vòng đời
        // (lần rời gần nhất): pre-validate abort generic trước
        // mutation — invite Pending nguyên, membership rỗng,
        // fence nguyên, không poison; cùng intent đổi
        // lifecycle_operation_id khác thì join được.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x76);
        let departure_operation_id =
            store.simulate_member_departure_for_test(f.space, r.device, at(450));
        // Lời mời mới cho ứng viên khác: fence 3 -> phát hành 4
        // -> tiêu hao Pending 5; vòng đời epoch 2/policy 3.
        let candidate = recipient(&store, &bundle_store);
        let issued = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(f.space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                3,
                at(500),
            )
            .unwrap();
        assert_eq!(issued.generation(), 4);
        let attempt = JoinAttemptId::new();
        let consumed = endpoint
            .consume_invite(
                &scope_at(&candidate, 0),
                assertion(f.space, issued.invite_id(), &candidate, attempt),
                at(600),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 5);
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
        let mut duplicate = join_intent(0x77);
        duplicate.lifecycle_operation_id = departure_operation_id;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                f.space,
                issued.invite_id(),
                candidate.owner,
                attempt,
                duplicate,
                owner_snapshot(&f, f.space, None, 2, 3),
                700,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(700))
            .unwrap();
        assert_eq!(inspected.0, 5);
        assert_eq!(inspected.1, None);
        assert_eq!(inspected.2, None);
        assert_eq!(inspected.6, 2);
        assert_eq!(inspected.7, 3);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: candidate.owner,
                attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        // Không poison: cùng operation_id/alias/fingerprint,
        // chỉ lifecycle_operation_id tươi thì Joined.
        let mut fresh = duplicate;
        fresh.lifecycle_operation_id = LifecycleOperationId::new();
        let outcome = try_complete(
            &endpoint,
            &f,
            f.space,
            issued.invite_id(),
            candidate.owner,
            attempt,
            fresh,
            owner_snapshot(&f, f.space, None, 2, 3),
            700,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(outcome.generation(), 6);
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(700))
            .unwrap();
        assert_eq!(inspected.1, Some(candidate.owner));
        assert_eq!(inspected.2, Some(candidate.owner));
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: candidate.owner,
                attempt,
                outcome: JoinOutcome::Accepted,
            })
        );
    }

    #[test]
    fn complete_join_poison_tamper_each_aggregate() {
        // Tamper từng aggregate/mốc chéo + journal: lần take kế
        // tiếp lệch bất biến chéo -> poison slot kèm tombstone
        // scan-facts trích từ bundle, generic mọi op trên chính
        // space poison. THAY ĐỔI HÀNH VI CÓ CHỦ ĐÍCH (thu hẹp
        // blast radius poison): pin cũ assert join mới ở space
        // lành bị chặn toàn cục vì bundle poison còn tồn tại; nay
        // space poison đã biết facts không liên quan KHÔNG chặn
        // join mới nữa — healthy join dưới đây phải Joined đúng
        // fence/journal/sổ. Chỉ tombstone không biết facts mới
        // còn chặn toàn cục (test riêng).
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let tampers: [fn(&InMemoryDevStore, SpaceId); 6] = [
            InMemoryDevStore::tamper_lifecycle_owner_for_test,
            InMemoryDevStore::tamper_membership_space_for_test,
            InMemoryDevStore::tamper_config_owner_for_test,
            InMemoryDevStore::tamper_config_member_joined_at_for_test,
            InMemoryDevStore::tamper_lifecycle_member_for_test,
            InMemoryDevStore::tamper_invite_slot_binding_for_test,
        ];
        let mut first_poisoned_space = None;
        for (index, tamper) in tampers.iter().enumerate() {
            let candidate = recipient(&store, &bundle_store);
            let space = SpaceId::new();
            first_poisoned_space.get_or_insert(space);
            let (invite_id, attempt) = pending_space(&store, &endpoint, &f, &candidate, space);
            tamper(&store, space);
            assert_generic(
                try_complete(
                    &endpoint,
                    &f,
                    space,
                    invite_id,
                    candidate.owner,
                    attempt,
                    join_intent(0x80 + index as u8),
                    owner_snapshot(&f, space, None, 1, 1),
                    300,
                )
                .unwrap_err(),
            );
            assert_eq!(store.inspect_space_bundle_for_test(space, at(300)), None);
            // Space poison vẫn generic mọi op (không heal): đọc
            // fence, hủy, từ chối, tiêu hao đều một mã generic.
            assert_generic(
                endpoint
                    .generation(
                        &scope_at(&f, 0),
                        bundle_for(space, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                        at(300),
                    )
                    .unwrap_err(),
            );
            assert_generic(
                endpoint
                    .cancel_invite(
                        &scope_at(&f, 0),
                        cancel_assertion(space, invite_id, f.owner),
                        at(300),
                    )
                    .unwrap_err(),
            );
            assert_generic(
                endpoint
                    .reject_join(
                        &scope_at(&f, 0),
                        reject_assertion(space, invite_id, f.owner, candidate.owner, attempt),
                        at(300),
                    )
                    .unwrap_err(),
            );
            assert_consume_invalid(
                endpoint
                    .consume_invite(
                        &scope_at(&candidate, 0),
                        assertion(space, invite_id, &candidate, attempt),
                        at(300),
                    )
                    .unwrap_err(),
            );
        }
        // Tamper journal của space đã joined: exact-retry chạm
        // take lệch bất biến -> poison kèm tombstone thành
        // viên/alias của lần join đó, generic không ack.
        let journal_member = recipient(&store, &bundle_store);
        let journal_space = SpaceId::new();
        let (journal_invite, journal_attempt) =
            pending_space(&store, &endpoint, &f, &journal_member, journal_space);
        let journal_intent = join_pending_space(
            &endpoint,
            &f,
            &journal_member,
            journal_space,
            journal_invite,
            journal_attempt,
            0x8F,
        );
        store.tamper_join_effect_journal_for_test(journal_space);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                journal_space,
                journal_invite,
                journal_member.owner,
                journal_attempt,
                journal_intent,
                owner_snapshot(&f, journal_space, Some(journal_member.owner), 1, 2),
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store.inspect_space_bundle_for_test(journal_space, at(400)),
            None
        );
        // Join mới ở space lành qua được dù bảy space poison đã
        // biết facts còn tồn tại: Joined fence 3, journal đúng
        // bốn bản ghi, sổ ứng viên fence 2.
        let healthy = recipient(&store, &bundle_store);
        let healthy_space = SpaceId::new();
        let (healthy_invite, healthy_attempt) =
            pending_space(&store, &endpoint, &f, &healthy, healthy_space);
        let healthy_intent = join_intent(0x90);
        let outcome = try_complete(
            &endpoint,
            &f,
            healthy_space,
            healthy_invite,
            healthy.owner,
            healthy_attempt,
            healthy_intent,
            owner_snapshot(&f, healthy_space, None, 1, 1),
            300,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(outcome.generation(), 3);
        let inspected = store
            .inspect_space_bundle_for_test(healthy_space, at(300))
            .unwrap();
        assert_eq!(inspected.0, 3);
        assert_eq!(inspected.2, Some(healthy.owner));
        assert_eq!(inspected.3, Some(healthy_intent.alias));
        let journal = store
            .inspect_join_effect_journal_for_test(healthy_space)
            .unwrap();
        assert_eq!(journal.len(), 4);
        assert_eq!(
            journal
                .iter()
                .map(|record| record.kind())
                .collect::<Vec<_>>(),
            vec![
                JoinEffectKind::AuditMemberJoined,
                JoinEffectKind::NotifyOwner,
                JoinEffectKind::NotifyMember,
                JoinEffectKind::CancelInvites,
            ]
        );
        assert_eq!(
            journal
                .iter()
                .map(|record| record.target_account())
                .collect::<Vec<_>>(),
            vec![None, Some(f.owner), Some(healthy.owner), None]
        );
        assert!(journal.iter().all(|record| record.occurred_at() == at(300)
            && record.lifecycle_operation_id() == healthy_intent.lifecycle_operation_id));
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_at(&healthy, 0), at(300))
                .unwrap(),
            2
        );
        // Phát hành trên space poison cũng generic (op còn lại;
        // để sau healthy join cho khỏi chạm trần issue limiter).
        assert_generic(
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(
                        first_poisoned_space.unwrap(),
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    2,
                    at(300),
                )
                .unwrap_err(),
        );
    }
    #[test]
    fn complete_join_poison_tombstone_candidate_cap_counts_member() {
        // Ứng viên trong tombstone vẫn đếm suất trần free 3:
        // 1 lành + 1 poisoned thì join thứ ba qua; thành
        // 2 lành + 1 poisoned thì join thứ tư chặn generic một
        // mã invite.invalid, Pending/fence nguyên, exact-retry
        // space lành vẫn ack khi đang chạm trần + có poison.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let healthy_one = SpaceId::new();
        let (invite_one, attempt_one) = pending_space(&store, &endpoint, &f, &r, healthy_one);
        let intent_one = join_pending_space(
            &endpoint,
            &f,
            &r,
            healthy_one,
            invite_one,
            attempt_one,
            0xA1,
        );
        let poisoned = SpaceId::new();
        let (invite_poisoned, attempt_poisoned) =
            pending_space(&store, &endpoint, &f, &r, poisoned);
        join_pending_space(
            &endpoint,
            &f,
            &r,
            poisoned,
            invite_poisoned,
            attempt_poisoned,
            0xA2,
        );
        poison_space_via_config_tamper(&store, &endpoint, &f, poisoned, invite_poisoned);
        // 1 lành + 1 tombstone = 2 suất: join thứ ba qua.
        let healthy_two = SpaceId::new();
        let (invite_two, attempt_two) = pending_space(&store, &endpoint, &f, &r, healthy_two);
        let outcome = try_complete(
            &endpoint,
            &f,
            healthy_two,
            invite_two,
            r.owner,
            attempt_two,
            join_intent(0xA3),
            owner_snapshot(&f, healthy_two, None, 1, 1),
            400,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(outcome.generation(), 3);
        // 2 lành + 1 tombstone = chạm trần 3: join thứ tư chặn
        // generic, Pending/fence nguyên không partial.
        let fourth = SpaceId::new();
        let (invite_fourth, attempt_fourth) = pending_space(&store, &endpoint, &f, &r, fourth);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                fourth,
                invite_fourth,
                r.owner,
                attempt_fourth,
                join_intent(0xA4),
                owner_snapshot(&f, fourth, None, 1, 1),
                500,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(fourth, at(500))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.2, None);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt: attempt_fourth,
                outcome: JoinOutcome::Pending,
            })
        );
        // Exact-retry space lành vẫn ack AlreadyJoined.
        let retry = try_complete(
            &endpoint,
            &f,
            healthy_one,
            invite_one,
            r.owner,
            attempt_one,
            intent_one,
            owner_snapshot(&f, healthy_one, Some(r.owner), 1, 2),
            500,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(retry.generation(), 3);
    }

    #[test]
    fn complete_join_poison_tombstone_alias_current_and_last_departure_blocks() {
        // Alias trùng alias thành viên hiện tại trong tombstone
        // VÀ alias trùng last-departure trong tombstone đều chặn
        // generic một mã; alias khác qua được (chứng minh facts
        // đã biết, không phải unknown chặn toàn cục, và không
        // rỗng mặc định).
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        // Alias hiện tại trong tombstone.
        let r = recipient(&store, &bundle_store);
        let poisoned = SpaceId::new();
        let (invite_poisoned, attempt_poisoned) =
            pending_space(&store, &endpoint, &f, &r, poisoned);
        let intent_poisoned = join_pending_space(
            &endpoint,
            &f,
            &r,
            poisoned,
            invite_poisoned,
            attempt_poisoned,
            0xB1,
        );
        poison_space_via_config_tamper(&store, &endpoint, &f, poisoned, invite_poisoned);
        let other = recipient(&store, &bundle_store);
        let healthy = SpaceId::new();
        let (invite_healthy, attempt_healthy) =
            pending_space(&store, &endpoint, &f, &other, healthy);
        let mut duplicate_current = join_intent(0xB2);
        duplicate_current.alias = intent_poisoned.alias;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                healthy,
                invite_healthy,
                other.owner,
                attempt_healthy,
                duplicate_current,
                owner_snapshot(&f, healthy, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(healthy, at(400))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.2, None);
        let outcome = try_complete(
            &endpoint,
            &f,
            healthy,
            invite_healthy,
            other.owner,
            attempt_healthy,
            join_intent(0xB3),
            owner_snapshot(&f, healthy, None, 1, 1),
            400,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        // Alias last-departure trong tombstone.
        let departed_space = SpaceId::new();
        let (invite_departed, _attempt_departed) =
            pending_space(&store, &endpoint, &f, &other, departed_space);
        let departed_alias = WatermarkAliasId::new();
        store.seed_last_departure_alias_for_test(departed_space, departed_alias, at(250));
        poison_space_via_config_tamper(&store, &endpoint, &f, departed_space, invite_departed);
        let third = recipient(&store, &bundle_store);
        let healthy_two = SpaceId::new();
        let (invite_two, attempt_two) = pending_space(&store, &endpoint, &f, &third, healthy_two);
        let mut duplicate_departed = join_intent(0xB4);
        duplicate_departed.alias = departed_alias;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                healthy_two,
                invite_two,
                third.owner,
                attempt_two,
                duplicate_departed,
                owner_snapshot(&f, healthy_two, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        let outcome = try_complete(
            &endpoint,
            &f,
            healthy_two,
            invite_two,
            third.owner,
            attempt_two,
            join_intent(0xB5),
            owner_snapshot(&f, healthy_two, None, 1, 1),
            400,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        assert_eq!(outcome.generation(), 3);
        // Cả hai alias trong cùng một tombstone (thành viên
        // hiện tại sau rejoin + last-departure trước đó): trùng
        // từng alias đều chặn trên cùng một lần thử Pending,
        // alias tươi qua.
        let rejoined_member = recipient(&store, &bundle_store);
        let rejoined_space = SpaceId::new();
        let (invite_rejoined, attempt_rejoined) =
            pending_space(&store, &endpoint, &f, &rejoined_member, rejoined_space);
        let departed_alias_two = WatermarkAliasId::new();
        store.seed_last_departure_alias_for_test(rejoined_space, departed_alias_two, at(250));
        let intent_rejoined = join_intent(0xB6);
        let outcome = try_complete(
            &endpoint,
            &f,
            rejoined_space,
            invite_rejoined,
            rejoined_member.owner,
            attempt_rejoined,
            intent_rejoined,
            owner_snapshot(&f, rejoined_space, None, 2, 3),
            300,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        poison_space_via_config_tamper(&store, &endpoint, &f, rejoined_space, invite_rejoined);
        let healthy_three = SpaceId::new();
        let (invite_three, attempt_three) =
            pending_space(&store, &endpoint, &f, &third, healthy_three);
        for (byte, duplicate_alias) in [(0xB7, intent_rejoined.alias), (0xB8, departed_alias_two)] {
            let mut duplicate = join_intent(byte);
            duplicate.alias = duplicate_alias;
            assert_generic(
                try_complete(
                    &endpoint,
                    &f,
                    healthy_three,
                    invite_three,
                    third.owner,
                    attempt_three,
                    duplicate,
                    owner_snapshot(&f, healthy_three, None, 1, 1),
                    500,
                )
                .unwrap_err(),
            );
        }
        let outcome = try_complete(
            &endpoint,
            &f,
            healthy_three,
            invite_three,
            third.owner,
            attempt_three,
            join_intent(0xB9),
            owner_snapshot(&f, healthy_three, None, 1, 1),
            500,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
    }

    #[test]
    fn complete_join_poison_tombstone_member_union_membership_lifecycle_divergence() {
        // Tập thành viên tombstone là hợp bảo thủ hai phía:
        // membership bị thay rỗng nhưng vòng đời còn khai ứng
        // viên, và vòng đời khai người khác nhưng membership còn
        // ứng viên — cả hai phía ứng viên vẫn đếm suất (join 2
        // lành nữa là chạm trần, join nữa chặn generic). Chỉ
        // lấy một phía sẽ cho join thứ tư qua oan.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        for (index, tamper) in [
            InMemoryDevStore::tamper_membership_space_for_test as fn(&InMemoryDevStore, SpaceId),
            InMemoryDevStore::tamper_lifecycle_member_for_test,
        ]
        .iter()
        .enumerate()
        {
            let r = recipient(&store, &bundle_store);
            let poisoned = SpaceId::new();
            let (invite_poisoned, attempt_poisoned) =
                pending_space(&store, &endpoint, &f, &r, poisoned);
            join_pending_space(
                &endpoint,
                &f,
                &r,
                poisoned,
                invite_poisoned,
                attempt_poisoned,
                0x61 + index as u8,
            );
            tamper(&store, poisoned);
            assert_generic(
                endpoint
                    .cancel_invite(
                        &scope_at(&f, 0),
                        cancel_assertion(poisoned, invite_poisoned, f.owner),
                        at(400),
                    )
                    .unwrap_err(),
            );
            assert_eq!(store.inspect_space_bundle_for_test(poisoned, at(400)), None);
            for byte in [0x63, 0x64] {
                let space = SpaceId::new();
                let (invite_id, attempt) = pending_space(&store, &endpoint, &f, &r, space);
                join_pending_space(
                    &endpoint,
                    &f,
                    &r,
                    space,
                    invite_id,
                    attempt,
                    byte + index as u8 * 0x10,
                );
            }
            let fourth = SpaceId::new();
            let (invite_fourth, attempt_fourth) = pending_space(&store, &endpoint, &f, &r, fourth);
            assert_generic(
                try_complete(
                    &endpoint,
                    &f,
                    fourth,
                    invite_fourth,
                    r.owner,
                    attempt_fourth,
                    join_intent(0x65 + index as u8 * 0x10),
                    owner_snapshot(&f, fourth, None, 1, 1),
                    500,
                )
                .unwrap_err(),
            );
            let inspected = store
                .inspect_space_bundle_for_test(fourth, at(500))
                .unwrap();
            assert_eq!(inspected.0, 2);
            assert_eq!(inspected.2, None);
        }
    }

    #[test]
    fn complete_join_active_divergent_bundle_counts_cap_without_take() {
        // PoC đảo ngược finding scan `Active`: ứng viên join
        // space P rồi bundle P bị tamper lệch mà KHÔNG take P
        // (không op nào trên P, chưa poison) — suất P vẫn phải
        // đếm hợp bảo thủ membership/vòng đời như tombstone.
        // Ba chiều lệch: (1) membership rỗng/sai space, vòng đời
        // còn ứng viên; (2) vòng đời khai ứng viên, membership
        // khai người khác; (3) membership còn ứng viên, vòng đời
        // khai người khác. Mỗi chiều: join thêm 2 space lành qua
        // được (suất P + 1 lành chưa chạm trần 3 lúc join thứ
        // hai), join thứ tư chạm trần chặn generic đúng lúc một
        // mã invite.invalid, Pending/fence nguyên; P vẫn Active
        // lệch nguyên trạng (scan không take/poison P). Chỉ đếm
        // membership như trước fix thì chiều (1)/(2) cho join
        // thứ tư qua oan vượt FREE_MAX_JOINED_SPACES.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        for (index, tamper) in [
            InMemoryDevStore::tamper_membership_space_for_test as fn(&InMemoryDevStore, SpaceId),
            InMemoryDevStore::tamper_membership_member_for_test,
            InMemoryDevStore::tamper_lifecycle_member_for_test,
        ]
        .iter()
        .enumerate()
        {
            // Limiter mới mỗi chiều: 4 lần phát hành/chiều trên
            // cùng chủ sẽ chạm trần issue 10/giờ ở chiều thứ ba.
            let limiter = limiter();
            let generation_limiter = gen_limiter();
            let endpoint = InviteEndpoint::new(
                &store,
                &bundle_store,
                &limiter,
                &generation_limiter,
                MAX_AGE,
            );
            let r = recipient(&store, &bundle_store);
            let divergent = SpaceId::new();
            let (invite_divergent, attempt_divergent) =
                pending_space(&store, &endpoint, &f, &r, divergent);
            join_pending_space(
                &endpoint,
                &f,
                &r,
                divergent,
                invite_divergent,
                attempt_divergent,
                0x71 + index as u8 * 0x10,
            );
            tamper(&store, divergent);
            // Lệch đúng chiều kỳ vọng, bundle vẫn Active chưa
            // poison: inspected.1 vòng đời, inspected.2
            // membership.
            let inspected = store
                .inspect_space_bundle_for_test(divergent, at(400))
                .unwrap();
            match index {
                0 => {
                    assert_eq!(inspected.1, Some(r.owner));
                    assert_eq!(inspected.2, None);
                }
                1 => {
                    assert_eq!(inspected.1, Some(r.owner));
                    assert!(inspected.2.is_some_and(|member| member != r.owner));
                }
                _ => {
                    assert!(inspected.1.is_some_and(|member| member != r.owner));
                    assert_eq!(inspected.2, Some(r.owner));
                }
            }
            // Không take P: join tiếp 2 space lành đều qua.
            for byte in [0x72, 0x73] {
                let space = SpaceId::new();
                let (invite_id, attempt) = pending_space(&store, &endpoint, &f, &r, space);
                join_pending_space(
                    &endpoint,
                    &f,
                    &r,
                    space,
                    invite_id,
                    attempt,
                    byte + index as u8 * 0x10,
                );
            }
            // Suất P + 2 lành = chạm trần 3: join thứ tư chặn
            // generic, Pending/fence nguyên không partial.
            let fourth = SpaceId::new();
            let (invite_fourth, attempt_fourth) = pending_space(&store, &endpoint, &f, &r, fourth);
            assert_generic(
                try_complete(
                    &endpoint,
                    &f,
                    fourth,
                    invite_fourth,
                    r.owner,
                    attempt_fourth,
                    join_intent(0x74 + index as u8 * 0x10),
                    owner_snapshot(&f, fourth, None, 1, 1),
                    500,
                )
                .unwrap_err(),
            );
            let inspected = store
                .inspect_space_bundle_for_test(fourth, at(500))
                .unwrap();
            assert_eq!(inspected.0, 2);
            assert_eq!(inspected.2, None);
            assert_eq!(
                inspected.8,
                Some(InviteState::Consumed {
                    by: r.owner,
                    attempt: attempt_fourth,
                    outcome: JoinOutcome::Pending,
                })
            );
            // P vẫn Active lệch nguyên trạng sau scan: scan
            // không take/poison/heal bundle lệch.
            assert!(
                store
                    .inspect_space_bundle_for_test(divergent, at(500))
                    .is_some()
            );
        }
    }

    #[test]
    fn complete_join_poison_after_mutation_tombstone_reflects_joined_member_alias() {
        // Poison ở trạng thái bundle đã mutate sang joined
        // (membership/vòng đời thành viên + lời mời Accepted,
        // sổ ứng viên Unseen -> composite poison không ack):
        // tombstone phải phản ánh member/alias ĐÃ mutate, không
        // phải genesis rỗng — alias đó chặn ứng viên khác và
        // member đó đếm suất. (Nhánh poison sau mutation còn
        // lại của composite — record sổ không Applied/bất biến
        // cuối lệch — không dựng được qua endpoint fake vì
        // pre-validate đuôi infallible; chúng qua cùng helper
        // trích facts từ bundle đã mutate, pin bằng grep/review
        // chứ không tuyên bố test này chạm các nhánh đó.)
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let poisoned = SpaceId::new();
        let (invite_poisoned, attempt_poisoned) =
            pending_space(&store, &endpoint, &f, &r, poisoned);
        let intent_poisoned = join_intent(0xC1);
        store.seed_already_joined_bundle_for_test(
            poisoned,
            f.device,
            r.owner,
            invite_poisoned,
            attempt_poisoned,
            intent_poisoned.alias,
            intent_poisoned.operation_id,
            at(300),
        );
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                poisoned,
                invite_poisoned,
                r.owner,
                attempt_poisoned,
                intent_poisoned,
                owner_snapshot(&f, poisoned, Some(r.owner), 1, 2),
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(store.inspect_space_bundle_for_test(poisoned, at(400)), None);
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_at(&r, 0), at(400))
                .unwrap(),
            1
        );
        // Alias đã mutate trong tombstone chặn ứng viên khác;
        // alias tươi qua.
        let other = recipient(&store, &bundle_store);
        let healthy = SpaceId::new();
        let (invite_healthy, attempt_healthy) =
            pending_space(&store, &endpoint, &f, &other, healthy);
        let mut duplicate = join_intent(0xC2);
        duplicate.alias = intent_poisoned.alias;
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                healthy,
                invite_healthy,
                other.owner,
                attempt_healthy,
                duplicate,
                owner_snapshot(&f, healthy, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        let outcome = try_complete(
            &endpoint,
            &f,
            healthy,
            invite_healthy,
            other.owner,
            attempt_healthy,
            join_intent(0xC3),
            owner_snapshot(&f, healthy, None, 1, 1),
            400,
        )
        .unwrap();
        assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        // Member đã mutate đếm suất: r join thêm 2 lành là chạm
        // trần (1 tombstone + 2), join nữa chặn generic.
        for byte in [0xC4, 0xC5] {
            let space = SpaceId::new();
            let (invite_id, attempt) = pending_space(&store, &endpoint, &f, &r, space);
            join_pending_space(&endpoint, &f, &r, space, invite_id, attempt, byte);
        }
        let fourth = SpaceId::new();
        let (invite_fourth, attempt_fourth) = pending_space(&store, &endpoint, &f, &r, fourth);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                fourth,
                invite_fourth,
                r.owner,
                attempt_fourth,
                join_intent(0xC6),
                owner_snapshot(&f, fourth, None, 1, 1),
                500,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(fourth, at(500))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.2, None);
    }

    #[test]
    fn complete_join_poison_unknown_facts_blocks_new_join_exact_retry_acks() {
        // Tombstone không biết facts (`Active(None)` ngoài
        // critical section, không bundle để trích): join mới
        // chặn toàn cục generic Pending/fence nguyên; exact-
        // retry AlreadyJoined của space lành vẫn ack cả khi có
        // poison đã biết facts lẫn không biết facts ở space
        // khác. Mọi nhánh chặn cùng một invite.invalid.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let healthy = SpaceId::new();
        let (invite_healthy, attempt_healthy) = pending_space(&store, &endpoint, &f, &r, healthy);
        let intent_healthy = join_pending_space(
            &endpoint,
            &f,
            &r,
            healthy,
            invite_healthy,
            attempt_healthy,
            0xD1,
        );
        // Poison đã biết facts không liên quan: exact-retry ack.
        let other = recipient(&store, &bundle_store);
        let known_poisoned = SpaceId::new();
        let (invite_known, _attempt_known) =
            pending_space(&store, &endpoint, &f, &other, known_poisoned);
        poison_space_via_config_tamper(&store, &endpoint, &f, known_poisoned, invite_known);
        let retry = try_complete(
            &endpoint,
            &f,
            healthy,
            invite_healthy,
            r.owner,
            attempt_healthy,
            intent_healthy,
            owner_snapshot(&f, healthy, Some(r.owner), 1, 2),
            400,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        // Unknown-facts: Active(None) -> take poison khai
        // tường minh không biết facts, generic.
        let unknown_candidate = recipient(&store, &bundle_store);
        let unknown_space = SpaceId::new();
        let (invite_unknown, attempt_unknown) =
            pending_space(&store, &endpoint, &f, &unknown_candidate, unknown_space);
        store.set_invite_slot_active_none_for_test(unknown_space);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                unknown_space,
                invite_unknown,
                unknown_candidate.owner,
                attempt_unknown,
                join_intent(0xD2),
                owner_snapshot(&f, unknown_space, None, 1, 1),
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store.inspect_space_bundle_for_test(unknown_space, at(400)),
            None
        );
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        unknown_space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(400),
                )
                .unwrap_err(),
        );
        // Join mới ở space lành bị chặn toàn cục, Pending nguyên.
        let newcomer = recipient(&store, &bundle_store);
        let blocked = SpaceId::new();
        let (invite_blocked, attempt_blocked) =
            pending_space(&store, &endpoint, &f, &newcomer, blocked);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                blocked,
                invite_blocked,
                newcomer.owner,
                attempt_blocked,
                join_intent(0xD3),
                owner_snapshot(&f, blocked, None, 1, 1),
                500,
            )
            .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(blocked, at(500))
            .unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.2, None);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: newcomer.owner,
                attempt: attempt_blocked,
                outcome: JoinOutcome::Pending,
            })
        );
        // Exact-retry vẫn ack dù unknown-facts còn tồn tại.
        let retry = try_complete(
            &endpoint,
            &f,
            healthy,
            invite_healthy,
            r.owner,
            attempt_healthy,
            intent_healthy,
            owner_snapshot(&f, healthy, Some(r.owner), 1, 2),
            500,
        )
        .unwrap();
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        assert_eq!(retry.generation(), 3);
    }

    #[test]
    fn complete_join_fence_max_poison_table_extracts_tombstone_facts() {
        // Bảng fence-MAX: poison qua cancel/reject/consume/
        // issue đều trích tombstone facts từ bundle (reject:
        // alias last-departure của lần thử Pending; ba op còn
        // lại: alias thành viên hiện tại đã joined). Chứng minh
        // bằng alias tombstone chặn ứng viên khác còn alias
        // tươi qua — facts rỗng mặc định sẽ cho alias trùng
        // qua, unknown sẽ chặn cả alias tươi. Mọi lỗi generic
        // một mã, space poison không hồi phục.
        for kind in ["cancel", "reject", "consume", "issue"] {
            let (store, bundle_store, _sessions) = stores();
            let f = fx();
            setup(&store, &bundle_store, &f);
            let limiter = limiter();
            let generation_limiter = gen_limiter();
            let endpoint = InviteEndpoint::new(
                &store,
                &bundle_store,
                &limiter,
                &generation_limiter,
                MAX_AGE,
            );
            let r = recipient(&store, &bundle_store);
            let poisoned = SpaceId::new();
            let (invite_poisoned, attempt_poisoned) =
                pending_space(&store, &endpoint, &f, &r, poisoned);
            let tombstone_alias = if kind == "reject" {
                let departed_alias = WatermarkAliasId::new();
                store.seed_last_departure_alias_for_test(poisoned, departed_alias, at(250));
                departed_alias
            } else {
                join_pending_space(
                    &endpoint,
                    &f,
                    &r,
                    poisoned,
                    invite_poisoned,
                    attempt_poisoned,
                    0xE1,
                )
                .alias
            };
            store.set_invite_fence_for_test(poisoned, u64::MAX);
            match kind {
                "cancel" => assert_generic(
                    endpoint
                        .cancel_invite(
                            &scope_at(&f, 0),
                            cancel_assertion(poisoned, invite_poisoned, f.owner),
                            at(400),
                        )
                        .unwrap_err(),
                ),
                "reject" => assert_generic(
                    endpoint
                        .reject_join(
                            &scope_at(&f, 0),
                            reject_assertion(
                                poisoned,
                                invite_poisoned,
                                f.owner,
                                r.owner,
                                attempt_poisoned,
                            ),
                            at(400),
                        )
                        .unwrap_err(),
                ),
                "consume" => assert_consume_invalid(
                    endpoint
                        .consume_invite(
                            &scope_at(&r, 0),
                            assertion(poisoned, invite_poisoned, &r, attempt_poisoned),
                            at(400),
                        )
                        .unwrap_err(),
                ),
                "issue" => assert_generic(
                    endpoint
                        .issue_invite(
                            &scope_at(&f, 0),
                            bundle_for(
                                poisoned,
                                f.owner,
                                invitable(),
                                InviteDeadlineMode::FromJoin,
                            ),
                            u64::MAX,
                            at(400),
                        )
                        .unwrap_err(),
                ),
                _ => unreachable!("bảng fence-MAX chỉ bốn op"),
            }
            assert_eq!(
                store.inspect_space_bundle_for_test(poisoned, at(400)),
                None,
                "{kind}: space phải poison vĩnh viễn"
            );
            assert_generic(
                endpoint
                    .generation(
                        &scope_at(&f, 0),
                        bundle_for(poisoned, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                        at(400),
                    )
                    .unwrap_err(),
            );
            let other = recipient(&store, &bundle_store);
            let healthy = SpaceId::new();
            let (invite_healthy, attempt_healthy) =
                pending_space(&store, &endpoint, &f, &other, healthy);
            let mut duplicate = join_intent(0xE2);
            duplicate.alias = tombstone_alias;
            assert_generic(
                try_complete(
                    &endpoint,
                    &f,
                    healthy,
                    invite_healthy,
                    other.owner,
                    attempt_healthy,
                    duplicate,
                    owner_snapshot(&f, healthy, None, 1, 1),
                    500,
                )
                .unwrap_err(),
            );
            let outcome = try_complete(
                &endpoint,
                &f,
                healthy,
                invite_healthy,
                other.owner,
                attempt_healthy,
                join_intent(0xE3),
                owner_snapshot(&f, healthy, None, 1, 1),
                500,
            )
            .unwrap();
            assert_eq!(
                outcome.outcome(),
                CompleteJoinOutcome::Joined,
                "{kind}: alias tươi phải qua (tombstone đã biết facts)"
            );
            assert_eq!(outcome.generation(), 3);
        }
    }

    #[test]
    fn complete_join_candidate_inactive_and_config_expiry_overflow() {
        // Ứng viên không Active ở join mới: generic Pending
        // nguyên, Active lại qua. Cấu hình expiry FromJoin tràn
        // deadline tại mốc join: pre-validate abort generic
        // không partial/không poison.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_intent(0x91);
        let snapshot = owner_snapshot(&f, f.space, None, 1, 1);
        let inactive = complete_assertion(
            f.space, invite_id, f.owner, r.owner, attempt, intent, snapshot,
        );
        bundle_store.set_pending_email_test_seam(
            r.owner,
            Some(RestrictionInitiator::Known(Some(r.device))),
        );
        assert_generic(
            endpoint
                .complete_join_fixture(
                    &scope_at(&f, 0),
                    inactive,
                    key_assertion(
                        f.space,
                        &f,
                        r.owner,
                        invite_id,
                        attempt,
                        snapshot,
                        intent.operation_id,
                        290,
                        590,
                    ),
                    at(300),
                )
                .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(300))
                .unwrap()
                .2,
            None
        );
        bundle_store.set_pending_email_test_seam(r.owner, None);
        join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0x92);

        let other = recipient(&store, &bundle_store);
        let space = SpaceId::new();
        let config = duovault_domain::space_config::SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: false,
            },
            duovault_domain::lease::AccessMode::Free,
            Some(
                duovault_domain::space_config::SpaceExpiry::new(
                    i64::MAX,
                    duovault_domain::space_config::ExpiryStart::FromJoin,
                    duovault_domain::lifecycle::ExpiryBehavior::CeaseAccess,
                )
                .unwrap(),
            ),
            true,
            true,
            duovault_domain::space_config::UnknownDevicePolicy::Block,
        )
        .unwrap();
        assert_eq!(
            store
                .insert_space_slot(
                    &scope_at(&f, 0),
                    VerifiedSpaceOwnershipAssertion::from_server_verification(space, f.owner),
                    config,
                    DeleteMode::Recovery24h,
                    at(0),
                )
                .unwrap(),
            0
        );
        let (invite_id, attempt) = pending_join(&endpoint, &f, space, &other);
        assert_generic(
            try_complete(
                &endpoint,
                &f,
                space,
                invite_id,
                other.owner,
                attempt,
                join_intent(0x93),
                owner_snapshot(&f, space, None, 1, 1),
                300,
            )
            .unwrap_err(),
        );
        let inspected = store.inspect_space_bundle_for_test(space, at(300)).unwrap();
        assert_eq!(inspected.0, 2);
        assert_eq!(inspected.2, None);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: other.owner,
                attempt,
                outcome: JoinOutcome::Pending,
            })
        );
    }

    #[test]
    fn complete_join_config_expiry_from_creation_boundary_modes_abort_intact_reject_and_retry() {
        // Space tạo ở at(0), expiry FromCreation 250 giây nên
        // deadline cấu hình là at(250), nằm giữa consume
        // at(200) và complete: deadline-1 qua, đúng deadline
        // chặn ở mọi access mode/hành vi hết hạn (không chỉ
        // TimeLimited), abort generic nguyên trạng và chủ vẫn
        // reject được; exact-retry sau deadline vẫn ack.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        let before = recipient(&store, &bundle_store);
        let before_space = SpaceId::new();
        insert_slot_with_config(
            &store,
            &f,
            before_space,
            space_config_with_expiry(
                AccessMode::Free,
                Some((250, ExpiryStart::FromCreation, ExpiryBehavior::DeleteSpace)),
            ),
        );
        let (invite_id, attempt) = pending_join(&endpoint, &f, before_space, &before);
        let intent = join_intent(0xa1);
        let joined = try_complete(
            &endpoint,
            &f,
            before_space,
            invite_id,
            before.owner,
            attempt,
            intent,
            owner_snapshot(&f, before_space, None, 1, 1),
            249,
        )
        .unwrap();
        assert_eq!(joined.generation(), 3);
        assert_eq!(joined.outcome(), CompleteJoinOutcome::Joined);
        let inspected = store
            .inspect_space_bundle_for_test(before_space, at(249))
            .unwrap();
        assert_eq!(inspected.4, Some(at(249)));
        assert_eq!(inspected.5, Some(at(249)));
        assert_eq!(
            store
                .inspect_join_effect_journal_for_test(before_space)
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_at(&before, 0), at(249))
                .unwrap(),
            2
        );
        // Exact-retry sau deadline: miễn trừ kiểm expiry của
        // đường mới, không đổi fence/sổ/journal.
        for retry_at in [260, 300] {
            let retry = try_complete(
                &endpoint,
                &f,
                before_space,
                invite_id,
                before.owner,
                attempt,
                intent,
                owner_snapshot(&f, before_space, Some(before.owner), 1, 2),
                retry_at,
            )
            .unwrap();
            assert_eq!(retry.generation(), 3);
            assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
        }
        assert_eq!(
            store
                .inspect_join_effect_journal_for_test(before_space)
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope_at(&before, 0), at(300))
                .unwrap(),
            2
        );

        for (index, (access_mode, behavior)) in [
            (AccessMode::Free, ExpiryBehavior::DeleteSpace),
            (
                AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
                ExpiryBehavior::CeaseAccess,
            ),
            (AccessMode::TimeLimited, ExpiryBehavior::CeaseAccess),
        ]
        .into_iter()
        .enumerate()
        {
            let r = recipient(&store, &bundle_store);
            let space = SpaceId::new();
            insert_slot_with_config(
                &store,
                &f,
                space,
                space_config_with_expiry(
                    access_mode,
                    Some((250, ExpiryStart::FromCreation, behavior)),
                ),
            );
            let (invite_id, attempt) = pending_join(&endpoint, &f, space, &r);
            let intent = join_intent(0xa2 + u8::try_from(index).unwrap());
            let bundle_before = store.inspect_space_bundle_for_test(space, at(250)).unwrap();
            assert_eq!(bundle_before.0, 2);
            assert_eq!(bundle_before.2, None);
            assert_eq!(bundle_before.5, None);
            assert_eq!(
                bundle_before.8,
                Some(InviteState::Consumed {
                    by: r.owner,
                    attempt,
                    outcome: JoinOutcome::Pending,
                })
            );
            let journal_before = store.inspect_join_effect_journal_for_test(space).unwrap();
            assert!(journal_before.is_empty());
            let ledger_fence_before = store
                .account_operation_ledger_generation(&scope_at(&r, 0), at(250))
                .unwrap();

            assert_generic(
                try_complete(
                    &endpoint,
                    &f,
                    space,
                    invite_id,
                    r.owner,
                    attempt,
                    intent,
                    owner_snapshot(&f, space, None, 1, 1),
                    250,
                )
                .unwrap_err(),
            );

            // Abort nguyên trạng: không poison (bundle còn đọc
            // được), fence/Pending/journal/sổ ứng viên/mốc
            // tham gia cấu hình giữ nguyên, intent chưa bị đốt
            // trong sổ.
            assert_eq!(
                store.inspect_space_bundle_for_test(space, at(250)),
                Some(bundle_before)
            );
            assert_eq!(
                store.inspect_join_effect_journal_for_test(space),
                Some(journal_before)
            );
            assert_eq!(
                store
                    .account_operation_ledger_generation(&scope_at(&r, 0), at(250))
                    .unwrap(),
                ledger_fence_before
            );
            let (ledger_fence, lookup) = store
                .lookup_account_operation(
                    &scope_at(&r, 0),
                    intent.operation_id.as_uuid(),
                    OperationFamily::Membership,
                    OperationKind::Membership(MembershipOperationKind::Join),
                    OperationTarget::Membership {
                        space_id: space,
                        member: r.owner,
                    },
                    intent.fingerprint,
                    None,
                    at(250),
                )
                .unwrap();
            assert_eq!(ledger_fence, ledger_fence_before);
            assert!(matches!(lookup, OperationLookupOutcome::Unseen));

            // Chủ vẫn reject lần thử Pending sau abort.
            let rejected = endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(space, invite_id, f.owner, r.owner, attempt),
                    at(260),
                )
                .unwrap();
            assert_eq!(rejected.generation(), 3);
            assert_eq!(rejected.outcome(), RejectJoinOutcome::Recorded);
            let inspected = store.inspect_space_bundle_for_test(space, at(260)).unwrap();
            assert_eq!(inspected.2, None);
            assert_eq!(inspected.5, None);
            assert_eq!(
                inspected.8,
                Some(InviteState::Consumed {
                    by: r.owner,
                    attempt,
                    outcome: JoinOutcome::Rejected,
                })
            );
        }
    }

    #[test]
    fn complete_join_config_expiry_from_join_long_lag_and_no_expiry_still_join() {
        // Expiry FromJoin: lag lâu hơn duration vẫn join trước hạn
        // pending độc lập (72h từ consume); mốc tham gia là lúc complete.
        // Cấu hình không expiry cũng không bỏ qua hạn pending.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let complete_at = 100 + INVITE_TTL_SECS + 50;
        assert!(complete_at > 100 + INVITE_TTL_SECS);
        assert!(complete_at < 200 + duovault_domain::invite::PENDING_JOIN_TTL_SECS);

        let from_join = recipient(&store, &bundle_store);
        let from_join_space = SpaceId::new();
        insert_slot_with_config(
            &store,
            &f,
            from_join_space,
            space_config_with_expiry(
                AccessMode::Free,
                Some((600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess)),
            ),
        );
        let (invite_id, attempt) = pending_join(&endpoint, &f, from_join_space, &from_join);
        let joined = try_complete_with_fresh_scope(
            &endpoint,
            &f,
            from_join_space,
            invite_id,
            from_join.owner,
            attempt,
            join_intent(0xa5),
            owner_snapshot(&f, from_join_space, None, 1, 1),
            complete_at,
        )
        .unwrap();
        assert_eq!(joined.generation(), 3);
        assert_eq!(joined.outcome(), CompleteJoinOutcome::Joined);
        let inspected = store
            .inspect_space_bundle_for_test(from_join_space, at(complete_at))
            .unwrap();
        assert_eq!(inspected.2, Some(from_join.owner));
        assert_eq!(inspected.4, Some(at(complete_at)));
        assert_eq!(inspected.5, Some(at(complete_at)));
        assert_eq!(
            store
                .inspect_join_effect_journal_for_test(from_join_space)
                .unwrap()
                .len(),
            4
        );

        let no_expiry = recipient(&store, &bundle_store);
        let no_expiry_space = SpaceId::new();
        insert_slot_with_config(
            &store,
            &f,
            no_expiry_space,
            space_config_with_expiry(AccessMode::Free, None),
        );
        let (invite_id, attempt) = pending_join(&endpoint, &f, no_expiry_space, &no_expiry);
        let joined = try_complete_with_fresh_scope(
            &endpoint,
            &f,
            no_expiry_space,
            invite_id,
            no_expiry.owner,
            attempt,
            join_intent(0xa6),
            owner_snapshot(&f, no_expiry_space, None, 1, 1),
            complete_at,
        )
        .unwrap();
        assert_eq!(joined.generation(), 3);
        assert_eq!(joined.outcome(), CompleteJoinOutcome::Joined);
        let inspected = store
            .inspect_space_bundle_for_test(no_expiry_space, at(complete_at))
            .unwrap();
        assert_eq!(inspected.2, Some(no_expiry.owner));
        assert_eq!(inspected.4, Some(at(complete_at)));
        assert_eq!(inspected.5, Some(at(complete_at)));
    }

    #[test]
    fn complete_join_bundle_primary_cross_check_happy_and_exact_retry() {
        // Chung một SessionLedger cho cả hai store, genesis
        // bundle đúng f.device là primary: Joined rồi
        // exact-retry AlreadyJoined khi hiện tại vẫn
        // Active + primary.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0xA1);
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            owner_snapshot(&f, f.space, Some(r.owner), 1, 2),
            400,
        )
        .unwrap();
        assert_eq!(retry.generation(), 3);
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
    }

    #[test]
    fn complete_join_bundle_primary_mismatch_or_absent_generic_pending_then_fixed_joined() {
        // Snapshot khai Active(Primary) + phiên dev sống,
        // nhưng bundle vắng hoặc presenter chỉ là secondary
        // Active (năm op còn lại qua, riêng complete_join đòi
        // primary): generic invite.invalid, fence/Pending
        // nguyên, không poison; sửa bundle rồi retry cùng
        // intent Joined.
        for presenter_is_secondary in [false, true] {
            let (store, bundle_store, sessions) = stores();
            let f = fx();
            // Không setup(): genesis bundle vắng, hoặc primary
            // là máy khác và f.device là secondary Active.
            if presenter_is_secondary {
                seed_bundle(
                    &bundle_store,
                    two_active_bundle(f.owner, DeviceId::new(), f.device),
                );
            }
            ensure_presenter(&store, f.owner, f.device, f.session);
            insert_slot(&store, &f, f.space);
            let limiter = limiter();
            let generation_limiter = gen_limiter();
            let endpoint = InviteEndpoint::new(
                &store,
                &bundle_store,
                &limiter,
                &generation_limiter,
                MAX_AGE,
            );
            let r = recipient(&store, &bundle_store);
            let (invite_id, attempt) = if presenter_is_secondary {
                pending_join(&endpoint, &f, f.space, &r)
            } else {
                // Bundle vắng: năm op endpoint fail-closed nên
                // dựng Pending thẳng qua kho dev (fixture), chỉ
                // consume phía người nhận qua endpoint.
                let invite_id = InviteId::new();
                store
                    .issue_invite(
                        &scope_at(&f, 0),
                        f.space,
                        0,
                        invite_id,
                        at(100),
                        InviteDeadlineMode::FromJoin,
                        invitable(),
                        at(100),
                    )
                    .unwrap();
                let attempt = JoinAttemptId::new();
                let consumed = endpoint
                    .consume_invite(
                        &scope_at(&r, 0),
                        assertion(f.space, invite_id, &r, attempt),
                        at(200),
                    )
                    .unwrap();
                assert_eq!(consumed.generation(), 2);
                (invite_id, attempt)
            };
            // Secondary Active đọc fence qua; bundle vắng
            // generation cũng generic (probe Active fail-closed).
            if presenter_is_secondary {
                assert_eq!(
                    endpoint
                        .generation(&scope_at(&f, 0), bundle(&f), at(250))
                        .unwrap(),
                    2
                );
            } else {
                assert_generic(
                    endpoint
                        .generation(&scope_at(&f, 0), bundle(&f), at(250))
                        .unwrap_err(),
                );
            }
            let intent = join_intent(0xA2);
            assert_generic(
                try_complete(
                    &endpoint,
                    &f,
                    f.space,
                    invite_id,
                    r.owner,
                    attempt,
                    intent,
                    owner_snapshot(&f, f.space, None, 1, 1),
                    300,
                )
                .unwrap_err(),
            );
            let inspected = store
                .inspect_space_bundle_for_test(f.space, at(300))
                .unwrap();
            assert_eq!(inspected.0, 2);
            assert_eq!(
                inspected.8,
                Some(InviteState::Consumed {
                    by: r.owner,
                    attempt,
                    outcome: JoinOutcome::Pending,
                })
            );
            // Sửa bundle: vắng thì genesis bổ sung đúng
            // f.device; secondary thì wiring lại bundle store
            // đúng primary (cùng ledger) — retry cùng intent.
            let fixed_bundle_store;
            let generation_limiter = gen_limiter();
            let fixed_endpoint = if presenter_is_secondary {
                fixed_bundle_store =
                    new_bundle_store(sessions.clone(), store.grant_ledger_for_test().clone());
                genesis_bundle(&fixed_bundle_store, f.owner, f.device);
                genesis_bundle(&fixed_bundle_store, r.owner, r.device);
                InviteEndpoint::new(
                    &store,
                    &fixed_bundle_store,
                    &limiter,
                    &generation_limiter,
                    MAX_AGE,
                )
            } else {
                genesis_bundle(&bundle_store, f.owner, f.device);
                InviteEndpoint::new(
                    &store,
                    &bundle_store,
                    &limiter,
                    &generation_limiter,
                    MAX_AGE,
                )
            };
            let outcome = try_complete(
                &fixed_endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                owner_snapshot(&f, f.space, None, 1, 1),
                400,
            )
            .unwrap();
            assert_eq!(outcome.generation(), 3);
            assert_eq!(outcome.outcome(), CompleteJoinOutcome::Joined);
        }
    }

    #[test]
    fn complete_join_exact_retry_blocked_after_primary_state_change() {
        // Probe trước phân loại: sau khi join, sổ thiết bị
        // đổi trạng thái (mô phỏng primary đã chuyển máy khác
        // bằng bundle store cùng ledger, primary khác) thì
        // exact-retry generic mất ack AlreadyJoined, fence
        // nguyên; bundle đúng primary hiện tại retry vẫn ack.
        let (store, bundle_store, sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let intent = join_pending_space(&endpoint, &f, &r, f.space, invite_id, attempt, 0xA3);
        let retry_snapshot = owner_snapshot(&f, f.space, Some(r.owner), 1, 2);

        let changed_bundle_store =
            new_bundle_store(sessions.clone(), store.grant_ledger_for_test().clone());
        genesis_bundle(&changed_bundle_store, f.owner, DeviceId::new());
        let generation_limiter = gen_limiter();
        let changed_endpoint = InviteEndpoint::new(
            &store,
            &changed_bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        assert_generic(
            try_complete(
                &changed_endpoint,
                &f,
                f.space,
                invite_id,
                r.owner,
                attempt,
                intent,
                retry_snapshot,
                400,
            )
            .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(400))
                .unwrap()
                .0,
            3
        );
        let retry = try_complete(
            &endpoint,
            &f,
            f.space,
            invite_id,
            r.owner,
            attempt,
            intent,
            retry_snapshot,
            500,
        )
        .unwrap();
        assert_eq!(retry.generation(), 3);
        assert_eq!(retry.outcome(), CompleteJoinOutcome::AlreadyJoined);
    }

    #[test]
    fn complete_join_holds_primary_probe_guard_through_bound() {
        // Pin guard probe giữ qua `complete_join_bound`: thread
        // chính giữ khóa sổ phiên, `complete_join` ở thread khác
        // qua probe primary rồi chặn trong bound khi kiểm phiên
        // presenter (thứ tự bundles -> dev inner -> sessions).
        // Probe primary ở thread thứ ba (thao tác bundle không
        // cần sổ phiên) không xong tới khi nhả sổ phiên; mutation
        // nhả guard probe trước bound làm probe thread xong ngay
        // trong lúc `complete_join` còn chặn ở sổ phiên -> đỏ.
        // Đồng bộ không đoán bằng sleep: lặp spawn probe tới khi
        // một probe chặn — lúc đó chỉ `complete_join` có thể đang
        // giữ bundles (probe trước đã join, thread chính không
        // giữ bundles) và nó không thể đã xong vì sổ phiên còn
        // giữ; deadline chỉ là hàng rào fail-safe.
        let (store, bundle_store, sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);

        let store = std::sync::Arc::new(store);
        let bundle_store = std::sync::Arc::new(bundle_store);
        let limiter = std::sync::Arc::new(limiter);
        let intent = join_intent(0xA4);
        let snapshot = owner_snapshot(&f, f.space, None, 1, 1);
        let owner = Fx {
            owner: f.owner,
            device: f.device,
            session: f.session,
            space: f.space,
        };
        let candidate = r.owner;

        let sessions_guard = sessions.lock().unwrap();
        let (join_tx, join_rx) = std::sync::mpsc::channel();
        let join_store = std::sync::Arc::clone(&store);
        let join_bundle_store = std::sync::Arc::clone(&bundle_store);
        let join_limiter = std::sync::Arc::clone(&limiter);
        let join_thread = std::thread::spawn(move || {
            let generation_limiter = gen_limiter();
            let endpoint = InviteEndpoint::new(
                &join_store,
                &join_bundle_store,
                &join_limiter,
                &generation_limiter,
                MAX_AGE,
            );
            let result = try_complete(
                &endpoint,
                &owner,
                owner.space,
                invite_id,
                candidate,
                attempt,
                intent,
                snapshot,
                300,
            );
            join_tx
                .send(result.map(|outcome| (outcome.generation(), outcome.outcome())))
                .unwrap();
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let (probe_thread, probe_rx) = loop {
            let (probe_tx, probe_rx) = std::sync::mpsc::channel();
            let probe_store = std::sync::Arc::clone(&bundle_store);
            let (account, device) = (f.owner, f.device);
            let probe_thread = std::thread::spawn(move || {
                let result = probe_store.probe_owner_primary_device(account, device, at(300));
                probe_tx.send(result.is_ok()).unwrap();
            });
            match probe_rx.recv_timeout(std::time::Duration::from_millis(200)) {
                Ok(true) => {
                    probe_thread.join().unwrap();
                    assert!(
                        std::time::Instant::now() < deadline,
                        "probe bundle không chặn: guard complete_join không giữ qua bound"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Ok(false) => panic!("probe primary lỗi trong lúc chờ guard"),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    break (probe_thread, probe_rx);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("probe thread chết trong lúc chờ guard")
                }
            }
        };

        // `complete_join` đang chặn trong bound (sổ phiên còn
        // giữ) mà probe bundle vẫn không xong: guard còn giữ.
        assert!(
            probe_rx
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "thao tác bundle xong trong lúc complete_join còn chặn trong bound"
        );
        assert!(
            join_rx.try_recv().is_err(),
            "complete_join xong trong lúc sổ phiên còn giữ"
        );
        drop(sessions_guard);
        assert_eq!(
            join_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
                .unwrap(),
            (3, CompleteJoinOutcome::Joined)
        );
        assert!(
            probe_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            "probe primary lỗi sau khi nhả sổ phiên"
        );
        join_thread.join().unwrap();
        probe_thread.join().unwrap();
    }

    #[test]
    fn reject_join_secondary_active_presenter_passes() {
        // Presenter secondary Active (primary máy khác) qua
        // probe Active: reject_join Recorded, không đòi
        // primary như complete_join.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        seed_bundle(
            &bundle_store,
            two_active_bundle(f.owner, DeviceId::new(), f.device),
        );
        ensure_presenter(&store, f.owner, f.device, f.session);
        insert_slot(&store, &f, f.space);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let r = recipient(&store, &bundle_store);
        let (invite_id, attempt) = pending_join(&endpoint, &f, f.space, &r);
        let outcome = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, invite_id, f.owner, r.owner, attempt),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 3);
        assert_eq!(outcome.outcome(), RejectJoinOutcome::Recorded);
    }

    #[test]
    fn cancel_invite_secondary_active_presenter_passes() {
        // Như reject_join: cancel_invite qua với presenter
        // secondary Active, không đòi primary.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        seed_bundle(
            &bundle_store,
            two_active_bundle(f.owner, DeviceId::new(), f.device),
        );
        ensure_presenter(&store, f.owner, f.device, f.session);
        insert_slot(&store, &f, f.space);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let outcome = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(f.space, issued.invite_id(), f.owner),
                at(200),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 2);
        assert_eq!(outcome.outcome(), CancelOutcome::Cancelled);
    }

    /// Scope tươi cho một thiết bị khác cùng tài khoản, phiên
    /// register thẳng phía kho dev (mô phỏng phiên còn sống
    /// dù bundle đã đổi trạng thái thiết bị).
    fn scope_for_device(
        store: &InMemoryDevStore,
        account: AccountId,
        device: DeviceId,
    ) -> AuthenticatedScope {
        let session = new_session();
        store
            .register_session(account, device, session, at(-1_000), at(1_000_000))
            .unwrap();
        scope_with(account, device, session, 0)
    }

    /// Chủ `f` với presenter `f.device` đã `Revoked` trong
    /// bundle (primary máy khác còn `Active`), phiên presenter
    /// vẫn sống phía kho dev; trả thiết bị primary `Active`
    /// để retry. Slot space đã insert.
    fn revoked_owner_setup(
        store: &InMemoryDevStore,
        bundle_store: &DeviceRegistryBundleStore,
        f: &Fx,
    ) -> DeviceId {
        let primary = DeviceId::new();
        seed_bundle(
            bundle_store,
            revoked_device_bundle(f.owner, primary, f.device, f.device),
        );
        ensure_presenter(store, f.owner, f.device, f.session);
        insert_slot(store, f, f.space);
        primary
    }

    #[test]
    fn five_ops_secondary_active_presenter_pass_each_op() {
        // Cả năm op qua với presenter secondary Active (chủ
        // lẫn người nhận), không đòi primary.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        seed_bundle(
            &bundle_store,
            two_active_bundle(f.owner, DeviceId::new(), f.device),
        );
        ensure_presenter(&store, f.owner, f.device, f.session);
        insert_slot(&store, &f, f.space);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );

        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(250))
                .unwrap(),
            0
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(300))
            .unwrap();
        assert_eq!(issued.generation(), 1);

        let r = fx();
        seed_bundle(
            &bundle_store,
            two_active_bundle(r.owner, DeviceId::new(), r.device),
        );
        ensure_presenter(&store, r.owner, r.device, r.session);
        let attempt = JoinAttemptId::new();
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued.invite_id(), &r, attempt),
                at(400),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 2);
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);

        let rejected = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, issued.invite_id(), f.owner, r.owner, attempt),
                at(500),
            )
            .unwrap();
        assert_eq!(rejected.generation(), 3);
        assert_eq!(rejected.outcome(), RejectJoinOutcome::Recorded);

        let space_b = SpaceId::new();
        insert_slot(&store, &f, space_b);
        let issued_b = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(space_b, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                0,
                at(600),
            )
            .unwrap();
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(space_b, issued_b.invite_id(), f.owner),
                at(700),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 2);
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);
    }

    #[test]
    fn five_ops_revoked_presenter_generic_no_touch_then_active_retry() {
        // Presenter Revoked phiên còn sống: cả năm op generic,
        // kho dev không chạm (fence/trạng thái nguyên), retry
        // bằng máy Active cùng tài khoản qua từng op.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        let primary = revoked_owner_setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let active = scope_for_device(&store, f.owner, primary);
        let r = recipient(&store, &bundle_store);

        // generation + issue: lời mời đầu do máy Active phát.
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(450))
                .unwrap_err(),
        );
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .generation(&active.otp_only_for_test(), bundle(&f), at(450))
                .is_err(),
            "otp_only generation"
        );
        assert_eq!(
            endpoint.generation(&active, bundle(&f), at(450)).unwrap(),
            0
        );
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .issue_invite(&active.otp_only_for_test(), bundle(&f), 0, at(500))
                .is_err(),
            "otp_only issue_invite"
        );
        let first = endpoint
            .issue_invite(&active, bundle(&f), 0, at(500))
            .unwrap();
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(510))
                .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(510))
            .unwrap();
        assert_eq!(inspected.0, 1);
        assert_eq!(inspected.8, Some(InviteState::Active));
        let second = endpoint
            .issue_invite(&active, bundle(&f), 1, at(520))
            .unwrap();
        assert_eq!(second.superseded_invite_id(), Some(first.invite_id()));

        // cancel: Revoked chối nguyên trạng, Active hủy thật.
        assert_generic(
            endpoint
                .cancel_invite(
                    &scope_at(&f, 0),
                    cancel_assertion(f.space, second.invite_id(), f.owner),
                    at(530),
                )
                .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(530))
                .unwrap()
                .0,
            2
        );
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .cancel_invite(
                    &active.otp_only_for_test(),
                    cancel_assertion(f.space, second.invite_id(), f.owner),
                    at(540),
                )
                .is_err(),
            "otp_only cancel_invite"
        );
        let cancelled = endpoint
            .cancel_invite(
                &active,
                cancel_assertion(f.space, second.invite_id(), f.owner),
                at(540),
            )
            .unwrap();
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);
        assert_eq!(cancelled.generation(), 3);

        // reject: Pending do người nhận Active tiêu hao; chủ
        // Revoked từ chối generic, chủ Active Recorded.
        let third = endpoint
            .issue_invite(&active, bundle(&f), 3, at(600))
            .unwrap();
        let attempt = JoinAttemptId::new();
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .consume_invite(
                    &scope_at(&r, 0).otp_only_for_test(),
                    assertion(f.space, third.invite_id(), &r, attempt),
                    at(610),
                )
                .is_err(),
            "otp_only consume_invite"
        );
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, third.invite_id(), &r, attempt),
                at(610),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 5);
        assert_generic(
            endpoint
                .reject_join(
                    &scope_at(&f, 0),
                    reject_assertion(f.space, third.invite_id(), f.owner, r.owner, attempt),
                    at(620),
                )
                .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(620))
            .unwrap();
        assert_eq!(inspected.0, 5);
        assert_eq!(
            inspected.8,
            Some(InviteState::Consumed {
                by: r.owner,
                attempt,
                outcome: JoinOutcome::Pending,
            })
        );
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .reject_join(
                    &active.otp_only_for_test(),
                    reject_assertion(f.space, third.invite_id(), f.owner, r.owner, attempt),
                    at(630),
                )
                .is_err(),
            "otp_only reject_join"
        );
        let rejected = endpoint
            .reject_join(
                &active,
                reject_assertion(f.space, third.invite_id(), f.owner, r.owner, attempt),
                at(630),
            )
            .unwrap();
        assert_eq!(rejected.outcome(), RejectJoinOutcome::Recorded);
        assert_eq!(rejected.generation(), 6);

        // consume: người nhận Revoked Invalid không ăn lời
        // mời, máy Active của người nhận tiêu hao qua;
        // exact-retry ack chỉ khi còn Active.
        let fourth = endpoint
            .issue_invite(&active, bundle(&f), 6, at(700))
            .unwrap();
        let revoked_recipient = fx();
        let recipient_primary = DeviceId::new();
        seed_bundle(
            &bundle_store,
            revoked_device_bundle(
                revoked_recipient.owner,
                recipient_primary,
                revoked_recipient.device,
                revoked_recipient.device,
            ),
        );
        ensure_presenter(
            &store,
            revoked_recipient.owner,
            revoked_recipient.device,
            revoked_recipient.session,
        );
        let attempt_b = JoinAttemptId::new();
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&revoked_recipient, 0),
                    assertion(f.space, fourth.invite_id(), &revoked_recipient, attempt_b),
                    at(710),
                )
                .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(710))
                .unwrap()
                .0,
            7
        );
        let recipient_active = scope_for_device(&store, revoked_recipient.owner, recipient_primary);
        let consumed = endpoint
            .consume_invite(
                &recipient_active,
                assertion(f.space, fourth.invite_id(), &revoked_recipient, attempt_b),
                at(720),
            )
            .unwrap();
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
        let retry = endpoint
            .consume_invite(
                &recipient_active,
                assertion(f.space, fourth.invite_id(), &revoked_recipient, attempt_b),
                at(730),
            )
            .unwrap();
        assert_eq!(
            retry.outcome(),
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Pending,
            }
        );
        assert_consume_invalid(
            endpoint
                .consume_invite(
                    &scope_at(&revoked_recipient, 0),
                    assertion(f.space, fourth.invite_id(), &revoked_recipient, attempt_b),
                    at(740),
                )
                .unwrap_err(),
        );
    }

    #[test]
    fn owner_ops_absent_unknown_corrupt_grandfather_bundle_fail_closed() {
        // Bundle vắng/presenter unknown/corrupt/grandfather:
        // generation/issue/cancel/reject đều generic, fence +
        // trạng thái nguyên (cancel/reject cấm fail-open khi
        // bundle hỏng).
        for variant in 0..4 {
            let (store, bundle_store, _sessions) = stores();
            let f = fx();
            match variant {
                0 => {}
                1 => genesis_bundle(&bundle_store, f.owner, DeviceId::new()),
                2 => {
                    let mut bundle = two_active_bundle(f.owner, DeviceId::new(), f.device);
                    bundle
                        .entries
                        .push(device_entry(f.owner, f.device, 100, None));
                    bundle.entries = sorted_device_entries(bundle.entries);
                    seed_bundle(&bundle_store, bundle);
                }
                _ => seed_bundle(
                    &bundle_store,
                    grandfather_bundle(f.owner, DeviceId::new(), f.device),
                ),
            }
            ensure_presenter(&store, f.owner, f.device, f.session);
            insert_slot(&store, &f, f.space);
            let space_b = SpaceId::new();
            insert_slot(&store, &f, space_b);
            let limiter = limiter();
            let generation_limiter = gen_limiter();
            let endpoint = InviteEndpoint::new(
                &store,
                &bundle_store,
                &limiter,
                &generation_limiter,
                MAX_AGE,
            );
            // Dựng Pending + lời mời Active thẳng qua kho dev
            // (endpoint fail-closed với bundle này).
            let pending_invite = InviteId::new();
            store
                .issue_invite(
                    &scope_at(&f, 0),
                    f.space,
                    0,
                    pending_invite,
                    at(100),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(100),
                )
                .unwrap();
            let active_invite = InviteId::new();
            store
                .issue_invite(
                    &scope_at(&f, 0),
                    space_b,
                    0,
                    active_invite,
                    at(100),
                    InviteDeadlineMode::FromJoin,
                    invitable(),
                    at(100),
                )
                .unwrap();
            let r = recipient(&store, &bundle_store);
            let attempt = JoinAttemptId::new();
            let consumed = endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(f.space, pending_invite, &r, attempt),
                    at(200),
                )
                .unwrap();
            assert_eq!(consumed.generation(), 2);

            assert_generic(
                endpoint
                    .generation(&scope_at(&f, 0), bundle(&f), at(300))
                    .unwrap_err(),
            );
            assert_generic(
                endpoint
                    .issue_invite(&scope_at(&f, 0), bundle(&f), 2, at(300))
                    .unwrap_err(),
            );
            assert_generic(
                endpoint
                    .cancel_invite(
                        &scope_at(&f, 0),
                        cancel_assertion(space_b, active_invite, f.owner),
                        at(300),
                    )
                    .unwrap_err(),
            );
            assert_generic(
                endpoint
                    .reject_join(
                        &scope_at(&f, 0),
                        reject_assertion(f.space, pending_invite, f.owner, r.owner, attempt),
                        at(300),
                    )
                    .unwrap_err(),
            );
            let inspected = store
                .inspect_space_bundle_for_test(f.space, at(300))
                .unwrap();
            assert_eq!(inspected.0, 2);
            assert_eq!(
                inspected.8,
                Some(InviteState::Consumed {
                    by: r.owner,
                    attempt,
                    outcome: JoinOutcome::Pending,
                })
            );
            let inspected_b = store
                .inspect_space_bundle_for_test(space_b, at(300))
                .unwrap();
            assert_eq!(inspected_b.0, 1);
            assert_eq!(inspected_b.8, Some(InviteState::Active));
        }
    }

    #[test]
    fn consume_absent_unknown_corrupt_grandfather_recipient_bundle_invalid() {
        // Bundle người nhận vắng/unknown/corrupt/grandfather:
        // consume Invalid, lời mời không bị ăn; wiring bundle
        // đúng rồi retry cùng attempt qua.
        for variant in 0..4 {
            let (store, bundle_store, sessions) = stores();
            let f = fx();
            setup(&store, &bundle_store, &f);
            let limiter = limiter();
            let generation_limiter = gen_limiter();
            let endpoint = InviteEndpoint::new(
                &store,
                &bundle_store,
                &limiter,
                &generation_limiter,
                MAX_AGE,
            );
            let issued = endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
                .unwrap();
            let r = fx();
            match variant {
                0 => {}
                1 => genesis_bundle(&bundle_store, r.owner, DeviceId::new()),
                2 => {
                    let mut bundle = two_active_bundle(r.owner, DeviceId::new(), r.device);
                    bundle
                        .entries
                        .push(device_entry(r.owner, r.device, 100, None));
                    bundle.entries = sorted_device_entries(bundle.entries);
                    seed_bundle(&bundle_store, bundle);
                }
                _ => seed_bundle(
                    &bundle_store,
                    grandfather_bundle(r.owner, DeviceId::new(), r.device),
                ),
            }
            ensure_presenter(&store, r.owner, r.device, r.session);
            let attempt = JoinAttemptId::new();
            assert_consume_invalid(
                endpoint
                    .consume_invite(
                        &scope_at(&r, 0),
                        assertion(f.space, issued.invite_id(), &r, attempt),
                        at(200),
                    )
                    .unwrap_err(),
            );
            let inspected = store
                .inspect_space_bundle_for_test(f.space, at(200))
                .unwrap();
            assert_eq!(inspected.0, 1);
            assert_eq!(inspected.8, Some(InviteState::Active));

            let fixed_bundle_store;
            let generation_limiter = gen_limiter();
            let fixed_endpoint = if variant == 0 {
                genesis_bundle(&bundle_store, r.owner, r.device);
                InviteEndpoint::new(
                    &store,
                    &bundle_store,
                    &limiter,
                    &generation_limiter,
                    MAX_AGE,
                )
            } else {
                fixed_bundle_store =
                    new_bundle_store(sessions.clone(), store.grant_ledger_for_test().clone());
                genesis_bundle(&fixed_bundle_store, f.owner, f.device);
                genesis_bundle(&fixed_bundle_store, r.owner, r.device);
                InviteEndpoint::new(
                    &store,
                    &fixed_bundle_store,
                    &limiter,
                    &generation_limiter,
                    MAX_AGE,
                )
            };
            let consumed = fixed_endpoint
                .consume_invite(
                    &scope_at(&r, 0),
                    assertion(f.space, issued.invite_id(), &r, attempt),
                    at(300),
                )
                .unwrap();
            assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
            assert_eq!(consumed.generation(), 2);
        }
    }

    #[test]
    fn issue_revoked_presenter_burns_exactly_one_quota_no_supersede() {
        // Admission trước probe: presenter Revoked đốt đúng
        // một mốc quota, không mint/supersede, kho không chạm.
        // 9 phát hành Active + 1 lần Revoked = chạm trần 10;
        // mốc cũ nhất hết cửa sổ thì phát hành lại qua đúng
        // khi chỉ đốt một (đốt >= 2 vẫn chạm trần).
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        let primary = revoked_owner_setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let active = scope_for_device(&store, f.owner, primary);

        let mut last_invite = None;
        for i in 0..9_i64 {
            let issued = endpoint
                .issue_invite(&active, bundle(&f), u64::try_from(i).unwrap(), at(400 + i))
                .unwrap();
            last_invite = Some(issued.invite_id());
        }
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 9, at(500))
                .unwrap_err(),
        );
        // Không supersede/mint: fence + lời mời hiện tại nguyên.
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(500))
            .unwrap();
        assert_eq!(inspected.0, 9);
        assert_eq!(inspected.8, Some(InviteState::Active));
        // Trần đã chạm đúng 10 mốc (9 Active + 1 Revoked).
        assert_generic(
            endpoint
                .issue_invite(&active, bundle(&f), 9, at(501))
                .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(501))
                .unwrap()
                .0,
            9
        );
        // Đúng oldest + 3_600: mốc at(400) hết đếm, còn 9 mốc
        // trong cửa sổ nên phát hành qua và supersede lời mời
        // thứ chín — chứng minh lần Revoked đốt đúng một.
        let fresh_active = scope_with(
            f.owner,
            primary,
            {
                let session = new_session();
                store
                    .register_session(f.owner, primary, session, at(0), at(1_000_000))
                    .unwrap();
                session
            },
            1_000,
        );
        let issued = endpoint
            .issue_invite(&fresh_active, bundle(&f), 9, at(4_000))
            .unwrap();
        assert_eq!(issued.generation(), 10);
        assert_eq!(issued.superseded_invite_id(), last_invite);
    }

    #[test]
    fn issue_stale_and_claim_mismatch_burn_no_quota_and_skip_probe() {
        // Stale/claim lệch chối trước admission + probe: không
        // đốt quota (9 mốc + 2 lần lệch + 1 Active = đúng trần)
        // và không chạm bundle (hoàn tất ngay cả khi guard
        // probe đang giữ khóa bundles ở thread chính).
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        let primary = revoked_owner_setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let active = scope_for_device(&store, f.owner, primary);
        for i in 0..9_i64 {
            let issued = endpoint
                .issue_invite(&active, bundle(&f), u64::try_from(i).unwrap(), at(400 + i))
                .unwrap();
            assert_eq!(issued.generation(), u64::try_from(i + 1).unwrap());
        }

        // Giữ khóa bundles qua guard probe: issue stale và
        // claim lệch ở thread khác vẫn xong ngay (không probe),
        // trong khi issue khớp claim sẽ chặn ở probe.
        let store = std::sync::Arc::new(store);
        let bundle_store = std::sync::Arc::new(bundle_store);
        let limiter = std::sync::Arc::new(limiter);
        let guard = bundle_store
            .probe_active_presenter_device(f.owner, primary, at(500))
            .unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread_store = std::sync::Arc::clone(&store);
        let thread_bundle = std::sync::Arc::clone(&bundle_store);
        let thread_limiter = std::sync::Arc::clone(&limiter);
        let owner = Fx {
            owner: f.owner,
            device: f.device,
            session: f.session,
            space: f.space,
        };
        let thread = std::thread::spawn(move || {
            let generation_limiter = gen_limiter();
            let endpoint = InviteEndpoint::new(
                &thread_store,
                &thread_bundle,
                &thread_limiter,
                &generation_limiter,
                MAX_AGE,
            );
            // Scope stale: verified at(0), now vượt trần tuổi.
            let stale = endpoint.issue_invite(
                &scope_at(&owner, 0),
                bundle(&owner),
                9,
                at(MAX_AGE as i64 + 1),
            );
            // Claim lệch: bundle khai chủ khác scope.
            let mismatch = endpoint.issue_invite(
                &scope_at(&owner, 0),
                bundle_for(
                    owner.space,
                    AccountId::new(),
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                9,
                at(500),
            );
            done_tx.send((stale.is_err(), mismatch.is_err())).unwrap();
        });
        assert_eq!(
            done_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            (true, true),
            "stale/claim lệch chặn ở bundle: probe chạy trước cổng tươi/claim"
        );
        thread.join().unwrap();
        drop(guard);

        // Không đốt quota: phát hành Active thứ mười vẫn qua,
        // thứ mười một chạm trần.
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&active, bundle(&f), 9, at(600))
            .unwrap();
        assert_eq!(issued.generation(), 10);
        assert_generic(
            endpoint
                .issue_invite(&active, bundle(&f), 10, at(601))
                .unwrap_err(),
        );
    }

    #[test]
    fn consume_revoked_recipient_invalid_even_at_join_limit_owner_revoked_ok() {
        // Probe người nhận đứng trước eligibility: Revoked +
        // chạm trần join vẫn Invalid, không bao giờ
        // JoinLimitReached, lời mời không bị ăn; Active chạm
        // trần mới phân biệt JoinLimitReached. Chủ Revoked
        // không chặn consume của người nhận Active (không
        // kiểm máy chủ).
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        let primary = revoked_owner_setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let active = scope_for_device(&store, f.owner, primary);
        let issued = endpoint
            .issue_invite(&active, bundle(&f), 0, at(400))
            .unwrap();

        let r = fx();
        let recipient_primary = DeviceId::new();
        seed_bundle(
            &bundle_store,
            revoked_device_bundle(r.owner, recipient_primary, r.device, r.device),
        );
        ensure_presenter(&store, r.owner, r.device, r.session);
        let attempt = JoinAttemptId::new();
        let at_limit = |recipient: &Fx| {
            assertion_for(
                f.space,
                issued.invite_id(),
                recipient.owner,
                attempt,
                JoinEligibility::JoinLimitReached,
                invitable(),
            )
        };
        assert_consume_invalid(
            endpoint
                .consume_invite(&scope_at(&r, 0), at_limit(&r), at(500))
                .unwrap_err(),
        );
        let recipient_active = scope_for_device(&store, r.owner, recipient_primary);
        assert_join_limit(
            endpoint
                .consume_invite(&recipient_active, at_limit(&r), at(501))
                .unwrap_err(),
        );
        let inspected = store
            .inspect_space_bundle_for_test(f.space, at(501))
            .unwrap();
        assert_eq!(inspected.0, 1);
        assert_eq!(inspected.8, Some(InviteState::Active));
        // Eligible lại cùng attempt: tiêu hao qua dù chủ
        // presenter Revoked (consume không kiểm máy chủ).
        let consumed = endpoint
            .consume_invite(
                &recipient_active,
                assertion(f.space, issued.invite_id(), &r, attempt),
                at(502),
            )
            .unwrap();
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
        assert_eq!(consumed.generation(), 2);
    }

    #[test]
    fn cancel_reject_ack_blocked_after_presenter_revoked() {
        // Exact-retry ack AlreadyCancelled/AlreadyRejected chỉ
        // khi presenter còn Active: máy đã Revoked (phiên còn
        // sống) generic mất ack, fence nguyên; máy Active ack
        // lại được.
        let (store, bundle_store, _sessions) = stores();
        let f = fx();
        let revoked_device = DeviceId::new();
        seed_bundle(
            &bundle_store,
            revoked_device_bundle(f.owner, f.device, revoked_device, revoked_device),
        );
        ensure_presenter(&store, f.owner, f.device, f.session);
        insert_slot(&store, &f, f.space);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let revoked = scope_for_device(&store, f.owner, revoked_device);
        let r = recipient(&store, &bundle_store);

        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(400))
            .unwrap();
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(f.space, issued.invite_id(), f.owner),
                at(410),
            )
            .unwrap();
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);
        let ack = endpoint
            .cancel_invite(
                &scope_at(&f, 0),
                cancel_assertion(f.space, issued.invite_id(), f.owner),
                at(420),
            )
            .unwrap();
        assert_eq!(ack.outcome(), CancelOutcome::AlreadyCancelled);
        assert_generic(
            endpoint
                .cancel_invite(
                    &revoked,
                    cancel_assertion(f.space, issued.invite_id(), f.owner),
                    at(430),
                )
                .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(430))
                .unwrap()
                .0,
            2
        );

        let issued_b = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 2, at(500))
            .unwrap();
        let attempt = JoinAttemptId::new();
        let consumed = endpoint
            .consume_invite(
                &scope_at(&r, 0),
                assertion(f.space, issued_b.invite_id(), &r, attempt),
                at(510),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 4);
        let rejected = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, issued_b.invite_id(), f.owner, r.owner, attempt),
                at(520),
            )
            .unwrap();
        assert_eq!(rejected.outcome(), RejectJoinOutcome::Recorded);
        let ack = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, issued_b.invite_id(), f.owner, r.owner, attempt),
                at(530),
            )
            .unwrap();
        assert_eq!(ack.outcome(), RejectJoinOutcome::AlreadyRejected);
        assert_generic(
            endpoint
                .reject_join(
                    &revoked,
                    reject_assertion(f.space, issued_b.invite_id(), f.owner, r.owner, attempt),
                    at(540),
                )
                .unwrap_err(),
        );
        assert_eq!(
            store
                .inspect_space_bundle_for_test(f.space, at(540))
                .unwrap()
                .0,
            5
        );
        // Máy Active ack lại được sau lần Revoked bị chặn.
        let ack = endpoint
            .reject_join(
                &scope_at(&f, 0),
                reject_assertion(f.space, issued_b.invite_id(), f.owner, r.owner, attempt),
                at(550),
            )
            .unwrap();
        assert_eq!(ack.outcome(), RejectJoinOutcome::AlreadyRejected);
    }

    #[test]
    fn cancel_invite_holds_presenter_probe_guard_through_bound() {
        // Pin guard probe Active giữ qua `cancel_invite_bound`:
        // thread chính giữ khóa sổ phiên, `cancel_invite` ở
        // thread khác qua probe rồi chặn trong bound khi kiểm
        // phiên presenter (thứ tự bundles -> dev inner ->
        // sessions). Probe Active ở thread thứ ba không xong
        // tới khi nhả sổ phiên; mutation nhả guard probe trước
        // bound làm probe thread xong ngay trong lúc cancel còn
        // chặn ở sổ phiên -> đỏ. Đồng bộ như test complete_join:
        // lặp spawn probe tới khi một probe chặn, deadline chỉ
        // là hàng rào fail-safe.
        let (store, bundle_store, sessions) = stores();
        let f = fx();
        setup(&store, &bundle_store, &f);
        let limiter = limiter();
        let generation_limiter = gen_limiter();
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let issued = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let invite_id = issued.invite_id();

        let store = std::sync::Arc::new(store);
        let bundle_store = std::sync::Arc::new(bundle_store);
        let limiter = std::sync::Arc::new(limiter);
        let owner = Fx {
            owner: f.owner,
            device: f.device,
            session: f.session,
            space: f.space,
        };

        let sessions_guard = sessions.lock().unwrap();
        let (cancel_tx, cancel_rx) = std::sync::mpsc::channel();
        let cancel_store = std::sync::Arc::clone(&store);
        let cancel_bundle = std::sync::Arc::clone(&bundle_store);
        let cancel_limiter = std::sync::Arc::clone(&limiter);
        let cancel_thread = std::thread::spawn(move || {
            let generation_limiter = gen_limiter();
            let endpoint = InviteEndpoint::new(
                &cancel_store,
                &cancel_bundle,
                &cancel_limiter,
                &generation_limiter,
                MAX_AGE,
            );
            let result = endpoint.cancel_invite(
                &scope_at(&owner, 0),
                cancel_assertion(owner.space, invite_id, owner.owner),
                at(200),
            );
            cancel_tx
                .send(result.map(|outcome| (outcome.generation(), outcome.outcome())))
                .unwrap();
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let (probe_thread, probe_rx) = loop {
            let (probe_tx, probe_rx) = std::sync::mpsc::channel();
            let probe_store = std::sync::Arc::clone(&bundle_store);
            let (account, device) = (f.owner, f.device);
            let probe_thread = std::thread::spawn(move || {
                let result = probe_store.probe_active_presenter_device(account, device, at(200));
                probe_tx.send(result.is_ok()).unwrap();
            });
            match probe_rx.recv_timeout(std::time::Duration::from_millis(200)) {
                Ok(true) => {
                    probe_thread.join().unwrap();
                    assert!(
                        std::time::Instant::now() < deadline,
                        "probe bundle không chặn: guard cancel không giữ qua bound"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Ok(false) => panic!("probe Active lỗi trong lúc chờ guard"),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    break (probe_thread, probe_rx);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("probe thread chết trong lúc chờ guard")
                }
            }
        };

        assert!(
            probe_rx
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "thao tác bundle xong trong lúc cancel còn chặn trong bound"
        );
        assert!(
            cancel_rx.try_recv().is_err(),
            "cancel xong trong lúc sổ phiên còn giữ"
        );
        drop(sessions_guard);
        assert_eq!(
            cancel_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
                .unwrap(),
            (2, CancelOutcome::Cancelled)
        );
        assert!(
            probe_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            "probe Active lỗi sau khi nhả sổ phiên"
        );
        cancel_thread.join().unwrap();
        probe_thread.join().unwrap();
    }
}
