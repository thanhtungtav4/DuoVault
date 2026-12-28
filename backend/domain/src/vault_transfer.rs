//! Chuyển két trực tiếp giữa hai máy của cùng một tài khoản
//! (FR-02a): aggregate [`VaultTransfer`] sở hữu đúng một câu hỏi —
//! một lần chuyển két đã ghép cặp tại chỗ đang ở pha nào, đã gửi/nhận
//! bao nhiêu byte ciphertext, và nghĩa vụ dọn relay nào còn chờ — và
//! phát hiệu ứng đóng cho tầng gọi thực thi cùng giao dịch. AC-29,
//! AC-31…AC-35 là kịch bản chính module này phục vụ, AC-51 là biên;
//! module **không** tuyên bố AC nào đạt và không tick traceability.
//!
//! Domain **cấm** nhận khóa/bọc khóa, mã ghép cặp/QR, tên tệp, địa
//! chỉ IP, token/vé relay, đường dẫn/URL, email/PII hay nội dung két
//! vào aggregate, bản ghi, khẳng định, hiệu ứng, lỗi hay log: chỉ
//! định danh mờ phía server, kênh đóng, `total_bytes` và tiến trình
//! byte. Ghép cặp, mã hóa kênh, relay thật và kiểm toàn vẹn thật
//! thuộc G1/G2 (không mật mã sản phẩm trước G2); ở đây chúng là
//! khẳng định server đã xác minh (`from_server_verification`), rủi
//! ro tồn dư ghi ở từng constructor. Relay chỉ thấy ciphertext;
//! domain không giữ ciphertext nào.
//!
//! # Kênh, pha, dọn relay
//!
//! Kênh bất biến [`VaultTransferChannel`]: `Local`,
//! `RealtimeRelay`, `StoreAndForward`. Pha
//! [`VaultTransferPhase`]: `Paired -> Transferring ->
//! (StoredOnRelay -> Receiving) -> ReceivedVerified -> Completed`,
//! terminal `Cancelled`/`Expired`/`Invalidated`/`Failed`. Nhánh lưu
//! tạm chỉ cho `StoreAndForward`. [`RelayCleanupState`]:
//! `NotRequired`/`Pending`/`Confirmed`; kênh `Local` không bao giờ
//! `Pending`/`Confirmed`, relay `Completed` không bao giờ
//! `NotRequired` (chưa xác nhận xóa thì không báo đã xóa). Lưu
//! tạm vào `Pending` ngay tại `confirm_receipt` (đích nhận đủ
//! thì xóa ciphertext ở relay, CTO mục 8) nên
//! `ReceivedVerified`/`PromotePending` lưu tạm cleanup là
//! `Pending`/`Confirmed`; relay realtime không bản lưu tạm nên
//! hai pha đó vẫn `NotRequired`, cleanup phát ở thao tác kết
//! thúc. Tiến
//! trình hai trục riêng `sent_bytes`/`received_bytes`, đơn điệu,
//! không vượt `total_bytes`; đạt `total_bytes` **không** tự hoàn
//! tất — chỉ khẳng định toàn vẹn nhận két mới đưa tới
//! `ReceivedVerified`, và chỉ promote ở
//! [`crate::device_registry`] rồi `complete_promotion` mới
//! `Completed`. Con trỏ máy chính không đổi cho tới promote: máy
//! nguồn vẫn là máy chính và giữ két suốt quá trình, kể cả lưu tạm;
//! nội dung thêm vào két sau ảnh chụp chuyển không nằm trong bản
//! chuyển (cảnh báo/tải lại thuộc tầng gọi, đổi ảnh chụp/kênh/cặp
//! máy/consent/phương thức là hủy + khởi tạo grant + ghép cặp tươi).
//!
//! # Khởi tạo: grant tiêu thụ đúng một lần, ghép cặp tại chỗ
//!
//! [`VaultTransfer::create`] tiêu hao grant §4.4 `TransferVault
//! { destination }` **lúc khởi tạo** (không phải lúc promote):
//! máy trình grant = máy nguồn = máy chính hiện tại, phương thức
//! mật khẩu két/sinh trắc, nghĩa vụ rỗng, cờ thử lại đổi email
//! `false`, UUID grant trùng UUID thao tác khởi tạo, và grant
//! bind exact phiên nguồn kỳ vọng `expected_session_binding`
//! (tham số non-`Option` sau ảnh chụp, trước chính sách; grant
//! cũ không bind `None` tự fail `GrantMismatch` trong gắn kết
//! exact đầu tiên, trước nghĩa vụ/phương thức/cửa sổ). Kèm
//! [`VerifiedVaultPairingAssertion`] gắn exact tài khoản/chuyển/
//! thao tác/cặp máy/kênh/ảnh chụp két/`total_bytes`/khai báo dung
//! lượng két ciphertext/consent/mốc và bind exact cùng phiên
//! nguồn kỳ vọng đó (khẳng định không bind/lệch phiên là
//! `AssertionMismatch` trong gắn kết exact, trước cửa sổ):
//! ghép cặp tại chỗ cùng tài khoản đã xác minh phía server — cấm
//! cờ máy khách, cấm ghép cặp từ xa/OTP/passkey, máy phụ không
//! khởi tạo được. Nguồn phải `TrustedPrimary`, đích
//! `TrustedSecondary` (đích chưa tin cậy bị chặn), nguồn khác đích,
//! tài khoản `Active`, hạn chế `None` (chờ đổi email mất email cũ
//! chặn khởi tạo), không chuyển active khác
//! (`other_active_transfer` phải `None`; `Unknown` chặn fail-closed),
//! kênh relay đòi `relay_consent`, dữ liệu di động chỉ khi
//! `cellular_allowed` đã đồng ý tường minh (mặc định phía tầng gọi
//! là Wi-Fi, domain không tự bật), `total_bytes > 0`, khai báo
//! `declared_vault_ciphertext_bytes > 0` ở **mọi** kênh, kênh
//! relay khai báo không vượt
//! [`crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES`] 5 GiB
//! (hằng độc lập, không alias hạn mức free, không phải hạn mức
//! gói/quota) và `total_bytes <=
//! relay_package_cap_bytes(declared)` checked (vượt trần khai
//! báo/trần gói là `PackageCapExceeded`; công thức một nguồn
//! [`relay_package_cap_bytes`], admission relay gọi lại).
//! `manifest_digest` mờ 32 byte khác 0 ở **mọi** kênh (digest 0
//! lúc khởi tạo là `AssertionMismatch`, không thêm biến thể
//! lỗi): digest chỉ ràng nhất quán cùng một manifest qua
//! assertion/aggregate/record/fingerprint Create/hàng rào kỳ
//! vọng và admission relay, **không** chứng minh khai báo đúng
//! dung lượng két thật — thuật toán manifest + xác minh tính
//! thật của khai báo chờ G2, residual #17 chưa đóng. Kênh
//! `Local` không trần gói/khai báo và không quota/số lần nào
//! (AC-34: relay miễn phí, không tính quota space; chống lạm
//! dụng ngoài trần gói là rate-limit/trần phiên tầng gọi). Hai hạn tách riêng đã áp được lưu cùng bản
//! ghi, checked tại khởi tạo (tràn là `Overflow`):
//! `pairing_deadline = created_at + pairing_ttl_secs` cho mọi
//! kênh, và `relay_deadline = created_at +
//! relay_session_ttl_secs` **chỉ** kênh `RealtimeRelay`
//! (`Some` đúng kênh đó, `None` kênh còn lại), neo tại
//! `created_at` — không neo tại `begin_transfer`, không trượt
//! theo tiến trình. [`VaultTransferPolicy`] truyền tường minh mọi
//! trường, không `Default`; giá trị đã chốt CTO-TRANSFER-01
//! (ghép cặp 15 phút, relay realtime 24 giờ, lưu tạm 7 ngày,
//! constructor tầng A [`VaultTransferPolicy::cto`]).
//!
//! # Vòng đời và các cổng pha
//!
//! Hạn governing theo pha/kênh, `now == deadline` là đã hết hạn:
//! `Paired` mọi kênh theo `pairing_deadline` (`begin_transfer`
//! chỉ khi `now < pairing_deadline`, kể cả relay — không bắt đầu
//! sau hạn ghép cặp); `Transferring` kênh `RealtimeRelay` theo
//! `relay_deadline`, kênh `Local` theo `pairing_deadline`,
//! kênh `StoreAndForward` theo hạn upload riêng `created_at + 86400`
//! (CTO-RELAY-02, checked, không trượt). `StoredOnRelay`/`Receiving`
//! theo `retention_deadline`, `mark_stored` bắt buộc trước hạn upload; `ReceivedVerified` theo
//! `received_deadline = received_verified_at +
//! received_verified_ttl_secs` đã áp (CTO 7 ngày, hằng riêng
//! `VAULT_TRANSFER_RECEIVED_VERIFIED_TTL_SECS`), và
//! `PromotePending` vẫn theo cùng `received_deadline` đó (cửa sổ
//! hủy promote CTO 24 giờ, hằng riêng
//! `VAULT_TRANSFER_PROMOTE_CANCEL_WINDOW_SECS`, cửa sổ < TTL).
//!
//! `begin_transfer` `Paired -> Transferring` bởi máy nguồn
//! `TrustedPrimary` trước hạn ghép cặp. `report_progress` ở
//! `Transferring` (máy nguồn, trục gửi) hoặc `Receiving` (máy đích,
//! trục nhận), đơn điệu không vượt tổng; bằng giá trị cũ là
//! `NoChange` **không ghi** (không tăng `generation`, không tiêu
//! hao định danh, không hiệu ứng). `mark_stored` chỉ
//! `StoreAndForward`, gửi đủ tổng, qua
//! [`VerifiedRelayStoredAssertion`] exact bind exact phiên
//! nguồn kỳ vọng `expected_session_binding` non-`Option` sau
//! ảnh chụp, trước chính sách (không bind/lệch phiên là
//! `AssertionMismatch` trong gắn kết exact, trước cửa sổ/ack/
//! pha/hạn ghép cặp/tiến trình; relay chỉ giữ ciphertext),
//! trước hạn ghép cặp, vào `StoredOnRelay` với
//! `retention_deadline = now +
//! retention` đã lưu, checked. `begin_receipt` `StoredOnRelay ->
//! Receiving` bởi máy đích `TrustedSecondary` khi `now <
//! retention_deadline`, đặt lại trục nhận về 0. `confirm_receipt`
//! từ `Transferring` (kênh `Local`/`RealtimeRelay`, gửi đủ) hoặc
//! `Receiving` (nhận đủ) qua
//! [`VerifiedVaultReceiptIntegrityAssertion`] exact bind exact
//! phiên đích kỳ vọng `expected_session_binding` non-`Option`
//! sau ảnh chụp, trước chính sách (không bind/lệch phiên là
//! `AssertionMismatch` trong gắn kết exact, trước cửa sổ/ack/
//! pha, kể cả không phát cleanup lưu tạm) — cấm cờ "đã
//! tải xong" của máy khách — vào `ReceivedVerified`, đặt
//! `received_verified_at`/`received_deadline` checked, **không**
//! mint token hoàn tất (kết cục `ReceiptVerified` chỉ hiệu ứng).
//! Riêng lưu tạm: confirm phát ngay `InvalidateRelaySession` +
//! `DeleteRelayCiphertext` và cleanup vào `Pending` (đích đã
//! nhận đủ, không giữ ciphertext ở relay qua cửa sổ promote);
//! `Local`/realtime không cleanup tại confirm.
//! Đích phải `TrustedSecondary`, con trỏ vẫn máy nguồn, hạn chế
//! `None`; nguồn `TrustedPrimary`, hoặc — chỉ lưu tạm sau khi đã
//! lưu — nguồn `Revoked` vẫn nhận/confirm được trong hạn
//! retention (AC-35). `initiate_promotion` chỉ từ
//! `ReceivedVerified` khi `now <= received_deadline -
//! promote_cancellation_window_secs` đã áp (muộn hơn:
//! `PromoteInitiationTooLate`), bởi máy đích `TrustedSecondary`
//! trình grant exact `PromoteVaultTransfer { destination }`
//! (mật khẩu két/sinh trắc, nghĩa vụ cửa sổ hủy, cửa sổ grant
//! `min(max_evidence, 300)`, bind exact phiên đích kỳ vọng
//! `expected_session_binding` non-`Option` sau ảnh chụp, trước
//! chính sách; grant cũ không bind `None` tự fail
//! `GrantMismatch` trong gắn kết exact đầu tiên, trước nghĩa
//! vụ/phương thức/digest/cửa sổ/pha), nguồn `TrustedPrimary`
//! hoặc
//! `Revoked`, vào `PromotePending` với `promote_initiated_at`/
//! `promote_effective_at = initiated + window` checked — biên
//! `effective == received_deadline` hợp lệ. Trong cửa sổ hủy máy
//! đích chưa thành máy chính, nguồn vẫn máy chính.
//! `effectuate_promotion` nội bộ (`pub(crate)`, chỉ sống trong
//! composite [`VaultTransfer::effectuate_promote_complete`])
//! chỉ `PromotePending` chưa effectuated khi
//! `promote_effective_at <= now <= received_deadline` (trước
//! mốc hiệu lực: `PromoteWindowNotElapsed`; sau deadline:
//! `SessionExpired`), actor hệ thống (`None`) hoặc máy đích ở
//! tầng singles effectuate/complete private/`pub(crate)` nội
//! bộ — composite tự enforce actor đúng máy
//! đích, không nhận actor `None`/presenter nguồn — mint token
//! hoàn tất [`crate::device_registry::VaultTransferCompletion`]
//! bind exact phiên presenter máy đích trong kết cục
//! `PromoteReady` nội bộ: token trường riêng tư, không
//! `Clone`, chỉ aggregate này mint được (`pub(crate)`), tầng
//! gọi ngoài domain không construct/obtain/transplant được
//! (kiểu token/`PromoteReady` vẫn pub nameable). Binding
//! không vào fingerprint/bản ghi/rehydrate/CSDL; domain
//! không thẩm định binding thuộc presenter nào (mint đúng là
//! kỷ luật call-site; composite domain pub với snapshot/
//! binding tự khai là least-privilege, không phải ranh giới
//! chống code độc). `complete_promotion` private nội bộ
//! module (chỉ composite gọi) chỉ
//! `PromotePending` đã effectuated -> `Completed` khi ảnh chụp
//! con trỏ đã là máy đích (promote đã xảy ra cùng giao dịch, xem
//! dưới); relay realtime vào cleanup `Pending` kèm hiệu ứng
//! xóa, lưu tạm giữ nguyên `Pending`/`Confirmed` từ confirm
//! (không phát lại/reset), `Local` `NotRequired`.
//!
//! `cancel` (lý do đóng `UserCancelled`) từ `Paired`/
//! `Transferring`/`StoredOnRelay`/`Receiving` bởi máy nguồn/đích
//! tin cậy đúng vai, và từ `ReceivedVerified`/`PromotePending`
//! bởi nguồn `TrustedPrimary`, đích `TrustedSecondary` hoặc máy
//! thứ ba `TrustedSecondary` (độ tin cậy actor khai trong
//! `actor_trust` của ảnh chụp, nhất quán nguồn/đích/`None`);
//! hủy hai pha sau kèm `RequireVaultWipeOnDevice(destination)`,
//! chạy cả khi chờ đổi email/tài khoản không hoạt động. Đã
//! effectuate là điểm không quay lại: cửa sổ hủy đã kết thúc và
//! token hoàn tất bind exact phiên presenter máy đích đã mint
//! nội bộ composite cho giao dịch effectuate -> promote ->
//! complete nên hủy sau effectuate là `InvalidPhase` — ghi
//! `Cancelled` + wipe trong khi trạng thái đã effectuate vẫn
//! complete được là lách cửa sổ hủy khi tách giao dịch;
//! vô hiệu
//! đích thu hồi vẫn chạy sau effectuate vì sổ thiết bị chặn
//! promote tới đích `Revoked`. `fail`
//! nguyên nhân đóng
//! (`IntegrityMismatch`/`DestinationStorageInsufficient`/
//! `ChannelUnavailable`) chỉ các pha trước `ReceivedVerified`.
//! Hủy/thất bại/hết hạn/vô hiệu ở kênh relay mà đã gửi byte nào
//! hoặc đã lưu tạm thì cleanup vào `Pending` **chỉ từ
//! `NotRequired`** kèm hiệu ứng xóa: đã `Pending` (lưu tạm từ
//! confirm) không phát lại, đã `Confirmed` không reset.
//! `invalidate_destination_revoked` từ mọi pha chưa terminal khi
//! đích đã `Revoked`, không grant; ở
//! `ReceivedVerified`/`PromotePending` kèm
//! `RequireVaultWipeOnDevice` — cờ bền vững giao dù phiên đã vô
//! hiệu, chỉ xóa sau ack wipe G2, chưa ack không báo đã xóa.
//! `observe_time`: `Paired` quá hạn ghép cặp, `Transferring` quá
//! hạn governing của kênh (relay realtime: hạn relay; local/lưu
//! tạm chưa lưu: hạn ghép cặp), `StoredOnRelay`/`Receiving` quá
//! hạn retention thì `Expired` (đúng mốc hạn là đã hết hạn, relay
//! đã gửi byte thì cleanup `Pending`); `ReceivedVerified` tại/
//! sau `received_deadline` thì `Expired` kèm wipe + cleanup
//! relay; `PromotePending` chưa effectuated chỉ **sau**
//! `received_deadline` mới `Expired` kèm wipe + cleanup (tại
//! đúng deadline còn effectuate được nên `NoChange`); đã
//! effectuate đúng hạn thì quan sát sau deadline vẫn `NoChange`
//! (điểm không quay lại như hủy, complete sau deadline vẫn
//! được); trước hạn `NoChange` không ghi.
//! `confirm_relay_cleanup` qua [`VerifiedRelayCleanupAssertion`]
//! exact **không** bind phiên người dùng — khẳng định hệ
//! thống (system attestation) của worker/scheduler dọn dẹp,
//! cố ý sessionless để không brick dọn dẹp khi phiên người
//! dùng đã chết (xóa vật lý gồm versions/delete markers/partial phía
//! relay) đưa `Pending -> Confirmed` ở pha terminal/
//! `Completed` và ở `ReceivedVerified`/`PromotePending` (lưu
//! tạm xác nhận xóa không chờ promote kết thúc, kể cả sau
//! `received_deadline` — đường dọn dẹp); lặp exact là
//! `AlreadyApplied`, lặp bằng thao tác mới cùng trục khi đã
//! `Confirmed` là `NoChange` không ghi. Chờ đổi email chặn
//! create/confirm/promote nhưng dọn dẹp (hủy/thất bại/hết hạn/vô
//! hiệu/xác nhận dọn) vẫn chạy; hạn chế `Unknown` chặn mọi thao
//! tác. Truy vấn [`VaultTransfer::is_active`] là chưa terminal
//! hoặc cleanup còn `Pending`; [`VaultTransfer::closure_state`]
//! suy từ đó cho [`crate::account_closure`] (`Active` nếu active,
//! ngược lại `None`, không tự `Unknown` — `None` chỉ khi CSDL chứng
//! minh không còn chuyển active nào, xem doc module đó).
//!
//! # Thứ tự giao dịch confirm -> initiate -> effectuate -> complete
//!
//! `confirm_receipt` và `initiate_promotion` là hai giao dịch
//! riêng cách nhau bởi TTL nhận/cửa sổ hủy: confirm đặt deadline
//! 7 ngày, initiate tiêu hao grant `PromoteVaultTransfer` tươi và
//! mở cửa sổ hủy 24 giờ (thông báo máy nguồn qua hiệu ứng
//! `NotifyTransferEvent(PromoteInitiated)`). Giao dịch hiệu lực
//! duy nhất, khóa hàng chuyển + sổ thiết bị: orchestrator suy
//! binding phiên presenter từ cùng scope máy đích sẽ trình
//! promote, CAS-check + reuse/burned/capacity trước
//! effectuate (bundle tầng app), đọc ảnh chụp thẩm quyền cùng
//! giao dịch (độ tin cậy chỉ qua
//! [`crate::device_registry::AccountDeviceRegistry::trust_state`])
//! -> composite domain `effectuate_promote_complete` trên bản
//! staged/derived (effectuate nội bộ mint token bind exact
//! phiên presenter máy đích -> promote nội bộ tiêu hao token,
//! không grant, không tiêu hao `SensitiveOperationId` lần
//! nữa, presenter đích `Active` kiểm ở bundle -> complete,
//! snapshot complete dựng nội bộ từ trust state sau promote;
//! `AlreadyApplied` bất kỳ pha là lỗi composite không
//! heal/ack, `Err` có thể mutate một phần nên caller discard
//! cả hai bản staged/derived) -> CAS `generation` **cả hai**
//! aggregate + audit + outbox hiệu ứng đúng một lần + sổ khử
//! trùng lặp, cùng giao dịch đó. Promote/complete reject thì
//! rollback effectuate ở tầng giao dịch; bất kỳ bước nào lỗi
//! hủy toàn bộ: không dời con trỏ một phần, không báo
//! chuyển/xóa trước xác nhận, cấm re-mint token qua request.
//! Token không giữ qua request/giao dịch/phiên khác và không
//! escape khỏi composite; transplant tài khoản/nguồn/đích/
//! ảnh chụp bị sổ thiết bị từ chối nội bộ. Không có đường
//! scheduler sessionless cho effectuate theo thiết kế:
//! effectuate presenter-transaction-only máy đích nội bộ
//! composite (actor `None`/presenter nguồn không được
//! composite chấp nhận), cấm dummy UUID/`Option` bypass,
//! scheduler chỉ observe/expire/fail/invalidate/cleanup.
//! Residual tường minh: composite domain pub — caller có
//! aggregate + snapshot tự khai + binding tự khai vẫn
//! promote được (least-privilege/API discipline, không phải
//! ranh giới chống code độc; visibility
//! `rehydrate`/`from_storage`: mẫu số inventory 49 chỉ
//! đếm hàm mang tên `rehydrate`/`from_storage` (gồm biến
//! thể `rehydrate_with_legacy_provenance`) ở domain/app:
//! 43/49 đã thu `pub(crate)` kèm tripwire `compile_fail`
//! từng hàm + disclaimer blindness ở doc module tương
//! ứng, còn 6 hàm pub trong mẫu số —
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
//! Ba assertion plain bind phiên đã seal `pub(crate)` (tripwire
//! cuối doc module; `_with_session` + dọn relay vẫn `pub`),
//! kiểu token vẫn pub
//! nameable chỉ không construct/obtain ngoài domain.
//! Re-widen protocol: chỉ mở lại `pub` khi adapter wiring
//! thật có caller hợp lệ ngoài crate, ghi rõ caller/lý do
//! ở residual doc, gỡ/điều chỉnh tripwire tương ứng trong
//! cùng thay đổi, giữ cặp record/aggregate cùng mức và
//! review lại; không mở vì tiện test/fixture. Ngoại lệ
//! grandfather tường minh duy nhất:
//! `VaultTransferRecord::from_storage` giữ pub vì fixture
//! app dựng record — Tech Lead đã quyết giữ cặp cùng mức
//! với `VaultTransfer::rehydrate`, không thu hẹp trong
//! đợt này; đây không phải tiền lệ để mở pub vì tiện
//! test/fixture cho hàm khác. Ngoài mẫu số 49
//! domain/app, 2 hàm relay admission
//! `SessionByteMeter::rehydrate`/
//! `RelayAdmissionLedger::rehydrate` (crate relay) đã thu
//! `pub(crate)` kèm tripwire `compile_fail` + disclaimer
//! blindness ở doc module admission của crate relay
//! (không đổi 43/49, không cộng mẫu số; 6 hàm pub trong
//! mẫu số giữ nguyên, residual thứ 7 ngoài mẫu số
//! `SpaceInviteSlot::from_record` đã đóng; residual relay
//! còn lại ghi ở doc module
//! đó, không claim đóng mọi đường forge);
//! `complete_promotion` private chỉ composite gọi, actor
//! `None` của singles effectuate/complete chỉ còn ở
//! private/`pub(crate)` nội bộ domain, composite enforce
//! actor máy đích; bốn system singles pub `fail`/
//! `invalidate_destination_revoked`/`observe_time`/
//! `confirm_relay_cleanup` vẫn nhận actor `None` theo thiết
//! kế sessionless — qua khẳng định worker ở system
//! endpoint tầng app, còn gọi domain trực tiếp với ảnh chụp
//! tự khai là residual tường minh);
//! fake/in-memory, composite G1 thật chưa có).
//! `TransferVault`/`PromoteVaultTransfer` bind phiên ở domain:
//! `create`/`retry_create` đối chiếu exact phiên nguồn kỳ vọng
//! cho cả grant lẫn khẳng định ghép cặp (presenter máy nguồn),
//! `mark_stored` đối chiếu exact phiên nguồn kỳ vọng cho khẳng
//! định lưu tạm relay (presenter máy nguồn),
//! `confirm_receipt` đối chiếu exact phiên đích kỳ vọng cho
//! khẳng định toàn vẹn (presenter máy đích),
//! `initiate_promotion` đối chiếu exact phiên đích kỳ vọng;
//! binding không vào fingerprint/bản ghi/rehydrate/CSDL/hiệu
//! ứng/audit, không getter. Residual: domain chỉ đối chiếu
//! exact hai binding được trình, **không** thẩm định binding
//! thuộc presenter nào hay phiên còn sống không — call-site
//! phải suy `expected_session_binding` từ scope phiên sống
//! của đúng máy trình diện (nguồn khi khởi tạo/thử lại khởi
//! tạo/lưu tạm relay, đích khi confirm/initiate) và mint
//! grant/khẳng định trong chính phiên đó, cấm nhận binding từ
//! request; điều kiện wiring G1: khẳng định lưu tạm phải
//! re-mint được từ xác minh relay tươi trong phiên retry
//! (cùng định danh thao tác dùng lại được), nếu không bind sẽ
//! brick thử lại `mark_stored` sau đăng nhập lại.
//! Endpoint chuyển két fake ở tầng app đã suy expected từ
//! scope, kiểm phiên sống + presenter đúng vai và từ chối
//! generic cho chín thao tác đơn pub + một composite presenter người dùng (ba thao
//! tác grant + confirm + lưu tạm relay + begin/progress/
//! begin-receipt/cancel, effectuate/complete đơn không tồn
//! tại ở endpoint, domain complete private chỉ composite
//! gọi, composite là đường token duy nhất trong crate;
//! khởi tạo/thử lại/lưu tạm/confirm qua đó
//! enforce luôn bind phiên của khẳng định ghép cặp/lưu tạm/
//! toàn vẹn). Khẳng định dọn relay
//! (`VerifiedRelayCleanupAssertion`) cố ý **không** bind
//! phiên người dùng: system attestation của worker/scheduler
//! dọn dẹp sessionless, bind phiên user sẽ brick dọn dẹp khi
//! phiên đã chết — residual là xác thực nội bộ
//! worker/scheduler sessionless + xác minh xóa relay thật
//! (BLOCK sub-scope riêng, cấm dummy UUID/`Option` bypass,
//! không expose `confirm_relay_cleanup` qua endpoint phiên
//! người dùng); sổ tiêu hao grant nguyên tử (atomic grant
//! ledger) đã có trục phiên presenter, chưa nối commit.
//!
//! # Hiệu ứng đóng, thứ tự cố định, đúng một lần
//!
//! Audit luôn đầu, đúng một lần mỗi thao tác ghi. Khởi tạo:
//! `RecordAudit(Initiated { channel })`, thông báo `Initiated`.
//! Lưu tạm: audit + thông báo `StoredOnRelay`. Confirm: audit,
//! (lưu tạm: invalidate -> delete), thông báo `ReceiptVerified`
//! — cùng thứ tự đóng audit -> invalidate -> delete -> notify. Initiate promote: audit
//! `PromoteInitiated` + thông báo `PromoteInitiated`. Effectuate:
//! chỉ audit `PromoteEffectuated`. Complete/hủy/hết hạn/vô hiệu/
//! thất bại: audit tương ứng, (hủy/hết hạn/vô hiệu ở
//! `ReceivedVerified`/`PromotePending`:
//! `RequireVaultWipeOnDevice`), khi cleanup vào `Pending` ở kênh
//! relay: `InvalidateRelaySession` rồi `DeleteRelayCiphertext`,
//! rồi thông báo tương ứng — thứ tự đóng audit -> invalidate ->
//! delete -> notify. Xác nhận dọn: chỉ audit
//! `RelayCleanupConfirmed`. Không audit/thông báo tiến trình,
//! `begin_transfer`/`begin_receipt` không hiệu ứng. Thông báo mang
//! cặp máy nguồn/đích là **chủ thể** sự kiện, không phải người
//! nhận: outbox tầng gọi chốt người nhận tại thời điểm sự kiện
//! trong cùng giao dịch, không suy lại lúc gửi. Phi-hiệu-ứng tường
//! minh: aggregate này không dời con trỏ máy chính/xóa két máy
//! nguồn (sổ thiết bị sở hữu, gồm yêu cầu xóa két máy cũ sau
//! promote), không xoay epoch/hủy lease/phiên, không đụng sao lưu
//! két/cloud/lời mời/passkey/gói, không quota. `NoChange`/
//! `AlreadyApplied` không hiệu ứng.
//!
//! # Thứ tự kiểm cố định
//!
//! Mọi mutation kiểm: chính sách hợp lệ -> đồng hồ đơn điệu (`now`
//! không trước mốc sự kiện cuối, kể cả thử lại) -> ảnh chụp khớp
//! aggregate (tài khoản/con trỏ) -> thẩm quyền đường (tài khoản/
//! hạn chế/độ tin cậy/actor; `Unknown` fail-closed; đường dọn dẹp
//! chấp nhận `Active`|`Inactive`) -> nhận diện thử lại/xung đột ->
//! gắn kết exact grant/khẳng định **trước** cửa sổ -> độ dài cửa
//! sổ checked không vượt trần chính sách -> `observed_at <= now <
//! valid_until` và không quan sát trước mốc sự kiện cuối -> pha/
//! điều kiện trạng thái. `generation`/deadline/độ dài cửa sổ đều
//! checked, tràn fail-closed không đổi trạng thái. Grant/khẳng
//! định tiêu hao theo giá trị kể cả khi bị từ chối.
//!
//! # Idempotency và ngoại lệ tiêu hao thứ sáu/thứ bảy
//!
//! Mọi mutation mang [`VaultTransferOperationId`]; aggregate nhớ
//! một thao tác cuối + fingerprint đóng mọi trục (loại, kênh, cặp
//! máy, ảnh chụp két, tổng, consent, phương thức, actor, nguyên
//! nhân/lý do, trục kết quả của khẳng định, pha/cleanup/tiến trình
//! kết quả, `generation` nền/kết quả exact). Thử lại exact còn là
//! thao tác cuối nhận `AlreadyApplied` không hiệu ứng, chỉ sau ảnh
//! chụp hiện tại + grant/khẳng định tươi đúng mọi trục; khác trục
//! là `OperationConflict`. Tầng gọi khử trùng lặp **vĩnh viễn**
//! `(account_id, operation UUID)` chặn A-B-A và không tái dùng UUID
//! giữa các không gian định danh thao tác cùng tài khoản. **Ngoại
//! lệ tiêu hao thứ sáu**: thử lại khởi tạo exact còn là thao tác
//! cuối qua [`VaultTransfer::retry_create`] trình grant tươi cùng
//! UUID + khẳng định ghép cặp tươi đều bind exact phiên nguồn
//! hiện tại (cùng phiên hay phiên nguồn mới sau đăng nhập lại
//! đều được, binding không vào fingerprint; grant không bind
//! hay bind phiên cũ trình ở phiên mới không ack
//! `GrantMismatch`, khẳng định không bind/bind phiên cũ không
//! ack `AssertionMismatch`) nhận `AlreadyApplied`
//! không tiêu hao lại `SensitiveOperationId`, không hiệu ứng,
//! sổ không coi là xung đột; khởi tạo mới tiêu hao nguyên tử
//! cùng giao dịch/CAS/audit/outbox. **Ngoại lệ tiêu hao thứ
//! bảy**: thử lại `initiate_promotion` exact còn là thao tác
//! cuối trình grant `PromoteVaultTransfer` tươi cùng UUID bind
//! exact phiên đích hiện tại (phiên đích mới ack được, grant
//! không bind/bind phiên cũ không ack) nhận `AlreadyApplied`
//! không tiêu hao lại, không đặt lại `promote_effective_at`,
//! không hiệu ứng; thử lại `effectuate_promotion` exact nhận
//! `AlreadyApplied` **không** mint token lần hai, bất kể binding
//! phiên trình ở lượt thử lại (binding không vào fingerprint).
//! Bị từ chối không tiêu hao định danh thao tác nhưng
//! grant/khẳng định đã trình bị cháy, thử lại tươi cùng UUID được.
//! `NoChange` (tiến trình bằng cũ, quan sát chưa hết hạn, lặp xác
//! nhận dọn) không ghi và không tiêu hao định danh trong
//! aggregate; tầng gọi không ghi CAS/audit/outbox/khử trùng lặp
//! tiêu hao cho lượt `NoChange` đó, nhưng UUID đã trình không tái
//! dùng cho loại thao tác/không gian khác.
//!
//! # Dựng lại từ bản ghi
//!
//! [`VaultTransfer::to_record`]/[`VaultTransfer::rehydrate`] đối
//! chiếu hàng rào kỳ vọng độc lập [`ExpectedVaultTransferBinding`]
//! (tài khoản, chuyển, `generation`, cặp máy, kênh,
//! `total_bytes`, khai báo dung lượng két ciphertext,
//! `manifest_digest`, hai deadline
//! ghép cặp/relay đã áp, deadline retention hiện tại,
//! `received_deadline` và `promote_effective_at`) suy từ
//! hàng chuyển
//! trong CSDL, không chép từ bản ghi/request, kèm chính sách +
//! `now`. Lệch hàng rào là `SnapshotMismatch`. Chính sách trình
//! khi dựng lại chỉ kiểm hợp lệ nội tại, không phán lịch sử: TTL/
//! retention/trần cửa sổ hiện hành khác giá trị đã áp trong bản
//! ghi vẫn dựng lại được, chính sách mới chỉ governing thao tác
//! tiếp theo. Bản ghi bất khả thi fail-closed `InvalidRecord`:
//! pha/kênh/cleanup không tương thích (`Local` cleanup
//! `Pending`/`Confirmed`, `StoredOnRelay`/`Receiving` kênh không
//! lưu tạm, `Completed` relay cleanup `NotRequired`, cleanup
//! `Pending` ở pha trước nhận/kênh không lưu tạm, lưu tạm
//! `ReceivedVerified`/`PromotePending` cleanup `NotRequired`,
//! `manifest_digest` 0 hoặc lệch fingerprint Create (lệch hàng
//! rào kỳ vọng là `SnapshotMismatch`), relay khai báo vượt trần
//! 5 GiB (trần gói tính lại `None`), cleanup `Confirmed` mà fingerprint thao tác cuối không phải
//! `ConfirmRelayCleanup` và không phải thao tác sau confirm lưu
//! tạm (initiate/effectuate/complete/cancel/expire/invalidate
//! giữ nguyên `Confirmed`), khai báo 0 hoặc relay
//! `total_bytes` vượt trần gói tính lại,
//! `Expired` mà `last_event_at` trước hạn governing — hạn
//! retention khi đã lưu tạm (thiếu `retention_deadline` cũng bất
//! khả thi), hạn relay khi relay realtime đã gửi byte hoặc đã
//! bắt đầu truyền (`generation >= 3`: create + begin + observe;
//! hết hạn ở `Paired` chưa gửi là `generation == 2` theo hạn ghép
//! cặp), ngược lại hạn ghép cặp — bất kể cleanup/fingerprint
//! thao tác cuối, cleanup
//! ghi đè không che được mốc hết hạn; observe đúng hạn rồi cleanup
//! cùng giây vẫn hợp lệ), TTL đã lưu vượt trần CTO hoặc
//! `relay < pairing`, `pairing_deadline`/`relay_deadline` lệch
//! phương trình neo `created_at` exact, `relay_deadline`
//! `Some`/`None` lệch kênh, `BeginTransfer` ghi tại/sau hạn ghép
//! cặp, tiến trình vượt tổng hoặc trục nhận chưa đủ ở
//! `ReceivedVerified`/`Completed`, `StoredOnRelay` thiếu
//! `retention_deadline` hoặc lệch `stored_at + retention` đã lưu,
//! mốc không đơn điệu/`last_event_at > now` khi active, phương
//! thức ngoài mật khẩu két/sinh trắc, relay mà consent `false`,
//! fingerprint lệch pha/cleanup/tiến trình/`generation`,
//! `generation` dưới sàn số
//! ghi tối thiểu suy từ pha + cleanup + thao tác cuối (nâng
//! `generation` không lách được các kiểm còn lại), TTL nhận/cửa
//! sổ hủy đã áp vượt trần CTO hoặc cửa sổ >= TTL, cặp trường
//! received/promote lệch pha (thiếu/thừa), `received_deadline !=
//! received_verified_at + TTL` đã áp, `promote_effective_at !=
//! promote_initiated_at + window` đã áp, khởi tạo muộn hơn
//! `received_deadline - window`, `promote_effectuated_at` ngoài
//! `[promote_effective_at, received_deadline]`, `Completed` thiếu
//! trường promote/effectuated, `Cancelled`/`Expired` mang
//! effectuated (hủy/hết hạn sau effectuate bị chặn, điểm không
//! quay lại), `Expired` sai timing theo pha
//! (từ `ReceivedVerified` tại/sau deadline; từ `PromotePending`
//! chỉ sau deadline), fingerprint initiate/effectuate sai actor/
//! phương thức. Sàn chỉ chứng
//! minh số lần ghi tối thiểu, không toàn bộ lịch sử. Aggregate/
//! bản ghi/khẳng định/token/fingerprint/hiệu ứng/kết cục không
//! `Clone`/`Copy`/`Default`/`Serialize`/cache qua request.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của tài
//! khoản, họ `VaultTransfer` (khởi tạo cặp `TransferVault` đúng
//! máy đích, `InitiatePromotion` cặp `PromoteVaultTransfer` đúng
//! máy đích, `EffectuatePromotion` đơn; `NoChange` không ghi sổ)
//! — tra trước thao tác, ghi sau kết cục đã ghi trong cùng giao
//! dịch; ngoại lệ khởi tạo/initiate exact trình grant tươi nhận
//! `ExactRetry` từ sổ, không ghi lại. Module này không đổi hành
//! vi/API vì đích đó.
//!
//! Đích tiêu thụ chỉ thị thiết bị: hiệu ứng
//! [`VaultTransferEffect::RequireVaultWipeOnDevice`] ghi vào sổ
//! [`crate::device_directive::DeviceDirectiveLedger`] của tài
//! khoản trong cùng giao dịch phát hiệu ứng (nguyên nhân
//! `ReceivedVaultDestinationRevoked`); sổ đó sở hữu giao lúc kết
//! nối kế tiếp kể cả khi phiên đã vô hiệu và ack đã xóa két, chưa
//! ack không báo đã xóa. Module này không đổi hành vi/API vì đích
//! đó.
//!
//! # Bất biến phía tầng gọi
//!
//! Mọi giá trị thẩm quyền (ảnh chụp, độ tin cậy chỉ qua
//! `trust_state`, hạn chế, `other_active_transfer`, `now`, hàng
//! rào kỳ vọng, chính sách, `expected_session_binding` của
//! grant/khẳng định khởi tạo/thử lại/lưu tạm/confirm/initiate
//! suy từ scope phiên sống của đúng máy trình diện) suy từ
//! CSDL/cấu
//! hình server cùng giao
//! dịch, không từ request/đồng hồ khách; phiên chỉ-OTP không bao
//! giờ thành máy chính/thiết bị tin cậy. CSDL ràng buộc duy nhất
//! một chuyển active mỗi tài khoản (kể cả cleanup `Pending`) và
//! định danh chuyển/thao tác/ảnh chụp không tái dùng. Chỉ mint
//! khẳng định sau xác minh thật phía server (ghép cặp tại chỗ, lưu
//! ciphertext ở relay, toàn vẹn nhận két, xóa vật lý relay — cơ
//! chế G1/G2), `observed_at` là giờ server xác minh. CAS
//! `generation` + audit + outbox đúng một lần một giao dịch; người
//! nhận thông báo chốt lúc sự kiện. `Debug` đã che mọi định danh/
//! giá trị (aggregate chỉ `generation`), ra ngoài chỉ
//! `public_code` generic duy nhất `vault.transfer_not_available`;
//! cấm đưa `Debug`/`Display` ra API hay log, rate-limit endpoint
//! khởi tạo/ghép cặp/relay/tiến trình/nộp khẳng định thuộc tầng
//! gọi. Trần cửa sổ bằng chứng đã chốt CTO 900 giây, grant khởi tạo/
//! initiate/thử lại theo trần nhỏ hơn 300 (xem
//! [`VaultTransferPolicy`]).
//! Quyết định Tech Lead chờ CTO ratify (residual #17): nguồn
//! `Revoked` vẫn initiate/effectuate được; hủy
//! `ReceivedVerified`/`PromotePending` kèm wipe gồm máy thứ ba
//! `TrustedSecondary`; effectuation ở tầng app là
//! presenter-transaction-only máy đích nội bộ composite
//! (singles effectuate/complete private/`pub(crate)` nội bộ
//! domain còn nhận actor `None`/máy đích,
//! composite tự enforce actor máy đích, presenter nguồn
//! không được chấp nhận, token bind exact phiên presenter
//! máy đích và không escape, không đường scheduler
//! sessionless theo thiết kế); biên
//! `promote_effective_at == received_deadline` hợp lệ (initiate
//! tại `deadline - window`, effectuate tại deadline, observe
//! `PromotePending` tại deadline `NoChange`). Điểm chờ Smith/G1/
//! G2 đóng fail-closed: TTL ghép cặp/relay/lưu tạm/nhận + cửa sổ
//! hủy đã chốt CTO-TRANSFER-01 và tách trường ở domain; residual
//! còn lại là tiêu thụ nguyên tử grant/fence/actor
//! tại commit (sổ grant nguyên tử đã trục phiên presenter
//! nhưng chưa nối commit, khẳng định
//! dọn relay cố ý không bind phiên người dùng — system
//! attestation sessionless, residual xác thực nội bộ
//! worker/scheduler + xác minh xóa relay là BLOCK sub-scope
//! riêng; endpoint chuyển két fake mới enforce trục phiên cho
//! chín thao tác đơn pub + một composite presenter người dùng (ba grant + confirm +
//! lưu tạm relay + begin/progress/begin-receipt/cancel,
//! effectuate/complete đơn không tồn tại ở endpoint, domain
//! complete private chỉ composite gọi, composite là đường
//! token duy nhất trong crate, gồm khẳng định ghép cặp/lưu
//! tạm/toàn vẹn) — domain chỉ
//! đối chiếu exact binding được trình, không thẩm định
//! presenter/phiên sống),
//! người nhận thông báo/email, cơ chế ack wipe G2 và
//! kiểm chứng staging/integration, công nghệ kết nối cục bộ chéo
//! nền tảng,
//! cơ chế ghép cặp/toàn vẹn/ack wipe, người nhận thông báo, cảnh
//! báo nội dung chưa sao lưu/nội dung thêm sau ảnh chụp, kiểm bộ
//! nhớ trống máy đích trước khi bắt đầu (thiếu bộ nhớ là nguyên
//! nhân `fail` đóng, domain không tự đo), tiếp tục sau ngắt bằng
//! ghép cặp lại trong cùng phiên/hạn, và truyền `Local` kéo dài
//! quá 15 phút chết theo hạn ghép cặp (không hưởng hạn relay).
//!
//! ```compile_fail
//! use duovault_domain::vault_transfer::VaultTransferPolicy;
//! let _policy = VaultTransferPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::vault_transfer::VaultTransfer;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VaultTransfer>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::vault_transfer::VaultTransfer;
//! let _transfer = VaultTransfer::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::vault_transfer::VerifiedVaultPairingAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedVaultPairingAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::vault_transfer::VaultTransferRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VaultTransferRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VaultTransferCompletion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VaultTransferCompletion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::device_registry::VaultTransferCompletion;
//! let _token = VaultTransferCompletion::default();
//! ```

//! ```compile_fail
//! use duovault_domain::vault_transfer::VaultTransfer;
//! fn effectuate_single(transfer: &mut VaultTransfer) {
//!     let _ = transfer.effectuate_promotion(
//!         todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! Tripwire complete đơn dưới đây hẹp, trung thực: chỉ đỏ
//! khi một inherent method tên `complete_promotion` trên
//! `VaultTransfer` gọi được từ crate ngoài domain đúng arity
//! 4 (không tính `&mut self`) — hiện fn private chỉ composite
//! nội bộ module gọi. Doctest `compile_fail` từ crate ngoài
//! (kể cả effectuate ở trên) không phân biệt method vắng
//! mặt/private/`pub(crate)`/`cfg(test)`: mọi dạng đó đều
//! không gọi được từ ngoài nên tripwire vẫn xanh như nhau;
//! nó không pin visibility nội bộ nào — mức thu hẹp nội bộ
//! (private so với `pub(crate)` so với `cfg(test)`) dựa vào
//! review, không dựa doctest. Nó cũng không chặn tên
//! khác/rename, arity khác, free function, trait
//! method/impl, receiver khác hay wrapper ở nơi khác; vắng
//! mặt đường complete đơn dựa vào visibility + review,
//! không dựa riêng tripwire.
//!
//! ```compile_fail
//! use duovault_domain::vault_transfer::VaultTransfer;
//! fn complete_single(transfer: &mut VaultTransfer) {
//!     let _ = transfer.complete_promotion(todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! # Tripwire visibility mint plain đã thu hẹp (seal plain bind phiên)
//!
//! Ba bản plain `from_server_verification` (không bind phiên) của
//! `VerifiedVaultPairingAssertion`, `VerifiedRelayStoredAssertion`
//! và `VerifiedVaultReceiptIntegrityAssertion` đã thu xuống
//! `pub(crate)`: caller hợp lệ ngoài crate hiện không có
//! (production app chưa wiring cả plain lẫn `_with_session`; app
//! test negative fixture nay bind phiên khác hẳn scope qua
//! `_with_session`), chỉ nội bộ domain (gồm domain test) gọi.
//! Ngoài crate chỉ còn biến thể
//! `from_server_verification_with_session` tương ứng còn `pub`
//! (khẳng định dọn relay `VerifiedRelayCleanupAssertion` cố ý
//! không bind phiên người dùng, giữ `pub` như residual riêng).
//! Không blanket-seal, không feature/re-export mở lại, không đổi
//! chữ ký/body/`Option<GrantSessionBinding>`. Mỗi block
//! `compile_fail` dưới đây là một path-expression đúng tên hàm đó
//! từ crate ngoài (doctest là external crate nên bắt visibility):
//! nếu mutation mở lại `pub`, path resolve được và block biên dịch
//! thành công, doctest `compile_fail` sẽ đỏ. Disclaimer blindness
//! trung thực: doctest không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng không gọi được
//! từ ngoài đều xanh như nhau, không pin mức visibility nội bộ;
//! tripwire không chặn rename/tên khác, `From`/free function/trait
//! method/wrapper/re-export ở nơi khác, và không chứng minh không
//! còn đường forge/mint nào khác. Mức thu hẹp dựa vào visibility +
//! review + grep inventory, không dựa riêng doctest. Re-widen
//! protocol: chỉ mở lại `pub` khi adapter wiring thật có caller
//! hợp lệ ngoài crate, ghi rõ caller/lý do trong residual doc,
//! gỡ/điều chỉnh tripwire tương ứng trong cùng thay đổi và
//! cross-review; không mở vì tiện test/fixture.
//!
//! Residual trung thực: seal plain **không** giảm bề mặt forge —
//! `_with_session` còn `pub` và
//! `GrantSessionBinding::from_server_session` còn `pub` (chỉ chặn
//! nil) nên caller ngoài crate vẫn mint bind phiên tùy ý được;
//! giá trị là forcing-function compile (cho ba khẳng định này,
//! code ngoài crate không còn đường mint không-bind, phải nêu
//! phiên tường minh) + registry inventory, không claim đóng
//! mint/forge. Aggregate chỉ đối chiếu exact binding được trình
//! với `expected_session_binding`, không thẩm định binding thuộc
//! presenter nào/phiên còn sống — mint đúng phiên là kỷ luật
//! call-site.
//!
//! ```compile_fail
//! let _ = duovault_domain::vault_transfer::VerifiedVaultPairingAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::vault_transfer::VerifiedRelayStoredAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::vault_transfer::VerifiedVaultReceiptIntegrityAssertion::from_server_verification;
//! ```

use std::fmt;

use thiserror::Error;

use crate::account_closure::ActiveVaultTransferState;
use crate::device_registry::{
    AccountDeviceRegistry, DeviceRegistryEffect, DeviceRegistryError, DeviceRegistryOutcome,
    DeviceRegistryPolicy, DeviceRegistrySnapshot, InternalPromotionEvidence,
    VaultTransferCompletion,
};
use crate::ids::DeviceOperationId;
use crate::ids::{AccountId, DeviceId, VaultSnapshotId, VaultTransferId, VaultTransferOperationId};
use crate::invite::UnixSeconds;
use crate::lease::AccountState;
use crate::sensitive_action::{
    AccountRestriction, DeviceTrustState, GrantSessionBinding, ReauthenticationMethod,
    SensitiveAction, SensitiveActionGrant, SensitiveActionObligation,
};

const PUBLIC_CODE: &str = "vault.transfer_not_available";

/// Trần gói relay từ dung lượng két ciphertext khai báo
/// (`declared_vault_ciphertext_bytes`): `declared +
/// floor(declared * 5 / 100) + 16 MiB` (CTO-TRANSFER-01 mục 8,
/// hằng [`crate::cto_policy::RELAY_PACKAGE_CAP_PERCENT`]/
/// [`crate::cto_policy::RELAY_PACKAGE_CAP_FIXED_BYTES`]), mọi
/// cộng đều checked. `declared == 0`, khai báo vượt trần relay
/// [`crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES`] 5 GiB
/// (hằng độc lập không alias hạn mức free, không phải hạn mức
/// gói/quota; trần gói tối đa tại khai báo 5 GiB là
/// 5_653_921_792) hoặc tràn `u64` trả `None` (không nhận gói
/// không khai báo/vượt trần khai báo, không wrap/saturate).
/// Chỉ kênh relay dùng trần này; `Local` không trần khai báo/
/// gói. Làm
/// tròn xuống ở +5% là lựa chọn Tech Lead vì CTO không ghi cách
/// làm tròn, chờ CTO ratify — không đổi khi chưa ratify. Đây là
/// **nguồn công thức duy nhất**: khởi tạo/dựng lại chuyển két ở
/// module này và admission phiên relay ở crate relay đều gọi
/// hàm này, không chép công thức.
#[must_use]
pub fn relay_package_cap_bytes(declared_vault_ciphertext_bytes: u64) -> Option<u64> {
    if declared_vault_ciphertext_bytes == 0
        || declared_vault_ciphertext_bytes > crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES
    {
        return None;
    }
    declared_vault_ciphertext_bytes
        .checked_add(percent_uplift(
            declared_vault_ciphertext_bytes,
            crate::cto_policy::RELAY_PACKAGE_CAP_PERCENT,
        )?)?
        .checked_add(crate::cto_policy::RELAY_PACKAGE_CAP_FIXED_BYTES)
}

/// `floor(base * percent / 100)` tính không tràn: `base =
/// 100q + r` nên phần trăm là `q * percent + floor(r * percent
/// / 100)`, mọi bước đều checked.
fn percent_uplift(base: u64, percent: u32) -> Option<u64> {
    let percent = u64::from(percent);
    (base / 100)
        .checked_mul(percent)?
        .checked_add(base % 100 * percent / 100)
}

/// CTO-RELAY-02: fixed, checked deadline, derived independently of mutable
/// progress. No extra persisted time or policy snapshot can extend it.
#[must_use]
pub const fn store_forward_upload_deadline(created_at: UnixSeconds) -> Option<UnixSeconds> {
    match created_at
        .get()
        .checked_add(crate::cto_policy::RELAY_STORE_FORWARD_UPLOAD_SECS)
    {
        Some(secs) => Some(UnixSeconds::new(secs)),
        None => None,
    }
}

/// Wire-byte budget from the already validated package cap. Local never
/// uses relay; the realtime allowance is unchanged.
#[must_use]
pub fn relay_wire_budget_from_cap(channel: VaultTransferChannel, cap: u64) -> Option<u64> {
    use crate::cto_policy::{
        RELAY_REALTIME_RETRY_PERCENT, RELAY_STORE_FORWARD_RETRY_MIN_BYTES,
        RELAY_STORE_FORWARD_RETRY_PERCENT,
    };
    if cap == 0 || cap > relay_package_cap_bytes(crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES)?
    {
        return None;
    }
    let retry = match channel {
        VaultTransferChannel::Local => return None,
        VaultTransferChannel::RealtimeRelay => percent_uplift(cap, RELAY_REALTIME_RETRY_PERCENT)?,
        VaultTransferChannel::StoreAndForward => {
            percent_uplift(cap, RELAY_STORE_FORWARD_RETRY_PERCENT)?
                .max(RELAY_STORE_FORWARD_RETRY_MIN_BYTES)
        }
    };
    cap.checked_add(retry)
}

/// Separate download allowance, using actual immutable package bytes.
#[must_use]
pub fn store_forward_egress_budget(total_bytes: u64) -> Option<u64> {
    if total_bytes == 0
        || total_bytes > relay_package_cap_bytes(crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES)?
    {
        return None;
    }
    total_bytes
        .checked_mul(2)?
        .checked_add(crate::cto_policy::RELAY_STORE_FORWARD_EGRESS_EXTRA_BYTES)
}

/// Maximum half-open lease for one stored chunk, bounded by retention.
#[must_use]
pub fn store_forward_reader_lease(now: UnixSeconds, retention: UnixSeconds) -> Option<UnixSeconds> {
    if now >= retention {
        return None;
    }
    let end = now
        .get()
        .checked_add(crate::cto_policy::RELAY_STORE_FORWARD_READER_LEASE_SECS)
        .map_or(retention, UnixSeconds::new);
    Some(end.min(retention))
}

/// Both upload attempts and download requests count the actual number of
/// parts, including very short object tails. Operational limits may reject
/// a package before admission; they must never mint extra attempts.
#[must_use]
pub fn store_forward_request_budget(part_count: u64) -> Option<u64> {
    if part_count == 0 {
        return None;
    }
    part_count
        .checked_mul(2)?
        .checked_add(crate::cto_policy::RELAY_STORE_FORWARD_EXTRA_ATTEMPTS)
}

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " (..)"))
            }
        }
    )+};
}
use redacted_debug;

/// Chính sách chuyển két do tầng gọi truyền tường minh: trần độ dài
/// cửa sổ khẳng định/grant, TTL ghép cặp, TTL phiên relay realtime
/// và retention lưu tạm (giây), tách riêng từng hạn. Mọi giá trị đã
/// chốt CTO-TRANSFER-01/CTO-AUTH-01 (ghép cặp
/// [`crate::cto_policy::VAULT_TRANSFER_PAIRING_TTL_SECS`] 900 giây,
/// relay realtime
/// [`crate::cto_policy::VAULT_TRANSFER_RELAY_SESSION_MAX_SECS`]
/// 86_400 giây chỉ kênh `RealtimeRelay` neo tại `created_at`, lưu
/// tạm [`crate::cto_policy::VAULT_TRANSFER_STORE_FORWARD_TTL_SECS`]
/// 7 ngày, trần bằng chứng
/// [`crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS`] 900 giây;
/// constructor tầng A [`VaultTransferPolicy::cto`]). Khẳng định
/// ghép cặp theo trần bằng chứng (tới 900), grant khởi tạo/thử lại
/// exact theo trần nhỏ hơn `min(max_evidence_window_secs,
/// SENSITIVE_GRANT_WINDOW_SECS)` (không quá 300). Không `Default`.
/// Hợp lệ khi mọi trường dương, `pairing_ttl_secs` không vượt trần
/// ghép cặp, `relay_session_ttl_secs` không vượt trần relay và
/// không nhỏ hơn `pairing_ttl_secs`, retention không vượt trần lưu
/// tạm; `validate` thực thi ở mọi mutation + rehydrate (kể cả
/// struct-literal/gán lại trường `pub`/chính sách trình lúc
/// rehydrate, kiểm trước hàng rào; TTL/retention lưu trong record
/// cũng bị trần). TTL/retention đã áp lúc khởi tạo được lưu vào
/// bản ghi và governing lần chuyển đó kể cả khi chính sách server
/// đổi sau.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultTransferPolicy {
    pub max_evidence_window_secs: i64,
    pub pairing_ttl_secs: i64,
    pub relay_session_ttl_secs: i64,
    pub store_forward_retention_secs: i64,
    /// TTL `ReceivedVerified` đã áp lúc khởi tạo: hạn khởi tạo
    /// promote kể từ xác minh nhận đủ (residual #17).
    pub received_verified_ttl_secs: i64,
    /// Cửa sổ hủy promote đã áp lúc khởi tạo: promote chỉ có hiệu
    /// lực sau cửa sổ này không bị hủy (residual #17).
    pub promote_cancellation_window_secs: i64,
}

impl VaultTransferPolicy {
    fn validate(self) -> Result<(), VaultTransferError> {
        if self.max_evidence_window_secs <= 0
            || self.max_evidence_window_secs > crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS
            || self.pairing_ttl_secs <= 0
            || self.pairing_ttl_secs > crate::cto_policy::VAULT_TRANSFER_PAIRING_TTL_SECS
            || self.relay_session_ttl_secs <= 0
            || self.relay_session_ttl_secs
                > crate::cto_policy::VAULT_TRANSFER_RELAY_SESSION_MAX_SECS
            || self.relay_session_ttl_secs < self.pairing_ttl_secs
            || self.store_forward_retention_secs <= 0
            || self.store_forward_retention_secs
                > crate::cto_policy::VAULT_TRANSFER_STORE_FORWARD_TTL_SECS
            || self.received_verified_ttl_secs <= 0
            || self.received_verified_ttl_secs
                > crate::cto_policy::VAULT_TRANSFER_RECEIVED_VERIFIED_TTL_SECS
            || self.promote_cancellation_window_secs <= 0
            || self.promote_cancellation_window_secs
                > crate::cto_policy::VAULT_TRANSFER_PROMOTE_CANCEL_WINDOW_SECS
            || self.promote_cancellation_window_secs >= self.received_verified_ttl_secs
        {
            return Err(VaultTransferError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Kênh truyền đóng, bất biến suốt lần chuyển. Đổi kênh là hủy +
/// khởi tạo grant + ghép cặp tươi, không sửa tại chỗ.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultTransferChannel {
    /// Kết nối cục bộ giữa hai máy (cùng Wi-Fi/kết nối trực tiếp
    /// nền tảng, công nghệ G1).
    Local,
    /// Relay Internet thời gian thực: cả hai máy cùng online, relay
    /// chỉ bộ đệm tạm ciphertext, xóa khi phiên kết thúc.
    RealtimeRelay,
    /// Relay lưu tạm: máy nguồn tải ciphertext lên, máy đích nhận
    /// sau trong hạn retention; không phải sao lưu.
    StoreAndForward,
}

impl VaultTransferChannel {
    const fn is_relay(self) -> bool {
        matches!(self, Self::RealtimeRelay | Self::StoreAndForward)
    }
}

/// Pha đóng của một lần chuyển két.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultTransferPhase {
    /// Đã ghép cặp tại chỗ, chưa bắt đầu truyền.
    Paired,
    /// Đang truyền từ máy nguồn (cục bộ/relay thời gian thực, hoặc
    /// đang tải lên relay lưu tạm).
    Transferring,
    /// Ciphertext đã lưu tạm ở relay, chờ máy đích nhận. Chỉ
    /// `StoreAndForward`.
    StoredOnRelay,
    /// Máy đích đang nhận bản lưu tạm. Chỉ `StoreAndForward`.
    Receiving,
    /// Máy đích đã nhận đủ và kiểm toàn vẹn; chưa khởi tạo
    /// promote. Hết hạn theo `received_deadline` (TTL đã áp lúc
    /// khởi tạo, residual #17); hủy được kèm yêu cầu xóa bản đích.
    ReceivedVerified,
    /// Đã khởi tạo promote, đang trong cửa sổ hủy: máy nguồn vẫn
    /// là máy chính, promote chỉ có hiệu lực tại
    /// `promote_effective_at` qua `effectuate_promotion`. Hủy được
    /// (nguồn/đích/thiết bị tin cậy khác) kèm xóa bản đích; quá
    /// `received_deadline` chưa effectuate thì hết hạn.
    PromotePending,
    /// Promote đã xong, máy đích là máy chính. Cleanup relay có
    /// thể còn `Pending`.
    Completed,
    /// Người dùng hủy trước khi hoàn tất (gồm
    /// `ReceivedVerified`/`PromotePending`, kèm xóa bản đích).
    Cancelled,
    /// Hết hạn phiên hoặc hết hạn retention lưu tạm.
    Expired,
    /// Máy đích bị thu hồi trước khi hoàn tất.
    Invalidated,
    /// Thất bại nguyên nhân đóng trước `ReceivedVerified`.
    Failed,
}

impl VaultTransferPhase {
    const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::Expired | Self::Invalidated | Self::Failed
        )
    }

    const fn is_pre_received_active(self) -> bool {
        matches!(
            self,
            Self::Paired | Self::Transferring | Self::StoredOnRelay | Self::Receiving
        )
    }

    /// Pha đích đã có két toàn vẹn: trục duy nhất cho hủy bởi
    /// actor thứ ba, yêu cầu xóa bản đích khi kết thúc và xác
    /// nhận cleanup relay trước khi promote kết thúc.
    const fn is_received_active(self) -> bool {
        matches!(self, Self::ReceivedVerified | Self::PromotePending)
    }

    /// Pha còn active theo trục pha (chưa kết thúc): trục duy nhất
    /// cho [`VaultTransfer::is_active`] và dựng lại bản ghi; cleanup
    /// relay `Pending` cộng thêm ở tầng aggregate/bản ghi.
    const fn is_active_phase(self) -> bool {
        self.is_pre_received_active() || self.is_received_active()
    }

    /// Pha đã kết thúc: terminal hoặc `Completed`. Cleanup relay
    /// vẫn có thể còn `Pending` ở các pha này.
    const fn is_ended(self) -> bool {
        self.is_terminal() || matches!(self, Self::Completed)
    }
}

/// Trạng thái dọn ciphertext/phiên relay đóng. Chưa `Confirmed`
/// thì không báo đã xóa.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayCleanupState {
    /// Không có gì phải dọn ở relay (kênh cục bộ, hoặc relay chưa
    /// gửi byte nào).
    NotRequired,
    /// Đã phát hiệu ứng vô hiệu phiên + xóa ciphertext, chờ khẳng
    /// định xóa vật lý. Vẫn tính active.
    Pending,
    /// Relay đã xác nhận xóa vật lý gồm versions/delete markers/
    /// partial.
    Confirmed,
}

/// Hiện diện chuyển active khác theo ảnh chụp server, tương đối
/// với lần chuyển đang xét. Khởi tạo mới đòi `None`; thử lại khởi
/// tạo đòi `ThisTransfer`; `Other`/`Unknown` chặn fail-closed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtherActiveVaultTransfer {
    None,
    ThisTransfer,
    Other,
    Unknown,
}

/// Lý do hủy đóng. Chỉ người dùng hủy; hết hạn/thu hồi đích/thất
/// bại là pha riêng, không giả danh hủy.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultTransferCancelReason {
    UserCancelled,
}

/// Nguyên nhân thất bại đóng. Không biến thể `Unknown`: không phân
/// loại được thì không ghi `Failed` giả, để hết hạn/vô hiệu theo
/// đúng đường.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultTransferFailureCause {
    /// Máy đích kiểm toàn vẹn không khớp ảnh chụp chuyển.
    IntegrityMismatch,
    /// Máy đích thiếu bộ nhớ lưu két nhận.
    DestinationStorageInsufficient,
    /// Kênh cục bộ/relay không khả dụng tiếp trong phiên.
    ChannelUnavailable,
}

/// Ảnh chụp thẩm quyền tại thời điểm xét, do server suy độc lập từ
/// hàng tài khoản/sổ thiết bị/hạn chế/chuyển active trong cùng
/// giao dịch; không trường nào lấy từ request hay chép từ bản ghi
/// chuyển. Trường riêng tư, không `Default`/`Clone`:
/// `source_trust`/`destination_trust` chỉ suy qua
/// [`crate::device_registry::AccountDeviceRegistry::trust_state`]
/// cho đúng cặp máy của lần chuyển, phiên chỉ-OTP là `Untrusted`
/// với `actor_device_id` có thể `None`, không bao giờ ánh xạ thành
/// máy chính/thiết bị tin cậy. `other_active_transfer` chỉ được
/// xét ở khởi tạo/thử lại khởi tạo; các thao tác trên lần chuyển
/// đã có xét pha/actor/độ tin cậy của chính nó.
pub struct VaultTransferSnapshot {
    account_id: AccountId,
    account_state: AccountState,
    restriction: AccountRestriction,
    primary_device_id: DeviceId,
    source_trust: DeviceTrustState,
    destination_trust: DeviceTrustState,
    actor_device_id: Option<DeviceId>,
    actor_trust: DeviceTrustState,
    other_active_transfer: OtherActiveVaultTransfer,
}

impl VaultTransferSnapshot {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        account_id: AccountId,
        account_state: AccountState,
        restriction: AccountRestriction,
        primary_device_id: DeviceId,
        source_trust: DeviceTrustState,
        destination_trust: DeviceTrustState,
        actor_device_id: Option<DeviceId>,
        actor_trust: DeviceTrustState,
        other_active_transfer: OtherActiveVaultTransfer,
    ) -> Self {
        Self {
            account_id,
            account_state,
            restriction,
            primary_device_id,
            source_trust,
            destination_trust,
            actor_device_id,
            actor_trust,
            other_active_transfer,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn account_state(&self) -> AccountState {
        self.account_state
    }

    #[must_use]
    pub const fn restriction(&self) -> AccountRestriction {
        self.restriction
    }

    #[must_use]
    pub const fn primary_device_id(&self) -> DeviceId {
        self.primary_device_id
    }

    #[must_use]
    pub const fn source_trust(&self) -> DeviceTrustState {
        self.source_trust
    }

    #[must_use]
    pub const fn destination_trust(&self) -> DeviceTrustState {
        self.destination_trust
    }

    #[must_use]
    pub const fn actor_device_id(&self) -> Option<DeviceId> {
        self.actor_device_id
    }

    /// Độ tin cậy của actor suy qua `trust_state` cho đúng
    /// `actor_device_id` (`Untrusted` khi không actor/hệ thống,
    /// đúng `trust_state(None)` của sổ thiết bị):
    /// nhất quán bắt buộc với `source_trust`/`destination_trust`
    /// khi actor là máy nguồn/đích, kiểm fail-closed ở mọi
    /// mutation; actor thứ ba (thiết bị tin cậy khác hủy promote)
    /// chỉ qua trục này.
    #[must_use]
    pub const fn actor_trust(&self) -> DeviceTrustState {
        self.actor_trust
    }

    #[must_use]
    pub const fn other_active_transfer(&self) -> OtherActiveVaultTransfer {
        self.other_active_transfer
    }
}

/// Khẳng định ghép cặp tại chỗ đã được **server xác minh**: hai máy
/// cùng tài khoản đã ghép cặp tại chỗ (QR/đối chiếu mã, cơ chế G2),
/// gắn chặt tài khoản/chuyển/thao tác/cặp máy/kênh/ảnh chụp két/
/// `total_bytes`/khai báo/`manifest_digest` mờ khác 0/consent
/// trong cửa sổ `observed_at <= now <
/// valid_until`. Trường riêng tư, không `Clone`/`Copy`/`Serialize`,
/// `Debug` đã che; ngoài crate chỉ dựng qua
/// `from_server_verification_with_session` (bind exact phiên máy
/// nguồn trình diện — `create`/
/// `retry_create` bắt buộc đường này, đối chiếu
/// `expected_session_binding` trong gắn kết exact, không bind/
/// lệch phiên là `AssertionMismatch` trước cửa sổ/ack/pha).
/// Không chứa mã ghép cặp/QR/khóa/tên tệp/IP/token relay. Tiêu hao
/// theo giá trị khi trình, kể cả khi bị từ chối. Binding phiên
/// riêng tư, không getter, không vào fingerprint/bản ghi/
/// rehydrate/CSDL/hiệu ứng/audit.
/// Bản plain `from_server_verification` (không bind phiên) là
/// `pub(crate)` nội bộ/domain test.
pub struct VerifiedVaultPairingAssertion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    operation_id: VaultTransferOperationId,
    source_device_id: DeviceId,
    destination_device_id: DeviceId,
    channel: VaultTransferChannel,
    vault_snapshot_id: VaultSnapshotId,
    total_bytes: u64,
    declared_vault_ciphertext_bytes: u64,
    manifest_digest: [u8; 32],
    relay_consent: bool,
    cellular_allowed: bool,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedVaultPairingAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** ghép cặp
    /// tại chỗ của đúng cặp máy cùng tài khoản. Đây là khẳng định
    /// của tầng gọi, không phải kiểm chứng của domain: chỉ gọi sau
    /// ghép cặp tại chỗ thật đã xác minh ở server, với
    /// `observed_at` là giờ server xác minh, không bao giờ từ cờ
    /// máy khách, ghép cặp từ xa, OTP hay passkey. Rủi ro tồn dư:
    /// domain không tự thẩm định được kênh ghép cặp (G2); tầng gọi
    /// mint sai là ghép cặp giả — aggregate chỉ kiểm gắn kết exact,
    /// thẩm quyền, consent, cửa sổ và pha. Đường này **không**
    /// bind phiên: `create`/`retry_create` từ chối fail-closed
    /// `AssertionMismatch`; chỉ
    /// [`Self::from_server_verification_with_session`] qua được.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // plain không bind phiên đã seal pub(crate), chỉ domain test/nội bộ gọi; ngoài crate dùng _with_session, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        channel: VaultTransferChannel,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        declared_vault_ciphertext_bytes: u64,
        manifest_digest: [u8; 32],
        relay_consent: bool,
        cellular_allowed: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self::from_parts(
            account_id,
            transfer_id,
            operation_id,
            source_device_id,
            destination_device_id,
            channel,
            vault_snapshot_id,
            total_bytes,
            declared_vault_ciphertext_bytes,
            manifest_digest,
            relay_consent,
            cellular_allowed,
            observed_at,
            valid_until,
            None,
        )
    }

    /// Như `Self::from_server_verification` nhưng bind exact
    /// phiên đăng nhập của máy nguồn sẽ trình diện khẳng định:
    /// `create`/`retry_create` đối chiếu exact
    /// `expected_session_binding` suy từ scope phiên sống của
    /// máy nguồn (không bind/lệch phiên — kể cả phiên máy đích,
    /// phiên lạ hay phiên nguồn cũ trình ở phiên mới — là
    /// `AssertionMismatch` trong gắn kết exact, trước cửa sổ/
    /// ack `AlreadyApplied`/pha). Chỉ mint sau ghép cặp tại chỗ
    /// thật đã xác minh trong chính phiên đó; domain không thẩm
    /// định binding thuộc presenter/phiên sống.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification_with_session(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        channel: VaultTransferChannel,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        declared_vault_ciphertext_bytes: u64,
        manifest_digest: [u8; 32],
        relay_consent: bool,
        cellular_allowed: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            transfer_id,
            operation_id,
            source_device_id,
            destination_device_id,
            channel,
            vault_snapshot_id,
            total_bytes,
            declared_vault_ciphertext_bytes,
            manifest_digest,
            relay_consent,
            cellular_allowed,
            observed_at,
            valid_until,
            Some(session_binding),
        )
    }

    /// Bằng chứng có bind exact phiên `expected` hay không:
    /// không bind là `false` với mọi phiên. Nhận tham chiếu
    /// (khác mẫu by-value của assertion sổ thiết bị) vì cùng
    /// một `expected_session_binding` phải đối chiếu cả grant
    /// lẫn khẳng định ghép cặp trong `create`/`retry_create`,
    /// mà binding cố ý không `Clone`/`Copy` chống transplant.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: &GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(expected)
    }

    #[allow(clippy::too_many_arguments)]
    const fn from_parts(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        channel: VaultTransferChannel,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        declared_vault_ciphertext_bytes: u64,
        manifest_digest: [u8; 32],
        relay_consent: bool,
        cellular_allowed: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            operation_id,
            source_device_id,
            destination_device_id,
            channel,
            vault_snapshot_id,
            total_bytes,
            declared_vault_ciphertext_bytes,
            manifest_digest,
            relay_consent,
            cellular_allowed,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn transfer_id(&self) -> VaultTransferId {
        self.transfer_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> VaultTransferOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn source_device_id(&self) -> DeviceId {
        self.source_device_id
    }

    #[must_use]
    pub const fn destination_device_id(&self) -> DeviceId {
        self.destination_device_id
    }

    #[must_use]
    pub const fn channel(&self) -> VaultTransferChannel {
        self.channel
    }

    #[must_use]
    pub const fn vault_snapshot_id(&self) -> VaultSnapshotId {
        self.vault_snapshot_id
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Dung lượng két ciphertext khai báo lúc ghép cặp: trục
    /// trần gói relay (xem [`relay_package_cap_bytes`]), phải
    /// dương ở mọi kênh khi khởi tạo.
    #[must_use]
    pub const fn declared_vault_ciphertext_bytes(&self) -> u64 {
        self.declared_vault_ciphertext_bytes
    }

    /// Digest manifest mờ 32 byte của ảnh chụp két, phải khác 0
    /// ở mọi kênh khi khởi tạo. Chỉ ràng nhất quán cùng một
    /// manifest; không chứng minh khai báo đúng dung lượng két
    /// thật, thuật toán manifest chờ G2 (residual #17).
    #[must_use]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }

    #[must_use]
    pub const fn relay_consent(&self) -> bool {
        self.relay_consent
    }

    #[must_use]
    pub const fn cellular_allowed(&self) -> bool {
        self.cellular_allowed
    }
}

/// Khẳng định bản lưu tạm đã được **server/relay xác minh**: đúng
/// ciphertext của ảnh chụp chuyển đã lưu xong ở relay, gắn chặt
/// tài khoản/chuyển/thao tác/ảnh chụp két/`total_bytes` trong cửa
/// sổ. Relay chỉ giữ ciphertext, không khóa; khẳng định không mang
/// khóa/token/đường dẫn/tên tệp/IP. Trường riêng tư, không
/// `Clone`/`Copy`/`Serialize`, `Debug` đã che; ngoài crate chỉ
/// dựng qua `from_server_verification_with_session` (bind exact
/// phiên máy nguồn trình diện — `mark_stored` bắt buộc đường này,
/// đối chiếu `expected_session_binding` trong gắn kết exact,
/// không bind/lệch phiên là `AssertionMismatch` trước cửa sổ/
/// ack `AlreadyApplied`/pha/hạn ghép cặp/tiến trình). Tiêu hao
/// theo giá trị kể cả khi bị từ chối. Binding phiên riêng tư,
/// không getter, không vào fingerprint/bản ghi/rehydrate/CSDL/
/// hiệu ứng/audit.
/// Bản plain `from_server_verification` (không bind phiên) là
/// `pub(crate)` nội bộ/domain test.
pub struct VerifiedRelayStoredAssertion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    operation_id: VaultTransferOperationId,
    vault_snapshot_id: VaultSnapshotId,
    total_bytes: u64,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedRelayStoredAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** relay đã
    /// lưu đủ ciphertext của đúng ảnh chụp/tổng byte. Chỉ gọi sau
    /// xác minh thật ở relay/server, không từ cờ máy nguồn tự khai
    /// đã tải xong. Rủi ro tồn dư: domain không tự thẩm định được
    /// ciphertext ở relay (G1/G2); tầng gọi mint sai là bản lưu
    /// tạm giả — aggregate chỉ kiểm gắn kết/cửa sổ/pha/tiến trình.
    /// Đường này **không** bind phiên: `mark_stored` từ chối
    /// fail-closed `AssertionMismatch`; chỉ
    /// [`Self::from_server_verification_with_session`] qua được.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // plain không bind phiên đã seal pub(crate), chỉ domain test/nội bộ gọi; ngoài crate dùng _with_session, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self::from_parts(
            account_id,
            transfer_id,
            operation_id,
            vault_snapshot_id,
            total_bytes,
            observed_at,
            valid_until,
            None,
        )
    }

    /// Như `Self::from_server_verification` nhưng bind exact
    /// phiên đăng nhập của máy nguồn sẽ trình diện khẳng định:
    /// `mark_stored` đối chiếu exact `expected_session_binding`
    /// suy từ scope phiên sống của máy nguồn (không bind/lệch
    /// phiên — kể cả phiên máy đích, phiên lạ hay phiên nguồn cũ
    /// trình ở phiên mới — là `AssertionMismatch` trong gắn kết
    /// exact, trước cửa sổ/ack `AlreadyApplied`/pha/hạn ghép
    /// cặp/tiến trình). Chỉ mint sau xác minh relay thật trong
    /// chính phiên đó; điều kiện wiring G1: khẳng định phải
    /// re-mint được từ xác minh relay tươi trong phiên retry,
    /// nếu không bind sẽ brick thử lại sau đăng nhập lại.
    /// Domain không thẩm định binding thuộc presenter/phiên
    /// sống.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification_with_session(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            transfer_id,
            operation_id,
            vault_snapshot_id,
            total_bytes,
            observed_at,
            valid_until,
            Some(session_binding),
        )
    }

    /// Bằng chứng có bind exact phiên `expected` hay không:
    /// không bind là `false` với mọi phiên. Nhận tham chiếu
    /// để nhất quán với khẳng định ghép cặp/toàn vẹn;
    /// `mark_stored` chỉ đối chiếu binding này một lần.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: &GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(expected)
    }

    #[allow(clippy::too_many_arguments)]
    const fn from_parts(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            operation_id,
            vault_snapshot_id,
            total_bytes,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn transfer_id(&self) -> VaultTransferId {
        self.transfer_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> VaultTransferOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn vault_snapshot_id(&self) -> VaultSnapshotId {
        self.vault_snapshot_id
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

/// Khẳng định máy đích đã nhận két và kiểm toàn vẹn, đã được
/// **server xác minh**, gắn chặt tài khoản/chuyển/thao tác/máy
/// đích/ảnh chụp két/`total_bytes` trong cửa sổ. Cấm dựng từ cờ
/// "đã tải xong" của máy khách chưa kiểm toàn vẹn. Trường riêng
/// tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che; ngoài
/// crate chỉ dựng qua `from_server_verification_with_session`
/// (bind exact phiên máy đích trình diện — `confirm_receipt` bắt
/// buộc đường này,
/// đối chiếu `expected_session_binding` trong gắn kết exact,
/// không bind/lệch phiên là `AssertionMismatch` trước cửa sổ/
/// ack `AlreadyApplied`/pha, kể cả không phát cleanup lưu tạm).
/// Tiêu hao theo giá trị kể cả khi bị từ chối; không
/// khóa/manifest/tên tệp. Binding phiên riêng tư, không getter,
/// không vào fingerprint/bản ghi/rehydrate/CSDL/hiệu ứng/audit.
/// Bản plain `from_server_verification` (không bind phiên) là
/// `pub(crate)` nội bộ/domain test.
pub struct VerifiedVaultReceiptIntegrityAssertion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    operation_id: VaultTransferOperationId,
    destination_device_id: DeviceId,
    vault_snapshot_id: VaultSnapshotId,
    total_bytes: u64,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedVaultReceiptIntegrityAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** máy đích
    /// đã nhận đúng ảnh chụp két và kiểm toàn vẹn đủ (cơ chế/
    /// manifest G2 chưa chốt). Chỉ gọi sau xác minh thật; rủi ro
    /// tồn dư: domain không tự kiểm được két đã chuyển thật —
    /// tầng gọi mint sai là `ReceivedVerified` giả và token hoàn
    /// tất giả, aggregate chỉ kiểm gắn kết/cửa sổ/pha/độ tin cậy.
    /// Đường này **không** bind phiên: `confirm_receipt` từ chối
    /// fail-closed `AssertionMismatch`; chỉ
    /// [`Self::from_server_verification_with_session`] qua được.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // plain không bind phiên đã seal pub(crate), chỉ domain test/nội bộ gọi; ngoài crate dùng _with_session, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        destination_device_id: DeviceId,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self::from_parts(
            account_id,
            transfer_id,
            operation_id,
            destination_device_id,
            vault_snapshot_id,
            total_bytes,
            observed_at,
            valid_until,
            None,
        )
    }

    /// Như `Self::from_server_verification` nhưng bind exact
    /// phiên đăng nhập của máy đích sẽ trình diện khẳng định:
    /// `confirm_receipt` đối chiếu exact
    /// `expected_session_binding` suy từ scope phiên sống của
    /// máy đích (không bind/lệch phiên — kể cả phiên máy nguồn,
    /// phiên lạ hay phiên đích cũ trình ở phiên mới — là
    /// `AssertionMismatch` trong gắn kết exact, trước cửa sổ/
    /// ack `AlreadyApplied`/pha). Chỉ mint sau xác minh toàn
    /// vẹn thật trong chính phiên đó; domain không thẩm định
    /// binding thuộc presenter/phiên sống.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification_with_session(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        destination_device_id: DeviceId,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            transfer_id,
            operation_id,
            destination_device_id,
            vault_snapshot_id,
            total_bytes,
            observed_at,
            valid_until,
            Some(session_binding),
        )
    }

    /// Bằng chứng có bind exact phiên `expected` hay không:
    /// không bind là `false` với mọi phiên. Nhận tham chiếu
    /// để nhất quán với khẳng định ghép cặp; `confirm_receipt`
    /// chỉ đối chiếu binding này một lần.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: &GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(expected)
    }

    #[allow(clippy::too_many_arguments)]
    const fn from_parts(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        destination_device_id: DeviceId,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            operation_id,
            destination_device_id,
            vault_snapshot_id,
            total_bytes,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn transfer_id(&self) -> VaultTransferId {
        self.transfer_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> VaultTransferOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn destination_device_id(&self) -> DeviceId {
        self.destination_device_id
    }

    #[must_use]
    pub const fn vault_snapshot_id(&self) -> VaultSnapshotId {
        self.vault_snapshot_id
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

/// Khẳng định dọn relay đã được **server xác minh**: ciphertext/
/// phiên relay của đúng lần chuyển/kênh đã bị xóa vật lý, gồm
/// versions, delete markers và partial upload phía relay, gắn chặt
/// tài khoản/chuyển/thao tác/kênh trong cửa sổ. System
/// attestation của worker/scheduler dọn dẹp, cố ý **không**
/// bind phiên người dùng (bind sẽ brick dọn dẹp khi phiên đã
/// chết; residual xác thực nội bộ worker/scheduler sessionless
/// và xác minh xóa relay thật là BLOCK sub-scope riêng, cấm
/// dummy UUID/`Option` bypass). Trường riêng tư,
/// không `Clone`/`Copy`/`Serialize`, `Debug` đã che, tiêu hao theo
/// giá trị kể cả khi bị từ chối; không token/đường dẫn/IP.
pub struct VerifiedRelayCleanupAssertion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    operation_id: VaultTransferOperationId,
    channel: VaultTransferChannel,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedRelayCleanupAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** xóa vật lý
    /// ở relay. Chỉ gọi sau xác minh thật gồm versions/delete
    /// markers/partial; xóa logic/chưa xác nhận không mint được.
    /// Rủi ro tồn dư: domain không tự thẩm định được relay đã xóa
    /// thật — tầng gọi mint sai là báo đã xóa giả, aggregate chỉ
    /// kiểm gắn kết/cửa sổ/pha/cleanup.
    #[must_use]
    pub const fn from_server_verification(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        channel: VaultTransferChannel,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            operation_id,
            channel,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn transfer_id(&self) -> VaultTransferId {
        self.transfer_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> VaultTransferOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn channel(&self) -> VaultTransferChannel {
        self.channel
    }
}

/// Loại sự kiện audit của chuyển két. Không audit tiến trình/
/// bắt đầu truyền/bắt đầu nhận. Không mang khóa/mã ghép cặp/tên
/// tệp/IP/token relay/PII.
/// Đích tiêu thụ là sổ nhật ký bảo mật cấp tài khoản
/// [`crate::account_audit_log::AccountAuditLog`]: tầng gọi mint khẳng
/// định append từ kết cục `Applied` phát hiệu ứng audit này trong
/// cùng giao dịch, actor/chủ thể/mốc của chính thao tác nguồn.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultTransferAuditKind {
    Initiated { channel: VaultTransferChannel },
    StoredOnRelay,
    ReceiptVerified,
    PromoteInitiated,
    PromoteEffectuated,
    Completed,
    Cancelled,
    Expired,
    InvalidatedDestinationRevoked,
    Failed { cause: VaultTransferFailureCause },
    RelayCleanupConfirmed,
}

/// Loại thông báo sự kiện chuyển két. Người nhận/nội dung cụ thể
/// do outbox tầng gọi chốt lúc sự kiện; cặp máy trong hiệu ứng là
/// chủ thể, không phải người nhận. Đích tiêu thụ giao push/email là
/// sổ [`crate::notification_delivery::NotificationDelivery`], mỗi
/// người nhận × kênh một bản ghi giao.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultTransferNotificationKind {
    Initiated,
    StoredOnRelay,
    ReceiptVerified,
    PromoteInitiated,
    Completed,
    Cancelled,
    Expired,
    InvalidatedDestinationRevoked,
    Failed { cause: VaultTransferFailureCause },
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao dịch/
/// CAS `generation`, theo đúng thứ tự phát ra (thứ tự đóng ở doc
/// module, audit đầu). Enum đóng, không khóa/mã ghép cặp/tên tệp/
/// IP/token relay/đường dẫn/PII. Phi-hiệu-ứng tường minh: không
/// biến thể nào dời con trỏ máy chính, xóa két máy nguồn, xoay
/// epoch, hủy lease/phiên đăng nhập, hay đụng sao lưu/cloud/lời
/// mời/passkey/gói/quota.
#[derive(PartialEq, Eq)]
pub enum VaultTransferEffect {
    RecordAudit {
        kind: VaultTransferAuditKind,
    },
    /// Thông báo sự kiện; `source_device_id`/`destination_device_id`
    /// là cặp máy chủ thể của sự kiện, **không phải người nhận**:
    /// outbox chốt người nhận tại thời điểm sự kiện, không suy lại
    /// lúc gửi.
    NotifyTransferEvent {
        kind: VaultTransferNotificationKind,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
    },
    /// Vô hiệu phiên relay của lần chuyển này trước khi xóa
    /// ciphertext, khi cleanup vào `Pending` ở kênh relay.
    InvalidateRelaySession {
        transfer_id: VaultTransferId,
    },
    /// Xóa ciphertext relay của lần chuyển này (gồm versions/
    /// delete markers/partial phía relay); chỉ
    /// [`VerifiedRelayCleanupAssertion`] mới xác nhận đã xóa.
    DeleteRelayCiphertext {
        transfer_id: VaultTransferId,
    },
    /// Yêu cầu xóa két trên máy đích đã nhận két toàn vẹn nhưng bị
    /// thu hồi trước promote: cờ bền vững giao dù phiên đã vô
    /// hiệu, chỉ xóa sau ack wipe G2, chưa ack không báo đã xóa.
    RequireVaultWipeOnDevice {
        device_id: DeviceId,
    },
}

/// Kết cục một thao tác chuyển két. `Applied` mang hiệu ứng đóng
/// thứ tự cố định (có thể rỗng ở bắt đầu truyền/tiến trình/bắt đầu
/// nhận). `ReceiptVerified` là kết cục riêng của `confirm_receipt`
/// lần đầu — **không** mang token hoàn tất (residual #17: token chỉ
/// mint tại `effectuate_promotion` sau cửa sổ hủy). `PromoteReady`
/// là kết cục riêng của `effectuate_promotion` lần đầu, mang token
/// hoàn tất bind exact phiên presenter mint tại đó cho promote
/// cùng giao dịch; thử lại exact của nó là `AlreadyApplied`
/// không token bất kể binding lượt thử lại (token đã tiêu hao ở
/// promote trong giao dịch gốc). `NoChange` không ghi: không đổi
/// `generation`/mốc sự kiện cuối/thao tác cuối, không hiệu ứng,
/// không tiêu hao định danh. `AlreadyApplied` là thử lại exact
/// thao tác cuối: không hiệu ứng, không tăng `generation`.
#[derive(PartialEq, Eq)]
pub enum VaultTransferOutcome {
    Applied {
        effects: Vec<VaultTransferEffect>,
    },
    ReceiptVerified {
        effects: Vec<VaultTransferEffect>,
    },
    PromoteReady {
        effects: Vec<VaultTransferEffect>,
        completion: VaultTransferCompletion,
    },
    NoChange,
    AlreadyApplied,
}

/// Kết cục composite domain
/// [`VaultTransfer::effectuate_promote_complete`]: effects của
/// ba pha tách riêng theo đúng thứ tự thực thi effectuate →
/// promote → complete. Không mang token hoàn tất (token chỉ
/// sống nội bộ trong composite, tiêu hao ở pha promote, không
/// escape ra caller), không `AlreadyApplied`/`NoChange` (mọi
/// pha `AlreadyApplied` là lỗi composite, không heal/ack),
/// không `Clone`/`Serialize`, `Debug` che. Effects là nội bộ
/// server: caller thực thi đúng một lần sau `Ok` theo thứ tự;
/// `Err` không có effects nào để thực thi.
#[derive(PartialEq, Eq)]
pub struct EffectuatePromoteCompleteOutcome {
    pub effectuate_effects: Vec<VaultTransferEffect>,
    pub promote_effects: Vec<DeviceRegistryEffect>,
    pub complete_effects: Vec<VaultTransferEffect>,
}

/// Lỗi composite domain
/// [`VaultTransfer::effectuate_promote_complete`], phân biệt pha
/// cho nội bộ; không chứa token hoàn tất. Ra ngoài chỉ
/// [`Self::public_code`] generic duy nhất và `Display`/`Debug`
/// đã che, cấm đưa ra API hay log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum EffectuatePromoteCompleteError {
    /// Ba operation id không pairwise khác nhau (kể cả chéo họ).
    #[error("vault transfer not available")]
    InvalidOperationIds,
    /// Actor của ảnh chụp chuyển không phải đúng máy đích
    /// (`None`/máy nguồn/máy thứ ba đều chối; không đường
    /// sessionless/presenter nguồn ở composite).
    #[error("vault transfer not available")]
    ActorNotDestination,
    /// Tài khoản/con trỏ máy chính/trạng thái/hạn chế lệch giữa
    /// hai aggregate và hai ảnh chụp, hoặc độ tin cậy sau
    /// promote không đúng trục complete kỳ vọng.
    #[error("vault transfer not available")]
    SnapshotMismatch,
    /// Pha effectuate từ chối.
    #[error("vault transfer not available")]
    Effectuate(VaultTransferError),
    /// Pha promote từ chối.
    #[error("vault transfer not available")]
    Promote(DeviceRegistryError),
    /// Pha complete từ chối.
    #[error("vault transfer not available")]
    Complete(VaultTransferError),
    /// Pha effectuate trả `AlreadyApplied`: lỗi composite,
    /// không heal/ack, không mint lại token.
    #[error("vault transfer not available")]
    EffectuateAlreadyApplied,
    /// Pha promote trả `AlreadyApplied`: lỗi composite, không
    /// heal/ack.
    #[error("vault transfer not available")]
    PromoteAlreadyApplied,
    /// Pha complete trả `AlreadyApplied`: lỗi composite, không
    /// heal/ack.
    #[error("vault transfer not available")]
    CompleteAlreadyApplied,
    /// Kết cục pha không thuộc hợp đồng composite (bất khả thi
    /// với aggregate hiện tại; fail-closed thay vì ack).
    #[error("vault transfer not available")]
    UnexpectedOutcome,
}

impl EffectuatePromoteCompleteError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống
    /// nhau cho mọi lý do/pha.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Kết cục khởi tạo mới: aggregate `Paired` `generation` 1 kèm hiệu
/// ứng khởi tạo. Thử lại khởi tạo exact đi qua
/// [`VaultTransfer::retry_create`] trên aggregate đã có, không qua
/// đường này.
pub struct VaultTransferCreateOutcome {
    pub transfer: VaultTransfer,
    pub effects: Vec<VaultTransferEffect>,
}

/// Trục riêng của từng loại thao tác trong fingerprint thao tác
/// cuối: mọi trục trình bày của thao tác để thử lại khác bất kỳ
/// trục nào là xung đột. Trục bất biến của lần chuyển (kênh/cặp
/// máy/ảnh chụp/tổng/consent/phương thức) nằm ở `Create`; các thao
/// tác sau đối chiếu chúng qua bản ghi/fingerprint kết quả.
#[derive(PartialEq, Eq)]
pub enum VaultTransferFingerprintKind {
    Create {
        channel: VaultTransferChannel,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        declared_vault_ciphertext_bytes: u64,
        manifest_digest: [u8; 32],
        relay_consent: bool,
        cellular_allowed: bool,
        method: ReauthenticationMethod,
        actor_device_id: DeviceId,
        pairing_ttl_secs: i64,
        relay_session_ttl_secs: i64,
        store_forward_retention_secs: i64,
        received_verified_ttl_secs: i64,
        promote_cancellation_window_secs: i64,
    },
    BeginTransfer {
        actor_device_id: DeviceId,
    },
    ReportProgress {
        actor_device_id: DeviceId,
        sent_bytes: u64,
        received_bytes: u64,
    },
    MarkStored {
        actor_device_id: DeviceId,
    },
    BeginReceipt {
        actor_device_id: DeviceId,
    },
    ConfirmReceipt {
        actor_device_id: DeviceId,
    },
    InitiatePromotion {
        actor_device_id: DeviceId,
        method: ReauthenticationMethod,
    },
    EffectuatePromotion {
        actor_device_id: Option<DeviceId>,
    },
    CompletePromotion {
        actor_device_id: Option<DeviceId>,
    },
    Cancel {
        actor_device_id: DeviceId,
        reason: VaultTransferCancelReason,
    },
    Fail {
        actor_device_id: Option<DeviceId>,
        cause: VaultTransferFailureCause,
    },
    InvalidateDestinationRevoked {
        actor_device_id: Option<DeviceId>,
    },
    ObserveTime {
        actor_device_id: Option<DeviceId>,
    },
    ConfirmRelayCleanup {
        actor_device_id: Option<DeviceId>,
        channel: VaultTransferChannel,
    },
}

/// Fingerprint đóng của thao tác cuối đã ghi, cho thử lại/xung đột
/// và đối chiếu khi dựng lại: trục riêng của loại thao tác cộng
/// pha/cleanup/tiến trình kết quả và `generation` nền/kết quả (kết
/// quả = nền + 1 checked, khởi tạo nền 0). Cửa sổ grant/khẳng định
/// không nằm trong fingerprint: thử lại trình bằng chứng tươi.
#[derive(PartialEq, Eq)]
pub struct VaultTransferOperationFingerprint {
    pub kind: VaultTransferFingerprintKind,
    pub base_generation: u64,
    pub resulting_generation: u64,
    pub resulting_phase: VaultTransferPhase,
    pub resulting_relay_cleanup: RelayCleanupState,
    pub resulting_sent_bytes: u64,
    pub resulting_received_bytes: u64,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó.
/// `NoChange` không bao giờ thành thao tác cuối nên không có kết
/// cục đã ghi riêng: mọi thao tác cuối đều là lần ghi `Applied`/
/// `ReceiptVerified`. Tầng gọi vẫn khử trùng lặp định danh vĩnh
/// viễn (A-B-A) theo khóa ở doc module.
#[derive(PartialEq, Eq)]
pub struct VaultTransferLastOperation {
    pub id: VaultTransferOperationId,
    pub fingerprint: VaultTransferOperationFingerprint,
    pub recorded_at: UnixSeconds,
}

/// Lỗi chuyển két phía server. Phân biệt lý do cho nội bộ; ra
/// ngoài chỉ [`VaultTransferError::public_code`] generic duy nhất
/// và `Display`/`Debug` đã che, cấm đưa ra API hay log — nhất là
/// không lộ tài khoản/máy/chuyển/pha có tồn tại hay không.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum VaultTransferError {
    #[error("vault transfer not available")]
    InvalidPolicy,
    #[error("vault transfer not available")]
    ClockRollback,
    #[error("vault transfer not available")]
    SnapshotMismatch,
    #[error("vault transfer not available")]
    AccountNotActive,
    #[error("vault transfer not available")]
    AccountStateUnknown,
    #[error("vault transfer not available")]
    AccountRestricted,
    #[error("vault transfer not available")]
    RestrictionUnknown,
    #[error("vault transfer not available")]
    SourceNotTrustedPrimary,
    #[error("vault transfer not available")]
    DestinationNotTrusted,
    #[error("vault transfer not available")]
    DestinationRevoked,
    #[error("vault transfer not available")]
    ActorNotAuthorized,
    #[error("vault transfer not available")]
    OtherActiveTransfer,
    #[error("vault transfer not available")]
    OperationConflict,
    #[error("vault transfer not available")]
    GrantMismatch,
    #[error("vault transfer not available")]
    ObligationsMismatch,
    #[error("vault transfer not available")]
    GrantMethodNotAllowed,
    #[error("vault transfer not available")]
    GrantWindowTooLong,
    #[error("vault transfer not available")]
    GrantOutsideValidityWindow,
    #[error("vault transfer not available")]
    AssertionMismatch,
    #[error("vault transfer not available")]
    AssertionWindowTooLong,
    #[error("vault transfer not available")]
    AssertionOutsideValidityWindow,
    #[error("vault transfer not available")]
    RelayConsentRequired,
    #[error("vault transfer not available")]
    InvalidTotalBytes,
    /// Khai báo dung lượng két ciphertext bằng 0 (mọi kênh đều
    /// đòi khai báo dương, kể cả `Local` không trần gói).
    /// Digest manifest 0 dùng `AssertionMismatch` có sẵn, không
    /// biến thể lỗi riêng.
    #[error("vault transfer not available")]
    InvalidDeclaredBytes,
    /// Kênh relay mà khai báo vượt trần
    /// [`crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES`]
    /// 5 GiB, `total_bytes` vượt trần gói
    /// [`relay_package_cap_bytes`] của khai báo, hoặc trần gói
    /// tràn `u64` (checked, fail-closed). Kênh `Local` không
    /// trần khai báo/gói nên không lỗi này.
    #[error("vault transfer not available")]
    PackageCapExceeded,
    #[error("vault transfer not available")]
    InvalidPhase,
    #[error("vault transfer not available")]
    ProgressIncomplete,
    #[error("vault transfer not available")]
    ProgressRegression,
    #[error("vault transfer not available")]
    ProgressExceedsTotal,
    #[error("vault transfer not available")]
    SessionExpired,
    #[error("vault transfer not available")]
    RetentionExpired,
    /// Khởi tạo promote sau mốc chậm nhất
    /// `received_deadline - promote_cancellation_window_secs` đã
    /// áp: cửa sổ hủy không còn vừa trong TTL `ReceivedVerified`.
    #[error("vault transfer not available")]
    PromoteInitiationTooLate,
    /// Effectuate trước `promote_effective_at`: cửa sổ hủy chưa
    /// kết thúc.
    #[error("vault transfer not available")]
    PromoteWindowNotElapsed,
    #[error("vault transfer not available")]
    Overflow,
    #[error("vault transfer not available")]
    InvalidRecord,
}

impl VaultTransferError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống
    /// nhau cho mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    VaultTransferPolicy,
    VaultTransferChannel,
    VaultTransferPhase,
    RelayCleanupState,
    OtherActiveVaultTransfer,
    VaultTransferCancelReason,
    VaultTransferFailureCause,
    VaultTransferSnapshot,
    VerifiedVaultPairingAssertion,
    VerifiedRelayStoredAssertion,
    VerifiedVaultReceiptIntegrityAssertion,
    VerifiedRelayCleanupAssertion,
    VaultTransferAuditKind,
    VaultTransferNotificationKind,
    VaultTransferEffect,
    VaultTransferOutcome,
    EffectuatePromoteCompleteOutcome,
    EffectuatePromoteCompleteError,
    VaultTransferCreateOutcome,
    VaultTransferFingerprintKind,
    VaultTransferOperationFingerprint,
    VaultTransferLastOperation,
    VaultTransferError,
    ExpectedVaultTransferBinding,
    VaultTransferRecord,
);

/// Aggregate một lần chuyển két trực tiếp. Không `Clone`, không
/// `Default`: genesis qua [`VaultTransfer::create`], hoặc
/// [`VaultTransfer::rehydrate`] từ bản ghi CSDL trong giao dịch của
/// thao tác. Không chứa khóa/mã ghép cặp/tên tệp/IP/token relay/
/// PII/nội dung két. `Debug` chỉ tên kiểu + `generation`.
pub struct VaultTransfer {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    source_device_id: DeviceId,
    destination_device_id: DeviceId,
    channel: VaultTransferChannel,
    phase: VaultTransferPhase,
    relay_cleanup: RelayCleanupState,
    vault_snapshot_id: VaultSnapshotId,
    total_bytes: u64,
    declared_vault_ciphertext_bytes: u64,
    manifest_digest: [u8; 32],
    sent_bytes: u64,
    received_bytes: u64,
    relay_consent: bool,
    cellular_allowed: bool,
    method: ReauthenticationMethod,
    pairing_ttl_secs: i64,
    relay_session_ttl_secs: i64,
    store_forward_retention_secs: i64,
    received_verified_ttl_secs: i64,
    promote_cancellation_window_secs: i64,
    created_at: UnixSeconds,
    pairing_deadline: UnixSeconds,
    relay_deadline: Option<UnixSeconds>,
    legacy_upload_expiry: bool,
    stored_at: Option<UnixSeconds>,
    retention_deadline: Option<UnixSeconds>,
    received_verified_at: Option<UnixSeconds>,
    received_deadline: Option<UnixSeconds>,
    promote_initiated_at: Option<UnixSeconds>,
    promote_effective_at: Option<UnixSeconds>,
    promote_effectuated_at: Option<UnixSeconds>,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: VaultTransferLastOperation,
}

impl fmt::Debug for VaultTransfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultTransfer(generation={})", self.generation)
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi, suy từ hàng
/// chuyển trong CSDL (không chép từ bản ghi hay request): tài
/// khoản, lần chuyển, `generation`, cặp máy nguồn/đích hiện tại,
/// kênh bất biến, `total_bytes`, khai báo dung lượng két
/// ciphertext, digest manifest, hai deadline ghép cặp/relay đã
/// áp lúc khởi tạo và deadline retention lưu tạm hiện tại của
/// hàng (`None` khi chưa lưu). Kênh + tổng + khai báo + digest
/// manifest + deadline nằm trong hàng rào để bản ghi bị sửa kênh
/// `Local`/`StoreAndForward` thành `RealtimeRelay` (kèm
/// consent/deadline/TTL sửa nhất quán), kéo dài
/// `relay_deadline`/`retention_deadline` nhất quán TTL, hoặc
/// nâng khai báo/tổng nhất quán cả fingerprint Create (ví dụ
/// khai báo 100 thành trần relay 5 GiB để hưởng trần gói tối đa)
/// không tự hưởng hạn/ngân sách dài hơn: lệch bất kỳ trục nào là
/// `SnapshotMismatch` trước mọi kiểm khả thi.
#[derive(PartialEq, Eq)]
pub struct ExpectedVaultTransferBinding {
    pub account_id: AccountId,
    pub transfer_id: VaultTransferId,
    pub generation: u64,
    pub source_device_id: DeviceId,
    pub destination_device_id: DeviceId,
    pub channel: VaultTransferChannel,
    /// `total_bytes` hiện tại của hàng, suy độc lập từ CSDL
    /// (không chép từ bản ghi/request): bản ghi sửa tổng nhất
    /// quán fingerprint Create vẫn lệch hàng rào là
    /// `SnapshotMismatch`.
    pub total_bytes: u64,
    /// Khai báo dung lượng két ciphertext hiện tại của hàng,
    /// suy độc lập từ CSDL (không chép từ bản ghi/request):
    /// bản ghi nâng khai báo nhất quán fingerprint Create vẫn
    /// lệch hàng rào là `SnapshotMismatch`, không hưởng trần
    /// gói của khai báo đã sửa.
    pub declared_vault_ciphertext_bytes: u64,
    /// Digest manifest hiện tại của hàng, suy độc lập từ CSDL
    /// (không chép từ bản ghi/request): bản ghi sửa digest
    /// nhất quán vẫn lệch hàng rào là `SnapshotMismatch`.
    pub manifest_digest: [u8; 32],
    pub pairing_deadline: UnixSeconds,
    pub relay_deadline: Option<UnixSeconds>,
    pub legacy_upload_expiry: bool,
    pub retention_deadline: Option<UnixSeconds>,
    /// Hạn `ReceivedVerified` hiện tại của hàng (`None` khi chưa
    /// xác minh nhận đủ): chống kéo dài TTL promote qua sửa bản
    /// ghi nhất quán.
    pub received_deadline: Option<UnixSeconds>,
    /// Mốc promote có hiệu lực hiện tại của hàng (`None` khi chưa
    /// khởi tạo promote): chống rút ngắn cửa sổ hủy qua sửa bản
    /// ghi nhất quán.
    pub promote_effective_at: Option<UnixSeconds>,
}

/// Role of one relay data-plane request, after device proof has been verified
/// independently. This is not a pairing assertion or permission to mint.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StoreForwardIo {
    Admit,
    Upload,
    Download,
}

/// Reuse the aggregate's authority rules for one data-plane request under
/// the same locked snapshot. The database independently fences phase,
/// upload/retention deadlines and journal state. No PoP or device identity is
/// minted by this pure function.
/// # Errors
/// A mismatched account, actor, trust or restriction is refused.
pub fn authorize_store_forward_io(
    snapshot: &VaultTransferSnapshot,
    account: AccountId,
    source: DeviceId,
    destination: DeviceId,
    role: StoreForwardIo,
) -> Result<(), VaultTransferError> {
    if snapshot.account_id != account || source == destination {
        return Err(VaultTransferError::SnapshotMismatch);
    }
    VaultTransfer::check_account_authority(
        snapshot,
        if role == StoreForwardIo::Admit {
            AuthorityPath::ActiveNoRestriction
        } else {
            AuthorityPath::ActiveAllowPending
        },
    )?;
    VaultTransfer::check_destination_secondary(snapshot)?;
    match role {
        StoreForwardIo::Admit | StoreForwardIo::Upload => {
            if snapshot.primary_device_id != source || snapshot.actor_trust != snapshot.source_trust
            {
                return Err(VaultTransferError::SnapshotMismatch);
            }
            VaultTransfer::check_source_primary(snapshot)?;
            VaultTransfer::check_actor(snapshot, source)
        }
        StoreForwardIo::Download => {
            if snapshot.actor_trust != snapshot.destination_trust {
                return Err(VaultTransferError::SnapshotMismatch);
            }
            VaultTransfer::check_source_primary_or_revoked(snapshot)?;
            VaultTransfer::check_actor(snapshot, destination)
        }
    }
}

/// Đường thẩm quyền của một mutation: tài khoản/hạn chế được chấp
/// nhận. Độ tin cậy/actor kiểm tại chỗ gọi theo pha/vai.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthorityPath {
    /// `Active` + hạn chế `None` (khởi tạo/confirm; chờ đổi email
    /// chặn).
    ActiveNoRestriction,
    /// `Active`, chờ đổi email không chặn (tiếp tục lần chuyển đã
    /// khởi tạo, complete sau promote).
    ActiveAllowPending,
    /// Dọn dẹp/hệ thống: `Active`|`Inactive`, chờ đổi email không
    /// chặn.
    Cleanup,
}

fn method_allowed(method: ReauthenticationMethod) -> bool {
    matches!(
        method,
        ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet
    )
}

/// Cửa sổ grant/khẳng định dùng chung: độ dài checked không vượt
/// trần (đúng trần được chấp nhận), chứa `now`, không quan sát
/// trước mốc sự kiện cuối đã ghi (`floor`, `None` ở khởi tạo mới).
/// Chỉ biến thể lỗi khác nhau theo loại bằng chứng.
fn check_window(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    cap_secs: i64,
    now: UnixSeconds,
    floor: Option<UnixSeconds>,
    too_long: VaultTransferError,
    outside: VaultTransferError,
) -> Result<(), VaultTransferError> {
    match valid_until.get().checked_sub(observed_at.get()) {
        Some(window) if window <= cap_secs => {}
        Some(_) | None => return Err(too_long),
    }
    if floor.is_some_and(|floor| observed_at < floor) || !(observed_at <= now && now < valid_until)
    {
        return Err(outside);
    }
    Ok(())
}

impl VaultTransfer {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn transfer_id(&self) -> VaultTransferId {
        self.transfer_id
    }

    #[must_use]
    pub const fn source_device_id(&self) -> DeviceId {
        self.source_device_id
    }

    #[must_use]
    pub const fn destination_device_id(&self) -> DeviceId {
        self.destination_device_id
    }

    #[must_use]
    pub const fn channel(&self) -> VaultTransferChannel {
        self.channel
    }

    #[must_use]
    pub const fn phase(&self) -> VaultTransferPhase {
        self.phase
    }

    #[must_use]
    pub const fn relay_cleanup_state(&self) -> RelayCleanupState {
        self.relay_cleanup
    }

    #[must_use]
    pub const fn vault_snapshot_id(&self) -> VaultSnapshotId {
        self.vault_snapshot_id
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Dung lượng két ciphertext khai báo lúc khởi tạo, bất
    /// biến: trục trần gói relay đã kiểm lúc khởi tạo/dựng lại.
    #[must_use]
    pub const fn declared_vault_ciphertext_bytes(&self) -> u64 {
        self.declared_vault_ciphertext_bytes
    }

    /// Digest manifest mờ khác 0 lúc khởi tạo, bất biến: trục
    /// nhất quán manifest, không chứng minh khai báo đúng thật.
    #[must_use]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }

    #[must_use]
    pub const fn sent_bytes(&self) -> u64 {
        self.sent_bytes
    }

    #[must_use]
    pub const fn received_bytes(&self) -> u64 {
        self.received_bytes
    }

    #[must_use]
    pub const fn relay_consent(&self) -> bool {
        self.relay_consent
    }

    #[must_use]
    pub const fn cellular_allowed(&self) -> bool {
        self.cellular_allowed
    }

    /// Phương thức xác thực lại của grant khởi tạo, bất biến suốt
    /// lần chuyển; token hoàn tất mang phương thức này cho
    /// fingerprint promote.
    #[must_use]
    pub const fn method(&self) -> ReauthenticationMethod {
        self.method
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    /// Hạn ghép cặp `created_at + pairing_ttl_secs` đã áp: governing
    /// `Paired` mọi kênh và `Transferring` kênh
    /// `Local`/`StoreAndForward`.
    #[must_use]
    pub const fn pairing_deadline(&self) -> UnixSeconds {
        self.pairing_deadline
    }

    /// Hạn phiên relay realtime `created_at +
    /// relay_session_ttl_secs` đã áp, neo tại `created_at`: `Some`
    /// đúng kênh `RealtimeRelay`, `None` kênh còn lại.
    #[must_use]
    pub const fn relay_deadline(&self) -> Option<UnixSeconds> {
        self.relay_deadline
    }

    /// Immutable CTO-RELAY-02 upload deadline for store-and-forward only.
    #[must_use]
    pub const fn upload_deadline(&self) -> Option<UnixSeconds> {
        match self.channel {
            VaultTransferChannel::StoreAndForward => store_forward_upload_deadline(self.created_at),
            _ => None,
        }
    }

    /// True only for persisted pre-0044 history. Never grants a live action.
    #[must_use]
    pub const fn legacy_upload_expiry(&self) -> bool {
        self.legacy_upload_expiry
    }

    #[must_use]
    pub const fn stored_at(&self) -> Option<UnixSeconds> {
        self.stored_at
    }

    #[must_use]
    pub const fn retention_deadline(&self) -> Option<UnixSeconds> {
        self.retention_deadline
    }

    /// TTL `ReceivedVerified` đã áp lúc khởi tạo, governing lần
    /// chuyển này kể cả khi chính sách server đổi sau.
    #[must_use]
    pub const fn received_verified_ttl_secs(&self) -> i64 {
        self.received_verified_ttl_secs
    }

    /// Cửa sổ hủy promote đã áp lúc khởi tạo.
    #[must_use]
    pub const fn promote_cancellation_window_secs(&self) -> i64 {
        self.promote_cancellation_window_secs
    }

    /// Mốc xác minh nhận đủ; `Some` từ `ReceivedVerified` trở đi
    /// (kể cả terminal sau đó), `None` trước đó.
    #[must_use]
    pub const fn received_verified_at(&self) -> Option<UnixSeconds> {
        self.received_verified_at
    }

    /// Hạn `received_verified_at + received_verified_ttl_secs`
    /// đã áp: khởi tạo promote chậm nhất một cửa sổ hủy trước
    /// mốc này, effectuate chậm nhất tại mốc này.
    #[must_use]
    pub const fn received_deadline(&self) -> Option<UnixSeconds> {
        self.received_deadline
    }

    #[must_use]
    pub const fn promote_initiated_at(&self) -> Option<UnixSeconds> {
        self.promote_initiated_at
    }

    /// Mốc promote có hiệu lực
    /// `promote_initiated_at + promote_cancellation_window_secs`
    /// đã áp.
    #[must_use]
    pub const fn promote_effective_at(&self) -> Option<UnixSeconds> {
        self.promote_effective_at
    }

    /// Mốc effectuate đã ghi (token hoàn tất đã mint tại đó);
    /// `Some` chỉ ở `PromotePending` đã effectuate/`Completed`/
    /// terminal sau effectuate.
    #[must_use]
    pub const fn promote_effectuated_at(&self) -> Option<UnixSeconds> {
        self.promote_effectuated_at
    }

    /// Phiên bản bản ghi cho CAS: khởi tạo 1, tăng checked mỗi lần
    /// ghi (`NoChange`/`AlreadyApplied` không tăng).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    #[must_use]
    pub const fn last_operation(&self) -> &VaultTransferLastOperation {
        &self.last_operation
    }

    /// Đã effectuate: token hoàn tất đã mint, điểm không quay
    /// lại (hủy/hết hạn sau mốc này bị chặn, complete vẫn đi
    /// tiếp). Trục duy nhất cho các cổng effectuate/complete/
    /// cancel/observe.
    const fn is_effectuated(&self) -> bool {
        self.promote_effectuated_at.is_some()
    }

    /// Đang active: chưa terminal/`Completed`, hoặc cleanup relay
    /// còn `Pending`. Một tài khoản tối đa một lần chuyển active
    /// (ràng buộc CSDL phía tầng gọi).
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.phase.is_active_phase() || matches!(self.relay_cleanup, RelayCleanupState::Pending)
    }

    /// Trạng thái cho ảnh chụp đóng tài khoản suy từ aggregate này:
    /// `Active` nếu [`VaultTransfer::is_active`], ngược lại `None`.
    /// Không tự `Unknown`: tầng gọi chỉ trình `None` khi CSDL chứng
    /// minh không còn chuyển active nào của tài khoản (xem
    /// [`crate::account_closure`]).
    #[must_use]
    pub const fn closure_state(&self) -> ActiveVaultTransferState {
        if self.is_active() {
            ActiveVaultTransferState::Active
        } else {
            ActiveVaultTransferState::None
        }
    }

    /// Hạn governing của pha/kênh hiện tại cho cổng hết hạn phiên
    /// (không gồm retention, lỗi riêng): `Paired` mọi kênh hạn
    /// ghép cặp; `Transferring` relay realtime hạn relay, local/
    /// lưu tạm hạn upload 24 giờ từ created_at; pha còn lại không cổng hạn phiên ở
    /// đây (`StoredOnRelay`/`Receiving` theo retention,
    /// `ReceivedVerified` hết hạn theo `received_deadline`).
    const fn governing_session_deadline(&self) -> Option<UnixSeconds> {
        match self.phase {
            VaultTransferPhase::Paired => Some(self.pairing_deadline),
            VaultTransferPhase::Transferring => match self.channel {
                VaultTransferChannel::RealtimeRelay => self.relay_deadline,
                VaultTransferChannel::Local => Some(self.pairing_deadline),
                VaultTransferChannel::StoreAndForward => {
                    store_forward_upload_deadline(self.created_at)
                }
            },
            VaultTransferPhase::StoredOnRelay
            | VaultTransferPhase::Receiving
            | VaultTransferPhase::ReceivedVerified
            | VaultTransferPhase::PromotePending
            | VaultTransferPhase::Completed
            | VaultTransferPhase::Cancelled
            | VaultTransferPhase::Expired
            | VaultTransferPhase::Invalidated
            | VaultTransferPhase::Failed => None,
        }
    }

    fn check_clock_and_snapshot(
        &self,
        snapshot: &VaultTransferSnapshot,
        expected_primary: Option<DeviceId>,
        now: UnixSeconds,
    ) -> Result<(), VaultTransferError> {
        if now < self.last_event_at {
            return Err(VaultTransferError::ClockRollback);
        }
        if snapshot.account_id != self.account_id
            || expected_primary.is_some_and(|primary| snapshot.primary_device_id != primary)
        {
            return Err(VaultTransferError::SnapshotMismatch);
        }
        Self::check_actor_trust_consistency(self, snapshot)
    }

    /// Nhất quán `actor_trust` với trục độ tin cậy của cặp máy:
    /// actor là máy nguồn/đích thì `actor_trust` phải đúng
    /// `source_trust`/`destination_trust` của cùng ảnh chụp,
    /// không actor (hệ thống) thì `Untrusted`; actor thứ ba không
    /// ràng buộc với cặp máy (vai của nó kiểm ở từng thao tác,
    /// hủy promote đòi `TrustedSecondary`). Lệch là ảnh chụp tự
    /// mâu thuẫn, fail-closed `SnapshotMismatch` trước thẩm quyền.
    fn check_actor_trust_consistency(
        &self,
        snapshot: &VaultTransferSnapshot,
    ) -> Result<(), VaultTransferError> {
        let consistent = match snapshot.actor_device_id {
            None => snapshot.actor_trust == DeviceTrustState::Untrusted,
            Some(actor) if actor == self.source_device_id => {
                snapshot.actor_trust == snapshot.source_trust
            }
            Some(actor) if actor == self.destination_device_id => {
                snapshot.actor_trust == snapshot.destination_trust
            }
            Some(_) => true,
        };
        if consistent {
            Ok(())
        } else {
            Err(VaultTransferError::SnapshotMismatch)
        }
    }

    /// Thẩm quyền tài khoản/hạn chế theo đường. `Unknown` ở mọi
    /// trục fail-closed.
    fn check_account_authority(
        snapshot: &VaultTransferSnapshot,
        path: AuthorityPath,
    ) -> Result<(), VaultTransferError> {
        match (path, snapshot.account_state) {
            (_, AccountState::Unknown) => return Err(VaultTransferError::AccountStateUnknown),
            (AuthorityPath::Cleanup, AccountState::Active | AccountState::Inactive) => {}
            (_, AccountState::Active) => {}
            (_, AccountState::Inactive) => return Err(VaultTransferError::AccountNotActive),
        }
        match snapshot.restriction {
            AccountRestriction::Unknown => Err(VaultTransferError::RestrictionUnknown),
            AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
                if path == AuthorityPath::ActiveNoRestriction =>
            {
                Err(VaultTransferError::AccountRestricted)
            }
            // Đang khóa phòng thủ đóng băng chuyển két: mọi đường
            // chủ động (kể cả tiếp tục/complete lần chuyển đang
            // dở) bị chặn, chỉ hủy/hết hạn/dọn phía hệ thống đi.
            AccountRestriction::Locked { .. } if path != AuthorityPath::Cleanup => {
                Err(VaultTransferError::AccountRestricted)
            }
            AccountRestriction::None
            | AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
            | AccountRestriction::Locked { .. } => Ok(()),
        }
    }

    fn check_source_primary(snapshot: &VaultTransferSnapshot) -> Result<(), VaultTransferError> {
        if snapshot.source_trust == DeviceTrustState::TrustedPrimary {
            Ok(())
        } else {
            Err(VaultTransferError::SourceNotTrustedPrimary)
        }
    }

    fn check_destination_secondary(
        snapshot: &VaultTransferSnapshot,
    ) -> Result<(), VaultTransferError> {
        match snapshot.destination_trust {
            DeviceTrustState::TrustedSecondary => Ok(()),
            DeviceTrustState::Revoked => Err(VaultTransferError::DestinationRevoked),
            DeviceTrustState::TrustedPrimary
            | DeviceTrustState::Untrusted
            | DeviceTrustState::Unknown => Err(VaultTransferError::DestinationNotTrusted),
        }
    }

    /// Nguồn còn chấp nhận được khi máy đích nhận bản lưu tạm:
    /// máy chính đang hoạt động, hoặc đã thu hồi sau khi lưu tạm
    /// (AC-35). Chỉ dùng ở pha lưu tạm/nhận/confirm lưu tạm.
    fn check_source_primary_or_revoked(
        snapshot: &VaultTransferSnapshot,
    ) -> Result<(), VaultTransferError> {
        if matches!(
            snapshot.source_trust,
            DeviceTrustState::TrustedPrimary | DeviceTrustState::Revoked
        ) {
            Ok(())
        } else {
            Err(VaultTransferError::SourceNotTrustedPrimary)
        }
    }

    fn check_actor(
        snapshot: &VaultTransferSnapshot,
        expected: DeviceId,
    ) -> Result<(), VaultTransferError> {
        if snapshot.actor_device_id == Some(expected) {
            Ok(())
        } else {
            Err(VaultTransferError::ActorNotAuthorized)
        }
    }

    /// Actor hệ thống/dọn dẹp: không actor, hoặc đúng một trong
    /// cặp máy của lần chuyển.
    fn check_system_actor(
        &self,
        snapshot: &VaultTransferSnapshot,
    ) -> Result<(), VaultTransferError> {
        match snapshot.actor_device_id {
            None => Ok(()),
            Some(actor)
                if actor == self.source_device_id || actor == self.destination_device_id =>
            {
                Ok(())
            }
            Some(_) => Err(VaultTransferError::ActorNotAuthorized),
        }
    }

    fn next_generation(&self) -> Result<u64, VaultTransferError> {
        self.generation
            .checked_add(1)
            .ok_or(VaultTransferError::Overflow)
    }

    /// Nhận diện thử lại thao tác cuối: cùng định danh thì
    /// fingerprint trình lại phải exact mọi trục, khác là xung đột
    /// trước mọi kiểm pha/bằng chứng tiếp theo.
    fn identify_retry(
        &self,
        operation_id: VaultTransferOperationId,
        kind: &VaultTransferFingerprintKind,
    ) -> Result<bool, VaultTransferError> {
        if self.last_operation.id != operation_id {
            return Ok(false);
        }
        if &self.last_operation.fingerprint.kind != kind {
            return Err(VaultTransferError::OperationConflict);
        }
        Ok(true)
    }

    /// Kết cục thử lại exact sau khi ảnh chụp + bằng chứng tươi đã
    /// qua: trạng thái hiện tại phải đúng kết quả đã ghi.
    fn retry_outcome(&self) -> Result<VaultTransferOutcome, VaultTransferError> {
        let fingerprint = &self.last_operation.fingerprint;
        if self.phase != fingerprint.resulting_phase
            || self.relay_cleanup != fingerprint.resulting_relay_cleanup
            || self.sent_bytes != fingerprint.resulting_sent_bytes
            || self.received_bytes != fingerprint.resulting_received_bytes
            || self.generation != fingerprint.resulting_generation
        {
            return Err(VaultTransferError::SnapshotMismatch);
        }
        Ok(VaultTransferOutcome::AlreadyApplied)
    }

    /// Ghi kết cục một thao tác đã qua mọi cổng và đã áp chuyển
    /// trạng thái lên `self`: fingerprint kết quả suy từ trạng
    /// thái hiện tại sau chuyển. Chỉ gọi sau khi mọi kiểm tra/
    /// overflow đã xong để từ chối không đổi trạng thái.
    fn commit(
        &mut self,
        operation_id: VaultTransferOperationId,
        kind: VaultTransferFingerprintKind,
        generation: u64,
        now: UnixSeconds,
    ) {
        let fingerprint = VaultTransferOperationFingerprint {
            kind,
            base_generation: self.generation,
            resulting_generation: generation,
            resulting_phase: self.phase,
            resulting_relay_cleanup: self.relay_cleanup,
            resulting_sent_bytes: self.sent_bytes,
            resulting_received_bytes: self.received_bytes,
        };
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = VaultTransferLastOperation {
            id: operation_id,
            fingerprint,
            recorded_at: now,
        };
    }

    fn notify(&self, kind: VaultTransferNotificationKind) -> VaultTransferEffect {
        VaultTransferEffect::NotifyTransferEvent {
            kind,
            source_device_id: self.source_device_id,
            destination_device_id: self.destination_device_id,
        }
    }

    /// Cleanup relay có vào `Pending` khi lần chuyển kết thúc ở
    /// trạng thái hiện tại không: kênh relay và đã gửi byte nào
    /// hoặc đã lưu tạm. Gọi trước khi đổi pha, sau khi tiến trình
    /// đã chốt.
    fn cleanup_pending_on_end(&self) -> bool {
        // Chỉ vào `Pending` từ `NotRequired`: cleanup đã
        // `Pending` (lưu tạm đã phát xóa tại `confirm_receipt`)
        // hay đã `Confirmed` thì thao tác kết thúc không phát
        // lại hiệu ứng xóa và không reset `Confirmed` về
        // `Pending`.
        self.channel.is_relay()
            && self.relay_cleanup == RelayCleanupState::NotRequired
            && (self.sent_bytes > 0 || self.stored_at.is_some())
    }

    /// Hiệu ứng kết thúc dùng chung hủy/hết hạn/vô hiệu/thất bại/
    /// complete: audit đầu, (wipe nếu có), invalidate -> delete
    /// khi cleanup `Pending`, thông báo cuối. Đặt cleanup `Pending`
    /// lên `self` khi `pending` đúng; chỉ gọi sau mọi kiểm tra.
    fn ending_effects(
        &mut self,
        audit: VaultTransferAuditKind,
        notification: VaultTransferNotificationKind,
        pending: bool,
        wipe_destination: bool,
    ) -> Vec<VaultTransferEffect> {
        let mut effects = vec![VaultTransferEffect::RecordAudit { kind: audit }];
        if wipe_destination {
            effects.push(VaultTransferEffect::RequireVaultWipeOnDevice {
                device_id: self.destination_device_id,
            });
        }
        if pending {
            self.relay_cleanup = RelayCleanupState::Pending;
            effects.push(VaultTransferEffect::InvalidateRelaySession {
                transfer_id: self.transfer_id,
            });
            effects.push(VaultTransferEffect::DeleteRelayCiphertext {
                transfer_id: self.transfer_id,
            });
        }
        effects.push(self.notify(notification));
        effects
    }

    /// Gắn kết grant `TransferVault` dùng chung khởi tạo/thử lại
    /// khởi tạo, trước cửa sổ: tài khoản/đích trong action/máy
    /// trình = nguồn/UUID thao tác/cờ thử lại đổi email `false`/
    /// bind exact phiên kỳ vọng `expected_session_binding` (grant
    /// cũ không bind `None` tự fail) lệch bất kỳ trục nào là
    /// `GrantMismatch`, rồi nghĩa vụ rỗng, rồi phương thức mật
    /// khẩu két/sinh trắc. Cửa sổ grant kiểm riêng sau gắn kết
    /// khẳng định ghép cặp ở từng đường (sàn mốc khác nhau: khởi
    /// tạo mới không sàn, thử lại sàn mốc sự kiện cuối).
    fn check_transfer_grant(
        grant: &SensitiveActionGrant,
        account_id: AccountId,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        operation_id: VaultTransferOperationId,
        expected_session_binding: GrantSessionBinding,
    ) -> Result<(), VaultTransferError> {
        if grant.account_id() != account_id
            || grant.action()
                != (SensitiveAction::TransferVault {
                    destination_device: destination_device_id,
                })
            || grant.device_id() != Some(source_device_id)
            || grant.operation_id().as_uuid() != operation_id.as_uuid()
            || grant.is_pending_email_change_retry()
            || !grant.is_bound_to_session(expected_session_binding)
        {
            return Err(VaultTransferError::GrantMismatch);
        }
        if !grant.obligations().is_empty() {
            return Err(VaultTransferError::ObligationsMismatch);
        }
        if !method_allowed(grant.method()) {
            return Err(VaultTransferError::GrantMethodNotAllowed);
        }
        Ok(())
    }

    /// Gắn kết grant `PromoteVaultTransfer` lúc khởi tạo promote,
    /// trước cửa sổ: tài khoản/đích trong action/máy trình =
    /// máy đích (`Some(destination)`)/UUID thao tác/cờ thử lại
    /// đổi email `false`/bind exact phiên kỳ vọng
    /// `expected_session_binding` (grant cũ không bind `None` tự
    /// fail) lệch bất kỳ trục nào là `GrantMismatch`, rồi nghĩa
    /// vụ đúng
    /// `[VaultTransferPromoteCancellationWindow]`, rồi phương
    /// thức mật khẩu két/sinh trắc, rồi binding digest
    /// `digest_version == 1` và mọi digest khác 0 (phòng thủ sâu:
    /// cổng mint §4.4 đã chặn phương thức/binding không hợp lệ,
    /// aggregate kiểm lại không tin grant tự thân).
    fn check_promote_grant(
        &self,
        grant: &SensitiveActionGrant,
        operation_id: VaultTransferOperationId,
        expected_session_binding: GrantSessionBinding,
    ) -> Result<(), VaultTransferError> {
        if grant.account_id() != self.account_id
            || grant.action()
                != (SensitiveAction::PromoteVaultTransfer {
                    destination_device: self.destination_device_id,
                })
            || grant.device_id() != Some(self.destination_device_id)
            || grant.operation_id().as_uuid() != operation_id.as_uuid()
            || grant.is_pending_email_change_retry()
            || !grant.is_bound_to_session(expected_session_binding)
        {
            return Err(VaultTransferError::GrantMismatch);
        }
        if grant.obligations()
            != [SensitiveActionObligation::VaultTransferPromoteCancellationWindow]
        {
            return Err(VaultTransferError::ObligationsMismatch);
        }
        if !method_allowed(grant.method()) {
            return Err(VaultTransferError::GrantMethodNotAllowed);
        }
        let binding = grant.binding();
        if binding.digest_version != 1
            || binding.param_digest == [0; 32]
            || binding.fence_digest == [0; 32]
            || binding.audience_digest == [0; 32]
        {
            return Err(VaultTransferError::GrantMismatch);
        }
        Ok(())
    }

    /// Cửa sổ khẳng định trình lại trên lần chuyển đã có: cùng
    /// trần chính sách, cùng sàn mốc sự kiện cuối và cùng cặp lỗi
    /// khẳng định ở mọi thao tác; chỉ grant khởi tạo/thử lại khởi
    /// tạo dùng cặp lỗi grant riêng qua [`check_window`].
    fn check_assertion_window(
        &self,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<(), VaultTransferError> {
        check_window(
            observed_at,
            valid_until,
            policy.max_evidence_window_secs,
            now,
            Some(self.last_event_at),
            VaultTransferError::AssertionWindowTooLong,
            VaultTransferError::AssertionOutsideValidityWindow,
        )
    }

    /// Đuôi dùng chung của thao tác kết thúc (complete/hủy/thất
    /// bại/vô hiệu/hết hạn) sau khi mọi cổng pha/thẩm quyền/bằng
    /// chứng đã qua và `pending`/`wipe_destination` đã suy từ
    /// trạng thái trước chuyển pha: kiểm `generation` checked
    /// trước mọi đổi trạng thái, đặt pha kết thúc, phát hiệu ứng
    /// kết thúc (cleanup `Pending` đặt tại đây), rồi ghi thao tác
    /// cuối để fingerprint kết quả khớp trạng thái sau chuyển.
    #[allow(clippy::too_many_arguments)]
    fn finish_ending(
        &mut self,
        operation_id: VaultTransferOperationId,
        kind: VaultTransferFingerprintKind,
        phase: VaultTransferPhase,
        audit: VaultTransferAuditKind,
        notification: VaultTransferNotificationKind,
        pending: bool,
        wipe_destination: bool,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        let generation = self.next_generation()?;
        self.phase = phase;
        let effects = self.ending_effects(audit, notification, pending, wipe_destination);
        self.commit(operation_id, kind, generation, now);
        Ok(VaultTransferOutcome::Applied { effects })
    }
}

impl VaultTransfer {
    /// Khởi tạo lần chuyển `Paired`, `generation` 1: tiêu hao grant
    /// §4.4 `TransferVault { destination }` bind exact phiên
    /// nguồn `expected_session_binding` lúc khởi tạo kèm khẳng
    /// định ghép cặp tại chỗ exact bind exact cùng phiên nguồn
    /// đó (không bind/lệch phiên `AssertionMismatch` trước cửa
    /// sổ; xem doc module; domain không
    /// thẩm định binding thuộc presenter/phiên sống, call-site
    /// suy từ scope). Tầng gọi tiêu
    /// hao `SensitiveOperationId` lần đầu nguyên tử cùng giao dịch/
    /// CAS/audit/outbox và ràng buộc một chuyển active mỗi tài
    /// khoản; thử lại exact còn là thao tác cuối đi qua
    /// [`VaultTransfer::retry_create`] (ngoại lệ tiêu hao thứ sáu),
    /// không gọi lại đường này.
    ///
    /// # Errors
    ///
    /// [`VaultTransferError`] phân biệt lý do cho phía server theo
    /// thứ tự kiểm ở doc module; ra ngoài chỉ trả `public_code`
    /// generic.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        grant: SensitiveActionGrant,
        pairing: VerifiedVaultPairingAssertion,
        snapshot: &VaultTransferSnapshot,
        expected_session_binding: GrantSessionBinding,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferCreateOutcome, VaultTransferError> {
        policy.validate()?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveNoRestriction)?;
        if snapshot.other_active_transfer != OtherActiveVaultTransfer::None {
            return Err(VaultTransferError::OtherActiveTransfer);
        }
        Self::check_source_primary(snapshot)?;
        Self::check_destination_secondary(snapshot)?;
        // Gắn kết exact grant + ghép cặp + ảnh chụp trước cửa sổ.
        // Đối chiếu bind phiên của khẳng định ghép cặp tính
        // trước (chỉ bool, thứ tự lỗi không đổi: grant vẫn
        // trước) vì `expected_session_binding` bị tiêu hao vào
        // kiểm grant và binding không `Clone`/`Copy`.
        let source = pairing.source_device_id;
        let destination = pairing.destination_device_id;
        let pairing_bound = pairing.is_bound_to_session(&expected_session_binding);
        Self::check_transfer_grant(
            &grant,
            snapshot.account_id,
            source,
            destination,
            operation_id,
            expected_session_binding,
        )?;
        if pairing.account_id != snapshot.account_id
            || pairing.transfer_id != transfer_id
            || pairing.operation_id != operation_id
            || source == destination
            || pairing.manifest_digest == [0; 32]
            || !pairing_bound
        {
            return Err(VaultTransferError::AssertionMismatch);
        }
        if snapshot.primary_device_id != source
            || snapshot.actor_device_id != Some(source)
            || snapshot.actor_trust != snapshot.source_trust
        {
            return Err(VaultTransferError::SnapshotMismatch);
        }
        check_window(
            grant.observed_at(),
            grant.valid_until(),
            // Grant nhạy cảm bị trần nhỏ hơn: ghép cặp theo trần
            // bằng chứng (tới 900), grant không quá trần grant
            // CTO 300 kể cả khi chính sách đặt 900.
            policy
                .max_evidence_window_secs
                .min(crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS),
            now,
            None,
            VaultTransferError::GrantWindowTooLong,
            VaultTransferError::GrantOutsideValidityWindow,
        )?;
        check_window(
            pairing.observed_at,
            pairing.valid_until,
            policy.max_evidence_window_secs,
            now,
            None,
            VaultTransferError::AssertionWindowTooLong,
            VaultTransferError::AssertionOutsideValidityWindow,
        )?;
        if pairing.channel.is_relay() && !pairing.relay_consent {
            return Err(VaultTransferError::RelayConsentRequired);
        }
        if pairing.total_bytes == 0 {
            return Err(VaultTransferError::InvalidTotalBytes);
        }
        // Khai báo dung lượng két ciphertext dương ở mọi kênh;
        // kênh relay còn bị trần khai báo 5 GiB + trần gói
        // checked theo khai báo (vượt/tràn là fail-closed qua
        // `relay_package_cap_bytes` trả `None`), kênh `Local`
        // không trần khai báo/gói (AC-34: không quota/trần dung
        // lượng cục bộ). Digest manifest khác 0 đã kiểm ở gắn
        // kết khẳng định phía trên, mọi kênh.
        if pairing.declared_vault_ciphertext_bytes == 0 {
            return Err(VaultTransferError::InvalidDeclaredBytes);
        }
        if pairing.channel.is_relay()
            && relay_package_cap_bytes(pairing.declared_vault_ciphertext_bytes)
                .is_none_or(|cap| pairing.total_bytes > cap)
        {
            return Err(VaultTransferError::PackageCapExceeded);
        }
        // Hai hạn neo tại `created_at` (= `now` khởi tạo), checked:
        // ghép cặp mọi kênh, relay chỉ kênh realtime.
        let pairing_deadline = now
            .get()
            .checked_add(policy.pairing_ttl_secs)
            .map(UnixSeconds::new)
            .ok_or(VaultTransferError::Overflow)?;
        let relay_deadline = if pairing.channel == VaultTransferChannel::RealtimeRelay {
            Some(
                now.get()
                    .checked_add(policy.relay_session_ttl_secs)
                    .map(UnixSeconds::new)
                    .ok_or(VaultTransferError::Overflow)?,
            )
        } else {
            None
        };
        if pairing.channel == VaultTransferChannel::StoreAndForward
            && store_forward_upload_deadline(now).is_none()
        {
            return Err(VaultTransferError::Overflow);
        }
        let kind = VaultTransferFingerprintKind::Create {
            channel: pairing.channel,
            source_device_id: source,
            destination_device_id: destination,
            vault_snapshot_id: pairing.vault_snapshot_id,
            total_bytes: pairing.total_bytes,
            declared_vault_ciphertext_bytes: pairing.declared_vault_ciphertext_bytes,
            manifest_digest: pairing.manifest_digest,
            relay_consent: pairing.relay_consent,
            cellular_allowed: pairing.cellular_allowed,
            method: grant.method(),
            actor_device_id: source,
            pairing_ttl_secs: policy.pairing_ttl_secs,
            relay_session_ttl_secs: policy.relay_session_ttl_secs,
            store_forward_retention_secs: policy.store_forward_retention_secs,
            received_verified_ttl_secs: policy.received_verified_ttl_secs,
            promote_cancellation_window_secs: policy.promote_cancellation_window_secs,
        };
        let transfer = Self {
            account_id: snapshot.account_id,
            transfer_id,
            source_device_id: source,
            destination_device_id: destination,
            channel: pairing.channel,
            phase: VaultTransferPhase::Paired,
            relay_cleanup: RelayCleanupState::NotRequired,
            vault_snapshot_id: pairing.vault_snapshot_id,
            total_bytes: pairing.total_bytes,
            declared_vault_ciphertext_bytes: pairing.declared_vault_ciphertext_bytes,
            manifest_digest: pairing.manifest_digest,
            sent_bytes: 0,
            received_bytes: 0,
            relay_consent: pairing.relay_consent,
            cellular_allowed: pairing.cellular_allowed,
            method: grant.method(),
            pairing_ttl_secs: policy.pairing_ttl_secs,
            relay_session_ttl_secs: policy.relay_session_ttl_secs,
            store_forward_retention_secs: policy.store_forward_retention_secs,
            received_verified_ttl_secs: policy.received_verified_ttl_secs,
            promote_cancellation_window_secs: policy.promote_cancellation_window_secs,
            created_at: now,
            pairing_deadline,
            relay_deadline,
            legacy_upload_expiry: false,
            stored_at: None,
            retention_deadline: None,
            received_verified_at: None,
            received_deadline: None,
            promote_initiated_at: None,
            promote_effective_at: None,
            promote_effectuated_at: None,
            generation: 1,
            last_event_at: now,
            last_operation: VaultTransferLastOperation {
                id: operation_id,
                fingerprint: VaultTransferOperationFingerprint {
                    kind,
                    base_generation: 0,
                    resulting_generation: 1,
                    resulting_phase: VaultTransferPhase::Paired,
                    resulting_relay_cleanup: RelayCleanupState::NotRequired,
                    resulting_sent_bytes: 0,
                    resulting_received_bytes: 0,
                },
                recorded_at: now,
            },
        };
        let effects = vec![
            VaultTransferEffect::RecordAudit {
                kind: VaultTransferAuditKind::Initiated {
                    channel: transfer.channel,
                },
            },
            transfer.notify(VaultTransferNotificationKind::Initiated),
        ];
        Ok(VaultTransferCreateOutcome { transfer, effects })
    }

    /// Thử lại khởi tạo exact còn là thao tác cuối — **ngoại lệ
    /// tiêu hao thứ sáu**: trình grant + khẳng định ghép cặp
    /// tươi đều bind exact phiên nguồn hiện tại
    /// `expected_session_binding` (cùng phiên hay phiên mới;
    /// không bind/bind phiên cũ không ack — grant
    /// `GrantMismatch`, khẳng định `AssertionMismatch`) cùng
    /// UUID thao tác, fingerprint mọi trục exact (kể cả
    /// TTL/retention đã
    /// áp lúc khởi tạo — chính sách hiện hành chỉ validate + trần
    /// cửa sổ grant/ghép cặp tươi, TTL/retention hiện hành đổi
    /// không gây xung đột), nhận `AlreadyApplied` không tiêu hao lại
    /// `SensitiveOperationId`, không hiệu ứng, không đổi trạng
    /// thái. Khác trục là `OperationConflict`; thao tác cuối không
    /// còn là khởi tạo (A-B-A) cũng xung đột ở domain và bị sổ tầng
    /// gọi chặn trước khi mint grant.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::create`].
    #[allow(clippy::too_many_arguments)]
    pub fn retry_create(
        &mut self,
        operation_id: VaultTransferOperationId,
        grant: SensitiveActionGrant,
        pairing: VerifiedVaultPairingAssertion,
        snapshot: &VaultTransferSnapshot,
        expected_session_binding: GrantSessionBinding,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveNoRestriction)?;
        if snapshot.other_active_transfer != OtherActiveVaultTransfer::ThisTransfer {
            return Err(VaultTransferError::OtherActiveTransfer);
        }
        Self::check_source_primary(snapshot)?;
        Self::check_destination_secondary(snapshot)?;
        Self::check_actor(snapshot, self.source_device_id)?;
        let kind = VaultTransferFingerprintKind::Create {
            channel: pairing.channel,
            source_device_id: pairing.source_device_id,
            destination_device_id: pairing.destination_device_id,
            vault_snapshot_id: pairing.vault_snapshot_id,
            total_bytes: pairing.total_bytes,
            declared_vault_ciphertext_bytes: pairing.declared_vault_ciphertext_bytes,
            manifest_digest: pairing.manifest_digest,
            relay_consent: pairing.relay_consent,
            cellular_allowed: pairing.cellular_allowed,
            method: grant.method(),
            actor_device_id: self.source_device_id,
            // TTL/retention trong fingerprint là giá trị đã áp lúc
            // khởi tạo, không phải chính sách hiện hành: cấu hình
            // server đổi sau khởi tạo không biến thử lại exact
            // thành xung đột. Chính sách hiện hành ở đây chỉ được
            // validate (đầu hàm) và làm trần cửa sổ grant/ghép cặp
            // tươi (check_window bên dưới).
            pairing_ttl_secs: self.pairing_ttl_secs,
            relay_session_ttl_secs: self.relay_session_ttl_secs,
            store_forward_retention_secs: self.store_forward_retention_secs,
            received_verified_ttl_secs: self.received_verified_ttl_secs,
            promote_cancellation_window_secs: self.promote_cancellation_window_secs,
        };
        if !self.identify_retry(operation_id, &kind)? {
            return Err(VaultTransferError::OperationConflict);
        }
        // Như `create`: bool bind phiên tính trước kiểm grant
        // tiêu hao `expected_session_binding`, lỗi grant vẫn
        // trước lỗi khẳng định.
        let pairing_bound = pairing.is_bound_to_session(&expected_session_binding);
        Self::check_transfer_grant(
            &grant,
            self.account_id,
            self.source_device_id,
            self.destination_device_id,
            operation_id,
            expected_session_binding,
        )?;
        if pairing.account_id != self.account_id
            || pairing.transfer_id != self.transfer_id
            || pairing.operation_id != operation_id
            || !pairing_bound
        {
            return Err(VaultTransferError::AssertionMismatch);
        }
        check_window(
            grant.observed_at(),
            grant.valid_until(),
            // Grant nhạy cảm bị trần nhỏ hơn: ghép cặp theo trần
            // bằng chứng (tới 900), grant không quá trần grant
            // CTO 300 kể cả khi chính sách đặt 900.
            policy
                .max_evidence_window_secs
                .min(crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS),
            now,
            Some(self.last_event_at),
            VaultTransferError::GrantWindowTooLong,
            VaultTransferError::GrantOutsideValidityWindow,
        )?;
        self.check_assertion_window(pairing.observed_at, pairing.valid_until, policy, now)?;
        self.retry_outcome()
    }

    /// Bắt đầu truyền `Paired -> Transferring` bởi máy nguồn
    /// `TrustedPrimary` khi `now < pairing_deadline` mọi kênh (kể
    /// cả relay realtime: không bắt đầu sau hạn ghép cặp). Không
    /// audit/thông báo.
    ///
    /// # Errors
    ///
    /// [`VaultTransferError`] theo thứ tự kiểm ở doc module; ra
    /// ngoài chỉ trả `public_code` generic.
    pub fn begin_transfer(
        &mut self,
        operation_id: VaultTransferOperationId,
        snapshot: &VaultTransferSnapshot,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveAllowPending)?;
        Self::check_source_primary(snapshot)?;
        Self::check_destination_secondary(snapshot)?;
        Self::check_actor(snapshot, self.source_device_id)?;
        let kind = VaultTransferFingerprintKind::BeginTransfer {
            actor_device_id: self.source_device_id,
        };
        if self.identify_retry(operation_id, &kind)? {
            return self.retry_outcome();
        }
        if self.phase != VaultTransferPhase::Paired {
            return Err(VaultTransferError::InvalidPhase);
        }
        if now >= self.pairing_deadline {
            return Err(VaultTransferError::SessionExpired);
        }
        let generation = self.next_generation()?;
        self.phase = VaultTransferPhase::Transferring;
        self.commit(operation_id, kind, generation, now);
        Ok(VaultTransferOutcome::Applied {
            effects: Vec::new(),
        })
    }

    /// Báo tiến trình byte đã xác minh: `Transferring` máy nguồn
    /// trục gửi, `Receiving` máy đích trục nhận. Đơn điệu, không
    /// vượt tổng; bằng giá trị cũ là `NoChange` không ghi; đạt
    /// tổng không tự hoàn tất. Không audit/thông báo.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn report_progress(
        &mut self,
        operation_id: VaultTransferOperationId,
        snapshot: &VaultTransferSnapshot,
        progress_bytes: u64,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveAllowPending)?;
        let (actor, resulting_sent, resulting_received) = match self.phase {
            VaultTransferPhase::Transferring => {
                Self::check_source_primary(snapshot)?;
                Self::check_destination_secondary(snapshot)?;
                Self::check_actor(snapshot, self.source_device_id)?;
                (self.source_device_id, progress_bytes, self.received_bytes)
            }
            VaultTransferPhase::Receiving => {
                Self::check_source_primary_or_revoked(snapshot)?;
                Self::check_destination_secondary(snapshot)?;
                Self::check_actor(snapshot, self.destination_device_id)?;
                (self.destination_device_id, self.sent_bytes, progress_bytes)
            }
            VaultTransferPhase::Paired
            | VaultTransferPhase::StoredOnRelay
            | VaultTransferPhase::ReceivedVerified
            | VaultTransferPhase::PromotePending
            | VaultTransferPhase::Completed
            | VaultTransferPhase::Cancelled
            | VaultTransferPhase::Expired
            | VaultTransferPhase::Invalidated
            | VaultTransferPhase::Failed => {
                // Nhận diện xung đột thao tác cuối trước lỗi pha:
                // trình lại định danh cuối cho tiến trình ở pha
                // không báo tiến trình được là xung đột, không phải
                // thử lại.
                if self.last_operation.id == operation_id {
                    return Err(VaultTransferError::OperationConflict);
                }
                return Err(VaultTransferError::InvalidPhase);
            }
        };
        let kind = VaultTransferFingerprintKind::ReportProgress {
            actor_device_id: actor,
            sent_bytes: resulting_sent,
            received_bytes: resulting_received,
        };
        if self.identify_retry(operation_id, &kind)? {
            return self.retry_outcome();
        }
        match self.phase {
            VaultTransferPhase::Transferring => {
                // Governing theo kênh: relay realtime hạn relay,
                // local hạn ghép cặp, lưu tạm hạn upload 24 giờ.
                if self
                    .governing_session_deadline()
                    .is_some_and(|deadline| now >= deadline)
                {
                    return Err(VaultTransferError::SessionExpired);
                }
            }
            VaultTransferPhase::Receiving => {
                if self
                    .retention_deadline
                    .is_some_and(|deadline| now >= deadline)
                {
                    return Err(VaultTransferError::RetentionExpired);
                }
            }
            _ => unreachable!("phase checked above"),
        }
        if progress_bytes > self.total_bytes {
            return Err(VaultTransferError::ProgressExceedsTotal);
        }
        let current = match self.phase {
            VaultTransferPhase::Transferring => self.sent_bytes,
            _ => self.received_bytes,
        };
        if progress_bytes < current {
            return Err(VaultTransferError::ProgressRegression);
        }
        if progress_bytes == current {
            return Ok(VaultTransferOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        match self.phase {
            VaultTransferPhase::Transferring => self.sent_bytes = progress_bytes,
            _ => self.received_bytes = progress_bytes,
        }
        self.commit(operation_id, kind, generation, now);
        Ok(VaultTransferOutcome::Applied {
            effects: Vec::new(),
        })
    }

    /// Đánh dấu ciphertext đã lưu tạm ở relay: chỉ
    /// `StoreAndForward`, gửi đủ tổng, khẳng định exact bind
    /// exact phiên nguồn `expected_session_binding` non-`Option`
    /// sau ảnh chụp, trước chính sách (không bind/lệch phiên
    /// `AssertionMismatch` trong gắn kết exact, trước cửa sổ/
    /// ack thử lại/pha/hạn ghép cặp/tiến trình; domain không
    /// thẩm định binding thuộc presenter/phiên sống, call-site
    /// suy từ scope máy nguồn), trước hạn ghép cặp; vào
    /// `StoredOnRelay` với hạn retention từ retention đã lưu lúc
    /// khởi tạo, checked. Thử lại exact trình khẳng định tươi
    /// bind phiên hiện tại (cùng hay mới sau đăng nhập lại) nhận
    /// `AlreadyApplied` không đặt lại retention; khẳng định
    /// cũ/không bind/bind phiên đích không ack.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn mark_stored(
        &mut self,
        operation_id: VaultTransferOperationId,
        assertion: VerifiedRelayStoredAssertion,
        snapshot: &VaultTransferSnapshot,
        expected_session_binding: GrantSessionBinding,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveAllowPending)?;
        Self::check_source_primary(snapshot)?;
        Self::check_destination_secondary(snapshot)?;
        Self::check_actor(snapshot, self.source_device_id)?;
        let kind = VaultTransferFingerprintKind::MarkStored {
            actor_device_id: self.source_device_id,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        if assertion.account_id != self.account_id
            || assertion.transfer_id != self.transfer_id
            || assertion.operation_id != operation_id
            || assertion.vault_snapshot_id != self.vault_snapshot_id
            || assertion.total_bytes != self.total_bytes
            || !assertion.is_bound_to_session(&expected_session_binding)
        {
            return Err(VaultTransferError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        if is_retry {
            return self.retry_outcome();
        }
        if self.channel != VaultTransferChannel::StoreAndForward
            || self.phase != VaultTransferPhase::Transferring
        {
            return Err(VaultTransferError::InvalidPhase);
        }
        // Upload uses its own immutable deadline; retention starts only
        // after successful storage, with no extension on retries.
        if store_forward_upload_deadline(self.created_at).is_none_or(|deadline| now >= deadline) {
            return Err(VaultTransferError::SessionExpired);
        }
        if self.sent_bytes != self.total_bytes {
            return Err(VaultTransferError::ProgressIncomplete);
        }
        let retention_deadline = now
            .get()
            .checked_add(self.store_forward_retention_secs)
            .map(UnixSeconds::new)
            .ok_or(VaultTransferError::Overflow)?;
        let generation = self.next_generation()?;
        self.phase = VaultTransferPhase::StoredOnRelay;
        self.stored_at = Some(now);
        self.retention_deadline = Some(retention_deadline);
        self.commit(operation_id, kind, generation, now);
        Ok(VaultTransferOutcome::Applied {
            effects: vec![
                VaultTransferEffect::RecordAudit {
                    kind: VaultTransferAuditKind::StoredOnRelay,
                },
                self.notify(VaultTransferNotificationKind::StoredOnRelay),
            ],
        })
    }

    /// Máy đích bắt đầu nhận bản lưu tạm `StoredOnRelay ->
    /// Receiving` khi `now < retention_deadline`, đặt lại trục
    /// nhận về 0. Nguồn đã thu hồi sau khi lưu vẫn nhận được
    /// (AC-35). Không audit/thông báo.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn begin_receipt(
        &mut self,
        operation_id: VaultTransferOperationId,
        snapshot: &VaultTransferSnapshot,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveAllowPending)?;
        Self::check_source_primary_or_revoked(snapshot)?;
        Self::check_destination_secondary(snapshot)?;
        Self::check_actor(snapshot, self.destination_device_id)?;
        let kind = VaultTransferFingerprintKind::BeginReceipt {
            actor_device_id: self.destination_device_id,
        };
        if self.identify_retry(operation_id, &kind)? {
            return self.retry_outcome();
        }
        if self.phase != VaultTransferPhase::StoredOnRelay {
            return Err(VaultTransferError::InvalidPhase);
        }
        if self
            .retention_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            return Err(VaultTransferError::RetentionExpired);
        }
        let generation = self.next_generation()?;
        self.phase = VaultTransferPhase::Receiving;
        self.received_bytes = 0;
        self.commit(operation_id, kind, generation, now);
        Ok(VaultTransferOutcome::Applied {
            effects: Vec::new(),
        })
    }

    /// Xác nhận máy đích đã nhận đủ và kiểm toàn vẹn: từ
    /// `Transferring` kênh `Local`/`RealtimeRelay` gửi đủ, hoặc
    /// `Receiving` nhận đủ, qua khẳng định exact bind exact
    /// phiên đích `expected_session_binding` non-`Option` sau
    /// ảnh chụp, trước chính sách (không bind/lệch phiên
    /// `AssertionMismatch` trong gắn kết exact, trước cửa sổ/
    /// ack thử lại/pha; domain không thẩm định binding thuộc
    /// presenter/phiên sống, call-site suy từ scope máy đích).
    /// Vào
    /// `ReceivedVerified`, đặt `received_verified_at = now` và
    /// `received_deadline = now + received_verified_ttl_secs` đã
    /// áp (checked) — **không** mint token hoàn tất (residual
    /// #17: token chỉ mint tại `effectuate_promotion` sau cửa sổ
    /// hủy). Lưu tạm phát ngay hiệu ứng vô hiệu phiên + xóa
    /// ciphertext relay, cleanup vào `Pending` tại
    /// `ReceivedVerified` (CTO mục 8: đích nhận đủ thì xóa bản
    /// lưu tạm); `Local`/realtime không cleanup tại đây. Chờ
    /// đổi email chặn confirm; nguồn đã thu hồi chỉ chấp nhận ở
    /// đường lưu tạm.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn confirm_receipt(
        &mut self,
        operation_id: VaultTransferOperationId,
        assertion: VerifiedVaultReceiptIntegrityAssertion,
        snapshot: &VaultTransferSnapshot,
        expected_session_binding: GrantSessionBinding,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveNoRestriction)?;
        // Nguồn thu hồi chỉ ở đường lưu tạm đã lưu/đang nhận;
        // kênh trực tiếp/relay thời gian thực đòi nguồn còn máy
        // chính. Kiểm theo kênh + pha hiện tại trước nhận diện
        // thử lại: thử lại confirm còn ở `ReceivedVerified` kênh
        // lưu tạm vẫn chấp nhận nguồn thu hồi.
        if self.channel == VaultTransferChannel::StoreAndForward {
            Self::check_source_primary_or_revoked(snapshot)?;
        } else {
            Self::check_source_primary(snapshot)?;
        }
        Self::check_destination_secondary(snapshot)?;
        Self::check_actor(snapshot, self.destination_device_id)?;
        let kind = VaultTransferFingerprintKind::ConfirmReceipt {
            actor_device_id: self.destination_device_id,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        if assertion.account_id != self.account_id
            || assertion.transfer_id != self.transfer_id
            || assertion.operation_id != operation_id
            || assertion.destination_device_id != self.destination_device_id
            || assertion.vault_snapshot_id != self.vault_snapshot_id
            || assertion.total_bytes != self.total_bytes
            || !assertion.is_bound_to_session(&expected_session_binding)
        {
            return Err(VaultTransferError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        if is_retry {
            return self.retry_outcome();
        }
        match (self.channel, self.phase) {
            (
                VaultTransferChannel::Local | VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Transferring,
            ) => {
                // Local hạn ghép cặp, relay realtime hạn relay.
                if self
                    .governing_session_deadline()
                    .is_some_and(|deadline| now >= deadline)
                {
                    return Err(VaultTransferError::SessionExpired);
                }
                if self.sent_bytes != self.total_bytes {
                    return Err(VaultTransferError::ProgressIncomplete);
                }
            }
            (VaultTransferChannel::StoreAndForward, VaultTransferPhase::Receiving) => {
                if self
                    .retention_deadline
                    .is_some_and(|deadline| now >= deadline)
                {
                    return Err(VaultTransferError::RetentionExpired);
                }
                if self.received_bytes != self.total_bytes {
                    return Err(VaultTransferError::ProgressIncomplete);
                }
            }
            _ => return Err(VaultTransferError::InvalidPhase),
        }
        let received_deadline = now
            .get()
            .checked_add(self.received_verified_ttl_secs)
            .map(UnixSeconds::new)
            .ok_or(VaultTransferError::Overflow)?;
        let generation = self.next_generation()?;
        self.phase = VaultTransferPhase::ReceivedVerified;
        self.received_bytes = self.total_bytes;
        self.received_verified_at = Some(now);
        self.received_deadline = Some(received_deadline);
        // Lưu tạm: đích đã nhận đủ thì ciphertext ở relay phải
        // xóa ngay (CTO-TRANSFER-01 mục 8), không giữ tới
        // complete/hủy/hết hạn cửa sổ promote. Cleanup vào
        // `Pending` ngay tại `ReceivedVerified`, hiệu ứng theo
        // thứ tự đóng audit -> invalidate -> delete -> notify.
        // `Local` không relay; `RealtimeRelay` không bản lưu
        // tạm nên không cleanup tại đây (phiên relay thời gian
        // thực dọn ở thao tác kết thúc như trước).
        let stored_cleanup = self.channel == VaultTransferChannel::StoreAndForward;
        if stored_cleanup {
            self.relay_cleanup = RelayCleanupState::Pending;
        }
        let mut effects = vec![VaultTransferEffect::RecordAudit {
            kind: VaultTransferAuditKind::ReceiptVerified,
        }];
        if stored_cleanup {
            effects.push(VaultTransferEffect::InvalidateRelaySession {
                transfer_id: self.transfer_id,
            });
            effects.push(VaultTransferEffect::DeleteRelayCiphertext {
                transfer_id: self.transfer_id,
            });
        }
        effects.push(self.notify(VaultTransferNotificationKind::ReceiptVerified));
        self.commit(operation_id, kind, generation, now);
        Ok(VaultTransferOutcome::ReceiptVerified { effects })
    }

    /// Khởi tạo promote `ReceivedVerified -> PromotePending`:
    /// tiêu hao grant §4.4 `PromoteVaultTransfer { destination }`
    /// trên chính máy đích `TrustedSecondary` (reauth tươi mật
    /// khẩu két/sinh trắc, nghĩa vụ đúng cửa sổ hủy, UUID grant
    /// trùng UUID thao tác, bind exact phiên đích
    /// `expected_session_binding`, cửa sổ grant theo trần nhỏ hơn
    /// `min(max_evidence_window_secs, 300)`, binding digest hợp
    /// lệ; domain không thẩm định binding thuộc presenter/phiên
    /// sống, call-site suy từ scope). Nguồn `TrustedPrimary`
    /// hoặc `Revoked` (mất máy nguồn
    /// sau khi đích đã nhận đủ không chặn promote, AC-35), con
    /// trỏ vẫn máy nguồn, chờ đổi email chặn. Chỉ khi
    /// `now <= received_deadline -
    /// promote_cancellation_window_secs` đã áp (đúng mốc được
    /// chấp nhận, `promote_effective_at == received_deadline`);
    /// muộn hơn là `PromoteInitiationTooLate`. Đặt
    /// `promote_initiated_at = now`, `promote_effective_at = now +
    /// promote_cancellation_window_secs` đã áp (checked), hiệu
    /// ứng audit + thông báo `PromoteInitiated` (thông báo máy
    /// nguồn thuộc outbox tầng gọi). Thử lại exact còn là thao
    /// tác cuối trình grant tươi nhận `AlreadyApplied` không đặt
    /// lại mốc hiệu lực — **ngoại lệ tiêu hao thứ bảy** (xem doc
    /// module).
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn initiate_promotion(
        &mut self,
        operation_id: VaultTransferOperationId,
        grant: SensitiveActionGrant,
        snapshot: &VaultTransferSnapshot,
        expected_session_binding: GrantSessionBinding,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveNoRestriction)?;
        Self::check_source_primary_or_revoked(snapshot)?;
        Self::check_destination_secondary(snapshot)?;
        Self::check_actor(snapshot, self.destination_device_id)?;
        let kind = VaultTransferFingerprintKind::InitiatePromotion {
            actor_device_id: self.destination_device_id,
            method: grant.method(),
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        self.check_promote_grant(&grant, operation_id, expected_session_binding)?;
        check_window(
            grant.observed_at(),
            grant.valid_until(),
            policy
                .max_evidence_window_secs
                .min(crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS),
            now,
            Some(self.last_event_at),
            VaultTransferError::GrantWindowTooLong,
            VaultTransferError::GrantOutsideValidityWindow,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        if self.phase != VaultTransferPhase::ReceivedVerified {
            return Err(VaultTransferError::InvalidPhase);
        }
        let Some(received_deadline) = self.received_deadline else {
            return Err(VaultTransferError::InvalidPhase);
        };
        // Mốc khởi tạo chậm nhất: cửa sổ hủy phải vừa trọn trong
        // TTL còn lại. `window < ttl` đã áp và deadline là
        // received + ttl nên phép trừ không tràn dưới received.
        let latest_initiation = received_deadline
            .get()
            .checked_sub(self.promote_cancellation_window_secs)
            .map(UnixSeconds::new)
            .ok_or(VaultTransferError::Overflow)?;
        if now > latest_initiation {
            return Err(VaultTransferError::PromoteInitiationTooLate);
        }
        let promote_effective_at = now
            .get()
            .checked_add(self.promote_cancellation_window_secs)
            .map(UnixSeconds::new)
            .ok_or(VaultTransferError::Overflow)?;
        let generation = self.next_generation()?;
        self.phase = VaultTransferPhase::PromotePending;
        self.promote_initiated_at = Some(now);
        self.promote_effective_at = Some(promote_effective_at);
        self.commit(operation_id, kind, generation, now);
        Ok(VaultTransferOutcome::Applied {
            effects: vec![
                VaultTransferEffect::RecordAudit {
                    kind: VaultTransferAuditKind::PromoteInitiated,
                },
                self.notify(VaultTransferNotificationKind::PromoteInitiated),
            ],
        })
    }

    /// Effectuate promote nội bộ domain (`pub(crate)`, chỉ
    /// composite gọi) khi cửa sổ hủy đã kết thúc không bị
    /// hủy: chỉ `PromotePending` chưa effectuated,
    /// `promote_effective_at <= now <= received_deadline` (đúng
    /// hai mốc biên được chấp nhận; trước mốc hiệu lực là
    /// `PromoteWindowNotElapsed`, sau hạn nhận là
    /// `SessionExpired` — quan sát đồng hồ sẽ hết hạn kèm xóa bản
    /// đích). Actor không có hoặc chính máy đích — cả hai đều
    /// nhận `presenter_session_binding` của presenter sẽ trình
    /// promote cùng transaction (composite tự enforce actor
    /// máy đích + binding suy scope đích ở bundle; actor
    /// `None` của singles effectuate/complete chỉ còn ở
    /// private/`pub(crate)` nội bộ domain này, không được
    /// composite chấp nhận, không có đường scheduler
    /// sessionless cho effectuate theo thiết kế, cấm dummy
    /// UUID/`Option` bypass, scheduler chỉ
    /// observe/expire/fail/invalidate/cleanup)
    /// — đích `TrustedSecondary`, nguồn
    /// `TrustedPrimary`|`Revoked`, con trỏ vẫn máy nguồn, chờ
    /// đổi email chặn. Đặt `promote_effectuated_at = now`, mint
    /// token hoàn tất bind exact phiên presenter trong kết cục
    /// `PromoteReady` cho promote cùng giao dịch (CAS-check trước
    /// effectuate, effectuate -> promote -> complete cùng
    /// transaction, promote reject rollback effectuate, cấm
    /// re-mint token; thứ tự đầy đủ ở doc module), hiệu ứng chỉ
    /// audit `PromoteEffectuated`. Binding không vào
    /// fingerprint/bản ghi/rehydrate/CSDL và domain không thẩm
    /// định binding thuộc presenter nào (mint đúng là kỷ luật
    /// call-site; token không escape khỏi composite, kiểu
    /// token vẫn pub nameable chỉ không construct/obtain ngoài
    /// domain).
    /// Thử lại exact nhận `AlreadyApplied` **không token** bất kể
    /// binding lượt thử lại.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub(crate) fn effectuate_promotion(
        &mut self,
        operation_id: VaultTransferOperationId,
        snapshot: &VaultTransferSnapshot,
        presenter_session_binding: GrantSessionBinding,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveNoRestriction)?;
        Self::check_source_primary_or_revoked(snapshot)?;
        Self::check_destination_secondary(snapshot)?;
        match snapshot.actor_device_id {
            None => {}
            Some(actor) if actor == self.destination_device_id => {}
            Some(_) => return Err(VaultTransferError::ActorNotAuthorized),
        }
        let kind = VaultTransferFingerprintKind::EffectuatePromotion {
            actor_device_id: snapshot.actor_device_id,
        };
        if self.identify_retry(operation_id, &kind)? {
            return self.retry_outcome();
        }
        if self.phase != VaultTransferPhase::PromotePending || self.is_effectuated() {
            return Err(VaultTransferError::InvalidPhase);
        }
        let (Some(promote_effective_at), Some(received_deadline)) =
            (self.promote_effective_at, self.received_deadline)
        else {
            return Err(VaultTransferError::InvalidPhase);
        };
        if now < promote_effective_at {
            return Err(VaultTransferError::PromoteWindowNotElapsed);
        }
        if now > received_deadline {
            return Err(VaultTransferError::SessionExpired);
        }
        let generation = self.next_generation()?;
        self.promote_effectuated_at = Some(now);
        self.commit(operation_id, kind, generation, now);
        let completion = VaultTransferCompletion::mint_from_completed_transfer(
            self.account_id,
            self.transfer_id,
            self.source_device_id,
            self.destination_device_id,
            self.vault_snapshot_id,
            self.method,
            presenter_session_binding,
        );
        Ok(VaultTransferOutcome::PromoteReady {
            effects: vec![VaultTransferEffect::RecordAudit {
                kind: VaultTransferAuditKind::PromoteEffectuated,
            }],
            completion,
        })
    }

    /// Hoàn tất sau promote `PromotePending -> Completed`, nội
    /// bộ module này (fn private, chỉ composite
    /// [`VaultTransfer::effectuate_promote_complete`] gọi; actor
    /// `None` của singles effectuate/complete chỉ còn ở
    /// private/`pub(crate)` nội bộ domain, composite tự
    /// enforce actor đúng máy đích): chỉ
    /// khi đã effectuated (token đã mint/tiêu hao ở promote cùng
    /// giao dịch), ảnh chụp con trỏ đã là máy đích, đích là máy
    /// chính tin cậy, nguồn phụ/thu hồi. Relay realtime vào
    /// cleanup `Pending` kèm hiệu ứng invalidate -> delete; lưu
    /// tạm giữ nguyên `Pending`/`Confirmed` từ confirm (không
    /// phát lại/reset); `Local` `NotRequired`.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    fn complete_promotion(
        &mut self,
        operation_id: VaultTransferOperationId,
        snapshot: &VaultTransferSnapshot,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.destination_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ActiveAllowPending)?;
        if snapshot.destination_trust != DeviceTrustState::TrustedPrimary {
            return Err(VaultTransferError::DestinationNotTrusted);
        }
        if !matches!(
            snapshot.source_trust,
            DeviceTrustState::TrustedSecondary | DeviceTrustState::Revoked
        ) {
            return Err(VaultTransferError::SourceNotTrustedPrimary);
        }
        match snapshot.actor_device_id {
            None => {}
            Some(actor) if actor == self.destination_device_id => {}
            Some(_) => return Err(VaultTransferError::ActorNotAuthorized),
        }
        let kind = VaultTransferFingerprintKind::CompletePromotion {
            actor_device_id: snapshot.actor_device_id,
        };
        if self.identify_retry(operation_id, &kind)? {
            return self.retry_outcome();
        }
        if self.phase != VaultTransferPhase::PromotePending || !self.is_effectuated() {
            return Err(VaultTransferError::InvalidPhase);
        }
        // Lưu tạm đã `Pending`/`Confirmed` từ confirm: không
        // phát lại/reset; relay realtime còn `NotRequired`
        // mới vào `Pending` tại đây.
        let pending = self.cleanup_pending_on_end();
        self.finish_ending(
            operation_id,
            kind,
            VaultTransferPhase::Completed,
            VaultTransferAuditKind::Completed,
            VaultTransferNotificationKind::Completed,
            pending,
            false,
            now,
        )
    }

    /// Composite domain effectuate → promote → complete trong
    /// **một lần gọi**: đường `pub` duy nhất tiêu hao token
    /// hoàn tất chuyển trực tiếp. Token mint ở pha effectuate
    /// nội bộ và tiêu hao ngay ở pha promote nội bộ trong chính
    /// hàm này — token không escape ra caller, caller ngoài
    /// crate domain không construct/obtain/nộp token vào
    /// promote/bundle/endpoint được (kiểu token
    /// [`VaultTransferCompletion`] vẫn `pub` nameable, trường
    /// riêng tư, mint `pub(crate)`; `effectuate_promotion` đơn
    /// và promote-token nội bộ đều `pub(crate)`).
    ///
    /// Chính sách cố định nội bộ
    /// [`VaultTransferPolicy::cto`] +
    /// [`DeviceRegistryPolicy::cto`]: chữ ký không nhận policy,
    /// binding dummy, `Option` bypass hay actor `None`.
    /// `presenter_session_binding` là binding phiên presenter
    /// máy đích do caller suy từ scope đã xác thực (domain
    /// không thẩm định binding thuộc presenter nào/còn sống —
    /// kỷ luật call-site/bundle như trước). Composite truyền
    /// chính binding này làm `expected_session_binding` cho
    /// promote nội bộ; token mint từ bản nhân nội bộ của nó nên
    /// đối chiếu token ở aggregate sổ thiết bị là tautological
    /// (pin hợp đồng hai pha cùng một phiên presenter, không
    /// phải kiểm chứng độc lập). Tự enforce trước mọi mutation: ba
    /// operation id pairwise khác nhau kể cả chéo họ; actor của
    /// `transfer_snapshot` đúng `Some(destination)` (nguồn/
    /// `None`/thứ ba đều chối); tài khoản khớp giữa transfer,
    /// registry và cả hai ảnh chụp; con trỏ máy chính của cả
    /// hai ảnh chụp và của registry đúng máy nguồn;
    /// `account_state`/`restriction` hai ảnh chụp khớp nhau.
    /// Thứ tự pha cố định effectuate → promote (token nội bộ)
    /// → complete; ảnh chụp complete dựng nội bộ từ
    /// `registry.trust_state` sau promote cộng các trường còn
    /// lại của `transfer_snapshot`, assert nguồn
    /// `TrustedSecondary`|`Revoked`, đích/actor
    /// `TrustedPrimary`. `AlreadyApplied` ở bất kỳ pha nào là
    /// `Err` composite riêng pha, không heal/ack/re-mint.
    ///
    /// **Hợp đồng staged/derived:** chỉ gọi trên bản
    /// staged/derived của cả hai aggregate trong một
    /// transaction. `Err` có thể đã mutate một phần (pha trước
    /// đã ghi trên bản staged) — caller phải discard cả hai
    /// bản staged và không thực thi effects nào; không tự đọc
    /// generation CAS, không auto-retry. Thành công: transfer
    /// +2 `generation` vào `Completed`, registry +1
    /// `generation` primary = máy đích, effects ba pha trả
    /// tách riêng.
    ///
    /// Residual tường minh: đây là least-privilege/API
    /// discipline, không phải ranh giới chống code độc — caller
    /// domain-direct có sẵn aggregate + ảnh chụp tự khai +
    /// binding tự khai vẫn gọi composite này promote được
    /// (`complete_promotion` đơn là fn private chỉ composite
    /// này gọi, không còn đường domain-direct/endpoint đơn;
    /// actor `None` của singles effectuate/complete chỉ còn ở
    /// private/`pub(crate)` nội bộ domain, composite enforce
    /// actor máy đích);
    /// `VaultTransfer::rehydrate`/
    /// `VaultTransferRecord::from_storage` vẫn `pub` (caller
    /// app/fixture grandfather, 2 trong 6 hàm pub theo tên
    /// thuộc mẫu số inventory 49; residual thứ 7 ngoài mẫu
    /// số `SpaceInviteSlot::from_record` đã thu `pub(crate)`
    /// (kho dev giữ trực tiếp aggregate, mẫu số giữ nguyên
    /// 43/49 — xem residual doc module) và
    /// constructor khẳng định `from_server_verification` vẫn
    /// `pub`. Fake/
    /// in-memory ở tầng app; composite G1 thật (transaction
    /// PostgreSQL) chưa có. Residual LOW còn lại: ba operation
    /// id chỉ kiểm pairwise khác nhau trong chính composite
    /// này, chưa kiểm reuse so với lịch sử thao tác hay chéo họ
    /// định danh ngoài ba id đó (khử trùng lặp vĩnh viễn vẫn là
    /// nghĩa vụ tầng gọi/sổ); các trục policy đã lưu trong
    /// aggregate (TTL/cửa sổ đã áp lúc tạo) không được
    /// revalidate theo CTO tại composite — policy CTO cố định
    /// chỉ governing thao tác của composite, nên aggregate dựng
    /// domain-direct bằng policy khác trộn vào đường endpoint
    /// (create qua endpoint dùng CTO) vẫn giữ trục đã lưu đó.
    ///
    /// # Errors
    ///
    /// [`EffectuatePromoteCompleteError`] phân biệt pha cho nội
    /// bộ, không chứa token; ra ngoài chỉ `public_code`
    /// generic duy nhất.
    #[allow(clippy::too_many_arguments)]
    pub fn effectuate_promote_complete(
        &mut self,
        registry: &mut AccountDeviceRegistry,
        effectuate_operation_id: VaultTransferOperationId,
        promote_operation_id: DeviceOperationId,
        complete_operation_id: VaultTransferOperationId,
        transfer_snapshot: &VaultTransferSnapshot,
        registry_snapshot: &DeviceRegistrySnapshot,
        presenter_session_binding: GrantSessionBinding,
        now: UnixSeconds,
    ) -> Result<EffectuatePromoteCompleteOutcome, EffectuatePromoteCompleteError> {
        if effectuate_operation_id.as_uuid() == promote_operation_id.as_uuid()
            || effectuate_operation_id.as_uuid() == complete_operation_id.as_uuid()
            || promote_operation_id.as_uuid() == complete_operation_id.as_uuid()
        {
            return Err(EffectuatePromoteCompleteError::InvalidOperationIds);
        }
        if transfer_snapshot.actor_device_id != Some(self.destination_device_id) {
            return Err(EffectuatePromoteCompleteError::ActorNotDestination);
        }
        if self.account_id != registry.account_id()
            || transfer_snapshot.account_id != self.account_id
            || registry_snapshot.account_id != self.account_id
            || transfer_snapshot.primary_device_id != self.source_device_id
            || registry_snapshot.primary_device_id != self.source_device_id
            || registry.primary_device_id() != self.source_device_id
            || transfer_snapshot.account_state != registry_snapshot.account_state
            || transfer_snapshot.restriction != registry_snapshot.restriction
        {
            return Err(EffectuatePromoteCompleteError::SnapshotMismatch);
        }
        // Token mint bind bản nhân nội bộ của cùng
        // `presenter_session_binding`, bản gốc truyền làm phiên kỳ
        // vọng cho promote ở dưới: đối chiếu token ở aggregate sổ
        // thiết bị vì vậy tautological trong composite này (pin
        // hợp đồng hai pha cùng một phiên presenter, không phải
        // kiểm chứng độc lập phiên thuộc presenter/sống — kỷ luật
        // bundle suy binding từ scope đích).
        let (effectuate_effects, completion) = match self.effectuate_promotion(
            effectuate_operation_id,
            transfer_snapshot,
            presenter_session_binding.duplicate_for_internal_check(),
            VaultTransferPolicy::cto(),
            now,
        ) {
            Ok(VaultTransferOutcome::PromoteReady {
                effects,
                completion,
            }) => (effects, completion),
            Ok(VaultTransferOutcome::AlreadyApplied) => {
                return Err(EffectuatePromoteCompleteError::EffectuateAlreadyApplied);
            }
            Ok(_) => return Err(EffectuatePromoteCompleteError::UnexpectedOutcome),
            Err(error) => return Err(EffectuatePromoteCompleteError::Effectuate(error)),
        };
        let promote_effects = match registry.promote_primary_internal(
            promote_operation_id,
            self.destination_device_id,
            registry_snapshot,
            InternalPromotionEvidence::CompletedDirectTransfer { completion },
            presenter_session_binding,
            DeviceRegistryPolicy::cto(),
            now,
        ) {
            Ok(DeviceRegistryOutcome::Promoted { effects }) => effects,
            Ok(DeviceRegistryOutcome::AlreadyApplied) => {
                return Err(EffectuatePromoteCompleteError::PromoteAlreadyApplied);
            }
            Ok(_) => return Err(EffectuatePromoteCompleteError::UnexpectedOutcome),
            Err(error) => return Err(EffectuatePromoteCompleteError::Promote(error)),
        };
        let source_trust = registry.trust_state(Some(self.source_device_id));
        let destination_trust = registry.trust_state(Some(self.destination_device_id));
        let actor_trust = registry.trust_state(Some(self.destination_device_id));
        if !matches!(
            source_trust,
            DeviceTrustState::TrustedSecondary | DeviceTrustState::Revoked
        ) || destination_trust != DeviceTrustState::TrustedPrimary
            || actor_trust != DeviceTrustState::TrustedPrimary
        {
            return Err(EffectuatePromoteCompleteError::SnapshotMismatch);
        }
        let complete_snapshot = VaultTransferSnapshot::new(
            self.account_id,
            transfer_snapshot.account_state,
            transfer_snapshot.restriction,
            self.destination_device_id,
            source_trust,
            destination_trust,
            Some(self.destination_device_id),
            actor_trust,
            transfer_snapshot.other_active_transfer,
        );
        let complete_effects = match self.complete_promotion(
            complete_operation_id,
            &complete_snapshot,
            VaultTransferPolicy::cto(),
            now,
        ) {
            Ok(VaultTransferOutcome::Applied { effects }) => effects,
            Ok(VaultTransferOutcome::AlreadyApplied) => {
                return Err(EffectuatePromoteCompleteError::CompleteAlreadyApplied);
            }
            Ok(_) => return Err(EffectuatePromoteCompleteError::UnexpectedOutcome),
            Err(error) => return Err(EffectuatePromoteCompleteError::Complete(error)),
        };
        Ok(EffectuatePromoteCompleteOutcome {
            effectuate_effects,
            promote_effects,
            complete_effects,
        })
    }
}

impl VaultTransfer {
    /// Hủy bởi người dùng từ `Paired`/`Transferring`/
    /// `StoredOnRelay`/`Receiving`/`ReceivedVerified`/
    /// `PromotePending`. Actor máy nguồn `TrustedPrimary` hoặc
    /// máy đích `TrustedSecondary` đúng vai ở mọi pha hủy được;
    /// actor thứ ba chỉ ở `ReceivedVerified`/`PromotePending`
    /// (thiết bị tin cậy khác hủy trong cửa sổ promote) và chỉ
    /// khi `actor_trust == TrustedSecondary`. Hủy ở
    /// `ReceivedVerified`/`PromotePending` kèm
    /// `RequireVaultWipeOnDevice` máy đích (bản đích toàn vẹn
    /// phải xóa, cờ bền vững chỉ xóa sau ack wipe G2); relay
    /// cleanup `Pending`. Dọn dẹp vẫn chạy khi chờ đổi email/tài
    /// khoản không hoạt động. Đã effectuate (token hoàn tất đã
    /// mint, cửa sổ hủy đã kết thúc) là điểm không quay lại:
    /// hủy là `InvalidPhase`, không ghi `Cancelled` + wipe
    /// trong khi token giữ lại vẫn promote được.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn cancel(
        &mut self,
        operation_id: VaultTransferOperationId,
        reason: VaultTransferCancelReason,
        snapshot: &VaultTransferSnapshot,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Cleanup)?;
        let actor = match snapshot.actor_device_id {
            Some(actor) if actor == self.source_device_id => {
                Self::check_source_primary(snapshot)?;
                actor
            }
            Some(actor) if actor == self.destination_device_id => {
                Self::check_destination_secondary(snapshot)?;
                actor
            }
            Some(actor) if snapshot.actor_trust == DeviceTrustState::TrustedSecondary => actor,
            _ => return Err(VaultTransferError::ActorNotAuthorized),
        };
        let kind = VaultTransferFingerprintKind::Cancel {
            actor_device_id: actor,
            reason,
        };
        if self.identify_retry(operation_id, &kind)? {
            return self.retry_outcome();
        }
        let received_phase = self.phase.is_received_active();
        // Effectuate là điểm không quay lại: token hoàn tất
        // bind exact phiên presenter đã mint cho giao dịch
        // effectuate -> promote -> complete (sổ thiết bị không
        // biết pha chuyển két) nên hủy sau effectuate mà ghi
        // được sẽ phát wipe + `Cancelled` trong khi token giữ
        // lại vẫn promote được máy đích (đúng phiên presenter
        // đã bind) — tách giao dịch không được lách cửa sổ hủy
        // đã kết thúc. Vô hiệu đích thu hồi vẫn chạy sau
        // effectuate: sổ thiết bị chặn promote tới đích
        // `Revoked` nên token không dùng được nữa.
        if !self.phase.is_active_phase() || self.is_effectuated() {
            return Err(VaultTransferError::InvalidPhase);
        }
        // Actor thứ ba chỉ hủy được khi đích đã có két toàn vẹn
        // (cửa sổ hủy promote); trước đó chỉ cặp máy của lần
        // chuyển.
        if actor != self.source_device_id && actor != self.destination_device_id && !received_phase
        {
            return Err(VaultTransferError::ActorNotAuthorized);
        }
        let pending = self.cleanup_pending_on_end();
        self.finish_ending(
            operation_id,
            kind,
            VaultTransferPhase::Cancelled,
            VaultTransferAuditKind::Cancelled,
            VaultTransferNotificationKind::Cancelled,
            pending,
            received_phase,
            now,
        )
    }

    /// Thất bại nguyên nhân đóng chỉ từ các pha trước
    /// `ReceivedVerified`. Đường hệ thống/máy trong cặp báo cáo:
    /// actor không có, hoặc đúng máy nguồn/đích. Relay đã gửi/lưu
    /// thì cleanup `Pending`; dọn dẹp vẫn chạy khi chờ đổi email.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn fail(
        &mut self,
        operation_id: VaultTransferOperationId,
        cause: VaultTransferFailureCause,
        snapshot: &VaultTransferSnapshot,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, None, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Cleanup)?;
        self.check_system_actor(snapshot)?;
        let kind = VaultTransferFingerprintKind::Fail {
            actor_device_id: snapshot.actor_device_id,
            cause,
        };
        if self.identify_retry(operation_id, &kind)? {
            return self.retry_outcome();
        }
        if !self.phase.is_pre_received_active() {
            return Err(VaultTransferError::InvalidPhase);
        }
        let pending = self.cleanup_pending_on_end();
        self.finish_ending(
            operation_id,
            kind,
            VaultTransferPhase::Failed,
            VaultTransferAuditKind::Failed { cause },
            VaultTransferNotificationKind::Failed { cause },
            pending,
            false,
            now,
        )
    }

    /// Vô hiệu vì máy đích bị thu hồi, từ mọi pha chưa terminal
    /// (gồm `ReceivedVerified`/`PromotePending`), không grant.
    /// Ảnh chụp phải chứng minh đích `Revoked` và con trỏ vẫn máy
    /// nguồn. Ở `ReceivedVerified`/`PromotePending` kèm yêu cầu
    /// xóa két trên máy đích (cờ bền vững, chỉ xóa sau ack G2).
    /// Relay đã gửi/lưu thì cleanup `Pending`.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn invalidate_destination_revoked(
        &mut self,
        operation_id: VaultTransferOperationId,
        snapshot: &VaultTransferSnapshot,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, Some(self.source_device_id), now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Cleanup)?;
        self.check_system_actor(snapshot)?;
        if snapshot.destination_trust != DeviceTrustState::Revoked {
            return Err(VaultTransferError::DestinationNotTrusted);
        }
        let kind = VaultTransferFingerprintKind::InvalidateDestinationRevoked {
            actor_device_id: snapshot.actor_device_id,
        };
        if self.identify_retry(operation_id, &kind)? {
            return self.retry_outcome();
        }
        if self.phase.is_ended() {
            return Err(VaultTransferError::InvalidPhase);
        }
        let pending = self.cleanup_pending_on_end();
        let wipe = self.phase.is_received_active();
        self.finish_ending(
            operation_id,
            kind,
            VaultTransferPhase::Invalidated,
            VaultTransferAuditKind::InvalidatedDestinationRevoked,
            VaultTransferNotificationKind::InvalidatedDestinationRevoked,
            pending,
            wipe,
            now,
        )
    }

    /// Quan sát đồng hồ: `Paired` tại/sau hạn ghép cặp,
    /// `Transferring` tại/sau hạn governing của kênh (relay
    /// realtime hạn relay, local hạn ghép cặp, lưu tạm hạn upload 24 giờ) và
    /// `StoredOnRelay`/`Receiving` tại/sau hạn retention thì
    /// `Expired` (đúng mốc hạn là đã hết). `ReceivedVerified` tại/
    /// sau `received_deadline` thì `Expired` kèm xóa bản đích;
    /// `PromotePending` chưa effectuated chỉ **sau**
    /// `received_deadline` mới `Expired` kèm xóa bản đích (tại
    /// đúng mốc vẫn effectuate được, trong cửa sổ là
    /// `NoChange`); đã effectuate đúng hạn thì sau deadline vẫn
    /// `NoChange` (điểm không quay lại, token đã mint). Trước hạn và ở pha
    /// terminal/`Completed` là `NoChange` không ghi/không tiêu
    /// hao định danh. Thu hồi máy nguồn không hết hạn lưu tạm:
    /// chỉ retention governing pha lưu tạm.
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn observe_time(
        &mut self,
        operation_id: VaultTransferOperationId,
        snapshot: &VaultTransferSnapshot,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, None, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Cleanup)?;
        self.check_system_actor(snapshot)?;
        let kind = VaultTransferFingerprintKind::ObserveTime {
            actor_device_id: snapshot.actor_device_id,
        };
        if self.identify_retry(operation_id, &kind)? {
            return self.retry_outcome();
        }
        let expired = match self.phase {
            VaultTransferPhase::Paired | VaultTransferPhase::Transferring => self
                .governing_session_deadline()
                .is_some_and(|deadline| now >= deadline),
            VaultTransferPhase::StoredOnRelay | VaultTransferPhase::Receiving => self
                .retention_deadline
                .is_some_and(|deadline| now >= deadline),
            // Chưa khởi tạo promote: đúng mốc hạn là đã hết (khởi
            // tạo muộn nhất một cửa sổ trước đó đã qua).
            VaultTransferPhase::ReceivedVerified => self
                .received_deadline
                .is_some_and(|deadline| now >= deadline),
            // Đang cửa sổ hủy: tại đúng mốc hạn effectuate vẫn
            // được, chỉ sau mốc mới hết hạn. Đã effectuate đúng
            // hạn là điểm không quay lại (token đã mint, xem
            // `cancel`): quan sát sau deadline là `NoChange`,
            // không hết hạn + wipe máy đích trong khi token giữ
            // lại vẫn promote/complete được.
            VaultTransferPhase::PromotePending => {
                !self.is_effectuated()
                    && self
                        .received_deadline
                        .is_some_and(|deadline| now > deadline)
            }
            VaultTransferPhase::Completed
            | VaultTransferPhase::Cancelled
            | VaultTransferPhase::Expired
            | VaultTransferPhase::Invalidated
            | VaultTransferPhase::Failed => false,
        };
        if !expired {
            return Ok(VaultTransferOutcome::NoChange);
        }
        let pending = self.cleanup_pending_on_end();
        let wipe = self.phase.is_received_active();
        self.finish_ending(
            operation_id,
            kind,
            VaultTransferPhase::Expired,
            VaultTransferAuditKind::Expired,
            VaultTransferNotificationKind::Expired,
            pending,
            wipe,
            now,
        )
    }

    /// Xác nhận relay đã xóa vật lý qua khẳng định exact:
    /// `Pending -> Confirmed` ở pha terminal/`Completed` và ở
    /// `ReceivedVerified`/`PromotePending` (lưu tạm đã phát xóa
    /// tại confirm), chỉ audit `RelayCleanupConfirmed`. Lặp exact còn là thao tác
    /// cuối là `AlreadyApplied`; lặp bằng thao tác mới cùng trục
    /// khi đã `Confirmed` là `NoChange` không ghi. Dọn dẹp vẫn
    /// chạy khi chờ đổi email/tài khoản không hoạt động, con trỏ
    /// máy chính không xét (đã có thể là máy đích sau complete).
    ///
    /// # Errors
    ///
    /// Như [`VaultTransfer::begin_transfer`].
    pub fn confirm_relay_cleanup(
        &mut self,
        operation_id: VaultTransferOperationId,
        assertion: VerifiedRelayCleanupAssertion,
        snapshot: &VaultTransferSnapshot,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, None, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Cleanup)?;
        self.check_system_actor(snapshot)?;
        let kind = VaultTransferFingerprintKind::ConfirmRelayCleanup {
            actor_device_id: snapshot.actor_device_id,
            channel: assertion.channel,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        if assertion.account_id != self.account_id
            || assertion.transfer_id != self.transfer_id
            || assertion.operation_id != operation_id
            || assertion.channel != self.channel
        {
            return Err(VaultTransferError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        if is_retry {
            return self.retry_outcome();
        }
        // Cleanup xác nhận được ở pha kết thúc và ở
        // `ReceivedVerified`/`PromotePending` (lưu tạm đã phát
        // xóa tại confirm, xác nhận xóa vật lý không phải chờ
        // promote kết thúc). Pha trước nhận chưa phát xóa nên
        // `NotRequired` ở nhánh dưới là `InvalidPhase`.
        if !self.phase.is_ended() && !self.phase.is_received_active() {
            return Err(VaultTransferError::InvalidPhase);
        }
        match self.relay_cleanup {
            RelayCleanupState::Pending => {}
            RelayCleanupState::Confirmed => return Ok(VaultTransferOutcome::NoChange),
            RelayCleanupState::NotRequired => return Err(VaultTransferError::InvalidPhase),
        }
        let generation = self.next_generation()?;
        self.relay_cleanup = RelayCleanupState::Confirmed;
        self.commit(operation_id, kind, generation, now);
        Ok(VaultTransferOutcome::Applied {
            effects: vec![VaultTransferEffect::RecordAudit {
                kind: VaultTransferAuditKind::RelayCleanupConfirmed,
            }],
        })
    }
}

/// Bản ghi lưu trữ của một lần chuyển két. Không `Clone`: một bản
/// sao trong bộ nhớ là một aggregate song song sau khi bản gốc đã
/// đổi. Chỉ đến từ CSDL, không bao giờ nhận từ request, không chứa
/// khóa/mã ghép cặp/tên tệp/IP/token relay/PII. Trường phẳng để
/// bản ghi hỏng biểu diễn được và bị dựng lại từ chối.
pub struct VaultTransferRecord {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    source_device_id: DeviceId,
    destination_device_id: DeviceId,
    channel: VaultTransferChannel,
    phase: VaultTransferPhase,
    relay_cleanup: RelayCleanupState,
    vault_snapshot_id: VaultSnapshotId,
    total_bytes: u64,
    declared_vault_ciphertext_bytes: u64,
    manifest_digest: [u8; 32],
    sent_bytes: u64,
    received_bytes: u64,
    relay_consent: bool,
    cellular_allowed: bool,
    method: ReauthenticationMethod,
    pairing_ttl_secs: i64,
    relay_session_ttl_secs: i64,
    store_forward_retention_secs: i64,
    received_verified_ttl_secs: i64,
    promote_cancellation_window_secs: i64,
    created_at: UnixSeconds,
    pairing_deadline: UnixSeconds,
    relay_deadline: Option<UnixSeconds>,
    legacy_upload_expiry: bool,
    stored_at: Option<UnixSeconds>,
    retention_deadline: Option<UnixSeconds>,
    received_verified_at: Option<UnixSeconds>,
    received_deadline: Option<UnixSeconds>,
    promote_initiated_at: Option<UnixSeconds>,
    promote_effective_at: Option<UnixSeconds>,
    promote_effectuated_at: Option<UnixSeconds>,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<VaultTransferLastOperation>,
}

impl VaultTransferRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// [`VaultTransfer::rehydrate`], không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_storage(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        source_device_id: DeviceId,
        destination_device_id: DeviceId,
        channel: VaultTransferChannel,
        phase: VaultTransferPhase,
        relay_cleanup: RelayCleanupState,
        vault_snapshot_id: VaultSnapshotId,
        total_bytes: u64,
        declared_vault_ciphertext_bytes: u64,
        manifest_digest: [u8; 32],
        sent_bytes: u64,
        received_bytes: u64,
        relay_consent: bool,
        cellular_allowed: bool,
        method: ReauthenticationMethod,
        pairing_ttl_secs: i64,
        relay_session_ttl_secs: i64,
        store_forward_retention_secs: i64,
        received_verified_ttl_secs: i64,
        promote_cancellation_window_secs: i64,
        created_at: UnixSeconds,
        pairing_deadline: UnixSeconds,
        relay_deadline: Option<UnixSeconds>,
        legacy_upload_expiry: bool,
        stored_at: Option<UnixSeconds>,
        retention_deadline: Option<UnixSeconds>,
        received_verified_at: Option<UnixSeconds>,
        received_deadline: Option<UnixSeconds>,
        promote_initiated_at: Option<UnixSeconds>,
        promote_effective_at: Option<UnixSeconds>,
        promote_effectuated_at: Option<UnixSeconds>,
        generation: u64,
        last_event_at: UnixSeconds,
        last_operation: Option<VaultTransferLastOperation>,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            source_device_id,
            destination_device_id,
            channel,
            phase,
            relay_cleanup,
            vault_snapshot_id,
            total_bytes,
            declared_vault_ciphertext_bytes,
            manifest_digest,
            sent_bytes,
            received_bytes,
            relay_consent,
            cellular_allowed,
            method,
            pairing_ttl_secs,
            relay_session_ttl_secs,
            store_forward_retention_secs,
            received_verified_ttl_secs,
            promote_cancellation_window_secs,
            created_at,
            pairing_deadline,
            relay_deadline,
            legacy_upload_expiry,
            stored_at,
            retention_deadline,
            received_verified_at,
            received_deadline,
            promote_initiated_at,
            promote_effective_at,
            promote_effectuated_at,
            generation,
            last_event_at,
            last_operation,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn transfer_id(&self) -> VaultTransferId {
        self.transfer_id
    }

    #[must_use]
    pub const fn source_device_id(&self) -> DeviceId {
        self.source_device_id
    }

    #[must_use]
    pub const fn destination_device_id(&self) -> DeviceId {
        self.destination_device_id
    }

    #[must_use]
    pub const fn channel(&self) -> VaultTransferChannel {
        self.channel
    }

    #[must_use]
    pub const fn phase(&self) -> VaultTransferPhase {
        self.phase
    }

    #[must_use]
    pub const fn relay_cleanup_state(&self) -> RelayCleanupState {
        self.relay_cleanup
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[must_use]
    pub const fn declared_vault_ciphertext_bytes(&self) -> u64 {
        self.declared_vault_ciphertext_bytes
    }

    #[must_use]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<&VaultTransferLastOperation> {
        self.last_operation.as_ref()
    }

    #[must_use]
    pub const fn received_verified_ttl_secs(&self) -> i64 {
        self.received_verified_ttl_secs
    }

    #[must_use]
    pub const fn promote_cancellation_window_secs(&self) -> i64 {
        self.promote_cancellation_window_secs
    }

    #[must_use]
    pub const fn received_verified_at(&self) -> Option<UnixSeconds> {
        self.received_verified_at
    }

    #[must_use]
    pub const fn received_deadline(&self) -> Option<UnixSeconds> {
        self.received_deadline
    }

    #[must_use]
    pub const fn promote_initiated_at(&self) -> Option<UnixSeconds> {
        self.promote_initiated_at
    }

    #[must_use]
    pub const fn promote_effective_at(&self) -> Option<UnixSeconds> {
        self.promote_effective_at
    }

    #[must_use]
    pub const fn promote_effectuated_at(&self) -> Option<UnixSeconds> {
        self.promote_effectuated_at
    }
}

fn copy_fingerprint_kind(kind: &VaultTransferFingerprintKind) -> VaultTransferFingerprintKind {
    match kind {
        VaultTransferFingerprintKind::Create {
            channel,
            source_device_id,
            destination_device_id,
            vault_snapshot_id,
            total_bytes,
            declared_vault_ciphertext_bytes,
            manifest_digest,
            relay_consent,
            cellular_allowed,
            method,
            actor_device_id,
            pairing_ttl_secs,
            relay_session_ttl_secs,
            store_forward_retention_secs,
            received_verified_ttl_secs,
            promote_cancellation_window_secs,
        } => VaultTransferFingerprintKind::Create {
            channel: *channel,
            source_device_id: *source_device_id,
            destination_device_id: *destination_device_id,
            vault_snapshot_id: *vault_snapshot_id,
            total_bytes: *total_bytes,
            declared_vault_ciphertext_bytes: *declared_vault_ciphertext_bytes,
            manifest_digest: *manifest_digest,
            relay_consent: *relay_consent,
            cellular_allowed: *cellular_allowed,
            method: *method,
            actor_device_id: *actor_device_id,
            pairing_ttl_secs: *pairing_ttl_secs,
            relay_session_ttl_secs: *relay_session_ttl_secs,
            store_forward_retention_secs: *store_forward_retention_secs,
            received_verified_ttl_secs: *received_verified_ttl_secs,
            promote_cancellation_window_secs: *promote_cancellation_window_secs,
        },
        VaultTransferFingerprintKind::BeginTransfer { actor_device_id } => {
            VaultTransferFingerprintKind::BeginTransfer {
                actor_device_id: *actor_device_id,
            }
        }
        VaultTransferFingerprintKind::ReportProgress {
            actor_device_id,
            sent_bytes,
            received_bytes,
        } => VaultTransferFingerprintKind::ReportProgress {
            actor_device_id: *actor_device_id,
            sent_bytes: *sent_bytes,
            received_bytes: *received_bytes,
        },
        VaultTransferFingerprintKind::MarkStored { actor_device_id } => {
            VaultTransferFingerprintKind::MarkStored {
                actor_device_id: *actor_device_id,
            }
        }
        VaultTransferFingerprintKind::BeginReceipt { actor_device_id } => {
            VaultTransferFingerprintKind::BeginReceipt {
                actor_device_id: *actor_device_id,
            }
        }
        VaultTransferFingerprintKind::ConfirmReceipt { actor_device_id } => {
            VaultTransferFingerprintKind::ConfirmReceipt {
                actor_device_id: *actor_device_id,
            }
        }
        VaultTransferFingerprintKind::InitiatePromotion {
            actor_device_id,
            method,
        } => VaultTransferFingerprintKind::InitiatePromotion {
            actor_device_id: *actor_device_id,
            method: *method,
        },
        VaultTransferFingerprintKind::EffectuatePromotion { actor_device_id } => {
            VaultTransferFingerprintKind::EffectuatePromotion {
                actor_device_id: *actor_device_id,
            }
        }
        VaultTransferFingerprintKind::CompletePromotion { actor_device_id } => {
            VaultTransferFingerprintKind::CompletePromotion {
                actor_device_id: *actor_device_id,
            }
        }
        VaultTransferFingerprintKind::Cancel {
            actor_device_id,
            reason,
        } => VaultTransferFingerprintKind::Cancel {
            actor_device_id: *actor_device_id,
            reason: *reason,
        },
        VaultTransferFingerprintKind::Fail {
            actor_device_id,
            cause,
        } => VaultTransferFingerprintKind::Fail {
            actor_device_id: *actor_device_id,
            cause: *cause,
        },
        VaultTransferFingerprintKind::InvalidateDestinationRevoked { actor_device_id } => {
            VaultTransferFingerprintKind::InvalidateDestinationRevoked {
                actor_device_id: *actor_device_id,
            }
        }
        VaultTransferFingerprintKind::ObserveTime { actor_device_id } => {
            VaultTransferFingerprintKind::ObserveTime {
                actor_device_id: *actor_device_id,
            }
        }
        VaultTransferFingerprintKind::ConfirmRelayCleanup {
            actor_device_id,
            channel,
        } => VaultTransferFingerprintKind::ConfirmRelayCleanup {
            actor_device_id: *actor_device_id,
            channel: *channel,
        },
    }
}

fn copy_last_operation(last: &VaultTransferLastOperation) -> VaultTransferLastOperation {
    VaultTransferLastOperation {
        id: last.id,
        fingerprint: VaultTransferOperationFingerprint {
            kind: copy_fingerprint_kind(&last.fingerprint.kind),
            base_generation: last.fingerprint.base_generation,
            resulting_generation: last.fingerprint.resulting_generation,
            resulting_phase: last.fingerprint.resulting_phase,
            resulting_relay_cleanup: last.fingerprint.resulting_relay_cleanup,
            resulting_sent_bytes: last.fingerprint.resulting_sent_bytes,
            resulting_received_bytes: last.fingerprint.resulting_received_bytes,
        },
        recorded_at: last.recorded_at,
    }
}

/// Sàn `generation`: số lần ghi tối thiểu để tới pha/cleanup/tiến
/// trình của bản ghi theo đường ngắn nhất hợp lệ. Chỉ chứng minh
/// tối thiểu, không toàn bộ lịch sử (tiến trình nhiều bước làm
/// `generation` cao hơn sàn là hợp lệ).
fn minimum_generation(record: &VaultTransferRecord) -> u64 {
    let total = record.total_bytes;
    // Đường tới ReceivedVerified ngắn nhất theo kênh.
    let received_verified_floor = match record.channel {
        // create, begin, progress, confirm.
        VaultTransferChannel::Local | VaultTransferChannel::RealtimeRelay => 4,
        // create, begin, progress, mark, begin_receipt, progress,
        // confirm.
        VaultTransferChannel::StoreAndForward => 7,
    };
    let phase_floor = match record.phase {
        VaultTransferPhase::Paired => 1,
        VaultTransferPhase::Transferring => {
            if record.sent_bytes > 0 {
                3
            } else {
                2
            }
        }
        // create, begin, progress, mark.
        VaultTransferPhase::StoredOnRelay => 4,
        VaultTransferPhase::Receiving => {
            if record.received_bytes > 0 {
                6
            } else {
                5
            }
        }
        VaultTransferPhase::ReceivedVerified => received_verified_floor,
        // Khởi tạo promote thêm 1 ghi, effectuate thêm 1 nữa.
        VaultTransferPhase::PromotePending => {
            received_verified_floor + 1 + u64::from(record.promote_effectuated_at.is_some())
        }
        // Khởi tạo + effectuate + complete sau ReceivedVerified.
        VaultTransferPhase::Completed => received_verified_floor + 3,
        VaultTransferPhase::Cancelled
        | VaultTransferPhase::Expired
        | VaultTransferPhase::Invalidated
        | VaultTransferPhase::Failed => {
            if record.received_verified_at.is_some() {
                // Terminal sau ReceivedVerified (hủy/hết hạn/vô
                // hiệu): sàn theo số ghi promote đã qua cộng ghi
                // terminal.
                received_verified_floor
                    + u64::from(record.promote_initiated_at.is_some())
                    + u64::from(record.promote_effectuated_at.is_some())
                    + 1
            } else if record.sent_bytes == total && record.received_bytes == total {
                // Kênh trực tiếp: chỉ qua ReceivedVerified mới cả
                // hai trục đủ (vô hiệu sau confirm). Lưu tạm: hủy/
                // thất bại/hết hạn/vô hiệu ngay ở Receiving nhận đủ
                // ngắn hơn một ghi.
                match record.channel {
                    VaultTransferChannel::Local | VaultTransferChannel::RealtimeRelay => {
                        received_verified_floor + 1
                    }
                    VaultTransferChannel::StoreAndForward => 7,
                }
            } else if record.stored_at.is_some() {
                // Tới StoredOnRelay là 4, terminal thêm 1 là 5
                // (hết hạn ngay ở StoredOnRelay không cần begin
                // receipt); Receiving nhận dở thêm begin receipt +
                // progress là 7.
                if record.received_bytes > 0 { 7 } else { 5 }
            } else if record.sent_bytes > 0 {
                // create, begin, progress, terminal.
                4
            } else {
                // Chưa gửi, chưa lưu: terminal ở Paired là 2
                // (create + terminal/observe), ở Transferring chưa
                // gửi là 3; hai lịch sử không phân biệt được chỉ
                // bằng tiến trình/fingerprint thao tác cuối (quan
                // sát cũng kết thúc Transferring), nên sàn bảo thủ
                // là 2, không từ chối bản ghi thật terminal ở
                // Paired; kiểm pha/fingerprint khác giữ tính hợp lệ.
                2
            }
        }
    };
    phase_floor + u64::from(matches!(record.relay_cleanup, RelayCleanupState::Confirmed))
}

impl VaultTransfer {
    /// Bản ghi để tầng lưu trữ ghi CSDL trong cùng giao dịch/CAS
    /// `generation` với hiệu ứng đã phát. Không dùng để sao chép/
    /// cache aggregate qua request.
    #[must_use]
    pub fn to_record(&self) -> VaultTransferRecord {
        VaultTransferRecord {
            account_id: self.account_id,
            transfer_id: self.transfer_id,
            source_device_id: self.source_device_id,
            destination_device_id: self.destination_device_id,
            channel: self.channel,
            phase: self.phase,
            relay_cleanup: self.relay_cleanup,
            vault_snapshot_id: self.vault_snapshot_id,
            total_bytes: self.total_bytes,
            declared_vault_ciphertext_bytes: self.declared_vault_ciphertext_bytes,
            manifest_digest: self.manifest_digest,
            sent_bytes: self.sent_bytes,
            received_bytes: self.received_bytes,
            relay_consent: self.relay_consent,
            cellular_allowed: self.cellular_allowed,
            method: self.method,
            pairing_ttl_secs: self.pairing_ttl_secs,
            relay_session_ttl_secs: self.relay_session_ttl_secs,
            store_forward_retention_secs: self.store_forward_retention_secs,
            received_verified_ttl_secs: self.received_verified_ttl_secs,
            promote_cancellation_window_secs: self.promote_cancellation_window_secs,
            created_at: self.created_at,
            pairing_deadline: self.pairing_deadline,
            relay_deadline: self.relay_deadline,
            legacy_upload_expiry: self.legacy_upload_expiry,
            stored_at: self.stored_at,
            retention_deadline: self.retention_deadline,
            received_verified_at: self.received_verified_at,
            received_deadline: self.received_deadline,
            promote_initiated_at: self.promote_initiated_at,
            promote_effective_at: self.promote_effective_at,
            promote_effectuated_at: self.promote_effectuated_at,
            generation: self.generation,
            last_event_at: self.last_event_at,
            last_operation: Some(copy_last_operation(&self.last_operation)),
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, đối chiếu hàng rào kỳ
    /// vọng độc lập + `now`, kiểm bản ghi bất khả thi fail-closed
    /// (danh sách đầy đủ ở doc module). Chính sách trình chỉ kiểm
    /// hợp lệ nội tại: TTL/retention/trần cửa sổ hiện hành không
    /// phán lịch sử, nên bản ghi thật dựng lại được dưới chính
    /// sách đã nâng/hạ phía server; chính sách mới chỉ governing
    /// thao tác tiếp theo.
    ///
    /// # Errors
    ///
    /// [`VaultTransferError::SnapshotMismatch`] khi hàng rào kỳ
    /// vọng lệch; [`VaultTransferError::InvalidPolicy`] khi chính
    /// sách không hợp lệ; [`VaultTransferError::InvalidRecord`]
    /// khi bất biến bản ghi vỡ.
    pub fn rehydrate(
        record: VaultTransferRecord,
        expected: &ExpectedVaultTransferBinding,
        policy: VaultTransferPolicy,
        now: UnixSeconds,
    ) -> Result<Self, VaultTransferError> {
        policy.validate()?;
        if record.account_id != expected.account_id
            || record.transfer_id != expected.transfer_id
            || record.generation != expected.generation
            || record.source_device_id != expected.source_device_id
            || record.destination_device_id != expected.destination_device_id
            || record.channel != expected.channel
            || record.total_bytes != expected.total_bytes
            || record.declared_vault_ciphertext_bytes != expected.declared_vault_ciphertext_bytes
            || record.manifest_digest != expected.manifest_digest
            || record.pairing_deadline != expected.pairing_deadline
            || record.relay_deadline != expected.relay_deadline
            || record.legacy_upload_expiry != expected.legacy_upload_expiry
            || record.retention_deadline != expected.retention_deadline
            || record.received_deadline != expected.received_deadline
            || record.promote_effective_at != expected.promote_effective_at
        {
            return Err(VaultTransferError::SnapshotMismatch);
        }
        let invalid = VaultTransferError::InvalidRecord;
        let Some(last) = &record.last_operation else {
            return Err(invalid);
        };
        let fingerprint = &last.fingerprint;
        let is_active =
            record.phase.is_active_phase() || record.relay_cleanup == RelayCleanupState::Pending;
        // Trục bất biến + mốc + fingerprint kết quả exact.
        if record.generation == 0
            || record.source_device_id == record.destination_device_id
            || record.total_bytes == 0
            || record.declared_vault_ciphertext_bytes == 0
            || record.manifest_digest == [0; 32]
            || (record.channel.is_relay()
                && relay_package_cap_bytes(record.declared_vault_ciphertext_bytes)
                    .is_none_or(|cap| record.total_bytes > cap))
            || record.sent_bytes > record.total_bytes
            || record.received_bytes > record.total_bytes
            || !method_allowed(record.method)
            || record.pairing_ttl_secs <= 0
            || record.pairing_ttl_secs > crate::cto_policy::VAULT_TRANSFER_PAIRING_TTL_SECS
            || record.relay_session_ttl_secs <= 0
            || record.relay_session_ttl_secs
                > crate::cto_policy::VAULT_TRANSFER_RELAY_SESSION_MAX_SECS
            || record.relay_session_ttl_secs < record.pairing_ttl_secs
            || record.store_forward_retention_secs <= 0
            || record.store_forward_retention_secs
                > crate::cto_policy::VAULT_TRANSFER_STORE_FORWARD_TTL_SECS
            || record.received_verified_ttl_secs <= 0
            || record.received_verified_ttl_secs
                > crate::cto_policy::VAULT_TRANSFER_RECEIVED_VERIFIED_TTL_SECS
            || record.promote_cancellation_window_secs <= 0
            || record.promote_cancellation_window_secs
                > crate::cto_policy::VAULT_TRANSFER_PROMOTE_CANCEL_WINDOW_SECS
            || record.promote_cancellation_window_secs >= record.received_verified_ttl_secs
            || (record.channel.is_relay() && !record.relay_consent)
            || record.created_at > record.last_event_at
            || (is_active && record.last_event_at > now)
            || last.recorded_at != record.last_event_at
            || fingerprint.resulting_generation != record.generation
            || fingerprint.base_generation.checked_add(1) != Some(record.generation)
            || fingerprint.resulting_phase != record.phase
            || fingerprint.resulting_relay_cleanup != record.relay_cleanup
            || fingerprint.resulting_sent_bytes != record.sent_bytes
            || fingerprint.resulting_received_bytes != record.received_bytes
            || record.generation < minimum_generation(&record)
        {
            return Err(invalid);
        }
        // Hai hạn đúng phương trình neo `created_at` exact, checked:
        // ghép cặp mọi kênh; relay `Some` đúng kênh realtime với
        // đúng `created_at + relay_session_ttl_secs`, `None` kênh
        // còn lại. Sửa deadline/TTL/`Some`-`None` lệch kênh đều
        // bất khả thi.
        let pairing_deadline_ok = record
            .created_at
            .get()
            .checked_add(record.pairing_ttl_secs)
            .map(UnixSeconds::new)
            == Some(record.pairing_deadline);
        let relay_deadline_ok = match record.channel {
            VaultTransferChannel::RealtimeRelay => {
                record
                    .created_at
                    .get()
                    .checked_add(record.relay_session_ttl_secs)
                    .map(UnixSeconds::new)
                    == record.relay_deadline
            }
            VaultTransferChannel::Local | VaultTransferChannel::StoreAndForward => {
                record.relay_deadline.is_none()
            }
        };
        let upload_deadline = store_forward_upload_deadline(record.created_at);
        if !pairing_deadline_ok
            || !relay_deadline_ok
            || (record.channel == VaultTransferChannel::StoreAndForward
                && upload_deadline.is_none())
        {
            return Err(invalid);
        }
        // Lưu tạm: stored/retention chỉ ở kênh lưu tạm, đi cặp và
        // đúng phương trình; pha sau lưu bắt buộc có, pha trước
        // lưu bắt buộc không.
        match (record.channel, record.stored_at, record.retention_deadline) {
            (VaultTransferChannel::StoreAndForward, Some(stored_at), Some(deadline)) => {
                if stored_at < record.created_at
                    || stored_at > record.last_event_at
                    || upload_deadline.is_none_or(|deadline| stored_at >= deadline)
                    || stored_at
                        .get()
                        .checked_add(record.store_forward_retention_secs)
                        .map(UnixSeconds::new)
                        != Some(deadline)
                {
                    return Err(invalid);
                }
            }
            (_, None, None) => {}
            _ => return Err(invalid),
        }
        let stored_required = matches!(
            record.phase,
            VaultTransferPhase::StoredOnRelay | VaultTransferPhase::Receiving
        ) || (record.channel == VaultTransferChannel::StoreAndForward
            && matches!(
                record.phase,
                VaultTransferPhase::ReceivedVerified
                    | VaultTransferPhase::PromotePending
                    | VaultTransferPhase::Completed
            ))
            || (record.channel == VaultTransferChannel::StoreAndForward
                && record.received_bytes > 0);
        if stored_required && record.stored_at.is_none() {
            return Err(invalid);
        }
        if matches!(
            record.phase,
            VaultTransferPhase::Paired | VaultTransferPhase::Transferring
        ) && record.stored_at.is_some()
        {
            return Err(invalid);
        }
        // Trường nhận/promote khả thi theo pha + phương trình
        // exact: `received_deadline = received_verified_at + TTL`
        // đã áp, `promote_effective_at = promote_initiated_at +
        // cửa sổ` đã áp, khởi tạo chậm nhất một cửa sổ trước hạn
        // nhận (effective không quá deadline), effectuated trong
        // `[effective, received_deadline]`. Pha trước nhận và
        // `Failed` không trường nào; `ReceivedVerified` chỉ cặp
        // nhận; `PromotePending` thêm cặp khởi tạo (effectuated
        // tùy chọn); `Completed` đủ mọi trường; terminal còn lại
        // hoặc chưa nhận (không trường nào) hoặc đã nhận (cặp
        // nhận, cặp khởi tạo tùy chọn đi cùng nhau, effectuated
        // chỉ khi đã khởi tạo).
        let received_pair_ok = match (record.received_verified_at, record.received_deadline) {
            (Some(received_at), Some(deadline)) => {
                received_at >= record.created_at
                    && received_at <= record.last_event_at
                    && received_at
                        .get()
                        .checked_add(record.received_verified_ttl_secs)
                        .map(UnixSeconds::new)
                        == Some(deadline)
                    // Confirm ghi trước hạn governing của kênh:
                    // ghép cặp local, relay realtime, retention
                    // đường lưu tạm (thiếu retention là bất khả
                    // thi ở kiểm lưu tạm trên).
                    && match record.channel {
                        VaultTransferChannel::Local => received_at < record.pairing_deadline,
                        VaultTransferChannel::RealtimeRelay => record
                            .relay_deadline
                            .is_some_and(|relay| received_at < relay),
                        VaultTransferChannel::StoreAndForward => record
                            .retention_deadline
                            .is_some_and(|retention| received_at < retention),
                    }
            }
            (None, None) => true,
            _ => false,
        };
        let promote_fields_ok = match (
            record.promote_initiated_at,
            record.promote_effective_at,
            record.promote_effectuated_at,
        ) {
            (None, None, None) => true,
            (Some(initiated_at), Some(effective_at), effectuated_at) => {
                record
                    .received_verified_at
                    .is_some_and(|received_at| initiated_at >= received_at)
                    && record.received_deadline.is_some_and(|deadline| {
                        effective_at <= deadline
                            && effectuated_at.is_none_or(|effectuated| effectuated <= deadline)
                    })
                    && initiated_at <= record.last_event_at
                    && initiated_at
                        .get()
                        .checked_add(record.promote_cancellation_window_secs)
                        .map(UnixSeconds::new)
                        == Some(effective_at)
                    && effectuated_at.is_none_or(|effectuated| {
                        effectuated >= effective_at && effectuated <= record.last_event_at
                    })
            }
            _ => false,
        };
        let phase_fields_ok = match record.phase {
            VaultTransferPhase::Paired
            | VaultTransferPhase::Transferring
            | VaultTransferPhase::StoredOnRelay
            | VaultTransferPhase::Receiving
            | VaultTransferPhase::Failed => {
                record.received_verified_at.is_none() && record.promote_initiated_at.is_none()
            }
            VaultTransferPhase::ReceivedVerified => {
                record.received_verified_at.is_some() && record.promote_initiated_at.is_none()
            }
            VaultTransferPhase::PromotePending => {
                record.received_verified_at.is_some() && record.promote_initiated_at.is_some()
            }
            VaultTransferPhase::Completed => {
                record.received_verified_at.is_some()
                    && record.promote_initiated_at.is_some()
                    && record.promote_effectuated_at.is_some()
            }
            // Hủy/hết hạn sau effectuate bị chặn ở aggregate
            // (điểm không quay lại, token đã mint) nên bản ghi
            // `Cancelled`/`Expired` mang effectuated là bất khả
            // thi; vô hiệu đích thu hồi sau effectuate vẫn khả
            // thi (token không promote được tới đích `Revoked`).
            VaultTransferPhase::Cancelled | VaultTransferPhase::Expired => {
                record.promote_effectuated_at.is_none()
            }
            VaultTransferPhase::Invalidated => true,
        };
        if !received_pair_ok || !promote_fields_ok || !phase_fields_ok {
            return Err(invalid);
        }
        // Tiến trình theo pha.
        let progress_ok = match record.phase {
            VaultTransferPhase::Paired => record.sent_bytes == 0 && record.received_bytes == 0,
            VaultTransferPhase::Transferring => record.received_bytes == 0,
            VaultTransferPhase::StoredOnRelay => {
                record.sent_bytes == record.total_bytes && record.received_bytes == 0
            }
            VaultTransferPhase::Receiving => record.sent_bytes == record.total_bytes,
            VaultTransferPhase::ReceivedVerified
            | VaultTransferPhase::PromotePending
            | VaultTransferPhase::Completed => {
                record.sent_bytes == record.total_bytes
                    && record.received_bytes == record.total_bytes
            }
            VaultTransferPhase::Cancelled
            | VaultTransferPhase::Expired
            | VaultTransferPhase::Invalidated
            | VaultTransferPhase::Failed => {
                // Đã xác minh nhận đủ thì cả hai trục đủ tổng.
                // Chưa nhận: nhận dở chỉ ở đường lưu tạm đã lưu;
                // nhận đủ ở kênh trực tiếp không qua
                // ReceivedVerified là bất khả thi. Đã lưu tạm
                // (`stored_at` Some, chỉ kênh lưu tạm) thì trục
                // gửi phải đủ tổng — `mark_stored` đòi gửi đủ
                // trước khi lưu, nên stored mà gửi dở (kể cả đã
                // nhận > 0) là bất khả thi.
                if record.received_verified_at.is_some() {
                    record.sent_bytes == record.total_bytes
                        && record.received_bytes == record.total_bytes
                } else {
                    (record.stored_at.is_none() || record.sent_bytes == record.total_bytes)
                        && (record.received_bytes == 0 || record.stored_at.is_some())
                        && (record.channel == VaultTransferChannel::StoreAndForward
                            || record.received_bytes < record.total_bytes)
                }
            }
        };
        if !progress_ok {
            return Err(invalid);
        }
        // Mốc sự kiện cuối theo đồng hồ governing. Pha active phải
        // trước hạn governing; `Expired` ngược lại phải tại/sau
        // hạn governing — bất biến cấp pha, bất kể cleanup/
        // fingerprint thao tác cuối, vì cleanup ghi sau observe
        // không được che mốc hết hạn (observe đúng hạn rồi cleanup
        // cùng giây vẫn khả thi nên cận là `>=`). Các pha kết thúc
        // còn lại không có cận mốc tương tự: cancel/fail/
        // invalidate không cổng hạn governing, complete đi sau
        // `ReceivedVerified` hết hạn theo `received_deadline`, nên sự kiện
        // cuối của chúng trước hay sau hạn đều là lịch sử thật.
        let clock_ok = match record.phase {
            // `Paired` mọi kênh trước hạn ghép cặp; `Transferring`
            // realtime trước hạn relay, local trước pairing, lưu tạm
            // trước hạn upload 24 giờ.
            VaultTransferPhase::Paired => record.last_event_at < record.pairing_deadline,
            VaultTransferPhase::Transferring => match record.channel {
                VaultTransferChannel::RealtimeRelay => record
                    .relay_deadline
                    .is_some_and(|deadline| record.last_event_at < deadline),
                VaultTransferChannel::Local => record.last_event_at < record.pairing_deadline,
                VaultTransferChannel::StoreAndForward => {
                    upload_deadline.is_some_and(|deadline| record.last_event_at < deadline)
                }
            },
            VaultTransferPhase::StoredOnRelay | VaultTransferPhase::Receiving => record
                .retention_deadline
                .is_some_and(|deadline| record.last_event_at < deadline),
            // `ReceivedVerified`: sự kiện cuối (confirm) trước
            // hạn nhận; mốc confirm trước hạn governing của kênh
            // đã kiểm ở cặp nhận trên.
            VaultTransferPhase::ReceivedVerified => {
                record
                .received_deadline
                .is_some_and(|deadline| record.last_event_at < deadline)
                // Xác nhận dọn relay là đường dọn dẹp, chạy cả
                // sau hạn nhận (xóa vật lý muộn vẫn ghi nhận;
                // hết hạn pha do `observe_time` riêng): thao tác
                // cuối cleanup + `Confirmed` sau hạn là lịch sử
                // thật, mốc confirm nhận vẫn trước hạn governing
                // đã kiểm ở cặp nhận.
                || (record.relay_cleanup == RelayCleanupState::Confirmed
                    && matches!(
                        fingerprint.kind,
                        VaultTransferFingerprintKind::ConfirmRelayCleanup { .. }
                    ))
            }
            // `PromotePending`: sự kiện cuối (khởi tạo/effectuate)
            // không sau hạn nhận — khởi tạo chậm nhất một cửa sổ
            // trước hạn, effectuate chậm nhất tại hạn.
            VaultTransferPhase::PromotePending => {
                record
                    .received_deadline
                    .is_some_and(|deadline| record.last_event_at <= deadline)
                    || (record.relay_cleanup == RelayCleanupState::Confirmed
                        && matches!(
                            fingerprint.kind,
                            VaultTransferFingerprintKind::ConfirmRelayCleanup { .. }
                        ))
            }
            // Đã lưu tạm thì retention governing (thiếu
            // `retention_deadline` là bất khả thi, fail-closed).
            // Relay realtime đã gửi byte hoặc đã bắt đầu truyền
            // (`generation >= 3` = create + begin + observe) thì
            // mốc hết hạn tại/sau hạn relay; hết hạn ở `Paired`
            // chưa gửi là `generation == 2` theo hạn ghép cặp.
            // Kênh còn lại chưa lưu: hạn ghép cặp.
            VaultTransferPhase::Expired => {
                if record.promote_initiated_at.is_some() {
                    // Hết hạn từ `PromotePending` chỉ sau hạn nhận
                    // (tại đúng hạn effectuate vẫn được); cleanup
                    // ghi sau vẫn sau hạn.
                    record
                        .received_deadline
                        .is_some_and(|deadline| record.last_event_at > deadline)
                } else if record.received_verified_at.is_some() {
                    // Hết hạn từ `ReceivedVerified` tại/sau hạn
                    // nhận.
                    record
                        .received_deadline
                        .is_some_and(|deadline| record.last_event_at >= deadline)
                } else if record.stored_at.is_some() {
                    record
                        .retention_deadline
                        .is_some_and(|deadline| record.last_event_at >= deadline)
                } else if record.channel == VaultTransferChannel::RealtimeRelay
                    && (record.sent_bytes > 0 || record.generation >= 3)
                {
                    record
                        .relay_deadline
                        .is_some_and(|deadline| record.last_event_at >= deadline)
                } else if record.channel == VaultTransferChannel::StoreAndForward
                    && !record.legacy_upload_expiry
                    && (record.sent_bytes > 0 || record.generation >= 3)
                {
                    upload_deadline.is_some_and(|deadline| record.last_event_at >= deadline)
                } else {
                    // 0043 terminal history stays terminal under its old rule.
                    // The marker is immutable, independently bound and only
                    // allows reading terminal state, never a new transition.
                    record.last_event_at >= record.pairing_deadline
                }
            }
            VaultTransferPhase::Completed
            | VaultTransferPhase::Cancelled
            | VaultTransferPhase::Invalidated
            | VaultTransferPhase::Failed => true,
        };
        if !clock_ok {
            return Err(invalid);
        }
        // Cleanup tương thích kênh/pha/tiến trình. `Local` không
        // bao giờ cleanup. Relay realtime không bản lưu tạm:
        // `NotRequired` tới khi thao tác kết thúc phát xóa.
        // Lưu tạm phát xóa ngay tại `confirm_receipt` nên từ
        // `ReceivedVerified` trở đi bắt buộc `Pending`/
        // `Confirmed` (kể cả terminal sau nhận); trước nhận
        // `NotRequired`, terminal trước nhận theo đã gửi/lưu.
        let cleanup_ok = match record.channel {
            VaultTransferChannel::Local => record.relay_cleanup == RelayCleanupState::NotRequired,
            VaultTransferChannel::RealtimeRelay => match record.phase {
                VaultTransferPhase::Paired
                | VaultTransferPhase::Transferring
                | VaultTransferPhase::StoredOnRelay
                | VaultTransferPhase::Receiving
                | VaultTransferPhase::ReceivedVerified
                | VaultTransferPhase::PromotePending => {
                    record.relay_cleanup == RelayCleanupState::NotRequired
                }
                VaultTransferPhase::Completed => {
                    record.relay_cleanup != RelayCleanupState::NotRequired
                }
                VaultTransferPhase::Cancelled
                | VaultTransferPhase::Expired
                | VaultTransferPhase::Invalidated
                | VaultTransferPhase::Failed => {
                    if record.sent_bytes > 0 {
                        record.relay_cleanup != RelayCleanupState::NotRequired
                    } else {
                        record.relay_cleanup == RelayCleanupState::NotRequired
                    }
                }
            },
            VaultTransferChannel::StoreAndForward => match record.phase {
                VaultTransferPhase::Paired
                | VaultTransferPhase::Transferring
                | VaultTransferPhase::StoredOnRelay
                | VaultTransferPhase::Receiving => {
                    record.relay_cleanup == RelayCleanupState::NotRequired
                }
                VaultTransferPhase::ReceivedVerified
                | VaultTransferPhase::PromotePending
                | VaultTransferPhase::Completed => {
                    record.relay_cleanup != RelayCleanupState::NotRequired
                }
                VaultTransferPhase::Cancelled
                | VaultTransferPhase::Expired
                | VaultTransferPhase::Invalidated
                | VaultTransferPhase::Failed => {
                    if record.received_verified_at.is_some()
                        || record.sent_bytes > 0
                        || record.stored_at.is_some()
                    {
                        record.relay_cleanup != RelayCleanupState::NotRequired
                    } else {
                        record.relay_cleanup == RelayCleanupState::NotRequired
                    }
                }
            },
        };
        if !cleanup_ok {
            return Err(invalid);
        }
        // `Confirmed` chỉ tới qua một lần ghi
        // `confirm_relay_cleanup` riêng, nhưng không nhất thiết
        // là thao tác cuối: lưu tạm xác nhận xóa ngay ở
        // `ReceivedVerified`/`PromotePending` rồi initiate/
        // effectuate/complete/cancel/expire/invalidate chạy tiếp
        // mà không reset `Confirmed`. Các thao tác sau đó chỉ
        // khả thi ở lưu tạm đã xác minh nhận đủ (kênh/pha khác
        // thao tác kết thúc chỉ để `Pending`, thao tác trước
        // nhận chỉ để `NotRequired`); `ConfirmReceipt` để
        // `Pending` nên `Confirmed` + thao tác cuối đó bất khả
        // thi. Chiều ngược (fingerprint cleanup mà cleanup chưa
        // `Confirmed`) kiểm ở arm dưới.
        if record.relay_cleanup == RelayCleanupState::Confirmed
            && !matches!(
                fingerprint.kind,
                VaultTransferFingerprintKind::ConfirmRelayCleanup { .. }
            )
            && !(record.channel == VaultTransferChannel::StoreAndForward
                && record.received_verified_at.is_some()
                && matches!(
                    fingerprint.kind,
                    VaultTransferFingerprintKind::InitiatePromotion { .. }
                        | VaultTransferFingerprintKind::EffectuatePromotion { .. }
                        | VaultTransferFingerprintKind::CompletePromotion { .. }
                        | VaultTransferFingerprintKind::Cancel { .. }
                        | VaultTransferFingerprintKind::InvalidateDestinationRevoked { .. }
                        | VaultTransferFingerprintKind::ObserveTime { .. }
                ))
        {
            return Err(invalid);
        }
        // Fingerprint trục riêng khớp bản ghi + pha kết quả.
        let source = record.source_device_id;
        let destination = record.destination_device_id;
        let kind_ok = match &fingerprint.kind {
            VaultTransferFingerprintKind::Create {
                channel,
                source_device_id,
                destination_device_id,
                vault_snapshot_id,
                total_bytes,
                declared_vault_ciphertext_bytes,
                manifest_digest,
                relay_consent,
                cellular_allowed,
                method,
                actor_device_id,
                pairing_ttl_secs,
                relay_session_ttl_secs,
                store_forward_retention_secs,
                received_verified_ttl_secs,
                promote_cancellation_window_secs,
            } => {
                record.phase == VaultTransferPhase::Paired
                    && record.generation == 1
                    && record.last_event_at == record.created_at
                    && *channel == record.channel
                    && *source_device_id == source
                    && *destination_device_id == destination
                    && *vault_snapshot_id == record.vault_snapshot_id
                    && *total_bytes == record.total_bytes
                    && *declared_vault_ciphertext_bytes == record.declared_vault_ciphertext_bytes
                    && *manifest_digest == record.manifest_digest
                    && *relay_consent == record.relay_consent
                    && *cellular_allowed == record.cellular_allowed
                    && *method == record.method
                    && *actor_device_id == source
                    && *pairing_ttl_secs == record.pairing_ttl_secs
                    && *relay_session_ttl_secs == record.relay_session_ttl_secs
                    && *store_forward_retention_secs == record.store_forward_retention_secs
                    && *received_verified_ttl_secs == record.received_verified_ttl_secs
                    && *promote_cancellation_window_secs == record.promote_cancellation_window_secs
            }
            VaultTransferFingerprintKind::BeginTransfer { actor_device_id } => {
                // Begin chỉ trước hạn ghép cặp mọi kênh, kể cả relay
                // realtime mà clock `Transferring` cho tới hạn relay.
                record.phase == VaultTransferPhase::Transferring
                    && record.sent_bytes == 0
                    && *actor_device_id == source
                    && record.last_event_at < record.pairing_deadline
            }
            VaultTransferFingerprintKind::ReportProgress {
                actor_device_id,
                sent_bytes,
                received_bytes,
            } => {
                *sent_bytes == record.sent_bytes
                    && *received_bytes == record.received_bytes
                    && match record.phase {
                        VaultTransferPhase::Transferring => {
                            *actor_device_id == source && record.sent_bytes > 0
                        }
                        VaultTransferPhase::Receiving => {
                            *actor_device_id == destination && record.received_bytes > 0
                        }
                        _ => false,
                    }
            }
            VaultTransferFingerprintKind::MarkStored { actor_device_id } => {
                record.phase == VaultTransferPhase::StoredOnRelay
                    && *actor_device_id == source
                    && record.stored_at == Some(record.last_event_at)
            }
            VaultTransferFingerprintKind::BeginReceipt { actor_device_id } => {
                record.phase == VaultTransferPhase::Receiving
                    && record.received_bytes == 0
                    && *actor_device_id == destination
                    && record
                        .retention_deadline
                        .is_some_and(|deadline| record.last_event_at < deadline)
            }
            VaultTransferFingerprintKind::ConfirmReceipt { actor_device_id } => {
                record.phase == VaultTransferPhase::ReceivedVerified
                    && *actor_device_id == destination
                    && record.received_verified_at == Some(record.last_event_at)
            }
            VaultTransferFingerprintKind::InitiatePromotion {
                actor_device_id,
                method,
            } => {
                record.phase == VaultTransferPhase::PromotePending
                    && *actor_device_id == destination
                    && method_allowed(*method)
                    && record.promote_initiated_at == Some(record.last_event_at)
                    && record.promote_effectuated_at.is_none()
            }
            VaultTransferFingerprintKind::EffectuatePromotion { actor_device_id } => {
                record.phase == VaultTransferPhase::PromotePending
                    && (actor_device_id.is_none() || *actor_device_id == Some(destination))
                    && record.promote_effectuated_at == Some(record.last_event_at)
            }
            VaultTransferFingerprintKind::CompletePromotion { actor_device_id } => {
                record.phase == VaultTransferPhase::Completed
                    && (actor_device_id.is_none() || *actor_device_id == Some(destination))
            }
            VaultTransferFingerprintKind::Cancel {
                actor_device_id, ..
            } => {
                // Actor thứ ba chỉ hủy được sau khi đích đã nhận
                // đủ; chưa nhận thì chỉ cặp máy của lần chuyển.
                record.phase == VaultTransferPhase::Cancelled
                    && (*actor_device_id == source
                        || *actor_device_id == destination
                        || record.received_verified_at.is_some())
            }
            VaultTransferFingerprintKind::Fail {
                actor_device_id, ..
            } => {
                record.phase == VaultTransferPhase::Failed
                    && (actor_device_id.is_none()
                        || *actor_device_id == Some(source)
                        || *actor_device_id == Some(destination))
            }
            VaultTransferFingerprintKind::InvalidateDestinationRevoked { actor_device_id } => {
                record.phase == VaultTransferPhase::Invalidated
                    && (actor_device_id.is_none()
                        || *actor_device_id == Some(source)
                        || *actor_device_id == Some(destination))
            }
            // Mốc hết hạn governing kiểm cấp pha `Expired` ở
            // `clock_ok` trên, không lặp ở arm này: cleanup ghi đè
            // fingerprint observe không lách được.
            VaultTransferFingerprintKind::ObserveTime { actor_device_id } => {
                record.phase == VaultTransferPhase::Expired
                    && (actor_device_id.is_none()
                        || *actor_device_id == Some(source)
                        || *actor_device_id == Some(destination))
            }
            VaultTransferFingerprintKind::ConfirmRelayCleanup {
                actor_device_id,
                channel,
            } => {
                record.relay_cleanup == RelayCleanupState::Confirmed
                    && (record.phase.is_ended()
                        || matches!(
                            record.phase,
                            VaultTransferPhase::ReceivedVerified
                                | VaultTransferPhase::PromotePending
                        ))
                    && *channel == record.channel
                    && (actor_device_id.is_none()
                        || *actor_device_id == Some(source)
                        || *actor_device_id == Some(destination))
            }
        };
        if !kind_ok {
            return Err(invalid);
        }
        Ok(Self {
            account_id: record.account_id,
            transfer_id: record.transfer_id,
            source_device_id: record.source_device_id,
            destination_device_id: record.destination_device_id,
            channel: record.channel,
            phase: record.phase,
            relay_cleanup: record.relay_cleanup,
            vault_snapshot_id: record.vault_snapshot_id,
            total_bytes: record.total_bytes,
            declared_vault_ciphertext_bytes: record.declared_vault_ciphertext_bytes,
            manifest_digest: record.manifest_digest,
            sent_bytes: record.sent_bytes,
            received_bytes: record.received_bytes,
            relay_consent: record.relay_consent,
            cellular_allowed: record.cellular_allowed,
            method: record.method,
            pairing_ttl_secs: record.pairing_ttl_secs,
            relay_session_ttl_secs: record.relay_session_ttl_secs,
            store_forward_retention_secs: record.store_forward_retention_secs,
            received_verified_ttl_secs: record.received_verified_ttl_secs,
            promote_cancellation_window_secs: record.promote_cancellation_window_secs,
            created_at: record.created_at,
            pairing_deadline: record.pairing_deadline,
            relay_deadline: record.relay_deadline,
            legacy_upload_expiry: record.legacy_upload_expiry,
            stored_at: record.stored_at,
            retention_deadline: record.retention_deadline,
            received_verified_at: record.received_verified_at,
            received_deadline: record.received_deadline,
            promote_initiated_at: record.promote_initiated_at,
            promote_effective_at: record.promote_effective_at,
            promote_effectuated_at: record.promote_effectuated_at,
            generation: record.generation,
            last_event_at: record.last_event_at,
            last_operation: copy_last_operation(last),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_registry::{
        AccountDeviceRegistry, DeviceRegistryEffect, DeviceRegistryError, DeviceRegistryOutcome,
        DeviceRegistryPolicy, DeviceRegistrySnapshot, EnrollmentEvidence,
        InternalPromotionEvidence, PrimaryTransferPath, PromotionEvidence,
        VerifiedPrimaryDeviceApprovalAssertion, VerifiedVaultReceiptAssertion,
    };
    use crate::ids::{DeviceOperationId, EmailIdentityId, SensitiveOperationId};
    use crate::sensitive_action::{
        EmailChangeVariant, PendingEmailChangeRetryBinding, RestrictionInitiator,
        SensitiveActionContext, SensitiveActionPolicy, SessionAuthentication,
        VerifiedReauthentication, authorize_pending_email_change_retry, authorize_sensitive_action,
    };

    const CAP: i64 = 600;
    const TTL: i64 = 900;
    const RETENTION: i64 = 7_200;
    const RECEIVED_TTL: i64 = 3_600;
    const PROMOTE_WINDOW: i64 = 5;
    const TOTAL: u64 = 100;
    const MIB: u64 = 1024 * 1024;
    const MANIFEST_DIGEST: [u8; 32] = [9; 32];

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }

    fn policy() -> VaultTransferPolicy {
        VaultTransferPolicy {
            max_evidence_window_secs: CAP,
            pairing_ttl_secs: TTL,
            relay_session_ttl_secs: TTL,
            store_forward_retention_secs: RETENTION,
            received_verified_ttl_secs: RECEIVED_TTL,
            promote_cancellation_window_secs: PROMOTE_WINDOW,
        }
    }

    /// Binding phiên presenter fixture cho effectuate: token mint
    /// phải bind exact binding này; binding khác là phiên khác.
    fn presenter_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x5052_4553_454e_5431))
            .unwrap()
    }

    fn other_presenter_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x5052_4553_454e_5432))
            .unwrap()
    }

    /// Binding phiên nguồn fixture: grant `TransferVault` mặc
    /// định bind exact phiên này, `create`/`retry_create` nhận
    /// nó làm `expected_session_binding`.
    fn source_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x534f_5552_4345_0001))
            .unwrap()
    }

    /// Phiên nguồn mới sau đăng nhập lại (thử lại khởi tạo).
    fn source_new_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x534f_5552_4345_0002))
            .unwrap()
    }

    /// Binding phiên đích fixture: grant `PromoteVaultTransfer`
    /// mặc định bind exact phiên này, `initiate_promotion` nhận
    /// nó làm `expected_session_binding`.
    fn destination_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x4445_5354_0000_0001))
            .unwrap()
    }

    /// Phiên đích mới sau đăng nhập lại (thử lại initiate).
    fn destination_new_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x4445_5354_0000_0002))
            .unwrap()
    }

    struct Fx {
        account: AccountId,
        other_account: AccountId,
        source: DeviceId,
        destination: DeviceId,
        third: DeviceId,
        transfer: VaultTransferId,
        vault_snapshot: VaultSnapshotId,
    }

    fn fx() -> Fx {
        Fx {
            account: AccountId::new(),
            other_account: AccountId::new(),
            source: DeviceId::new(),
            destination: DeviceId::new(),
            third: DeviceId::new(),
            transfer: VaultTransferId::new(),
            vault_snapshot: VaultSnapshotId::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn snap_custom(
        f: &Fx,
        account_state: AccountState,
        restriction: AccountRestriction,
        primary: DeviceId,
        source_trust: DeviceTrustState,
        destination_trust: DeviceTrustState,
        actor: Option<DeviceId>,
        other: OtherActiveVaultTransfer,
    ) -> VaultTransferSnapshot {
        // `actor_trust` suy như server: đúng trục của cặp máy khi
        // actor là nguồn/đích, `Unknown` khi hệ thống, thiết bị
        // tin cậy khác mặc định `TrustedSecondary`.
        let actor_trust = match actor {
            None => DeviceTrustState::Untrusted,
            Some(device) if device == f.source => source_trust,
            Some(device) if device == f.destination => destination_trust,
            Some(_) => DeviceTrustState::TrustedSecondary,
        };
        VaultTransferSnapshot::new(
            f.account,
            account_state,
            restriction,
            primary,
            source_trust,
            destination_trust,
            actor,
            actor_trust,
            other,
        )
    }

    fn snap(f: &Fx, actor: Option<DeviceId>) -> VaultTransferSnapshot {
        snap_custom(
            f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            actor,
            OtherActiveVaultTransfer::ThisTransfer,
        )
    }

    fn snap_source(f: &Fx) -> VaultTransferSnapshot {
        snap(f, Some(f.source))
    }

    fn snap_destination(f: &Fx) -> VaultTransferSnapshot {
        snap(f, Some(f.destination))
    }

    fn snap_system(f: &Fx) -> VaultTransferSnapshot {
        snap(f, None)
    }

    /// Grant qua cổng §4.4 thật; ngữ cảnh khai máy chính như server
    /// suy, aggregate kiểm lại gắn kết với ảnh chụp của nó. Mặc
    /// định bind phiên nguồn fixture (đường `TransferVault`).
    #[allow(clippy::too_many_arguments)]
    fn mint_grant(
        account: AccountId,
        action: SensitiveAction,
        operation_uuid: uuid::Uuid,
        method: ReauthenticationMethod,
        device: Option<DeviceId>,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        mint_now: UnixSeconds,
    ) -> SensitiveActionGrant {
        mint_grant_in_session(
            account,
            action,
            operation_uuid,
            method,
            device,
            observed,
            valid_until,
            mint_now,
            source_session_binding(),
        )
    }

    /// Như [`mint_grant`] nhưng bind phiên tường minh của actor
    /// trình grant (actor đích bind phiên đích, không phải mặc
    /// định phiên nguồn).
    #[allow(clippy::too_many_arguments)]
    fn mint_grant_in_session(
        account: AccountId,
        action: SensitiveAction,
        operation_uuid: uuid::Uuid,
        method: ReauthenticationMethod,
        device: Option<DeviceId>,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        mint_now: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> SensitiveActionGrant {
        mint_grant_with_trust_and_session(
            account,
            action,
            operation_uuid,
            method,
            DeviceTrustState::TrustedPrimary,
            device,
            observed,
            valid_until,
            mint_now,
            Some(session_binding),
        )
    }

    /// Như [`mint_grant`] với độ tin cậy tường minh; mặc định bind
    /// phiên đích fixture (mọi caller trực tiếp là đường
    /// `PromoteVaultTransfer`).
    #[allow(clippy::too_many_arguments)]
    fn mint_grant_with_trust(
        account: AccountId,
        action: SensitiveAction,
        operation_uuid: uuid::Uuid,
        method: ReauthenticationMethod,
        trust: DeviceTrustState,
        device: Option<DeviceId>,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        mint_now: UnixSeconds,
    ) -> SensitiveActionGrant {
        mint_grant_with_trust_and_session(
            account,
            action,
            operation_uuid,
            method,
            trust,
            device,
            observed,
            valid_until,
            mint_now,
            Some(destination_session_binding()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_grant_with_trust_and_session(
        account: AccountId,
        action: SensitiveAction,
        operation_uuid: uuid::Uuid,
        method: ReauthenticationMethod,
        trust: DeviceTrustState,
        device: Option<DeviceId>,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
        mint_now: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id: account,
            account_state: AccountState::Active,
            device_id: device,
            device_trust: trust,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: AccountRestriction::None,
        };
        // Helper giữ `Option` để domain test còn ca unbound thật:
        // `Some` qua bản pub bắt buộc bind, `None` qua bản plain
        // `pub(crate)` không bind.
        let evidence = match session_binding {
            Some(binding) => {
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    account,
                    device,
                    SensitiveOperationId::from_uuid(operation_uuid).unwrap(),
                    action,
                    method,
                    observed,
                    valid_until,
                    crate::sensitive_action::SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    binding,
                )
            }
            None => VerifiedReauthentication::from_server_verification_with_binding(
                account,
                device,
                SensitiveOperationId::from_uuid(operation_uuid).unwrap(),
                action,
                method,
                observed,
                valid_until,
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
            ),
        };
        authorize_sensitive_action(
            context,
            action,
            Some(evidence),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            mint_now,
        )
        .unwrap()
    }

    fn transfer_grant(
        f: &Fx,
        operation: VaultTransferOperationId,
        destination: DeviceId,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        transfer_grant_in_session(
            f,
            operation,
            destination,
            now,
            Some(source_session_binding()),
        )
    }

    fn transfer_grant_in_session(
        f: &Fx,
        operation: VaultTransferOperationId,
        destination: DeviceId,
        now: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> SensitiveActionGrant {
        mint_grant_with_trust_and_session(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedPrimary,
            Some(f.source),
            now,
            at(now.get() + 300),
            now,
            session_binding,
        )
    }

    fn promote_grant(
        f: &Fx,
        operation: VaultTransferOperationId,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        promote_grant_method(f, operation, ReauthenticationMethod::VaultPassword, now)
    }

    fn promote_grant_method(
        f: &Fx,
        operation: VaultTransferOperationId,
        method: ReauthenticationMethod,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        promote_grant_in_session(
            f,
            operation,
            method,
            now,
            Some(destination_session_binding()),
        )
    }

    fn promote_grant_in_session(
        f: &Fx,
        operation: VaultTransferOperationId,
        method: ReauthenticationMethod,
        now: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> SensitiveActionGrant {
        mint_grant_with_trust_and_session(
            f.account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            method,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            now,
            at(now.get() + 300),
            now,
            session_binding,
        )
    }

    /// Khẳng định ghép cặp mặc định bind exact phiên nguồn
    /// fixture (presenter máy nguồn).
    fn pairing(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: UnixSeconds,
    ) -> VerifiedVaultPairingAssertion {
        pairing_in_session(f, operation, channel, now, Some(source_session_binding()))
    }

    /// Như [`pairing`] với binding tường minh (`None` = đường
    /// mint cũ không bind, domain phải chối fail-closed).
    fn pairing_in_session(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: UnixSeconds,
        session_binding: Option<GrantSessionBinding>,
    ) -> VerifiedVaultPairingAssertion {
        match session_binding {
            Some(binding) => VerifiedVaultPairingAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.source,
                f.destination,
                channel,
                f.vault_snapshot,
                TOTAL,
                TOTAL,
                MANIFEST_DIGEST,
                channel.is_relay(),
                false,
                now,
                at(now.get() + 300),
                binding,
            ),
            None => VerifiedVaultPairingAssertion::from_server_verification(
                f.account,
                f.transfer,
                operation,
                f.source,
                f.destination,
                channel,
                f.vault_snapshot,
                TOTAL,
                TOTAL,
                MANIFEST_DIGEST,
                channel.is_relay(),
                false,
                now,
                at(now.get() + 300),
            ),
        }
    }

    fn create_with_op(
        f: &Fx,
        channel: VaultTransferChannel,
    ) -> (
        VaultTransfer,
        VaultTransferOperationId,
        Vec<VaultTransferEffect>,
    ) {
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_custom(
            f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        let outcome = VaultTransfer::create(
            f.transfer,
            operation,
            transfer_grant(f, operation, f.destination, at(100)),
            pairing(f, operation, channel, at(100)),
            &snapshot,
            source_session_binding(),
            policy(),
            at(100),
        )
        .unwrap();
        (outcome.transfer, operation, outcome.effects)
    }

    fn create_ok(f: &Fx, channel: VaultTransferChannel) -> VaultTransfer {
        create_with_op(f, channel).0
    }

    fn begin_ok(t: &mut VaultTransfer, f: &Fx, now: i64) -> VaultTransferOperationId {
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.begin_transfer(operation, &snap_source(f), policy(), at(now)),
            Ok(VaultTransferOutcome::Applied { effects: vec![] })
        );
        operation
    }

    fn progress_ok(
        t: &mut VaultTransfer,
        f: &Fx,
        actor: DeviceId,
        bytes: u64,
        now: i64,
    ) -> VaultTransferOperationId {
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.report_progress(operation, &snap(f, Some(actor)), bytes, policy(), at(now)),
            Ok(VaultTransferOutcome::Applied { effects: vec![] })
        );
        operation
    }

    /// Khẳng định lưu tạm relay mặc định bind exact phiên
    /// nguồn fixture (presenter máy nguồn).
    fn stored_assertion(
        f: &Fx,
        operation: VaultTransferOperationId,
        now: i64,
    ) -> VerifiedRelayStoredAssertion {
        stored_assertion_in_session(f, operation, now, Some(source_session_binding()))
    }

    /// Như [`stored_assertion`] với binding tường minh
    /// (`None` = đường mint cũ không bind, domain phải chối
    /// fail-closed).
    fn stored_assertion_in_session(
        f: &Fx,
        operation: VaultTransferOperationId,
        now: i64,
        session_binding: Option<GrantSessionBinding>,
    ) -> VerifiedRelayStoredAssertion {
        match session_binding {
            Some(binding) => VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.vault_snapshot,
                TOTAL,
                at(now),
                at(now + 300),
                binding,
            ),
            None => VerifiedRelayStoredAssertion::from_server_verification(
                f.account,
                f.transfer,
                operation,
                f.vault_snapshot,
                TOTAL,
                at(now),
                at(now + 300),
            ),
        }
    }

    fn mark_stored_ok(t: &mut VaultTransfer, f: &Fx, now: i64) -> VaultTransferOperationId {
        let operation = VaultTransferOperationId::new();
        let outcome = t
            .mark_stored(
                operation,
                stored_assertion(f, operation, now),
                &snap_source(f),
                source_session_binding(),
                policy(),
                at(now),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: audit_notify(
                    f,
                    VaultTransferAuditKind::StoredOnRelay,
                    VaultTransferNotificationKind::StoredOnRelay,
                ),
            }
        );
        operation
    }

    fn begin_receipt_ok(t: &mut VaultTransfer, f: &Fx, now: i64) -> VaultTransferOperationId {
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.begin_receipt(operation, &snap_destination(f), policy(), at(now)),
            Ok(VaultTransferOutcome::Applied { effects: vec![] })
        );
        operation
    }

    /// Khẳng định toàn vẹn nhận két mặc định bind exact phiên
    /// đích fixture (presenter máy đích).
    fn receipt_assertion(
        f: &Fx,
        operation: VaultTransferOperationId,
        now: i64,
    ) -> VerifiedVaultReceiptIntegrityAssertion {
        receipt_assertion_in_session(f, operation, now, Some(destination_session_binding()))
    }

    /// Như [`receipt_assertion`] với binding tường minh
    /// (`None` = đường mint cũ không bind, domain phải chối
    /// fail-closed).
    fn receipt_assertion_in_session(
        f: &Fx,
        operation: VaultTransferOperationId,
        now: i64,
        session_binding: Option<GrantSessionBinding>,
    ) -> VerifiedVaultReceiptIntegrityAssertion {
        match session_binding {
            Some(binding) => {
                VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                    f.account,
                    f.transfer,
                    operation,
                    f.destination,
                    f.vault_snapshot,
                    TOTAL,
                    at(now),
                    at(now + 300),
                    binding,
                )
            }
            None => VerifiedVaultReceiptIntegrityAssertion::from_server_verification(
                f.account,
                f.transfer,
                operation,
                f.destination,
                f.vault_snapshot,
                TOTAL,
                at(now),
                at(now + 300),
            ),
        }
    }

    fn confirm_ok(t: &mut VaultTransfer, f: &Fx, now: i64) -> VaultTransferOperationId {
        let operation = VaultTransferOperationId::new();
        match t
            .confirm_receipt(
                operation,
                receipt_assertion(f, operation, now),
                &snap_destination(f),
                destination_session_binding(),
                policy(),
                at(now),
            )
            .unwrap()
        {
            VaultTransferOutcome::ReceiptVerified { effects } => {
                // Lưu tạm phát xóa relay ngay tại confirm
                // (audit -> invalidate -> delete -> notify);
                // Local/realtime chỉ audit + notify.
                assert_eq!(
                    effects,
                    ending_effects(
                        f,
                        VaultTransferAuditKind::ReceiptVerified,
                        VaultTransferNotificationKind::ReceiptVerified,
                        t.channel() == VaultTransferChannel::StoreAndForward,
                        false,
                    )
                );
                assert_eq!(t.received_verified_at(), Some(at(now)));
                assert_eq!(t.received_deadline(), Some(at(now + RECEIVED_TTL)));
                operation
            }
            _ => panic!("confirm must reach ReceivedVerified without token"),
        }
    }

    fn initiate_ok(t: &mut VaultTransfer, f: &Fx, now: i64) -> VaultTransferOperationId {
        let operation = VaultTransferOperationId::new();
        let outcome = t
            .initiate_promotion(
                operation,
                promote_grant(f, operation, at(now)),
                &snap_destination(f),
                destination_session_binding(),
                policy(),
                at(now),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: audit_notify(
                    f,
                    VaultTransferAuditKind::PromoteInitiated,
                    VaultTransferNotificationKind::PromoteInitiated,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(t.promote_initiated_at(), Some(at(now)));
        assert_eq!(t.promote_effective_at(), Some(at(now + PROMOTE_WINDOW)));
        operation
    }

    fn effectuate_ok(
        t: &mut VaultTransfer,
        f: &Fx,
        now: i64,
    ) -> (VaultTransferOperationId, VaultTransferCompletion) {
        let operation = VaultTransferOperationId::new();
        match t
            .effectuate_promotion(
                operation,
                &snap_system(f),
                presenter_session_binding(),
                policy(),
                at(now),
            )
            .unwrap()
        {
            VaultTransferOutcome::PromoteReady {
                effects,
                completion,
            } => {
                assert_eq!(
                    effects,
                    vec![VaultTransferEffect::RecordAudit {
                        kind: VaultTransferAuditKind::PromoteEffectuated,
                    }]
                );
                assert_eq!(t.promote_effectuated_at(), Some(at(now)));
                (operation, completion)
            }
            _ => panic!("effectuate must mint completion token"),
        }
    }

    /// Khởi tạo promote tại `now`, effectuate đúng mốc hiệu lực,
    /// trả token hoàn tất.
    fn promote_ready_ok(t: &mut VaultTransfer, f: &Fx, now: i64) -> VaultTransferCompletion {
        initiate_ok(t, f, now);
        effectuate_ok(t, f, now + PROMOTE_WINDOW).1
    }

    fn cleanup_assertion(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> VerifiedRelayCleanupAssertion {
        VerifiedRelayCleanupAssertion::from_server_verification(
            f.account,
            f.transfer,
            operation,
            channel,
            at(now),
            at(now + 300),
        )
    }

    fn audit_notify(
        f: &Fx,
        audit: VaultTransferAuditKind,
        notification: VaultTransferNotificationKind,
    ) -> Vec<VaultTransferEffect> {
        vec![
            VaultTransferEffect::RecordAudit { kind: audit },
            VaultTransferEffect::NotifyTransferEvent {
                kind: notification,
                source_device_id: f.source,
                destination_device_id: f.destination,
            },
        ]
    }

    fn ending_effects(
        f: &Fx,
        audit: VaultTransferAuditKind,
        notification: VaultTransferNotificationKind,
        cleanup_pending: bool,
        wipe: bool,
    ) -> Vec<VaultTransferEffect> {
        let mut effects = vec![VaultTransferEffect::RecordAudit { kind: audit }];
        if wipe {
            effects.push(VaultTransferEffect::RequireVaultWipeOnDevice {
                device_id: f.destination,
            });
        }
        if cleanup_pending {
            effects.push(VaultTransferEffect::InvalidateRelaySession {
                transfer_id: f.transfer,
            });
            effects.push(VaultTransferEffect::DeleteRelayCiphertext {
                transfer_id: f.transfer,
            });
        }
        effects.push(VaultTransferEffect::NotifyTransferEvent {
            kind: notification,
            source_device_id: f.source,
            destination_device_id: f.destination,
        });
        effects
    }

    /// Ảnh chụp sau promote: con trỏ đích, đích máy chính, nguồn phụ.
    fn snap_promoted(f: &Fx, actor: Option<DeviceId>) -> VaultTransferSnapshot {
        snap_custom(
            f,
            AccountState::Active,
            AccountRestriction::None,
            f.destination,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::TrustedPrimary,
            actor,
            OtherActiveVaultTransfer::ThisTransfer,
        )
    }

    fn complete_ok(t: &mut VaultTransfer, f: &Fx, now: i64) -> VaultTransferOperationId {
        // Lái qua cửa sổ hủy nếu chưa: khởi tạo tại `now`,
        // effectuate tại mốc hiệu lực, complete tại mốc muộn hơn
        // trong hai mốc `now`/hiệu lực.
        let complete_at = match t.phase() {
            VaultTransferPhase::ReceivedVerified => {
                initiate_ok(t, f, now);
                effectuate_ok(t, f, now + PROMOTE_WINDOW);
                now + PROMOTE_WINDOW
            }
            VaultTransferPhase::PromotePending if t.promote_effectuated_at().is_none() => {
                let effective = t.promote_effective_at().unwrap().get();
                effectuate_ok(t, f, effective);
                now.max(effective)
            }
            _ => now,
        };
        let operation = VaultTransferOperationId::new();
        // Chỉ realtime vào Pending tại complete; lưu tạm đã
        // Pending/Confirmed từ confirm, không phát lại.
        let pending = t.channel() == VaultTransferChannel::RealtimeRelay;
        let outcome = t
            .complete_promotion(
                operation,
                &snap_promoted(f, Some(f.destination)),
                policy(),
                at(complete_at),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    f,
                    VaultTransferAuditKind::Completed,
                    VaultTransferNotificationKind::Completed,
                    pending,
                    false,
                ),
            }
        );
        operation
    }

    fn cleanup_ok(t: &mut VaultTransfer, f: &Fx, now: i64) -> VaultTransferOperationId {
        let operation = VaultTransferOperationId::new();
        let channel = t.channel();
        let outcome = t
            .confirm_relay_cleanup(
                operation,
                cleanup_assertion(f, operation, channel, now),
                &snap_system(f),
                policy(),
                at(now),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: vec![VaultTransferEffect::RecordAudit {
                    kind: VaultTransferAuditKind::RelayCleanupConfirmed,
                }],
            }
        );
        operation
    }

    /// Lái tới pha đích theo đường ngắn nhất; mốc 100..170.
    fn advance(channel: VaultTransferChannel, phase: VaultTransferPhase) -> (Fx, VaultTransfer) {
        let f = fx();
        let mut t = create_ok(&f, channel);
        if phase == VaultTransferPhase::Paired {
            return (f, t);
        }
        begin_ok(&mut t, &f, 110);
        if phase == VaultTransferPhase::Transferring {
            progress_ok(&mut t, &f, f.source, 40, 120);
            return (f, t);
        }
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        if channel == VaultTransferChannel::StoreAndForward {
            mark_stored_ok(&mut t, &f, 130);
            if phase == VaultTransferPhase::StoredOnRelay {
                return (f, t);
            }
            begin_receipt_ok(&mut t, &f, 140);
            if phase == VaultTransferPhase::Receiving {
                progress_ok(&mut t, &f, f.destination, 40, 150);
                return (f, t);
            }
            progress_ok(&mut t, &f, f.destination, TOTAL, 150);
        }
        confirm_ok(&mut t, &f, 160);
        if phase == VaultTransferPhase::ReceivedVerified {
            return (f, t);
        }
        initiate_ok(&mut t, &f, 161);
        if phase == VaultTransferPhase::PromotePending {
            return (f, t);
        }
        assert_eq!(phase, VaultTransferPhase::Completed);
        effectuate_ok(&mut t, &f, 161 + PROMOTE_WINDOW);
        complete_ok(&mut t, &f, 170);
        (f, t)
    }

    fn registry(f: &Fx) -> AccountDeviceRegistry {
        let mut registry = AccountDeviceRegistry::create(f.account, f.source, at(0));
        let operation = DeviceOperationId::new();
        let snapshot = DeviceRegistrySnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: f.source,
        };
        let pending_id =
            crate::ids::PendingDeviceEnrollmentId::from_uuid(f.destination.as_uuid()).unwrap();
        let pending_binding = crate::device_registry::PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [8; 32],
            digest_version: 1,
        };
        registry
            .begin_pending_device(
                &snapshot,
                crate::device_registry::VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.destination,
                    pending_binding,
                    at(10),
                    at(310),
                    presenter_session_binding(),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(10),
            )
            .unwrap();
        let approval =
            VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                f.account,
                operation,
                f.source,
                f.destination,
                pending_id,
                pending_binding,
                at(10),
                at(310),
                presenter_session_binding(),
            );
        registry
            .enroll_device(
                operation,
                f.destination,
                &snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: approval,
                    grant: mint_grant_in_session(
                        f.account,
                        SensitiveAction::AddDevice {
                            new_device: f.destination,
                        },
                        operation.as_uuid(),
                        ReauthenticationMethod::VaultPassword,
                        Some(f.source),
                        at(10),
                        at(310),
                        at(10),
                        presenter_session_binding(),
                    ),
                },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(10),
            )
            .unwrap();
        registry
    }

    fn registry_snapshot(
        f: &Fx,
        registry: &AccountDeviceRegistry,
        restriction: AccountRestriction,
    ) -> DeviceRegistrySnapshot {
        DeviceRegistrySnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            restriction,
            primary_device_id: registry.primary_device_id(),
        }
    }

    /// Ảnh chụp chuyển suy từ sổ thật như server: trust qua
    /// `trust_state`, con trỏ từ sổ.
    fn snap_from_registry(
        f: &Fx,
        registry: &AccountDeviceRegistry,
        actor: Option<DeviceId>,
        other: OtherActiveVaultTransfer,
    ) -> VaultTransferSnapshot {
        VaultTransferSnapshot::new(
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            registry.primary_device_id(),
            registry.trust_state(Some(f.source)),
            registry.trust_state(Some(f.destination)),
            actor,
            registry.trust_state(actor),
            other,
        )
    }

    fn revoke_in_registry(
        f: &Fx,
        registry: &mut AccountDeviceRegistry,
        target: DeviceId,
        now: i64,
    ) {
        let operation = DeviceOperationId::new();
        let actor = if target == f.source {
            f.destination
        } else {
            f.source
        };
        let grant = mint_grant_in_session(
            f.account,
            SensitiveAction::RevokeDevice {
                target_device: target,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(actor),
            at(now),
            at(now + 300),
            at(now),
            if actor == f.destination {
                destination_session_binding()
            } else {
                source_session_binding()
            },
        );
        let snapshot = registry_snapshot(f, registry, AccountRestriction::None);
        registry
            .revoke_device(
                operation,
                target,
                &snapshot,
                grant,
                if actor == f.destination {
                    destination_session_binding()
                } else {
                    source_session_binding()
                },
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(now),
            )
            .unwrap();
    }

    fn promote_ok(
        f: &Fx,
        registry: &mut AccountDeviceRegistry,
        completion: VaultTransferCompletion,
        now: i64,
    ) -> DeviceOperationId {
        let operation = DeviceOperationId::new();
        let snapshot = registry_snapshot(f, registry, AccountRestriction::None);
        let outcome = registry
            .promote_primary_internal(
                operation,
                f.destination,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(now),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        operation
    }

    /// Fixture composite domain: transfer `PromotePending`
    /// (khởi tạo promote 161, hiệu lực 166) + registry nguồn
    /// primary/đích phụ `Active` (generation 3).
    fn composite_ready() -> (Fx, VaultTransfer, AccountDeviceRegistry) {
        let (f, transfer) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::PromotePending,
        );
        let registry = registry(&f);
        (f, transfer, registry)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_domain_composite(
        f: &Fx,
        transfer: &mut VaultTransfer,
        registry: &mut AccountDeviceRegistry,
        effectuate_id: VaultTransferOperationId,
        promote_id: DeviceOperationId,
        complete_id: VaultTransferOperationId,
        transfer_snapshot: &VaultTransferSnapshot,
        registry_snapshot: &DeviceRegistrySnapshot,
        now: i64,
    ) -> Result<EffectuatePromoteCompleteOutcome, EffectuatePromoteCompleteError> {
        let _ = f;
        transfer.effectuate_promote_complete(
            registry,
            effectuate_id,
            promote_id,
            complete_id,
            transfer_snapshot,
            registry_snapshot,
            destination_session_binding(),
            at(now),
        )
    }

    #[test]
    fn composite_domain_success_generations_effects_token_not_in_outcome() {
        let (f, mut transfer, mut registry) = composite_ready();
        let transfer_generation = transfer.generation();
        let registry_generation = registry.generation();
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        let registry_snap = registry_snapshot(&f, &registry, AccountRestriction::None);
        let outcome = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            effectuate_id,
            promote_id,
            complete_id,
            &snap_destination(&f),
            &registry_snap,
            166,
        )
        .unwrap();
        // Effects ba pha tách riêng, đúng thứ tự/kind; outcome
        // không mang token (kiểu không có trường token).
        assert_eq!(
            outcome.effectuate_effects,
            vec![VaultTransferEffect::RecordAudit {
                kind: VaultTransferAuditKind::PromoteEffectuated,
            }]
        );
        assert_eq!(
            outcome.promote_effects,
            vec![
                DeviceRegistryEffect::RecordAudit {
                    kind: crate::device_registry::DeviceRegistryAuditKind::PrimaryTransferred {
                        path: PrimaryTransferPath::DirectTransfer,
                    },
                },
                DeviceRegistryEffect::RequireVaultWipeOnNextConnect {
                    device_id: f.source,
                },
                DeviceRegistryEffect::NotifyPrimaryTransferred {
                    from_device_id: f.source,
                    to_device_id: f.destination,
                },
            ]
        );
        assert_eq!(
            outcome.complete_effects,
            audit_notify(
                &f,
                VaultTransferAuditKind::Completed,
                VaultTransferNotificationKind::Completed,
            )
        );
        assert_eq!(transfer.generation(), transfer_generation + 2);
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        assert_eq!(transfer.last_operation().id, complete_id);
        assert_eq!(registry.generation(), registry_generation + 1);
        assert_eq!(registry.primary_device_id(), f.destination);
        assert_eq!(registry.last_operation().unwrap().id, promote_id);
        // Exact-retry composite cùng ba id: Err, không ack/heal,
        // trạng thái không đổi. (AlreadyApplied pha promote/
        // complete là nhánh phòng thủ bất khả thi dưới pairwise
        // id + thứ tự pha + tiền kiểm primary: pha effectuate
        // chối trước khi tới hai pha đó ở trạng thái nhất quán.)
        let retry = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            effectuate_id,
            promote_id,
            complete_id,
            &snap_destination(&f),
            &DeviceRegistrySnapshot {
                account_id: f.account,
                account_state: AccountState::Active,
                restriction: AccountRestriction::None,
                primary_device_id: f.source,
            },
            166,
        );
        assert!(retry.is_err());
        assert_eq!(transfer.generation(), transfer_generation + 2);
        assert_eq!(registry.generation(), registry_generation + 1);
    }

    #[test]
    fn composite_domain_actor_none_source_third_rejected_no_mutation() {
        for actor in [None, Some(DeviceId::new())] {
            let (f, mut transfer, mut registry) = composite_ready();
            let snapshot = snap(&f, actor);
            let registry_snap = registry_snapshot(&f, &registry, AccountRestriction::None);
            let generations = (transfer.generation(), registry.generation());
            let error = run_domain_composite(
                &f,
                &mut transfer,
                &mut registry,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                &snapshot,
                &registry_snap,
                166,
            )
            .unwrap_err();
            assert_eq!(error, EffectuatePromoteCompleteError::ActorNotDestination);
            assert_eq!((transfer.generation(), registry.generation()), generations);
            assert_eq!(transfer.promote_effectuated_at(), None);
        }
        // Actor máy nguồn tường minh.
        let (f, mut transfer, mut registry) = composite_ready();
        let registry_snap = registry_snapshot(&f, &registry, AccountRestriction::None);
        let error = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            &snap_source(&f),
            &registry_snap,
            166,
        )
        .unwrap_err();
        assert_eq!(error, EffectuatePromoteCompleteError::ActorNotDestination);
        assert_eq!(transfer.promote_effectuated_at(), None);
    }

    #[test]
    fn composite_domain_snapshot_mismatch_and_duplicate_ids_no_mutation() {
        // Id trùng từng cặp (kể cả chéo họ).
        for pair in 0..3 {
            let (f, mut transfer, mut registry) = composite_ready();
            let shared = uuid::Uuid::new_v4();
            // pair 0: effectuate=promote; 1: effectuate=complete;
            // 2: promote=complete.
            let effectuate_id = if pair == 2 {
                VaultTransferOperationId::new()
            } else {
                VaultTransferOperationId::from_uuid(shared).unwrap()
            };
            let promote_id = if pair == 1 {
                DeviceOperationId::new()
            } else {
                DeviceOperationId::from_uuid(shared).unwrap()
            };
            let complete_id = if pair == 0 {
                VaultTransferOperationId::new()
            } else {
                VaultTransferOperationId::from_uuid(shared).unwrap()
            };
            let generations = (transfer.generation(), registry.generation());
            let registry_snap = registry_snapshot(&f, &registry, AccountRestriction::None);
            let error = run_domain_composite(
                &f,
                &mut transfer,
                &mut registry,
                effectuate_id,
                promote_id,
                complete_id,
                &snap_destination(&f),
                &registry_snap,
                166,
            )
            .unwrap_err();
            assert_eq!(error, EffectuatePromoteCompleteError::InvalidOperationIds);
            assert_eq!((transfer.generation(), registry.generation()), generations);
        }
        // Snapshot lệch: primary ảnh chụp chuyển, primary ảnh
        // chụp registry, tài khoản ảnh chụp registry, hạn chế
        // chéo hai ảnh chụp.
        let (f, mut transfer, mut registry) = composite_ready();
        let generations = (transfer.generation(), registry.generation());
        let wrong_primary_transfer = VaultTransferSnapshot::new(
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            f.destination,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            DeviceTrustState::TrustedSecondary,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        for (transfer_snapshot, registry_snapshot) in [
            (
                wrong_primary_transfer,
                registry_snapshot(&f, &registry, AccountRestriction::None),
            ),
            (
                snap_destination(&f),
                DeviceRegistrySnapshot {
                    account_id: f.account,
                    account_state: AccountState::Active,
                    restriction: AccountRestriction::None,
                    primary_device_id: f.destination,
                },
            ),
            (
                snap_destination(&f),
                DeviceRegistrySnapshot {
                    account_id: f.other_account,
                    account_state: AccountState::Active,
                    restriction: AccountRestriction::None,
                    primary_device_id: f.source,
                },
            ),
            (
                snap_destination(&f),
                registry_snapshot(
                    &f,
                    &registry,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                ),
            ),
        ] {
            let error = run_domain_composite(
                &f,
                &mut transfer,
                &mut registry,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                &transfer_snapshot,
                &registry_snapshot,
                166,
            )
            .unwrap_err();
            assert_eq!(error, EffectuatePromoteCompleteError::SnapshotMismatch);
            assert_eq!((transfer.generation(), registry.generation()), generations);
            assert_eq!(transfer.promote_effectuated_at(), None);
        }
    }

    #[test]
    fn composite_domain_abort_each_phase_no_heal() {
        // Abort pha effectuate (trước hiệu lực): không mutate,
        // cùng ba id qua được tại mốc hiệu lực trên bản staged
        // chưa mutate này.
        let (f, mut transfer, mut registry) = composite_ready();
        let ids = (
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
        );
        let registry_snap = registry_snapshot(&f, &registry, AccountRestriction::None);
        let error = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            ids.0,
            ids.1,
            ids.2,
            &snap_destination(&f),
            &registry_snap,
            165,
        )
        .unwrap_err();
        assert_eq!(
            error,
            EffectuatePromoteCompleteError::Effectuate(VaultTransferError::PromoteWindowNotElapsed)
        );
        assert_eq!(transfer.promote_effectuated_at(), None);
        run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            ids.0,
            ids.1,
            ids.2,
            &snap_destination(&f),
            &registry_snap,
            166,
        )
        .unwrap();

        // Abort pha promote (đích đã thu hồi trong registry):
        // effectuate đã mutate bản staged, promote chối, gọi lại
        // composite cùng id là EffectuateAlreadyApplied, id mới
        // là InvalidPhase — không heal/ack, primary không đổi.
        let (f, mut transfer, mut registry) = composite_ready();
        revoke_in_registry(&f, &mut registry, f.destination, 100);
        let registry_snap = registry_snapshot(&f, &registry, AccountRestriction::None);
        let transfer_generation = transfer.generation();
        let error = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            ids.0,
            ids.1,
            ids.2,
            &snap_destination(&f),
            &registry_snap,
            166,
        )
        .unwrap_err();
        assert!(matches!(error, EffectuatePromoteCompleteError::Promote(_)));
        assert_eq!(transfer.generation(), transfer_generation + 1);
        assert_eq!(transfer.promote_effectuated_at(), Some(at(166)));
        assert_eq!(registry.primary_device_id(), f.source);
        let error = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            ids.0,
            ids.1,
            ids.2,
            &snap_destination(&f),
            &registry_snap,
            166,
        )
        .unwrap_err();
        assert_eq!(
            error,
            EffectuatePromoteCompleteError::EffectuateAlreadyApplied
        );
        let error = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            &snap_destination(&f),
            &registry_snap,
            166,
        )
        .unwrap_err();
        assert_eq!(
            error,
            EffectuatePromoteCompleteError::Effectuate(VaultTransferError::InvalidPhase)
        );
        assert_eq!(registry.primary_device_id(), f.source);

        // Abort pha complete (generation transfer tràn ở pha
        // complete sau effectuate+promote trên bản staged):
        // Err pha Complete, không heal khi gọi lại.
        let (f, transfer, mut registry) = composite_ready();
        let mut record = clone_record(&transfer.to_record());
        record.generation = u64::MAX - 1;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = u64::MAX - 2;
        last.fingerprint.resulting_generation = u64::MAX - 1;
        let expected = binding_of(&record);
        let mut transfer =
            VaultTransfer::rehydrate(record, &expected, VaultTransferPolicy::cto(), at(166))
                .unwrap();
        let registry_snap = registry_snapshot(&f, &registry, AccountRestriction::None);
        let error = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            ids.0,
            ids.1,
            ids.2,
            &snap_destination(&f),
            &registry_snap,
            166,
        )
        .unwrap_err();
        assert_eq!(
            error,
            EffectuatePromoteCompleteError::Complete(VaultTransferError::Overflow)
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(registry.primary_device_id(), f.destination);
        let error = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            &snap_destination(&f),
            &DeviceRegistrySnapshot {
                account_id: f.account,
                account_state: AccountState::Active,
                restriction: AccountRestriction::None,
                primary_device_id: f.source,
            },
            166,
        )
        .unwrap_err();
        // Exact: registry staged đã sang máy đích sau promote,
        // ảnh chụp trình lại primary = máy nguồn nên composite
        // chối SnapshotMismatch ở pre-check, trước effectuate.
        assert_eq!(error, EffectuatePromoteCompleteError::SnapshotMismatch);
    }

    #[test]
    fn composite_domain_partial_promoted_no_heal() {
        // Partial thủ công đã effectuate + đã promote (qua
        // singles nội bộ domain) nhưng chưa complete: composite
        // chối Err, không heal thành Completed.
        let (f, mut transfer, mut registry) = composite_ready();
        let completion = effectuate_ok(&mut transfer, &f, 166).1;
        promote_ok(&f, &mut registry, completion, 166);
        let generations = (transfer.generation(), registry.generation());
        let error = run_domain_composite(
            &f,
            &mut transfer,
            &mut registry,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            &snap_destination(&f),
            &DeviceRegistrySnapshot {
                account_id: f.account,
                account_state: AccountState::Active,
                restriction: AccountRestriction::None,
                primary_device_id: f.source,
            },
            166,
        )
        .unwrap_err();
        assert_eq!(error, EffectuatePromoteCompleteError::SnapshotMismatch);
        assert_eq!(transfer.phase(), VaultTransferPhase::PromotePending);
        assert_eq!((transfer.generation(), registry.generation()), generations);
        // Composite reject không heal/không phá: complete nội
        // bộ module (fn private) sau đó vẫn đưa tới Completed.
        complete_ok(&mut transfer, &f, 166);
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
    }

    fn clone_record(record: &VaultTransferRecord) -> VaultTransferRecord {
        VaultTransferRecord {
            account_id: record.account_id,
            transfer_id: record.transfer_id,
            source_device_id: record.source_device_id,
            destination_device_id: record.destination_device_id,
            channel: record.channel,
            phase: record.phase,
            relay_cleanup: record.relay_cleanup,
            vault_snapshot_id: record.vault_snapshot_id,
            total_bytes: record.total_bytes,
            declared_vault_ciphertext_bytes: record.declared_vault_ciphertext_bytes,
            manifest_digest: record.manifest_digest,
            sent_bytes: record.sent_bytes,
            received_bytes: record.received_bytes,
            relay_consent: record.relay_consent,
            cellular_allowed: record.cellular_allowed,
            method: record.method,
            pairing_ttl_secs: record.pairing_ttl_secs,
            relay_session_ttl_secs: record.relay_session_ttl_secs,
            store_forward_retention_secs: record.store_forward_retention_secs,
            received_verified_ttl_secs: record.received_verified_ttl_secs,
            promote_cancellation_window_secs: record.promote_cancellation_window_secs,
            created_at: record.created_at,
            pairing_deadline: record.pairing_deadline,
            relay_deadline: record.relay_deadline,
            legacy_upload_expiry: record.legacy_upload_expiry,
            stored_at: record.stored_at,
            retention_deadline: record.retention_deadline,
            received_verified_at: record.received_verified_at,
            received_deadline: record.received_deadline,
            promote_initiated_at: record.promote_initiated_at,
            promote_effective_at: record.promote_effective_at,
            promote_effectuated_at: record.promote_effectuated_at,
            generation: record.generation,
            last_event_at: record.last_event_at,
            last_operation: record.last_operation.as_ref().map(copy_last_operation),
        }
    }

    fn binding_of(record: &VaultTransferRecord) -> ExpectedVaultTransferBinding {
        ExpectedVaultTransferBinding {
            account_id: record.account_id,
            transfer_id: record.transfer_id,
            generation: record.generation,
            source_device_id: record.source_device_id,
            destination_device_id: record.destination_device_id,
            channel: record.channel,
            total_bytes: record.total_bytes,
            declared_vault_ciphertext_bytes: record.declared_vault_ciphertext_bytes,
            manifest_digest: record.manifest_digest,
            pairing_deadline: record.pairing_deadline,
            relay_deadline: record.relay_deadline,
            legacy_upload_expiry: record.legacy_upload_expiry,
            retention_deadline: record.retention_deadline,
            received_deadline: record.received_deadline,
            promote_effective_at: record.promote_effective_at,
        }
    }

    fn rehydrate_record(
        record: VaultTransferRecord,
        now: i64,
    ) -> Result<VaultTransfer, VaultTransferError> {
        let expected = binding_of(&record);
        VaultTransfer::rehydrate(record, &expected, policy(), at(now))
    }

    #[test]
    fn cto_relay02_legacy_expired_history_is_bound_and_cannot_resume() {
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Transferring,
        );
        let upload = t.upload_deadline().unwrap();
        let pairing = t.pairing_deadline();
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                pairing
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(upload.get() - 1)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            upload,
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::Expired);
        let mut old = t.to_record();
        let bound = binding_of(&old);
        old.last_event_at = pairing;
        old.last_operation.as_mut().unwrap().recorded_at = pairing;
        // New provenance cannot accept an impossible early expiry.
        assert_eq!(
            rehydrate_record(clone_record(&old), upload.get()).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        old.legacy_upload_expiry = true;
        assert_eq!(
            VaultTransfer::rehydrate(clone_record(&old), &bound, policy(), upload).err(),
            Some(VaultTransferError::SnapshotMismatch)
        );
        // Independent legacy storage provenance permits old terminal history,
        // never the resurrection of a session or claimed sent bytes.
        let mut restored = rehydrate_record(old, upload.get()).unwrap();
        assert_eq!(restored.phase(), VaultTransferPhase::Expired);
        assert!(
            restored
                .report_progress(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    TOTAL,
                    policy(),
                    upload
                )
                .is_err()
        );
        assert_eq!(
            restored.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(upload.get() + 1)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(restored.phase(), VaultTransferPhase::Expired);
    }

    #[test]
    fn cto_relay02_checked_limits_floor_and_maximum() {
        use crate::cto_policy::{
            RELAY_DECLARED_VAULT_MAX_BYTES, RELAY_STORE_FORWARD_CHUNK_BYTES,
            RELAY_STORE_FORWARD_READER_LEASE_SECS,
        };
        let mib = 1_048_576;
        let stored = VaultTransferChannel::StoreAndForward;
        let realtime = VaultTransferChannel::RealtimeRelay;
        assert_eq!(RELAY_STORE_FORWARD_CHUNK_BYTES, mib);
        assert_eq!(RELAY_STORE_FORWARD_READER_LEASE_SECS, 60);
        let threshold = 160 * mib;
        for cap in [threshold - 1, threshold, threshold + 1, threshold + 9] {
            assert_eq!(
                relay_wire_budget_from_cap(stored, cap),
                Some(cap + 16 * mib)
            );
        }
        assert_eq!(
            relay_wire_budget_from_cap(stored, threshold + 10),
            Some(threshold + 10 + 16 * mib + 1)
        );
        assert_eq!(
            relay_wire_budget_from_cap(realtime, threshold - 1),
            Some(threshold - 1 + (threshold - 1) / 10)
        );
        let max_cap = relay_package_cap_bytes(RELAY_DECLARED_VAULT_MAX_BYTES).unwrap();
        assert_eq!(max_cap, 5_653_921_792);
        assert_eq!(
            relay_wire_budget_from_cap(stored, max_cap),
            Some(6_219_313_971)
        );
        assert_eq!(store_forward_egress_budget(max_cap), Some(11_324_620_800));
        assert_eq!(store_forward_egress_budget(max_cap + 1), None);
        assert_eq!(store_forward_egress_budget(0), None);
        assert_eq!(store_forward_reader_lease(at(100), at(300)), Some(at(160)));
        assert_eq!(store_forward_reader_lease(at(100), at(159)), Some(at(159)));
        assert_eq!(store_forward_reader_lease(at(159), at(159)), None);
        assert_eq!(
            store_forward_reader_lease(at(i64::MAX - 1), at(i64::MAX)),
            Some(at(i64::MAX))
        );
        assert_eq!(store_forward_request_budget(5), Some(26));
        assert_eq!(store_forward_request_budget(0), None);
        assert_eq!(store_forward_request_budget(u64::MAX), None);
        assert_eq!(
            store_forward_upload_deadline(at(i64::MAX - 86_400)),
            Some(at(i64::MAX))
        );
        assert_eq!(store_forward_upload_deadline(at(i64::MAX - 86_399)), None);
    }

    #[test]
    fn cto_window_cap_matrix_pairing_grant_min_exact_retry_and_rehydrate() {
        // Ma trận trần bằng chứng CTO 900 qua entry thật create
        // (grant/ghép cặp dài 300): 899/900 qua, 901/0/-1/
        // i64::MAX InvalidPolicy; struct-literal và gán lại
        // trường pub đều bị chặn.
        let f = fx();
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        let pairing_window = |operation: VaultTransferOperationId, observed: i64, valid: i64| {
            VerifiedVaultPairingAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.source,
                f.destination,
                VaultTransferChannel::Local,
                f.vault_snapshot,
                TOTAL,
                TOTAL,
                MANIFEST_DIGEST,
                false,
                false,
                at(observed),
                at(valid),
                source_session_binding(),
            )
        };
        let create = |policy_value: VaultTransferPolicy,
                      pairing_assertion: VerifiedVaultPairingAssertion,
                      operation: VaultTransferOperationId,
                      now: i64| {
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.destination, at(100)),
                pairing_assertion,
                &snapshot,
                source_session_binding(),
                policy_value,
                at(now),
            )
            .map(|_| ())
        };
        for cap in [899, 900] {
            let operation = VaultTransferOperationId::new();
            assert!(
                create(
                    VaultTransferPolicy {
                        max_evidence_window_secs: cap,
                        ..policy()
                    },
                    pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                    operation,
                    100,
                )
                .is_ok(),
                "cap={cap}"
            );
        }
        let mut pub_policy = VaultTransferPolicy::cto();
        pub_policy.max_evidence_window_secs = 901;
        for policy_value in [
            VaultTransferPolicy {
                max_evidence_window_secs: 901,
                ..policy()
            },
            VaultTransferPolicy {
                max_evidence_window_secs: 0,
                ..policy()
            },
            VaultTransferPolicy {
                max_evidence_window_secs: -1,
                ..policy()
            },
            VaultTransferPolicy {
                max_evidence_window_secs: i64::MAX,
                ..policy()
            },
            pub_policy,
        ] {
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                create(
                    policy_value,
                    pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                    operation,
                    100,
                ),
                Err(VaultTransferError::InvalidPolicy)
            );
        }
        // Ghép cặp đúng 900 + grant đúng 300 qua ở chính sách 900
        // (grant theo min(900, 300)); ghép cặp 901 quá dài; chính
        // sách chặt hơn 200 chặn grant 300 (min phía chính sách).
        let cap_policy = VaultTransferPolicy {
            max_evidence_window_secs: 900,
            ..policy()
        };
        let operation = VaultTransferOperationId::new();
        assert!(
            create(
                cap_policy,
                pairing_window(operation, 100, 1000),
                operation,
                100,
            )
            .is_ok()
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            create(
                cap_policy,
                pairing_window(operation, 100, 1001),
                operation,
                100,
            ),
            Err(VaultTransferError::AssertionWindowTooLong)
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            create(
                VaultTransferPolicy {
                    max_evidence_window_secs: 200,
                    ..policy()
                },
                pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                operation,
                100,
            ),
            Err(VaultTransferError::GrantWindowTooLong)
        );
        // Biên now = valid-1/valid, observed > now, tràn
        // MIN..MAX không panic (ghép cặp; grant xét trước nên
        // grant tươi hợp lệ).
        let operation = VaultTransferOperationId::new();
        assert!(
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.destination, at(399)),
                pairing_window(operation, 100, 400),
                &snapshot,
                source_session_binding(),
                cap_policy,
                at(399),
            )
            .is_ok()
        );
        for (observed, valid, now, grant_now) in [(100, 400, 400, 400), (101, 400, 100, 100)] {
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                VaultTransfer::create(
                    f.transfer,
                    operation,
                    transfer_grant(&f, operation, f.destination, at(grant_now)),
                    pairing_window(operation, observed, valid),
                    &snapshot,
                    source_session_binding(),
                    cap_policy,
                    at(now),
                )
                .map(|_| ()),
                Err(VaultTransferError::AssertionOutsideValidityWindow)
            );
        }
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            create(
                cap_policy,
                pairing_window(operation, i64::MIN, i64::MAX),
                operation,
                100,
            ),
            Err(VaultTransferError::AssertionWindowTooLong)
        );
        // Thử lại exact: chính sách 901 InvalidPolicy không đổi
        // trạng thái, đúng trần 900 AlreadyApplied (grant 300 theo
        // min, ghép cặp 300).
        let (mut t, operation, _) = create_with_op(&f, VaultTransferChannel::Local);
        let retry_snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let generation = t.generation();
        let last_event = t.last_event_at();
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing(&f, operation, VaultTransferChannel::Local, at(110)),
                &retry_snapshot,
                source_session_binding(),
                VaultTransferPolicy {
                    max_evidence_window_secs: 901,
                    ..policy()
                },
                at(110),
            ),
            Err(VaultTransferError::InvalidPolicy)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(t.last_event_at(), last_event);
        // Chính sách chặt hơn (200 < grant/ghép cặp 300) ở thử lại
        // exact: lỗi cửa sổ grant trước AlreadyApplied.
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing(&f, operation, VaultTransferChannel::Local, at(110)),
                &retry_snapshot,
                source_session_binding(),
                VaultTransferPolicy {
                    max_evidence_window_secs: 200,
                    ..policy()
                },
                at(110),
            ),
            Err(VaultTransferError::GrantWindowTooLong)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing(&f, operation, VaultTransferChannel::Local, at(110)),
                &retry_snapshot,
                source_session_binding(),
                cap_policy,
                at(110),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(t.last_event_at(), last_event);
        // Rehydrate: chính sách 901 InvalidPolicy ở đầu, thắng cả
        // hàng rào lệch.
        let record = t.to_record();
        let mut expected = binding_of(&record);
        expected.generation += 1;
        assert_eq!(
            VaultTransfer::rehydrate(
                record,
                &expected,
                VaultTransferPolicy {
                    max_evidence_window_secs: 901,
                    ..policy()
                },
                at(110),
            )
            .map(|_| ()),
            Err(VaultTransferError::InvalidPolicy)
        );
    }

    /// QA bổ sung: mutation không phải create/retry (`observe_time`)
    /// cũng chặn trần bằng chứng 901/0/`i64::MIN`/`i64::MAX`
    /// `InvalidPolicy` không mutate; đúng trần 900 qua.
    #[test]
    fn qa_observe_time_evidence_cap_matrix_no_mutate() {
        let f = fx();
        for cap in [901, 0, -1, i64::MIN, i64::MAX] {
            let mut transfer = create_ok(&f, VaultTransferChannel::Local);
            let generation = transfer.generation();
            assert_eq!(
                transfer.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    VaultTransferPolicy {
                        max_evidence_window_secs: cap,
                        ..policy()
                    },
                    at(110),
                ),
                Err(VaultTransferError::InvalidPolicy),
                "cap={cap}"
            );
            assert_eq!(transfer.generation(), generation);
            assert_eq!(transfer.last_event_at(), at(100));
        }
        let mut transfer = create_ok(&f, VaultTransferChannel::Local);
        assert!(
            transfer
                .observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    VaultTransferPolicy {
                        max_evidence_window_secs: 900,
                        ..policy()
                    },
                    at(110),
                )
                .is_ok()
        );
    }

    #[test]
    fn create_local_success_effects_state_fingerprint() {
        let f = fx();
        let (t, operation, effects) = create_with_op(&f, VaultTransferChannel::Local);
        assert_eq!(
            effects,
            audit_notify(
                &f,
                VaultTransferAuditKind::Initiated {
                    channel: VaultTransferChannel::Local,
                },
                VaultTransferNotificationKind::Initiated,
            )
        );
        assert_eq!(t.phase(), VaultTransferPhase::Paired);
        assert_eq!(t.generation(), 1);
        assert_eq!(t.channel(), VaultTransferChannel::Local);
        assert_eq!(t.account_id(), f.account);
        assert_eq!(t.transfer_id(), f.transfer);
        assert_eq!(t.source_device_id(), f.source);
        assert_eq!(t.destination_device_id(), f.destination);
        assert_eq!(t.vault_snapshot_id(), f.vault_snapshot);
        assert_eq!(t.total_bytes(), TOTAL);
        assert_eq!(t.sent_bytes(), 0);
        assert_eq!(t.received_bytes(), 0);
        assert!(!t.relay_consent());
        assert!(!t.cellular_allowed());
        assert_eq!(t.method(), ReauthenticationMethod::VaultPassword);
        assert_eq!(t.created_at(), at(100));
        assert_eq!(t.pairing_deadline(), at(100 + TTL));
        assert_eq!(t.stored_at(), None);
        assert_eq!(t.retention_deadline(), None);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
        assert!(t.is_active());
        assert_eq!(t.closure_state(), ActiveVaultTransferState::Active);
        let last = t.last_operation();
        assert_eq!(last.id, operation);
        assert_eq!(last.recorded_at, at(100));
        assert_eq!(
            last.fingerprint.kind,
            VaultTransferFingerprintKind::Create {
                channel: VaultTransferChannel::Local,
                source_device_id: f.source,
                destination_device_id: f.destination,
                vault_snapshot_id: f.vault_snapshot,
                total_bytes: TOTAL,
                declared_vault_ciphertext_bytes: TOTAL,
                manifest_digest: MANIFEST_DIGEST,
                relay_consent: false,
                cellular_allowed: false,
                method: ReauthenticationMethod::VaultPassword,
                actor_device_id: f.source,
                pairing_ttl_secs: TTL,
                relay_session_ttl_secs: TTL,
                store_forward_retention_secs: RETENTION,
                received_verified_ttl_secs: RECEIVED_TTL,
                promote_cancellation_window_secs: PROMOTE_WINDOW,
            }
        );
        assert_eq!(last.fingerprint.base_generation, 0);
        assert_eq!(last.fingerprint.resulting_generation, 1);
    }

    #[test]
    fn cto_policy_bounds_session_and_retention_plus_minus_one_extremes() {
        let f = fx();
        for (session_ttl, retention, ok) in [
            (899_i64, 604_800_i64, true),
            (900, 604_800, true),
            (901, 604_800, false),
            (i64::MAX, 604_800, false),
            (900, 604_799, true),
            (900, 604_801, false),
            (900, i64::MAX, false),
        ] {
            let mut transfer = create_ok(&f, VaultTransferChannel::Local);
            let result = transfer.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                VaultTransferPolicy {
                    pairing_ttl_secs: session_ttl,
                    relay_session_ttl_secs: session_ttl,
                    store_forward_retention_secs: retention,
                    ..policy()
                },
                at(110),
            );
            assert_eq!(
                result.is_ok(),
                ok,
                "session={session_ttl} retention={retention}"
            );
            if !ok {
                assert_eq!(result, Err(VaultTransferError::InvalidPolicy));
            }
        }
    }

    /// QA độc lập: biên -1/=/+1 của hạn governing từng pha/kênh
    /// (ghép cặp, relay, retention), `ReceivedVerified` không hết
    /// hạn đồng hồ, exact-retry qua hạn governing và tràn hai
    /// deadline lúc khởi tạo.
    #[test]
    fn qa_governing_deadline_phase_channel_boundaries_and_exact_retry() {
        let cto = VaultTransferPolicy::cto();
        let f = fx();
        // Paired mọi kênh: observe tại pairing-1 là NoChange
        // (không tiêu hao), tại pairing là Expired, chưa gửi nên
        // cleanup NotRequired kể cả kênh relay.
        for channel in [
            VaultTransferChannel::Local,
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let (mut t, _) = qa_create(
                &f,
                channel,
                TOTAL,
                channel.is_relay(),
                false,
                ReauthenticationMethod::VaultPassword,
                cto,
                100,
            );
            assert_eq!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    cto,
                    at(999),
                ),
                Ok(VaultTransferOutcome::NoChange),
                "channel {channel:?} paired observe at pairing-1"
            );
            assert_eq!(t.phase(), VaultTransferPhase::Paired);
            assert!(matches!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    cto,
                    at(1_000),
                )
                .unwrap(),
                VaultTransferOutcome::Applied { .. }
            ));
            assert_eq!(t.phase(), VaultTransferPhase::Expired);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
            assert!(rehydrate_record(t.to_record(), 1_000).is_ok());
        }
        // Transferring StoreAndForward theo hạn ghép cặp (không
        // relay): progress tại pairing-1 được, tại pairing bị
        // chối, observe tại pairing Expired + cleanup Pending vì
        // đã gửi byte.
        let (mut sf_transferring, _) = qa_create(
            &f,
            VaultTransferChannel::StoreAndForward,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        sf_transferring
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        assert_eq!(sf_transferring.upload_deadline(), Some(at(86_500)));
        assert_eq!(
            sf_transferring.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(1_000)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        sf_transferring
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL / 2,
                cto,
                at(86_499),
            )
            .unwrap();
        assert_eq!(
            sf_transferring.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(86_500),
            ),
            Err(VaultTransferError::SessionExpired)
        );
        assert_eq!(
            sf_transferring.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(86_501)
            ),
            Err(VaultTransferError::SessionExpired)
        );
        assert_eq!(
            sf_transferring.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(86_498)
            ),
            Err(VaultTransferError::ClockRollback)
        );
        sf_transferring
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(86_500),
            )
            .unwrap();
        assert_eq!(sf_transferring.phase(), VaultTransferPhase::Expired);
        assert_eq!(
            sf_transferring.relay_cleanup_state(),
            RelayCleanupState::Pending
        );
        // mark_stored tại upload-1 được, retention neo mốc lưu.
        let (mut sf_stored_late, _) = qa_create(
            &f,
            VaultTransferChannel::StoreAndForward,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        sf_stored_late
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        sf_stored_late
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(120),
            )
            .unwrap();
        let stored_op = VaultTransferOperationId::new();
        sf_stored_late
            .mark_stored(
                stored_op,
                stored_assertion(&f, stored_op, 86_499),
                &snap_source(&f),
                source_session_binding(),
                cto,
                at(86_499),
            )
            .unwrap();
        assert_eq!(
            sf_stored_late.retention_deadline(),
            Some(at(86_499 + 604_800))
        );

        // StoredOnRelay/Receiving theo retention (lưu tại 130,
        // hạn 604_930): begin_receipt/confirm tại hạn-1 được, tại
        // hạn và hạn+1 RetentionExpired, observe tại hạn-1
        // NoChange và tại hạn Expired + cleanup Pending.
        let stored_sf = |f: &Fx| {
            let (mut t, _) = qa_create(
                f,
                VaultTransferChannel::StoreAndForward,
                TOTAL,
                true,
                false,
                ReauthenticationMethod::VaultPassword,
                cto,
                100,
            );
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(f),
                cto,
                at(110),
            )
            .unwrap();
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(f),
                TOTAL,
                cto,
                at(120),
            )
            .unwrap();
            let op = VaultTransferOperationId::new();
            t.mark_stored(
                op,
                stored_assertion(f, op, 130),
                &snap_source(f),
                source_session_binding(),
                cto,
                at(130),
            )
            .unwrap();
            assert_eq!(t.retention_deadline(), Some(at(604_930)));
            t
        };
        let mut receipt_boundary = stored_sf(&f);
        receipt_boundary
            .begin_receipt(
                VaultTransferOperationId::new(),
                &snap_destination(&f),
                cto,
                at(604_929),
            )
            .unwrap();
        assert_eq!(receipt_boundary.phase(), VaultTransferPhase::Receiving);
        let mut stored_expired = stored_sf(&f);
        for now in [604_930_i64, 604_931] {
            assert_eq!(
                stored_expired.begin_receipt(
                    VaultTransferOperationId::new(),
                    &snap_destination(&f),
                    cto,
                    at(now),
                ),
                Err(VaultTransferError::RetentionExpired),
                "begin_receipt at {now}"
            );
        }
        assert_eq!(
            stored_expired.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(604_929),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        stored_expired
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(604_930),
            )
            .unwrap();
        assert_eq!(stored_expired.phase(), VaultTransferPhase::Expired);
        assert_eq!(
            stored_expired.relay_cleanup_state(),
            RelayCleanupState::Pending
        );
        // Rehydrate: Expired lưu tạm sửa mốc sự kiện xuống
        // retention-1 là bản ghi hỏng, bản gốc dựng lại được.
        let expired_record = stored_expired.to_record();
        assert!(rehydrate_record(clone_record(&expired_record), 604_930).is_ok());
        let mut early_expired = clone_record(&expired_record);
        early_expired.last_event_at = at(604_929);
        early_expired.last_operation.as_mut().unwrap().recorded_at = at(604_929);
        assert_eq!(
            rehydrate_record(early_expired, 604_930).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Rehydrate: relay đã begin nhưng chưa gửi byte
        // (generation 3) mà Expired tại hạn ghép cặp là bất khả
        // thi — governing của Transferring là hạn relay; hết hạn
        // ở Paired (generation 2, ma trận trên) mới theo ghép cặp.
        let (mut relay_unsent, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        relay_unsent
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        relay_unsent
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(86_500),
            )
            .unwrap();
        assert_eq!(relay_unsent.generation(), 3);
        let relay_expired_record = relay_unsent.to_record();
        assert!(rehydrate_record(clone_record(&relay_expired_record), 86_500).is_ok());
        let mut early_relay_expired = clone_record(&relay_expired_record);
        early_relay_expired.last_event_at = at(1_000);
        early_relay_expired
            .last_operation
            .as_mut()
            .unwrap()
            .recorded_at = at(1_000);
        assert_eq!(
            rehydrate_record(early_relay_expired, 86_500).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        let receiving_sf = |f: &Fx| {
            let mut t = stored_sf(f);
            t.begin_receipt(
                VaultTransferOperationId::new(),
                &snap_destination(f),
                cto,
                at(200),
            )
            .unwrap();
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_destination(f),
                TOTAL,
                cto,
                at(210),
            )
            .unwrap();
            t
        };
        let mut confirm_boundary = receiving_sf(&f);
        let confirm_op = VaultTransferOperationId::new();
        assert!(matches!(
            confirm_boundary
                .confirm_receipt(
                    confirm_op,
                    receipt_assertion(&f, confirm_op, 604_929),
                    &snap_destination(&f),
                    destination_session_binding(),
                    cto,
                    at(604_929),
                )
                .unwrap(),
            VaultTransferOutcome::ReceiptVerified { .. }
        ));
        let mut receiving_expired = receiving_sf(&f);
        assert_eq!(
            receiving_expired.report_progress(
                VaultTransferOperationId::new(),
                &snap_destination(&f),
                TOTAL,
                cto,
                at(604_930),
            ),
            Err(VaultTransferError::RetentionExpired)
        );
        let confirm_op = VaultTransferOperationId::new();
        assert_eq!(
            receiving_expired
                .confirm_receipt(
                    confirm_op,
                    receipt_assertion(&f, confirm_op, 604_930),
                    &snap_destination(&f),
                    destination_session_binding(),
                    cto,
                    at(604_930),
                )
                .map(|_| ()),
            Err(VaultTransferError::RetentionExpired)
        );
        receiving_expired
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(604_930),
            )
            .unwrap();
        assert_eq!(receiving_expired.phase(), VaultTransferPhase::Expired);

        // ReceivedVerified hết hạn theo TTL đã áp (CTO 7 ngày):
        // trước hạn nhận observe NoChange, tại hạn Expired kèm
        // xóa bản đích; rehydrate tại mốc xa vẫn được (mốc
        // confirm trước hạn governing).
        let (mut local_verified, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            TOTAL,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        local_verified
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        local_verified
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(120),
            )
            .unwrap();
        let confirm_op = VaultTransferOperationId::new();
        local_verified
            .confirm_receipt(
                confirm_op,
                receipt_assertion(&f, confirm_op, 999),
                &snap_destination(&f),
                destination_session_binding(),
                cto,
                at(999),
            )
            .unwrap();
        assert_eq!(local_verified.received_deadline(), Some(at(999 + 604_800)));
        assert!(rehydrate_record(local_verified.to_record(), 10_000_000).is_ok());
        // Exact-retry confirm tại/sau hạn ghép cặp: AlreadyApplied,
        // không đổi generation.
        let generation = local_verified.generation();
        assert!(matches!(
            local_verified
                .confirm_receipt(
                    confirm_op,
                    receipt_assertion(&f, confirm_op, 1_000),
                    &snap_destination(&f),
                    destination_session_binding(),
                    cto,
                    at(1_000),
                )
                .unwrap(),
            VaultTransferOutcome::AlreadyApplied
        ));
        assert_eq!(local_verified.generation(), generation);
        assert_eq!(
            local_verified.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(999 + 604_800 - 1),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(local_verified.phase(), VaultTransferPhase::ReceivedVerified);
        let outcome = local_verified
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(999 + 604_800),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    false,
                    true,
                ),
            }
        );
        assert_eq!(local_verified.phase(), VaultTransferPhase::Expired);

        // Relay TTL bằng đúng pairing TTL: relay_deadline trùng
        // pairing_deadline và governing Transferring tại mốc đó.
        let equal_ttl = VaultTransferPolicy {
            relay_session_ttl_secs: 900,
            ..cto
        };
        let (mut equal, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            equal_ttl,
            100,
        );
        assert_eq!(equal.pairing_deadline(), at(1_000));
        assert_eq!(equal.relay_deadline(), Some(at(1_000)));
        equal
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                equal_ttl,
                at(110),
            )
            .unwrap();
        equal
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL / 2,
                equal_ttl,
                at(999),
            )
            .unwrap();
        assert_eq!(
            equal.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                equal_ttl,
                at(1_000),
            ),
            Err(VaultTransferError::SessionExpired)
        );

        // Exact-retry qua hạn governing không bị hạn chặn lại:
        // begin/progress/mark_stored/begin_receipt trình lại đúng
        // định danh tại hạn đều AlreadyApplied, generation giữ nguyên.
        let (mut begin_retry, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        let begin_op = VaultTransferOperationId::new();
        begin_retry
            .begin_transfer(begin_op, &snap_source(&f), cto, at(999))
            .unwrap();
        assert_eq!(
            begin_retry.begin_transfer(begin_op, &snap_source(&f), cto, at(1_000)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(begin_retry.generation(), 2);
        let progress_op = VaultTransferOperationId::new();
        begin_retry
            .report_progress(progress_op, &snap_source(&f), TOTAL, cto, at(999))
            .unwrap();
        assert_eq!(
            begin_retry.report_progress(progress_op, &snap_source(&f), TOTAL, cto, at(86_500)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        let mut stored_retry = stored_sf(&f);
        let receipt_op = VaultTransferOperationId::new();
        stored_retry
            .begin_receipt(receipt_op, &snap_destination(&f), cto, at(604_929))
            .unwrap();
        assert_eq!(
            stored_retry.begin_receipt(receipt_op, &snap_destination(&f), cto, at(604_930)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );

        // Tràn deadline lúc khởi tạo: pairing vừa biểu diễn được
        // nhưng relay tràn thì Overflow; relay deadline đúng
        // i64::MAX thì được; pairing tràn thì Overflow mọi kênh.
        let create_at = |channel: VaultTransferChannel, now: i64| {
            let operation = VaultTransferOperationId::new();
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.source),
                OtherActiveVaultTransfer::None,
            );
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.destination, at(now)),
                VerifiedVaultPairingAssertion::from_server_verification_with_session(
                    f.account,
                    f.transfer,
                    operation,
                    f.source,
                    f.destination,
                    channel,
                    f.vault_snapshot,
                    TOTAL,
                    TOTAL,
                    MANIFEST_DIGEST,
                    channel.is_relay(),
                    false,
                    at(now),
                    at(now + 300),
                    source_session_binding(),
                ),
                &snapshot,
                source_session_binding(),
                cto,
                at(now),
            )
            .map(|outcome| outcome.transfer)
        };
        let local_max = create_at(VaultTransferChannel::Local, i64::MAX - 1_000).unwrap();
        assert_eq!(local_max.pairing_deadline(), at(i64::MAX - 100));
        assert_eq!(local_max.relay_deadline(), None);
        assert_eq!(
            create_at(VaultTransferChannel::RealtimeRelay, i64::MAX - 1_000).map(|_| ()),
            Err(VaultTransferError::Overflow)
        );
        let relay_max = create_at(VaultTransferChannel::RealtimeRelay, i64::MAX - 86_400).unwrap();
        assert_eq!(relay_max.relay_deadline(), Some(at(i64::MAX)));
        assert_eq!(
            create_at(VaultTransferChannel::Local, i64::MAX - 899).map(|_| ()),
            Err(VaultTransferError::Overflow)
        );
        assert_eq!(
            create_at(VaultTransferChannel::StoreAndForward, i64::MAX - 899).map(|_| ()),
            Err(VaultTransferError::Overflow)
        );
    }

    #[test]
    fn split_pairing_relay_ttl_governing_deadlines_and_rehydrate() {
        let cto = VaultTransferPolicy::cto();
        assert_eq!(cto.max_evidence_window_secs, 900);
        assert_eq!(cto.pairing_ttl_secs, 900);
        assert_eq!(cto.relay_session_ttl_secs, 86_400);
        assert_eq!(cto.store_forward_retention_secs, 604_800);
        let f = fx();
        // Begin mọi kênh: pairing-1 được, tại pairing bị chối kể
        // cả RealtimeRelay; relay_deadline Some đúng kênh relay,
        // neo created_at (100 + 86_400).
        for channel in [
            VaultTransferChannel::Local,
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let consent = channel.is_relay();
            let (mut t, _) = qa_create(
                &f,
                channel,
                TOTAL,
                consent,
                false,
                ReauthenticationMethod::VaultPassword,
                cto,
                100,
            );
            assert_eq!(t.pairing_deadline(), at(1_000));
            assert_eq!(
                t.relay_deadline(),
                if channel == VaultTransferChannel::RealtimeRelay {
                    Some(at(86_500))
                } else {
                    None
                }
            );
            assert_eq!(
                t.begin_transfer(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    cto,
                    at(999),
                ),
                Ok(VaultTransferOutcome::Applied { effects: vec![] })
            );
            let (mut late, _) = qa_create(
                &f,
                channel,
                TOTAL,
                consent,
                false,
                ReauthenticationMethod::VaultPassword,
                cto,
                100,
            );
            assert_eq!(
                late.begin_transfer(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    cto,
                    at(1_000),
                ),
                Err(VaultTransferError::SessionExpired)
            );
        }

        // RealtimeRelay Transferring: progress + confirm sau
        // pairing tới relay-1 được; tại relay SessionExpired;
        // observe tại relay Expired + cleanup Pending khi đã gửi.
        let (mut realtime, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        realtime
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        realtime
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(5_000),
            )
            .unwrap();
        let confirm_op = VaultTransferOperationId::new();
        assert!(matches!(
            realtime
                .confirm_receipt(
                    confirm_op,
                    receipt_assertion(&f, confirm_op, 86_499),
                    &snap_destination(&f),
                    destination_session_binding(),
                    cto,
                    at(86_499),
                )
                .unwrap(),
            VaultTransferOutcome::ReceiptVerified { .. }
        ));
        let (mut realtime_late, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        realtime_late
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        realtime_late
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(5_000),
            )
            .unwrap();
        assert_eq!(
            realtime_late.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(86_500),
            ),
            Err(VaultTransferError::SessionExpired)
        );
        let outcome = realtime_late
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(86_500),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(realtime_late.phase(), VaultTransferPhase::Expired);
        assert_eq!(
            realtime_late.relay_cleanup_state(),
            RelayCleanupState::Pending
        );
        // Expired realtime đã gửi: sửa mốc sự kiện cuối xuống trước
        // relay là bản ghi hỏng; bản gốc dựng lại được.
        let expired_record = realtime_late.to_record();
        assert!(rehydrate_record(clone_record(&expired_record), 86_500).is_ok());
        let mut early_expired = clone_record(&expired_record);
        early_expired.last_event_at = at(5_000);
        early_expired.last_operation.as_mut().unwrap().recorded_at = at(5_000);
        assert_eq!(
            rehydrate_record(early_expired, 86_500).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Expired realtime ở Paired chưa gửi tại pairing
        // (generation 2): chấp nhận theo hạn ghép cặp.
        let (mut realtime_unsent, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        realtime_unsent
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(1_000),
            )
            .unwrap();
        assert_eq!(realtime_unsent.phase(), VaultTransferPhase::Expired);
        assert!(rehydrate_record(realtime_unsent.to_record(), 1_000).is_ok());
        // Transferring relay chưa gửi byte: governing là hạn relay,
        // không phải hạn ghép cặp — observe tại pairing là
        // NoChange, tại relay mới Expired, chưa gửi nên cleanup
        // NotRequired và bản ghi dựng lại được.
        let (mut realtime_transferring_unsent, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        realtime_transferring_unsent
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        assert_eq!(
            realtime_transferring_unsent.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(1_000),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(
            realtime_transferring_unsent.phase(),
            VaultTransferPhase::Transferring
        );
        realtime_transferring_unsent
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(86_500),
            )
            .unwrap();
        assert_eq!(
            realtime_transferring_unsent.phase(),
            VaultTransferPhase::Expired
        );
        assert_eq!(
            realtime_transferring_unsent.relay_cleanup_state(),
            RelayCleanupState::NotRequired
        );
        assert!(rehydrate_record(realtime_transferring_unsent.to_record(), 86_500).is_ok());

        // Local Transferring không hưởng relay: sau pairing mọi
        // thao tác phiên bị chối, observe hết hạn tại pairing.
        let (mut local, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            TOTAL,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        local
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        local
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(120),
            )
            .unwrap();
        assert_eq!(
            local.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(1_000),
            ),
            Err(VaultTransferError::SessionExpired)
        );
        let confirm_op = VaultTransferOperationId::new();
        assert_eq!(
            local
                .confirm_receipt(
                    confirm_op,
                    receipt_assertion(&f, confirm_op, 1_000),
                    &snap_destination(&f),
                    destination_session_binding(),
                    cto,
                    at(1_000),
                )
                .map(|_| ()),
            Err(VaultTransferError::SessionExpired)
        );
        local
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(1_000),
            )
            .unwrap();
        assert_eq!(local.phase(), VaultTransferPhase::Expired);

        // StoreAndForward: mark_stored tại/sau hạn upload bị chối;
        // lưu trước pairing thì retention governing qua cả mốc
        // relay (nhận + confirm sau 86_500 vẫn được).
        let (mut sf_late, _) = qa_create(
            &f,
            VaultTransferChannel::StoreAndForward,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        sf_late
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        sf_late
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(120),
            )
            .unwrap();
        let stored_op = VaultTransferOperationId::new();
        assert_eq!(
            sf_late
                .mark_stored(
                    stored_op,
                    stored_assertion(&f, stored_op, 86_500),
                    &snap_source(&f),
                    source_session_binding(),
                    cto,
                    at(86_500),
                )
                .map(|_| ()),
            Err(VaultTransferError::SessionExpired)
        );
        let (mut sf, _) = qa_create(
            &f,
            VaultTransferChannel::StoreAndForward,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        sf.begin_transfer(
            VaultTransferOperationId::new(),
            &snap_source(&f),
            cto,
            at(110),
        )
        .unwrap();
        sf.report_progress(
            VaultTransferOperationId::new(),
            &snap_source(&f),
            TOTAL,
            cto,
            at(120),
        )
        .unwrap();
        let stored_op = VaultTransferOperationId::new();
        sf.mark_stored(
            stored_op,
            stored_assertion(&f, stored_op, 130),
            &snap_source(&f),
            source_session_binding(),
            cto,
            at(130),
        )
        .unwrap();
        assert_eq!(sf.retention_deadline(), Some(at(130 + 604_800)));
        sf.begin_receipt(
            VaultTransferOperationId::new(),
            &snap_destination(&f),
            cto,
            at(90_000),
        )
        .unwrap();
        sf.report_progress(
            VaultTransferOperationId::new(),
            &snap_destination(&f),
            TOTAL,
            cto,
            at(90_010),
        )
        .unwrap();
        let confirm_op = VaultTransferOperationId::new();
        assert!(matches!(
            sf.confirm_receipt(
                confirm_op,
                receipt_assertion(&f, confirm_op, 90_020),
                &snap_destination(&f),
                destination_session_binding(),
                cto,
                at(90_020),
            )
            .unwrap(),
            VaultTransferOutcome::ReceiptVerified { .. }
        ));

        // Chính sách từng trục invalid: pairing 901, relay 86_401,
        // relay < pairing, 0/âm từng trường.
        let mut policy_case = create_ok(&f, VaultTransferChannel::Local);
        for bad_policy in [
            VaultTransferPolicy {
                pairing_ttl_secs: 901,
                ..cto
            },
            VaultTransferPolicy {
                relay_session_ttl_secs: 86_401,
                ..cto
            },
            VaultTransferPolicy {
                relay_session_ttl_secs: 899,
                ..cto
            },
            VaultTransferPolicy {
                pairing_ttl_secs: 0,
                ..cto
            },
            VaultTransferPolicy {
                relay_session_ttl_secs: 0,
                ..cto
            },
            VaultTransferPolicy {
                pairing_ttl_secs: -1,
                ..cto
            },
            VaultTransferPolicy {
                relay_session_ttl_secs: -1,
                ..cto
            },
        ] {
            assert_eq!(
                policy_case.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    bad_policy,
                    at(110),
                ),
                Err(VaultTransferError::InvalidPolicy)
            );
        }

        // Rehydrate fail-closed: sửa từng deadline, Some/None lệch
        // kênh, TTL vượt trần/relay<pairing (deadline + fingerprint
        // sửa nhất quán vẫn hỏng).
        let (mut realtime_record_case, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        realtime_record_case
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        let realtime_base = realtime_record_case.to_record();
        assert!(rehydrate_record(clone_record(&realtime_base), 200).is_ok());
        let mut corrupt: Vec<VaultTransferRecord> = Vec::new();
        let mut push = |mutate: &dyn Fn(&mut VaultTransferRecord)| {
            let mut record = clone_record(&realtime_base);
            mutate(&mut record);
            corrupt.push(record);
        };
        push(&|r| r.pairing_deadline = at(r.pairing_deadline.get() + 1));
        push(&|r| r.relay_deadline = Some(at(r.relay_deadline.unwrap().get() + 1)));
        push(&|r| r.relay_deadline = None);
        push(&|r| {
            r.pairing_ttl_secs = 901;
            r.pairing_deadline = at(100 + 901);
        });
        push(&|r| {
            r.relay_session_ttl_secs = 86_401;
            r.relay_deadline = Some(at(100 + 86_401));
        });
        push(&|r| {
            r.relay_session_ttl_secs = 899;
            r.relay_deadline = Some(at(100 + 899));
        });
        for record in corrupt {
            assert_eq!(
                rehydrate_record(record, 200).err(),
                Some(VaultTransferError::InvalidRecord)
            );
        }
        let (local_case, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            TOTAL,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        let mut local_some = local_case.to_record();
        local_some.relay_deadline = Some(at(86_500));
        assert_eq!(
            rehydrate_record(local_some, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );

        // Exact-retry: chính sách hiện hành đổi cả hai TTL vẫn
        // AlreadyApplied theo giá trị đã áp; chính sách invalid bị
        // chối trước.
        let (mut retry_case, operation) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        let retry_snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            retry_case.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing(&f, operation, VaultTransferChannel::RealtimeRelay, at(110)),
                &retry_snapshot,
                source_session_binding(),
                VaultTransferPolicy {
                    pairing_ttl_secs: 800,
                    relay_session_ttl_secs: 80_000,
                    ..cto
                },
                at(110),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            retry_case.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing(&f, operation, VaultTransferChannel::RealtimeRelay, at(110)),
                &retry_snapshot,
                source_session_binding(),
                VaultTransferPolicy {
                    relay_session_ttl_secs: 899,
                    ..cto
                },
                at(110),
            ),
            Err(VaultTransferError::InvalidPolicy)
        );
    }

    /// Security PoC (dữ liệu giả): bản ghi Local/StoreAndForward
    /// đang truyền bị sửa kênh thành RealtimeRelay (+ consent +
    /// relay_deadline/TTL nhất quán) không được hưởng hạn relay;
    /// relay_deadline bị kéo dài nhất quán TTL cũng vậy — hàng rào
    /// kỳ vọng độc lập (kênh + hai deadline của hàng gốc) phải
    /// chặn. Expired giả trước hạn governing và BeginTransfer ghi
    /// tại/sau hạn ghép cặp là bản ghi hỏng.
    #[test]
    fn security_poc_channel_swap_and_relay_deadline_extension_rejected() {
        let cto = VaultTransferPolicy::cto();
        let f = fx();
        for channel in [
            VaultTransferChannel::Local,
            VaultTransferChannel::StoreAndForward,
        ] {
            let (mut transfer, _) = qa_create(
                &f,
                channel,
                TOTAL,
                channel.is_relay(),
                false,
                ReauthenticationMethod::VaultPassword,
                cto,
                100,
            );
            transfer
                .begin_transfer(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    cto,
                    at(110),
                )
                .unwrap();
            transfer
                .report_progress(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    TOTAL,
                    cto,
                    at(120),
                )
                .unwrap();
            let base = transfer.to_record();
            let expected = binding_of(&base);
            let mut swapped = clone_record(&base);
            swapped.channel = VaultTransferChannel::RealtimeRelay;
            swapped.relay_consent = true;
            swapped.relay_session_ttl_secs = 86_400;
            swapped.relay_deadline = Some(at(100 + 86_400));
            assert_eq!(
                VaultTransfer::rehydrate(swapped, &expected, cto, at(5_000)).err(),
                Some(VaultTransferError::SnapshotMismatch),
                "channel {channel:?} swapped to relay"
            );
        }
        // Relay thật TTL 3_600 bị kéo thành 86_400 nhất quán
        // deadline: hàng rào deadline gốc chặn.
        let short_relay = VaultTransferPolicy {
            relay_session_ttl_secs: 3_600,
            ..cto
        };
        let (mut relay, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            short_relay,
            100,
        );
        relay
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                short_relay,
                at(110),
            )
            .unwrap();
        relay
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                short_relay,
                at(120),
            )
            .unwrap();
        let base = relay.to_record();
        let expected = binding_of(&base);
        let mut extended = clone_record(&base);
        extended.relay_session_ttl_secs = 86_400;
        extended.relay_deadline = Some(at(100 + 86_400));
        assert_eq!(
            VaultTransfer::rehydrate(extended, &expected, cto, at(5_000)).err(),
            Some(VaultTransferError::SnapshotMismatch)
        );
        // Retention lưu tạm ngắn bị kéo dài nhất quán
        // retention_secs/deadline cũng bị hàng rào chặn.
        let short_retention = VaultTransferPolicy {
            store_forward_retention_secs: 7_200,
            ..cto
        };
        let (mut stored, _) = qa_create(
            &f,
            VaultTransferChannel::StoreAndForward,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            short_retention,
            100,
        );
        stored
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                short_retention,
                at(110),
            )
            .unwrap();
        stored
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                short_retention,
                at(120),
            )
            .unwrap();
        let stored_op = VaultTransferOperationId::new();
        stored
            .mark_stored(
                stored_op,
                stored_assertion(&f, stored_op, 130),
                &snap_source(&f),
                source_session_binding(),
                short_retention,
                at(130),
            )
            .unwrap();
        let base = stored.to_record();
        let expected = binding_of(&base);
        let mut extended = clone_record(&base);
        extended.store_forward_retention_secs = 604_800;
        extended.retention_deadline = Some(at(130 + 604_800));
        assert_eq!(
            VaultTransfer::rehydrate(extended, &expected, cto, at(5_000)).err(),
            Some(VaultTransferError::SnapshotMismatch)
        );
        // BeginTransfer ghi tại/sau hạn ghép cặp (relay, chưa gửi
        // byte, clock Transferring vẫn trong hạn relay) là hỏng.
        let (mut begun, _) = qa_create(
            &f,
            VaultTransferChannel::RealtimeRelay,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        begun
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        for forged_begin in [1_000_i64, 5_000] {
            let mut record = begun.to_record();
            record.last_event_at = at(forged_begin);
            record.last_operation.as_mut().unwrap().recorded_at = at(forged_begin);
            assert_eq!(
                rehydrate_record(record, forged_begin).err(),
                Some(VaultTransferError::InvalidRecord),
                "begin at {forged_begin}"
            );
        }
        // Expired giả một giây trước hạn governing từng kênh/pha.
        let (mut local, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            TOTAL,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            cto,
            100,
        );
        local
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                cto,
                at(110),
            )
            .unwrap();
        local
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                cto,
                at(120),
            )
            .unwrap();
        local
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                cto,
                at(1_000),
            )
            .unwrap();
        let mut early = local.to_record();
        early.last_event_at = at(999);
        early.last_operation.as_mut().unwrap().recorded_at = at(999);
        assert_eq!(
            rehydrate_record(early, 1_000).err(),
            Some(VaultTransferError::InvalidRecord)
        );
    }

    /// QA độc lập: record sửa TTL phiên/retention vượt trần CTO
    /// (deadline sửa nhất quán theo) và policy truyền vào rehydrate
    /// vượt trần đều bị từ chối; đúng cả hai trần qua.
    #[test]
    fn qa_rehydrate_record_session_retention_above_cto_caps_tampered() {
        let f = fx();
        let transfer = create_ok(&f, VaultTransferChannel::Local);
        let base = transfer.to_record();
        for (session_ttl, retention, ok) in [
            (901_i64, 604_800_i64, false),
            (i64::MAX, 604_800, false),
            (900, 604_801, false),
            (900, i64::MAX, false),
            (900, 604_800, true),
            (899, 604_799, true),
        ] {
            let mut record = clone_record(&base);
            record.pairing_ttl_secs = session_ttl;
            record.store_forward_retention_secs = retention;
            record.pairing_deadline =
                UnixSeconds::new(record.created_at.get().saturating_add(session_ttl));
            if let Some(last) = &mut record.last_operation
                && let VaultTransferFingerprintKind::Create {
                    pairing_ttl_secs,
                    store_forward_retention_secs,
                    ..
                } = &mut last.fingerprint.kind
            {
                *pairing_ttl_secs = session_ttl;
                *store_forward_retention_secs = retention;
            }
            let result = rehydrate_record(record, 200);
            assert_eq!(
                result.is_ok(),
                ok,
                "ttl={session_ttl} retention={retention}"
            );
            if !ok {
                assert_eq!(result.map(|_| ()), Err(VaultTransferError::InvalidRecord));
            }
        }
        for bad_policy in [
            VaultTransferPolicy {
                pairing_ttl_secs: 901,
                relay_session_ttl_secs: 901,
                ..policy()
            },
            VaultTransferPolicy {
                store_forward_retention_secs: 604_801,
                ..policy()
            },
            VaultTransferPolicy {
                pairing_ttl_secs: i64::MAX,
                relay_session_ttl_secs: i64::MAX,
                store_forward_retention_secs: i64::MAX,
                ..policy()
            },
        ] {
            assert_eq!(
                VaultTransfer::rehydrate(
                    clone_record(&base),
                    &binding_of(&base),
                    bad_policy,
                    at(200),
                )
                .map(|_| ()),
                Err(VaultTransferError::InvalidPolicy)
            );
        }
    }

    #[test]
    fn create_relay_consent_cellular_biometric_and_no_quota() {
        // Relay đòi consent tường minh; di động chỉ khi đồng ý.
        for channel in [
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let f = fx();
            let operation = VaultTransferOperationId::new();
            let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.source,
                f.destination,
                channel,
                f.vault_snapshot,
                TOTAL,
                TOTAL,
                MANIFEST_DIGEST,
                false,
                false,
                at(100),
                at(400),
                source_session_binding(),
            );
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.source),
                OtherActiveVaultTransfer::None,
            );
            assert_eq!(
                VaultTransfer::create(
                    f.transfer,
                    operation,
                    transfer_grant(&f, operation, f.destination, at(100)),
                    pairing,
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(100),
                )
                .err(),
                Some(VaultTransferError::RelayConsentRequired)
            );
        }
        // Consent + di động đồng ý + sinh trắc + tổng cực lớn ở
        // kênh `Local`: không trần gói/quota nào chặn (AC-34
        // phía domain; kênh relay bị trần gói theo khai báo,
        // kiểm ở test trần gói riêng).
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::BiometricCurrentSet,
            Some(f.source),
            at(100),
            at(400),
            at(100),
        );
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            VaultTransferChannel::Local,
            f.vault_snapshot,
            u64::MAX,
            TOTAL,
            MANIFEST_DIGEST,
            true,
            true,
            at(100),
            at(400),
            source_session_binding(),
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        let t = VaultTransfer::create(
            f.transfer,
            operation,
            grant,
            pairing,
            &snapshot,
            source_session_binding(),
            policy(),
            at(100),
        )
        .unwrap()
        .transfer;
        assert_eq!(t.total_bytes(), u64::MAX);
        assert!(t.relay_consent());
        assert!(t.cellular_allowed());
        assert_eq!(t.method(), ReauthenticationMethod::BiometricCurrentSet);
        // Tổng 0 bị chặn.
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            VaultTransferChannel::Local,
            f.vault_snapshot,
            0,
            TOTAL,
            MANIFEST_DIGEST,
            false,
            false,
            at(100),
            at(400),
            source_session_binding(),
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.destination, at(100)),
                pairing,
                &snapshot,
                source_session_binding(),
                policy(),
                at(100),
            )
            .err(),
            Some(VaultTransferError::InvalidTotalBytes)
        );
    }

    #[test]
    fn create_policy_matrix() {
        for bad in [
            VaultTransferPolicy {
                max_evidence_window_secs: 0,
                ..policy()
            },
            VaultTransferPolicy {
                max_evidence_window_secs: -1,
                ..policy()
            },
            VaultTransferPolicy {
                pairing_ttl_secs: 0,
                relay_session_ttl_secs: 0,
                ..policy()
            },
            VaultTransferPolicy {
                pairing_ttl_secs: -5,
                relay_session_ttl_secs: -5,
                ..policy()
            },
            VaultTransferPolicy {
                store_forward_retention_secs: 0,
                ..policy()
            },
            VaultTransferPolicy {
                store_forward_retention_secs: -7,
                ..policy()
            },
        ] {
            let f = fx();
            let operation = VaultTransferOperationId::new();
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.source),
                OtherActiveVaultTransfer::None,
            );
            assert_eq!(
                VaultTransfer::create(
                    f.transfer,
                    operation,
                    transfer_grant(&f, operation, f.destination, at(100)),
                    pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                    &snapshot,
                    source_session_binding(),
                    bad,
                    at(100),
                )
                .err(),
                Some(VaultTransferError::InvalidPolicy)
            );
        }
    }

    #[test]
    fn create_snapshot_authority_trust_other_matrix() {
        // Một fixture duy nhất để gắn kết grant/pairing exact, chỉ
        // trục snapshot lệch từng ca.
        let f = fx();
        let active = AccountState::Active;
        let none = AccountRestriction::None;
        let pending = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Unknown,
        };
        let tp = DeviceTrustState::TrustedPrimary;
        let ts = DeviceTrustState::TrustedSecondary;
        let cases = [
            (
                AccountState::Inactive,
                none,
                f.source,
                tp,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::AccountNotActive,
            ),
            (
                AccountState::Unknown,
                none,
                f.source,
                tp,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::AccountStateUnknown,
            ),
            (
                active,
                pending,
                f.source,
                tp,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::AccountRestricted,
            ),
            (
                active,
                AccountRestriction::Unknown,
                f.source,
                tp,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::RestrictionUnknown,
            ),
            (
                active,
                none,
                f.source,
                tp,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::ThisTransfer,
                VaultTransferError::OtherActiveTransfer,
            ),
            (
                active,
                none,
                f.source,
                tp,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::Other,
                VaultTransferError::OtherActiveTransfer,
            ),
            (
                active,
                none,
                f.source,
                tp,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::Unknown,
                VaultTransferError::OtherActiveTransfer,
            ),
            (
                active,
                none,
                f.source,
                ts,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::SourceNotTrustedPrimary,
            ),
            (
                active,
                none,
                f.source,
                DeviceTrustState::Revoked,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::SourceNotTrustedPrimary,
            ),
            (
                active,
                none,
                f.source,
                DeviceTrustState::Untrusted,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::SourceNotTrustedPrimary,
            ),
            (
                active,
                none,
                f.source,
                DeviceTrustState::Unknown,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::SourceNotTrustedPrimary,
            ),
            (
                active,
                none,
                f.source,
                tp,
                DeviceTrustState::Untrusted,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::DestinationNotTrusted,
            ),
            (
                active,
                none,
                f.source,
                tp,
                DeviceTrustState::Unknown,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::DestinationNotTrusted,
            ),
            (
                active,
                none,
                f.source,
                tp,
                tp,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::DestinationNotTrusted,
            ),
            (
                active,
                none,
                f.source,
                tp,
                DeviceTrustState::Revoked,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::DestinationRevoked,
            ),
            (
                active,
                none,
                f.third,
                tp,
                ts,
                Some(f.source),
                OtherActiveVaultTransfer::None,
                VaultTransferError::SnapshotMismatch,
            ),
            (
                active,
                none,
                f.source,
                tp,
                ts,
                Some(f.destination),
                OtherActiveVaultTransfer::None,
                VaultTransferError::SnapshotMismatch,
            ),
            (
                active,
                none,
                f.source,
                tp,
                ts,
                None,
                OtherActiveVaultTransfer::None,
                VaultTransferError::SnapshotMismatch,
            ),
        ];
        for (state, restriction, primary, st, dt, actor, other, expected) in cases {
            let operation = VaultTransferOperationId::new();
            let snapshot = snap_custom(&f, state, restriction, primary, st, dt, actor, other);
            assert_eq!(
                VaultTransfer::create(
                    f.transfer,
                    operation,
                    transfer_grant(&f, operation, f.destination, at(100)),
                    pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(100),
                )
                .err(),
                Some(expected)
            );
        }
    }

    fn create_snapshot_none(f: &Fx) -> VaultTransferSnapshot {
        snap_custom(
            f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        )
    }

    #[test]
    fn create_grant_matrix() {
        let f = fx();
        let snapshot = create_snapshot_none(&f);
        // Tài khoản khác.
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f.other_account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(100),
            at(400),
            at(100),
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                &snapshot,
                source_session_binding(),
                policy(),
                at(100)
            )
            .err(),
            Some(VaultTransferError::GrantMismatch)
        );
        // Đích khác trong action.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.third, at(100)),
                pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                &snapshot,
                source_session_binding(),
                policy(),
                at(100)
            )
            .err(),
            Some(VaultTransferError::GrantMismatch)
        );
        // Action khác (thu hồi trình cho chuyển két).
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f.account,
            SensitiveAction::RevokeDevice {
                target_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(100),
            at(400),
            at(100),
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                &snapshot,
                source_session_binding(),
                policy(),
                at(100)
            )
            .err(),
            Some(VaultTransferError::GrantMismatch)
        );
        // Máy trình grant là máy phụ.
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.third,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.destination),
            at(100),
            at(400),
            at(100),
        );
        let pairing_third = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.third,
            VaultTransferChannel::Local,
            f.vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            false,
            false,
            at(100),
            at(400),
            source_session_binding(),
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing_third,
                &snapshot,
                source_session_binding(),
                policy(),
                at(100)
            )
            .err(),
            Some(VaultTransferError::GrantMismatch)
        );
        // UUID grant khác UUID thao tác khởi tạo.
        let operation = VaultTransferOperationId::new();
        let other_operation = VaultTransferOperationId::new();
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, other_operation, f.destination, at(100)),
                pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                &snapshot,
                source_session_binding(),
                policy(),
                at(100)
            )
            .err(),
            Some(VaultTransferError::GrantMismatch)
        );
        // Grant thử lại đổi email đang chờ (cờ true + nghĩa vụ) trình
        // cho khởi tạo chuyển két: lệch gắn kết, không tiêu hao.
        let operation = VaultTransferOperationId::new();
        let binding = PendingEmailChangeRetryBinding {
            account_id: f.account,
            operation_id: SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
            current_email: EmailIdentityId::new(),
            new_email: EmailIdentityId::new(),
            device_id: Some(f.source),
            method: ReauthenticationMethod::VaultPassword,
        };
        let context = SensitiveActionContext {
            account_id: f.account,
            account_state: AccountState::Active,
            device_id: Some(f.source),
            device_trust: DeviceTrustState::TrustedPrimary,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        };
        let evidence = VerifiedReauthentication::from_server_verification_with_binding(
            f.account,
            Some(f.source),
            binding.operation_id,
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithoutOldEmailAccess,
                current_email: binding.current_email,
                new_email: binding.new_email,
            },
            ReauthenticationMethod::VaultPassword,
            at(100),
            at(400),
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
        );
        let grant = authorize_pending_email_change_retry(
            context,
            binding,
            Some(evidence),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(100),
        )
        .unwrap();
        assert!(grant.is_pending_email_change_retry());
        assert!(!grant.obligations().is_empty());
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                &snapshot,
                source_session_binding(),
                policy(),
                at(100)
            )
            .err(),
            Some(VaultTransferError::GrantMismatch)
        );
        // Phương thức khóa khôi phục/không rõ không mint được grant
        // chuyển két ở cổng §4.4 (aggregate kiểm lại là phòng thủ
        // sâu, không đường dựng grant nào khác).
        for method in [
            ReauthenticationMethod::RecoveryKey,
            ReauthenticationMethod::Unknown,
        ] {
            let operation = VaultTransferOperationId::new();
            let context = SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.source),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            };
            let action = SensitiveAction::TransferVault {
                destination_device: f.destination,
            };
            let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                Some(f.source),
                SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                action,
                method,
                at(100),
                at(400),
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
            );
            assert!(
                authorize_sensitive_action(
                    context,
                    action,
                    Some(evidence),
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: 300,
                    },
                    at(100),
                )
                .is_err()
            );
        }
        // Cửa sổ grant dài hơn trần bằng chứng chuyển két đúng 1
        // giây (trần 100 cho đoạn này); đúng trần được chấp nhận.
        let cap100 = VaultTransferPolicy {
            max_evidence_window_secs: 100,
            ..policy()
        };
        let pairing100 = |operation| {
            VerifiedVaultPairingAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.source,
                f.destination,
                VaultTransferChannel::Local,
                f.vault_snapshot,
                TOTAL,
                TOTAL,
                MANIFEST_DIGEST,
                false,
                false,
                at(100),
                at(200),
                source_session_binding(),
            )
        };
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(100),
            at(201),
            at(100),
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing100(operation),
                &snapshot,
                source_session_binding(),
                cap100,
                at(100)
            )
            .err(),
            Some(VaultTransferError::GrantWindowTooLong)
        );
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(100),
            at(200),
            at(100),
        );
        assert!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing100(operation),
                &snapshot,
                source_session_binding(),
                cap100,
                at(100)
            )
            .is_ok()
        );
        let f2 = fx();
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f2.account,
            SensitiveAction::TransferVault {
                destination_device: f2.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f2.source),
            at(100),
            at(400),
            at(100),
        );
        let pairing2 = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f2.account,
            f2.transfer,
            operation,
            f2.source,
            f2.destination,
            VaultTransferChannel::Local,
            f2.vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            false,
            false,
            at(100),
            at(700),
            source_session_binding(),
        );
        assert_eq!(
            VaultTransfer::create(
                f2.transfer,
                operation,
                grant,
                pairing2,
                &create_snapshot_none(&f2),
                source_session_binding(),
                policy(),
                at(400)
            )
            .err(),
            Some(VaultTransferError::GrantOutsideValidityWindow)
        );
    }

    #[test]
    fn create_pairing_matrix_and_windows() {
        let f = fx();
        let snapshot = create_snapshot_none(&f);
        let mk_pairing =
            |operation, account, transfer, source, destination, observed, valid_until| {
                VerifiedVaultPairingAssertion::from_server_verification_with_session(
                    account,
                    transfer,
                    operation,
                    source,
                    destination,
                    VaultTransferChannel::Local,
                    f.vault_snapshot,
                    TOTAL,
                    TOTAL,
                    MANIFEST_DIGEST,
                    false,
                    false,
                    at(observed),
                    at(valid_until),
                    source_session_binding(),
                )
            };
        // Tài khoản/chuyển/thao tác lệch; nguồn trùng đích.
        for (account, transfer, pairing_operation, source, destination, expected) in [
            (
                f.other_account,
                f.transfer,
                None,
                f.source,
                f.destination,
                VaultTransferError::AssertionMismatch,
            ),
            (
                f.account,
                VaultTransferId::new(),
                None,
                f.source,
                f.destination,
                VaultTransferError::AssertionMismatch,
            ),
            (
                f.account,
                f.transfer,
                Some(VaultTransferOperationId::new()),
                f.source,
                f.destination,
                VaultTransferError::AssertionMismatch,
            ),
            // Nguồn trùng đích: máy trình grant (nguồn thật) lệch
            // nguồn pairing nên GrantMismatch trước AssertionMismatch.
            (
                f.account,
                f.transfer,
                None,
                f.destination,
                f.destination,
                VaultTransferError::GrantMismatch,
            ),
        ] {
            let operation = VaultTransferOperationId::new();
            let pairing = mk_pairing(
                pairing_operation.unwrap_or(operation),
                account,
                transfer,
                source,
                destination,
                100,
                400,
            );
            assert_eq!(
                VaultTransfer::create(
                    f.transfer,
                    operation,
                    transfer_grant(&f, operation, f.destination, at(100)),
                    pairing,
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(100)
                )
                .err(),
                Some(expected)
            );
        }
        // Nguồn pairing khác con trỏ/actor ảnh chụp (grant trình
        // bởi đúng nguồn pairing để cô lập trục ảnh chụp).
        let operation = VaultTransferOperationId::new();
        let pairing = mk_pairing(
            operation,
            f.account,
            f.transfer,
            f.third,
            f.destination,
            100,
            400,
        );
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.third),
            at(100),
            at(400),
            at(100),
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing,
                &snapshot,
                source_session_binding(),
                policy(),
                at(100)
            )
            .err(),
            Some(VaultTransferError::SnapshotMismatch)
        );
        // Cửa sổ pairing dài hơn trần / hết hiệu lực / quan sát tương lai.
        let operation = VaultTransferOperationId::new();
        let pairing = mk_pairing(
            operation,
            f.account,
            f.transfer,
            f.source,
            f.destination,
            100,
            100 + CAP + 1,
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.destination, at(100)),
                pairing,
                &snapshot,
                source_session_binding(),
                policy(),
                at(100)
            )
            .err(),
            Some(VaultTransferError::AssertionWindowTooLong)
        );
        let operation = VaultTransferOperationId::new();
        let pairing = mk_pairing(
            operation,
            f.account,
            f.transfer,
            f.source,
            f.destination,
            100,
            400,
        );
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(300),
            at(600),
            at(300),
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing,
                &snapshot,
                source_session_binding(),
                policy(),
                at(400)
            )
            .err(),
            Some(VaultTransferError::AssertionOutsideValidityWindow)
        );
        let operation = VaultTransferOperationId::new();
        let pairing = mk_pairing(
            operation,
            f.account,
            f.transfer,
            f.source,
            f.destination,
            200,
            500,
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.destination, at(100)),
                pairing,
                &snapshot,
                source_session_binding(),
                policy(),
                at(100)
            )
            .err(),
            Some(VaultTransferError::AssertionOutsideValidityWindow)
        );
        // Đúng trần cửa sổ pairing được chấp nhận.
        let f2 = fx();
        let operation = VaultTransferOperationId::new();
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f2.account,
            f2.transfer,
            operation,
            f2.source,
            f2.destination,
            VaultTransferChannel::Local,
            f2.vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            false,
            false,
            at(100),
            at(100 + CAP),
            source_session_binding(),
        );
        assert!(
            VaultTransfer::create(
                f2.transfer,
                operation,
                transfer_grant(&f2, operation, f2.destination, at(100)),
                pairing,
                &create_snapshot_none(&f2),
                source_session_binding(),
                policy(),
                at(100),
            )
            .is_ok()
        );
    }

    #[test]
    fn create_pairing_and_relay_deadline_overflow() {
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let now = i64::MAX - 10;
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(now - 100),
            at(now + 5),
            at(now),
        );
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            VaultTransferChannel::Local,
            f.vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            false,
            false,
            at(now - 100),
            at(now + 5),
            source_session_binding(),
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing,
                &create_snapshot_none(&f),
                source_session_binding(),
                policy(),
                at(now)
            )
            .err(),
            Some(VaultTransferError::Overflow)
        );
        // Pairing deadline biểu diễn được nhưng relay deadline
        // (86_400) tràn cũng Overflow tại create.
        let operation = VaultTransferOperationId::new();
        let now = i64::MAX - 1_000;
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(now - 100),
            at(now + 5),
            at(now),
        );
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            VaultTransferChannel::RealtimeRelay,
            f.vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            true,
            false,
            at(now - 100),
            at(now + 5),
            source_session_binding(),
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing,
                &create_snapshot_none(&f),
                source_session_binding(),
                VaultTransferPolicy::cto(),
                at(now)
            )
            .err(),
            Some(VaultTransferError::Overflow)
        );
    }

    #[test]
    fn lifecycle_local_registry_promote_complete() {
        let f = fx();
        let mut registry = registry(&f);
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_from_registry(
            &f,
            &registry,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        let mut t = VaultTransfer::create(
            f.transfer,
            operation,
            transfer_grant(&f, operation, f.destination, at(100)),
            pairing(&f, operation, VaultTransferChannel::Local, at(100)),
            &snapshot,
            source_session_binding(),
            policy(),
            at(100),
        )
        .unwrap()
        .transfer;
        assert_eq!(registry.primary_device_id(), f.source);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        // Đạt tổng không tự hoàn tất, con trỏ chưa dời.
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        assert_eq!(registry.primary_device_id(), f.source);
        confirm_ok(&mut t, &f, 130);
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        assert_eq!(registry.primary_device_id(), f.source);
        let completion = promote_ready_ok(&mut t, &f, 131);
        // Complete trước promote bị chặn: ảnh chụp suy từ sổ còn
        // con trỏ nguồn.
        let snapshot = snap_from_registry(
            &f,
            &registry,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(137)
            ),
            Err(VaultTransferError::SnapshotMismatch)
        );
        promote_ok(&f, &mut registry, completion, 140);
        assert_eq!(registry.primary_device_id(), f.destination);
        assert_eq!(
            registry.trust_state(Some(f.source)),
            DeviceTrustState::TrustedSecondary
        );
        // Ảnh chụp complete suy từ sổ thật.
        let snapshot = snap_from_registry(
            &f,
            &registry,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let outcome = t
            .complete_promotion(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(150),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Completed,
                    VaultTransferNotificationKind::Completed,
                    false,
                    false,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::Completed);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
        assert!(!t.is_active());
        assert_eq!(t.closure_state(), ActiveVaultTransferState::None);
        // Kênh cục bộ không có cleanup relay để xác nhận.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                operation,
                cleanup_assertion(&f, operation, VaultTransferChannel::Local, 160),
                &snap_system(&f),
                policy(),
                at(160),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
    }

    #[test]
    fn lifecycle_realtime_cleanup_confirmed_effects() {
        let f = fx();
        let (mut t, _, effects) = create_with_op(&f, VaultTransferChannel::RealtimeRelay);
        assert_eq!(
            effects,
            audit_notify(
                &f,
                VaultTransferAuditKind::Initiated {
                    channel: VaultTransferChannel::RealtimeRelay,
                },
                VaultTransferNotificationKind::Initiated,
            )
        );
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        confirm_ok(&mut t, &f, 130);
        complete_ok(&mut t, &f, 140);
        assert_eq!(t.phase(), VaultTransferPhase::Completed);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        // Chưa xác nhận xóa thì vẫn active cho đóng tài khoản.
        assert!(t.is_active());
        assert_eq!(t.closure_state(), ActiveVaultTransferState::Active);
        let cleanup_operation = cleanup_ok(&mut t, &f, 150);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        assert!(!t.is_active());
        assert_eq!(t.closure_state(), ActiveVaultTransferState::None);
        // Lặp exact còn thao tác cuối: AlreadyApplied. Lặp thao tác
        // mới cùng trục: NoChange không ghi.
        let generation = t.generation();
        assert_eq!(
            t.confirm_relay_cleanup(
                cleanup_operation,
                cleanup_assertion(
                    &f,
                    cleanup_operation,
                    VaultTransferChannel::RealtimeRelay,
                    160
                ),
                &snap_system(&f),
                policy(),
                at(160),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                operation,
                cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 170),
                &snap_system(&f),
                policy(),
                at(170),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(t.last_event_at(), at(150));
    }

    #[test]
    fn lifecycle_store_forward_cleanup_confirmed_effects() {
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        mark_stored_ok(&mut t, &f, 130);
        assert_eq!(t.phase(), VaultTransferPhase::StoredOnRelay);
        assert_eq!(t.stored_at(), Some(at(130)));
        assert_eq!(t.retention_deadline(), Some(at(130 + RETENTION)));
        assert_eq!(t.received_bytes(), 0);
        begin_receipt_ok(&mut t, &f, 140);
        assert_eq!(t.phase(), VaultTransferPhase::Receiving);
        assert_eq!(t.received_bytes(), 0);
        progress_ok(&mut t, &f, f.destination, TOTAL, 150);
        confirm_ok(&mut t, &f, 160);
        assert_eq!(t.sent_bytes(), TOTAL);
        assert_eq!(t.received_bytes(), TOTAL);
        complete_ok(&mut t, &f, 170);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        cleanup_ok(&mut t, &f, 180);
        assert_eq!(t.phase(), VaultTransferPhase::Completed);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        assert!(!t.is_active());
    }

    #[test]
    fn ac35_source_revoked_after_stored_full_registry() {
        let f = fx();
        let mut registry = registry(&f);
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_from_registry(
            &f,
            &registry,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        let mut t = VaultTransfer::create(
            f.transfer,
            operation,
            transfer_grant(&f, operation, f.destination, at(100)),
            pairing(
                &f,
                operation,
                VaultTransferChannel::StoreAndForward,
                at(100),
            ),
            &snapshot,
            source_session_binding(),
            policy(),
            at(100),
        )
        .unwrap()
        .transfer;
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        mark_stored_ok(&mut t, &f, 130);
        // Mất máy nguồn sau khi lưu tạm: thu hồi máy chính, con trỏ
        // vẫn nguồn, không tự nâng phụ.
        revoke_in_registry(&f, &mut registry, f.source, 135);
        assert_eq!(registry.primary_device_id(), f.source);
        assert_eq!(registry.active_primary_device_id(), None);
        assert_eq!(
            registry.trust_state(Some(f.source)),
            DeviceTrustState::Revoked
        );
        // Quan sát đồng hồ trước retention không hết hạn vì nguồn
        // thu hồi.
        let snapshot =
            snap_from_registry(&f, &registry, None, OtherActiveVaultTransfer::ThisTransfer);
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(136)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.phase(), VaultTransferPhase::StoredOnRelay);
        // Nhận + confirm với ảnh chụp suy từ sổ (nguồn Revoked).
        let snapshot = snap_from_registry(
            &f,
            &registry,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        t.begin_receipt(
            VaultTransferOperationId::new(),
            &snapshot,
            policy(),
            at(140),
        )
        .unwrap();
        t.report_progress(
            VaultTransferOperationId::new(),
            &snapshot,
            TOTAL,
            policy(),
            at(150),
        )
        .unwrap();
        let confirm_operation = VaultTransferOperationId::new();
        t.confirm_receipt(
            confirm_operation,
            receipt_assertion(&f, confirm_operation, 160),
            &snapshot,
            destination_session_binding(),
            policy(),
            at(160),
        )
        .unwrap();
        // Nguồn Revoked vẫn khởi tạo + effectuate promote được
        // (AC-35), token mint tại effectuate.
        let initiate_operation = VaultTransferOperationId::new();
        t.initiate_promotion(
            initiate_operation,
            promote_grant(&f, initiate_operation, at(161)),
            &snapshot,
            destination_session_binding(),
            policy(),
            at(161),
        )
        .unwrap();
        let completion = match t
            .effectuate_promotion(
                VaultTransferOperationId::new(),
                &snapshot,
                presenter_session_binding(),
                policy(),
                at(161 + PROMOTE_WINDOW),
            )
            .unwrap()
        {
            VaultTransferOutcome::PromoteReady { completion, .. } => completion,
            _ => panic!("effectuate must mint completion token"),
        };
        assert_eq!(completion.source_device_id(), f.source);
        assert_eq!(completion.destination_device_id(), f.destination);
        // Promote khi nguồn Revoked: không hiệu ứng xóa két lần hai.
        let operation = DeviceOperationId::new();
        let snapshot = registry_snapshot(&f, &registry, AccountRestriction::None);
        let outcome = registry
            .promote_primary_internal(
                operation,
                f.destination,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(170),
            )
            .unwrap();
        match outcome {
            DeviceRegistryOutcome::Promoted { effects } => {
                assert!(!effects.iter().any(|effect| matches!(
                    effect,
                    DeviceRegistryEffect::RequireVaultWipeOnNextConnect { .. }
                )));
            }
            _ => panic!("promote must apply"),
        }
        assert_eq!(registry.primary_device_id(), f.destination);
        // Complete với nguồn Revoked, đích máy chính; cleanup relay.
        let snapshot = snap_from_registry(
            &f,
            &registry,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        t.complete_promotion(
            VaultTransferOperationId::new(),
            &snapshot,
            policy(),
            at(180),
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::Completed);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        cleanup_ok(&mut t, &f, 190);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn progress_rules_actor_regression_exceeds_nochange_axes() {
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        // Pha Paired không báo tiến trình.
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                10,
                policy(),
                at(105)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        begin_ok(&mut t, &f, 110);
        // Actor đích/lạ/không actor ở trục gửi.
        for actor in [Some(f.destination), Some(f.third), None] {
            assert_eq!(
                t.report_progress(
                    VaultTransferOperationId::new(),
                    &snap(&f, actor),
                    10,
                    policy(),
                    at(115)
                ),
                Err(VaultTransferError::ActorNotAuthorized)
            );
        }
        progress_ok(&mut t, &f, f.source, 40, 120);
        assert_eq!(t.sent_bytes(), 40);
        assert_eq!(t.received_bytes(), 0);
        // Lùi và vượt tổng bị chặn, trạng thái không đổi.
        let generation = t.generation();
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                39,
                policy(),
                at(125)
            ),
            Err(VaultTransferError::ProgressRegression)
        );
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL + 1,
                policy(),
                at(125)
            ),
            Err(VaultTransferError::ProgressExceedsTotal)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(t.sent_bytes(), 40);
        // Bằng cũ NoChange không ghi, định danh không tiêu hao:
        // dùng lại đúng định danh đó cho tiến trình cao hơn được.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.report_progress(operation, &snap_source(&f), 40, policy(), at(130)),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(t.last_event_at(), at(120));
        assert_eq!(
            t.report_progress(operation, &snap_source(&f), 60, policy(), at(130)),
            Ok(VaultTransferOutcome::Applied { effects: vec![] })
        );
        // Đạt tổng không tự ReceivedVerified/Completed.
        progress_ok(&mut t, &f, f.source, TOTAL, 140);
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        // Trục nhận riêng ở Receiving.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        assert_eq!(t.sent_bytes(), TOTAL);
        assert_eq!(t.received_bytes(), 40);
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                50,
                policy(),
                at(155)
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_destination(&f),
                39,
                policy(),
                at(155)
            ),
            Err(VaultTransferError::ProgressRegression)
        );
        progress_ok(&mut t, &f, f.destination, TOTAL, 160);
        assert_eq!(t.phase(), VaultTransferPhase::Receiving);
    }

    #[test]
    fn begin_transfer_rejections() {
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        // Actor đích, nguồn không máy chính, đích thu hồi, chờ đổi
        // email vẫn bắt đầu được (tiếp tục lần đã khởi tạo).
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snap_destination(&f),
                policy(),
                at(110)
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(110)
            ),
            Err(VaultTransferError::SourceNotTrustedPrimary)
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            Some(f.source),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(110)
            ),
            Err(VaultTransferError::DestinationRevoked)
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(110)
            )
            .is_ok()
        );
        // Bắt đầu lần hai sai pha; tại hạn phiên hết hạn.
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                policy(),
                at(120)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                policy(),
                at(100 + TTL)
            ),
            Err(VaultTransferError::SessionExpired)
        );
        // Đồng hồ lùi và ảnh chụp tài khoản/con trỏ lệch.
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                policy(),
                at(99)
            ),
            Err(VaultTransferError::ClockRollback)
        );
        let snapshot = VaultTransferSnapshot::new(
            f.other_account,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            DeviceTrustState::TrustedPrimary,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(110)
            ),
            Err(VaultTransferError::SnapshotMismatch)
        );
    }

    #[test]
    fn mark_stored_and_begin_receipt_rejections() {
        // Sai kênh.
        for channel in [
            VaultTransferChannel::Local,
            VaultTransferChannel::RealtimeRelay,
        ] {
            let f = fx();
            let mut t = create_ok(&f, channel);
            begin_ok(&mut t, &f, 110);
            progress_ok(&mut t, &f, f.source, TOTAL, 120);
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.mark_stored(
                    operation,
                    stored_assertion(&f, operation, 130),
                    &snap_source(&f),
                    source_session_binding(),
                    policy(),
                    at(130),
                ),
                Err(VaultTransferError::InvalidPhase)
            );
        }
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, 40, 120);
        // Gửi chưa đủ.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion(&f, operation, 130),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130),
            ),
            Err(VaultTransferError::ProgressIncomplete)
        );
        progress_ok(&mut t, &f, f.source, TOTAL, 125);
        // Khẳng định lệch từng trục.
        for assertion in [
            VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.other_account,
                f.transfer,
                VaultTransferOperationId::new(),
                f.vault_snapshot,
                TOTAL,
                at(130),
                at(430),
                source_session_binding(),
            ),
            VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.account,
                VaultTransferId::new(),
                VaultTransferOperationId::new(),
                f.vault_snapshot,
                TOTAL,
                at(130),
                at(430),
                source_session_binding(),
            ),
            VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                VaultTransferOperationId::new(),
                VaultSnapshotId::new(),
                TOTAL,
                at(130),
                at(430),
                source_session_binding(),
            ),
            VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                VaultTransferOperationId::new(),
                f.vault_snapshot,
                TOTAL - 1,
                at(130),
                at(430),
                source_session_binding(),
            ),
        ] {
            // Thao tác trình khác thao tác gắn trong khẳng định ở
            // các ca trên cũng là lệch; ca trục riêng dùng đúng
            // thao tác ở dưới.
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.mark_stored(
                    operation,
                    assertion,
                    &snap_source(&f),
                    source_session_binding(),
                    policy(),
                    at(130)
                ),
                Err(VaultTransferError::AssertionMismatch)
            );
        }
        let operation = VaultTransferOperationId::new();
        let bad_snapshot = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            VaultSnapshotId::new(),
            TOTAL,
            at(130),
            at(430),
            source_session_binding(),
        );
        assert_eq!(
            t.mark_stored(
                operation,
                bad_snapshot,
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        let operation = VaultTransferOperationId::new();
        let bad_total = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.vault_snapshot,
            TOTAL - 1,
            at(130),
            at(430),
            source_session_binding(),
        );
        assert_eq!(
            t.mark_stored(
                operation,
                bad_total,
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        // Cửa sổ quá dài / quan sát trước mốc ghi cuối / hết hạn.
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.vault_snapshot,
            TOTAL,
            at(130),
            at(130 + CAP + 1),
            source_session_binding(),
        );
        assert_eq!(
            t.mark_stored(
                operation,
                assertion,
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::AssertionWindowTooLong)
        );
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.vault_snapshot,
            TOTAL,
            at(120),
            at(420),
            source_session_binding(),
        );
        assert_eq!(
            t.mark_stored(
                operation,
                assertion,
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::AssertionOutsideValidityWindow)
        );
        // Actor đích không đánh dấu lưu được.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion(&f, operation, 130),
                &snap_destination(&f),
                source_session_binding(),
                policy(),
                at(130),
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        // Tại hạn phiên: hết hạn phiên.
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.vault_snapshot,
            TOTAL,
            at(100 + crate::cto_policy::RELAY_STORE_FORWARD_UPLOAD_SECS),
            at(100 + crate::cto_policy::RELAY_STORE_FORWARD_UPLOAD_SECS + 300),
            source_session_binding(),
        );
        assert_eq!(
            t.mark_stored(
                operation,
                assertion,
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(100 + crate::cto_policy::RELAY_STORE_FORWARD_UPLOAD_SECS),
            ),
            Err(VaultTransferError::SessionExpired)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        // Begin receipt sai pha/actor/hạn retention.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        assert_eq!(
            t.begin_receipt(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                policy(),
                at(140)
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        let deadline = t.retention_deadline().unwrap();
        assert_eq!(
            t.begin_receipt(
                VaultTransferOperationId::new(),
                &snap_destination(&f),
                policy(),
                deadline
            ),
            Err(VaultTransferError::RetentionExpired)
        );
        begin_receipt_ok(&mut t, &f, 140);
        assert_eq!(
            t.begin_receipt(
                VaultTransferOperationId::new(),
                &snap_destination(&f),
                policy(),
                at(150)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
    }

    #[test]
    fn confirm_receipt_rejections() {
        // Gửi chưa đủ kênh trực tiếp.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, 40, 120);
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 130),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::ProgressIncomplete)
        );
        progress_ok(&mut t, &f, f.source, TOTAL, 125);
        // Khẳng định lệch trục đích/ảnh chụp/tổng/thao tác.
        let operation = VaultTransferOperationId::new();
        let bad = VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.third,
            f.vault_snapshot,
            TOTAL,
            at(130),
            at(430),
            destination_session_binding(),
        );
        assert_eq!(
            t.confirm_receipt(
                operation,
                bad,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        let operation = VaultTransferOperationId::new();
        let bad = VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.destination,
            VaultSnapshotId::new(),
            TOTAL,
            at(130),
            at(430),
            destination_session_binding(),
        );
        assert_eq!(
            t.confirm_receipt(
                operation,
                bad,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        let operation = VaultTransferOperationId::new();
        let bad = VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.destination,
            f.vault_snapshot,
            TOTAL - 1,
            at(130),
            at(430),
            destination_session_binding(),
        );
        assert_eq!(
            t.confirm_receipt(
                operation,
                bad,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        // Chờ đổi email chặn confirm; hạn chế lạ chặn; tài khoản
        // không hoạt động chặn.
        for (state, restriction, expected) in [
            (
                AccountState::Active,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                VaultTransferError::AccountRestricted,
            ),
            (
                AccountState::Active,
                AccountRestriction::Unknown,
                VaultTransferError::RestrictionUnknown,
            ),
            (
                AccountState::Inactive,
                AccountRestriction::None,
                VaultTransferError::AccountNotActive,
            ),
            (
                AccountState::Unknown,
                AccountRestriction::None,
                VaultTransferError::AccountStateUnknown,
            ),
        ] {
            let snapshot = snap_custom(
                &f,
                state,
                restriction,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.destination),
                OtherActiveVaultTransfer::ThisTransfer,
            );
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion(&f, operation, 130),
                    &snapshot,
                    destination_session_binding(),
                    policy(),
                    at(130)
                ),
                Err(expected)
            );
        }
        // Nguồn thu hồi kênh trực tiếp chặn; đích thu hồi chặn;
        // actor nguồn chặn; con trỏ đã dời chặn.
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::Revoked,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 130),
                &snapshot,
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::SourceNotTrustedPrimary)
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 130),
                &snapshot,
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::DestinationRevoked)
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 130),
                &snap_source(&f),
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.destination,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::TrustedPrimary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 130),
                &snapshot,
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::SnapshotMismatch)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        // Lưu tạm: confirm ở StoredOnRelay sai pha; Receiving nhận
        // chưa đủ; tại hạn retention hết hạn.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 140),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(140)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 160),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(160)
            ),
            Err(VaultTransferError::ProgressIncomplete)
        );
        progress_ok(&mut t, &f, f.destination, TOTAL, 160);
        let deadline = t.retention_deadline().unwrap();
        let operation = VaultTransferOperationId::new();
        let assertion =
            VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.destination,
                f.vault_snapshot,
                TOTAL,
                deadline,
                at(deadline.get() + 300),
                destination_session_binding(),
            );
        assert_eq!(
            t.confirm_receipt(
                operation,
                assertion,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                deadline
            ),
            Err(VaultTransferError::RetentionExpired)
        );
    }

    #[test]
    fn expiry_session_equality_and_cleanup() {
        // Trước hạn NoChange không ghi; đúng hạn hết hạn (Paired,
        // kênh cục bộ không cleanup).
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        let generation = t.generation();
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(100 + TTL - 1)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.generation(), generation);
        let operation = VaultTransferOperationId::new();
        let outcome = t
            .observe_time(operation, &snap_system(&f), policy(), at(100 + TTL))
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    false,
                    false,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::Expired);
        assert!(!t.is_active());
        // Thử lại exact observe; quan sát tiếp thao tác mới NoChange.
        assert_eq!(
            t.observe_time(operation, &snap_system(&f), policy(), at(100 + TTL + 10)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(100 + TTL + 20)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        // Relay đã gửi byte: hết hạn vào cleanup Pending rồi xác nhận.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::RealtimeRelay);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, 40, 120);
        let outcome = t
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(100 + TTL),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    true,
                    false,
                ),
            }
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert!(t.is_active());
        cleanup_ok(&mut t, &f, 100 + TTL + 10);
        assert!(!t.is_active());
        // Relay chưa gửi byte: không cleanup.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::RealtimeRelay);
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            at(100 + TTL),
        )
        .unwrap();
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
    }

    #[test]
    fn expiry_retention_equality() {
        for phase in [
            VaultTransferPhase::StoredOnRelay,
            VaultTransferPhase::Receiving,
        ] {
            let (f, mut t) = advance(VaultTransferChannel::StoreAndForward, phase);
            let deadline = t.retention_deadline().unwrap();
            assert_eq!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    policy(),
                    at(deadline.get() - 1),
                ),
                Ok(VaultTransferOutcome::NoChange)
            );
            assert_eq!(t.phase(), phase);
            let outcome = t
                .observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    policy(),
                    deadline,
                )
                .unwrap();
            assert_eq!(
                outcome,
                VaultTransferOutcome::Applied {
                    effects: ending_effects(
                        &f,
                        VaultTransferAuditKind::Expired,
                        VaultTransferNotificationKind::Expired,
                        true,
                        false,
                    ),
                }
            );
            assert_eq!(t.phase(), VaultTransferPhase::Expired);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
            cleanup_ok(&mut t, &f, deadline.get() + 10);
            assert!(!t.is_active());
        }
    }

    #[test]
    fn received_verified_expiry_cancel_wipe_fail_forbidden() {
        // Hết hạn tại đúng received_deadline (confirm 160 + TTL
        // đã áp), kèm wipe bản đích + cleanup relay Pending;
        // trước hạn NoChange không ghi.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::ReceivedVerified,
        );
        let generation = t.generation();
        let deadline = 160 + RECEIVED_TTL;
        assert_eq!(t.received_deadline(), Some(at(deadline)));
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(deadline - 1)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(
            t.fail(
                VaultTransferOperationId::new(),
                VaultTransferFailureCause::ChannelUnavailable,
                &snap_system(&f),
                policy(),
                at(200),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        let outcome = t
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(deadline),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    true,
                    true,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::Expired);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        cleanup_ok(&mut t, &f, deadline + 10);
        assert!(!t.is_active());

        // Hủy ở ReceivedVerified: Cancelled + wipe + cleanup
        // Pending ở kênh relay.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::ReceivedVerified,
        );
        let outcome = t
            .cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(200),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Cancelled,
                    VaultTransferNotificationKind::Cancelled,
                    true,
                    true,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::Cancelled);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
    }

    #[test]
    fn cancel_each_phase_and_actor_trust() {
        for (channel, phase, cleanup_pending) in [
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::Paired,
                false,
            ),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Transferring,
                true,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
                true,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
                true,
            ),
        ] {
            let (f, mut t) = advance(channel, phase);
            let outcome = t
                .cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snap_destination(&f),
                    policy(),
                    at(200),
                )
                .unwrap();
            assert_eq!(
                outcome,
                VaultTransferOutcome::Applied {
                    effects: ending_effects(
                        &f,
                        VaultTransferAuditKind::Cancelled,
                        VaultTransferNotificationKind::Cancelled,
                        cleanup_pending,
                        false,
                    ),
                }
            );
            assert_eq!(t.phase(), VaultTransferPhase::Cancelled);
            assert_eq!(
                t.relay_cleanup_state(),
                if cleanup_pending {
                    RelayCleanupState::Pending
                } else {
                    RelayCleanupState::NotRequired
                }
            );
            if cleanup_pending {
                cleanup_ok(&mut t, &f, 210);
            }
        }
        // Actor lạ/không actor; nguồn thu hồi tự hủy; đích thu hồi
        // tự hủy đều bị chặn đúng vai.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::Transferring,
        );
        for actor in [Some(f.third), None] {
            assert_eq!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snap(&f, actor),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::ActorNotAuthorized)
            );
        }
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::Revoked,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snapshot,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::SourceNotTrustedPrimary)
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snapshot,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::DestinationRevoked)
        );
        // Nguồn thu hồi ở lưu tạm: đích vẫn hủy được.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::Revoked,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snapshot,
                policy(),
                at(200)
            )
            .is_ok()
        );
        // Pha terminal/Completed không hủy lại.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Completed);
        assert_eq!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
    }

    #[test]
    fn fail_each_phase_causes_cleanup() {
        for cause in [
            VaultTransferFailureCause::IntegrityMismatch,
            VaultTransferFailureCause::DestinationStorageInsufficient,
            VaultTransferFailureCause::ChannelUnavailable,
        ] {
            let (f, mut t) = advance(
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Transferring,
            );
            let outcome = t
                .fail(
                    VaultTransferOperationId::new(),
                    cause,
                    &snap_system(&f),
                    policy(),
                    at(200),
                )
                .unwrap();
            assert_eq!(
                outcome,
                VaultTransferOutcome::Applied {
                    effects: ending_effects(
                        &f,
                        VaultTransferAuditKind::Failed { cause },
                        VaultTransferNotificationKind::Failed { cause },
                        true,
                        false,
                    ),
                }
            );
            assert_eq!(t.phase(), VaultTransferPhase::Failed);
            cleanup_ok(&mut t, &f, 210);
        }
        for (channel, phase) in [
            (VaultTransferChannel::Local, VaultTransferPhase::Paired),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            ),
        ] {
            let (f, mut t) = advance(channel, phase);
            t.fail(
                VaultTransferOperationId::new(),
                VaultTransferFailureCause::ChannelUnavailable,
                &snap(&f, Some(f.destination)),
                policy(),
                at(200),
            )
            .unwrap();
            assert_eq!(t.phase(), VaultTransferPhase::Failed);
        }
        // Actor lạ chặn; terminal không fail lại.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        assert_eq!(
            t.fail(
                VaultTransferOperationId::new(),
                VaultTransferFailureCause::ChannelUnavailable,
                &snap(&f, Some(f.third)),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        t.fail(
            VaultTransferOperationId::new(),
            VaultTransferFailureCause::ChannelUnavailable,
            &snap_system(&f),
            policy(),
            at(200),
        )
        .unwrap();
        assert_eq!(
            t.fail(
                VaultTransferOperationId::new(),
                VaultTransferFailureCause::ChannelUnavailable,
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
    }

    #[test]
    fn invalidate_destination_revoked_each_phase_wipe() {
        for (channel, phase, cleanup_pending, wipe) in [
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::Paired,
                false,
                false,
            ),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Transferring,
                true,
                false,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
                true,
                false,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
                true,
                false,
            ),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::ReceivedVerified,
                true,
                true,
            ),
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::ReceivedVerified,
                false,
                true,
            ),
        ] {
            let (f, mut t) = advance(channel, phase);
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Revoked,
                None,
                OtherActiveVaultTransfer::ThisTransfer,
            );
            let outcome = t
                .invalidate_destination_revoked(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(200),
                )
                .unwrap();
            assert_eq!(
                outcome,
                VaultTransferOutcome::Applied {
                    effects: ending_effects(
                        &f,
                        VaultTransferAuditKind::InvalidatedDestinationRevoked,
                        VaultTransferNotificationKind::InvalidatedDestinationRevoked,
                        cleanup_pending,
                        wipe,
                    ),
                }
            );
            assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
            if cleanup_pending {
                assert!(t.is_active());
                cleanup_ok(&mut t, &f, 210);
            }
            assert!(!t.is_active());
        }
        // Đích chưa thu hồi không vô hiệu được; Completed/terminal
        // không vô hiệu.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::Transferring,
        );
        assert_eq!(
            t.invalidate_destination_revoked(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::DestinationNotTrusted)
        );
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Completed);
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.invalidate_destination_revoked(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
    }

    #[test]
    fn destination_revoked_blocks_progress_confirm_promote() {
        let f = fx();
        let mut registry = registry(&f);
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        confirm_ok(&mut t, &f, 130);
        let completion = promote_ready_ok(&mut t, &f, 131);
        revoke_in_registry(&f, &mut registry, f.destination, 140);
        // Promote đích thu hồi bị sổ chặn, con trỏ không dời.
        let snapshot = registry_snapshot(&f, &registry, AccountRestriction::None);
        assert_eq!(
            registry.promote_primary_internal(
                DeviceOperationId::new(),
                f.destination,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(150),
            ),
            Err(DeviceRegistryError::DestinationRevoked)
        );
        assert_eq!(registry.primary_device_id(), f.source);
        // Vô hiệu kèm wipe vì đã ReceivedVerified.
        let snapshot =
            snap_from_registry(&f, &registry, None, OtherActiveVaultTransfer::ThisTransfer);
        let outcome = t
            .invalidate_destination_revoked(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(160),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::InvalidatedDestinationRevoked,
                    VaultTransferNotificationKind::InvalidatedDestinationRevoked,
                    false,
                    true,
                ),
            }
        );
        // Tiến trình đích thu hồi ở Receiving bị chặn.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snapshot,
                TOTAL,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::DestinationRevoked)
        );
    }

    #[test]
    fn complete_promotion_rejections_and_pending_allowed() {
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::PromotePending,
        );
        effectuate_ok(&mut t, &f, 161 + PROMOTE_WINDOW);
        // Đích chưa máy chính / nguồn còn máy chính / actor nguồn.
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.destination,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::DestinationNotTrusted)
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.destination,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedPrimary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::SourceNotTrustedPrimary)
        );
        assert_eq!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snap_promoted(&f, Some(f.source)),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        // Hạn chế lạ/tài khoản lạ chặn; chờ đổi email không chặn
        // complete sau promote.
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::Unknown,
            f.destination,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::TrustedPrimary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::RestrictionUnknown)
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            f.destination,
            DeviceTrustState::Revoked,
            DeviceTrustState::TrustedPrimary,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snapshot,
                policy(),
                at(200)
            )
            .is_ok()
        );
        assert_eq!(t.phase(), VaultTransferPhase::Completed);
    }

    #[test]
    fn pending_email_and_inactive_cleanup_still_runs() {
        // Hủy/thất bại/vô hiệu/hết hạn/cleanup chạy khi chờ đổi
        // email và tài khoản không hoạt động; Unknown vẫn chặn.
        let pending_inactive = |f: &Fx, actor| {
            snap_custom(
                f,
                AccountState::Inactive,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                actor,
                OtherActiveVaultTransfer::ThisTransfer,
            )
        };
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        assert!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &pending_inactive(&f, Some(f.source)),
                policy(),
                at(200)
            )
            .is_ok()
        );
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        assert!(
            t.fail(
                VaultTransferOperationId::new(),
                VaultTransferFailureCause::ChannelUnavailable,
                &pending_inactive(&f, None),
                policy(),
                at(200)
            )
            .is_ok()
        );
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        assert!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &pending_inactive(&f, None),
                policy(),
                at(100 + TTL)
            )
            .is_ok()
        );
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        let operation = VaultTransferOperationId::new();
        assert!(
            t.confirm_relay_cleanup(
                operation,
                cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 210),
                &pending_inactive(&f, None),
                policy(),
                at(210),
            )
            .is_ok()
        );
        // Unknown ở tài khoản/hạn chế chặn cả dọn dẹp.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        for snapshot in [
            snap_custom(
                &f,
                AccountState::Unknown,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                None,
                OtherActiveVaultTransfer::ThisTransfer,
            ),
            snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::Unknown,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                None,
                OtherActiveVaultTransfer::ThisTransfer,
            ),
        ] {
            assert!(
                t.fail(
                    VaultTransferOperationId::new(),
                    VaultTransferFailureCause::ChannelUnavailable,
                    &snapshot,
                    policy(),
                    at(200)
                )
                .is_err()
            );
        }
        assert_eq!(t.phase(), VaultTransferPhase::Paired);
    }

    #[test]
    fn retry_create_sixth_exception_and_conflicts() {
        let f = fx();
        let (mut t, operation, _) = create_with_op(&f, VaultTransferChannel::StoreAndForward);
        let generation = t.generation();
        // Thử lại exact: grant + ghép cặp tươi cùng UUID, ảnh chụp
        // other = ThisTransfer, AlreadyApplied không hiệu ứng/ghi.
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing(
                    &f,
                    operation,
                    VaultTransferChannel::StoreAndForward,
                    at(110)
                ),
                &snapshot,
                source_session_binding(),
                policy(),
                at(110),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(t.last_event_at(), at(100));
        // Other khác ThisTransfer chặn thử lại.
        for other in [
            OtherActiveVaultTransfer::None,
            OtherActiveVaultTransfer::Other,
            OtherActiveVaultTransfer::Unknown,
        ] {
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.source),
                other,
            );
            assert_eq!(
                t.retry_create(
                    operation,
                    transfer_grant(&f, operation, f.destination, at(110)),
                    pairing(
                        &f,
                        operation,
                        VaultTransferChannel::StoreAndForward,
                        at(110)
                    ),
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(110)
                ),
                Err(VaultTransferError::OtherActiveTransfer)
            );
        }
        // Khác trục fingerprint trình bày thật: kênh, tổng,
        // consent, phương thức đều xung đột.
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing(&f, operation, VaultTransferChannel::RealtimeRelay, at(110)),
                &snapshot,
                source_session_binding(),
                policy(),
                at(110)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        let pairing_total = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            VaultTransferChannel::StoreAndForward,
            f.vault_snapshot,
            TOTAL + 1,
            TOTAL,
            MANIFEST_DIGEST,
            true,
            false,
            at(110),
            at(410),
            source_session_binding(),
        );
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing_total,
                &snapshot,
                source_session_binding(),
                policy(),
                at(110)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        let pairing_cellular = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            VaultTransferChannel::StoreAndForward,
            f.vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            true,
            true,
            at(110),
            at(410),
            source_session_binding(),
        );
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing_cellular,
                &snapshot,
                source_session_binding(),
                policy(),
                at(110)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        let grant_biometric = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::BiometricCurrentSet,
            Some(f.source),
            at(110),
            at(410),
            at(110),
        );
        assert_eq!(
            t.retry_create(
                operation,
                grant_biometric,
                pairing(
                    &f,
                    operation,
                    VaultTransferChannel::StoreAndForward,
                    at(110)
                ),
                &snapshot,
                source_session_binding(),
                policy(),
                at(110)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        // Chỉ TTL/retention của chính sách hiện hành đổi (cấu hình
        // server đổi sau khởi tạo) không phải trục trình bày:
        // fingerprint lấy giá trị đã áp nên thử lại exact vẫn
        // AlreadyApplied, không ghi/không hiệu ứng.
        for changed_policy in [
            VaultTransferPolicy {
                pairing_ttl_secs: TTL - 1,
                relay_session_ttl_secs: TTL - 1,
                ..policy()
            },
            VaultTransferPolicy {
                store_forward_retention_secs: RETENTION - 1,
                ..policy()
            },
            VaultTransferPolicy {
                pairing_ttl_secs: TTL - 1,
                relay_session_ttl_secs: TTL - 1,
                store_forward_retention_secs: RETENTION - 1,
                ..policy()
            },
        ] {
            assert_eq!(
                t.retry_create(
                    operation,
                    transfer_grant(&f, operation, f.destination, at(110)),
                    pairing(
                        &f,
                        operation,
                        VaultTransferChannel::StoreAndForward,
                        at(110)
                    ),
                    &snapshot,
                    source_session_binding(),
                    changed_policy,
                    at(110)
                ),
                Ok(VaultTransferOutcome::AlreadyApplied)
            );
        }
        assert_eq!(t.generation(), generation);
        assert_eq!(t.last_event_at(), at(100));
        // Grant tươi nhưng cửa sổ cũ (quan sát trước mốc ghi) bị chặn.
        let stale_grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(90),
            at(390),
            at(110),
        );
        assert_eq!(
            t.retry_create(
                operation,
                stale_grant,
                pairing(
                    &f,
                    operation,
                    VaultTransferChannel::StoreAndForward,
                    at(110)
                ),
                &snapshot,
                source_session_binding(),
                policy(),
                at(110)
            ),
            Err(VaultTransferError::GrantOutsideValidityWindow)
        );
        // A-B-A: sau begin, thử lại create không còn thao tác cuối
        // là xung đột ở domain (sổ tầng gọi chặn trước khi mint).
        begin_ok(&mut t, &f, 120);
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(130)),
                pairing(
                    &f,
                    operation,
                    VaultTransferChannel::StoreAndForward,
                    at(130)
                ),
                &snapshot,
                source_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
    }

    #[test]
    fn idempotency_retry_each_operation() {
        // Begin + progress exact; khác trục cùng định danh xung đột.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        let begin_operation = begin_ok(&mut t, &f, 110);
        assert_eq!(
            t.begin_transfer(begin_operation, &snap_source(&f), policy(), at(115)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        let progress_operation = progress_ok(&mut t, &f, f.source, TOTAL, 120);
        assert_eq!(
            t.report_progress(
                progress_operation,
                &snap_source(&f),
                TOTAL,
                policy(),
                at(125)
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.report_progress(progress_operation, &snap_source(&f), 50, policy(), at(125)),
            Err(VaultTransferError::OperationConflict)
        );
        // Mark stored exact với khẳng định tươi; khác thao tác gắn
        // trong khẳng định bị chặn trước AlreadyApplied.
        let mark_operation = mark_stored_ok(&mut t, &f, 130);
        assert_eq!(
            t.mark_stored(
                mark_operation,
                stored_assertion(&f, mark_operation, 135),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(135),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        let receipt_operation = begin_receipt_ok(&mut t, &f, 140);
        assert_eq!(
            t.begin_receipt(receipt_operation, &snap_destination(&f), policy(), at(145)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        progress_ok(&mut t, &f, f.destination, TOTAL, 150);
        // Confirm exact: AlreadyApplied không token lần hai.
        let confirm_operation = confirm_ok(&mut t, &f, 160);
        assert_eq!(
            t.confirm_receipt(
                confirm_operation,
                receipt_assertion(&f, confirm_operation, 165),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(165)
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        // Complete exact; actor khác cùng định danh xung đột.
        let complete_operation = complete_ok(&mut t, &f, 170);
        assert_eq!(
            t.complete_promotion(
                complete_operation,
                &snap_promoted(&f, Some(f.destination)),
                policy(),
                at(175)
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.complete_promotion(
                complete_operation,
                &snap_promoted(&f, None),
                policy(),
                at(175)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        // Cleanup exact đã kiểm ở vòng đời relay; cancel/fail/
        // invalidate/observe exact ở đây.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let operation = VaultTransferOperationId::new();
        t.cancel(
            operation,
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        assert_eq!(
            t.cancel(
                operation,
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(210)
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.cancel(
                operation,
                VaultTransferCancelReason::UserCancelled,
                &snap_destination(&f),
                policy(),
                at(210)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let operation = VaultTransferOperationId::new();
        t.fail(
            operation,
            VaultTransferFailureCause::IntegrityMismatch,
            &snap_system(&f),
            policy(),
            at(200),
        )
        .unwrap();
        assert_eq!(
            t.fail(
                operation,
                VaultTransferFailureCause::IntegrityMismatch,
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.fail(
                operation,
                VaultTransferFailureCause::ChannelUnavailable,
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let operation = VaultTransferOperationId::new();
        t.invalidate_destination_revoked(operation, &snapshot, policy(), at(200))
            .unwrap();
        assert_eq!(
            t.invalidate_destination_revoked(operation, &snapshot, policy(), at(210)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        // Định danh thao tác cuối trình cho loại thao tác khác là
        // xung đột, không phải thử lại (A-B-A phía domain).
        assert_eq!(
            t.observe_time(operation, &snap_system(&f), policy(), at(220)),
            Err(VaultTransferError::OperationConflict)
        );
    }

    #[test]
    fn rejection_does_not_consume_operation_id() {
        // Bị từ chối không tiêu hao định danh: trình lại cùng định
        // danh với bằng chứng/ảnh chụp đúng thì qua (grant/khẳng
        // định đã trình bị cháy, phải tươi).
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let operation = VaultTransferOperationId::new();
        let bad = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            VaultSnapshotId::new(),
            TOTAL,
            at(130),
            at(430),
            source_session_binding(),
        );
        assert_eq!(
            t.mark_stored(
                operation,
                bad,
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        assert!(
            t.mark_stored(
                operation,
                stored_assertion(&f, operation, 130),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130),
            )
            .is_ok()
        );
        assert_eq!(t.phase(), VaultTransferPhase::StoredOnRelay);
    }

    #[test]
    fn generation_max_overflow_retry_nochange() {
        let (f, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::Transferring,
        );
        let mut record = t.to_record();
        record.generation = u64::MAX;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .base_generation = u64::MAX - 1;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_generation = u64::MAX;
        let progress_operation = record.last_operation.as_ref().unwrap().id;
        let mut t = rehydrate_record(record, 200).unwrap();
        assert_eq!(t.generation(), u64::MAX);
        // Thử lại exact và NoChange vẫn chạy ở generation MAX.
        assert_eq!(
            t.report_progress(progress_operation, &snap_source(&f), 40, policy(), at(200)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                40,
                policy(),
                at(200)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        // Ghi mới tràn generation: Overflow, trạng thái không đổi.
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                50,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::Overflow)
        );
        assert_eq!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::Overflow)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        assert_eq!(t.sent_bytes(), 40);
        assert_eq!(t.generation(), u64::MAX);
    }

    #[test]
    fn atomicity_rejections_preserve_state_and_pointer() {
        let f = fx();
        let mut registry = registry(&f);
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let generation = t.generation();
        let last_id = t.last_operation().id;
        // Confirm khẳng định sai: không pha/generation/thao tác cuối.
        let operation = VaultTransferOperationId::new();
        let bad = VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.destination,
            VaultSnapshotId::new(),
            TOTAL,
            at(130),
            at(430),
            destination_session_binding(),
        );
        assert!(
            t.confirm_receipt(
                operation,
                bad,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130)
            )
            .is_err()
        );
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        assert_eq!(t.generation(), generation);
        assert_eq!(t.last_operation().id, last_id);
        assert_eq!(registry.primary_device_id(), f.source);
        // Confirm đúng rồi promote bị chặn hạn chế chờ đổi email:
        // con trỏ không dời, complete không qua, thử lại promote
        // hạn chế None bằng token tươi từ confirm... token đã tiêu
        // hao ở lần promote bị chặn phía domain nên giao dịch tầng
        // gọi phải hủy toàn bộ; ở đây kiểm con trỏ + pha giữ nguyên
        // và vô hiệu đích thu hồi vẫn là đường dọn.
        confirm_ok(&mut t, &f, 140);
        let completion = promote_ready_ok(&mut t, &f, 141);
        let snapshot = registry_snapshot(
            &f,
            &registry,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        assert_eq!(
            registry.promote_primary_internal(
                DeviceOperationId::new(),
                f.destination,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(150),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(registry.primary_device_id(), f.source);
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
    }

    #[test]
    fn token_axes_promote_exact_retry_receipt() {
        let f = fx();
        let mut registry = registry(&f);
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        confirm_ok(&mut t, &f, 130);
        let completion = promote_ready_ok(&mut t, &f, 131);
        assert_eq!(completion.account_id(), f.account);
        assert_eq!(completion.transfer_id(), f.transfer);
        assert_eq!(completion.source_device_id(), f.source);
        assert_eq!(completion.destination_device_id(), f.destination);
        assert_eq!(completion.vault_snapshot_id(), f.vault_snapshot);
        assert_eq!(completion.method(), ReauthenticationMethod::VaultPassword);
        let operation = promote_ok(&f, &mut registry, completion, 140);
        // Thử lại promote exact bằng biên nhận ExactRetry tươi.
        let snapshot = registry_snapshot(&f, &registry, AccountRestriction::None);
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification_with_session(
            f.account,
            operation,
            PrimaryTransferPath::DirectTransfer,
            f.source,
            f.destination,
            f.vault_snapshot,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            at(150),
            at(450),
            presenter_session_binding(),
        );
        assert_eq!(
            registry.promote_primary(
                operation,
                f.destination,
                &snapshot,
                PromotionEvidence::ExactRetry { receipt },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(150),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        complete_ok(&mut t, &f, 160);
        assert_eq!(t.phase(), VaultTransferPhase::Completed);
    }

    #[test]
    fn rehydrate_roundtrip_all_phases_channels_cleanup() {
        let mut records = Vec::new();
        for channel in [
            VaultTransferChannel::Local,
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            for phase in [
                VaultTransferPhase::Paired,
                VaultTransferPhase::Transferring,
                VaultTransferPhase::ReceivedVerified,
                VaultTransferPhase::Completed,
            ] {
                let (_, t) = advance(channel, phase);
                records.push(t.to_record());
            }
        }
        for phase in [
            VaultTransferPhase::StoredOnRelay,
            VaultTransferPhase::Receiving,
        ] {
            let (_, t) = advance(VaultTransferChannel::StoreAndForward, phase);
            records.push(t.to_record());
        }
        // Terminal từng loại + cleanup Pending/Confirmed/NotRequired.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        records.push(t.to_record());
        cleanup_ok(&mut t, &f, 210);
        records.push(t.to_record());
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            at(100 + TTL),
        )
        .unwrap();
        records.push(t.to_record());
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        t.invalidate_destination_revoked(
            VaultTransferOperationId::new(),
            &snapshot,
            policy(),
            at(200),
        )
        .unwrap();
        records.push(t.to_record());
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        t.fail(
            VaultTransferOperationId::new(),
            VaultTransferFailureCause::IntegrityMismatch,
            &snap_system(&f),
            policy(),
            at(200),
        )
        .unwrap();
        records.push(t.to_record());
        // Completed relay cleanup Confirmed.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        records.push(t.to_record());
        cleanup_ok(&mut t, &f, 200);
        records.push(t.to_record());

        for record in records {
            let phase = record.phase;
            let generation = record.generation;
            let cleanup = record.relay_cleanup;
            let channel = record.channel;
            // Chính sách hiện hành khác TTL/retention/trần không
            // phán lịch sử.
            let expected = binding_of(&record);
            let restored = VaultTransfer::rehydrate(
                record,
                &expected,
                VaultTransferPolicy {
                    max_evidence_window_secs: 60,
                    pairing_ttl_secs: 60,
                    relay_session_ttl_secs: 60,
                    store_forward_retention_secs: 60,
                    received_verified_ttl_secs: 120,
                    promote_cancellation_window_secs: 60,
                },
                at(100 + TTL + RETENTION),
            )
            .unwrap();
            assert_eq!(restored.phase(), phase);
            assert_eq!(restored.generation(), generation);
            assert_eq!(restored.relay_cleanup_state(), cleanup);
            assert_eq!(restored.channel(), channel);
        }
    }

    #[test]
    fn rehydrate_binding_mismatch_each_axis_and_policy() {
        let (f, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::Transferring,
        );
        let base = t.to_record();
        for expected in [
            ExpectedVaultTransferBinding {
                account_id: f.other_account,
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                transfer_id: VaultTransferId::new(),
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                generation: base.generation + 1,
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                source_device_id: f.third,
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                destination_device_id: f.third,
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                channel: VaultTransferChannel::RealtimeRelay,
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                total_bytes: base.total_bytes + 1,
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                declared_vault_ciphertext_bytes: base.declared_vault_ciphertext_bytes + 1,
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                manifest_digest: [8; 32],
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                pairing_deadline: at(base.pairing_deadline.get() + 1),
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                relay_deadline: Some(at(86_500)),
                ..binding_of(&base)
            },
            ExpectedVaultTransferBinding {
                retention_deadline: Some(at(86_500)),
                ..binding_of(&base)
            },
        ] {
            assert_eq!(
                VaultTransfer::rehydrate(clone_record(&base), &expected, policy(), at(200)).err(),
                Some(VaultTransferError::SnapshotMismatch)
            );
        }
        // Chính sách không hợp lệ chặn trước cả bản ghi tốt.
        assert_eq!(
            VaultTransfer::rehydrate(
                clone_record(&base),
                &binding_of(&base),
                VaultTransferPolicy {
                    pairing_ttl_secs: 0,
                    relay_session_ttl_secs: 0,
                    ..policy()
                },
                at(200),
            )
            .err(),
            Some(VaultTransferError::InvalidPolicy)
        );
        // Mốc sự kiện cuối sau now khi còn active là bản ghi hỏng.
        assert_eq!(
            rehydrate_record(clone_record(&base), 119).err(),
            Some(VaultTransferError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_corrupt_table() {
        // Nền lưu tạm Receiving nhận dở, mốc 150, generation 6.
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let base = t.to_record();
        assert!(rehydrate_record(clone_record(&base), 200).is_ok());
        let mut corrupt: Vec<VaultTransferRecord> = Vec::new();
        let mut push = |mutate: &dyn Fn(&mut VaultTransferRecord)| {
            let mut record = clone_record(&base);
            mutate(&mut record);
            corrupt.push(record);
        };
        push(&|r| r.generation = 0);
        push(&|r| r.destination_device_id = r.source_device_id);
        push(&|r| r.total_bytes = 0);
        push(&|r| r.sent_bytes = TOTAL + 1);
        push(&|r| r.received_bytes = TOTAL + 1);
        push(&|r| r.method = ReauthenticationMethod::RecoveryKey);
        push(&|r| r.method = ReauthenticationMethod::Unknown);
        push(&|r| r.pairing_ttl_secs = 0);
        push(&|r| r.store_forward_retention_secs = -1);
        push(&|r| r.relay_consent = false);
        push(&|r| r.pairing_deadline = at(r.pairing_deadline.get() + 1));
        push(&|r| r.retention_deadline = None);
        push(&|r| r.stored_at = None);
        push(&|r| r.retention_deadline = Some(at(r.retention_deadline.unwrap().get() + 1)));
        push(&|r| r.stored_at = Some(at(99)));
        push(&|r| r.created_at = at(200));
        push(&|r| r.last_operation = None);
        push(&|r| r.last_operation.as_mut().unwrap().recorded_at = at(149));
        push(&|r| {
            r.last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_phase = VaultTransferPhase::StoredOnRelay
        });
        push(&|r| {
            r.last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_relay_cleanup = RelayCleanupState::Pending
        });
        push(&|r| {
            r.last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_sent_bytes = 99
        });
        push(&|r| {
            r.last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_received_bytes = 41
        });
        push(&|r| {
            r.last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .base_generation = 0
        });
        push(&|r| {
            r.last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_generation = 99
        });
        // Nâng generation kèm fingerprint khớp số mới nhưng sàn/
        // lịch sử pha không đổi: fingerprint kết quả khớp, sàn vẫn
        // qua vì generation cao hơn sàn là hợp lệ về tối thiểu;
        // ca hỏng thật là hạ dưới sàn ở dưới. Ở đây đổi actor
        // fingerprint tiến trình thành máy nguồn.
        push(&|r| {
            if let VaultTransferFingerprintKind::ReportProgress {
                actor_device_id, ..
            } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
            {
                *actor_device_id = r.source_device_id;
            }
        });
        push(&|r| r.relay_cleanup = RelayCleanupState::Pending);
        push(&|r| r.phase = VaultTransferPhase::StoredOnRelay);
        push(&|r| r.channel = VaultTransferChannel::Local);
        push(&|r| r.channel = VaultTransferChannel::RealtimeRelay);
        for record in corrupt {
            assert_eq!(
                rehydrate_record(record, 200).err(),
                Some(VaultTransferError::InvalidRecord)
            );
        }

        // Pha/kênh/cleanup không tương thích trên nền khác.
        let (_, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Completed);
        let mut record = t.to_record();
        record.relay_cleanup = RelayCleanupState::Pending;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_relay_cleanup = RelayCleanupState::Pending;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );

        let (_, t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        let mut record = t.to_record();
        record.relay_cleanup = RelayCleanupState::NotRequired;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_relay_cleanup = RelayCleanupState::NotRequired;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );

        // ReceivedVerified trục nhận chưa đủ / mốc confirm tại hạn.
        let (_, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let base = t.to_record();
        let mut record = clone_record(&base);
        record.received_bytes = TOTAL - 1;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_received_bytes = TOTAL - 1;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        record.last_event_at = record.pairing_deadline;
        record.last_operation.as_mut().unwrap().recorded_at = record.pairing_deadline;
        assert_eq!(
            rehydrate_record(record, 100 + TTL).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // StoredOnRelay thiếu retention / nhận dở ở StoredOnRelay.
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let base = t.to_record();
        let mut record = clone_record(&base);
        record.received_bytes = 1;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_received_bytes = 1;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Paired có tiến trình / fingerprint create lệch trục.
        let (_, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let base = t.to_record();
        let mut record = clone_record(&base);
        record.sent_bytes = 1;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_sent_bytes = 1;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        if let VaultTransferFingerprintKind::Create { total_bytes, .. } =
            &mut record.last_operation.as_mut().unwrap().fingerprint.kind
        {
            *total_bytes = TOTAL + 1;
        }
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Terminal lưu tạm đã lưu mà gửi dở là bất khả thi:
        // lịch sử thật Receiving (gửi đủ 100, nhận 40, đã lưu)
        // hủy ở 200 -> Cancelled/cleanup Pending dựng lại Ok;
        // hạ trục gửi xuống 50 (kèm fingerprint kết quả khớp)
        // thì InvalidRecord dù received 40 > 0.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_destination(&f),
            policy(),
            at(200),
        )
        .unwrap();
        let base = t.to_record();
        assert_eq!(base.phase, VaultTransferPhase::Cancelled);
        assert_eq!(base.channel, VaultTransferChannel::StoreAndForward);
        assert_eq!(base.relay_cleanup, RelayCleanupState::Pending);
        assert_eq!(base.total_bytes, TOTAL);
        assert_eq!(base.sent_bytes, TOTAL);
        assert_eq!(base.received_bytes, 40);
        assert!(base.stored_at.is_some());
        assert!(rehydrate_record(clone_record(&base), 210).is_ok());
        let mut record = clone_record(&base);
        record.sent_bytes = 50;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_sent_bytes = 50;
        assert_eq!(
            rehydrate_record(record, 210).err(),
            Some(VaultTransferError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_generation_floor() {
        // Receiving nhận dở sàn 6: hạ generation + fingerprint khớp
        // số hạ vẫn hỏng.
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let mut record = t.to_record();
        assert_eq!(record.generation, 6);
        record.generation = 5;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .base_generation = 4;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_generation = 5;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Completed lưu tạm cleanup Confirmed sàn 11 (thêm khởi
        // tạo + effectuate promote).
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Completed,
        );
        cleanup_ok(&mut t, &f, 200);
        let mut record = t.to_record();
        assert_eq!(record.generation, 11);
        record.generation = 10;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .base_generation = 9;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_generation = 10;
        assert_eq!(
            rehydrate_record(record, 300).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // ReceivedVerified trực tiếp sàn 4.
        let (_, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let mut record = t.to_record();
        assert_eq!(record.generation, 4);
        record.generation = 3;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .base_generation = 2;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_generation = 3;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
    }

    #[test]
    fn closure_state_each_phase_cleanup() {
        for (channel, phase) in [
            (VaultTransferChannel::Local, VaultTransferPhase::Paired),
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::Transferring,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            ),
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::ReceivedVerified,
            ),
            (VaultTransferChannel::Local, VaultTransferPhase::Completed),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Completed,
            ),
        ] {
            let (_, t) = advance(channel, phase);
            let expected = if phase == VaultTransferPhase::Completed
                && channel == VaultTransferChannel::Local
            {
                ActiveVaultTransferState::None
            } else {
                ActiveVaultTransferState::Active
            };
            assert_eq!(t.closure_state(), expected, "{channel:?} {phase:?}");
            assert_eq!(t.is_active(), expected == ActiveVaultTransferState::Active);
        }
        // Terminal cleanup Pending vẫn Active; Confirmed/NotRequired None.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        assert_eq!(t.closure_state(), ActiveVaultTransferState::Active);
        cleanup_ok(&mut t, &f, 210);
        assert_eq!(t.closure_state(), ActiveVaultTransferState::None);
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        assert_eq!(t.closure_state(), ActiveVaultTransferState::None);
    }

    #[test]
    fn public_code_display_debug_redacted() {
        let errors = [
            VaultTransferError::InvalidPolicy,
            VaultTransferError::ClockRollback,
            VaultTransferError::SnapshotMismatch,
            VaultTransferError::AccountNotActive,
            VaultTransferError::AccountStateUnknown,
            VaultTransferError::AccountRestricted,
            VaultTransferError::RestrictionUnknown,
            VaultTransferError::SourceNotTrustedPrimary,
            VaultTransferError::DestinationNotTrusted,
            VaultTransferError::DestinationRevoked,
            VaultTransferError::ActorNotAuthorized,
            VaultTransferError::OtherActiveTransfer,
            VaultTransferError::OperationConflict,
            VaultTransferError::GrantMismatch,
            VaultTransferError::ObligationsMismatch,
            VaultTransferError::GrantMethodNotAllowed,
            VaultTransferError::GrantWindowTooLong,
            VaultTransferError::GrantOutsideValidityWindow,
            VaultTransferError::AssertionMismatch,
            VaultTransferError::AssertionWindowTooLong,
            VaultTransferError::AssertionOutsideValidityWindow,
            VaultTransferError::RelayConsentRequired,
            VaultTransferError::InvalidTotalBytes,
            VaultTransferError::InvalidPhase,
            VaultTransferError::ProgressIncomplete,
            VaultTransferError::ProgressRegression,
            VaultTransferError::ProgressExceedsTotal,
            VaultTransferError::SessionExpired,
            VaultTransferError::RetentionExpired,
            VaultTransferError::Overflow,
            VaultTransferError::InvalidRecord,
        ];
        for error in errors {
            assert_eq!(error.public_code(), "vault.transfer_not_available");
            assert_eq!(error.to_string(), "vault transfer not available");
            assert_eq!(format!("{error:?}"), "VaultTransferError (..)");
        }
        // Sentinel: Debug không lộ định danh nào.
        let f = fx();
        let sentinels = [
            f.account.to_string(),
            f.source.to_string(),
            f.destination.to_string(),
            f.transfer.to_string(),
            f.vault_snapshot.to_string(),
        ];
        let (mut t, _, effects) = create_with_op(&f, VaultTransferChannel::Local);
        let debug = format!("{t:?}");
        assert_eq!(debug, "VaultTransfer(generation=1)");
        for sentinel in &sentinels {
            assert!(!debug.contains(sentinel));
            assert!(!format!("{effects:?}").contains(sentinel));
            assert!(!format!("{:?}", t.to_record()).contains(sentinel));
            assert!(!format!("{:?}", t.last_operation()).contains(sentinel));
        }
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let operation = VaultTransferOperationId::new();
        let assertion = receipt_assertion(&f, operation, 130);
        assert_eq!(
            format!("{assertion:?}"),
            "VerifiedVaultReceiptIntegrityAssertion (..)"
        );
        let outcome = t
            .confirm_receipt(
                operation,
                assertion,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130),
            )
            .unwrap();
        for sentinel in &sentinels {
            assert!(!format!("{outcome:?}").contains(sentinel));
        }
        let pairing = pairing(
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::Local,
            at(100),
        );
        assert_eq!(format!("{pairing:?}"), "VerifiedVaultPairingAssertion (..)");
        let stored = stored_assertion(&f, VaultTransferOperationId::new(), 100);
        assert_eq!(format!("{stored:?}"), "VerifiedRelayStoredAssertion (..)");
        let cleanup = cleanup_assertion(
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::Local,
            100,
        );
        assert_eq!(format!("{cleanup:?}"), "VerifiedRelayCleanupAssertion (..)");
    }

    #[test]
    fn assertion_window_exact_cap_and_floor() {
        // Mark stored đúng trần cửa sổ được chấp nhận.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.vault_snapshot,
            TOTAL,
            at(130),
            at(130 + CAP),
            source_session_binding(),
        );
        assert!(
            t.mark_stored(
                operation,
                assertion,
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130 + CAP - 1),
            )
            .is_ok()
        );
        assert_eq!(t.retention_deadline(), Some(at(130 + CAP - 1 + RETENTION)));
        // Cleanup khẳng định lệch kênh/thao tác/cửa sổ bị chặn.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                operation,
                cleanup_assertion(&f, operation, VaultTransferChannel::StoreAndForward, 200),
                &snap_system(&f),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayCleanupAssertion::from_server_verification(
            f.account,
            f.transfer,
            operation,
            VaultTransferChannel::RealtimeRelay,
            at(200),
            at(200 + CAP + 1),
        );
        assert_eq!(
            t.confirm_relay_cleanup(operation, assertion, &snap_system(&f), policy(), at(200)),
            Err(VaultTransferError::AssertionWindowTooLong)
        );
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayCleanupAssertion::from_server_verification(
            f.account,
            f.transfer,
            operation,
            VaultTransferChannel::RealtimeRelay,
            at(100),
            at(400),
        );
        assert_eq!(
            t.confirm_relay_cleanup(operation, assertion, &snap_system(&f), policy(), at(200)),
            Err(VaultTransferError::AssertionOutsideValidityWindow)
        );
        cleanup_ok(&mut t, &f, 200);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn random_history_invariants_240_steps() {
        // LCG seed cố định: thao tác hợp lệ/không hợp lệ xen kẽ,
        // đồng hồ đơn điệu, kiểm bất biến sau mỗi bước.
        let mut state: u64 = 0x5eed_02a0_2026_1220;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        let channels = [
            VaultTransferChannel::Local,
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ];
        let mut round = 0usize;
        let mut f = fx();
        let mut t = create_ok(&f, channels[0]);
        let mut now: i64 = 100;
        for step in 0..240 {
            now += i64::from(next() % 40);
            let before_generation = t.generation();
            let before_phase = t.phase();
            let before_sent = t.sent_bytes();
            let before_received = t.received_bytes();
            let operation = VaultTransferOperationId::new();
            let actor =
                [Some(f.source), Some(f.destination), None, Some(f.third)][(next() % 4) as usize];
            let destination_trust = if next() % 8 == 0 {
                DeviceTrustState::Revoked
            } else {
                DeviceTrustState::TrustedSecondary
            };
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                destination_trust,
                actor,
                OtherActiveVaultTransfer::ThisTransfer,
            );
            let result = match next() % 10 {
                0 => t.begin_transfer(operation, &snapshot, policy(), at(now)),
                1 => t.report_progress(
                    operation,
                    &snapshot,
                    u64::from(next() % 130),
                    policy(),
                    at(now),
                ),
                2 => t.mark_stored(
                    operation,
                    stored_assertion(&f, operation, now),
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(now),
                ),
                3 => t.begin_receipt(operation, &snapshot, policy(), at(now)),
                4 => t.confirm_receipt(
                    operation,
                    receipt_assertion(&f, operation, now),
                    &snapshot,
                    destination_session_binding(),
                    policy(),
                    at(now),
                ),
                5 => t.cancel(
                    operation,
                    VaultTransferCancelReason::UserCancelled,
                    &snapshot,
                    policy(),
                    at(now),
                ),
                6 => t.fail(
                    operation,
                    VaultTransferFailureCause::ChannelUnavailable,
                    &snapshot,
                    policy(),
                    at(now),
                ),
                7 => t.invalidate_destination_revoked(operation, &snapshot, policy(), at(now)),
                8 => t.observe_time(operation, &snapshot, policy(), at(now)),
                _ => {
                    let channel = t.channel();
                    t.confirm_relay_cleanup(
                        operation,
                        cleanup_assertion(&f, operation, channel, now),
                        &snapshot,
                        policy(),
                        at(now),
                    )
                }
            };
            match &result {
                Ok(VaultTransferOutcome::Applied { effects })
                | Ok(VaultTransferOutcome::ReceiptVerified { effects })
                | Ok(VaultTransferOutcome::PromoteReady { effects, .. }) => {
                    assert_eq!(t.generation(), before_generation + 1, "step {step}");
                    if !effects.is_empty() {
                        assert!(matches!(
                            effects[0],
                            VaultTransferEffect::RecordAudit { .. }
                        ));
                    }
                }
                Ok(VaultTransferOutcome::NoChange | VaultTransferOutcome::AlreadyApplied) => {
                    assert_eq!(t.generation(), before_generation, "step {step}");
                    assert_eq!(t.phase(), before_phase, "step {step}");
                }
                Err(_) => {
                    assert_eq!(t.generation(), before_generation, "step {step}");
                    assert_eq!(t.phase(), before_phase, "step {step}");
                    assert_eq!(t.sent_bytes(), before_sent, "step {step}");
                    assert_eq!(t.received_bytes(), before_received, "step {step}");
                }
            }
            assert!(t.sent_bytes() <= t.total_bytes());
            assert!(t.received_bytes() <= t.total_bytes());
            assert!(t.sent_bytes() >= before_sent);
            if t.phase() != VaultTransferPhase::Receiving
                || before_phase != VaultTransferPhase::StoredOnRelay
            {
                assert!(
                    t.received_bytes() >= before_received
                        || t.phase() == VaultTransferPhase::Receiving
                );
            }
            assert_eq!(
                t.is_active(),
                t.closure_state() == ActiveVaultTransferState::Active
            );
            if t.channel() == VaultTransferChannel::Local {
                assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
            }
            if matches!(
                t.phase(),
                VaultTransferPhase::StoredOnRelay | VaultTransferPhase::Receiving
            ) {
                assert_eq!(t.channel(), VaultTransferChannel::StoreAndForward);
            }
            if matches!(
                t.phase(),
                VaultTransferPhase::ReceivedVerified
                    | VaultTransferPhase::PromotePending
                    | VaultTransferPhase::Completed
            ) {
                assert_eq!(t.sent_bytes(), t.total_bytes());
                assert_eq!(t.received_bytes(), t.total_bytes());
            }
            // Bản ghi luôn dựng lại được ở mốc hiện tại khi còn
            // active, và ở mốc xa khi đã kết thúc.
            let record = t.to_record();
            let rehydrate_now = if t.is_active() {
                now
            } else {
                now + TTL + RETENTION
            };
            assert!(
                rehydrate_record(record, rehydrate_now).is_ok(),
                "step {step}"
            );
            if !t.is_active() {
                round += 1;
                f = fx();
                now = 100;
                t = create_ok(&f, channels[round % channels.len()]);
            }
        }
    }

    /// Security PoC (BLOCK): cleanup `Confirmed` chỉ đến được qua
    /// một lần ghi `confirm_relay_cleanup` riêng; ngoài đường lưu
    /// tạm đã xác minh nhận đủ (xác nhận dọn sớm rồi thao tác sau
    /// giữ nguyên `Confirmed`, kiểm ở test matrix cleanup), thao
    /// tác cuối của bản ghi `Confirmed` bắt buộc là
    /// `ConfirmRelayCleanup`. Lấy bản ghi thật đã xác nhận dọn rồi
    /// chỉ tráo loại fingerprint thao tác cuối về thao tác kết thúc
    /// (complete/cancel/fail/expire/invalidate — các thao tác này
    /// chỉ tạo cleanup `Pending`, không bao giờ `Confirmed`) mà
    /// giữ nguyên pha/cleanup/tiến trình/`generation`/fingerprint
    /// kết quả: bản ghi bất khả thi như vậy phải `InvalidRecord`,
    /// không được dựng lại thành chuyển đã báo xóa relay mà không
    /// có lần ghi xác nhận dọn nào trong fingerprint.
    #[test]
    fn security_poc_rehydrate_confirmed_cleanup_requires_cleanup_last_operation() {
        let mut accepted: Vec<&str> = Vec::new();
        let mut check = |label: &'static str,
                         mut record: VaultTransferRecord,
                         kind: VaultTransferFingerprintKind,
                         now: i64| {
            assert_eq!(record.relay_cleanup, RelayCleanupState::Confirmed);
            record.last_operation.as_mut().unwrap().fingerprint.kind = kind;
            if rehydrate_record(record, now).is_ok() {
                accepted.push(label);
            }
        };

        // Completed + Confirmed, thao tác cuối tráo thành complete.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        cleanup_ok(&mut t, &f, 180);
        check(
            "completed/complete",
            t.to_record(),
            VaultTransferFingerprintKind::CompletePromotion {
                actor_device_id: Some(f.destination),
            },
            300,
        );

        // Cancelled + Confirmed, thao tác cuối tráo thành cancel.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        cleanup_ok(&mut t, &f, 210);
        check(
            "cancelled/cancel",
            t.to_record(),
            VaultTransferFingerprintKind::Cancel {
                actor_device_id: f.source,
                reason: VaultTransferCancelReason::UserCancelled,
            },
            300,
        );

        // Failed + Confirmed, thao tác cuối tráo thành fail.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.fail(
            VaultTransferOperationId::new(),
            VaultTransferFailureCause::ChannelUnavailable,
            &snap_system(&f),
            policy(),
            at(200),
        )
        .unwrap();
        cleanup_ok(&mut t, &f, 210);
        check(
            "failed/fail",
            t.to_record(),
            VaultTransferFingerprintKind::Fail {
                actor_device_id: None,
                cause: VaultTransferFailureCause::ChannelUnavailable,
            },
            300,
        );

        // Expired + Confirmed, thao tác cuối tráo thành observe.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            at(100 + TTL),
        )
        .unwrap();
        cleanup_ok(&mut t, &f, 100 + TTL + 10);
        check(
            "expired/observe",
            t.to_record(),
            VaultTransferFingerprintKind::ObserveTime {
                actor_device_id: None,
            },
            100 + TTL + 100,
        );

        // Invalidated (sau ReceivedVerified) + Confirmed, thao tác
        // cuối tráo thành invalidate.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::ReceivedVerified,
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        t.invalidate_destination_revoked(
            VaultTransferOperationId::new(),
            &snapshot,
            policy(),
            at(200),
        )
        .unwrap();
        cleanup_ok(&mut t, &f, 210);
        check(
            "invalidated/invalidate",
            t.to_record(),
            VaultTransferFingerprintKind::InvalidateDestinationRevoked {
                actor_device_id: None,
            },
            300,
        );

        assert!(
            accepted.is_empty(),
            "rehydrate accepted Confirmed cleanup without ConfirmRelayCleanup \
             last operation: {accepted:?}"
        );
    }

    /// Security PoC (recheck BLOCK): sửa tương đương hai chiều
    /// `Confirmed`/`ConfirmRelayCleanup` phải giữ lịch sử thật và
    /// chặn transplant gần (pha/cleanup/kênh/actor/sàn
    /// `generation`), nhưng không được che ràng buộc của thao tác
    /// kết thúc bị cleanup ghi đè. Riêng `Expired` chỉ tới qua
    /// `observe_time` tại/sau hạn governing (hạn phiên khi chưa
    /// lưu tạm, hạn retention khi đã lưu), rồi cleanup mới ghi
    /// sau đó; vì vậy bản ghi `Expired` + `Confirmed` +
    /// `ConfirmRelayCleanup` mà mốc sự kiện cuối trước hạn
    /// governing là bất khả thi, kể cả khi nâng `generation` qua
    /// sàn. Đúng mốc hạn vẫn hợp lệ (observe + cleanup cùng giây).
    #[test]
    fn security_poc_recheck_confirmed_cleanup_expired_before_governing_deadline() {
        let mut accepted: Vec<&str> = Vec::new();
        let mut check_invalid = |label: &'static str, record: VaultTransferRecord, now: i64| {
            if rehydrate_record(record, now).is_ok() {
                accepted.push(label);
            }
        };

        // Lịch sử Expired + Confirmed thật ở bốn đường tới hạn:
        // baseline và biên đúng hạn dựng lại Ok, trước hạn 1 giây
        // phải InvalidRecord.
        for (label, raised_label, channel, phase) in [
            (
                "expired/realtime-transferring-before-session-deadline",
                "expired/realtime-transferring-raised-generation",
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Transferring,
            ),
            (
                "expired/store-forward-transferring-before-session-deadline",
                "expired/store-forward-transferring-raised-generation",
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Transferring,
            ),
            (
                "expired/store-forward-stored-before-retention-deadline",
                "expired/store-forward-stored-raised-generation",
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                "expired/store-forward-receiving-before-retention-deadline",
                "expired/store-forward-receiving-raised-generation",
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            ),
        ] {
            let (f, mut t) = advance(channel, phase);
            let deadline = t.retention_deadline().unwrap_or_else(|| {
                if phase == VaultTransferPhase::Transferring {
                    t.upload_deadline()
                        .or(t.relay_deadline())
                        .unwrap_or_else(|| t.pairing_deadline())
                } else {
                    t.pairing_deadline()
                }
            });
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                deadline,
            )
            .unwrap();
            cleanup_ok(&mut t, &f, deadline.get() + 10);
            let base = t.to_record();
            assert_eq!(base.phase, VaultTransferPhase::Expired);
            assert_eq!(base.relay_cleanup, RelayCleanupState::Confirmed);
            assert!(matches!(
                base.last_operation.as_ref().unwrap().fingerprint.kind,
                VaultTransferFingerprintKind::ConfirmRelayCleanup { .. }
            ));
            assert!(rehydrate_record(clone_record(&base), deadline.get() + 100).is_ok());

            // Observe tại đúng hạn rồi cleanup cùng giây là lịch
            // sử thật khả thi, không được chặn quá tay.
            let mut record = clone_record(&base);
            record.last_event_at = deadline;
            record.last_operation.as_mut().unwrap().recorded_at = deadline;
            assert!(rehydrate_record(record, deadline.get() + 100).is_ok());

            let mut record = clone_record(&base);
            record.last_event_at = at(deadline.get() - 1);
            record.last_operation.as_mut().unwrap().recorded_at = at(deadline.get() - 1);
            check_invalid(label, clone_record(&record), deadline.get() + 100);

            // Nâng generation qua sàn không chữa được mốc bất khả
            // thi.
            record.generation += 10;
            let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
            fingerprint.base_generation += 10;
            fingerprint.resulting_generation += 10;
            check_invalid(raised_label, record, deadline.get() + 100);
        }

        // Đối chứng transplant gần trên Completed + Confirmed thật:
        // baseline/actor trong cặp/nâng generation Ok; sai
        // cleanup/pha/kênh/actor hoặc dưới sàn phải hỏng.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        cleanup_ok(&mut t, &f, 180);
        let base = t.to_record();
        assert_eq!(base.generation, 8);
        assert!(rehydrate_record(clone_record(&base), 300).is_ok());
        for actor in [Some(f.source), Some(f.destination)] {
            let mut record = clone_record(&base);
            record.last_operation.as_mut().unwrap().fingerprint.kind =
                VaultTransferFingerprintKind::ConfirmRelayCleanup {
                    actor_device_id: actor,
                    channel: VaultTransferChannel::RealtimeRelay,
                };
            assert!(rehydrate_record(record, 300).is_ok());
        }
        let mut record = clone_record(&base);
        record.generation = 9;
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.base_generation = 8;
        fingerprint.resulting_generation = 9;
        assert!(rehydrate_record(record, 300).is_ok());

        for (label, cleanup) in [
            (
                "completed/cleanup-kind-but-pending",
                RelayCleanupState::Pending,
            ),
            (
                "completed/cleanup-kind-but-not-required",
                RelayCleanupState::NotRequired,
            ),
        ] {
            let mut record = clone_record(&base);
            record.relay_cleanup = cleanup;
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_relay_cleanup = cleanup;
            check_invalid(label, record, 300);
        }

        let mut record = clone_record(&base);
        record.phase = VaultTransferPhase::ReceivedVerified;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_phase = VaultTransferPhase::ReceivedVerified;
        check_invalid("received-verified/confirmed-cleanup", record, 300);

        let mut record = clone_record(&base);
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::ConfirmRelayCleanup {
                actor_device_id: None,
                channel: VaultTransferChannel::StoreAndForward,
            };
        check_invalid("completed/cleanup-kind-wrong-relay-channel", record, 300);

        let mut record = clone_record(&base);
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::ConfirmRelayCleanup {
                actor_device_id: Some(f.third),
                channel: VaultTransferChannel::RealtimeRelay,
            };
        check_invalid("completed/cleanup-kind-third-actor", record, 300);

        let mut record = clone_record(&base);
        record.generation = 5;
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.base_generation = 4;
        fingerprint.resulting_generation = 5;
        check_invalid("completed/confirmed-below-generation-floor", record, 300);

        // Local không có cleanup relay, kể cả kind cleanup khớp
        // kênh và generation đã nâng qua sàn.
        let (_, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Completed);
        let mut record = t.to_record();
        record.relay_cleanup = RelayCleanupState::Confirmed;
        record.generation += 1;
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.kind = VaultTransferFingerprintKind::ConfirmRelayCleanup {
            actor_device_id: None,
            channel: VaultTransferChannel::Local,
        };
        fingerprint.base_generation += 1;
        fingerprint.resulting_generation += 1;
        fingerprint.resulting_relay_cleanup = RelayCleanupState::Confirmed;
        check_invalid("local/completed-confirmed-cleanup", record, 300);

        // Completed lưu tạm thật Ok; xóa trục lưu tạm thì hỏng.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Completed,
        );
        cleanup_ok(&mut t, &f, 180);
        let mut record = t.to_record();
        assert!(rehydrate_record(clone_record(&record), 300).is_ok());
        record.stored_at = None;
        record.retention_deadline = None;
        check_invalid("completed/store-forward-without-stored-axis", record, 300);

        // Terminal chưa gửi byte không có gì để cleanup Confirmed.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Paired,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        let mut record = t.to_record();
        record.relay_cleanup = RelayCleanupState::Confirmed;
        record.generation += 1;
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.kind = VaultTransferFingerprintKind::ConfirmRelayCleanup {
            actor_device_id: None,
            channel: VaultTransferChannel::RealtimeRelay,
        };
        fingerprint.base_generation += 1;
        fingerprint.resulting_generation += 1;
        fingerprint.resulting_relay_cleanup = RelayCleanupState::Confirmed;
        check_invalid("cancelled/no-sent-bytes-confirmed-cleanup", record, 300);

        // Pha active lưu tạm không nhận cleanup Confirmed.
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let mut record = t.to_record();
        record.relay_cleanup = RelayCleanupState::Confirmed;
        record.generation += 1;
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.kind = VaultTransferFingerprintKind::ConfirmRelayCleanup {
            actor_device_id: None,
            channel: VaultTransferChannel::StoreAndForward,
        };
        fingerprint.base_generation += 1;
        fingerprint.resulting_generation += 1;
        fingerprint.resulting_relay_cleanup = RelayCleanupState::Confirmed;
        check_invalid("stored-on-relay/confirmed-cleanup", record, 300);

        // Cancelled kênh trực tiếp nhận đủ mà chưa qua
        // ReceivedVerified (không trường received) là bất khả thi.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        cleanup_ok(&mut t, &f, 210);
        let mut record = t.to_record();
        assert!(rehydrate_record(clone_record(&record), 300).is_ok());
        record.received_bytes = TOTAL;
        record.generation += 1;
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.base_generation += 1;
        fingerprint.resulting_generation += 1;
        fingerprint.resulting_received_bytes = TOTAL;
        check_invalid("cancelled/realtime-received-full", record, 300);

        assert!(
            accepted.is_empty(),
            "rehydrate accepted impossible Confirmed-cleanup records: {accepted:?}"
        );
    }

    /// Security PoC (recheck 2): bất biến `Expired` cấp pha phải
    /// khóa mọi cleanup/kind, không chỉ `Confirmed`/
    /// `ConfirmRelayCleanup` của recheck 1: `Expired` `Pending`
    /// (kind `ObserveTime`) và `NotRequired` (kênh cục bộ hoặc
    /// relay chưa gửi byte) mà mốc sự kiện cuối trước hạn
    /// governing cũng bất khả thi, nâng `generation` không chữa
    /// được, hạ dưới sàn cũng hỏng, tráo cleanup/kind không lách
    /// được, và đã lưu tạm mà thiếu một nửa trục
    /// `stored_at`/`retention_deadline` là hỏng. Đối chứng họ
    /// terminal còn lại: cancel/fail/invalidate/complete không có
    /// cổng hạn governing trong thao tác thật (complete đi sau
    /// `ReceivedVerified` hết hạn theo `received_deadline`), nên mốc cuối
    /// trước hay sau hạn phiên/retention, ở `Pending` hay sau
    /// cleanup `Confirmed`, đều là lịch sử thật phải dựng lại Ok
    /// — cận mốc chỉ thuộc `Expired`. Cuối cùng quét một trục
    /// kind/cleanup/pha quanh các nền thật: chỉ combo gốc qua.
    #[test]
    fn security_poc_recheck2_expired_all_cleanup_missing_retention_terminal_clock() {
        fn set_last(record: &mut VaultTransferRecord, secs: i64) {
            record.last_event_at = at(secs);
            record.last_operation.as_mut().unwrap().recorded_at = at(secs);
        }

        fn adjust_generation(record: &mut VaultTransferRecord, delta: i64) {
            record.generation = record.generation.checked_add_signed(delta).unwrap();
            let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
            fingerprint.base_generation = fingerprint
                .base_generation
                .checked_add_signed(delta)
                .unwrap();
            fingerprint.resulting_generation = fingerprint
                .resulting_generation
                .checked_add_signed(delta)
                .unwrap();
        }

        let mut accepted: Vec<String> = Vec::new();
        let mut check_invalid = |label: String, record: VaultTransferRecord, now: i64| {
            if rehydrate_record(record, now).is_ok() {
                accepted.push(label);
            }
        };

        // Expired Pending/NotRequired ở mọi đường tới hạn: đúng
        // hạn Ok, trước hạn 1 giây hỏng dù nâng generation, hạ
        // generation dưới sàn hỏng, tráo cleanup hoặc kind cleanup
        // (giữ cleanup chưa Confirmed) hỏng.
        for (label, channel, phase) in [
            (
                "realtime-transferring-pending",
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Transferring,
            ),
            (
                "store-forward-transferring-pending",
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Transferring,
            ),
            (
                "store-forward-stored-pending",
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                "store-forward-receiving-pending",
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            ),
            (
                "local-paired-not-required",
                VaultTransferChannel::Local,
                VaultTransferPhase::Paired,
            ),
            (
                "local-transferring-not-required",
                VaultTransferChannel::Local,
                VaultTransferPhase::Transferring,
            ),
            (
                "realtime-paired-not-required",
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Paired,
            ),
            (
                "store-forward-paired-not-required",
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Paired,
            ),
        ] {
            let (f, mut t) = advance(channel, phase);
            let deadline = t.retention_deadline().unwrap_or_else(|| {
                if phase == VaultTransferPhase::Transferring {
                    t.upload_deadline()
                        .or(t.relay_deadline())
                        .unwrap_or_else(|| t.pairing_deadline())
                } else {
                    t.pairing_deadline()
                }
            });
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                deadline,
            )
            .unwrap();
            let base = t.to_record();
            assert_eq!(base.phase, VaultTransferPhase::Expired);
            assert_ne!(base.relay_cleanup, RelayCleanupState::Confirmed);
            assert!(matches!(
                base.last_operation.as_ref().unwrap().fingerprint.kind,
                VaultTransferFingerprintKind::ObserveTime { .. }
            ));
            // Biên đúng hạn là lịch sử thật.
            assert!(rehydrate_record(clone_record(&base), deadline.get()).is_ok());

            let mut record = clone_record(&base);
            set_last(&mut record, deadline.get() - 1);
            check_invalid(
                format!("expired/{label}/before-deadline"),
                clone_record(&record),
                deadline.get() + 100,
            );
            adjust_generation(&mut record, 10);
            check_invalid(
                format!("expired/{label}/before-deadline-raised-generation"),
                record,
                deadline.get() + 100,
            );

            let mut record = clone_record(&base);
            adjust_generation(&mut record, -1);
            check_invalid(
                format!("expired/{label}/below-generation-floor"),
                record,
                deadline.get() + 100,
            );

            // Tráo cleanup Pending <-> NotRequired (kèm fingerprint
            // kết quả) không biến Expired thành hợp lệ khác.
            let mut record = clone_record(&base);
            let flipped = match record.relay_cleanup {
                RelayCleanupState::Pending => RelayCleanupState::NotRequired,
                RelayCleanupState::NotRequired => RelayCleanupState::Pending,
                RelayCleanupState::Confirmed => unreachable!("base is not confirmed"),
            };
            record.relay_cleanup = flipped;
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_relay_cleanup = flipped;
            check_invalid(
                format!("expired/{label}/flipped-cleanup"),
                record,
                deadline.get() + 100,
            );

            // Kind cleanup mà cleanup chưa Confirmed là bất khả thi.
            let mut record = clone_record(&base);
            record.last_operation.as_mut().unwrap().fingerprint.kind =
                VaultTransferFingerprintKind::ConfirmRelayCleanup {
                    actor_device_id: None,
                    channel,
                };
            check_invalid(
                format!("expired/{label}/cleanup-kind-without-confirmed"),
                record,
                deadline.get() + 100,
            );
        }

        // Đã lưu tạm rồi hết hạn: thiếu một nửa trục lưu tạm là
        // hỏng, kể cả khi mốc cuối đã qua retention gốc.
        for (phase_label, phase) in [
            ("stored", VaultTransferPhase::StoredOnRelay),
            ("receiving", VaultTransferPhase::Receiving),
        ] {
            let (f, mut t) = advance(VaultTransferChannel::StoreAndForward, phase);
            let deadline = t.retention_deadline().unwrap();
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                deadline,
            )
            .unwrap();
            let base = t.to_record();
            assert!(base.stored_at.is_some());
            assert_eq!(base.retention_deadline, Some(deadline));
            assert!(rehydrate_record(clone_record(&base), deadline.get()).is_ok());

            let mut record = clone_record(&base);
            record.retention_deadline = None;
            check_invalid(
                format!("expired/{phase_label}/missing-retention-deadline"),
                record,
                deadline.get() + 100,
            );

            let mut record = clone_record(&base);
            record.stored_at = None;
            check_invalid(
                format!("expired/{phase_label}/missing-stored-at"),
                record,
                deadline.get() + 100,
            );

            if phase == VaultTransferPhase::Receiving {
                // Nhận dở mà xóa cả trục lưu tạm: nhận byte chỉ ở
                // đường đã lưu, vẫn hỏng.
                let mut record = clone_record(&base);
                record.stored_at = None;
                record.retention_deadline = None;
                check_invalid(
                    "expired/receiving/missing-stored-axis".to_owned(),
                    record,
                    deadline.get() + 100,
                );
            } else {
                // Xóa cả trục lưu tạm và lùi mốc cuối trước hạn
                // phiên: bản ghi thành Expired chưa lưu trước hạn
                // phiên, vẫn hỏng cấp pha.
                let mut record = clone_record(&base);
                record.stored_at = None;
                record.retention_deadline = None;
                set_last(&mut record, 100 + TTL - 1);
                check_invalid(
                    "expired/stored/missing-axis-before-session-deadline".to_owned(),
                    record,
                    deadline.get() + 100,
                );
            }
        }

        // Đối chứng cancel/fail/invalidate/complete: thao tác thật
        // sau hạn governing vẫn chạy, cleanup cùng giây vẫn chạy,
        // và bản ghi Confirmed dời mốc cuối về trước hạn (lịch sử
        // kết thúc + cleanup sớm hơn) vẫn khả thi. Không cận mốc
        // nào được áp cho các pha này.
        let revoked_snapshot = |f: &Fx| {
            snap_custom(
                f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Revoked,
                None,
                OtherActiveVaultTransfer::ThisTransfer,
            )
        };

        // Cancel kênh relay trực tiếp + lưu tạm sau retention.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        cleanup_ok(&mut t, &f, 210);
        let base = t.to_record();
        assert!(rehydrate_record(clone_record(&base), 300).is_ok());
        let mut record = clone_record(&base);
        set_last(&mut record, 100 + TTL + 10);
        assert!(rehydrate_record(record, 100 + TTL + 100).is_ok());
        let mut record = clone_record(&base);
        set_last(&mut record, 120);
        assert!(rehydrate_record(record, 300).is_ok());

        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let deadline = t.retention_deadline().unwrap();
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_destination(&f),
            policy(),
            at(deadline.get() + 10),
        )
        .unwrap();
        assert!(rehydrate_record(t.to_record(), deadline.get() + 10).is_ok());
        cleanup_ok(&mut t, &f, deadline.get() + 10);
        let base = t.to_record();
        assert!(rehydrate_record(clone_record(&base), deadline.get() + 100).is_ok());
        let mut record = clone_record(&base);
        set_last(&mut record, 200);
        assert!(rehydrate_record(record, 300).is_ok());

        // Fail kênh relay trực tiếp + lưu tạm sau retention.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.fail(
            VaultTransferOperationId::new(),
            VaultTransferFailureCause::ChannelUnavailable,
            &snap_system(&f),
            policy(),
            at(200),
        )
        .unwrap();
        cleanup_ok(&mut t, &f, 210);
        let mut record = t.to_record();
        set_last(&mut record, 100 + TTL + 10);
        assert!(rehydrate_record(record, 100 + TTL + 100).is_ok());

        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let deadline = t.retention_deadline().unwrap();
        t.fail(
            VaultTransferOperationId::new(),
            VaultTransferFailureCause::IntegrityMismatch,
            &snap_system(&f),
            policy(),
            at(deadline.get() + 10),
        )
        .unwrap();
        assert!(rehydrate_record(t.to_record(), deadline.get() + 10).is_ok());
        cleanup_ok(&mut t, &f, deadline.get() + 10);
        let mut record = t.to_record();
        set_last(&mut record, 200);
        assert!(rehydrate_record(record, 300).is_ok());

        // Invalidate sau ReceivedVerified, sau hạn phiên/retention.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::ReceivedVerified,
        );
        t.invalidate_destination_revoked(
            VaultTransferOperationId::new(),
            &revoked_snapshot(&f),
            policy(),
            at(100 + TTL + 10),
        )
        .unwrap();
        assert!(rehydrate_record(t.to_record(), 100 + TTL + 10).is_ok());
        cleanup_ok(&mut t, &f, 100 + TTL + 10);
        let mut record = t.to_record();
        set_last(&mut record, 200);
        assert!(rehydrate_record(record, 300).is_ok());

        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::ReceivedVerified,
        );
        let deadline = t.retention_deadline().unwrap();
        t.invalidate_destination_revoked(
            VaultTransferOperationId::new(),
            &revoked_snapshot(&f),
            policy(),
            at(deadline.get() + 10),
        )
        .unwrap();
        assert!(rehydrate_record(t.to_record(), deadline.get() + 10).is_ok());
        cleanup_ok(&mut t, &f, deadline.get() + 10);
        let mut record = t.to_record();
        set_last(&mut record, 200);
        assert!(rehydrate_record(record, 300).is_ok());

        // Complete sau hạn phiên/retention (confirm đã trước hạn,
        // complete + cleanup không bị đồng hồ governing).
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        cleanup_ok(&mut t, &f, 180);
        let base = t.to_record();
        let mut record = clone_record(&base);
        set_last(&mut record, 100 + TTL + 10);
        assert!(rehydrate_record(record, 100 + TTL + 100).is_ok());
        let mut record = clone_record(&base);
        set_last(&mut record, 170);
        assert!(rehydrate_record(record, 300).is_ok());

        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Completed,
        );
        let deadline = t.retention_deadline().unwrap();
        cleanup_ok(&mut t, &f, 180);
        let base = t.to_record();
        let mut record = clone_record(&base);
        set_last(&mut record, deadline.get() + 10);
        assert!(rehydrate_record(record, deadline.get() + 100).is_ok());
        let mut record = clone_record(&base);
        set_last(&mut record, 170);
        assert!(rehydrate_record(record, 300).is_ok());

        // Quét một trục quanh nền thật: tráo kind sang bất kỳ kind
        // khác, hoặc tráo cleanup sang trạng thái khác (kèm
        // fingerprint kết quả), đều hỏng; riêng nền Expired tráo
        // pha sang bất kỳ pha khác (kind ObserveTime giữ nguyên)
        // cũng hỏng.
        fn all_kinds(
            f: &Fx,
            record: &VaultTransferRecord,
        ) -> Vec<(&'static str, VaultTransferFingerprintKind)> {
            vec![
                (
                    "create",
                    VaultTransferFingerprintKind::Create {
                        channel: record.channel,
                        source_device_id: f.source,
                        destination_device_id: f.destination,
                        vault_snapshot_id: record.vault_snapshot_id,
                        total_bytes: record.total_bytes,
                        declared_vault_ciphertext_bytes: record.declared_vault_ciphertext_bytes,
                        manifest_digest: record.manifest_digest,
                        relay_consent: record.relay_consent,
                        cellular_allowed: record.cellular_allowed,
                        method: record.method,
                        actor_device_id: f.source,
                        pairing_ttl_secs: record.pairing_ttl_secs,
                        relay_session_ttl_secs: record.pairing_ttl_secs,
                        store_forward_retention_secs: record.store_forward_retention_secs,
                        received_verified_ttl_secs: record.received_verified_ttl_secs,
                        promote_cancellation_window_secs: record.promote_cancellation_window_secs,
                    },
                ),
                (
                    "begin-transfer",
                    VaultTransferFingerprintKind::BeginTransfer {
                        actor_device_id: f.source,
                    },
                ),
                (
                    "report-progress",
                    VaultTransferFingerprintKind::ReportProgress {
                        actor_device_id: f.source,
                        sent_bytes: record.sent_bytes,
                        received_bytes: record.received_bytes,
                    },
                ),
                (
                    "mark-stored",
                    VaultTransferFingerprintKind::MarkStored {
                        actor_device_id: f.source,
                    },
                ),
                (
                    "begin-receipt",
                    VaultTransferFingerprintKind::BeginReceipt {
                        actor_device_id: f.destination,
                    },
                ),
                (
                    "confirm-receipt",
                    VaultTransferFingerprintKind::ConfirmReceipt {
                        actor_device_id: f.destination,
                    },
                ),
                (
                    "complete-promotion",
                    VaultTransferFingerprintKind::CompletePromotion {
                        actor_device_id: Some(f.destination),
                    },
                ),
                (
                    "cancel",
                    VaultTransferFingerprintKind::Cancel {
                        actor_device_id: f.source,
                        reason: VaultTransferCancelReason::UserCancelled,
                    },
                ),
                (
                    "fail",
                    VaultTransferFingerprintKind::Fail {
                        actor_device_id: None,
                        cause: VaultTransferFailureCause::ChannelUnavailable,
                    },
                ),
                (
                    "invalidate",
                    VaultTransferFingerprintKind::InvalidateDestinationRevoked {
                        actor_device_id: None,
                    },
                ),
                (
                    "observe-time",
                    VaultTransferFingerprintKind::ObserveTime {
                        actor_device_id: None,
                    },
                ),
                (
                    "confirm-relay-cleanup",
                    VaultTransferFingerprintKind::ConfirmRelayCleanup {
                        actor_device_id: None,
                        channel: record.channel,
                    },
                ),
            ]
        }

        let mut bases: Vec<(&'static str, Fx, VaultTransferRecord, &'static str, i64)> = Vec::new();
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            at(100 + TTL),
        )
        .unwrap();
        bases.push((
            "expired-pending",
            f,
            t.to_record(),
            "observe-time",
            100 + TTL + 100,
        ));
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        cleanup_ok(&mut t, &f, 210);
        bases.push((
            "cancelled-confirmed",
            f,
            t.to_record(),
            "confirm-relay-cleanup",
            300,
        ));
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        cleanup_ok(&mut t, &f, 180);
        bases.push((
            "completed-confirmed",
            f,
            t.to_record(),
            "confirm-relay-cleanup",
            300,
        ));
        let (f, t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::ReceivedVerified,
        );
        bases.push((
            "received-verified",
            f,
            t.to_record(),
            "confirm-receipt",
            300,
        ));
        let (f, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        bases.push(("stored-on-relay", f, t.to_record(), "mark-stored", 300));

        for (label, f, base, expected_kind, now) in bases {
            assert!(rehydrate_record(clone_record(&base), now).is_ok());
            for (kind_label, kind) in all_kinds(&f, &base) {
                if kind_label == expected_kind {
                    continue;
                }
                let mut record = clone_record(&base);
                record.last_operation.as_mut().unwrap().fingerprint.kind = kind;
                check_invalid(format!("sweep/{label}/kind-{kind_label}"), record, now);
            }
            for (cleanup_label, cleanup) in [
                ("not-required", RelayCleanupState::NotRequired),
                ("pending", RelayCleanupState::Pending),
                ("confirmed", RelayCleanupState::Confirmed),
            ] {
                if cleanup == base.relay_cleanup {
                    continue;
                }
                let mut record = clone_record(&base);
                record.relay_cleanup = cleanup;
                record
                    .last_operation
                    .as_mut()
                    .unwrap()
                    .fingerprint
                    .resulting_relay_cleanup = cleanup;
                check_invalid(
                    format!("sweep/{label}/cleanup-{cleanup_label}"),
                    record,
                    now,
                );
            }
            if label == "expired-pending" {
                for (phase_label, phase) in [
                    ("paired", VaultTransferPhase::Paired),
                    ("transferring", VaultTransferPhase::Transferring),
                    ("stored-on-relay", VaultTransferPhase::StoredOnRelay),
                    ("receiving", VaultTransferPhase::Receiving),
                    ("received-verified", VaultTransferPhase::ReceivedVerified),
                    ("completed", VaultTransferPhase::Completed),
                    ("cancelled", VaultTransferPhase::Cancelled),
                    ("invalidated", VaultTransferPhase::Invalidated),
                    ("failed", VaultTransferPhase::Failed),
                ] {
                    let mut record = clone_record(&base);
                    record.phase = phase;
                    record
                        .last_operation
                        .as_mut()
                        .unwrap()
                        .fingerprint
                        .resulting_phase = phase;
                    check_invalid(format!("sweep/{label}/phase-{phase_label}"), record, now);
                }
            }
        }

        assert!(
            accepted.is_empty(),
            "rehydrate accepted impossible Expired/terminal records: {accepted:?}"
        );
    }
    // ---- QA biên độc lập (FR-02a): chỉ dữ liệu giả, không sửa
    // production. Các test qa_* lấp khoảng trống so với bộ test
    // hiện có: equality ±1 từng thao tác, chính sách đổi giữa
    // chừng, tràn cực trị, ma trận pha/kênh/thẩm quyền, retry/
    // conflict/A-B-A, rehydrate sàn/corrupt/tiếp tục sau dựng lại,
    // transplant token/ExactRetry, đóng tài khoản và random
    // history có dựng-lại-rồi-tiếp-tục + chèn retry.

    #[allow(clippy::too_many_arguments)]
    fn qa_create(
        f: &Fx,
        channel: VaultTransferChannel,
        total: u64,
        relay_consent: bool,
        cellular_allowed: bool,
        method: ReauthenticationMethod,
        create_policy: VaultTransferPolicy,
        now: i64,
    ) -> (VaultTransfer, VaultTransferOperationId) {
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            method,
            Some(f.source),
            at(now),
            at(now + 300),
            at(now),
        );
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            channel,
            f.vault_snapshot,
            total,
            total,
            MANIFEST_DIGEST,
            relay_consent,
            cellular_allowed,
            at(now),
            at(now + 300),
            source_session_binding(),
        );
        let snapshot = snap_custom(
            f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        let outcome = VaultTransfer::create(
            f.transfer,
            operation,
            grant,
            pairing,
            &snapshot,
            source_session_binding(),
            create_policy,
            at(now),
        )
        .unwrap();
        (outcome.transfer, operation)
    }

    fn qa_snap(
        f: &Fx,
        primary: DeviceId,
        source_trust: DeviceTrustState,
        destination_trust: DeviceTrustState,
        actor: Option<DeviceId>,
    ) -> VaultTransferSnapshot {
        snap_custom(
            f,
            AccountState::Active,
            AccountRestriction::None,
            primary,
            source_trust,
            destination_trust,
            actor,
            OtherActiveVaultTransfer::ThisTransfer,
        )
    }

    #[test]
    fn qa_deadline_equality_plus_minus_one_each_operation() {
        // begin: hạn-1 qua, đúng hạn và hạn+1 hết hạn phiên.
        let f = fx();
        let (mut t, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            TOTAL,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            policy(),
            100,
        );
        assert_eq!(t.pairing_deadline(), at(100 + TTL));
        for now in [100 + TTL, 100 + TTL + 1] {
            assert_eq!(
                t.begin_transfer(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    policy(),
                    at(now)
                ),
                Err(VaultTransferError::SessionExpired),
                "begin at {now}"
            );
        }
        assert_eq!(t.phase(), VaultTransferPhase::Paired);
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 100 + TTL - 1);
        // progress trục gửi: hạn-1 qua; đúng hạn hết hạn kể cả báo
        // bằng giá trị cũ (không NoChange sau hạn) và vượt tổng.
        progress_ok(&mut t, &f, f.source, 40, 100 + TTL - 1);
        for (bytes, now) in [(40, 100 + TTL), (TOTAL + 1, 100 + TTL), (50, 100 + TTL + 1)] {
            assert_eq!(
                t.report_progress(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    bytes,
                    policy(),
                    at(now)
                ),
                Err(VaultTransferError::SessionExpired),
                "progress {bytes} at {now}"
            );
        }
        assert_eq!(t.sent_bytes(), 40);

        // mark_stored tại hạn phiên-1 qua, retention tính từ mốc lưu.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        mark_stored_ok(&mut t, &f, 100 + TTL - 1);
        assert_eq!(t.stored_at(), Some(at(100 + TTL - 1)));
        assert_eq!(t.retention_deadline(), Some(at(100 + TTL - 1 + RETENTION)));

        // confirm trực tiếp: hạn-1 qua; đúng hạn/hạn+1 hết hạn phiên
        // (khẳng định tươi đúng trục, chỉ đồng hồ chặn).
        for now in [100 + TTL, 100 + TTL + 1] {
            let f = fx();
            let mut t = create_ok(&f, VaultTransferChannel::RealtimeRelay);
            begin_ok(&mut t, &f, 110);
            progress_ok(&mut t, &f, f.source, TOTAL, 120);
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion(&f, operation, now),
                    &snap_destination(&f),
                    destination_session_binding(),
                    policy(),
                    at(now)
                ),
                Err(VaultTransferError::SessionExpired),
                "confirm at {now}"
            );
            assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        }
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        confirm_ok(&mut t, &f, 100 + TTL - 1);

        // Đường lưu tạm sau hạn phiên nhưng trước retention: hạn
        // phiên không còn governing Stored/Receiving/confirm.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let retention = t.retention_deadline().unwrap().get();
        assert!(100 + TTL < retention);
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(100 + TTL)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        begin_receipt_ok(&mut t, &f, 100 + TTL + 10);
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(retention - 1)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        // progress trục nhận tại retention-1 qua; đúng hạn hết hạn
        // retention kể cả bằng cũ/vượt tổng.
        progress_ok(&mut t, &f, f.destination, TOTAL, retention - 1);
        for bytes in [TOTAL, TOTAL + 1] {
            assert_eq!(
                t.report_progress(
                    VaultTransferOperationId::new(),
                    &snap_destination(&f),
                    bytes,
                    policy(),
                    at(retention)
                ),
                Err(VaultTransferError::RetentionExpired)
            );
        }
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, retention),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(retention)
            ),
            Err(VaultTransferError::RetentionExpired)
        );
        // Confirm tại retention-1 (đã quá hạn phiên từ lâu) qua.
        confirm_ok(&mut t, &f, retention - 1);
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);

        // begin_receipt tại retention-1 qua.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let retention = t.retention_deadline().unwrap().get();
        begin_receipt_ok(&mut t, &f, retention - 1);

        // observe tươi tại hạn+1 (không chỉ đúng hạn) hết hạn.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        let outcome = t
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(100 + TTL + 1),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Expired);
    }

    #[test]
    fn qa_policy_change_governs_only_next_window_not_stored_deadlines() {
        let small = VaultTransferPolicy {
            max_evidence_window_secs: 600,
            pairing_ttl_secs: 100,
            relay_session_ttl_secs: 100,
            store_forward_retention_secs: 200,
            received_verified_ttl_secs: 300,
            promote_cancellation_window_secs: 100,
        };
        let huge = VaultTransferPolicy {
            max_evidence_window_secs: 600,
            pairing_ttl_secs: 900,
            relay_session_ttl_secs: 900,
            store_forward_retention_secs: 604_800,
            received_verified_ttl_secs: 604_800,
            promote_cancellation_window_secs: 86_400,
        };
        // TTL đã áp lúc khởi tạo governing dù chính sách sau phình to.
        let f = fx();
        let (mut t, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            TOTAL,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            small,
            100,
        );
        assert_eq!(t.pairing_deadline(), at(200));
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                huge,
                at(150)
            ),
            Ok(VaultTransferOutcome::Applied { effects: vec![] })
        );
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                huge,
                at(199)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert!(matches!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                huge,
                at(200)
            ),
            Ok(VaultTransferOutcome::Applied { .. })
        ));
        assert_eq!(t.phase(), VaultTransferPhase::Expired);

        // Retention đã áp governing dù chính sách retention đổi;
        // trần cửa sổ hiện hành governing khẳng định tiếp theo.
        let f = fx();
        let (mut t, _) = qa_create(
            &f,
            VaultTransferChannel::StoreAndForward,
            TOTAL,
            true,
            false,
            ReauthenticationMethod::VaultPassword,
            small,
            100,
        );
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        // Cửa sổ khẳng định 300 > trần hiện hành 299: chặn; đúng
        // trần 300 qua, retention vẫn 150+200 của lúc khởi tạo.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion(&f, operation, 150),
                &snap_source(&f),
                source_session_binding(),
                VaultTransferPolicy {
                    max_evidence_window_secs: 299,
                    ..huge
                },
                at(150),
            ),
            Err(VaultTransferError::AssertionWindowTooLong)
        );
        let operation = VaultTransferOperationId::new();
        assert!(
            t.mark_stored(
                operation,
                stored_assertion(&f, operation, 150),
                &snap_source(&f),
                source_session_binding(),
                VaultTransferPolicy {
                    max_evidence_window_secs: 300,
                    ..huge
                },
                at(150),
            )
            .is_ok()
        );
        assert_eq!(t.retention_deadline(), Some(at(350)));
        begin_receipt_ok(&mut t, &f, 300);
        progress_ok(&mut t, &f, f.destination, TOTAL, 320);
        // Confirm cửa sổ 300: trần 299 chặn, trần 300 tại 349 qua
        // dù hạn phiên 200 đã qua.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 349),
                &snap_destination(&f),
                destination_session_binding(),
                VaultTransferPolicy {
                    max_evidence_window_secs: 299,
                    ..huge
                },
                at(349)
            ),
            Err(VaultTransferError::AssertionWindowTooLong)
        );
        let operation = VaultTransferOperationId::new();
        assert!(matches!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 349),
                &snap_destination(&f),
                destination_session_binding(),
                VaultTransferPolicy {
                    max_evidence_window_secs: 300,
                    ..huge
                },
                at(349)
            ),
            Ok(VaultTransferOutcome::ReceiptVerified { .. })
        ));

        // Cleanup đúng trần cửa sổ hiện hành qua.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayCleanupAssertion::from_server_verification(
            f.account,
            f.transfer,
            operation,
            VaultTransferChannel::RealtimeRelay,
            at(200),
            at(500),
        );
        assert!(
            t.confirm_relay_cleanup(
                operation,
                assertion,
                &snap_system(&f),
                VaultTransferPolicy {
                    max_evidence_window_secs: 300,
                    ..policy()
                },
                at(499),
            )
            .is_ok()
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);

        // Chính sách không hợp lệ (0/âm/MIN từng trường) chặn mọi
        // mutation kể cả NoChange/retry, và đứng trước đồng hồ lùi.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        for bad in [
            VaultTransferPolicy {
                max_evidence_window_secs: 0,
                ..policy()
            },
            VaultTransferPolicy {
                max_evidence_window_secs: i64::MIN,
                ..policy()
            },
            VaultTransferPolicy {
                pairing_ttl_secs: -1,
                relay_session_ttl_secs: -1,
                ..policy()
            },
            VaultTransferPolicy {
                store_forward_retention_secs: i64::MIN,
                ..policy()
            },
        ] {
            assert_eq!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    bad,
                    at(50)
                ),
                Err(VaultTransferError::InvalidPolicy)
            );
            assert_eq!(
                t.begin_transfer(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    bad,
                    at(110)
                ),
                Err(VaultTransferError::InvalidPolicy)
            );
            assert_eq!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snap_source(&f),
                    bad,
                    at(110)
                ),
                Err(VaultTransferError::InvalidPolicy)
            );
        }
        assert_eq!(t.phase(), VaultTransferPhase::Paired);
        assert_eq!(t.generation(), 1);
    }

    #[test]
    fn qa_overflow_retention_extreme_windows_and_totals() {
        // Retention tràn i64 khi mark_stored: Overflow nguyên tử,
        // hủy vẫn là đường thoát (cleanup Pending vì đã gửi đủ).
        let f = fx();
        let now = i64::MAX - 86_420;
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(now),
            at(now + 19),
            at(now),
        );
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            VaultTransferChannel::StoreAndForward,
            f.vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            true,
            false,
            at(now),
            at(now + 19),
            source_session_binding(),
        );
        let extreme = VaultTransferPolicy {
            max_evidence_window_secs: 600,
            pairing_ttl_secs: 10,
            relay_session_ttl_secs: 10,
            store_forward_retention_secs: 604_800,
            received_verified_ttl_secs: 604_800,
            promote_cancellation_window_secs: 86_400,
        };
        let mut t = VaultTransfer::create(
            f.transfer,
            operation,
            grant,
            pairing,
            &snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.source),
                OtherActiveVaultTransfer::None,
            ),
            source_session_binding(),
            extreme,
            at(now),
        )
        .unwrap()
        .transfer;
        assert_eq!(t.pairing_deadline(), at(now + 10));
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                extreme,
                at(now + 1)
            ),
            Ok(VaultTransferOutcome::Applied { effects: vec![] })
        );
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                extreme,
                at(now + 2)
            ),
            Ok(VaultTransferOutcome::Applied { effects: vec![] })
        );
        let generation = t.generation();
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.vault_snapshot,
            TOTAL,
            at(now + 3),
            at(now + 19),
            source_session_binding(),
        );
        assert_eq!(
            t.mark_stored(
                operation,
                assertion,
                &snap_source(&f),
                source_session_binding(),
                extreme,
                at(now + 3)
            ),
            Err(VaultTransferError::Overflow)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        assert_eq!(t.generation(), generation);
        assert_eq!(t.stored_at(), None);
        assert_eq!(t.retention_deadline(), None);
        assert!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                extreme,
                at(now + 4)
            )
            .is_ok()
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);

        // TTL đúng trần CTO sát cực trị: hạn MAX-100, begin tại
        // hạn-1 qua, observe tại hạn hết hạn.
        let f = fx();
        let (mut t, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            TOTAL,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            VaultTransferPolicy {
                max_evidence_window_secs: 600,
                pairing_ttl_secs: 900,
                relay_session_ttl_secs: 900,
                store_forward_retention_secs: 1,
                received_verified_ttl_secs: RECEIVED_TTL,
                promote_cancellation_window_secs: PROMOTE_WINDOW,
            },
            i64::MAX - 1000,
        );
        assert_eq!(t.pairing_deadline(), at(i64::MAX - 100));
        assert!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                policy(),
                at(i64::MAX - 101)
            )
            .is_ok()
        );
        assert!(matches!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(i64::MAX - 100)
            ),
            Ok(VaultTransferOutcome::Applied { .. })
        ));
        assert_eq!(t.phase(), VaultTransferPhase::Expired);

        // Cửa sổ khẳng định cực trị MIN..MAX tràn checked_sub:
        // TooLong kể cả trần CTO 900 (chính sách i64::MAX bị
        // InvalidPolicy ở validate trước). Cửa sổ đảo/rỗng: Outside.
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            VaultTransferChannel::Local,
            f.vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            false,
            false,
            at(i64::MIN),
            at(i64::MAX),
            source_session_binding(),
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.destination, at(100)),
                pairing,
                &snap_custom(
                    &f,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.source,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.source),
                    OtherActiveVaultTransfer::None,
                ),
                source_session_binding(),
                VaultTransferPolicy {
                    max_evidence_window_secs: 900,
                    ..policy()
                },
                at(100),
            )
            .err(),
            Some(VaultTransferError::AssertionWindowTooLong)
        );
        for (observed, valid_until) in [(200, 100), (100, 100), (101, 400)] {
            let f = fx();
            let operation = VaultTransferOperationId::new();
            let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.source,
                f.destination,
                VaultTransferChannel::Local,
                f.vault_snapshot,
                TOTAL,
                TOTAL,
                MANIFEST_DIGEST,
                false,
                false,
                at(observed),
                at(valid_until),
                source_session_binding(),
            );
            assert_eq!(
                VaultTransfer::create(
                    f.transfer,
                    operation,
                    transfer_grant(&f, operation, f.destination, at(100)),
                    pairing,
                    &snap_custom(
                        &f,
                        AccountState::Active,
                        AccountRestriction::None,
                        f.source,
                        DeviceTrustState::TrustedPrimary,
                        DeviceTrustState::TrustedSecondary,
                        Some(f.source),
                        OtherActiveVaultTransfer::None,
                    ),
                    source_session_binding(),
                    policy(),
                    at(100),
                )
                .err(),
                Some(VaultTransferError::AssertionOutsideValidityWindow),
                "window {observed}..{valid_until}"
            );
        }
        // Cửa sổ tối thiểu 1 giây, trần 1: grant + pairing qua.
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            f.account,
            SensitiveAction::TransferVault {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            Some(f.source),
            at(100),
            at(101),
            at(100),
        );
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            VaultTransferChannel::Local,
            f.vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            false,
            false,
            at(100),
            at(101),
            source_session_binding(),
        );
        assert!(
            VaultTransfer::create(
                f.transfer,
                operation,
                grant,
                pairing,
                &snap_custom(
                    &f,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.source,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.source),
                    OtherActiveVaultTransfer::None,
                ),
                source_session_binding(),
                VaultTransferPolicy {
                    max_evidence_window_secs: 1,
                    pairing_ttl_secs: 1,
                    relay_session_ttl_secs: 1,
                    store_forward_retention_secs: 1,
                    received_verified_ttl_secs: 2,
                    promote_cancellation_window_secs: 1,
                },
                at(100),
            )
            .is_ok()
        );

        // total = 1: progress 0 NoChange, 1 đủ, confirm/complete.
        let f = fx();
        let (mut t, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            1,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            policy(),
            100,
        );
        begin_ok(&mut t, &f, 110);
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                0,
                policy(),
                at(115)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                2,
                policy(),
                at(115)
            ),
            Err(VaultTransferError::ProgressExceedsTotal)
        );
        progress_ok(&mut t, &f, f.source, 1, 120);
        let operation = VaultTransferOperationId::new();
        let assertion =
            VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.destination,
                f.vault_snapshot,
                1,
                at(130),
                at(430),
                destination_session_binding(),
            );
        assert!(matches!(
            t.confirm_receipt(
                operation,
                assertion,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Ok(VaultTransferOutcome::ReceiptVerified { .. })
        ));
        assert_eq!(t.received_bytes(), 1);
        complete_ok(&mut t, &f, 140);

        // total = u64::MAX vòng đời Local đầy đủ, không trần
        // gói/quota/tràn (relay bị trần gói theo khai báo).
        let f = fx();
        let (mut t, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            u64::MAX,
            true,
            true,
            ReauthenticationMethod::BiometricCurrentSet,
            policy(),
            100,
        );
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, u64::MAX - 1, 120);
        progress_ok(&mut t, &f, f.source, u64::MAX, 125);
        assert_eq!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                u64::MAX - 1,
                policy(),
                at(126)
            ),
            Err(VaultTransferError::ProgressRegression)
        );
        let operation = VaultTransferOperationId::new();
        let assertion =
            VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.destination,
                f.vault_snapshot,
                u64::MAX,
                at(130),
                at(430),
                destination_session_binding(),
            );
        assert!(matches!(
            t.confirm_receipt(
                operation,
                assertion,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Ok(VaultTransferOutcome::ReceiptVerified { .. })
        ));
        assert_eq!(t.sent_bytes(), u64::MAX);
        assert_eq!(t.received_bytes(), u64::MAX);
        complete_ok(&mut t, &f, 140);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
        assert!(!t.is_active());

        // Thời gian âm: vòng đời + hết hạn equality quanh mốc âm.
        let f = fx();
        let (mut t, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            TOTAL,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            VaultTransferPolicy {
                max_evidence_window_secs: 600,
                pairing_ttl_secs: 100,
                relay_session_ttl_secs: 100,
                store_forward_retention_secs: 100,
                received_verified_ttl_secs: RECEIVED_TTL,
                promote_cancellation_window_secs: PROMOTE_WINDOW,
            },
            -1_000,
        );
        assert_eq!(t.pairing_deadline(), at(-900));
        begin_ok(&mut t, &f, -999);
        progress_ok(&mut t, &f, f.source, TOTAL, -950);
        confirm_ok(&mut t, &f, -901);
        let f = fx();
        let (mut t, _) = qa_create(
            &f,
            VaultTransferChannel::Local,
            TOTAL,
            false,
            false,
            ReauthenticationMethod::VaultPassword,
            VaultTransferPolicy {
                max_evidence_window_secs: 600,
                pairing_ttl_secs: 100,
                relay_session_ttl_secs: 100,
                store_forward_retention_secs: 100,
                received_verified_ttl_secs: RECEIVED_TTL,
                promote_cancellation_window_secs: PROMOTE_WINDOW,
            },
            -1_000,
        );
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(-901)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert!(matches!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(-900)
            ),
            Ok(VaultTransferOutcome::Applied { .. })
        ));
    }

    #[test]
    fn qa_generation_max_each_ending_operation_atomic() {
        // generation MAX ở PromotePending đã effectuated:
        // complete/invalidate tràn nguyên tử (không hiệu ứng
        // wipe), observe trong cửa sổ NoChange.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::PromotePending,
        );
        effectuate_ok(&mut t, &f, 161 + PROMOTE_WINDOW);
        let mut record = t.to_record();
        record.generation = u64::MAX;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = u64::MAX - 1;
        last.fingerprint.resulting_generation = u64::MAX;
        let mut t = rehydrate_record(record, 200).unwrap();
        assert_eq!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snap_promoted(&f, Some(f.destination)),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::Overflow)
        );
        let revoked = qa_snap(
            &f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
        );
        assert_eq!(
            t.invalidate_destination_revoked(
                VaultTransferOperationId::new(),
                &revoked,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::Overflow)
        );
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(200)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(t.generation(), u64::MAX);
        assert!(t.is_active());

        // Cleanup Pending ở generation MAX: xác nhận tràn, vẫn
        // active/closure Active; Confirmed ở MAX lặp lại NoChange.
        let (f, t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        let mut record = t.to_record();
        record.generation = u64::MAX;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = u64::MAX - 1;
        last.fingerprint.resulting_generation = u64::MAX;
        let mut t = rehydrate_record(record, 200).unwrap();
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                operation,
                cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                &snap_system(&f),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::Overflow)
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert_eq!(t.closure_state(), ActiveVaultTransferState::Active);

        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        cleanup_ok(&mut t, &f, 200);
        let mut record = t.to_record();
        record.generation = u64::MAX;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = u64::MAX - 1;
        last.fingerprint.resulting_generation = u64::MAX;
        let mut t = rehydrate_record(record, 210).unwrap();
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                operation,
                cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 210),
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );

        // MAX-1 ghi một lần tới MAX, retry exact sau đó qua.
        let (_, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let mut record = t.to_record();
        record.generation = u64::MAX - 1;
        let last = record.last_operation.as_mut().unwrap();
        // Create fingerprint đòi generation 1 ở rehydrate; dùng
        // nền Transferring thay vào đó ở dưới.
        last.fingerprint.base_generation = u64::MAX - 2;
        last.fingerprint.resulting_generation = u64::MAX - 1;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        let (f, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::Transferring,
        );
        let mut record = t.to_record();
        record.generation = u64::MAX - 1;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = u64::MAX - 2;
        last.fingerprint.resulting_generation = u64::MAX - 1;
        let mut t = rehydrate_record(record, 200).unwrap();
        let operation = VaultTransferOperationId::new();
        assert!(
            t.report_progress(operation, &snap_source(&f), 50, policy(), at(200))
                .is_ok()
        );
        assert_eq!(t.generation(), u64::MAX);
        assert_eq!(
            t.report_progress(operation, &snap_source(&f), 50, policy(), at(210)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
    }
    fn qa_terminal(
        channel: VaultTransferChannel,
        phase: VaultTransferPhase,
    ) -> (Fx, VaultTransfer) {
        let (f, mut t) = advance(channel, VaultTransferPhase::Transferring);
        match phase {
            VaultTransferPhase::Cancelled => {
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snap_source(&f),
                    policy(),
                    at(200),
                )
                .unwrap();
            }
            VaultTransferPhase::Failed => {
                t.fail(
                    VaultTransferOperationId::new(),
                    VaultTransferFailureCause::ChannelUnavailable,
                    &snap_system(&f),
                    policy(),
                    at(200),
                )
                .unwrap();
            }
            VaultTransferPhase::Expired => {
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    policy(),
                    at(100 + TTL),
                )
                .unwrap();
            }
            VaultTransferPhase::Invalidated => {
                let snapshot = qa_snap(
                    &f,
                    f.source,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::Revoked,
                    None,
                );
                t.invalidate_destination_revoked(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(200),
                )
                .unwrap();
            }
            _ => panic!("qa_terminal only terminal phases"),
        }
        assert_eq!(t.phase(), phase);
        (f, t)
    }

    #[test]
    fn qa_phase_channel_operation_matrix_wrong_phase_and_channel() {
        // confirm sai pha/kênh: lưu tạm phải qua Stored->Receiving,
        // trực tiếp phải đang Transferring; terminal/Completed chặn.
        for (channel, phase) in [
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Transferring,
            ),
            (VaultTransferChannel::Local, VaultTransferPhase::Paired),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Paired,
            ),
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::ReceivedVerified,
            ),
            (VaultTransferChannel::Local, VaultTransferPhase::Completed),
        ] {
            let (f, mut t) = if phase == VaultTransferPhase::Transferring {
                let f = fx();
                let mut t = create_ok(&f, channel);
                begin_ok(&mut t, &f, 110);
                progress_ok(&mut t, &f, f.source, TOTAL, 120);
                (f, t)
            } else {
                advance(channel, phase)
            };
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion(&f, operation, 200),
                    &snap_destination(&f),
                    destination_session_binding(),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::InvalidPhase),
                "confirm {channel:?} {phase:?}"
            );
        }
        for phase in [
            VaultTransferPhase::Cancelled,
            VaultTransferPhase::Failed,
            VaultTransferPhase::Expired,
            VaultTransferPhase::Invalidated,
        ] {
            let (f, mut t) = qa_terminal(VaultTransferChannel::Local, phase);
            let now = if phase == VaultTransferPhase::Expired {
                100 + TTL + 10
            } else {
                210
            };
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion(&f, operation, now),
                    &snap_destination(&f),
                    destination_session_binding(),
                    policy(),
                    at(now)
                ),
                Err(VaultTransferError::InvalidPhase),
                "confirm terminal {phase:?}"
            );
        }

        // mark_stored chỉ SF Transferring.
        for (channel, phase) in [
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Paired,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::ReceivedVerified,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Completed,
            ),
        ] {
            let (f, mut t) = advance(channel, phase);
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.mark_stored(
                    operation,
                    stored_assertion(&f, operation, 200),
                    &snap_source(&f),
                    source_session_binding(),
                    policy(),
                    at(200),
                ),
                Err(VaultTransferError::InvalidPhase),
                "mark {phase:?}"
            );
        }

        // begin_receipt chỉ SF StoredOnRelay, kể cả nguồn thu hồi
        // ở pha khác vẫn sai pha (không lách AC-35).
        for (channel, phase) in [
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::Transferring,
            ),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Transferring,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Paired,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Transferring,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::ReceivedVerified,
            ),
        ] {
            let (f, mut t) = advance(channel, phase);
            assert_eq!(
                t.begin_receipt(
                    VaultTransferOperationId::new(),
                    &snap_destination(&f),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::InvalidPhase),
                "begin_receipt {channel:?} {phase:?}"
            );
            let revoked_source = qa_snap(
                &f,
                f.source,
                DeviceTrustState::Revoked,
                DeviceTrustState::TrustedSecondary,
                Some(f.destination),
            );
            assert_eq!(
                t.begin_receipt(
                    VaultTransferOperationId::new(),
                    &revoked_source,
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::InvalidPhase),
                "begin_receipt revoked source {channel:?} {phase:?}"
            );
        }

        // begin_transfer chỉ Paired.
        for (channel, phase) in [
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            ),
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::ReceivedVerified,
            ),
            (VaultTransferChannel::Local, VaultTransferPhase::Completed),
        ] {
            let (f, mut t) = advance(channel, phase);
            assert_eq!(
                t.begin_transfer(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::InvalidPhase),
                "begin {phase:?}"
            );
        }

        // progress chỉ Transferring/Receiving; trình lại định danh
        // thao tác cuối ở pha không báo tiến trình là xung đột.
        for (channel, phase) in [
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::ReceivedVerified,
            ),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Completed,
            ),
        ] {
            let (f, mut t) = advance(channel, phase);
            assert_eq!(
                t.report_progress(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    TOTAL,
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::InvalidPhase),
                "progress {phase:?}"
            );
            let last_id = t.last_operation().id;
            assert_eq!(
                t.report_progress(last_id, &snap_source(&f), TOTAL, policy(), at(200)),
                Err(VaultTransferError::OperationConflict),
                "progress last-id {phase:?}"
            );
        }
        for phase in [
            VaultTransferPhase::Cancelled,
            VaultTransferPhase::Failed,
            VaultTransferPhase::Invalidated,
        ] {
            let (f, mut t) = qa_terminal(VaultTransferChannel::RealtimeRelay, phase);
            assert_eq!(
                t.report_progress(
                    VaultTransferOperationId::new(),
                    &snap_source(&f),
                    TOTAL,
                    policy(),
                    at(210)
                ),
                Err(VaultTransferError::InvalidPhase)
            );
        }

        // complete chỉ ReceivedVerified (ảnh chụp đã promote).
        for (channel, phase) in [
            (VaultTransferChannel::Local, VaultTransferPhase::Paired),
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::Transferring,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            ),
            (VaultTransferChannel::Local, VaultTransferPhase::Completed),
        ] {
            let (f, mut t) = advance(channel, phase);
            assert_eq!(
                t.complete_promotion(
                    VaultTransferOperationId::new(),
                    &snap_promoted(&f, Some(f.destination)),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::InvalidPhase),
                "complete {phase:?}"
            );
        }
        for phase in [
            VaultTransferPhase::Cancelled,
            VaultTransferPhase::Failed,
            VaultTransferPhase::Expired,
            VaultTransferPhase::Invalidated,
        ] {
            let (f, mut t) = qa_terminal(VaultTransferChannel::Local, phase);
            let now = if phase == VaultTransferPhase::Expired {
                100 + TTL + 10
            } else {
                210
            };
            assert_eq!(
                t.complete_promotion(
                    VaultTransferOperationId::new(),
                    &snap_promoted(&f, Some(f.destination)),
                    policy(),
                    at(now)
                ),
                Err(VaultTransferError::InvalidPhase),
                "complete terminal {phase:?}"
            );
        }

        // cancel/fail/invalidate ở terminal/Completed thao tác mới
        // đều sai pha; observe ở Completed/terminal Pending là
        // NoChange và cleanup vẫn Pending/closure Active.
        for phase in [
            VaultTransferPhase::Cancelled,
            VaultTransferPhase::Failed,
            VaultTransferPhase::Expired,
            VaultTransferPhase::Invalidated,
        ] {
            let (f, mut t) = qa_terminal(VaultTransferChannel::RealtimeRelay, phase);
            let now = if phase == VaultTransferPhase::Expired {
                100 + TTL + 10
            } else {
                210
            };
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
            assert_eq!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snap_source(&f),
                    policy(),
                    at(now)
                ),
                Err(VaultTransferError::InvalidPhase)
            );
            assert_eq!(
                t.fail(
                    VaultTransferOperationId::new(),
                    VaultTransferFailureCause::IntegrityMismatch,
                    &snap_system(&f),
                    policy(),
                    at(now)
                ),
                Err(VaultTransferError::InvalidPhase)
            );
            let revoked = qa_snap(
                &f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Revoked,
                None,
            );
            assert_eq!(
                t.invalidate_destination_revoked(
                    VaultTransferOperationId::new(),
                    &revoked,
                    policy(),
                    at(now)
                ),
                Err(VaultTransferError::InvalidPhase)
            );
            let generation = t.generation();
            assert_eq!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    policy(),
                    at(now + 100_000)
                ),
                Ok(VaultTransferOutcome::NoChange)
            );
            assert_eq!(t.generation(), generation);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
            assert_eq!(t.closure_state(), ActiveVaultTransferState::Active);
        }
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        assert_eq!(
            t.fail(
                VaultTransferOperationId::new(),
                VaultTransferFailureCause::ChannelUnavailable,
                &snap_system(&f),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(100_000)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);

        // confirm_relay_cleanup ở pha active và khi NotRequired.
        for (channel, phase) in [
            (VaultTransferChannel::Local, VaultTransferPhase::Paired),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Transferring,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            ),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::ReceivedVerified,
            ),
        ] {
            let (f, mut t) = advance(channel, phase);
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.confirm_relay_cleanup(
                    operation,
                    cleanup_assertion(&f, operation, channel, 200),
                    &snap_system(&f),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::InvalidPhase),
                "cleanup active {channel:?} {phase:?}"
            );
        }
        // Relay hủy trước khi gửi byte: NotRequired, không cleanup.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::RealtimeRelay);
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(110),
        )
        .unwrap();
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
        assert!(!t.is_active());
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                operation,
                cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 120),
                &snap_system(&f),
                policy(),
                at(120)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        // Relay gửi đúng 1 byte rồi hủy: Pending (biên 0/1).
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, 1, 120);
        let outcome = t
            .cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(130),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Cancelled,
                    VaultTransferNotificationKind::Cancelled,
                    true,
                    false,
                ),
            }
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
    }

    #[test]
    fn qa_authority_other_active_primary_and_account_matrix() {
        // other_active chỉ xét create/retry_create: mọi thao tác
        // trên lần chuyển đã có bỏ qua Other/Unknown/None.
        for other in [
            OtherActiveVaultTransfer::Other,
            OtherActiveVaultTransfer::Unknown,
            OtherActiveVaultTransfer::None,
        ] {
            let f = fx();
            let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
            let with_other = |actor: Option<DeviceId>| {
                snap_custom(
                    &f,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.source,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    actor,
                    other,
                )
            };
            assert!(
                t.begin_transfer(
                    VaultTransferOperationId::new(),
                    &with_other(Some(f.source)),
                    policy(),
                    at(110)
                )
                .is_ok()
            );
            assert!(
                t.report_progress(
                    VaultTransferOperationId::new(),
                    &with_other(Some(f.source)),
                    TOTAL,
                    policy(),
                    at(120)
                )
                .is_ok()
            );
            let operation = VaultTransferOperationId::new();
            assert!(
                t.mark_stored(
                    operation,
                    stored_assertion(&f, operation, 130),
                    &with_other(Some(f.source)),
                    source_session_binding(),
                    policy(),
                    at(130),
                )
                .is_ok()
            );
            assert!(
                t.begin_receipt(
                    VaultTransferOperationId::new(),
                    &with_other(Some(f.destination)),
                    policy(),
                    at(140)
                )
                .is_ok()
            );
            assert!(
                t.report_progress(
                    VaultTransferOperationId::new(),
                    &with_other(Some(f.destination)),
                    TOTAL,
                    policy(),
                    at(150)
                )
                .is_ok()
            );
            let operation = VaultTransferOperationId::new();
            assert!(matches!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion(&f, operation, 160),
                    &with_other(Some(f.destination)),
                    destination_session_binding(),
                    policy(),
                    at(160)
                ),
                Ok(VaultTransferOutcome::ReceiptVerified { .. })
            ));
            initiate_ok(&mut t, &f, 161);
            effectuate_ok(&mut t, &f, 161 + PROMOTE_WINDOW);
            let promoted = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.destination,
                DeviceTrustState::TrustedSecondary,
                DeviceTrustState::TrustedPrimary,
                Some(f.destination),
                other,
            );
            assert!(
                t.complete_promotion(
                    VaultTransferOperationId::new(),
                    &promoted,
                    policy(),
                    at(170)
                )
                .is_ok()
            );
            let operation = VaultTransferOperationId::new();
            assert!(
                t.confirm_relay_cleanup(
                    operation,
                    cleanup_assertion(&f, operation, VaultTransferChannel::StoreAndForward, 180),
                    &with_other(None),
                    policy(),
                    at(180)
                )
                .is_ok()
            );
        }
        for other in [
            OtherActiveVaultTransfer::Other,
            OtherActiveVaultTransfer::Unknown,
        ] {
            let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.source),
                other,
            );
            assert!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snapshot,
                    policy(),
                    at(200)
                )
                .is_ok()
            );
            let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                None,
                other,
            );
            assert!(
                t.fail(
                    VaultTransferOperationId::new(),
                    VaultTransferFailureCause::ChannelUnavailable,
                    &snapshot,
                    policy(),
                    at(200)
                )
                .is_ok()
            );
            let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::Revoked,
                DeviceTrustState::Revoked,
                None,
                other,
            );
            assert!(
                t.invalidate_destination_revoked(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(200)
                )
                .is_ok()
            );
            let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                None,
                other,
            );
            assert!(matches!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(100 + TTL)
                ),
                Ok(VaultTransferOutcome::Applied { .. })
            ));
        }

        // Con trỏ máy chính: fail/observe/cleanup không xét con
        // trỏ (kể cả máy lạ); cancel/invalidate/begin xét nguồn.
        {
            let primary = DeviceId::new();
            let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
            let snapshot = qa_snap(
                &f,
                primary,
                DeviceTrustState::Unknown,
                DeviceTrustState::Unknown,
                None,
            );
            assert!(
                t.fail(
                    VaultTransferOperationId::new(),
                    VaultTransferFailureCause::ChannelUnavailable,
                    &snapshot,
                    policy(),
                    at(200)
                )
                .is_ok()
            );
            let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
            let snapshot = qa_snap(
                &f,
                f.destination,
                DeviceTrustState::Unknown,
                DeviceTrustState::Unknown,
                None,
            );
            assert!(matches!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(100 + TTL)
                ),
                Ok(VaultTransferOutcome::Applied { .. })
            ));
            let (f, mut t) = advance(
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Completed,
            );
            let snapshot = qa_snap(
                &f,
                primary,
                DeviceTrustState::Unknown,
                DeviceTrustState::Unknown,
                Some(f.destination),
            );
            let operation = VaultTransferOperationId::new();
            assert!(
                t.confirm_relay_cleanup(
                    operation,
                    cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                    &snapshot,
                    policy(),
                    at(200)
                )
                .is_ok()
            );
        }
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let wrong_primary = qa_snap(
            &f,
            f.destination,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
        );
        assert_eq!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &wrong_primary,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::SnapshotMismatch)
        );
        let revoked_wrong_primary = qa_snap(
            &f,
            f.destination,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
        );
        assert_eq!(
            t.invalidate_destination_revoked(
                VaultTransferOperationId::new(),
                &revoked_wrong_primary,
                policy(),
                at(200)
            ),
            Err(VaultTransferError::SnapshotMismatch)
        );

        // Tài khoản/hạn chế Unknown chặn cả đường dọn dẹp từng
        // thao tác; Inactive+chờ đổi email vẫn invalidate được.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let inactive_pending_revoked = snap_custom(
            &f,
            AccountState::Inactive,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert!(
            t.invalidate_destination_revoked(
                VaultTransferOperationId::new(),
                &inactive_pending_revoked,
                policy(),
                at(200)
            )
            .is_ok()
        );
        for (state, restriction, expected) in [
            (
                AccountState::Unknown,
                AccountRestriction::None,
                VaultTransferError::AccountStateUnknown,
            ),
            (
                AccountState::Active,
                AccountRestriction::Unknown,
                VaultTransferError::RestrictionUnknown,
            ),
            (
                AccountState::Inactive,
                AccountRestriction::Unknown,
                VaultTransferError::RestrictionUnknown,
            ),
        ] {
            let (f, mut t) = advance(
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Transferring,
            );
            let snapshot = snap_custom(
                &f,
                state,
                restriction,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Revoked,
                None,
                OtherActiveVaultTransfer::ThisTransfer,
            );
            assert_eq!(
                t.invalidate_destination_revoked(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(200)
                ),
                Err(expected)
            );
            assert_eq!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(200)
                ),
                Err(expected)
            );
            assert_eq!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snap_custom(
                        &f,
                        state,
                        restriction,
                        f.source,
                        DeviceTrustState::TrustedPrimary,
                        DeviceTrustState::TrustedSecondary,
                        Some(f.source),
                        OtherActiveVaultTransfer::ThisTransfer,
                    ),
                    policy(),
                    at(200)
                ),
                Err(expected)
            );
            // Cleanup Pending sau hủy hợp lệ vẫn bị Unknown chặn.
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(200),
            )
            .unwrap();
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.confirm_relay_cleanup(
                    operation,
                    cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 210),
                    &snapshot,
                    policy(),
                    at(210)
                ),
                Err(expected)
            );
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        }

        // Chờ đổi email: progress/mark/begin_receipt qua, retry
        // create bị chặn như create/confirm.
        let f = fx();
        let (mut t, create_operation, _) =
            create_with_op(&f, VaultTransferChannel::StoreAndForward);
        let pending = |actor: Option<DeviceId>| {
            snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                actor,
                OtherActiveVaultTransfer::ThisTransfer,
            )
        };
        assert_eq!(
            t.retry_create(
                create_operation,
                transfer_grant(&f, create_operation, f.destination, at(110)),
                pairing(
                    &f,
                    create_operation,
                    VaultTransferChannel::StoreAndForward,
                    at(110)
                ),
                &pending(Some(f.source)),
                source_session_binding(),
                policy(),
                at(110)
            ),
            Err(VaultTransferError::AccountRestricted)
        );
        begin_ok(&mut t, &f, 110);
        assert!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &pending(Some(f.source)),
                TOTAL,
                policy(),
                at(120)
            )
            .is_ok()
        );
        let operation = VaultTransferOperationId::new();
        assert!(
            t.mark_stored(
                operation,
                stored_assertion(&f, operation, 130),
                &pending(Some(f.source)),
                source_session_binding(),
                policy(),
                at(130),
            )
            .is_ok()
        );
        assert!(
            t.begin_receipt(
                VaultTransferOperationId::new(),
                &pending(Some(f.destination)),
                policy(),
                at(140)
            )
            .is_ok()
        );
        assert!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &pending(Some(f.destination)),
                TOTAL,
                policy(),
                at(150)
            )
            .is_ok()
        );

        // Thứ tự kiểm: đồng hồ lùi trước lệch ảnh chụp; lệch ảnh
        // chụp trước hạn chế Unknown; hạn chế trước actor; độ tin
        // cậy nguồn trước đích/actor ở begin.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let other_account = VaultTransferSnapshot::new(
            f.other_account,
            AccountState::Unknown,
            AccountRestriction::Unknown,
            f.destination,
            DeviceTrustState::Unknown,
            DeviceTrustState::Unknown,
            Some(f.third),
            DeviceTrustState::Unknown,
            OtherActiveVaultTransfer::Unknown,
        );
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &other_account,
                policy(),
                at(99)
            ),
            Err(VaultTransferError::ClockRollback)
        );
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &other_account,
                policy(),
                at(110)
            ),
            Err(VaultTransferError::SnapshotMismatch)
        );
        let restriction_unknown = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::Unknown,
            f.source,
            DeviceTrustState::Unknown,
            DeviceTrustState::Unknown,
            Some(f.third),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &restriction_unknown,
                policy(),
                at(110)
            ),
            Err(VaultTransferError::RestrictionUnknown)
        );
        let both_trust_bad = qa_snap(
            &f,
            f.source,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Revoked,
            Some(f.third),
        );
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &both_trust_bad,
                policy(),
                at(110)
            ),
            Err(VaultTransferError::SourceNotTrustedPrimary)
        );
        let destination_bad = qa_snap(
            &f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Untrusted,
            Some(f.third),
        );
        assert_eq!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &destination_bad,
                policy(),
                at(110)
            ),
            Err(VaultTransferError::DestinationNotTrusted)
        );
    }

    #[test]
    fn qa_trust_actor_matrix_source_revoked_only_store_forward() {
        // Nguồn mọi trạng thái không phải TrustedPrimary chặn
        // begin/progress gửi/mark; đích không phải TrustedSecondary
        // chặn đúng lỗi phân biệt Revoked.
        for source_trust in [
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
            DeviceTrustState::Revoked,
        ] {
            let (f, mut t) = advance(
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Paired,
            );
            let snapshot = qa_snap(
                &f,
                f.source,
                source_trust,
                DeviceTrustState::TrustedSecondary,
                Some(f.source),
            );
            assert_eq!(
                t.begin_transfer(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(110)
                ),
                Err(VaultTransferError::SourceNotTrustedPrimary),
                "begin source {source_trust:?}"
            );
            let (f, mut t) = advance(
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Transferring,
            );
            let snapshot = qa_snap(
                &f,
                f.source,
                source_trust,
                DeviceTrustState::TrustedSecondary,
                Some(f.source),
            );
            assert_eq!(
                t.report_progress(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    TOTAL,
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::SourceNotTrustedPrimary),
                "progress source {source_trust:?}"
            );
            progress_ok(&mut t, &f, f.source, TOTAL, 200);
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.mark_stored(
                    operation,
                    stored_assertion(&f, operation, 210),
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(210),
                ),
                Err(VaultTransferError::SourceNotTrustedPrimary),
                "mark source {source_trust:?}"
            );
        }
        for (destination_trust, expected) in [
            (
                DeviceTrustState::TrustedPrimary,
                VaultTransferError::DestinationNotTrusted,
            ),
            (
                DeviceTrustState::Untrusted,
                VaultTransferError::DestinationNotTrusted,
            ),
            (
                DeviceTrustState::Unknown,
                VaultTransferError::DestinationNotTrusted,
            ),
            (
                DeviceTrustState::Revoked,
                VaultTransferError::DestinationRevoked,
            ),
        ] {
            let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
            let snapshot = qa_snap(
                &f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                destination_trust,
                Some(f.source),
            );
            assert_eq!(
                t.begin_transfer(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(110)
                ),
                Err(expected),
                "begin destination {destination_trust:?}"
            );
            let (f, mut t) = advance(
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            );
            let snapshot = qa_snap(
                &f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                destination_trust,
                Some(f.destination),
            );
            assert_eq!(
                t.begin_receipt(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(200)
                ),
                Err(expected),
                "begin_receipt destination {destination_trust:?}"
            );
        }

        // Nguồn TrustedSecondary/Untrusted/Unknown (không Revoked)
        // chặn cả đường lưu tạm; Revoked chỉ qua sau khi đã lưu.
        for source_trust in [
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
        ] {
            let (f, mut t) = advance(
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            );
            let snapshot = qa_snap(
                &f,
                f.source,
                source_trust,
                DeviceTrustState::TrustedSecondary,
                Some(f.destination),
            );
            assert_eq!(
                t.begin_receipt(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::SourceNotTrustedPrimary),
                "begin_receipt source {source_trust:?}"
            );
            let (f, mut t) = advance(
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            );
            progress_ok(&mut t, &f, f.destination, TOTAL, 160);
            let snapshot = qa_snap(
                &f,
                f.source,
                source_trust,
                DeviceTrustState::TrustedSecondary,
                Some(f.destination),
            );
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion(&f, operation, 200),
                    &snapshot,
                    destination_session_binding(),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::SourceNotTrustedPrimary),
                "confirm SF source {source_trust:?}"
            );
        }
        // Nguồn Revoked trước khi lưu: confirm SF Transferring sai
        // pha, progress gửi bị chặn độ tin cậy.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let revoked_source_destination = qa_snap(
            &f,
            f.source,
            DeviceTrustState::Revoked,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 130),
                &revoked_source_destination,
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::InvalidPhase)
        );

        // Cancel đúng vai không xét độ tin cậy máy còn lại: đích
        // hủy khi nguồn thu hồi/chưa tin cậy ở kênh cục bộ; nguồn
        // hủy khi đích thu hồi/chưa tin cậy.
        for source_trust in [
            DeviceTrustState::Revoked,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
        ] {
            let (f, mut t) = advance(
                VaultTransferChannel::Local,
                VaultTransferPhase::Transferring,
            );
            let snapshot = qa_snap(
                &f,
                f.source,
                source_trust,
                DeviceTrustState::TrustedSecondary,
                Some(f.destination),
            );
            assert!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snapshot,
                    policy(),
                    at(200)
                )
                .is_ok(),
                "destination cancel source {source_trust:?}"
            );
        }
        for destination_trust in [
            DeviceTrustState::Revoked,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
            DeviceTrustState::TrustedPrimary,
        ] {
            let (f, mut t) = advance(
                VaultTransferChannel::Local,
                VaultTransferPhase::Transferring,
            );
            let snapshot = qa_snap(
                &f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                destination_trust,
                Some(f.source),
            );
            assert!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snapshot,
                    policy(),
                    at(200)
                )
                .is_ok(),
                "source cancel destination {destination_trust:?}"
            );
        }

        // Complete: đích mọi trạng thái ngoài TrustedPrimary và
        // nguồn ngoài TrustedSecondary/Revoked đều chặn.
        for destination_trust in [
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
            DeviceTrustState::Revoked,
        ] {
            let (f, mut t) = advance(
                VaultTransferChannel::Local,
                VaultTransferPhase::ReceivedVerified,
            );
            let snapshot = qa_snap(
                &f,
                f.destination,
                DeviceTrustState::TrustedSecondary,
                destination_trust,
                Some(f.destination),
            );
            assert_eq!(
                t.complete_promotion(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::DestinationNotTrusted),
                "complete destination {destination_trust:?}"
            );
        }
        for source_trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
        ] {
            let (f, mut t) = advance(
                VaultTransferChannel::Local,
                VaultTransferPhase::ReceivedVerified,
            );
            let snapshot = qa_snap(
                &f,
                f.destination,
                source_trust,
                DeviceTrustState::TrustedPrimary,
                Some(f.destination),
            );
            assert_eq!(
                t.complete_promotion(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::SourceNotTrustedPrimary),
                "complete source {source_trust:?}"
            );
        }

        // Actor lạ/không actor từng thao tác còn thiếu.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Transferring,
        );
        progress_ok(&mut t, &f, f.source, TOTAL, 200);
        for actor in [Some(f.third), None] {
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.mark_stored(
                    operation,
                    stored_assertion(&f, operation, 210),
                    &snap(&f, actor),
                    source_session_binding(),
                    policy(),
                    at(210),
                ),
                Err(VaultTransferError::ActorNotAuthorized)
            );
        }
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        for actor in [Some(f.third), None] {
            assert_eq!(
                t.begin_receipt(
                    VaultTransferOperationId::new(),
                    &snap(&f, actor),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::ActorNotAuthorized)
            );
        }
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        assert_eq!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snap_promoted(&f, Some(f.third)),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        {
            let actor = Some(f.third);
            let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
            assert_eq!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snap(&f, actor),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::ActorNotAuthorized)
            );
            let revoked = qa_snap(
                &f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Revoked,
                actor,
            );
            assert_eq!(
                t.invalidate_destination_revoked(
                    VaultTransferOperationId::new(),
                    &revoked,
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::ActorNotAuthorized)
            );
            let (f, mut t) = advance(
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::Completed,
            );
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.confirm_relay_cleanup(
                    operation,
                    cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                    &snap(&f, actor),
                    policy(),
                    at(200)
                ),
                Err(VaultTransferError::ActorNotAuthorized)
            );
        }
    }
    #[test]
    fn qa_retry_fresh_evidence_and_degraded_authority_gates() {
        // Retry mark/confirm/cleanup: khẳng định lệch trục hoặc
        // cửa sổ cũ chặn trước AlreadyApplied, trạng thái giữ.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let mark_operation = mark_stored_ok(&mut t, &f, 130);
        let bad = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            mark_operation,
            VaultSnapshotId::new(),
            TOTAL,
            at(135),
            at(435),
            source_session_binding(),
        );
        assert_eq!(
            t.mark_stored(
                mark_operation,
                bad,
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(135)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        let stale = VerifiedRelayStoredAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            mark_operation,
            f.vault_snapshot,
            TOTAL,
            at(129),
            at(429),
            source_session_binding(),
        );
        assert_eq!(
            t.mark_stored(
                mark_operation,
                stale,
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(135)
            ),
            Err(VaultTransferError::AssertionOutsideValidityWindow)
        );
        assert_eq!(
            t.mark_stored(
                mark_operation,
                stored_assertion(&f, mark_operation, 135),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(135),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        begin_receipt_ok(&mut t, &f, 140);
        progress_ok(&mut t, &f, f.destination, TOTAL, 150);
        let confirm_operation = confirm_ok(&mut t, &f, 160);
        let bad = VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            confirm_operation,
            f.destination,
            f.vault_snapshot,
            TOTAL - 1,
            at(165),
            at(465),
            destination_session_binding(),
        );
        assert_eq!(
            t.confirm_receipt(
                confirm_operation,
                bad,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(165)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        // Retry confirm khi chờ đổi email: thẩm quyền hiện tại chặn.
        let pending = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.confirm_receipt(
                confirm_operation,
                receipt_assertion(&f, confirm_operation, 165),
                &pending,
                destination_session_binding(),
                policy(),
                at(165)
            ),
            Err(VaultTransferError::AccountRestricted)
        );
        assert_eq!(
            t.confirm_receipt(
                confirm_operation,
                receipt_assertion(&f, confirm_operation, 165),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(165)
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );

        // Retry begin khi đích vừa thu hồi / retry cancel khi actor
        // nguồn vừa thu hồi / retry complete khi hạn chế Unknown:
        // không AlreadyApplied mù.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        let begin_operation = begin_ok(&mut t, &f, 110);
        let destination_revoked = qa_snap(
            &f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            Some(f.source),
        );
        assert_eq!(
            t.begin_transfer(begin_operation, &destination_revoked, policy(), at(115)),
            Err(VaultTransferError::DestinationRevoked)
        );
        assert_eq!(
            t.begin_transfer(begin_operation, &snap_source(&f), policy(), at(115)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        let cancel_operation = VaultTransferOperationId::new();
        t.cancel(
            cancel_operation,
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(120),
        )
        .unwrap();
        let source_revoked = qa_snap(
            &f,
            f.source,
            DeviceTrustState::Revoked,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
        );
        assert_eq!(
            t.cancel(
                cancel_operation,
                VaultTransferCancelReason::UserCancelled,
                &source_revoked,
                policy(),
                at(125)
            ),
            Err(VaultTransferError::SourceNotTrustedPrimary)
        );
        assert_eq!(
            t.cancel(
                cancel_operation,
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(125)
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );

        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let complete_operation = complete_ok(&mut t, &f, 200);
        let restriction_unknown = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::Unknown,
            f.destination,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::TrustedPrimary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.complete_promotion(complete_operation, &restriction_unknown, policy(), at(210)),
            Err(VaultTransferError::RestrictionUnknown)
        );
        // Đồng hồ lùi chặn cả retry exact.
        assert_eq!(
            t.complete_promotion(
                complete_operation,
                &snap_promoted(&f, Some(f.destination)),
                policy(),
                at(199)
            ),
            Err(VaultTransferError::ClockRollback)
        );

        // Retry cleanup: kênh khác trong khẳng định là xung đột
        // fingerprint (kênh nằm trong kind), cửa sổ cũ là Outside,
        // actor khác là xung đột; exact qua.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        let cleanup_operation = cleanup_ok(&mut t, &f, 200);
        assert_eq!(
            t.confirm_relay_cleanup(
                cleanup_operation,
                cleanup_assertion(
                    &f,
                    cleanup_operation,
                    VaultTransferChannel::StoreAndForward,
                    210
                ),
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        let stale = VerifiedRelayCleanupAssertion::from_server_verification(
            f.account,
            f.transfer,
            cleanup_operation,
            VaultTransferChannel::RealtimeRelay,
            at(199),
            at(499),
        );
        assert_eq!(
            t.confirm_relay_cleanup(
                cleanup_operation,
                stale,
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Err(VaultTransferError::AssertionOutsideValidityWindow)
        );
        assert_eq!(
            t.confirm_relay_cleanup(
                cleanup_operation,
                cleanup_assertion(
                    &f,
                    cleanup_operation,
                    VaultTransferChannel::RealtimeRelay,
                    210
                ),
                &snap(&f, Some(f.source)),
                policy(),
                at(210)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        assert_eq!(
            t.confirm_relay_cleanup(
                cleanup_operation,
                cleanup_assertion(
                    &f,
                    cleanup_operation,
                    VaultTransferChannel::RealtimeRelay,
                    210
                ),
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );

        // Retry observe/invalidate actor khác là xung đột.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let observe_operation = VaultTransferOperationId::new();
        t.observe_time(observe_operation, &snap_system(&f), policy(), at(100 + TTL))
            .unwrap();
        assert_eq!(
            t.observe_time(
                observe_operation,
                &snap(&f, Some(f.source)),
                policy(),
                at(100 + TTL + 10)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let revoked_none = qa_snap(
            &f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
        );
        let invalidate_operation = VaultTransferOperationId::new();
        t.invalidate_destination_revoked(invalidate_operation, &revoked_none, policy(), at(200))
            .unwrap();
        let revoked_source = qa_snap(
            &f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            Some(f.source),
        );
        assert_eq!(
            t.invalidate_destination_revoked(
                invalidate_operation,
                &revoked_source,
                policy(),
                at(210)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        // Retry invalidate khi đích không còn Revoked trong ảnh
        // chụp: thẩm quyền hiện tại chặn trước AlreadyApplied.
        assert_eq!(
            t.invalidate_destination_revoked(
                invalidate_operation,
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Err(VaultTransferError::DestinationNotTrusted)
        );
    }

    #[test]
    fn qa_aba_and_nochange_operation_id_semantics() {
        // A-B-A phía aggregate: begin A, progress B, trình lại A
        // không còn thao tác cuối -> sai pha, không AlreadyApplied.
        // (Sổ tầng gọi khử trùng lặp vĩnh viễn chặn trước; domain
        // không tự nhớ lịch sử ngoài thao tác cuối.)
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        let begin_operation = begin_ok(&mut t, &f, 110);
        let progress_a = progress_ok(&mut t, &f, f.source, 40, 120);
        assert_eq!(
            t.begin_transfer(begin_operation, &snap_source(&f), policy(), at(125)),
            Err(VaultTransferError::InvalidPhase)
        );
        let _progress_b = progress_ok(&mut t, &f, f.source, 60, 130);
        // Trình lại progress A với giá trị cũ 40: lùi tiến trình.
        assert_eq!(
            t.report_progress(progress_a, &snap_source(&f), 40, policy(), at(135)),
            Err(VaultTransferError::ProgressRegression)
        );
        // Trình lại A với giá trị hiện tại 60: NoChange (không
        // phải AlreadyApplied), không ghi.
        let generation = t.generation();
        assert_eq!(
            t.report_progress(progress_a, &snap_source(&f), 60, policy(), at(135)),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(t.last_event_at(), at(130));

        // Confirm A -> complete B -> trình lại confirm A: ảnh chụp
        // hiện tại (con trỏ đích) lệch; ảnh chụp cũ chế lại cũng
        // sai pha, không mint token lần hai.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let confirm_operation = confirm_ok(&mut t, &f, 130);
        complete_ok(&mut t, &f, 140);
        assert_eq!(
            t.confirm_receipt(
                confirm_operation,
                receipt_assertion(&f, confirm_operation, 150),
                &snap_promoted(&f, Some(f.destination)),
                destination_session_binding(),
                policy(),
                at(150)
            ),
            Err(VaultTransferError::SnapshotMismatch)
        );
        assert_eq!(
            t.confirm_receipt(
                confirm_operation,
                receipt_assertion(&f, confirm_operation, 150),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(150)
            ),
            Err(VaultTransferError::InvalidPhase)
        );

        // Cancel A -> cleanup B -> trình lại cancel A sai pha;
        // observe hết hạn A -> cleanup B -> trình lại observe A
        // NoChange ở terminal.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        let cancel_operation = VaultTransferOperationId::new();
        t.cancel(
            cancel_operation,
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(200),
        )
        .unwrap();
        cleanup_ok(&mut t, &f, 210);
        assert_eq!(
            t.cancel(
                cancel_operation,
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(220)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        let observe_operation = VaultTransferOperationId::new();
        t.observe_time(observe_operation, &snap_system(&f), policy(), at(100 + TTL))
            .unwrap();
        cleanup_ok(&mut t, &f, 100 + TTL + 10);
        assert_eq!(
            t.observe_time(
                observe_operation,
                &snap_system(&f),
                policy(),
                at(100 + TTL + 20)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );

        // NoChange không tiêu hao định danh trong aggregate: dùng
        // lại cùng định danh cho thao tác ghi sau đó được (tầng gọi
        // vẫn cấm tái dùng UUID giữa loại thao tác theo doc).
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.observe_time(operation, &snap_system(&f), policy(), at(150)),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.generation(), 1);
        assert_eq!(t.last_event_at(), at(100));
        assert!(
            t.cancel(
                operation,
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(160)
            )
            .is_ok()
        );
        assert_eq!(t.last_operation().id, operation);

        // Lặp cleanup Confirmed bằng thao tác mới là NoChange
        // không tiêu hao: định danh đó trình observe vẫn NoChange
        // và không đổi thao tác cuối cleanup.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        let cleanup_operation = cleanup_ok(&mut t, &f, 200);
        let repeat_operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                repeat_operation,
                cleanup_assertion(
                    &f,
                    repeat_operation,
                    VaultTransferChannel::RealtimeRelay,
                    210
                ),
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.last_operation().id, cleanup_operation);
        assert_eq!(
            t.observe_time(repeat_operation, &snap_system(&f), policy(), at(220)),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.last_operation().id, cleanup_operation);
    }

    #[test]
    fn qa_rejection_reuse_operation_id_each_operation() {
        // Bị từ chối không tiêu hao định danh, không đổi trạng
        // thái/thao tác cuối: trình lại cùng định danh đúng điều
        // kiện thì qua, từng loại thao tác.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        let operation = VaultTransferOperationId::new();
        let destination_revoked = qa_snap(
            &f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            Some(f.source),
        );
        assert_eq!(
            t.begin_transfer(operation, &destination_revoked, policy(), at(110)),
            Err(VaultTransferError::DestinationRevoked)
        );
        assert_eq!(t.generation(), 1);
        assert!(
            t.begin_transfer(operation, &snap_source(&f), policy(), at(110))
                .is_ok()
        );
        // Progress lùi rồi trình lại cùng định danh giá trị đúng.
        progress_ok(&mut t, &f, f.source, 40, 120);
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.report_progress(operation, &snap_source(&f), 39, policy(), at(125)),
            Err(VaultTransferError::ProgressRegression)
        );
        assert!(
            t.report_progress(operation, &snap_source(&f), TOTAL, policy(), at(125))
                .is_ok()
        );
        // Confirm cửa sổ cũ rồi khẳng định tươi cùng định danh.
        let operation = VaultTransferOperationId::new();
        let stale = VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.destination,
            f.vault_snapshot,
            TOTAL,
            at(100),
            at(400),
            destination_session_binding(),
        );
        assert_eq!(
            t.confirm_receipt(
                operation,
                stale,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Err(VaultTransferError::AssertionOutsideValidityWindow)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        assert!(matches!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 130),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130)
            ),
            Ok(VaultTransferOutcome::ReceiptVerified { .. })
        ));
        initiate_ok(&mut t, &f, 131);
        effectuate_ok(&mut t, &f, 131 + PROMOTE_WINDOW);
        // Complete ảnh chụp chưa promote rồi đúng ảnh chụp.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.complete_promotion(operation, &snap_destination(&f), policy(), at(140)),
            Err(VaultTransferError::SnapshotMismatch)
        );
        assert!(
            t.complete_promotion(
                operation,
                &snap_promoted(&f, Some(f.destination)),
                policy(),
                at(140)
            )
            .is_ok()
        );

        // Cancel actor lạ rồi actor đúng; cleanup kênh sai rồi
        // kênh đúng, cùng định danh.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Transferring,
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.cancel(
                operation,
                VaultTransferCancelReason::UserCancelled,
                &snap(&f, Some(f.third)),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        assert!(
            t.cancel(
                operation,
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(200)
            )
            .is_ok()
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                operation,
                cleanup_assertion(&f, operation, VaultTransferChannel::Local, 210),
                &snap_system(&f),
                policy(),
                at(210)
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert!(
            t.confirm_relay_cleanup(
                operation,
                cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 210),
                &snap_system(&f),
                policy(),
                at(210)
            )
            .is_ok()
        );

        // Fail/invalidate/observe bị từ chối rồi trình lại.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.fail(
                operation,
                VaultTransferFailureCause::ChannelUnavailable,
                &snap(&f, Some(f.third)),
                policy(),
                at(200)
            ),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        assert!(
            t.fail(
                operation,
                VaultTransferFailureCause::ChannelUnavailable,
                &snap_system(&f),
                policy(),
                at(200)
            )
            .is_ok()
        );
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.invalidate_destination_revoked(operation, &snap_system(&f), policy(), at(200)),
            Err(VaultTransferError::DestinationNotTrusted)
        );
        let revoked = qa_snap(
            &f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
        );
        assert!(
            t.invalidate_destination_revoked(operation, &revoked, policy(), at(200))
                .is_ok()
        );
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.observe_time(operation, &snap(&f, Some(f.third)), policy(), at(100 + TTL)),
            Err(VaultTransferError::ActorNotAuthorized)
        );
        assert!(matches!(
            t.observe_time(operation, &snap_system(&f), policy(), at(100 + TTL)),
            Ok(VaultTransferOutcome::Applied { .. })
        ));
    }
    fn qa_set_generation(record: &mut VaultTransferRecord, generation: u64) {
        record.generation = generation;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = generation - 1;
        last.fingerprint.resulting_generation = generation;
    }

    fn qa_expect_invalid(record: VaultTransferRecord, now: i64, label: &str) {
        assert_eq!(
            rehydrate_record(record, now).err(),
            Some(VaultTransferError::InvalidRecord),
            "{label}"
        );
    }

    #[test]
    fn qa_rehydrate_generation_floor_each_phase_boundary() {
        // Sàn generation từng pha/cleanup: đúng sàn dựng lại được,
        // sàn-1 (kèm fingerprint khớp số hạ) InvalidRecord.
        let mut cases: Vec<(VaultTransferRecord, u64, i64, &str)> = Vec::new();
        // Transferring chưa gửi: create+begin = 2.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        cases.push((t.to_record(), 2, 200, "transferring-sent0"));
        // Transferring đã gửi: +progress = 3.
        let (_, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::Transferring,
        );
        cases.push((t.to_record(), 3, 200, "transferring-sent40"));
        // StoredOnRelay = 4; Receiving chưa nhận = 5; nhận dở = 6.
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        cases.push((t.to_record(), 4, 200, "stored"));
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        begin_receipt_ok(&mut t, &f, 140);
        cases.push((t.to_record(), 5, 200, "receiving-received0"));
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        cases.push((t.to_record(), 6, 200, "receiving-received40"));
        // ReceivedVerified lưu tạm = 7; PromotePending cục bộ =
        // 5, đã effectuated = 6; Completed cục bộ = 7; Completed
        // relay Pending = 7, Confirmed = 8.
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::ReceivedVerified,
        );
        cases.push((t.to_record(), 7, 200, "received-store-forward"));
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::PromotePending,
        );
        cases.push((t.to_record(), 5, 200, "promote-pending-local"));
        effectuate_ok(&mut t, &f, 161 + PROMOTE_WINDOW);
        cases.push((t.to_record(), 6, 200, "promote-pending-effectuated-local"));
        let (_, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Completed);
        cases.push((t.to_record(), 7, 200, "completed-local"));
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        cases.push((t.to_record(), 7, 200, "completed-relay-pending"));
        cleanup_ok(&mut t, &f, 200);
        cases.push((t.to_record(), 8, 210, "completed-relay-confirmed"));
        // Terminal ở Paired = 2; relay đã gửi Pending = 4,
        // Confirmed = 5; hết hạn Paired = 2.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(110),
        )
        .unwrap();
        cases.push((t.to_record(), 2, 200, "cancelled-paired"));
        let (f, mut t) = qa_terminal(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Cancelled,
        );
        cases.push((t.to_record(), 4, 210, "cancelled-relay-pending"));
        cleanup_ok(&mut t, &f, 210);
        cases.push((t.to_record(), 5, 220, "cancelled-relay-confirmed"));
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            at(100 + TTL),
        )
        .unwrap();
        cases.push((t.to_record(), 2, 100 + TTL, "expired-paired"));
        // Hủy ở Receiving nhận dở Pending = 7; vô hiệu sau
        // ReceivedVerified cục bộ = 5.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_destination(&f),
            policy(),
            at(200),
        )
        .unwrap();
        cases.push((t.to_record(), 7, 210, "cancelled-receiving"));
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let revoked = qa_snap(
            &f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
        );
        t.invalidate_destination_revoked(
            VaultTransferOperationId::new(),
            &revoked,
            policy(),
            at(200),
        )
        .unwrap();
        cases.push((t.to_record(), 5, 210, "invalidated-received-local"));

        for (base, floor, now, label) in cases {
            assert_eq!(base.generation, floor, "{label} fixture generation");
            assert!(
                rehydrate_record(clone_record(&base), now).is_ok(),
                "{label} at floor"
            );
            let mut lowered = clone_record(&base);
            qa_set_generation(&mut lowered, floor - 1);
            qa_expect_invalid(lowered, now, label);
        }
    }

    #[test]
    fn qa_rehydrate_corrupt_kind_actor_progress_clock_cleanup_axes() {
        // Tráo loại fingerprint thao tác cuối sang thao tác không
        // thể tạo pha/cleanup hiện tại.
        let (_, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let mut record = t.to_record();
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::BeginTransfer {
                actor_device_id: record.source_device_id,
            };
        qa_expect_invalid(record, 200, "paired-begin-kind");

        let (_, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::Transferring,
        );
        let base = t.to_record();
        let mut record = clone_record(&base);
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::MarkStored {
                actor_device_id: record.source_device_id,
            };
        qa_expect_invalid(record, 200, "transferring-mark-kind");
        let mut record = clone_record(&base);
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::Create {
                channel: record.channel,
                source_device_id: record.source_device_id,
                destination_device_id: record.destination_device_id,
                vault_snapshot_id: record.vault_snapshot_id,
                total_bytes: record.total_bytes,
                declared_vault_ciphertext_bytes: record.declared_vault_ciphertext_bytes,
                manifest_digest: record.manifest_digest,
                relay_consent: record.relay_consent,
                cellular_allowed: record.cellular_allowed,
                method: record.method,
                actor_device_id: record.source_device_id,
                pairing_ttl_secs: record.pairing_ttl_secs,
                relay_session_ttl_secs: record.pairing_ttl_secs,
                store_forward_retention_secs: record.store_forward_retention_secs,
                received_verified_ttl_secs: record.received_verified_ttl_secs,
                promote_cancellation_window_secs: record.promote_cancellation_window_secs,
            };
        qa_expect_invalid(record, 200, "transferring-create-kind");

        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let base = t.to_record();
        for kind in [
            VaultTransferFingerprintKind::BeginReceipt {
                actor_device_id: base.destination_device_id,
            },
            VaultTransferFingerprintKind::ReportProgress {
                actor_device_id: base.destination_device_id,
                sent_bytes: TOTAL,
                received_bytes: 0,
            },
            VaultTransferFingerprintKind::ConfirmReceipt {
                actor_device_id: base.destination_device_id,
            },
        ] {
            let mut record = clone_record(&base);
            record.last_operation.as_mut().unwrap().fingerprint.kind = kind;
            qa_expect_invalid(record, 200, "stored-wrong-kind");
        }

        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let base = t.to_record();
        for kind in [
            VaultTransferFingerprintKind::MarkStored {
                actor_device_id: base.source_device_id,
            },
            VaultTransferFingerprintKind::ConfirmReceipt {
                actor_device_id: base.destination_device_id,
            },
            VaultTransferFingerprintKind::BeginReceipt {
                actor_device_id: base.destination_device_id,
            },
        ] {
            let mut record = clone_record(&base);
            record.last_operation.as_mut().unwrap().fingerprint.kind = kind;
            qa_expect_invalid(record, 200, "receiving-wrong-kind");
        }

        let (_, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let base = t.to_record();
        for kind in [
            VaultTransferFingerprintKind::CompletePromotion {
                actor_device_id: Some(base.destination_device_id),
            },
            VaultTransferFingerprintKind::Cancel {
                actor_device_id: base.source_device_id,
                reason: VaultTransferCancelReason::UserCancelled,
            },
            VaultTransferFingerprintKind::Fail {
                actor_device_id: None,
                cause: VaultTransferFailureCause::ChannelUnavailable,
            },
        ] {
            let mut record = clone_record(&base);
            record.last_operation.as_mut().unwrap().fingerprint.kind = kind;
            qa_expect_invalid(record, 200, "received-wrong-kind");
        }

        let (_, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Completed);
        let mut record = t.to_record();
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::ConfirmReceipt {
                actor_device_id: record.destination_device_id,
            };
        qa_expect_invalid(record, 200, "completed-confirm-kind");

        for (phase, kind) in [
            (
                VaultTransferPhase::Cancelled,
                VaultTransferFingerprintKind::Fail {
                    actor_device_id: None,
                    cause: VaultTransferFailureCause::ChannelUnavailable,
                },
            ),
            (
                VaultTransferPhase::Failed,
                VaultTransferFingerprintKind::ObserveTime {
                    actor_device_id: None,
                },
            ),
            (
                VaultTransferPhase::Expired,
                VaultTransferFingerprintKind::Cancel {
                    actor_device_id: DeviceId::new(),
                    reason: VaultTransferCancelReason::UserCancelled,
                },
            ),
            (
                VaultTransferPhase::Invalidated,
                VaultTransferFingerprintKind::ObserveTime {
                    actor_device_id: None,
                },
            ),
        ] {
            let (_, t) = qa_terminal(VaultTransferChannel::Local, phase);
            let mut record = t.to_record();
            // Actor hủy ở Expired dùng đúng nguồn để cô lập loại.
            let kind = match kind {
                VaultTransferFingerprintKind::Cancel { reason, .. } => {
                    VaultTransferFingerprintKind::Cancel {
                        actor_device_id: record.source_device_id,
                        reason,
                    }
                }
                other => other,
            };
            record.last_operation.as_mut().unwrap().fingerprint.kind = kind;
            let now = if phase == VaultTransferPhase::Expired {
                100 + TTL
            } else {
                210
            };
            qa_expect_invalid(record, now, "terminal-wrong-kind");
        }

        // Actor trong fingerprint lệch vai/cặp máy.
        let (_, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Completed);
        let mut record = t.to_record();
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::CompletePromotion {
                actor_device_id: Some(record.source_device_id),
            };
        qa_expect_invalid(record, 200, "complete-actor-source");
        let (_, t) = qa_terminal(VaultTransferChannel::Local, VaultTransferPhase::Cancelled);
        let mut record = t.to_record();
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::Cancel {
                actor_device_id: DeviceId::new(),
                reason: VaultTransferCancelReason::UserCancelled,
            };
        qa_expect_invalid(record, 210, "cancel-actor-third");
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        cleanup_ok(&mut t, &f, 200);
        let base = t.to_record();
        let mut record = clone_record(&base);
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::ConfirmRelayCleanup {
                actor_device_id: Some(DeviceId::new()),
                channel: VaultTransferChannel::RealtimeRelay,
            };
        qa_expect_invalid(record, 210, "cleanup-actor-third");
        let mut record = clone_record(&base);
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::ConfirmRelayCleanup {
                actor_device_id: None,
                channel: VaultTransferChannel::StoreAndForward,
            };
        qa_expect_invalid(record, 210, "cleanup-channel-mismatch");

        // Tiến trình bất khả thi theo pha/kênh.
        let (_, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::Transferring,
        );
        let mut record = t.to_record();
        record.received_bytes = 1;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_received_bytes = 1;
        qa_expect_invalid(record, 200, "transferring-received");
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let mut record = t.to_record();
        record.sent_bytes = TOTAL - 1;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_sent_bytes = TOTAL - 1;
        qa_expect_invalid(record, 200, "stored-sent-incomplete");
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let mut record = t.to_record();
        record.sent_bytes = TOTAL - 1;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_sent_bytes = TOTAL - 1;
        qa_expect_invalid(record, 200, "receiving-sent-incomplete");
        let (_, t) = qa_terminal(VaultTransferChannel::Local, VaultTransferPhase::Cancelled);
        let mut record = t.to_record();
        record.received_bytes = 40;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_received_bytes = 40;
        qa_expect_invalid(record, 210, "cancelled-local-received");
        let (_, t) = qa_terminal(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Failed,
        );
        let mut record = t.to_record();
        record.received_bytes = TOTAL;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_received_bytes = TOTAL;
        qa_expect_invalid(record, 210, "failed-relay-received-total");

        // Đồng hồ governing equality ở bản ghi.
        for (channel, phase) in [
            (VaultTransferChannel::Local, VaultTransferPhase::Paired),
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::Transferring,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::StoredOnRelay,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::Receiving,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::ReceivedVerified,
            ),
        ] {
            let (_, t) = advance(channel, phase);
            let mut record = t.to_record();
            let governing = match phase {
                VaultTransferPhase::Paired | VaultTransferPhase::Transferring => {
                    record.pairing_deadline
                }
                _ => record.retention_deadline.unwrap(),
            };
            record.last_event_at = governing;
            record.last_operation.as_mut().unwrap().recorded_at = governing;
            // MarkStored kind còn đòi stored_at == last; ca Stored
            // vẫn hỏng vì đồng hồ governing, đúng ý kiểm.
            qa_expect_invalid(record, governing.get(), "active-at-governing-deadline");
        }
        // Expired trước hạn governing 1 giây, cả hai đường.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            at(100 + TTL),
        )
        .unwrap();
        let mut record = t.to_record();
        record.last_event_at = at(100 + TTL - 1);
        record.last_operation.as_mut().unwrap().recorded_at = at(100 + TTL - 1);
        qa_expect_invalid(record, 100 + TTL, "expired-before-session");
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let retention = t.retention_deadline().unwrap();
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            retention,
        )
        .unwrap();
        let mut record = t.to_record();
        record.last_event_at = at(retention.get() - 1);
        record.last_operation.as_mut().unwrap().recorded_at = at(retention.get() - 1);
        qa_expect_invalid(record, retention.get(), "expired-before-retention");

        // Cleanup bất tương thích.
        let (_, t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::ReceivedVerified,
        );
        let mut record = t.to_record();
        record.relay_cleanup = RelayCleanupState::Pending;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_relay_cleanup = RelayCleanupState::Pending;
        qa_expect_invalid(record, 200, "received-cleanup-pending");
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Completed,
        );
        let mut record = t.to_record();
        record.relay_cleanup = RelayCleanupState::NotRequired;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_relay_cleanup = RelayCleanupState::NotRequired;
        qa_expect_invalid(record, 200, "completed-sf-cleanup-not-required");
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::RealtimeRelay);
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(110),
        )
        .unwrap();
        let base = t.to_record();
        for cleanup in [RelayCleanupState::Pending, RelayCleanupState::Confirmed] {
            let mut record = clone_record(&base);
            record.relay_cleanup = cleanup;
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_relay_cleanup = cleanup;
            qa_expect_invalid(record, 200, "cancelled-sent0-cleanup");
        }
        let (_, t) = qa_terminal(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Cancelled,
        );
        let mut record = t.to_record();
        record.relay_cleanup = RelayCleanupState::NotRequired;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_relay_cleanup = RelayCleanupState::NotRequired;
        qa_expect_invalid(record, 210, "cancelled-sent-cleanup-not-required");

        // Phương trình mốc lưu/hạn lệch 1 giây và stored tại hạn
        // phiên.
        let (_, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let base = t.to_record();
        let mut record = clone_record(&base);
        record.retention_deadline = Some(at(record.retention_deadline.unwrap().get() - 1));
        qa_expect_invalid(record, 200, "retention-deadline-minus-one");
        let mut record = clone_record(&base);
        record.pairing_deadline = at(record.pairing_deadline.get() - 1);
        qa_expect_invalid(record, 200, "session-deadline-minus-one");
        let mut record = clone_record(&base);
        record.stored_at = Some(store_forward_upload_deadline(record.created_at).unwrap());
        record.retention_deadline = Some(at(store_forward_upload_deadline(record.created_at)
            .unwrap()
            .get()
            + RETENTION));
        record.last_event_at = store_forward_upload_deadline(record.created_at).unwrap();
        record.last_operation.as_mut().unwrap().recorded_at =
            store_forward_upload_deadline(record.created_at).unwrap();
        qa_expect_invalid(
            record,
            100 + crate::cto_policy::RELAY_STORE_FORWARD_UPLOAD_SECS,
            "stored-at-session-deadline",
        );
        let mut record = clone_record(&base);
        record.stored_at = Some(at(record.last_event_at.get() + 1));
        record.retention_deadline = Some(at(record.last_event_at.get() + 1 + RETENTION));
        qa_expect_invalid(record, 200, "stored-after-last-event");

        // Chính sách không hợp lệ từng trường chặn rehydrate;
        // terminal mốc tương lai dựng lại được nhưng mutation sau
        // đó đồng hồ lùi; Completed Pending mốc tương lai hỏng,
        // Confirmed mốc tương lai qua.
        let (_, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let base = t.to_record();
        for bad in [
            VaultTransferPolicy {
                max_evidence_window_secs: 0,
                ..policy()
            },
            VaultTransferPolicy {
                pairing_ttl_secs: -1,
                relay_session_ttl_secs: -1,
                ..policy()
            },
            VaultTransferPolicy {
                store_forward_retention_secs: i64::MIN,
                ..policy()
            },
        ] {
            assert_eq!(
                VaultTransfer::rehydrate(clone_record(&base), &binding_of(&base), bad, at(200))
                    .err(),
                Some(VaultTransferError::InvalidPolicy)
            );
        }
        let (f, t) = qa_terminal(VaultTransferChannel::Local, VaultTransferPhase::Cancelled);
        let mut restored = rehydrate_record(t.to_record(), 150).unwrap();
        assert_eq!(
            restored.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(150)
            ),
            Err(VaultTransferError::ClockRollback)
        );
        let (_, t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        qa_expect_invalid(t.to_record(), 150, "completed-pending-future-last");
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        cleanup_ok(&mut t, &f, 200);
        assert!(rehydrate_record(t.to_record(), 150).is_ok());
    }

    #[test]
    fn qa_rehydrate_continue_next_operation_each_phase() {
        // Dựng lại rồi tiếp tục thao tác hợp lệ tiếp theo từng pha,
        // dưới chính sách hiện hành khác hẳn giá trị đã áp.
        let changed = VaultTransferPolicy {
            max_evidence_window_secs: 60,
            pairing_ttl_secs: 60,
            relay_session_ttl_secs: 60,
            store_forward_retention_secs: 60,
            received_verified_ttl_secs: 120,
            promote_cancellation_window_secs: 60,
        };
        let restore = |t: &VaultTransfer, now: i64| {
            let record = t.to_record();
            let expected = binding_of(&record);
            VaultTransfer::rehydrate(record, &expected, changed, at(now)).unwrap()
        };

        let (f, t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let mut t = restore(&t, 150);
        assert!(
            t.begin_transfer(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                changed,
                at(150)
            )
            .is_ok()
        );
        assert_eq!(t.generation(), 2);

        let (f, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::Transferring,
        );
        let mut t = restore(&t, 150);
        assert!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_source(&f),
                TOTAL,
                changed,
                at(150)
            )
            .is_ok()
        );
        assert_eq!(t.sent_bytes(), TOTAL);

        let (f, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::StoredOnRelay,
        );
        let retention = t.retention_deadline().unwrap();
        let mut t = restore(&t, 150);
        assert!(
            t.begin_receipt(
                VaultTransferOperationId::new(),
                &snap_destination(&f),
                changed,
                at(150)
            )
            .is_ok()
        );
        // Retention đã lưu vẫn governing sau dựng lại + chính sách
        // retention hiện hành nhỏ hơn.
        assert!(matches!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                changed,
                retention
            ),
            Ok(VaultTransferOutcome::Applied { .. })
        ));
        assert_eq!(t.phase(), VaultTransferPhase::Expired);

        let (f, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let mut t = restore(&t, 160);
        assert!(
            t.report_progress(
                VaultTransferOperationId::new(),
                &snap_destination(&f),
                TOTAL,
                changed,
                at(160)
            )
            .is_ok()
        );
        // Confirm khẳng định cửa sổ 60 đúng trần hiện hành 60.
        let operation = VaultTransferOperationId::new();
        let assertion =
            VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.destination,
                f.vault_snapshot,
                TOTAL,
                at(170),
                at(230),
                destination_session_binding(),
            );
        assert!(matches!(
            t.confirm_receipt(
                operation,
                assertion,
                &snap_destination(&f),
                destination_session_binding(),
                changed,
                at(170)
            ),
            Ok(VaultTransferOutcome::ReceiptVerified { .. })
        ));

        let (f, t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::ReceivedVerified,
        );
        let mut t = restore(&t, 180);
        // Khởi tạo promote dưới chính sách hiện hành (cửa sổ grant
        // 60 đúng trần changed), effectuate theo cửa sổ đã áp 5
        // giây, complete sau promote.
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant_with_trust(
            f.account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            at(180),
            at(240),
            at(180),
        );
        assert!(
            t.initiate_promotion(
                operation,
                grant,
                &snap_destination(&f),
                destination_session_binding(),
                changed,
                at(180)
            )
            .is_ok()
        );
        assert_eq!(t.promote_effective_at(), Some(at(180 + PROMOTE_WINDOW)));
        assert!(matches!(
            t.effectuate_promotion(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                presenter_session_binding(),
                changed,
                at(180 + PROMOTE_WINDOW)
            ),
            Ok(VaultTransferOutcome::PromoteReady { .. })
        ));
        assert!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snap_promoted(&f, Some(f.destination)),
                changed,
                at(186)
            )
            .is_ok()
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        // Cleanup cửa sổ 60 đúng trần hiện hành sau dựng lại lần nữa.
        let mut t = restore(&t, 190);
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayCleanupAssertion::from_server_verification(
            f.account,
            f.transfer,
            operation,
            VaultTransferChannel::RealtimeRelay,
            at(190),
            at(250),
        );
        assert!(
            t.confirm_relay_cleanup(operation, assertion, &snap_system(&f), changed, at(190))
                .is_ok()
        );
        assert!(!t.is_active());

        for phase in [
            VaultTransferPhase::Cancelled,
            VaultTransferPhase::Failed,
            VaultTransferPhase::Invalidated,
        ] {
            let (f, t) = qa_terminal(VaultTransferChannel::RealtimeRelay, phase);
            let mut t = restore(&t, 210);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
            let operation = VaultTransferOperationId::new();
            let assertion = VerifiedRelayCleanupAssertion::from_server_verification(
                f.account,
                f.transfer,
                operation,
                VaultTransferChannel::RealtimeRelay,
                at(210),
                at(270),
            );
            assert!(
                t.confirm_relay_cleanup(operation, assertion, &snap_system(&f), changed, at(210))
                    .is_ok(),
                "cleanup after rehydrate {phase:?}"
            );
            assert!(!t.is_active());
        }
        let (f, t) = qa_terminal(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Expired,
        );
        let mut t = restore(&t, 100 + TTL + 10);
        let operation = VaultTransferOperationId::new();
        let assertion = VerifiedRelayCleanupAssertion::from_server_verification(
            f.account,
            f.transfer,
            operation,
            VaultTransferChannel::RealtimeRelay,
            at(100 + TTL + 10),
            at(100 + TTL + 70),
        );
        assert!(
            t.confirm_relay_cleanup(
                operation,
                assertion,
                &snap_system(&f),
                changed,
                at(100 + TTL + 10)
            )
            .is_ok()
        );
    }

    #[test]
    fn qa_getters_from_storage_and_debug_redacted_all_types() {
        let f = fx();
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            OtherActiveVaultTransfer::Other,
        );
        assert_eq!(snapshot.account_id(), f.account);
        assert_eq!(snapshot.account_state(), AccountState::Active);
        assert_eq!(
            snapshot.restriction(),
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            }
        );
        assert_eq!(snapshot.primary_device_id(), f.source);
        assert_eq!(snapshot.source_trust(), DeviceTrustState::TrustedPrimary);
        assert_eq!(
            snapshot.destination_trust(),
            DeviceTrustState::TrustedSecondary
        );
        assert_eq!(snapshot.actor_device_id(), Some(f.destination));
        assert_eq!(
            snapshot.other_active_transfer(),
            OtherActiveVaultTransfer::Other
        );

        let operation = VaultTransferOperationId::new();
        let pairing_assertion = pairing(
            &f,
            operation,
            VaultTransferChannel::StoreAndForward,
            at(100),
        );
        assert_eq!(pairing_assertion.account_id(), f.account);
        assert_eq!(pairing_assertion.transfer_id(), f.transfer);
        assert_eq!(pairing_assertion.operation_id(), operation);
        assert_eq!(pairing_assertion.source_device_id(), f.source);
        assert_eq!(pairing_assertion.destination_device_id(), f.destination);
        assert_eq!(
            pairing_assertion.channel(),
            VaultTransferChannel::StoreAndForward
        );
        assert_eq!(pairing_assertion.vault_snapshot_id(), f.vault_snapshot);
        assert_eq!(pairing_assertion.total_bytes(), TOTAL);
        assert!(pairing_assertion.relay_consent());
        assert!(!pairing_assertion.cellular_allowed());

        let stored = stored_assertion(&f, operation, 100);
        assert_eq!(stored.account_id(), f.account);
        assert_eq!(stored.transfer_id(), f.transfer);
        assert_eq!(stored.operation_id(), operation);
        assert_eq!(stored.vault_snapshot_id(), f.vault_snapshot);
        assert_eq!(stored.total_bytes(), TOTAL);
        let receipt = receipt_assertion(&f, operation, 100);
        assert_eq!(receipt.account_id(), f.account);
        assert_eq!(receipt.transfer_id(), f.transfer);
        assert_eq!(receipt.operation_id(), operation);
        assert_eq!(receipt.destination_device_id(), f.destination);
        assert_eq!(receipt.vault_snapshot_id(), f.vault_snapshot);
        assert_eq!(receipt.total_bytes(), TOTAL);
        let cleanup = cleanup_assertion(&f, operation, VaultTransferChannel::RealtimeRelay, 100);
        assert_eq!(cleanup.account_id(), f.account);
        assert_eq!(cleanup.transfer_id(), f.transfer);
        assert_eq!(cleanup.operation_id(), operation);
        assert_eq!(cleanup.channel(), VaultTransferChannel::RealtimeRelay);

        // from_storage + getters bản ghi + dựng lại.
        let (f, t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        let base = t.to_record();
        let record = VaultTransferRecord::from_storage(
            base.account_id,
            base.transfer_id,
            base.source_device_id,
            base.destination_device_id,
            base.channel,
            base.phase,
            base.relay_cleanup,
            base.vault_snapshot_id,
            base.total_bytes,
            base.declared_vault_ciphertext_bytes,
            base.manifest_digest,
            base.sent_bytes,
            base.received_bytes,
            base.relay_consent,
            base.cellular_allowed,
            base.method,
            base.pairing_ttl_secs,
            base.relay_session_ttl_secs,
            base.store_forward_retention_secs,
            base.received_verified_ttl_secs,
            base.promote_cancellation_window_secs,
            base.created_at,
            base.pairing_deadline,
            base.relay_deadline,
            base.legacy_upload_expiry,
            base.stored_at,
            base.retention_deadline,
            base.received_verified_at,
            base.received_deadline,
            base.promote_initiated_at,
            base.promote_effective_at,
            base.promote_effectuated_at,
            base.generation,
            base.last_event_at,
            base.last_operation.as_ref().map(copy_last_operation),
        );
        assert_eq!(record.account_id(), f.account);
        assert_eq!(record.transfer_id(), f.transfer);
        assert_eq!(record.source_device_id(), f.source);
        assert_eq!(record.destination_device_id(), f.destination);
        assert_eq!(record.channel(), VaultTransferChannel::StoreAndForward);
        assert_eq!(record.phase(), VaultTransferPhase::Receiving);
        assert_eq!(record.relay_cleanup_state(), RelayCleanupState::NotRequired);
        assert_eq!(record.generation(), base.generation);
        assert_eq!(record.created_at(), at(100));
        assert_eq!(record.last_event_at(), at(150));
        assert_eq!(
            record.last_operation().unwrap().id,
            base.last_operation.as_ref().unwrap().id
        );
        assert!(rehydrate_record(record, 200).is_ok());

        // Debug mọi kiểu công khai đều che, không sentinel định danh.
        let sentinels = [
            f.account.to_string(),
            f.source.to_string(),
            f.destination.to_string(),
            f.transfer.to_string(),
            f.vault_snapshot.to_string(),
            operation.to_string(),
        ];
        let (mut t, _, create_effects) = create_with_op(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        confirm_ok(&mut t, &f, 130);
        let completion = promote_ready_ok(&mut t, &f, 131);
        let debugs = [
            format!("{:?}", policy()),
            format!("{:?}", VaultTransferChannel::StoreAndForward),
            format!("{:?}", VaultTransferPhase::Receiving),
            format!("{:?}", RelayCleanupState::Pending),
            format!("{:?}", OtherActiveVaultTransfer::Unknown),
            format!("{:?}", VaultTransferCancelReason::UserCancelled),
            format!("{:?}", VaultTransferFailureCause::IntegrityMismatch),
            format!("{:?}", snapshot),
            format!("{:?}", pairing_assertion),
            format!("{:?}", stored),
            format!("{:?}", receipt),
            format!("{:?}", cleanup),
            format!(
                "{:?}",
                VaultTransferAuditKind::Initiated {
                    channel: VaultTransferChannel::Local
                }
            ),
            format!("{:?}", VaultTransferNotificationKind::Completed),
            format!("{:?}", create_effects),
            format!("{:?}", VaultTransferOutcome::NoChange),
            format!("{:?}", VaultTransferOutcome::AlreadyApplied),
            format!("{:?}", t.last_operation().fingerprint.kind),
            format!("{:?}", t.last_operation().fingerprint),
            format!("{:?}", t.last_operation()),
            format!("{:?}", binding_of(&t.to_record())),
            format!("{:?}", t.to_record()),
            format!("{completion:?}"),
        ];
        for debug in &debugs {
            assert!(debug.contains("(..)"), "{debug}");
            for sentinel in &sentinels {
                assert!(!debug.contains(sentinel), "{debug} leaks {sentinel}");
            }
        }
        assert_eq!(format!("{completion:?}"), "VaultTransferCompletion(..)");
    }
    fn qa_registry(f: &Fx) -> AccountDeviceRegistry {
        registry(f)
    }

    fn qa_completion(
        account: AccountId,
        source: DeviceId,
        destination: DeviceId,
        vault_snapshot: VaultSnapshotId,
        method: ReauthenticationMethod,
        now: i64,
    ) -> VaultTransferCompletion {
        let transfer_id = VaultTransferId::new();
        let create_operation = VaultTransferOperationId::new();
        let grant = mint_grant(
            account,
            SensitiveAction::TransferVault {
                destination_device: destination,
            },
            create_operation.as_uuid(),
            method,
            Some(source),
            at(now),
            at(now + 300),
            at(now),
        );
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            account,
            transfer_id,
            create_operation,
            source,
            destination,
            VaultTransferChannel::Local,
            vault_snapshot,
            TOTAL,
            TOTAL,
            MANIFEST_DIGEST,
            false,
            false,
            at(now),
            at(now + 300),
            source_session_binding(),
        );
        let snapshot = |actor: DeviceId, other: OtherActiveVaultTransfer| {
            let actor_trust = if actor == source {
                DeviceTrustState::TrustedPrimary
            } else {
                DeviceTrustState::TrustedSecondary
            };
            VaultTransferSnapshot::new(
                account,
                AccountState::Active,
                AccountRestriction::None,
                source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(actor),
                actor_trust,
                other,
            )
        };
        let mut t = VaultTransfer::create(
            transfer_id,
            create_operation,
            grant,
            pairing,
            &snapshot(source, OtherActiveVaultTransfer::None),
            source_session_binding(),
            policy(),
            at(now),
        )
        .unwrap()
        .transfer;
        t.begin_transfer(
            VaultTransferOperationId::new(),
            &snapshot(source, OtherActiveVaultTransfer::ThisTransfer),
            policy(),
            at(now + 10),
        )
        .unwrap();
        t.report_progress(
            VaultTransferOperationId::new(),
            &snapshot(source, OtherActiveVaultTransfer::ThisTransfer),
            TOTAL,
            policy(),
            at(now + 20),
        )
        .unwrap();
        let confirm_operation = VaultTransferOperationId::new();
        let assertion =
            VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                account,
                transfer_id,
                confirm_operation,
                destination,
                vault_snapshot,
                TOTAL,
                at(now + 30),
                at(now + 330),
                destination_session_binding(),
            );
        t.confirm_receipt(
            confirm_operation,
            assertion,
            &snapshot(destination, OtherActiveVaultTransfer::ThisTransfer),
            destination_session_binding(),
            policy(),
            at(now + 30),
        )
        .unwrap();
        let initiate_operation = VaultTransferOperationId::new();
        let promote_grant = mint_grant_with_trust(
            account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: destination,
            },
            initiate_operation.as_uuid(),
            method,
            DeviceTrustState::TrustedSecondary,
            Some(destination),
            at(now + 40),
            at(now + 340),
            at(now + 40),
        );
        t.initiate_promotion(
            initiate_operation,
            promote_grant,
            &snapshot(destination, OtherActiveVaultTransfer::ThisTransfer),
            destination_session_binding(),
            policy(),
            at(now + 40),
        )
        .unwrap();
        match t
            .effectuate_promotion(
                VaultTransferOperationId::new(),
                &snapshot(destination, OtherActiveVaultTransfer::ThisTransfer),
                presenter_session_binding(),
                policy(),
                at(now + 40 + PROMOTE_WINDOW),
            )
            .unwrap()
        {
            VaultTransferOutcome::PromoteReady { completion, .. } => completion,
            _ => panic!("qa_completion must mint token at effectuate"),
        }
    }

    #[test]
    fn qa_registry_promote_token_transplant_and_gates() {
        use crate::device_registry::DeviceRegistryAuditKind;

        let registry_policy = DeviceRegistryPolicy {
            max_assertion_window_secs: 300,
        };
        // Token tài khoản khác / nguồn khác / đích khác đều
        // ReceiptMismatch, con trỏ không dời.
        let f = fx();
        let mut registry = qa_registry(&f);
        let snapshot = registry_snapshot(&f, &registry, AccountRestriction::None);
        let completion = qa_completion(
            f.other_account,
            f.source,
            f.destination,
            f.vault_snapshot,
            ReauthenticationMethod::VaultPassword,
            100,
        );
        assert_eq!(
            registry.promote_primary_internal(
                DeviceOperationId::new(),
                f.destination,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                registry_policy,
                at(150),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        assert_eq!(registry.primary_device_id(), f.source);
        let completion = qa_completion(
            f.account,
            f.third,
            f.destination,
            f.vault_snapshot,
            ReauthenticationMethod::VaultPassword,
            100,
        );
        assert_eq!(
            registry.promote_primary_internal(
                DeviceOperationId::new(),
                f.destination,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                registry_policy,
                at(150),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        let completion = qa_completion(
            f.account,
            f.source,
            f.destination,
            f.vault_snapshot,
            ReauthenticationMethod::VaultPassword,
            100,
        );
        assert_eq!(
            registry.promote_primary_internal(
                DeviceOperationId::new(),
                f.third,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                registry_policy,
                at(150),
            ),
            Err(DeviceRegistryError::ReceiptMismatch)
        );
        assert_eq!(registry.primary_device_id(), f.source);

        // Đích trong token chưa đăng ký sổ: DestinationUnknown.
        let f = fx();
        let mut registry = qa_registry(&f);
        let snapshot = registry_snapshot(&f, &registry, AccountRestriction::None);
        let completion = qa_completion(
            f.account,
            f.source,
            f.third,
            f.vault_snapshot,
            ReauthenticationMethod::VaultPassword,
            100,
        );
        assert_eq!(
            registry.promote_primary_internal(
                DeviceOperationId::new(),
                f.third,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                registry_policy,
                at(150),
            ),
            Err(DeviceRegistryError::DestinationUnknown)
        );
        assert_eq!(registry.primary_device_id(), f.source);

        // Ảnh chụp sổ lệch tài khoản/con trỏ, hạn chế Unknown,
        // tài khoản Inactive/Unknown, chính sách không hợp lệ,
        // đồng hồ lùi đều chặn promote bằng token, con trỏ giữ.
        let f = fx();
        let mut registry = qa_registry(&f);
        for (snapshot, promote_policy, now, expected) in [
            (
                DeviceRegistrySnapshot {
                    account_id: f.other_account,
                    account_state: AccountState::Active,
                    restriction: AccountRestriction::None,
                    primary_device_id: f.source,
                },
                registry_policy,
                150,
                DeviceRegistryError::SnapshotMismatch,
            ),
            (
                DeviceRegistrySnapshot {
                    account_id: f.account,
                    account_state: AccountState::Active,
                    restriction: AccountRestriction::None,
                    primary_device_id: f.destination,
                },
                registry_policy,
                150,
                DeviceRegistryError::SnapshotMismatch,
            ),
            (
                DeviceRegistrySnapshot {
                    account_id: f.account,
                    account_state: AccountState::Active,
                    restriction: AccountRestriction::Unknown,
                    primary_device_id: f.source,
                },
                registry_policy,
                150,
                DeviceRegistryError::RestrictionUnknown,
            ),
            (
                DeviceRegistrySnapshot {
                    account_id: f.account,
                    account_state: AccountState::Inactive,
                    restriction: AccountRestriction::None,
                    primary_device_id: f.source,
                },
                registry_policy,
                150,
                DeviceRegistryError::AccountNotActive,
            ),
            (
                DeviceRegistrySnapshot {
                    account_id: f.account,
                    account_state: AccountState::Unknown,
                    restriction: AccountRestriction::None,
                    primary_device_id: f.source,
                },
                registry_policy,
                150,
                DeviceRegistryError::AccountStateUnknown,
            ),
            (
                registry_snapshot(&f, &registry, AccountRestriction::None),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 0,
                },
                150,
                DeviceRegistryError::InvalidPolicy,
            ),
            (
                registry_snapshot(&f, &registry, AccountRestriction::None),
                registry_policy,
                5,
                DeviceRegistryError::ClockRollback,
            ),
        ] {
            let completion = qa_completion(
                f.account,
                f.source,
                f.destination,
                f.vault_snapshot,
                ReauthenticationMethod::VaultPassword,
                100,
            );
            assert_eq!(
                registry.promote_primary_internal(
                    DeviceOperationId::new(),
                    f.destination,
                    &snapshot,
                    InternalPromotionEvidence::CompletedDirectTransfer { completion },
                    presenter_session_binding(),
                    promote_policy,
                    at(now),
                ),
                Err(expected)
            );
            assert_eq!(registry.primary_device_id(), f.source);
        }

        // Promote hợp lệ: hiệu ứng đúng thứ tự audit -> wipe máy cũ
        // còn Active -> notify cặp máy chủ thể; sinh trắc trong
        // token giữ nguyên phương thức fingerprint phía sổ.
        let f = fx();
        let mut registry = qa_registry(&f);
        let snapshot = registry_snapshot(&f, &registry, AccountRestriction::None);
        let completion = qa_completion(
            f.account,
            f.source,
            f.destination,
            f.vault_snapshot,
            ReauthenticationMethod::BiometricCurrentSet,
            100,
        );
        assert_eq!(
            completion.method(),
            ReauthenticationMethod::BiometricCurrentSet
        );
        let outcome = registry
            .promote_primary_internal(
                DeviceOperationId::new(),
                f.destination,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                registry_policy,
                at(150),
            )
            .unwrap();
        assert_eq!(
            outcome,
            DeviceRegistryOutcome::Promoted {
                effects: vec![
                    DeviceRegistryEffect::RecordAudit {
                        kind: DeviceRegistryAuditKind::PrimaryTransferred {
                            path: PrimaryTransferPath::DirectTransfer,
                        },
                    },
                    DeviceRegistryEffect::RequireVaultWipeOnNextConnect {
                        device_id: f.source,
                    },
                    DeviceRegistryEffect::NotifyPrimaryTransferred {
                        from_device_id: f.source,
                        to_device_id: f.destination,
                    },
                ],
            }
        );
        assert_eq!(registry.primary_device_id(), f.destination);
        assert_eq!(
            registry.trust_state(Some(f.source)),
            DeviceTrustState::TrustedSecondary
        );
        assert_eq!(
            registry.trust_state(Some(f.destination)),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(
            registry.trust_state(Some(f.third)),
            DeviceTrustState::Unknown
        );
        assert_eq!(registry.trust_state(None), DeviceTrustState::Untrusted);
    }

    #[test]
    fn qa_registry_promote_exact_retry_axes_and_windows() {
        let registry_policy = DeviceRegistryPolicy {
            max_assertion_window_secs: 300,
        };
        let f = fx();
        let mut registry = qa_registry(&f);
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        confirm_ok(&mut t, &f, 130);
        let completion = promote_ready_ok(&mut t, &f, 131);
        let promote_operation = promote_ok(&f, &mut registry, completion, 140);
        let snapshot = registry_snapshot(&f, &registry, AccountRestriction::None);
        let receipt = |account: AccountId,
                       operation: DeviceOperationId,
                       path: PrimaryTransferPath,
                       source: DeviceId,
                       destination: DeviceId,
                       vault_snapshot: VaultSnapshotId,
                       observed: i64,
                       valid_until: i64| {
            VerifiedVaultReceiptAssertion::from_server_verification_with_session(
                account,
                operation,
                path,
                source,
                destination,
                vault_snapshot,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                at(observed),
                at(valid_until),
                presenter_session_binding(),
            )
        };
        // Trục nhận diện lệch: xung đột.
        for (destination, evidence) in [
            (
                f.third,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        f.account,
                        promote_operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.source,
                        f.destination,
                        f.vault_snapshot,
                        150,
                        450,
                    ),
                },
            ),
            (
                f.destination,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        f.account,
                        promote_operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.third,
                        f.destination,
                        f.vault_snapshot,
                        150,
                        450,
                    ),
                },
            ),
            (
                f.destination,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        f.account,
                        promote_operation,
                        PrimaryTransferPath::BackupRestore,
                        f.source,
                        f.destination,
                        f.vault_snapshot,
                        150,
                        450,
                    ),
                },
            ),
            (
                f.destination,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        f.account,
                        promote_operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.source,
                        f.destination,
                        VaultSnapshotId::new(),
                        150,
                        450,
                    ),
                },
            ),
        ] {
            assert_eq!(
                registry.promote_primary(
                    promote_operation,
                    destination,
                    &snapshot,
                    evidence,
                    presenter_session_binding(),
                    registry_policy,
                    at(150),
                ),
                Err(DeviceRegistryError::OperationConflict)
            );
        }
        // Tài khoản/thao tác trong biên nhận lệch: ReceiptMismatch.
        for evidence in [
            PromotionEvidence::ExactRetry {
                receipt: receipt(
                    f.other_account,
                    promote_operation,
                    PrimaryTransferPath::DirectTransfer,
                    f.source,
                    f.destination,
                    f.vault_snapshot,
                    150,
                    450,
                ),
            },
            PromotionEvidence::ExactRetry {
                receipt: receipt(
                    f.account,
                    DeviceOperationId::new(),
                    PrimaryTransferPath::DirectTransfer,
                    f.source,
                    f.destination,
                    f.vault_snapshot,
                    150,
                    450,
                ),
            },
        ] {
            assert_eq!(
                registry.promote_primary(
                    promote_operation,
                    f.destination,
                    &snapshot,
                    evidence,
                    presenter_session_binding(),
                    registry_policy,
                    at(150),
                ),
                Err(DeviceRegistryError::ReceiptMismatch)
            );
        }
        // Cửa sổ biên nhận: quá trần, quan sát trước mốc ghi cuối,
        // tại valid_until đều chặn; đúng trần + tại valid-1 qua.
        for (observed, valid_until, now, expected) in [
            (
                150,
                150 + 300 + 1,
                150,
                DeviceRegistryError::AssertionWindowTooLong,
            ),
            (
                139,
                439,
                150,
                DeviceRegistryError::AssertionOutsideValidityWindow,
            ),
            (
                150,
                450,
                450,
                DeviceRegistryError::AssertionOutsideValidityWindow,
            ),
        ] {
            assert_eq!(
                registry.promote_primary(
                    promote_operation,
                    f.destination,
                    &snapshot,
                    PromotionEvidence::ExactRetry {
                        receipt: receipt(
                            f.account,
                            promote_operation,
                            PrimaryTransferPath::DirectTransfer,
                            f.source,
                            f.destination,
                            f.vault_snapshot,
                            observed,
                            valid_until,
                        ),
                    },
                    presenter_session_binding(),
                    registry_policy,
                    at(now),
                ),
                Err(expected)
            );
        }
        assert_eq!(
            registry.promote_primary(
                promote_operation,
                f.destination,
                &snapshot,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        f.account,
                        promote_operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.source,
                        f.destination,
                        f.vault_snapshot,
                        150,
                        150 + 300,
                    ),
                },
                presenter_session_binding(),
                registry_policy,
                at(150 + 300 - 1),
            ),
            Ok(DeviceRegistryOutcome::AlreadyApplied)
        );
        // Thử lại trình token thay vì ExactRetry: ExactRetryRequired.
        let completion = qa_completion(
            f.account,
            f.source,
            f.destination,
            f.vault_snapshot,
            ReauthenticationMethod::VaultPassword,
            800,
        );
        assert_eq!(
            registry.promote_primary_internal(
                promote_operation,
                f.destination,
                &snapshot,
                InternalPromotionEvidence::CompletedDirectTransfer { completion },
                presenter_session_binding(),
                registry_policy,
                at(850),
            ),
            Err(DeviceRegistryError::ExactRetryRequired)
        );
        // ExactRetry cho thao tác mới: ExactRetryNotAllowed.
        let new_operation = DeviceOperationId::new();
        assert_eq!(
            registry.promote_primary(
                new_operation,
                f.destination,
                &snapshot,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        f.account,
                        new_operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.source,
                        f.destination,
                        f.vault_snapshot,
                        860,
                        1160,
                    ),
                },
                presenter_session_binding(),
                registry_policy,
                at(860),
            ),
            Err(DeviceRegistryError::ExactRetryNotAllowed)
        );
        // Thử lại exact khi chờ đổi email: ảnh chụp hiện tại chặn.
        let pending_snapshot = registry_snapshot(
            &f,
            &registry,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        assert_eq!(
            registry.promote_primary(
                promote_operation,
                f.destination,
                &pending_snapshot,
                PromotionEvidence::ExactRetry {
                    receipt: receipt(
                        f.account,
                        promote_operation,
                        PrimaryTransferPath::DirectTransfer,
                        f.source,
                        f.destination,
                        f.vault_snapshot,
                        870,
                        1170,
                    ),
                },
                presenter_session_binding(),
                registry_policy,
                at(870),
            ),
            Err(DeviceRegistryError::AccountRestricted)
        );
        assert_eq!(registry.primary_device_id(), f.destination);
    }

    #[test]
    fn qa_closure_state_blocks_account_closure_until_cleanup_confirmed() {
        use crate::account_closure::{
            AccountClosure, AccountClosureError, AccountClosureOutcome, AccountClosurePolicy,
            AccountClosureSnapshot, BackupDisposition, ClosureConfirmationEvidence, PlanItem,
        };
        use crate::ids::{AccountClosureId, AccountClosureOperationId};

        // Completed relay cleanup Pending: closure_state Active
        // chặn đóng tài khoản thật; Confirmed: None cho đóng.
        let f = fx();
        let mut registry = qa_registry(&f);
        let mut t = create_ok(&f, VaultTransferChannel::RealtimeRelay);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        confirm_ok(&mut t, &f, 130);
        let completion = promote_ready_ok(&mut t, &f, 131);
        promote_ok(&f, &mut registry, completion, 140);
        complete_ok(&mut t, &f, 150);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert_eq!(t.closure_state(), ActiveVaultTransferState::Active);

        let mut closure = AccountClosure::create(f.account, at(0));
        let closure_policy = AccountClosurePolicy {
            max_grant_window_secs: 300,
            max_evidence_window_secs: CAP,
            max_plan_items: 100,
        };
        let attempt_close =
            |closure: &mut AccountClosure, transfer_state: ActiveVaultTransferState, now: i64| {
                let operation = AccountClosureOperationId::new();
                let grant = mint_grant_in_session(
                    f.account,
                    SensitiveAction::DeleteAccount,
                    operation.as_uuid(),
                    ReauthenticationMethod::VaultPassword,
                    Some(f.destination),
                    at(now),
                    at(now + 300),
                    at(now),
                    destination_session_binding(),
                );
                let snapshot = AccountClosureSnapshot::new(
                    f.account,
                    AccountState::Active,
                    AccountRestriction::None,
                    EmailIdentityId::new(),
                    transfer_state,
                    Some(f.destination),
                    DeviceTrustState::TrustedPrimary,
                );
                closure.confirm_closure(
                    &snapshot,
                    operation,
                    AccountClosureId::new(),
                    vec![PlanItem::Backup {
                        disposition: BackupDisposition::NoBackup,
                    }],
                    Vec::new(),
                    ClosureConfirmationEvidence::FreshGrant(grant),
                    closure_policy,
                    at(now),
                )
            };
        assert_eq!(
            attempt_close(&mut closure, t.closure_state(), 200),
            Err(AccountClosureError::VaultTransferActive)
        );
        assert_eq!(
            attempt_close(&mut closure, ActiveVaultTransferState::Unknown, 200),
            Err(AccountClosureError::VaultTransferUnknown)
        );
        cleanup_ok(&mut t, &f, 210);
        assert_eq!(t.closure_state(), ActiveVaultTransferState::None);
        assert!(matches!(
            attempt_close(&mut closure, t.closure_state(), 220),
            Ok(AccountClosureOutcome::Applied { .. })
        ));

        // ReceivedVerified và terminal Pending cũng chặn; terminal
        // NotRequired/Confirmed không chặn phía trạng thái chuyển.
        let (_, t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        assert_eq!(t.closure_state(), ActiveVaultTransferState::Active);
        let (_, t) = qa_terminal(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Failed,
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert_eq!(t.closure_state(), ActiveVaultTransferState::Active);
        let (_, t) = qa_terminal(VaultTransferChannel::Local, VaultTransferPhase::Failed);
        assert_eq!(t.closure_state(), ActiveVaultTransferState::None);
    }
    #[test]
    fn promote_policy_bounds_received_ttl_window_plus_minus_one() {
        // Trần CTO riêng: TTL nhận 604_800, cửa sổ hủy 86_400,
        // cửa sổ < TTL, dương; kiểm qua entry create thật.
        let cto = VaultTransferPolicy::cto();
        assert_eq!(cto.received_verified_ttl_secs, 604_800);
        assert_eq!(cto.promote_cancellation_window_secs, 86_400);
        let f = fx();
        let snapshot = create_snapshot_none(&f);
        let create = |policy_value: VaultTransferPolicy| {
            let operation = VaultTransferOperationId::new();
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.destination, at(100)),
                pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                &snapshot,
                source_session_binding(),
                policy_value,
                at(100),
            )
            .map(|outcome| outcome.transfer)
        };
        for (ttl, window, ok) in [
            (604_799_i64, 86_400_i64, true),
            (604_800, 86_400, true),
            (604_801, 86_400, false),
            (0, 86_400, false),
            (-1, 86_400, false),
            (i64::MAX, 86_400, false),
            (604_800, 86_399, true),
            (604_800, 86_401, false),
            (604_800, 0, false),
            (604_800, -1, false),
            (604_800, i64::MAX, false),
            // Cửa sổ phải nhỏ hơn TTL: bằng/lớn hơn đều hỏng dù
            // từng trục trong trần.
            (100, 99, true),
            (100, 100, false),
            (100, 101, false),
            (2, 1, true),
            (1, 1, false),
        ] {
            let policy_value = VaultTransferPolicy {
                received_verified_ttl_secs: ttl,
                promote_cancellation_window_secs: window,
                ..policy()
            };
            assert_eq!(
                create(policy_value).is_ok(),
                ok,
                "ttl={ttl} window={window}"
            );
            if !ok {
                assert_eq!(
                    create(policy_value).err(),
                    Some(VaultTransferError::InvalidPolicy),
                    "ttl={ttl} window={window}"
                );
            }
        }
        // Giá trị đã áp lưu vào aggregate + fingerprint Create.
        let transfer = create(cto).unwrap();
        assert_eq!(transfer.received_verified_ttl_secs(), 604_800);
        assert_eq!(transfer.promote_cancellation_window_secs(), 86_400);
        assert_eq!(transfer.received_verified_at(), None);
        assert_eq!(transfer.received_deadline(), None);
        assert_eq!(transfer.promote_initiated_at(), None);
        assert_eq!(transfer.promote_effective_at(), None);
        assert_eq!(transfer.promote_effectuated_at(), None);
    }

    #[test]
    fn initiate_promotion_boundaries_latest_initiation() {
        // Confirm 160, TTL đã áp 3_600 -> deadline 3_760, cửa sổ
        // 5 -> khởi tạo chậm nhất 3_755 (effective == deadline
        // được chấp nhận), 3_756 quá muộn.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let generation = t.generation();
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant(&f, operation, at(3_756)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(3_756),
            ),
            Err(VaultTransferError::PromoteInitiationTooLate)
        );
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        assert_eq!(t.generation(), generation);
        assert_eq!(t.promote_initiated_at(), None);
        // Tại deadline và sau deadline cũng quá muộn, không đổi
        // trạng thái; định danh bị từ chối dùng lại được.
        for now in [3_760, 3_761, 10_000] {
            assert_eq!(
                t.initiate_promotion(
                    operation,
                    promote_grant(&f, operation, at(now)),
                    &snap_destination(&f),
                    destination_session_binding(),
                    policy(),
                    at(now),
                ),
                Err(VaultTransferError::PromoteInitiationTooLate),
                "now={now}"
            );
        }
        assert_eq!(t.generation(), generation);
        // Đúng mốc chậm nhất: effective == deadline.
        let outcome = t
            .initiate_promotion(
                operation,
                promote_grant(&f, operation, at(3_755)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(3_755),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: audit_notify(
                    &f,
                    VaultTransferAuditKind::PromoteInitiated,
                    VaultTransferNotificationKind::PromoteInitiated,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(t.promote_initiated_at(), Some(at(3_755)));
        assert_eq!(t.promote_effective_at(), Some(at(3_760)));
        assert_eq!(t.promote_effective_at(), t.received_deadline());
        // Khởi tạo lần hai bằng thao tác tươi: sai pha.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant(&f, operation, at(3_756)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(3_756),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        // Sai pha ở các pha còn lại.
        for phase in [
            VaultTransferPhase::Paired,
            VaultTransferPhase::Transferring,
            VaultTransferPhase::Completed,
        ] {
            let (f, mut t) = advance(VaultTransferChannel::Local, phase);
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.initiate_promotion(
                    operation,
                    promote_grant(&f, operation, at(200)),
                    &snap_destination(&f),
                    destination_session_binding(),
                    policy(),
                    at(200),
                ),
                Err(VaultTransferError::InvalidPhase),
                "phase={phase:?}"
            );
        }
    }

    #[test]
    fn initiate_promotion_grant_matrix_every_axis() {
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let generation = t.generation();
        let attempt = |t: &mut VaultTransfer,
                       grant: SensitiveActionGrant,
                       operation: VaultTransferOperationId,
                       now: i64| {
            t.initiate_promotion(
                operation,
                grant,
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(now),
            )
        };
        // Tài khoản khác.
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant_with_trust(
            f.other_account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            at(200),
            at(500),
            at(200),
        );
        assert_eq!(
            attempt(&mut t, grant, operation, 200),
            Err(VaultTransferError::GrantMismatch)
        );
        // Action TransferVault (nghĩa vụ rỗng) trình cho promote.
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            attempt(
                &mut t,
                transfer_grant(&f, operation, f.destination, at(200)),
                operation,
                200,
            ),
            Err(VaultTransferError::GrantMismatch)
        );
        // Đích khác trong action + máy trình là máy đó.
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant_with_trust(
            f.account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.third,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedSecondary,
            Some(f.third),
            at(200),
            at(500),
            at(200),
        );
        assert_eq!(
            attempt(&mut t, grant, operation, 200),
            Err(VaultTransferError::GrantMismatch)
        );
        // UUID grant khác UUID thao tác.
        let operation = VaultTransferOperationId::new();
        let other = VaultTransferOperationId::new();
        assert_eq!(
            attempt(&mut t, promote_grant(&f, other, at(200)), operation, 200),
            Err(VaultTransferError::GrantMismatch)
        );
        // Cửa sổ grant vượt trần min(max_evidence, 300) của
        // aggregate: policy evidence 60, grant 61 (mint qua cổng
        // §4.4 trần 300, aggregate chặn); đúng 300 qua khi policy
        // evidence 600 (kiểm ở lượt thành công dưới).
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant_with_trust(
            f.account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            at(200),
            at(261),
            at(200),
        );
        assert_eq!(
            t.initiate_promotion(
                operation,
                grant,
                &snap_destination(&f),
                destination_session_binding(),
                VaultTransferPolicy {
                    max_evidence_window_secs: 60,
                    ..policy()
                },
                at(200),
            ),
            Err(VaultTransferError::GrantWindowTooLong)
        );
        // Quan sát trước mốc sự kiện cuối (confirm 160).
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant_with_trust(
            f.account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            at(159),
            at(459),
            at(200),
        );
        assert_eq!(
            attempt(&mut t, grant, operation, 200),
            Err(VaultTransferError::GrantOutsideValidityWindow)
        );
        // now == valid_until và observed > now đều ngoài cửa sổ.
        let operation = VaultTransferOperationId::new();
        let grant = mint_grant_with_trust(
            f.account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            },
            operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            at(200),
            at(500),
            at(200),
        );
        assert_eq!(
            attempt(&mut t, grant, operation, 500),
            Err(VaultTransferError::GrantOutsideValidityWindow)
        );
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        assert_eq!(t.generation(), generation);
        // Phương thức khóa khôi phục/không rõ và binding digest
        // hỏng không mint được grant promote ở cổng §4.4
        // (aggregate kiểm lại là phòng thủ sâu).
        for method in [
            ReauthenticationMethod::RecoveryKey,
            ReauthenticationMethod::Unknown,
        ] {
            let operation = VaultTransferOperationId::new();
            let context = SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.destination),
                device_trust: DeviceTrustState::TrustedSecondary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            };
            let action = SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            };
            let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                Some(f.destination),
                SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                action,
                method,
                at(200),
                at(500),
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
            );
            assert!(
                authorize_sensitive_action(
                    context,
                    action,
                    Some(evidence),
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: 300,
                    },
                    at(200),
                )
                .is_err(),
                "method={method:?}"
            );
        }
        for binding in [
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [0; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [0; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [0; 32],
                digest_version: 1,
            },
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 2,
            },
        ] {
            let operation = VaultTransferOperationId::new();
            let context = SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.destination),
                device_trust: DeviceTrustState::TrustedSecondary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            };
            let action = SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            };
            let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                Some(f.destination),
                SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                action,
                ReauthenticationMethod::VaultPassword,
                at(200),
                at(500),
                binding,
            );
            assert!(
                authorize_sensitive_action(
                    context,
                    action,
                    Some(evidence),
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: 300,
                    },
                    at(200),
                )
                .is_err()
            );
        }
        // Sinh trắc học + cửa sổ đúng 300: thành công.
        let operation = VaultTransferOperationId::new();
        let grant = promote_grant_method(
            &f,
            operation,
            ReauthenticationMethod::BiometricCurrentSet,
            at(200),
        );
        assert_eq!(grant.obligations().len(), 1);
        assert!(attempt(&mut t, grant, operation, 200).is_ok());
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
    }

    #[test]
    fn initiate_promotion_authority_matrix() {
        // Chờ đổi email / không hoạt động / Unknown chặn; nguồn
        // Revoked qua; nguồn sai vai, đích sai vai, actor sai đều
        // chặn đúng lỗi.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let attempt = |t: &mut VaultTransfer, snapshot: &VaultTransferSnapshot| {
            let operation = VaultTransferOperationId::new();
            t.initiate_promotion(
                operation,
                promote_grant(&f, operation, at(200)),
                snapshot,
                destination_session_binding(),
                policy(),
                at(200),
            )
        };
        for (state, restriction, expected) in [
            (
                AccountState::Active,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                VaultTransferError::AccountRestricted,
            ),
            (
                AccountState::Inactive,
                AccountRestriction::None,
                VaultTransferError::AccountNotActive,
            ),
            (
                AccountState::Unknown,
                AccountRestriction::None,
                VaultTransferError::AccountStateUnknown,
            ),
            (
                AccountState::Active,
                AccountRestriction::Unknown,
                VaultTransferError::RestrictionUnknown,
            ),
        ] {
            let snapshot = snap_custom(
                &f,
                state,
                restriction,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.destination),
                OtherActiveVaultTransfer::ThisTransfer,
            );
            assert_eq!(attempt(&mut t, &snapshot), Err(expected));
        }
        for (source_trust, expected) in [
            (
                DeviceTrustState::TrustedSecondary,
                VaultTransferError::SourceNotTrustedPrimary,
            ),
            (
                DeviceTrustState::Untrusted,
                VaultTransferError::SourceNotTrustedPrimary,
            ),
            (
                DeviceTrustState::Unknown,
                VaultTransferError::SourceNotTrustedPrimary,
            ),
        ] {
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                source_trust,
                DeviceTrustState::TrustedSecondary,
                Some(f.destination),
                OtherActiveVaultTransfer::ThisTransfer,
            );
            assert_eq!(attempt(&mut t, &snapshot), Err(expected));
        }
        for (destination_trust, expected) in [
            (
                DeviceTrustState::Revoked,
                VaultTransferError::DestinationRevoked,
            ),
            (
                DeviceTrustState::TrustedPrimary,
                VaultTransferError::DestinationNotTrusted,
            ),
            (
                DeviceTrustState::Untrusted,
                VaultTransferError::DestinationNotTrusted,
            ),
            (
                DeviceTrustState::Unknown,
                VaultTransferError::DestinationNotTrusted,
            ),
        ] {
            let snapshot = snap_custom(
                &f,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                destination_trust,
                Some(f.destination),
                OtherActiveVaultTransfer::ThisTransfer,
            );
            assert_eq!(attempt(&mut t, &snapshot), Err(expected));
        }
        for actor in [Some(f.source), Some(f.third), None] {
            assert_eq!(
                attempt(&mut t, &snap(&f, actor)),
                Err(VaultTransferError::ActorNotAuthorized),
                "actor={actor:?}"
            );
        }
        // Con trỏ đã là đích (promote lén) lệch ảnh chụp.
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.destination,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            attempt(&mut t, &snapshot),
            Err(VaultTransferError::SnapshotMismatch)
        );
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        // Nguồn Revoked: khởi tạo được (AC-35).
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::Revoked,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert!(attempt(&mut t, &snapshot).is_ok());
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
    }

    #[test]
    fn effectuate_promotion_boundaries_and_token_only_here() {
        // Confirm không token (kết cục ReceiptVerified không
        // trường completion), initiate không token, effectuate
        // mới mint; complete chỉ sau effectuate.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        assert_eq!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snap_promoted(&f, Some(f.destination)),
                policy(),
                at(200),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        initiate_ok(&mut t, &f, 200);
        // Complete trong cửa sổ hủy: sai pha.
        assert_eq!(
            t.complete_promotion(
                VaultTransferOperationId::new(),
                &snap_promoted(&f, Some(f.destination)),
                policy(),
                at(204),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        // Trước mốc hiệu lực 205: PromoteWindowNotElapsed, không
        // đổi trạng thái, định danh dùng lại được.
        let operation = VaultTransferOperationId::new();
        let generation = t.generation();
        for now in [200, 204] {
            assert_eq!(
                t.effectuate_promotion(
                    operation,
                    &snap_system(&f),
                    presenter_session_binding(),
                    policy(),
                    at(now)
                ),
                Err(VaultTransferError::PromoteWindowNotElapsed),
                "now={now}"
            );
        }
        assert_eq!(t.generation(), generation);
        assert_eq!(t.promote_effectuated_at(), None);
        // Actor nguồn/thứ ba chặn; chờ đổi email chặn; đích thu
        // hồi chặn.
        for actor in [Some(f.source), Some(f.third)] {
            assert_eq!(
                t.effectuate_promotion(
                    VaultTransferOperationId::new(),
                    &snap(&f, actor),
                    presenter_session_binding(),
                    policy(),
                    at(205),
                ),
                Err(VaultTransferError::ActorNotAuthorized)
            );
        }
        let pending = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.effectuate_promotion(
                VaultTransferOperationId::new(),
                &pending,
                presenter_session_binding(),
                policy(),
                at(205)
            ),
            Err(VaultTransferError::AccountRestricted)
        );
        let revoked_destination = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_eq!(
            t.effectuate_promotion(
                VaultTransferOperationId::new(),
                &revoked_destination,
                presenter_session_binding(),
                policy(),
                at(205),
            ),
            Err(VaultTransferError::DestinationRevoked)
        );
        // Đúng mốc hiệu lực, actor máy đích: token mint tại đây.
        let completion = match t
            .effectuate_promotion(
                operation,
                &snap_destination(&f),
                presenter_session_binding(),
                policy(),
                at(205),
            )
            .unwrap()
        {
            VaultTransferOutcome::PromoteReady {
                effects,
                completion,
            } => {
                assert_eq!(
                    effects,
                    vec![VaultTransferEffect::RecordAudit {
                        kind: VaultTransferAuditKind::PromoteEffectuated,
                    }]
                );
                completion
            }
            _ => panic!("effectuate must mint token"),
        };
        assert_eq!(completion.account_id(), f.account);
        assert_eq!(completion.transfer_id(), f.transfer);
        assert_eq!(completion.source_device_id(), f.source);
        assert_eq!(completion.destination_device_id(), f.destination);
        assert_eq!(completion.vault_snapshot_id(), f.vault_snapshot);
        assert_eq!(completion.method(), ReauthenticationMethod::VaultPassword);
        // Thử lại exact: AlreadyApplied không token; khác trục
        // actor: xung đột; thao tác tươi: sai pha.
        assert_eq!(
            t.effectuate_promotion(
                operation,
                &snap_destination(&f),
                presenter_session_binding(),
                policy(),
                at(206)
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.effectuate_promotion(
                operation,
                &snap_system(&f),
                presenter_session_binding(),
                policy(),
                at(206)
            ),
            Err(VaultTransferError::OperationConflict)
        );
        assert_eq!(
            t.effectuate_promotion(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                presenter_session_binding(),
                policy(),
                at(206),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        complete_ok(&mut t, &f, 210);
        assert_eq!(t.phase(), VaultTransferPhase::Completed);

        // Effectuate đúng received_deadline (khởi tạo mốc chậm
        // nhất) qua; sau deadline SessionExpired rồi observe hết
        // hạn kèm wipe.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        initiate_ok(&mut t, &f, 3_755);
        assert!(matches!(
            t.effectuate_promotion(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                presenter_session_binding(),
                policy(),
                at(3_760),
            ),
            Ok(VaultTransferOutcome::PromoteReady { .. })
        ));
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::ReceivedVerified,
        );
        initiate_ok(&mut t, &f, 200);
        assert_eq!(
            t.effectuate_promotion(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                presenter_session_binding(),
                policy(),
                at(3_761),
            ),
            Err(VaultTransferError::SessionExpired)
        );
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        let outcome = t
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(3_761),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    true,
                    true,
                ),
            }
        );
        // Nguồn Revoked effectuate được.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::PromotePending,
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::Revoked,
            DeviceTrustState::TrustedSecondary,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert!(matches!(
            t.effectuate_promotion(
                VaultTransferOperationId::new(),
                &snapshot,
                presenter_session_binding(),
                policy(),
                at(161 + PROMOTE_WINDOW),
            ),
            Ok(VaultTransferOutcome::PromoteReady { .. })
        ));
    }

    #[test]
    fn effectuate_token_bound_to_presenter_session_actor_system_and_destination() {
        // Actor hệ thống (`None`) và máy đích đều nhận binding
        // presenter sẽ trình promote: token bound exact binding
        // đó, sai phiên khác; thử lại exact bằng binding khác vẫn
        // `AlreadyApplied` không token (binding không vào
        // fingerprint), generation không đổi.
        for actor_is_destination in [false, true] {
            let (f, mut t) = advance(
                VaultTransferChannel::Local,
                VaultTransferPhase::PromotePending,
            );
            let snapshot = if actor_is_destination {
                snap_destination(&f)
            } else {
                snap_system(&f)
            };
            let operation = VaultTransferOperationId::new();
            let completion = match t
                .effectuate_promotion(
                    operation,
                    &snapshot,
                    presenter_session_binding(),
                    policy(),
                    at(161 + PROMOTE_WINDOW),
                )
                .unwrap()
            {
                VaultTransferOutcome::PromoteReady { completion, .. } => completion,
                _ => panic!("effectuate must mint completion token"),
            };
            assert!(completion.is_bound_to_session(presenter_session_binding()));
            assert!(!completion.is_bound_to_session(other_presenter_session_binding()));
            let generation = t.generation();
            assert_eq!(
                t.effectuate_promotion(
                    operation,
                    &snapshot,
                    other_presenter_session_binding(),
                    policy(),
                    at(161 + PROMOTE_WINDOW),
                ),
                Ok(VaultTransferOutcome::AlreadyApplied)
            );
            assert_eq!(t.generation(), generation);
        }
    }

    #[test]
    fn create_and_retry_create_grant_bound_to_source_session() {
        // Create exact bind phiên nguồn qua; grant không bind và
        // grant bind phiên đích (chéo phiên) đều `GrantMismatch`
        // cùng `public_code` generic, định danh thao tác không
        // cháy: trình lại đúng binding cùng UUID khởi tạo được.
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        for session_binding in [None, Some(destination_session_binding())] {
            assert_eq!(
                VaultTransfer::create(
                    f.transfer,
                    operation,
                    transfer_grant_in_session(
                        &f,
                        operation,
                        f.destination,
                        at(100),
                        session_binding,
                    ),
                    pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(100),
                )
                .err(),
                Some(VaultTransferError::GrantMismatch)
            );
        }
        assert_eq!(
            VaultTransferError::GrantMismatch.public_code(),
            "vault.transfer_not_available"
        );
        let mut t = VaultTransfer::create(
            f.transfer,
            operation,
            transfer_grant(&f, operation, f.destination, at(100)),
            pairing(&f, operation, VaultTransferChannel::Local, at(100)),
            &snapshot,
            source_session_binding(),
            policy(),
            at(100),
        )
        .unwrap()
        .transfer;
        assert_eq!(t.phase(), VaultTransferPhase::Paired);
        assert_eq!(t.generation(), 1);

        // Thử lại khởi tạo cùng phiên nguồn: `AlreadyApplied`.
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing(&f, operation, VaultTransferChannel::Local, at(110)),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(110),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        // Grant không bind không ack; grant bind phiên cũ trình
        // ở phiên nguồn mới cũng không ack.
        for (session_binding, expected) in [
            (None, source_session_binding()),
            (Some(source_session_binding()), source_new_session_binding()),
        ] {
            assert_eq!(
                t.retry_create(
                    operation,
                    transfer_grant_in_session(
                        &f,
                        operation,
                        f.destination,
                        at(110),
                        session_binding,
                    ),
                    pairing(&f, operation, VaultTransferChannel::Local, at(110)),
                    &snap_source(&f),
                    expected,
                    policy(),
                    at(110),
                ),
                Err(VaultTransferError::GrantMismatch)
            );
        }
        assert_eq!(t.generation(), 1);
        // Grant tươi bind đúng phiên nguồn mới ack
        // `AlreadyApplied` (binding không vào fingerprint);
        // khẳng định ghép cặp tươi cũng bind phiên mới.
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant_in_session(
                    &f,
                    operation,
                    f.destination,
                    at(110),
                    Some(source_new_session_binding()),
                ),
                pairing_in_session(
                    &f,
                    operation,
                    VaultTransferChannel::Local,
                    at(110),
                    Some(source_new_session_binding()),
                ),
                &snap_source(&f),
                source_new_session_binding(),
                policy(),
                at(110),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Paired);
        assert_eq!(t.generation(), 1);
    }

    #[test]
    fn initiate_promotion_grant_bound_to_destination_session() {
        // Grant không bind, bind phiên nguồn và bind phiên khác
        // đều `GrantMismatch`: pha giữ `ReceivedVerified`,
        // `promote_effective_at` vẫn `None`, định danh thao tác
        // không cháy. Grant bind exact phiên đích cùng UUID qua.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let operation = VaultTransferOperationId::new();
        for session_binding in [
            None,
            Some(source_session_binding()),
            Some(other_presenter_session_binding()),
        ] {
            assert_eq!(
                t.initiate_promotion(
                    operation,
                    promote_grant_in_session(
                        &f,
                        operation,
                        ReauthenticationMethod::VaultPassword,
                        at(161),
                        session_binding,
                    ),
                    &snap_destination(&f),
                    destination_session_binding(),
                    policy(),
                    at(161),
                ),
                Err(VaultTransferError::GrantMismatch)
            );
            assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
            assert_eq!(t.promote_initiated_at(), None);
            assert_eq!(t.promote_effective_at(), None);
        }
        assert_eq!(
            VaultTransferError::GrantMismatch.public_code(),
            "vault.transfer_not_available"
        );
        let outcome = t
            .initiate_promotion(
                operation,
                promote_grant(&f, operation, at(161)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(161),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: audit_notify(
                    &f,
                    VaultTransferAuditKind::PromoteInitiated,
                    VaultTransferNotificationKind::PromoteInitiated,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(t.promote_effective_at(), Some(at(161 + PROMOTE_WINDOW)));
        let generation = t.generation();

        // Thử lại exact ở phiên đích mới với grant tươi bind đúng
        // phiên mới: `AlreadyApplied`, mốc hiệu lực không đổi.
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant_in_session(
                    &f,
                    operation,
                    ReauthenticationMethod::VaultPassword,
                    at(162),
                    Some(destination_new_session_binding()),
                ),
                &snap_destination(&f),
                destination_new_session_binding(),
                policy(),
                at(162),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(t.promote_effective_at(), Some(at(161 + PROMOTE_WINDOW)));
        assert_eq!(t.generation(), generation);
        // Grant không bind và grant bind phiên đích cũ trình ở
        // phiên mới đều không ack.
        for session_binding in [None, Some(destination_session_binding())] {
            assert_eq!(
                t.initiate_promotion(
                    operation,
                    promote_grant_in_session(
                        &f,
                        operation,
                        ReauthenticationMethod::VaultPassword,
                        at(162),
                        session_binding,
                    ),
                    &snap_destination(&f),
                    destination_new_session_binding(),
                    policy(),
                    at(162),
                ),
                Err(VaultTransferError::GrantMismatch)
            );
        }
        assert_eq!(t.promote_effective_at(), Some(at(161 + PROMOTE_WINDOW)));
        assert_eq!(t.generation(), generation);
        // Bind đúng phiên mới ack lại được.
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant_in_session(
                    &f,
                    operation,
                    ReauthenticationMethod::VaultPassword,
                    at(162),
                    Some(destination_new_session_binding()),
                ),
                &snap_destination(&f),
                destination_new_session_binding(),
                policy(),
                at(162),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
    }

    #[test]
    fn pairing_assertion_bound_to_source_session_create_and_retry() {
        // Khẳng định ghép cặp presenter máy nguồn: không bind,
        // bind chéo phiên đích, bind phiên lạ đều
        // `AssertionMismatch` ở create dù grant đúng phiên;
        // định danh thao tác không cháy, bind đúng phiên nguồn
        // cùng UUID khởi tạo được. `Debug` che cả bản bind lẫn
        // không bind.
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        let bound = pairing(&f, operation, VaultTransferChannel::Local, at(100));
        assert!(bound.is_bound_to_session(&source_session_binding()));
        assert!(!bound.is_bound_to_session(&destination_session_binding()));
        assert_eq!(format!("{bound:?}"), "VerifiedVaultPairingAssertion (..)");
        let unbound = pairing_in_session(&f, operation, VaultTransferChannel::Local, at(100), None);
        assert!(!unbound.is_bound_to_session(&source_session_binding()));
        assert_eq!(format!("{unbound:?}"), "VerifiedVaultPairingAssertion (..)");
        for session_binding in [
            None,
            Some(destination_session_binding()),
            Some(other_presenter_session_binding()),
        ] {
            assert_eq!(
                VaultTransfer::create(
                    f.transfer,
                    operation,
                    transfer_grant(&f, operation, f.destination, at(100)),
                    pairing_in_session(
                        &f,
                        operation,
                        VaultTransferChannel::Local,
                        at(100),
                        session_binding,
                    ),
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(100),
                )
                .err(),
                Some(VaultTransferError::AssertionMismatch)
            );
        }
        assert_eq!(
            VaultTransferError::AssertionMismatch.public_code(),
            "vault.transfer_not_available"
        );
        let mut t = VaultTransfer::create(
            f.transfer,
            operation,
            transfer_grant(&f, operation, f.destination, at(100)),
            pairing(&f, operation, VaultTransferChannel::Local, at(100)),
            &snapshot,
            source_session_binding(),
            policy(),
            at(100),
        )
        .unwrap()
        .transfer;
        assert_eq!(t.phase(), VaultTransferPhase::Paired);
        assert_eq!(t.generation(), 1);

        // Thử lại exact: khẳng định không bind/chéo phiên/lạ
        // không ack `AlreadyApplied`, trạng thái nguyên vẹn;
        // khẳng định tươi bind đúng phiên hiện tại mới ack.
        for session_binding in [
            None,
            Some(destination_session_binding()),
            Some(other_presenter_session_binding()),
        ] {
            assert_eq!(
                t.retry_create(
                    operation,
                    transfer_grant(&f, operation, f.destination, at(110)),
                    pairing_in_session(
                        &f,
                        operation,
                        VaultTransferChannel::Local,
                        at(110),
                        session_binding,
                    ),
                    &snap_source(&f),
                    source_session_binding(),
                    policy(),
                    at(110),
                ),
                Err(VaultTransferError::AssertionMismatch)
            );
            assert_eq!(t.generation(), 1);
        }
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing(&f, operation, VaultTransferChannel::Local, at(110)),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(110),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );

        // Đăng nhập lại phiên nguồn mới: grant tươi bind phiên
        // mới nhưng khẳng định bind phiên cũ/không bind vẫn
        // không ack; khẳng định tươi bind phiên mới ack
        // (binding không vào fingerprint).
        for session_binding in [None, Some(source_session_binding())] {
            assert_eq!(
                t.retry_create(
                    operation,
                    transfer_grant_in_session(
                        &f,
                        operation,
                        f.destination,
                        at(110),
                        Some(source_new_session_binding()),
                    ),
                    pairing_in_session(
                        &f,
                        operation,
                        VaultTransferChannel::Local,
                        at(110),
                        session_binding,
                    ),
                    &snap_source(&f),
                    source_new_session_binding(),
                    policy(),
                    at(110),
                ),
                Err(VaultTransferError::AssertionMismatch)
            );
            assert_eq!(t.generation(), 1);
        }
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant_in_session(
                    &f,
                    operation,
                    f.destination,
                    at(110),
                    Some(source_new_session_binding()),
                ),
                pairing_in_session(
                    &f,
                    operation,
                    VaultTransferChannel::Local,
                    at(110),
                    Some(source_new_session_binding()),
                ),
                &snap_source(&f),
                source_new_session_binding(),
                policy(),
                at(110),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Paired);
        assert_eq!(t.generation(), 1);
    }

    #[test]
    fn receipt_assertion_bound_to_destination_session_confirm_and_retry() {
        // Khẳng định toàn vẹn presenter máy đích: không bind,
        // bind chéo phiên nguồn, bind phiên lạ đều
        // `AssertionMismatch` ở confirm, pha/generation nguyên
        // vẹn, không hiệu ứng; định danh thao tác không cháy,
        // bind đúng phiên đích cùng UUID confirm được.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::Local);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let generation = t.generation();
        let operation = VaultTransferOperationId::new();
        let bound = receipt_assertion(&f, operation, 130);
        assert!(bound.is_bound_to_session(&destination_session_binding()));
        assert!(!bound.is_bound_to_session(&source_session_binding()));
        assert_eq!(
            format!("{bound:?}"),
            "VerifiedVaultReceiptIntegrityAssertion (..)"
        );
        let unbound = receipt_assertion_in_session(&f, operation, 130, None);
        assert!(!unbound.is_bound_to_session(&destination_session_binding()));
        assert_eq!(
            format!("{unbound:?}"),
            "VerifiedVaultReceiptIntegrityAssertion (..)"
        );
        for session_binding in [
            None,
            Some(source_session_binding()),
            Some(other_presenter_session_binding()),
        ] {
            assert_eq!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion_in_session(&f, operation, 130, session_binding),
                    &snap_destination(&f),
                    destination_session_binding(),
                    policy(),
                    at(130),
                ),
                Err(VaultTransferError::AssertionMismatch)
            );
            assert_eq!(t.phase(), VaultTransferPhase::Transferring);
            assert_eq!(t.generation(), generation);
            assert_eq!(t.received_verified_at(), None);
        }
        assert_eq!(
            VaultTransferError::AssertionMismatch.public_code(),
            "vault.transfer_not_available"
        );
        match t
            .confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 130),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(130),
            )
            .unwrap()
        {
            VaultTransferOutcome::ReceiptVerified { effects } => assert_eq!(
                effects,
                audit_notify(
                    &f,
                    VaultTransferAuditKind::ReceiptVerified,
                    VaultTransferNotificationKind::ReceiptVerified,
                )
            ),
            _ => panic!("confirm bind đúng phiên đích phải qua"),
        }
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        let generation = t.generation();

        // Thử lại exact confirm: khẳng định không bind/chéo
        // phiên không ack; khẳng định bind phiên đích cũ trình
        // ở phiên đích mới không ack; khẳng định tươi bind đúng
        // phiên hiện tại (cũ hay mới) mới ack, không hiệu ứng,
        // mốc nhận không đổi.
        for (session_binding, expected) in [
            (None, destination_session_binding()),
            (
                Some(source_session_binding()),
                destination_session_binding(),
            ),
            (
                Some(destination_session_binding()),
                destination_new_session_binding(),
            ),
            (None, destination_new_session_binding()),
        ] {
            assert_eq!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion_in_session(&f, operation, 131, session_binding),
                    &snap_destination(&f),
                    expected,
                    policy(),
                    at(131),
                ),
                Err(VaultTransferError::AssertionMismatch)
            );
            assert_eq!(t.generation(), generation);
            assert_eq!(t.received_verified_at(), Some(at(130)));
        }
        for (session_binding, expected) in [
            (destination_session_binding(), destination_session_binding()),
            (
                destination_new_session_binding(),
                destination_new_session_binding(),
            ),
        ] {
            assert_eq!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion_in_session(&f, operation, 131, Some(session_binding),),
                    &snap_destination(&f),
                    expected,
                    policy(),
                    at(131),
                ),
                Ok(VaultTransferOutcome::AlreadyApplied)
            );
            assert_eq!(t.generation(), generation);
            assert_eq!(t.received_verified_at(), Some(at(130)));
        }
    }

    #[test]
    fn assertion_session_binding_checked_before_window_and_phase() {
        // Lệch binding + cửa sổ khẳng định đã hết hạn:
        // `AssertionMismatch` thắng lỗi cửa sổ ở cả create lẫn
        // confirm; bind đúng cùng cửa sổ mới lộ lỗi cửa sổ,
        // chứng minh cửa sổ thật đã hết hạn. Confirm ở pha sai
        // (`Paired`) với khẳng định không bind cũng
        // `AssertionMismatch` trước `InvalidPhase`.
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        let expired_pairing = |binding: Option<GrantSessionBinding>| match binding {
            Some(binding) => VerifiedVaultPairingAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.source,
                f.destination,
                VaultTransferChannel::Local,
                f.vault_snapshot,
                TOTAL,
                TOTAL,
                MANIFEST_DIGEST,
                false,
                false,
                at(0),
                at(10),
                binding,
            ),
            None => VerifiedVaultPairingAssertion::from_server_verification(
                f.account,
                f.transfer,
                operation,
                f.source,
                f.destination,
                VaultTransferChannel::Local,
                f.vault_snapshot,
                TOTAL,
                TOTAL,
                MANIFEST_DIGEST,
                false,
                false,
                at(0),
                at(10),
            ),
        };
        for (binding, expected_error) in [
            (None, VaultTransferError::AssertionMismatch),
            (
                Some(destination_session_binding()),
                VaultTransferError::AssertionMismatch,
            ),
            (
                Some(source_session_binding()),
                VaultTransferError::AssertionOutsideValidityWindow,
            ),
        ] {
            assert_eq!(
                VaultTransfer::create(
                    f.transfer,
                    operation,
                    transfer_grant(&f, operation, f.destination, at(100)),
                    expired_pairing(binding),
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(100),
                )
                .err(),
                Some(expected_error)
            );
        }

        let mut t = create_ok(&f, VaultTransferChannel::Local);
        let confirm_operation = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_receipt(
                confirm_operation,
                receipt_assertion_in_session(&f, confirm_operation, 110, None),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(110),
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        assert_eq!(
            t.confirm_receipt(
                confirm_operation,
                receipt_assertion(&f, confirm_operation, 110),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(110),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Paired);

        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let expired_receipt = |binding: Option<GrantSessionBinding>| match binding {
            Some(binding) => {
                VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                    f.account,
                    f.transfer,
                    confirm_operation,
                    f.destination,
                    f.vault_snapshot,
                    TOTAL,
                    at(0),
                    at(10),
                    binding,
                )
            }
            None => VerifiedVaultReceiptIntegrityAssertion::from_server_verification(
                f.account,
                f.transfer,
                confirm_operation,
                f.destination,
                f.vault_snapshot,
                TOTAL,
                at(0),
                at(10),
            ),
        };
        for (binding, expected_error) in [
            (None, VaultTransferError::AssertionMismatch),
            (
                Some(source_session_binding()),
                VaultTransferError::AssertionMismatch,
            ),
            (
                Some(destination_session_binding()),
                VaultTransferError::AssertionOutsideValidityWindow,
            ),
        ] {
            assert_eq!(
                t.confirm_receipt(
                    confirm_operation,
                    expired_receipt(binding),
                    &snap_destination(&f),
                    destination_session_binding(),
                    policy(),
                    at(130),
                ),
                Err(expected_error)
            );
            assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        }
    }

    #[test]
    fn stored_assertion_bound_to_source_session_mark_and_retry() {
        // Khẳng định lưu tạm presenter máy nguồn: không bind,
        // bind chéo phiên đích, bind phiên lạ, bind phiên nguồn
        // cũ trình ở phiên nguồn mới đều `AssertionMismatch`,
        // pha/generation/mốc lưu/retention nguyên vẹn, không
        // hiệu ứng; định danh thao tác không cháy, bind đúng
        // phiên nguồn cùng UUID lưu được. `Debug` che cả bản
        // bind lẫn không bind.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, TOTAL, 120);
        let generation = t.generation();
        let operation = VaultTransferOperationId::new();
        let bound = stored_assertion(&f, operation, 130);
        assert!(bound.is_bound_to_session(&source_session_binding()));
        assert!(!bound.is_bound_to_session(&destination_session_binding()));
        assert!(!bound.is_bound_to_session(&source_new_session_binding()));
        assert_eq!(format!("{bound:?}"), "VerifiedRelayStoredAssertion (..)");
        let unbound = stored_assertion_in_session(&f, operation, 130, None);
        assert!(!unbound.is_bound_to_session(&source_session_binding()));
        assert_eq!(format!("{unbound:?}"), "VerifiedRelayStoredAssertion (..)");
        for (session_binding, expected) in [
            (None, source_session_binding()),
            (
                Some(destination_session_binding()),
                source_session_binding(),
            ),
            (
                Some(other_presenter_session_binding()),
                source_session_binding(),
            ),
            (Some(source_session_binding()), source_new_session_binding()),
        ] {
            assert_eq!(
                t.mark_stored(
                    operation,
                    stored_assertion_in_session(&f, operation, 130, session_binding),
                    &snap_source(&f),
                    expected,
                    policy(),
                    at(130),
                ),
                Err(VaultTransferError::AssertionMismatch)
            );
            assert_eq!(t.phase(), VaultTransferPhase::Transferring);
            assert_eq!(t.generation(), generation);
            assert_eq!(t.stored_at(), None);
            assert_eq!(t.retention_deadline(), None);
        }
        assert_eq!(
            VaultTransferError::AssertionMismatch.public_code(),
            "vault.transfer_not_available"
        );
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion(&f, operation, 130),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130),
            ),
            Ok(VaultTransferOutcome::Applied {
                effects: audit_notify(
                    &f,
                    VaultTransferAuditKind::StoredOnRelay,
                    VaultTransferNotificationKind::StoredOnRelay,
                ),
            })
        );
        assert_eq!(t.phase(), VaultTransferPhase::StoredOnRelay);
        assert_eq!(t.stored_at(), Some(at(130)));
        assert_eq!(t.retention_deadline(), Some(at(130 + RETENTION)));
        let generation = t.generation();

        // Thử lại exact: khẳng định không bind/chéo phiên đích
        // không ack; khẳng định bind phiên nguồn cũ trình ở
        // phiên nguồn mới không ack; khẳng định tươi bind đúng
        // phiên hiện tại (cùng phiên hay phiên mới sau đăng
        // nhập lại) mới ack, retention/mốc lưu không đặt lại.
        for (session_binding, expected) in [
            (None, source_session_binding()),
            (
                Some(destination_session_binding()),
                source_session_binding(),
            ),
            (Some(source_session_binding()), source_new_session_binding()),
            (None, source_new_session_binding()),
            (
                Some(destination_session_binding()),
                source_new_session_binding(),
            ),
        ] {
            assert_eq!(
                t.mark_stored(
                    operation,
                    stored_assertion_in_session(&f, operation, 131, session_binding),
                    &snap_source(&f),
                    expected,
                    policy(),
                    at(131),
                ),
                Err(VaultTransferError::AssertionMismatch)
            );
            assert_eq!(t.generation(), generation);
            assert_eq!(t.stored_at(), Some(at(130)));
            assert_eq!(t.retention_deadline(), Some(at(130 + RETENTION)));
        }
        for (session_binding, expected) in [
            (source_session_binding(), source_session_binding()),
            (source_new_session_binding(), source_new_session_binding()),
        ] {
            assert_eq!(
                t.mark_stored(
                    operation,
                    stored_assertion_in_session(&f, operation, 131, Some(session_binding)),
                    &snap_source(&f),
                    expected,
                    policy(),
                    at(131),
                ),
                Ok(VaultTransferOutcome::AlreadyApplied)
            );
            assert_eq!(t.generation(), generation);
            assert_eq!(t.stored_at(), Some(at(130)));
            assert_eq!(t.retention_deadline(), Some(at(130 + RETENTION)));
        }
    }

    #[test]
    fn stored_assertion_binding_checked_before_window_phase_progress_deadline() {
        // Lệch binding thắng mọi lỗi sau gắn kết exact: cửa sổ
        // khẳng định hết hạn, sai pha, gửi chưa đủ, quá hạn
        // ghép cặp đều `AssertionMismatch` khi không bind/bind
        // chéo; bind đúng phiên nguồn cùng thao tác mới lộ lỗi
        // gốc, chứng minh từng điều kiện thật đã vi phạm.
        let f = fx();
        let mut t = create_ok(&f, VaultTransferChannel::StoreAndForward);
        let operation = VaultTransferOperationId::new();

        // Sai pha (`Paired`, chưa begin): không bind là
        // `AssertionMismatch` trước `InvalidPhase`.
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion_in_session(&f, operation, 110, None),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(110),
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion(&f, operation, 110),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(110),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Paired);

        // Gửi chưa đủ: bind chéo phiên đích là
        // `AssertionMismatch` trước `ProgressIncomplete`.
        begin_ok(&mut t, &f, 110);
        progress_ok(&mut t, &f, f.source, 40, 120);
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion_in_session(
                    &f,
                    operation,
                    130,
                    Some(destination_session_binding()),
                ),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130),
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion(&f, operation, 130),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(130),
            ),
            Err(VaultTransferError::ProgressIncomplete)
        );
        progress_ok(&mut t, &f, f.source, TOTAL, 125);
        let generation = t.generation();

        // Cửa sổ đã hết hạn: không bind/bind chéo là
        // `AssertionMismatch` thắng lỗi cửa sổ.
        let expired_stored = |binding: Option<GrantSessionBinding>| match binding {
            Some(binding) => VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.account,
                f.transfer,
                operation,
                f.vault_snapshot,
                TOTAL,
                at(0),
                at(10),
                binding,
            ),
            None => VerifiedRelayStoredAssertion::from_server_verification(
                f.account,
                f.transfer,
                operation,
                f.vault_snapshot,
                TOTAL,
                at(0),
                at(10),
            ),
        };
        for (binding, expected_error) in [
            (None, VaultTransferError::AssertionMismatch),
            (
                Some(destination_session_binding()),
                VaultTransferError::AssertionMismatch,
            ),
            (
                Some(source_session_binding()),
                VaultTransferError::AssertionOutsideValidityWindow,
            ),
        ] {
            assert_eq!(
                t.mark_stored(
                    operation,
                    expired_stored(binding),
                    &snap_source(&f),
                    source_session_binding(),
                    policy(),
                    at(130),
                ),
                Err(expected_error)
            );
            assert_eq!(t.phase(), VaultTransferPhase::Transferring);
            assert_eq!(t.generation(), generation);
            assert_eq!(t.stored_at(), None);
            assert_eq!(t.retention_deadline(), None);
        }

        // Tại hạn upload: khẳng định tươi không bind là
        // `AssertionMismatch` trước `SessionExpired`; bind đúng
        // mới lộ lỗi hạn.
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion_in_session(
                    &f,
                    operation,
                    100 + crate::cto_policy::RELAY_STORE_FORWARD_UPLOAD_SECS,
                    None
                ),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(100 + crate::cto_policy::RELAY_STORE_FORWARD_UPLOAD_SECS),
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        assert_eq!(
            t.mark_stored(
                operation,
                stored_assertion(
                    &f,
                    operation,
                    100 + crate::cto_policy::RELAY_STORE_FORWARD_UPLOAD_SECS
                ),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(100 + crate::cto_policy::RELAY_STORE_FORWARD_UPLOAD_SECS),
            ),
            Err(VaultTransferError::SessionExpired)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        assert_eq!(t.generation(), generation);
        assert_eq!(t.stored_at(), None);
        assert_eq!(t.retention_deadline(), None);
    }

    #[test]
    fn receipt_assertion_unbound_store_forward_no_cleanup_effects() {
        // Lưu tạm: confirm bị chặn vì binding không phát hiệu
        // ứng cleanup nào — cleanup giữ `NotRequired`, pha giữ
        // `Receiving`; bind đúng phiên đích mới phát
        // audit -> invalidate -> delete -> notify và cleanup
        // vào `Pending`. Thử lại exact không bind cũng không
        // ack/không phát lại cleanup.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::Receiving,
        );
        progress_ok(&mut t, &f, f.destination, TOTAL, 155);
        let generation = t.generation();
        let operation = VaultTransferOperationId::new();
        for session_binding in [
            None,
            Some(source_session_binding()),
            Some(other_presenter_session_binding()),
        ] {
            assert_eq!(
                t.confirm_receipt(
                    operation,
                    receipt_assertion_in_session(&f, operation, 160, session_binding),
                    &snap_destination(&f),
                    destination_session_binding(),
                    policy(),
                    at(160),
                ),
                Err(VaultTransferError::AssertionMismatch)
            );
            assert_eq!(t.phase(), VaultTransferPhase::Receiving);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
            assert_eq!(t.generation(), generation);
            assert_eq!(t.received_verified_at(), None);
        }
        match t
            .confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 160),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(160),
            )
            .unwrap()
        {
            VaultTransferOutcome::ReceiptVerified { effects } => assert_eq!(
                effects,
                ending_effects(
                    &f,
                    VaultTransferAuditKind::ReceiptVerified,
                    VaultTransferNotificationKind::ReceiptVerified,
                    true,
                    false,
                )
            ),
            _ => panic!("confirm lưu tạm bind đúng phiên đích phải qua"),
        }
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        let generation = t.generation();
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion_in_session(&f, operation, 161, None),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(161),
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert_eq!(t.generation(), generation);
        assert_eq!(
            t.confirm_receipt(
                operation,
                receipt_assertion(&f, operation, 161),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(161),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert_eq!(t.generation(), generation);
    }

    #[test]
    fn grant_session_binding_checked_before_window_and_phase() {
        // Lệch binding + cửa sổ grant đã hết hạn: `GrantMismatch`
        // thắng lỗi cửa sổ ở cả create lẫn initiate; bind đúng
        // cùng thao tác mới lộ lỗi cửa sổ, chứng minh cửa sổ thật
        // đã hết hạn.
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant_in_session(&f, operation, f.destination, at(100), None),
                pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                &snapshot,
                source_session_binding(),
                policy(),
                at(500),
            )
            .err(),
            Some(VaultTransferError::GrantMismatch)
        );
        assert_eq!(
            VaultTransfer::create(
                f.transfer,
                operation,
                transfer_grant(&f, operation, f.destination, at(100)),
                pairing(&f, operation, VaultTransferChannel::Local, at(100)),
                &snapshot,
                source_session_binding(),
                policy(),
                at(500),
            )
            .err(),
            Some(VaultTransferError::GrantOutsideValidityWindow)
        );

        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant_in_session(
                    &f,
                    operation,
                    ReauthenticationMethod::VaultPassword,
                    at(161),
                    None,
                ),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(500),
            ),
            Err(VaultTransferError::GrantMismatch)
        );
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant(&f, operation, at(161)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(500),
            ),
            Err(VaultTransferError::GrantOutsideValidityWindow)
        );
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        assert_eq!(t.promote_effective_at(), None);

        // Lệch binding + sai pha (chưa `ReceivedVerified`):
        // `GrantMismatch` thắng `InvalidPhase`; bind đúng cùng
        // thao tác mới lộ lỗi pha.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        let operation = VaultTransferOperationId::new();
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant_in_session(
                    &f,
                    operation,
                    ReauthenticationMethod::VaultPassword,
                    at(110),
                    None,
                ),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(110),
            ),
            Err(VaultTransferError::GrantMismatch)
        );
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant(&f, operation, at(110)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(110),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        assert_eq!(t.phase(), VaultTransferPhase::Paired);
        assert_eq!(t.promote_effective_at(), None);
    }

    #[test]
    fn promote_pending_observe_window_boundaries() {
        // Trong cửa sổ và tại đúng received_deadline: NoChange;
        // sau deadline: Expired + wipe + cleanup relay Pending.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::PromotePending,
        );
        let generation = t.generation();
        for now in [161, 165, 3_759, 3_760] {
            assert_eq!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    policy(),
                    at(now),
                ),
                Ok(VaultTransferOutcome::NoChange),
                "now={now}"
            );
        }
        assert_eq!(t.generation(), generation);
        let operation = VaultTransferOperationId::new();
        let outcome = t
            .observe_time(operation, &snap_system(&f), policy(), at(3_761))
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    true,
                    true,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::Expired);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        // Thử lại exact observe: AlreadyApplied.
        assert_eq!(
            t.observe_time(operation, &snap_system(&f), policy(), at(3_762)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        cleanup_ok(&mut t, &f, 3_770);
        assert!(!t.is_active());
    }

    #[test]
    fn cancel_received_and_promote_pending_actor_matrix() {
        // Nguồn/đích/thứ ba TrustedSecondary hủy được ở cả hai
        // pha, kèm wipe + cleanup relay; thứ ba sai độ tin cậy
        // chặn; thứ ba trước ReceivedVerified chặn.
        for phase in [
            VaultTransferPhase::ReceivedVerified,
            VaultTransferPhase::PromotePending,
        ] {
            for actor in ["source", "destination", "third"] {
                let (f, mut t) = advance(VaultTransferChannel::RealtimeRelay, phase);
                let snapshot = match actor {
                    "source" => snap_source(&f),
                    "destination" => snap_destination(&f),
                    _ => snap(&f, Some(f.third)),
                };
                let outcome = t
                    .cancel(
                        VaultTransferOperationId::new(),
                        VaultTransferCancelReason::UserCancelled,
                        &snapshot,
                        policy(),
                        at(200),
                    )
                    .unwrap();
                assert_eq!(
                    outcome,
                    VaultTransferOutcome::Applied {
                        effects: ending_effects(
                            &f,
                            VaultTransferAuditKind::Cancelled,
                            VaultTransferNotificationKind::Cancelled,
                            true,
                            true,
                        ),
                    },
                    "phase={phase:?} actor={actor}"
                );
                assert_eq!(t.phase(), VaultTransferPhase::Cancelled);
                assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
            }
        }
        // Thứ ba không TrustedSecondary: chặn mọi độ tin cậy khác.
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
            DeviceTrustState::Revoked,
        ] {
            let (f, mut t) = advance(
                VaultTransferChannel::Local,
                VaultTransferPhase::PromotePending,
            );
            let snapshot = VaultTransferSnapshot::new(
                f.account,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.third),
                trust,
                OtherActiveVaultTransfer::ThisTransfer,
            );
            assert_eq!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snapshot,
                    policy(),
                    at(200),
                ),
                Err(VaultTransferError::ActorNotAuthorized),
                "trust={trust:?}"
            );
            assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        }
        // Thứ ba trước ReceivedVerified: chặn dù TrustedSecondary.
        for phase in [
            VaultTransferPhase::Paired,
            VaultTransferPhase::Transferring,
            VaultTransferPhase::StoredOnRelay,
            VaultTransferPhase::Receiving,
        ] {
            let channel = if matches!(
                phase,
                VaultTransferPhase::StoredOnRelay | VaultTransferPhase::Receiving
            ) {
                VaultTransferChannel::StoreAndForward
            } else {
                VaultTransferChannel::Local
            };
            let (f, mut t) = advance(channel, phase);
            assert_eq!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snap(&f, Some(f.third)),
                    policy(),
                    at(200),
                ),
                Err(VaultTransferError::ActorNotAuthorized),
                "phase={phase:?}"
            );
        }
        // Hủy cục bộ ở PromotePending: wipe, không cleanup relay.
        // Chờ đổi email + tài khoản không hoạt động vẫn hủy được.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::PromotePending,
        );
        let snapshot = snap_custom(
            &f,
            AccountState::Inactive,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.third),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let operation = VaultTransferOperationId::new();
        let outcome = t
            .cancel(
                operation,
                VaultTransferCancelReason::UserCancelled,
                &snapshot,
                policy(),
                at(200),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Cancelled,
                    VaultTransferNotificationKind::Cancelled,
                    false,
                    true,
                ),
            }
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
        // Thử lại exact hủy bởi thứ ba: AlreadyApplied; thao tác
        // tươi hủy lại: sai pha.
        assert_eq!(
            t.cancel(
                operation,
                VaultTransferCancelReason::UserCancelled,
                &snapshot,
                policy(),
                at(201),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(201),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        // Hủy sau effectuate (chưa complete): sai pha — cửa sổ
        // hủy đã kết thúc, token hoàn tất đã mint là điểm không
        // quay lại (xem PoC tách giao dịch ở cuối module test).
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::PromotePending,
        );
        effectuate_ok(&mut t, &f, 161 + PROMOTE_WINDOW);
        assert_eq!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap(&f, Some(f.third)),
                policy(),
                at(200),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
    }

    #[test]
    fn actor_trust_consistency_snapshot_mismatch() {
        // actor_trust mâu thuẫn trục nguồn/đích/None là ảnh chụp
        // tự mâu thuẫn: SnapshotMismatch trước thẩm quyền, mọi
        // mutation.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::PromotePending,
        );
        let inconsistent = [
            // Actor đích nhưng actor_trust của nguồn.
            VaultTransferSnapshot::new(
                f.account,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.destination),
                DeviceTrustState::TrustedPrimary,
                OtherActiveVaultTransfer::ThisTransfer,
            ),
            // Actor nguồn nhưng actor_trust của đích.
            VaultTransferSnapshot::new(
                f.account,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.source),
                DeviceTrustState::TrustedSecondary,
                OtherActiveVaultTransfer::ThisTransfer,
            ),
            // Không actor nhưng actor_trust tin cậy/Unknown.
            VaultTransferSnapshot::new(
                f.account,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                None,
                DeviceTrustState::TrustedSecondary,
                OtherActiveVaultTransfer::ThisTransfer,
            ),
            VaultTransferSnapshot::new(
                f.account,
                AccountState::Active,
                AccountRestriction::None,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                None,
                DeviceTrustState::Unknown,
                OtherActiveVaultTransfer::ThisTransfer,
            ),
        ];
        for snapshot in &inconsistent {
            assert_eq!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    snapshot,
                    policy(),
                    at(200),
                ),
                Err(VaultTransferError::SnapshotMismatch)
            );
            assert_eq!(
                t.observe_time(VaultTransferOperationId::new(), snapshot, policy(), at(200),),
                Err(VaultTransferError::SnapshotMismatch)
            );
        }
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
    }

    #[test]
    fn initiate_promotion_exact_retry_seventh_exception() {
        // Thử lại exact trình grant tươi: AlreadyApplied, không
        // đặt lại effective, không tăng generation; khác phương
        // thức là xung đột; grant sai trục vẫn bị kiểm.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let operation = VaultTransferOperationId::new();
        t.initiate_promotion(
            operation,
            promote_grant(&f, operation, at(200)),
            &snap_destination(&f),
            destination_session_binding(),
            policy(),
            at(200),
        )
        .unwrap();
        let generation = t.generation();
        assert_eq!(t.promote_effective_at(), Some(at(205)));
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant(&f, operation, at(201)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(201),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(t.promote_initiated_at(), Some(at(200)));
        assert_eq!(t.promote_effective_at(), Some(at(205)));
        // Khác phương thức: fingerprint lệch -> xung đột.
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant_method(
                    &f,
                    operation,
                    ReauthenticationMethod::BiometricCurrentSet,
                    at(201),
                ),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(201),
            ),
            Err(VaultTransferError::OperationConflict)
        );
        // Grant tươi sai trục (action TransferVault): GrantMismatch.
        assert_eq!(
            t.initiate_promotion(
                operation,
                transfer_grant(&f, operation, f.destination, at(201)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(201),
            ),
            Err(VaultTransferError::GrantMismatch)
        );
        // Sau effectuate, khởi tạo không còn thao tác cuối:
        // trình lại là sai pha ở domain (sổ tầng gọi chặn A-B-A).
        effectuate_ok(&mut t, &f, 205);
        assert_eq!(
            t.initiate_promotion(
                operation,
                promote_grant(&f, operation, at(206)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(206),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
    }

    #[test]
    fn invalidate_and_fail_promote_pending() {
        // Vô hiệu đích thu hồi ở PromotePending kèm wipe; fail ở
        // ReceivedVerified/PromotePending sai pha.
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::PromotePending,
        );
        assert_eq!(
            t.fail(
                VaultTransferOperationId::new(),
                VaultTransferFailureCause::ChannelUnavailable,
                &snap_system(&f),
                policy(),
                at(200),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        let revoked = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let outcome = t
            .invalidate_destination_revoked(
                VaultTransferOperationId::new(),
                &revoked,
                policy(),
                at(200),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::InvalidatedDestinationRevoked,
                    VaultTransferNotificationKind::InvalidatedDestinationRevoked,
                    true,
                    true,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
    }

    #[test]
    fn rehydrate_promote_fields_adversarial() {
        // Bản ghi thật từng pha promote dựng lại được; mọi sửa
        // trường/pha/phương trình/fingerprint bất khả thi đều
        // InvalidRecord, lệch hàng rào là SnapshotMismatch.
        let (_, t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::PromotePending,
        );
        let pending = t.to_record();
        assert!(rehydrate_record(clone_record(&pending), 200).is_ok());
        let (f, mut t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::PromotePending,
        );
        effectuate_ok(&mut t, &f, 161 + PROMOTE_WINDOW);
        let effectuated = t.to_record();
        assert!(rehydrate_record(clone_record(&effectuated), 200).is_ok());
        let (_, t) = advance(
            VaultTransferChannel::RealtimeRelay,
            VaultTransferPhase::Completed,
        );
        let completed = t.to_record();
        assert!(rehydrate_record(clone_record(&completed), 200).is_ok());

        let invalid = |record: VaultTransferRecord, label: &str| {
            assert_eq!(
                rehydrate_record(record, 200).err(),
                Some(VaultTransferError::InvalidRecord),
                "{label}"
            );
        };
        // Deadline lệch phương trình received + TTL (±1).
        for delta in [-1_i64, 1] {
            let mut record = clone_record(&pending);
            record.received_deadline = Some(at(record.received_deadline.unwrap().get() + delta));
            invalid(record, "received-deadline-equation");
        }
        // Effective lệch phương trình initiated + window (±1).
        for delta in [-1_i64, 1] {
            let mut record = clone_record(&pending);
            record.promote_effective_at =
                Some(at(record.promote_effective_at.unwrap().get() + delta));
            invalid(record, "effective-equation");
        }
        // Khởi tạo muộn nhất quán nhưng effective quá deadline.
        let mut record = clone_record(&pending);
        record.promote_initiated_at = Some(at(3_756));
        record.promote_effective_at = Some(at(3_761));
        record.last_event_at = at(3_756);
        record.last_operation.as_mut().unwrap().recorded_at = at(3_756);
        assert_eq!(
            rehydrate_record(record, 3_800).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Effectuated trước effective / sau deadline.
        let mut record = clone_record(&effectuated);
        record.promote_effectuated_at = Some(at(165));
        invalid(record, "effectuated-before-effective");
        let mut record = clone_record(&effectuated);
        record.promote_effectuated_at = Some(at(3_761));
        record.last_event_at = at(3_761);
        record.last_operation.as_mut().unwrap().recorded_at = at(3_761);
        assert_eq!(
            rehydrate_record(record, 3_800).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Pha/trường bất khả thi.
        let mut record = clone_record(&pending);
        record.phase = VaultTransferPhase::ReceivedVerified;
        invalid(record, "received-with-promote-fields");
        let mut record = clone_record(&pending);
        record.promote_initiated_at = None;
        record.promote_effective_at = None;
        invalid(record, "pending-without-initiated");
        let mut record = clone_record(&completed);
        record.promote_effectuated_at = None;
        invalid(record, "completed-without-effectuated");
        let mut record = clone_record(&completed);
        record.phase = VaultTransferPhase::Failed;
        invalid(record, "failed-with-received-fields");
        let mut record = clone_record(&pending);
        record.received_verified_at = None;
        record.received_deadline = None;
        invalid(record, "pending-without-received");
        // TTL/window đã áp vượt trần hoặc window >= ttl.
        let mut record = clone_record(&pending);
        record.received_verified_ttl_secs = 604_801;
        invalid(record, "ttl-above-cap");
        let mut record = clone_record(&pending);
        record.promote_cancellation_window_secs = 86_401;
        invalid(record, "window-above-cap");
        let mut record = clone_record(&pending);
        record.promote_cancellation_window_secs = record.received_verified_ttl_secs;
        invalid(record, "window-not-below-ttl");
        // Fingerprint khởi tạo/effectuate sai actor/phương thức.
        let mut record = clone_record(&pending);
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::InitiatePromotion {
                actor_device_id: record.source_device_id,
                method: ReauthenticationMethod::VaultPassword,
            };
        invalid(record, "initiate-kind-source-actor");
        let mut record = clone_record(&pending);
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::InitiatePromotion {
                actor_device_id: record.destination_device_id,
                method: ReauthenticationMethod::RecoveryKey,
            };
        invalid(record, "initiate-kind-recovery-method");
        let mut record = clone_record(&effectuated);
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::EffectuatePromotion {
                actor_device_id: Some(record.source_device_id),
            };
        invalid(record, "effectuate-kind-source-actor");
        // Hàng rào kỳ vọng lệch deadline/effective: SnapshotMismatch
        // kể cả khi bản ghi tự nhất quán.
        let mut record = clone_record(&pending);
        record.received_deadline = Some(at(3_761));
        record.received_verified_ttl_secs += 1;
        let expected = binding_of(&pending);
        assert_eq!(
            VaultTransfer::rehydrate(record, &expected, policy(), at(200)).err(),
            Some(VaultTransferError::SnapshotMismatch)
        );
        let mut record = clone_record(&pending);
        record.promote_effective_at = Some(at(167));
        record.promote_cancellation_window_secs += 1;
        let expected = binding_of(&pending);
        assert_eq!(
            VaultTransfer::rehydrate(record, &expected, policy(), at(200)).err(),
            Some(VaultTransferError::SnapshotMismatch)
        );
        // Hết hạn từ PromotePending tại đúng deadline bất khả thi
        // (chỉ sau deadline); từ ReceivedVerified tại deadline-1
        // bất khả thi, tại deadline khả thi.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::PromotePending,
        );
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            at(3_761),
        )
        .unwrap();
        let expired_pending = t.to_record();
        assert!(rehydrate_record(clone_record(&expired_pending), 3_800).is_ok());
        let mut record = clone_record(&expired_pending);
        record.last_event_at = at(3_760);
        record.last_operation.as_mut().unwrap().recorded_at = at(3_760);
        assert_eq!(
            rehydrate_record(record, 3_800).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        t.observe_time(
            VaultTransferOperationId::new(),
            &snap_system(&f),
            policy(),
            at(3_760),
        )
        .unwrap();
        let expired_received = t.to_record();
        assert!(rehydrate_record(clone_record(&expired_received), 3_800).is_ok());
        let mut record = clone_record(&expired_received);
        record.last_event_at = at(3_759);
        record.last_operation.as_mut().unwrap().recorded_at = at(3_759);
        assert_eq!(
            rehydrate_record(record, 3_800).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Hủy bởi thứ ba khi chưa nhận đủ: fingerprint bất khả thi.
        let (f, mut t) = advance(VaultTransferChannel::Local, VaultTransferPhase::Paired);
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap_source(&f),
            policy(),
            at(110),
        )
        .unwrap();
        let mut record = t.to_record();
        record.last_operation.as_mut().unwrap().fingerprint.kind =
            VaultTransferFingerprintKind::Cancel {
                actor_device_id: f.third,
                reason: VaultTransferCancelReason::UserCancelled,
            };
        invalid(record, "cancel-third-before-received");
    }

    #[derive(Clone, Copy)]
    enum QaReplay {
        Create(VaultTransferChannel),
        Begin,
        Progress {
            actor: DeviceId,
            bytes: u64,
        },
        MarkStored,
        BeginReceipt,
        Confirm,
        Initiate {
            method: ReauthenticationMethod,
        },
        Effectuate {
            actor: Option<DeviceId>,
        },
        Complete {
            actor: Option<DeviceId>,
        },
        Cancel {
            actor: DeviceId,
        },
        Fail {
            actor: Option<DeviceId>,
            cause: VaultTransferFailureCause,
        },
        Invalidate {
            actor: Option<DeviceId>,
        },
        Observe {
            actor: Option<DeviceId>,
        },
        Cleanup {
            actor: Option<DeviceId>,
        },
    }

    fn qa_replay(
        t: &mut VaultTransfer,
        f: &Fx,
        operation: VaultTransferOperationId,
        replay: QaReplay,
        now: i64,
    ) -> Result<VaultTransferOutcome, VaultTransferError> {
        match replay {
            QaReplay::Create(channel) => {
                let snapshot = snap_custom(
                    f,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.source,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.source),
                    OtherActiveVaultTransfer::ThisTransfer,
                );
                t.retry_create(
                    operation,
                    transfer_grant(f, operation, f.destination, at(now)),
                    pairing(f, operation, channel, at(now)),
                    &snapshot,
                    source_session_binding(),
                    policy(),
                    at(now),
                )
            }
            QaReplay::Begin => t.begin_transfer(operation, &snap_source(f), policy(), at(now)),
            QaReplay::Progress { actor, bytes } => {
                t.report_progress(operation, &snap(f, Some(actor)), bytes, policy(), at(now))
            }
            QaReplay::MarkStored => t.mark_stored(
                operation,
                stored_assertion(f, operation, now),
                &snap_source(f),
                source_session_binding(),
                policy(),
                at(now),
            ),
            QaReplay::BeginReceipt => {
                t.begin_receipt(operation, &snap_destination(f), policy(), at(now))
            }
            QaReplay::Confirm => t.confirm_receipt(
                operation,
                receipt_assertion(f, operation, now),
                &snap_destination(f),
                destination_session_binding(),
                policy(),
                at(now),
            ),
            QaReplay::Initiate { method } => t.initiate_promotion(
                operation,
                promote_grant_method(f, operation, method, at(now)),
                &qa_snap(
                    f,
                    f.source,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.destination),
                ),
                destination_session_binding(),
                policy(),
                at(now),
            ),
            QaReplay::Effectuate { actor } => t.effectuate_promotion(
                operation,
                &qa_snap(
                    f,
                    f.source,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    actor,
                ),
                presenter_session_binding(),
                policy(),
                at(now),
            ),
            QaReplay::Complete { actor } => {
                t.complete_promotion(operation, &snap_promoted(f, actor), policy(), at(now))
            }
            QaReplay::Cancel { actor } => t.cancel(
                operation,
                VaultTransferCancelReason::UserCancelled,
                &snap(f, Some(actor)),
                policy(),
                at(now),
            ),
            QaReplay::Fail { actor, cause } => {
                t.fail(operation, cause, &snap(f, actor), policy(), at(now))
            }
            QaReplay::Invalidate { actor } => {
                let snapshot = qa_snap(
                    f,
                    f.source,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::Revoked,
                    actor,
                );
                t.invalidate_destination_revoked(operation, &snapshot, policy(), at(now))
            }
            QaReplay::Observe { actor } => {
                t.observe_time(operation, &snap(f, actor), policy(), at(now))
            }
            QaReplay::Cleanup { actor } => {
                let channel = t.channel();
                t.confirm_relay_cleanup(
                    operation,
                    cleanup_assertion(f, operation, channel, now),
                    &snap(f, actor),
                    policy(),
                    at(now),
                )
            }
        }
    }

    #[test]
    fn qa_random_history_rehydrate_continue_replay_conflict_360_steps() {
        // LCG seed cố định khác bộ random hiện có: có complete,
        // thẩm quyền/chính sách/đồng hồ biến thiên, chèn replay
        // exact + xung đột thao tác cuối, và dựng lại từ bản ghi
        // rồi tiếp tục trên aggregate đã dựng lại sau mỗi bước.
        let mut state: u64 = 0x9a02_a202_6122_0f00;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        let channels = [
            VaultTransferChannel::Local,
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ];
        let mut round = 0usize;
        let mut f = fx();
        let (mut t, create_operation, _) = create_with_op(&f, channels[0]);
        let mut last_applied = (create_operation, QaReplay::Create(channels[0]));
        let mut now: i64 = 100;
        for step in 0..360 {
            now += i64::from(next() % 45);
            if next() % 23 == 0 {
                now += 4_000;
            }
            let before_generation = t.generation();
            let before_phase = t.phase();
            let before_sent = t.sent_bytes();
            let before_received = t.received_bytes();
            let before_cleanup = t.relay_cleanup_state();
            let before_last_event = t.last_event_at();
            let before_channel = t.channel();
            let before_deadline = t.pairing_deadline();
            let before_stored = t.stored_at();
            let before_retention = t.retention_deadline();
            let action = next() % 16;
            let actor =
                [Some(f.source), Some(f.destination), None, Some(f.third)][(next() % 4) as usize];
            let source_trust = match next() % 10 {
                0 => DeviceTrustState::Revoked,
                1 => DeviceTrustState::TrustedSecondary,
                2 => DeviceTrustState::Untrusted,
                3 => DeviceTrustState::Unknown,
                _ => DeviceTrustState::TrustedPrimary,
            };
            let mut destination_trust = match next() % 10 {
                0 => DeviceTrustState::Revoked,
                1 => DeviceTrustState::TrustedPrimary,
                2 => DeviceTrustState::Untrusted,
                3 => DeviceTrustState::Unknown,
                _ => DeviceTrustState::TrustedSecondary,
            };
            let restriction = match next() % 10 {
                0 => AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                1 => AccountRestriction::Unknown,
                _ => AccountRestriction::None,
            };
            let account_state = match next() % 12 {
                0 => AccountState::Inactive,
                1 => AccountState::Unknown,
                _ => AccountState::Active,
            };
            let mut primary = f.source;
            let mut snapshot_source_trust = source_trust;
            if action == 5 {
                // Complete: ảnh chụp sau promote, actor/hạn chế/
                // tài khoản vẫn biến thiên.
                primary = f.destination;
                snapshot_source_trust = if next() % 2 == 0 {
                    DeviceTrustState::TrustedSecondary
                } else {
                    DeviceTrustState::Revoked
                };
                destination_trust = DeviceTrustState::TrustedPrimary;
            }
            if action == 8 && next() % 2 == 0 {
                destination_trust = DeviceTrustState::Revoked;
            }
            let snapshot = snap_custom(
                &f,
                account_state,
                restriction,
                primary,
                snapshot_source_trust,
                destination_trust,
                actor,
                OtherActiveVaultTransfer::ThisTransfer,
            );
            let operation = VaultTransferOperationId::new();
            let progress_bytes = match next() % 5 {
                0 => TOTAL,
                1 => before_sent.max(before_received),
                _ => u64::from(next() % 130),
            };
            let cause = [
                VaultTransferFailureCause::IntegrityMismatch,
                VaultTransferFailureCause::DestinationStorageInsufficient,
                VaultTransferFailureCause::ChannelUnavailable,
            ][(next() % 3) as usize];
            let action_policy = if next() % 11 == 0 {
                VaultTransferPolicy {
                    max_evidence_window_secs: 60,
                    pairing_ttl_secs: 60,
                    relay_session_ttl_secs: 60,
                    store_forward_retention_secs: 60,
                    received_verified_ttl_secs: 120,
                    promote_cancellation_window_secs: 60,
                }
            } else {
                policy()
            };
            let effectuate_actor = if next() % 2 == 0 {
                None
            } else {
                Some(f.destination)
            };
            let mut replay_expectation = None;
            let result = match action {
                0 => t.begin_transfer(operation, &snapshot, action_policy, at(now)),
                1 => {
                    t.report_progress(operation, &snapshot, progress_bytes, action_policy, at(now))
                }
                2 => t.mark_stored(
                    operation,
                    stored_assertion(&f, operation, now),
                    &snapshot,
                    source_session_binding(),
                    action_policy,
                    at(now),
                ),
                3 => t.begin_receipt(operation, &snapshot, action_policy, at(now)),
                4 => t.confirm_receipt(
                    operation,
                    receipt_assertion(&f, operation, now),
                    &snapshot,
                    destination_session_binding(),
                    action_policy,
                    at(now),
                ),
                5 => t.complete_promotion(operation, &snapshot, action_policy, at(now)),
                6 => t.cancel(
                    operation,
                    VaultTransferCancelReason::UserCancelled,
                    &snapshot,
                    action_policy,
                    at(now),
                ),
                7 => t.fail(operation, cause, &snapshot, action_policy, at(now)),
                8 => t.invalidate_destination_revoked(operation, &snapshot, action_policy, at(now)),
                9 => t.observe_time(operation, &snapshot, action_policy, at(now)),
                10 => {
                    let channel = t.channel();
                    t.confirm_relay_cleanup(
                        operation,
                        cleanup_assertion(&f, operation, channel, now),
                        &snapshot,
                        action_policy,
                        at(now),
                    )
                }
                11 => t.initiate_promotion(
                    operation,
                    promote_grant(&f, operation, at(now)),
                    &qa_snap(
                        &f,
                        f.source,
                        DeviceTrustState::TrustedPrimary,
                        DeviceTrustState::TrustedSecondary,
                        Some(f.destination),
                    ),
                    destination_session_binding(),
                    action_policy,
                    at(now),
                ),
                12 => t.effectuate_promotion(
                    operation,
                    &qa_snap(
                        &f,
                        f.source,
                        DeviceTrustState::TrustedPrimary,
                        DeviceTrustState::TrustedSecondary,
                        effectuate_actor,
                    ),
                    presenter_session_binding(),
                    action_policy,
                    at(now),
                ),
                13 => {
                    replay_expectation = Some(true);
                    qa_replay(&mut t, &f, last_applied.0, last_applied.1, now)
                }
                14 => {
                    replay_expectation = Some(false);
                    match last_applied.1 {
                        QaReplay::Observe { actor: None } => t.fail(
                            last_applied.0,
                            VaultTransferFailureCause::ChannelUnavailable,
                            &snap_system(&f),
                            policy(),
                            at(now),
                        ),
                        _ => t.observe_time(last_applied.0, &snap_system(&f), policy(), at(now)),
                    }
                }
                _ => match next() % 3 {
                    0 => t.observe_time(
                        operation,
                        &snap_system(&f),
                        VaultTransferPolicy {
                            max_evidence_window_secs: 0,
                            ..policy()
                        },
                        at(now),
                    ),
                    1 => t.begin_transfer(
                        operation,
                        &snap_source(&f),
                        policy(),
                        at(before_last_event.get() - 1),
                    ),
                    _ => {
                        let wrong_account = VaultTransferSnapshot::new(
                            f.other_account,
                            AccountState::Active,
                            AccountRestriction::None,
                            f.source,
                            DeviceTrustState::TrustedPrimary,
                            DeviceTrustState::TrustedSecondary,
                            Some(f.source),
                            DeviceTrustState::TrustedPrimary,
                            OtherActiveVaultTransfer::ThisTransfer,
                        );
                        t.cancel(
                            operation,
                            VaultTransferCancelReason::UserCancelled,
                            &wrong_account,
                            policy(),
                            at(now),
                        )
                    }
                },
            };
            match replay_expectation {
                Some(true) => assert_eq!(
                    result,
                    Ok(VaultTransferOutcome::AlreadyApplied),
                    "step {step} replay exact"
                ),
                Some(false) => assert_eq!(
                    result,
                    Err(VaultTransferError::OperationConflict),
                    "step {step} replay conflict"
                ),
                None => {}
            }
            match &result {
                Ok(VaultTransferOutcome::Applied { effects })
                | Ok(VaultTransferOutcome::ReceiptVerified { effects })
                | Ok(VaultTransferOutcome::PromoteReady { effects, .. }) => {
                    assert_eq!(t.generation(), before_generation + 1, "step {step}");
                    assert_eq!(t.last_event_at(), at(now), "step {step}");
                    assert_eq!(t.last_operation().id, operation, "step {step}");
                    let audits = effects
                        .iter()
                        .filter(|effect| matches!(effect, VaultTransferEffect::RecordAudit { .. }))
                        .count();
                    if effects.is_empty() {
                        assert!(matches!(action, 0 | 1 | 3), "step {step} empty effects");
                    } else {
                        assert_eq!(audits, 1, "step {step} audit once");
                        assert!(
                            matches!(effects[0], VaultTransferEffect::RecordAudit { .. }),
                            "step {step} audit first"
                        );
                    }
                    let position = |predicate: &dyn Fn(&VaultTransferEffect) -> bool| {
                        effects.iter().position(predicate)
                    };
                    let wipe = position(&|effect| {
                        matches!(effect, VaultTransferEffect::RequireVaultWipeOnDevice { .. })
                    });
                    let invalidate = position(&|effect| {
                        matches!(effect, VaultTransferEffect::InvalidateRelaySession { .. })
                    });
                    let delete = position(&|effect| {
                        matches!(effect, VaultTransferEffect::DeleteRelayCiphertext { .. })
                    });
                    let notify = position(&|effect| {
                        matches!(effect, VaultTransferEffect::NotifyTransferEvent { .. })
                    });
                    if let (Some(wipe), Some(invalidate)) = (wipe, invalidate) {
                        assert!(wipe < invalidate, "step {step} wipe before invalidate");
                    }
                    if let (Some(invalidate), Some(delete)) = (invalidate, delete) {
                        assert!(invalidate < delete, "step {step} invalidate before delete");
                    }
                    if let (Some(delete), Some(notify)) = (delete, notify) {
                        assert!(delete < notify, "step {step} delete before notify");
                    }
                    if wipe.is_some() {
                        assert!(matches!(
                            before_phase,
                            VaultTransferPhase::ReceivedVerified
                                | VaultTransferPhase::PromotePending
                        ));
                        assert!(matches!(
                            t.phase(),
                            VaultTransferPhase::Cancelled
                                | VaultTransferPhase::Expired
                                | VaultTransferPhase::Invalidated
                        ));
                    }
                    last_applied = (
                        operation,
                        match action {
                            0 => QaReplay::Begin,
                            1 => QaReplay::Progress {
                                actor: actor.unwrap(),
                                bytes: progress_bytes,
                            },
                            2 => QaReplay::MarkStored,
                            3 => QaReplay::BeginReceipt,
                            4 => QaReplay::Confirm,
                            5 => QaReplay::Complete { actor },
                            6 => QaReplay::Cancel {
                                actor: actor.unwrap(),
                            },
                            7 => QaReplay::Fail { actor, cause },
                            8 => QaReplay::Invalidate { actor },
                            9 => QaReplay::Observe { actor },
                            11 => QaReplay::Initiate {
                                method: ReauthenticationMethod::VaultPassword,
                            },
                            12 => QaReplay::Effectuate {
                                actor: effectuate_actor,
                            },
                            _ => QaReplay::Cleanup { actor },
                        },
                    );
                }
                Ok(VaultTransferOutcome::NoChange | VaultTransferOutcome::AlreadyApplied) => {
                    assert_eq!(t.generation(), before_generation, "step {step}");
                    assert_eq!(t.phase(), before_phase, "step {step}");
                    assert_eq!(t.sent_bytes(), before_sent, "step {step}");
                    assert_eq!(t.received_bytes(), before_received, "step {step}");
                    assert_eq!(t.relay_cleanup_state(), before_cleanup, "step {step}");
                    assert_eq!(t.last_event_at(), before_last_event, "step {step}");
                }
                Err(_) => {
                    assert_eq!(t.generation(), before_generation, "step {step}");
                    assert_eq!(t.phase(), before_phase, "step {step}");
                    assert_eq!(t.sent_bytes(), before_sent, "step {step}");
                    assert_eq!(t.received_bytes(), before_received, "step {step}");
                    assert_eq!(t.relay_cleanup_state(), before_cleanup, "step {step}");
                    assert_eq!(t.last_event_at(), before_last_event, "step {step}");
                }
            }
            // Bất biến trạng thái sau mỗi bước.
            assert_eq!(t.channel(), before_channel, "step {step}");
            assert_eq!(t.pairing_deadline(), before_deadline, "step {step}");
            if before_stored.is_some() {
                assert_eq!(t.stored_at(), before_stored, "step {step}");
                assert_eq!(t.retention_deadline(), before_retention, "step {step}");
            }
            assert!(t.sent_bytes() <= t.total_bytes(), "step {step}");
            assert!(t.received_bytes() <= t.total_bytes(), "step {step}");
            assert!(t.sent_bytes() >= before_sent, "step {step}");
            assert!(t.received_bytes() >= before_received, "step {step}");
            let phase_transition_ok = before_phase == t.phase()
                || matches!(
                    (before_phase, t.phase()),
                    (
                        VaultTransferPhase::Paired,
                        VaultTransferPhase::Transferring
                            | VaultTransferPhase::Cancelled
                            | VaultTransferPhase::Expired
                            | VaultTransferPhase::Invalidated
                            | VaultTransferPhase::Failed
                    ) | (
                        VaultTransferPhase::Transferring,
                        VaultTransferPhase::StoredOnRelay
                            | VaultTransferPhase::ReceivedVerified
                            | VaultTransferPhase::Cancelled
                            | VaultTransferPhase::Expired
                            | VaultTransferPhase::Invalidated
                            | VaultTransferPhase::Failed
                    ) | (
                        VaultTransferPhase::StoredOnRelay,
                        VaultTransferPhase::Receiving
                            | VaultTransferPhase::Cancelled
                            | VaultTransferPhase::Expired
                            | VaultTransferPhase::Invalidated
                            | VaultTransferPhase::Failed
                    ) | (
                        VaultTransferPhase::Receiving,
                        VaultTransferPhase::ReceivedVerified
                            | VaultTransferPhase::Cancelled
                            | VaultTransferPhase::Expired
                            | VaultTransferPhase::Invalidated
                            | VaultTransferPhase::Failed
                    ) | (
                        VaultTransferPhase::ReceivedVerified,
                        VaultTransferPhase::PromotePending
                            | VaultTransferPhase::Cancelled
                            | VaultTransferPhase::Expired
                            | VaultTransferPhase::Invalidated
                    ) | (
                        VaultTransferPhase::PromotePending,
                        VaultTransferPhase::Completed
                            | VaultTransferPhase::Cancelled
                            | VaultTransferPhase::Expired
                            | VaultTransferPhase::Invalidated
                    )
                );
            assert!(phase_transition_ok, "step {step} phase transition");
            let cleanup_transition_ok = matches!(
                (before_cleanup, t.relay_cleanup_state()),
                (
                    RelayCleanupState::NotRequired,
                    RelayCleanupState::NotRequired
                ) | (RelayCleanupState::NotRequired, RelayCleanupState::Pending)
                    | (RelayCleanupState::Pending, RelayCleanupState::Pending)
                    | (RelayCleanupState::Pending, RelayCleanupState::Confirmed)
                    | (RelayCleanupState::Confirmed, RelayCleanupState::Confirmed)
            );
            assert!(cleanup_transition_ok, "step {step} cleanup transition");
            if t.channel() == VaultTransferChannel::Local {
                assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
            }
            if matches!(
                t.phase(),
                VaultTransferPhase::StoredOnRelay | VaultTransferPhase::Receiving
            ) {
                assert_eq!(t.channel(), VaultTransferChannel::StoreAndForward);
                assert!(t.stored_at().is_some());
                assert!(t.retention_deadline().is_some());
            }
            if matches!(
                t.phase(),
                VaultTransferPhase::ReceivedVerified | VaultTransferPhase::Completed
            ) {
                assert_eq!(t.sent_bytes(), t.total_bytes());
                assert_eq!(t.received_bytes(), t.total_bytes());
            }
            if t.phase() == VaultTransferPhase::Completed && t.channel().is_relay() {
                assert_ne!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
            }
            if matches!(
                t.phase(),
                VaultTransferPhase::Paired
                    | VaultTransferPhase::Transferring
                    | VaultTransferPhase::StoredOnRelay
                    | VaultTransferPhase::Receiving
                    | VaultTransferPhase::ReceivedVerified
                    | VaultTransferPhase::PromotePending
            ) {
                assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
            }
            assert_eq!(
                t.is_active(),
                t.closure_state() == ActiveVaultTransferState::Active,
                "step {step}"
            );
            let fingerprint = &t.last_operation().fingerprint;
            assert_eq!(fingerprint.resulting_generation, t.generation());
            assert_eq!(fingerprint.base_generation + 1, t.generation());
            assert_eq!(fingerprint.resulting_phase, t.phase());
            assert_eq!(fingerprint.resulting_relay_cleanup, t.relay_cleanup_state());
            assert_eq!(fingerprint.resulting_sent_bytes, t.sent_bytes());
            assert_eq!(fingerprint.resulting_received_bytes, t.received_bytes());
            assert_eq!(t.last_operation().recorded_at, t.last_event_at());

            // Dựng lại từ bản ghi dưới chính sách khác rồi tiếp tục
            // trên aggregate đã dựng lại.
            let record = t.to_record();
            let expected = binding_of(&record);
            let restored = VaultTransfer::rehydrate(
                record,
                &expected,
                VaultTransferPolicy {
                    max_evidence_window_secs: 60,
                    pairing_ttl_secs: 60,
                    relay_session_ttl_secs: 60,
                    store_forward_retention_secs: 60,
                    received_verified_ttl_secs: 120,
                    promote_cancellation_window_secs: 60,
                },
                at(now),
            )
            .unwrap_or_else(|error| panic!("step {step} rehydrate: {error:?}"));
            assert_eq!(restored.phase(), t.phase(), "step {step}");
            assert_eq!(restored.generation(), t.generation(), "step {step}");
            assert_eq!(restored.sent_bytes(), t.sent_bytes(), "step {step}");
            assert_eq!(restored.received_bytes(), t.received_bytes(), "step {step}");
            assert_eq!(
                restored.relay_cleanup_state(),
                t.relay_cleanup_state(),
                "step {step}"
            );
            assert_eq!(restored.last_event_at(), t.last_event_at(), "step {step}");
            assert_eq!(restored.last_operation().id, t.last_operation().id);
            t = restored;

            if !t.is_active() {
                round += 1;
                f = fx();
                now = 100;
                let channel = channels[round % channels.len()];
                let (new_transfer, create_operation, _) = create_with_op(&f, channel);
                t = new_transfer;
                last_applied = (create_operation, QaReplay::Create(channel));
            }
        }
    }

    fn pairing_custom(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        total_bytes: u64,
        declared_vault_ciphertext_bytes: u64,
        now: i64,
    ) -> VerifiedVaultPairingAssertion {
        pairing_custom_digest(
            f,
            operation,
            channel,
            total_bytes,
            declared_vault_ciphertext_bytes,
            MANIFEST_DIGEST,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn pairing_custom_digest(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        total_bytes: u64,
        declared_vault_ciphertext_bytes: u64,
        manifest_digest: [u8; 32],
        now: i64,
    ) -> VerifiedVaultPairingAssertion {
        VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer,
            operation,
            f.source,
            f.destination,
            channel,
            f.vault_snapshot,
            total_bytes,
            declared_vault_ciphertext_bytes,
            manifest_digest,
            channel.is_relay(),
            false,
            at(now),
            at(now + 300),
            source_session_binding(),
        )
    }

    fn create_custom_digest(
        f: &Fx,
        channel: VaultTransferChannel,
        total_bytes: u64,
        declared_vault_ciphertext_bytes: u64,
        manifest_digest: [u8; 32],
    ) -> Result<VaultTransferCreateOutcome, VaultTransferError> {
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_custom(
            f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        VaultTransfer::create(
            f.transfer,
            operation,
            transfer_grant(f, operation, f.destination, at(100)),
            pairing_custom_digest(
                f,
                operation,
                channel,
                total_bytes,
                declared_vault_ciphertext_bytes,
                manifest_digest,
                100,
            ),
            &snapshot,
            source_session_binding(),
            policy(),
            at(100),
        )
    }

    fn create_custom(
        f: &Fx,
        channel: VaultTransferChannel,
        total_bytes: u64,
        declared_vault_ciphertext_bytes: u64,
    ) -> Result<VaultTransferCreateOutcome, VaultTransferError> {
        create_custom_digest(
            f,
            channel,
            total_bytes,
            declared_vault_ciphertext_bytes,
            MANIFEST_DIGEST,
        )
    }

    #[test]
    fn relay_package_cap_formula_and_create_boundaries() {
        // Công thức một nguồn: declared + floor(5%) + 16 MiB,
        // checked; 0/tràn là None.
        assert_eq!(relay_package_cap_bytes(0), None);
        assert_eq!(relay_package_cap_bytes(100), Some(100 + 5 + 16 * MIB));
        assert_eq!(relay_package_cap_bytes(101), Some(101 + 5 + 16 * MIB));
        assert_eq!(relay_package_cap_bytes(19), Some(19 + 16 * MIB));
        assert_eq!(relay_package_cap_bytes(u64::MAX), None);
        assert_eq!(relay_package_cap_bytes(u64::MAX - 16 * MIB), None);
        // Biên trần khai báo relay 5 GiB (hằng độc lập, không
        // alias hạn mức free/không hạn mức gói): đúng trần ra
        // trần gói tối đa 5_653_921_792, trần - 1 theo công
        // thức declared + floor(5%) + 16 MiB, trần + 1 là None.
        let max = crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        assert_eq!(max, 5_368_709_120);
        assert_eq!(relay_package_cap_bytes(max), Some(5_653_921_792));
        assert_eq!(
            relay_package_cap_bytes(max - 1),
            Some(max - 1 + (max - 1) * 5 / 100 + 16 * MIB)
        );
        assert_eq!(relay_package_cap_bytes(max + 1), None);

        let declared = 100;
        let cap = relay_package_cap_bytes(declared).unwrap();
        for channel in [
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            // Đúng trần được nhận, trần + 1 bị chặn.
            let f = fx();
            let outcome = create_custom(&f, channel, cap, declared).unwrap();
            assert_eq!(outcome.transfer.total_bytes(), cap);
            assert_eq!(outcome.transfer.declared_vault_ciphertext_bytes(), declared);
            let f = fx();
            assert_eq!(
                create_custom(&f, channel, cap + 1, declared).err(),
                Some(VaultTransferError::PackageCapExceeded),
                "{channel:?} cap+1"
            );
            // Khai báo tràn trần: checked fail-closed.
            let f = fx();
            assert_eq!(
                create_custom(&f, channel, 1, u64::MAX).err(),
                Some(VaultTransferError::PackageCapExceeded),
                "{channel:?} overflow declared"
            );
        }
        // Khai báo 0 bị chặn ở mọi kênh, kể cả Local.
        for channel in [
            VaultTransferChannel::Local,
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let f = fx();
            assert_eq!(
                create_custom(&f, channel, TOTAL, 0).err(),
                Some(VaultTransferError::InvalidDeclaredBytes),
                "{channel:?} declared 0"
            );
        }
        // Relay đúng trần khai báo 5 GiB + đúng trần gói tối đa
        // được nhận; khai báo trần + 1 bị chặn cả hai kênh relay
        // dù tổng nhỏ. Digest manifest vào aggregate.
        for channel in [
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let f = fx();
            let outcome = create_custom(&f, channel, 5_653_921_792, max).unwrap();
            assert_eq!(outcome.transfer.declared_vault_ciphertext_bytes(), max);
            assert_eq!(outcome.transfer.manifest_digest(), MANIFEST_DIGEST);
            let f = fx();
            assert_eq!(
                create_custom(&f, channel, 1, max + 1).err(),
                Some(VaultTransferError::PackageCapExceeded),
                "{channel:?} declared max+1"
            );
            let f = fx();
            assert!(
                create_custom(&f, channel, 5_653_921_792, max - 1).is_err(),
                "{channel:?} total over cap at declared max-1"
            );
        }
        // Digest manifest 0 bị chặn ở mọi kênh bằng
        // AssertionMismatch có sẵn, kể cả Local.
        for channel in [
            VaultTransferChannel::Local,
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let f = fx();
            assert_eq!(
                create_custom_digest(&f, channel, TOTAL, TOTAL, [0; 32]).err(),
                Some(VaultTransferError::AssertionMismatch),
                "{channel:?} digest 0"
            );
        }
        // Local không trần gói/khai báo: vượt trần relay, khai
        // báo vượt 5 GiB và tổng cực lớn đều được nhận khi khai
        // báo dương + digest khác 0.
        let f = fx();
        assert!(create_custom(&f, VaultTransferChannel::Local, cap + 1, declared).is_ok());
        let f = fx();
        let outcome = create_custom(&f, VaultTransferChannel::Local, TOTAL, max + 1).unwrap();
        assert_eq!(outcome.transfer.declared_vault_ciphertext_bytes(), max + 1);
        let f = fx();
        let outcome = create_custom(&f, VaultTransferChannel::Local, u64::MAX, 1).unwrap();
        assert_eq!(outcome.transfer.total_bytes(), u64::MAX);
        assert_eq!(outcome.transfer.declared_vault_ciphertext_bytes(), 1);
    }

    #[test]
    fn qa_declared_cap_floor_steps_max_minus_one_and_single_byte_digest() {
        // Bậc floor(5%) hardcode, không suy lại từ công thức:
        // 19 -> +0, 20..=39 -> +1, 40 -> +2 (làm tròn lên sẽ
        // cho 19 -> +1 và 39 -> +2).
        assert_eq!(relay_package_cap_bytes(19), Some(19 + 16 * MIB));
        assert_eq!(relay_package_cap_bytes(20), Some(20 + 1 + 16 * MIB));
        assert_eq!(relay_package_cap_bytes(39), Some(39 + 1 + 16 * MIB));
        assert_eq!(relay_package_cap_bytes(40), Some(40 + 2 + 16 * MIB));
        // Biên 5 GiB hardcode: cap(max - 1) = 5_653_921_790
        // (floor uplift 268_435_455; làm tròn lên sẽ là ...791),
        // cap(max) = 5_653_921_792, chênh đúng 2.
        let max = crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        assert_eq!(relay_package_cap_bytes(max - 1), Some(5_653_921_790));
        assert_eq!(relay_package_cap_bytes(max), Some(5_653_921_792));
        // Create relay tại khai báo max - 1: tổng đúng cap được
        // nhận, cap + 1 bị chặn, cả hai kênh relay.
        for channel in [
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let f = fx();
            let outcome = create_custom(&f, channel, 5_653_921_790, max - 1).unwrap();
            assert_eq!(outcome.transfer.total_bytes(), 5_653_921_790);
            assert_eq!(outcome.transfer.declared_vault_ciphertext_bytes(), max - 1);
            let f = fx();
            assert_eq!(
                create_custom(&f, channel, 5_653_921_791, max - 1).err(),
                Some(VaultTransferError::PackageCapExceeded),
                "{channel:?} cap(max-1)+1"
            );
        }
        // Digest đúng một byte khác 0 (byte đầu hoặc byte cuối)
        // là digest hợp lệ ở mọi kênh, khác hẳn digest 0 bị
        // chặn: aggregate/record/rehydrate giữ nguyên vị trí
        // byte; `Local` kèm khai báo max + 1 vẫn không trần.
        let mut first_byte = [0; 32];
        first_byte[0] = 1;
        let mut last_byte = [0; 32];
        last_byte[31] = 1;
        for digest in [first_byte, last_byte] {
            for channel in [
                VaultTransferChannel::Local,
                VaultTransferChannel::RealtimeRelay,
                VaultTransferChannel::StoreAndForward,
            ] {
                let declared = if channel == VaultTransferChannel::Local {
                    max + 1
                } else {
                    TOTAL
                };
                let f = fx();
                let outcome = create_custom_digest(&f, channel, TOTAL, declared, digest).unwrap();
                assert_eq!(outcome.transfer.manifest_digest(), digest);
                let restored = rehydrate_record(outcome.transfer.to_record(), 200).unwrap();
                assert_eq!(restored.manifest_digest(), digest);
                assert_eq!(restored.declared_vault_ciphertext_bytes(), declared);
            }
        }
        // Sửa record + fingerprint Create nhất quán từ digest
        // byte đầu sang byte cuối vẫn lệch hàng rào kỳ vọng của
        // hàng gốc: hàng rào phân biệt vị trí byte, không chỉ
        // "khác 0".
        let f = fx();
        let transfer = create_custom_digest(
            &f,
            VaultTransferChannel::StoreAndForward,
            TOTAL,
            TOTAL,
            first_byte,
        )
        .unwrap()
        .transfer;
        let base = transfer.to_record();
        let expected = binding_of(&base);
        let mut record = clone_record(&base);
        record.manifest_digest = last_byte;
        if let VaultTransferFingerprintKind::Create {
            manifest_digest, ..
        } = &mut record.last_operation.as_mut().unwrap().fingerprint.kind
        {
            *manifest_digest = last_byte;
        } else {
            panic!("expected Create fingerprint");
        }
        assert_eq!(
            VaultTransfer::rehydrate(record, &expected, policy(), at(200)).err(),
            Some(VaultTransferError::SnapshotMismatch)
        );
    }

    #[test]
    fn declared_bytes_fingerprint_retry_and_rehydrate() {
        // Fingerprint Create mang khai báo: thử lại khởi tạo
        // khác khai báo là xung đột, exact là AlreadyApplied.
        let f = fx();
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_custom(
            &f,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.source),
            OtherActiveVaultTransfer::None,
        );
        let mut t = VaultTransfer::create(
            f.transfer,
            operation,
            transfer_grant(&f, operation, f.destination, at(100)),
            pairing_custom(
                &f,
                operation,
                VaultTransferChannel::StoreAndForward,
                TOTAL,
                TOTAL,
                100,
            ),
            &snapshot,
            source_session_binding(),
            policy(),
            at(100),
        )
        .unwrap()
        .transfer;
        assert!(matches!(
            t.last_operation().fingerprint.kind,
            VaultTransferFingerprintKind::Create {
                declared_vault_ciphertext_bytes: TOTAL,
                manifest_digest: MANIFEST_DIGEST,
                ..
            }
        ));
        assert_eq!(t.manifest_digest(), MANIFEST_DIGEST);
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing_custom(
                    &f,
                    operation,
                    VaultTransferChannel::StoreAndForward,
                    TOTAL,
                    TOTAL + 1,
                    110,
                ),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(110),
            ),
            Err(VaultTransferError::OperationConflict)
        );
        // Khác digest (kể cả digest 0) là xung đột; exact gồm
        // digest là AlreadyApplied không hiệu ứng.
        for digest in [[8; 32], [0; 32]] {
            assert_eq!(
                t.retry_create(
                    operation,
                    transfer_grant(&f, operation, f.destination, at(110)),
                    pairing_custom_digest(
                        &f,
                        operation,
                        VaultTransferChannel::StoreAndForward,
                        TOTAL,
                        TOTAL,
                        digest,
                        110,
                    ),
                    &snap_source(&f),
                    source_session_binding(),
                    policy(),
                    at(110),
                ),
                Err(VaultTransferError::OperationConflict)
            );
        }
        let generation = t.generation();
        assert_eq!(
            t.retry_create(
                operation,
                transfer_grant(&f, operation, f.destination, at(110)),
                pairing_custom(
                    &f,
                    operation,
                    VaultTransferChannel::StoreAndForward,
                    TOTAL,
                    TOTAL,
                    110,
                ),
                &snap_source(&f),
                source_session_binding(),
                policy(),
                at(110),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(t.generation(), generation);

        // Dựng lại: khai báo 0, digest 0, relay tổng vượt trần
        // tính lại, khai báo/digest lệch fingerprint Create đều
        // bất khả thi; digest lệch hàng rào kỳ vọng là
        // SnapshotMismatch.
        let base = t.to_record();
        assert_eq!(base.manifest_digest(), MANIFEST_DIGEST);
        let mut record = clone_record(&base);
        record.manifest_digest = [0; 32];
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        record.manifest_digest = [8; 32];
        let expected = binding_of(&base);
        assert_eq!(
            VaultTransfer::rehydrate(record, &expected, policy(), at(200)).err(),
            Some(VaultTransferError::SnapshotMismatch)
        );
        let mut record = clone_record(&base);
        if let VaultTransferFingerprintKind::Create {
            manifest_digest, ..
        } = &mut record.last_operation.as_mut().unwrap().fingerprint.kind
        {
            *manifest_digest = [8; 32];
        } else {
            panic!("expected Create fingerprint");
        }
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        record.declared_vault_ciphertext_bytes = 0;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        let mut record = clone_record(&base);
        record.declared_vault_ciphertext_bytes = TOTAL + 1;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        let f = fx();
        let cap = relay_package_cap_bytes(100).unwrap();
        let t = create_custom(&f, VaultTransferChannel::RealtimeRelay, cap, 100)
            .unwrap()
            .transfer;
        let mut record = t.to_record();
        record.declared_vault_ciphertext_bytes = 99;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Relay khai báo sửa vượt trần 5 GiB (kèm fingerprint
        // sửa nhất quán) dựng lại bất khả thi fail-closed.
        let max = crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        let f = fx();
        let t = create_custom(&f, VaultTransferChannel::RealtimeRelay, TOTAL, max)
            .unwrap()
            .transfer;
        let mut record = t.to_record();
        record.declared_vault_ciphertext_bytes = max + 1;
        if let VaultTransferFingerprintKind::Create {
            declared_vault_ciphertext_bytes,
            ..
        } = &mut record.last_operation.as_mut().unwrap().fingerprint.kind
        {
            *declared_vault_ciphertext_bytes = max + 1;
        } else {
            panic!("expected Create fingerprint");
        }
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Local tổng cực lớn/khai báo nhỏ và khai báo vượt 5 GiB
        // dựng lại được: không trần gói/khai báo cục bộ, digest
        // giữ nguyên.
        let f = fx();
        let t = create_custom(&f, VaultTransferChannel::Local, u64::MAX, 1)
            .unwrap()
            .transfer;
        let restored = rehydrate_record(t.to_record(), 200).unwrap();
        assert_eq!(restored.total_bytes(), u64::MAX);
        assert_eq!(restored.declared_vault_ciphertext_bytes(), 1);
        let f = fx();
        let t = create_custom(&f, VaultTransferChannel::Local, TOTAL, max + 1)
            .unwrap()
            .transfer;
        let restored = rehydrate_record(t.to_record(), 200).unwrap();
        assert_eq!(restored.declared_vault_ciphertext_bytes(), max + 1);
        assert_eq!(restored.manifest_digest(), MANIFEST_DIGEST);
    }

    #[test]
    fn security_poc_rehydrate_declared_total_consistent_edit_rejected_by_expected_binding() {
        // PoC: aggregate relay thật khai báo = tổng = 100. Sửa
        // bản ghi + fingerprint Create nhất quán (khai báo
        // 100 -> trần relay 5 GiB, tổng -> trần gói tương ứng)
        // vẫn tự nhất quán trong module, nhưng lệch hàng rào kỳ
        // vọng suy từ hàng gốc trước sửa nên `SnapshotMismatch`:
        // không hưởng trần gói/ngân sách của khai báo đã sửa.
        let max = crate::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        for channel in [
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let f = fx();
            let transfer = create_custom(&f, channel, TOTAL, TOTAL).unwrap().transfer;
            let base = transfer.to_record();
            let expected = binding_of(&base);
            // Bản ghi gốc dựng lại được, tổng/khai báo giữ nguyên.
            let restored =
                VaultTransfer::rehydrate(clone_record(&base), &expected, policy(), at(200))
                    .unwrap();
            assert_eq!(restored.total_bytes(), TOTAL);
            assert_eq!(restored.declared_vault_ciphertext_bytes(), TOTAL);
            // (a) Chỉ khai báo 100 -> 5 GiB, fingerprint sửa theo.
            // (b) Chỉ tổng 100 -> trần gói của khai báo 100 (tự khả
            // thi), fingerprint sửa theo.
            // (c) Cả hai: khai báo 5 GiB + tổng đúng trần gói tối
            // đa 5_653_921_792, fingerprint sửa theo.
            for (total, declared) in [
                (TOTAL, max),
                (relay_package_cap_bytes(TOTAL).unwrap(), TOTAL),
                (5_653_921_792, max),
            ] {
                let mut record = clone_record(&base);
                record.total_bytes = total;
                record.declared_vault_ciphertext_bytes = declared;
                if let VaultTransferFingerprintKind::Create {
                    total_bytes,
                    declared_vault_ciphertext_bytes,
                    ..
                } = &mut record.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    *total_bytes = total;
                    *declared_vault_ciphertext_bytes = declared;
                } else {
                    panic!("expected Create fingerprint");
                }
                assert_eq!(
                    VaultTransfer::rehydrate(record, &expected, policy(), at(200)).err(),
                    Some(VaultTransferError::SnapshotMismatch),
                    "{channel:?} total={total} declared={declared}"
                );
            }
            // Biên hợp lệ không bị hàng rào chặn ngược: khai báo
            // đúng trần 5 GiB + tổng đúng trần gói tối đa dựng lại
            // được khi hàng rào khớp hàng thật.
            let f = fx();
            let transfer = create_custom(&f, channel, 5_653_921_792, max)
                .unwrap()
                .transfer;
            let record = transfer.to_record();
            let expected = binding_of(&record);
            let restored = VaultTransfer::rehydrate(record, &expected, policy(), at(200)).unwrap();
            assert_eq!(restored.total_bytes(), 5_653_921_792);
            assert_eq!(restored.declared_vault_ciphertext_bytes(), max);
        }
    }

    #[test]
    fn store_forward_confirm_deletes_relay_and_cleanup_confirms_early() {
        // Confirm lưu tạm: cleanup Pending ngay ReceivedVerified
        // (hiệu ứng thứ tự đóng đã kiểm ở confirm_ok), xác nhận
        // xóa chạy ngay tại pha này, lặp không ghi thêm.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::ReceivedVerified,
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert!(t.is_active());
        let generation = t.generation();
        let cleanup_operation = cleanup_ok(&mut t, &f, 170);
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        assert_eq!(t.generation(), generation + 1);
        // Lặp exact là AlreadyApplied, lặp thao tác mới NoChange.
        assert_eq!(
            t.confirm_relay_cleanup(
                cleanup_operation,
                cleanup_assertion(&f, cleanup_operation, t.channel(), 171),
                &snap_system(&f),
                policy(),
                at(171),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.confirm_relay_cleanup(
                VaultTransferOperationId::new(),
                cleanup_assertion(&f, VaultTransferOperationId::new(), t.channel(), 172),
                &snap_system(&f),
                policy(),
                at(172),
            ),
            Err(VaultTransferError::AssertionMismatch)
        );
        let repeat = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                repeat,
                cleanup_assertion(&f, repeat, t.channel(), 172),
                &snap_system(&f),
                policy(),
                at(172),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.generation(), generation + 1);
        // Complete sau Confirmed: không phát lại xóa, không reset
        // (complete_ok kiểm hiệu ứng không invalidate/delete).
        initiate_ok(&mut t, &f, 180);
        effectuate_ok(&mut t, &f, 185);
        complete_ok(&mut t, &f, 186);
        assert_eq!(t.phase(), VaultTransferPhase::Completed);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        assert!(!t.is_active());

        // Xác nhận xóa ở PromotePending cũng chạy, complete giữ
        // nguyên Confirmed.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::PromotePending,
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        cleanup_ok(&mut t, &f, 170);
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        effectuate_ok(&mut t, &f, 171);
        complete_ok(&mut t, &f, 172);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn ending_ops_do_not_reemit_or_reset_relay_cleanup() {
        // Hủy khi cleanup Pending (từ confirm): chỉ wipe, không
        // phát lại invalidate/delete; cleanup vẫn Pending rồi
        // xác nhận được ở pha terminal.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::ReceivedVerified,
        );
        let outcome = t
            .cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap_source(&f),
                policy(),
                at(170),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Cancelled,
                    VaultTransferNotificationKind::Cancelled,
                    false,
                    true,
                ),
            }
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        cleanup_ok(&mut t, &f, 180);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);

        // Hủy/hết hạn/vô hiệu sau Confirmed: không phát lại,
        // không reset về Pending.
        for ending in ["cancel", "expire", "invalidate"] {
            let (f, mut t) = advance(
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::ReceivedVerified,
            );
            cleanup_ok(&mut t, &f, 170);
            let (outcome, phase, audit, notification, now) = match ending {
                "cancel" => (
                    t.cancel(
                        VaultTransferOperationId::new(),
                        VaultTransferCancelReason::UserCancelled,
                        &snap_source(&f),
                        policy(),
                        at(180),
                    ),
                    VaultTransferPhase::Cancelled,
                    VaultTransferAuditKind::Cancelled,
                    VaultTransferNotificationKind::Cancelled,
                    180,
                ),
                "expire" => (
                    t.observe_time(
                        VaultTransferOperationId::new(),
                        &snap_system(&f),
                        policy(),
                        at(160 + RECEIVED_TTL),
                    ),
                    VaultTransferPhase::Expired,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    160 + RECEIVED_TTL,
                ),
                _ => (
                    t.invalidate_destination_revoked(
                        VaultTransferOperationId::new(),
                        &snap_custom(
                            &f,
                            AccountState::Active,
                            AccountRestriction::None,
                            f.source,
                            DeviceTrustState::TrustedPrimary,
                            DeviceTrustState::Revoked,
                            None,
                            OtherActiveVaultTransfer::ThisTransfer,
                        ),
                        policy(),
                        at(180),
                    ),
                    VaultTransferPhase::Invalidated,
                    VaultTransferAuditKind::InvalidatedDestinationRevoked,
                    VaultTransferNotificationKind::InvalidatedDestinationRevoked,
                    180,
                ),
            };
            assert_eq!(
                outcome.unwrap(),
                VaultTransferOutcome::Applied {
                    effects: ending_effects(&f, audit, notification, false, true),
                },
                "{ending} at {now}"
            );
            assert_eq!(t.phase(), phase, "{ending}");
            assert_eq!(
                t.relay_cleanup_state(),
                RelayCleanupState::Confirmed,
                "{ending} must not reset Confirmed"
            );
        }

        // Xác nhận dọn muộn sau received_deadline vẫn chạy
        // (đường dọn dẹp), dựng lại được, hết hạn sau đó giữ
        // Confirmed không phát lại.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::ReceivedVerified,
        );
        let late = 160 + RECEIVED_TTL + 10;
        cleanup_ok(&mut t, &f, late);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        let restored = rehydrate_record(t.to_record(), late).unwrap();
        assert_eq!(restored.relay_cleanup_state(), RelayCleanupState::Confirmed);
        let outcome = t
            .observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(late + 1),
            )
            .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    false,
                    true,
                ),
            }
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn local_and_realtime_confirm_do_not_cleanup_early() {
        for channel in [
            VaultTransferChannel::Local,
            VaultTransferChannel::RealtimeRelay,
        ] {
            let (f, mut t) = advance(channel, VaultTransferPhase::ReceivedVerified);
            assert_eq!(
                t.relay_cleanup_state(),
                RelayCleanupState::NotRequired,
                "{channel:?} confirm must not cleanup"
            );
            // Chưa phát xóa nên xác nhận dọn ở pha này bị chặn.
            let operation = VaultTransferOperationId::new();
            assert_eq!(
                t.confirm_relay_cleanup(
                    operation,
                    cleanup_assertion(&f, operation, channel, 170),
                    &snap_system(&f),
                    policy(),
                    at(170),
                ),
                Err(VaultTransferError::InvalidPhase),
                "{channel:?}"
            );
            initiate_ok(&mut t, &f, 180);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
            effectuate_ok(&mut t, &f, 185);
            // Realtime vào Pending tại complete (complete_ok kiểm
            // hiệu ứng), Local không bao giờ cleanup.
            complete_ok(&mut t, &f, 186);
            match channel {
                VaultTransferChannel::Local => {
                    assert_eq!(t.relay_cleanup_state(), RelayCleanupState::NotRequired);
                    assert!(!t.is_active());
                }
                VaultTransferChannel::RealtimeRelay => {
                    assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
                    cleanup_ok(&mut t, &f, 190);
                    assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
                }
                VaultTransferChannel::StoreAndForward => unreachable!(),
            }
        }
    }

    #[test]
    fn rehydrate_cleanup_matrix_confirmed_not_last_and_generation_floor() {
        // Lưu tạm ReceivedVerified Pending là bản ghi thật;
        // NotRequired ở pha này bất khả thi.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::ReceivedVerified,
        );
        let base = t.to_record();
        assert!(rehydrate_record(clone_record(&base), 200).is_ok());
        let mut record = clone_record(&base);
        record.relay_cleanup = RelayCleanupState::NotRequired;
        record
            .last_operation
            .as_mut()
            .unwrap()
            .fingerprint
            .resulting_relay_cleanup = RelayCleanupState::NotRequired;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Confirmed mà thao tác cuối là ConfirmReceipt (confirm
        // chỉ để Pending) bất khả thi, kể cả generation đủ sàn.
        let mut record = clone_record(&base);
        record.relay_cleanup = RelayCleanupState::Confirmed;
        record.generation += 1;
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.resulting_relay_cleanup = RelayCleanupState::Confirmed;
        fingerprint.base_generation += 1;
        fingerprint.resulting_generation += 1;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );

        // Confirmed thật tại ReceivedVerified: sàn generation =
        // đường confirm (7) + 1 ghi cleanup; dưới sàn bị chặn.
        cleanup_ok(&mut t, &f, 170);
        assert_eq!(t.generation(), 8);
        let confirmed = t.to_record();
        assert!(rehydrate_record(clone_record(&confirmed), 200).is_ok());
        let mut record = clone_record(&confirmed);
        record.generation = 7;
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.base_generation = 6;
        fingerprint.resulting_generation = 7;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );

        // Confirmed không phải thao tác cuối: initiate chạy tiếp,
        // sàn PromotePending đã gồm ghi cleanup.
        initiate_ok(&mut t, &f, 180);
        assert_eq!(t.generation(), 9);
        let promoted = t.to_record();
        let restored = rehydrate_record(clone_record(&promoted), 200).unwrap();
        assert_eq!(restored.relay_cleanup_state(), RelayCleanupState::Confirmed);
        let mut record = clone_record(&promoted);
        record.generation = 8;
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.base_generation = 7;
        fingerprint.resulting_generation = 8;
        assert_eq!(
            rehydrate_record(record, 200).err(),
            Some(VaultTransferError::InvalidRecord)
        );
        // Complete giữ Confirmed, thao tác cuối CompletePromotion
        // dựng lại được.
        effectuate_ok(&mut t, &f, 185);
        complete_ok(&mut t, &f, 186);
        let restored = rehydrate_record(t.to_record(), 200).unwrap();
        assert_eq!(restored.phase(), VaultTransferPhase::Completed);
        assert_eq!(restored.relay_cleanup_state(), RelayCleanupState::Confirmed);

        // Ma trận kênh/pha: realtime/Local ReceivedVerified
        // cleanup Pending/Confirmed bất khả thi; lưu tạm
        // PromotePending NotRequired và realtime PromotePending
        // Pending bất khả thi.
        for (channel, phase, cleanup) in [
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::ReceivedVerified,
                RelayCleanupState::Pending,
            ),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::ReceivedVerified,
                RelayCleanupState::Confirmed,
            ),
            (
                VaultTransferChannel::Local,
                VaultTransferPhase::ReceivedVerified,
                RelayCleanupState::Pending,
            ),
            (
                VaultTransferChannel::StoreAndForward,
                VaultTransferPhase::PromotePending,
                RelayCleanupState::NotRequired,
            ),
            (
                VaultTransferChannel::RealtimeRelay,
                VaultTransferPhase::PromotePending,
                RelayCleanupState::Pending,
            ),
        ] {
            let (_, t) = advance(channel, phase);
            let mut record = t.to_record();
            record.relay_cleanup = cleanup;
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_relay_cleanup = cleanup;
            assert_eq!(
                rehydrate_record(record, 200).err(),
                Some(VaultTransferError::InvalidRecord),
                "{channel:?} {phase:?} {cleanup:?}"
            );
        }
    }

    #[test]
    fn security_poc_cancel_or_expire_after_effectuate_cannot_bypass_token() {
        // PoC tách giao dịch: effectuate đã mint token hoàn tất
        // (bind phiên presenter, sổ thiết bị không biết pha
        // chuyển két) nên
        // hủy/hết hạn sau effectuate mà vẫn ghi được sẽ phát
        // wipe + Cancelled/Expired trong khi token giữ lại vẫn
        // promote máy đích thành máy chính — cửa sổ hủy đã kết
        // thúc, effectuate là điểm không quay lại. Hủy sau
        // effectuate phải sai pha, quan sát sau deadline phải
        // NoChange, và đường promote -> complete vẫn đi tiếp
        // được (kể cả sau deadline, effectuate đúng hạn là cổng
        // governing).
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::PromotePending,
        );
        let mut registry = registry(&f);
        let (_, completion) = effectuate_ok(&mut t, &f, 161 + PROMOTE_WINDOW);
        let generation = t.generation();
        for actor in [f.source, f.destination, f.third] {
            assert_eq!(
                t.cancel(
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snap(&f, Some(actor)),
                    policy(),
                    at(200),
                ),
                Err(VaultTransferError::InvalidPhase),
                "actor={actor:?}"
            );
        }
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(3_761),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(t.generation(), generation);
        // Token vẫn tiêu hao đúng một lần ở promote và complete
        // khép được sau deadline.
        promote_ok(&f, &mut registry, completion, 3_761);
        complete_ok(&mut t, &f, 3_762);
        assert_eq!(t.phase(), VaultTransferPhase::Completed);

        // Bản ghi Cancelled/Expired mang effectuated là lịch sử
        // bất khả thi sau điểm không quay lại: dựng lại từ chối
        // dù mọi trục còn lại (generation sàn, fingerprint,
        // đồng hồ hết hạn) đều nhất quán.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::PromotePending,
        );
        effectuate_ok(&mut t, &f, 161 + PROMOTE_WINDOW);
        let effectuated = t.to_record();
        for (phase, kind, last_event_at) in [
            (
                VaultTransferPhase::Cancelled,
                VaultTransferFingerprintKind::Cancel {
                    actor_device_id: f.third,
                    reason: VaultTransferCancelReason::UserCancelled,
                },
                200,
            ),
            (
                VaultTransferPhase::Expired,
                VaultTransferFingerprintKind::ObserveTime {
                    actor_device_id: None,
                },
                3_761,
            ),
        ] {
            let mut record = clone_record(&effectuated);
            record.phase = phase;
            record.generation += 1;
            record.last_event_at = at(last_event_at);
            let last = record.last_operation.as_mut().unwrap();
            last.recorded_at = at(last_event_at);
            last.fingerprint.kind = kind;
            last.fingerprint.base_generation += 1;
            last.fingerprint.resulting_generation += 1;
            last.fingerprint.resulting_phase = phase;
            assert_eq!(
                rehydrate_record(record, last_event_at).err(),
                Some(VaultTransferError::InvalidRecord),
                "phase={phase:?}"
            );
        }
    }

    #[test]
    fn qa_residual17_boundaries_grant_cap_cleanup_rehydrate_idempotency() {
        // Hết hạn ReceivedVerified ±1: deadline-1 NoChange không
        // ghi, đúng deadline Expired + wipe; thử lại exact
        // AlreadyApplied, quan sát tươi ở pha terminal NoChange.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let generation = t.generation();
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(3_759),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.generation(), generation);
        let observe_operation = VaultTransferOperationId::new();
        assert_eq!(
            t.observe_time(observe_operation, &snap_system(&f), policy(), at(3_760)),
            Ok(VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    false,
                    true,
                ),
            })
        );
        assert_eq!(
            t.observe_time(observe_operation, &snap_system(&f), policy(), at(3_760)),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(3_761),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );

        // Lưu tạm hết hạn đúng deadline: cleanup đã Pending từ
        // confirm nên không phát lại invalidate/delete; xác nhận
        // dọn sau deadline rồi dựng lại Expired/Confirmed được.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::ReceivedVerified,
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(3_760),
            ),
            Ok(VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    false,
                    true,
                ),
            })
        );
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        cleanup_ok(&mut t, &f, 3_761);
        let restored = rehydrate_record(t.to_record(), 3_761).unwrap();
        assert_eq!(restored.phase(), VaultTransferPhase::Expired);
        assert_eq!(restored.relay_cleanup_state(), RelayCleanupState::Confirmed);

        // Hủy PromotePending chưa effectuate sau deadline (trước
        // khi observe hết hạn) là đường dọn dẹp: Cancelled + wipe,
        // không phát lại xóa relay đã Pending, observe sau đó
        // NoChange và cleanup vẫn xác nhận/dựng lại được.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::PromotePending,
        );
        assert_eq!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap(&f, Some(f.third)),
                policy(),
                at(3_761),
            ),
            Ok(VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Cancelled,
                    VaultTransferNotificationKind::Cancelled,
                    false,
                    true,
                ),
            })
        );
        assert_eq!(
            t.observe_time(
                VaultTransferOperationId::new(),
                &snap_system(&f),
                policy(),
                at(3_762),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        cleanup_ok(&mut t, &f, 3_762);
        assert!(rehydrate_record(t.to_record(), 3_762).is_ok());

        // Grant promote biên exact: cửa sổ đúng trần policy 60,
        // observed đúng mốc sự kiện cuối (confirm 160), now đúng
        // valid_until-1 thì khởi tạo được; thử lại exact grant
        // observed trước mốc sự kiện cuối bị chặn, grant tươi
        // observed đúng mốc khởi tạo là AlreadyApplied không đặt
        // lại effective/generation.
        let (f, mut t) = advance(
            VaultTransferChannel::Local,
            VaultTransferPhase::ReceivedVerified,
        );
        let narrow_policy = VaultTransferPolicy {
            max_evidence_window_secs: 60,
            ..policy()
        };
        let initiate_operation = VaultTransferOperationId::new();
        let grant = mint_grant_with_trust(
            f.account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            },
            initiate_operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            at(160),
            at(220),
            at(160),
        );
        assert!(
            t.initiate_promotion(
                initiate_operation,
                grant,
                &snap_destination(&f),
                destination_session_binding(),
                narrow_policy,
                at(219),
            )
            .is_ok()
        );
        assert_eq!(t.promote_effective_at(), Some(at(224)));
        let generation = t.generation();
        let stale_grant = mint_grant_with_trust(
            f.account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            },
            initiate_operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            at(218),
            at(278),
            at(218),
        );
        assert_eq!(
            t.initiate_promotion(
                initiate_operation,
                stale_grant,
                &snap_destination(&f),
                destination_session_binding(),
                narrow_policy,
                at(219),
            ),
            Err(VaultTransferError::GrantOutsideValidityWindow)
        );
        let fresh_grant = mint_grant_with_trust(
            f.account,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.destination,
            },
            initiate_operation.as_uuid(),
            ReauthenticationMethod::VaultPassword,
            DeviceTrustState::TrustedSecondary,
            Some(f.destination),
            at(219),
            at(279),
            at(219),
        );
        assert_eq!(
            t.initiate_promotion(
                initiate_operation,
                fresh_grant,
                &snap_destination(&f),
                destination_session_binding(),
                narrow_policy,
                at(219),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        assert_eq!(t.generation(), generation);
        assert_eq!(t.promote_effective_at(), Some(at(224)));

        // Trần gói tại các mốc floor(5%) nhảy bậc: đúng trần
        // được nhận, trần+1 bị chặn ở kênh lưu tạm.
        for declared in [19_u64, 20, 39, 40] {
            let cap = declared + declared * 5 / 100 + 16 * 1024 * 1024;
            assert_eq!(relay_package_cap_bytes(declared), Some(cap));
            let f = fx();
            assert!(
                create_custom(&f, VaultTransferChannel::StoreAndForward, cap, declared).is_ok(),
                "declared={declared} cap"
            );
            let f = fx();
            assert_eq!(
                create_custom(&f, VaultTransferChannel::StoreAndForward, cap + 1, declared).err(),
                Some(VaultTransferError::PackageCapExceeded),
                "declared={declared} cap+1"
            );
        }

        // Chuỗi lưu tạm qua mọi biên: khởi tạo latest-1
        // (effective = deadline-1), effectuate effective-1 bị
        // chặn không tiêu hao định danh, effectuate đúng
        // effective mint token, hủy sau effectuate sai pha,
        // observe tại/sau deadline NoChange, xác nhận dọn sau
        // deadline, thử lại cleanup exact/fresh, thử lại
        // initiate/effectuate sau khi cleanup là thao tác cuối
        // không mint lại token, dựng lại rồi promote + complete
        // giữ Confirmed không phát lại xóa.
        let (f, mut t) = advance(
            VaultTransferChannel::StoreAndForward,
            VaultTransferPhase::ReceivedVerified,
        );
        let initiate_operation = initiate_ok(&mut t, &f, 3_754);
        assert_eq!(t.promote_effective_at(), Some(at(3_759)));
        let effectuate_operation = VaultTransferOperationId::new();
        assert_eq!(
            t.effectuate_promotion(
                effectuate_operation,
                &snap_system(&f),
                presenter_session_binding(),
                policy(),
                at(3_758)
            ),
            Err(VaultTransferError::PromoteWindowNotElapsed)
        );
        let completion = match t.effectuate_promotion(
            effectuate_operation,
            &snap_system(&f),
            presenter_session_binding(),
            policy(),
            at(3_759),
        ) {
            Ok(VaultTransferOutcome::PromoteReady { completion, .. }) => completion,
            _ => panic!("effectuate at effective must mint completion token"),
        };
        assert_eq!(
            t.cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap(&f, Some(f.third)),
                policy(),
                at(3_759),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        for now in [3_760, 3_761] {
            assert_eq!(
                t.observe_time(
                    VaultTransferOperationId::new(),
                    &snap_system(&f),
                    policy(),
                    at(now),
                ),
                Ok(VaultTransferOutcome::NoChange),
                "now={now}"
            );
        }
        let cleanup_operation = cleanup_ok(&mut t, &f, 3_761);
        assert_eq!(t.generation(), 10);
        assert_eq!(
            t.confirm_relay_cleanup(
                cleanup_operation,
                cleanup_assertion(
                    &f,
                    cleanup_operation,
                    VaultTransferChannel::StoreAndForward,
                    3_761
                ),
                &snap_system(&f),
                policy(),
                at(3_761),
            ),
            Ok(VaultTransferOutcome::AlreadyApplied)
        );
        let fresh_cleanup = VaultTransferOperationId::new();
        assert_eq!(
            t.confirm_relay_cleanup(
                fresh_cleanup,
                cleanup_assertion(
                    &f,
                    fresh_cleanup,
                    VaultTransferChannel::StoreAndForward,
                    3_761
                ),
                &snap_system(&f),
                policy(),
                at(3_761),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(t.generation(), 10);
        // Cleanup đã là thao tác cuối: trình lại initiate/
        // effectuate cũ không còn là thử lại exact của aggregate
        // (sổ tầng gọi chặn A-B-A), sai pha và không token mới.
        assert_eq!(
            t.effectuate_promotion(
                effectuate_operation,
                &snap_system(&f),
                presenter_session_binding(),
                policy(),
                at(3_761)
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        assert_eq!(
            t.initiate_promotion(
                initiate_operation,
                promote_grant(&f, initiate_operation, at(3_761)),
                &snap_destination(&f),
                destination_session_binding(),
                policy(),
                at(3_761),
            ),
            Err(VaultTransferError::InvalidPhase)
        );
        let mut restored = rehydrate_record(t.to_record(), 3_761).unwrap();
        assert_eq!(restored.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(restored.relay_cleanup_state(), RelayCleanupState::Confirmed);
        assert_eq!(restored.promote_effectuated_at(), Some(at(3_759)));
        assert_eq!(restored.generation(), 10);
        let mut registry = registry(&f);
        promote_ok(&f, &mut registry, completion, 3_761);
        complete_ok(&mut restored, &f, 3_762);
        assert_eq!(restored.phase(), VaultTransferPhase::Completed);
        assert_eq!(restored.relay_cleanup_state(), RelayCleanupState::Confirmed);
        assert_eq!(restored.generation(), 11);
        assert!(rehydrate_record(restored.to_record(), 3_762).is_ok());
        // Lặp xác nhận dọn sau complete: NoChange không ghi thêm.
        assert_eq!(
            restored.confirm_relay_cleanup(
                cleanup_operation,
                cleanup_assertion(
                    &f,
                    cleanup_operation,
                    VaultTransferChannel::StoreAndForward,
                    3_763
                ),
                &snap_system(&f),
                policy(),
                at(3_763),
            ),
            Ok(VaultTransferOutcome::NoChange)
        );
        assert_eq!(restored.generation(), 11);
    }
}
